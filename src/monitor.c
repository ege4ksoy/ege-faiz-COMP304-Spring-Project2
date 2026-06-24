#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <getopt.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

/* We are mirroring the syscall_event struct defined in monitor.bpf.c.
 * It must have the same field layout so the data received from the
 * ring buffer can be cast directly to this type. */
struct syscall_event {
  __u32 pid;          // process ID that made the syscall
  __u32 syscall_id;   // syscall number
  __u64 timestamp_ns; // kernel timestamp
  char  comm[16];     // process name
};

/* handle_event is called by libbpf for every record submitted to the
 * ring buffer. ctx is unused; data points to a syscall_event struct. */
static int handle_event(void *ctx, void *data, size_t data_sz)
{
  (void)ctx;
  (void)data_sz;
  const struct syscall_event *e = (const struct syscall_event *)data;
  printf("[monitor] pid=%-6u comm=%-16s syscall=%-4u ts=%llu ns\n",
         e->pid, e->comm, e->syscall_id,
         (unsigned long long)e->timestamp_ns);
  return 0; // it must return 0; any other value stops ring buffer consumption
}

#define MAX_WATCH 64

/* We updated the signature to accept PID list and syscall number list to populate BPF maps. */
int monitor_bpf_open_load(const char *obj_path,
                          __u32 *pids, int n_pids,
                          __u32 *nrs,  int n_nrs);

int main(int argc, char *argv[]) {
  const char *obj_path = "ebpf/monitor.bpf.o";

  __u32 pids[MAX_WATCH]; int n_pids = 0;
  __u32 nrs [MAX_WATCH]; int n_nrs  = 0;

  /* Here are the parse options: -p <pid> and -w <nr,nr,...> */
  int opt;
  while ((opt = getopt(argc, argv, "p:w:")) != -1) {
    switch (opt) {
    case 'p':
      /* -p <pid> — add one PID to the watch list */
      if (n_pids < MAX_WATCH) pids[n_pids++] = (__u32)atoi(optarg);
      break;
    case 'w': {
      /* -w nr,nr,... — These are the comma-separated syscall numbers to watch from the pdf.*/
      char *tok = strtok(optarg, ",");
      while (tok && n_nrs < MAX_WATCH) { nrs[n_nrs++] = (__u32)atoi(tok); tok = strtok(NULL, ","); }
      break;
    }
    default:
      fprintf(stderr, "Usage: %s [-p PID] [-w NR,...] [bpf.o]\n", argv[0]);
      return 1;
    }
  }

  /* Remaining positional argument (if any) overrides the default .o path. */
  if (optind < argc) obj_path = argv[optind];

  printf("[monitor] loading %s\n", obj_path);

  return monitor_bpf_open_load(obj_path, pids, n_pids, nrs, n_nrs);
}

int monitor_bpf_open_load(const char *obj_path,
                          __u32 *pids, int n_pids,
                          __u32 *nrs,  int n_nrs) {
  libbpf_set_print(NULL); // suppress libbpf debug messages

  struct bpf_object *obj;
  // Open the BPF object file
  obj = bpf_object__open_file(obj_path, NULL);
  if (libbpf_get_error(obj)) {
    fprintf(stderr, "Failed to open BPF object file: %s\n", obj_path);
    return 1;
  }

  // Load the BPF object into the kernel
  int err = bpf_object__load(obj);
  if (err) {
    fprintf(stderr, "Failed to load BPF object: %d\n", err);
    return 1;
  }

  // Pin the maps to the BPF filesystem so that they can be accessed from user
  // space
  struct bpf_map *map_pids = bpf_object__find_map_by_name(obj, "watched_pids");
  struct bpf_map *map_syscalls =
      bpf_object__find_map_by_name(obj, "watched_syscalls");
  struct bpf_map *map_rb = bpf_object__find_map_by_name(obj, "rb");

  int pin_err = bpf_map__pin(map_pids, "/sys/fs/bpf/tracked_pids");
  if (pin_err < 0) {
    if (errno != EEXIST) {
      fprintf(stderr, "Failed to pin map: %s\n", "/sys/fs/bpf/tracked_pids");
      return 1;
    }
  }

  int spin_err = bpf_map__pin(map_syscalls, "/sys/fs/bpf/watched_syscalls");
  if (spin_err < 0) {
    if (errno != EEXIST) {
      fprintf(stderr, "Failed to pin map: %s\n",
              "/sys/fs/bpf/watched_syscalls");
      return 1;
    }
  }

  /* We are writing the requested PIDs into the watched_pids BPF hash map.
   * Also the value is not used by the BPF program; only key presence is checked. */
  __u32 val = 1;
  int pids_fd = bpf_map__fd(map_pids);
  for (int i = 0; i < n_pids; i++) {
    bpf_map_update_elem(pids_fd, &pids[i], &val, BPF_ANY);
    printf("[monitor] watching pid %u\n", pids[i]);
  }

  /* We are writing the requested syscall numbers into the watched_syscalls BPF hash map. */
  int sysc_fd = bpf_map__fd(map_syscalls);
  for (int i = 0; i < n_nrs; i++) {
    bpf_map_update_elem(sysc_fd, &nrs[i], &val, BPF_ANY);
    printf("[monitor] watching syscall %u\n", nrs[i]);
  }

  // Attach the program
  struct bpf_program *prog =
      bpf_object__find_program_by_name(obj, "handle_sys_enter");
  struct bpf_link *link = bpf_program__attach(prog);
  if (!link) {
    fprintf(stderr, "Failed to attach program\n");
    return 1;
  }

  struct ring_buffer *rb = NULL;
  // We are passing handle_event as the callback so every ring buffer record is printed
  rb = ring_buffer__new(bpf_map__fd(map_rb), handle_event, NULL, NULL);
  if (!rb) {
    fprintf(stderr, "Failed to create ring buffer\n");
    return 1;
  }

  while (1) {
    int err = ring_buffer__poll(
        rb,
        100); // Poll the ring buffer for events, -1 means to wait indefinitely

    if (err == -EINTR) {
      // Interrupted by signal, exit the loop
      printf("[monitor] interrupted by signal, exiting...\n");
      break;
    }

    if (err < 0) {
      fprintf(stderr, "Failed to poll ring buffer: %d\n", err);
      return 1;
    }

    if (err > 0) {
      // No events, continue polling
      printf("[monitor] received event from ring buffer\n");
    }
    // The loop continues until interrupted
  }
  return 0;
}
