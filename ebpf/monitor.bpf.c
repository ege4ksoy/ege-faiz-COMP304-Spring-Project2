#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct syscall_event {
  __u32 pid;          // Process ID
  __u32 syscall_id; // System call id
  __u64 timestamp_ns;
  char comm[16]; // Process name
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH); //hash map to store the PIDs that we want to monitor
  __uint(max_entries, 256 * 1024);
  __type(key, __u32);
  __type(value, __u32);
} watched_pids SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH); //hash map to store the syscall numbers that we want to monitor
  __uint(max_entries, 256 * 1024);
  __type(key, __u32);
  __type(value, __u32);
} watched_syscalls SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF); //ring buffer to store the events that we want to send to user space
  __uint(max_entries, 256 * 1024);
} rb SEC(".maps");

SEC("tracepoint/raw_syscalls/sys_enter")
int handle_sys_enter(struct trace_event_raw_sys_enter *ctx) {
  // bpf_printk("Syscall entered: %d\n", ctx->pid);

  pid_t pid, tpid;

  u64 id = 0;

  /* get PID and TPID of exiting thread/process */
  id = bpf_get_current_pid_tgid(); // we get a 64 bit value, where the first 32 bit is the process id and the last 32 bit is the thread id
  pid = id >> 32;                  // first 32 bit is process id
  tpid = (u32)id;                  // last 32 bit is thread id

  //task = (struct task_struct *)bpf_get_current_task();

  // check if the PID is being monitored
  if (bpf_map_lookup_elem(&watched_pids, &pid)) { // if it is NULL, we exit, otherwise we continue
    u32 syscall_id = ctx->id;

    // check if the syscall number is being monitored
    if (bpf_map_lookup_elem(&watched_syscalls, &syscall_id)) { // if it is NULL, we exit, otherwise we continue

      struct syscall_event *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0); // reserve space in the ring buffer for the event
      if (event) {
        event->pid = pid; // set the PID in the event structure
        event->syscall_id = ctx->id; // set the syscall id in the event structure
        event->timestamp_ns = bpf_ktime_get_ns(); // set the timestamp in the event structure
        bpf_get_current_comm(&event->comm, sizeof(event->comm)); // set the process name in the event structure

        bpf_ringbuf_submit(event, 0); // submit the event to the ring buffer
      }
    }
  }
  return 0;
}

char LICENSE[] SEC("license") = "GPL";
