/**
 * bpf_bridge.c
 *
 * Helper tool to bridge eBPF maps with the kernel module.
 *
 * The kernel module needs file descriptors to both BPF maps
 * (tracked_pids and watched_syscalls) to update them when processes
 * fork/exit and when syscalls are added/removed. This tool:
 *   1. Opens both pinned BPF maps
 *   2. Passes each fd to the kernel module via /proc using
 *      "setmap_pids <fd>" and "setmap_syscalls <fd>"
 *   3. Stays running to keep both fds alive
 *
 * Usage:
 *   ./bpf-bridge [--pids PATH] [--syscalls PATH] [--proc PATH]
 *
 * Example:
 *   # Terminal 1: Start the eBPF monitor (creates and pins both maps)
 *   ./monitor
 *
 *   # Terminal 2: Load kernel module and bridge the maps
 *   sudo insmod module/syscall_module.ko
 *   sudo ./bpf-bridge
 *
 * COMP304 Project 2 — Syscall Sandbox
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <fcntl.h>
#include <errno.h>
#include <getopt.h>
#include <sys/stat.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#define DEFAULT_PIDS_MAP_PATH     "/sys/fs/bpf/tracked_pids"
#define DEFAULT_SYSCALLS_MAP_PATH "/sys/fs/bpf/watched_syscalls"
#define DEFAULT_PROC_PATH         "/proc/syscall_sandbox"

static volatile int running = 1;

static void sigint_handler(int sig)
{
    (void)sig;
    running = 0;
}

static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s [options]\n"
        "\n"
        "Bridge eBPF maps (tracked_pids and watched_syscalls) to the kernel module.\n"
        "\n"
        "This tool opens both pinned BPF maps and passes their file descriptors\n"
        "to the kernel module via setmap_pids and setmap_syscalls commands.\n"
        "It must stay running while the integration is active (fds must remain open).\n"
        "\n"
        "Options:\n"
        "  --pids PATH       Path to pinned tracked_pids BPF map (default: %s)\n"
        "  --syscalls PATH   Path to pinned watched_syscalls BPF map (default: %s)\n"
        "  -p, --proc PATH   Path to kernel module proc file (default: %s)\n"
        "  -h, --help        Show this help\n"
        "\n"
        "Workflow:\n"
        "  1. Start monitor (creates /sys/fs/bpf/tracked_pids and\n"
        "                    /sys/fs/bpf/watched_syscalls)\n"
        "  2. Load kernel module (creates /proc/syscall_sandbox)\n"
        "  3. Run this tool (bridges both maps to the kernel module)\n"
        "\n"
        "Example:\n"
        "  # Terminal 1\n"
        "  ./monitor\n"
        "\n"
        "  # Terminal 2\n"
        "  sudo insmod module/syscall_module.ko\n"
        "  sudo ./bpf-bridge\n"
        "\n",
        prog, DEFAULT_PIDS_MAP_PATH, DEFAULT_SYSCALLS_MAP_PATH, DEFAULT_PROC_PATH);
}

int main(int argc, char *argv[])
{
    const char *pids_map_path     = DEFAULT_PIDS_MAP_PATH;
    const char *syscalls_map_path = DEFAULT_SYSCALLS_MAP_PATH;
    const char *proc_path         = DEFAULT_PROC_PATH;
    int pids_fd     = -1;
    int syscalls_fd = -1;
    FILE *proc_file = NULL;
    int ret = 1;

    static struct option long_options[] = {
        {"pids",     required_argument, 0, 'i'},
        {"syscalls", required_argument, 0, 's'},
        {"proc",     required_argument, 0, 'p'},
        {"help",     no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "i:s:p:h", long_options, NULL)) != -1) {
        switch (opt) {
        case 'i':
            pids_map_path = optarg;
            break;
        case 's':
            syscalls_map_path = optarg;
            break;
        case 'p':
            proc_path = optarg;
            break;
        case 'h':
            usage(argv[0]);
            return 0;
        default:
            usage(argv[0]);
            return 1;
        }
    }

    struct stat st;

    /* Check if tracked_pids map exists */
    if (stat(pids_map_path, &st) < 0) {
        fprintf(stderr, "Error: BPF map not found at %s\n", pids_map_path);
        fprintf(stderr, "\nMake sure the eBPF monitor is running first:\n");
        fprintf(stderr, "  ./monitor\n\n");
        fprintf(stderr, "The monitor creates and pins both BPF maps.\n");
        return 1;
    }

    /* Check if watched_syscalls map exists */
    if (stat(syscalls_map_path, &st) < 0) {
        fprintf(stderr, "Error: BPF map not found at %s\n", syscalls_map_path);
        fprintf(stderr, "\nMake sure the eBPF monitor is running first:\n");
        fprintf(stderr, "  ./monitor\n\n");
        fprintf(stderr, "The monitor creates and pins both BPF maps.\n");
        return 1;
    }

    /* Check if proc file exists */
    if (stat(proc_path, &st) < 0) {
        fprintf(stderr, "Error: Kernel module proc file not found at %s\n", proc_path);
        fprintf(stderr, "\nMake sure the kernel module is loaded:\n");
        fprintf(stderr, "  sudo insmod module/syscall_module.ko\n");
        return 1;
    }

    /* Open the pinned tracked_pids BPF map */
    printf("[bpf-bridge] Opening tracked_pids BPF map: %s\n", pids_map_path);
    pids_fd = bpf_obj_get(pids_map_path);
    if (pids_fd < 0) {
        fprintf(stderr, "Error: Failed to open tracked_pids BPF map: %s\n", strerror(errno));
        fprintf(stderr, "\nPossible causes:\n");
        fprintf(stderr, "  - Need root privileges (try sudo)\n");
        fprintf(stderr, "  - Map was unpinned (restart monitor)\n");
        return 1;
    }
    printf("[bpf-bridge] Got tracked_pids fd: %d\n", pids_fd);

    /* Open the pinned watched_syscalls BPF map */
    printf("[bpf-bridge] Opening watched_syscalls BPF map: %s\n", syscalls_map_path);
    syscalls_fd = bpf_obj_get(syscalls_map_path);
    if (syscalls_fd < 0) {
        fprintf(stderr, "Error: Failed to open watched_syscalls BPF map: %s\n", strerror(errno));
        fprintf(stderr, "\nPossible causes:\n");
        fprintf(stderr, "  - Need root privileges (try sudo)\n");
        fprintf(stderr, "  - Map was unpinned (restart monitor)\n");
        goto cleanup;
    }
    printf("[bpf-bridge] Got watched_syscalls fd: %d\n", syscalls_fd);

    /* Pass tracked_pids fd to kernel module */
    printf("[bpf-bridge] Passing setmap_pids to kernel module via %s\n", proc_path);
    proc_file = fopen(proc_path, "w");
    if (!proc_file) {
        fprintf(stderr, "Error: Failed to open %s: %s\n", proc_path, strerror(errno));
        fprintf(stderr, "\nNeed root privileges to write to /proc\n");
        goto cleanup;
    }

    if (fprintf(proc_file, "setmap_pids %d\n", pids_fd) < 0) {
        fprintf(stderr, "Error: Failed to write setmap_pids command: %s\n", strerror(errno));
        goto cleanup;
    }
    fclose(proc_file);
    proc_file = NULL;

    /* Pass watched_syscalls fd to kernel module */
    printf("[bpf-bridge] Passing setmap_syscalls to kernel module via %s\n", proc_path);
    proc_file = fopen(proc_path, "w");
    if (!proc_file) {
        fprintf(stderr, "Error: Failed to open %s: %s\n", proc_path, strerror(errno));
        fprintf(stderr, "\nNeed root privileges to write to /proc\n");
        goto cleanup;
    }

    if (fprintf(proc_file, "setmap_syscalls %d\n", syscalls_fd) < 0) {
        fprintf(stderr, "Error: Failed to write setmap_syscalls command: %s\n", strerror(errno));
        goto cleanup;
    }
    fclose(proc_file);
    proc_file = NULL;

    printf("[bpf-bridge] Integration active!\n");
    printf("[bpf-bridge] Press Ctrl+C to disconnect.\n");
    printf("\n");
    printf("[bpf-bridge] IMPORTANT: Keep this tool running!\n");
    printf("[bpf-bridge] If it exits, the fds close and integration breaks.\n");
    printf("\n");

    /* Set up signal handler */
    signal(SIGINT, sigint_handler);
    signal(SIGTERM, sigint_handler);

    /* Stay alive to keep both fds open */
    while (running) {
        sleep(1);
    }

    printf("\n[bpf-bridge] Shutting down...\n");
    ret = 0;

cleanup:
    if (proc_file)
        fclose(proc_file);
    if (syscalls_fd >= 0)
        close(syscalls_fd);
    if (pids_fd >= 0)
        close(pids_fd);

    printf("[bpf-bridge] Integration disconnected.\n");
    return ret;
}
