#include <linux/bpf.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/tracepoint.h>
#include <linux/uaccess.h>

#define MAX_ITEMS 100

int watched_syscalls[MAX_ITEMS];
int tracked_pids[MAX_ITEMS];
int syscall_count = 0;
int pid_count = 0;

static struct bpf_map *map_pids = NULL;
static struct bpf_map *map_syscalls = NULL;
static struct file *file_pids = NULL;
static struct file *file_syscalls = NULL;

struct proc_dir_entry *proc_file; // Global pointer to the proc file entry

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Syscall Sandbox Kernel Module");

// Tracepoint function prototypes
static struct tracepoint *tp_fork = NULL;
static struct tracepoint *tp_exit = NULL;

static void find_tracepoint(struct tracepoint *tp, void *priv) {
  if (!strcmp(tp->name, "sched_process_fork"))
    tp_fork = tp;
  else if (!strcmp(tp->name, "sched_process_exit"))
    tp_exit = tp;
}

// Show function for the proc file
static int sandbox_show(struct seq_file *m, void *v) {
  int i;
  if (map_pids && map_syscalls)
    seq_printf(m, "BPF maps: attached\n");
  else
    seq_printf(m, "BPF maps: not attached\n");
  seq_printf(m, "Tracked PIDs (%d) :\n", pid_count);
  for (i = 0; i < pid_count; i++) {
    seq_printf(m, "%d\n", tracked_pids[i]);
  }
  seq_printf(m, "Blocked Syscalls (%d) :\n", syscall_count);
  for (i = 0; i < syscall_count; i++) {
    seq_printf(m, "%d\n", watched_syscalls[i]);
  }

  return 0;
}

// Write function for the proc file
static ssize_t sandbox_write(struct file *file, const char __user *buffer,
                             size_t count, loff_t *ppos) {
  char buf[128];
  int syscall_num, pid, fd;

  if (count >= sizeof(buf)) {
    pr_err("Input too long\n");
    return -EINVAL;
  }
  if (copy_from_user(buf, buffer, count)) {
    pr_err("Failed to copy from user\n");
    return -EFAULT;
  }

  buf[count] = '\0';

  if (sscanf(buf, "+%d", &syscall_num) == 1) {
    if (syscall_count < MAX_ITEMS) {
      watched_syscalls[syscall_count++] = syscall_num;

      if (map_syscalls) {
        // Update the BPF map with the new allowed syscall
        int key = syscall_num;
        int value = 1; // Value is not used, only key presence is checked
        map_syscalls->ops->map_update_elem(map_syscalls, &key, &value, BPF_ANY);
      }

      pr_info("Allowed syscall %d\n", syscall_num);

    } else {
      pr_err("Allowed syscalls limit reached\n");
      return -ENOMEM;
    }
  } else if (sscanf(buf, "-%d", &syscall_num) == 1) {
    if (syscall_count < MAX_ITEMS) {
      int i, found = -1;

      // Search for the syscall number in the watched_syscalls array
      for (i = 0; i < syscall_count; i++) {
        if (watched_syscalls[i] == syscall_num) {
          found = i;
          break;
        }
      }

      if (found != -1) {
        // found the syscall number, remove it by replacing it with the last
        // element in the array and decreasing the count
        watched_syscalls[found] = watched_syscalls[syscall_count - 1];
        syscall_count--;

        // found the syscall number, remove it from the BPF map as well
        if (map_syscalls) {
          // Update the BPF map to remove the allowed syscall
          int key = syscall_num;
          map_syscalls->ops->map_delete_elem(map_syscalls, &key);
        }
      }

      pr_info("Blocking syscall %d\n", syscall_num);

    } else {
      pr_err("Blocked syscalls limit reached\n");
      return -ENOMEM;
    }
  } else if (sscanf(buf, "setmap_pids %d", &fd) == 1) {
    if (file_pids) {
      fput(file_pids);
      file_pids = NULL;
      map_pids = NULL;
    }

    // Get the map reference from the fd passed by user space
    struct file *temp_file = fget(fd);
    if (!temp_file) {
      pr_err("Failed to get pids map from fd %d\n", fd);
      return -EBADF;
    }
    file_pids = temp_file;
    map_pids = (struct bpf_map *)temp_file->private_data;

    pr_info("eBPF PIDs map attached successfully\n");

  } else if (sscanf(buf, "setmap_syscalls %d", &fd) == 1) {
    if (file_syscalls) {
      fput(file_syscalls);
      file_syscalls = NULL;
      map_syscalls = NULL;
    }

    // Get the map reference from the fd passed by user space
    struct file *temp_file = fget(fd);
    if (!temp_file) {
      pr_err("Failed to get syscalls map from fd %d\n", fd);
      return -EBADF;
    }
    file_syscalls = temp_file;
    map_syscalls = (struct bpf_map *)temp_file->private_data;

    pr_info("eBPF Syscalls map attached successfully\n");

  } else if (strncmp(buf, "clear", 5) == 0) {
    syscall_count = 0;
    pid_count = 0;
  } else if (sscanf(buf, "register %d", &pid) == 1) {
    if (pid_count < MAX_ITEMS) {
      tracked_pids[pid_count++] = pid;

      if (map_pids) {
        // Update the BPF map with the new tracked PID
        int key = pid;
        int value = 1; // Value is not used, only key presence is checked
        map_pids->ops->map_update_elem(map_pids, &key, &value, BPF_ANY);
      }

      pr_info("Tracking PID %d\n", pid);

    } else {
      pr_err("Tracked PIDs limit reached\n");
      return -ENOMEM;
    }
  } else {
    pr_err("Invalid command\n");
    return -EINVAL;
  }
  return count;
}

static int is_pid_tracked(pid_t pid) {
  int i;
  for (i = 0; i < pid_count; i++) {
    if (tracked_pids[i] == pid)
      return 1;
  }
  return 0;
}

// Fork hook
static void schedule_process_fork(void *data, struct task_struct *parent,
                           struct task_struct *child) {
  if (is_pid_tracked(parent->tgid)) {
    pr_info("Parent PID %d is tracked\n", parent->tgid);
    if (pid_count < MAX_ITEMS) {
      tracked_pids[pid_count++] = child->tgid;

      if (map_pids) {
        int key = child->tgid;
        int value = 1;
        map_pids->ops->map_update_elem(map_pids, &key, &value, BPF_ANY);
      }
      pr_info("Tracking PID %d\n", child->tgid);
    } else {
      pr_err("Tracked PIDs limit reached\n");
    }
  }
}

// Exit hook
static void schedule_process_exit(void *data, struct task_struct *task) {
  int i;
  for (i = 0; i < pid_count; i++) {
    if (tracked_pids[i] == task->tgid) {
      tracked_pids[i] = tracked_pids[pid_count - 1];
      pid_count--;
      if (map_pids) {
        int key = task->tgid;
        map_pids->ops->map_delete_elem(map_pids, &key);
      }
      pr_info("Untracking PID %d\n", task->tgid);
      break;
    }
  }
}

// Open function for the proc file
static int sandbox_open(struct inode *inode, struct file *file) {
  return single_open(file, sandbox_show, NULL);
}

// Define the proc file operations
static const struct proc_ops syscall_sandbox_ops = {
    .proc_open = sandbox_open,   // Use single_open for the open operation
    .proc_read = seq_read,       // Use the standard seq_read for reading
    .proc_write = sandbox_write, // Custom write function to handle commands
    .proc_release =
        single_release, // Use single_release for the release operation
};

static int __init sandbox_init(void) {

  for_each_kernel_tracepoint(find_tracepoint, NULL);

  if (tp_fork)
    tracepoint_probe_register(tp_fork, schedule_process_fork, NULL);
  if (tp_exit)
    tracepoint_probe_register(tp_exit, schedule_process_exit, NULL);

  proc_file = proc_create(
      "syscall_sandbox", 0644, NULL,
      &syscall_sandbox_ops); // Create the proc file with the defined operations
  if (NULL == proc_file) {
    pr_err("Failed to create proc file\n");
    return -ENOMEM;
  }
  pr_info("syscall_sandbox: loaded\n");
  return 0;
}

static void __exit sandbox_exit(void) {
  if (tp_fork)
    tracepoint_probe_unregister(tp_fork, schedule_process_fork, NULL);
  if (tp_exit)
    tracepoint_probe_unregister(tp_exit, schedule_process_exit, NULL);

  if (file_pids)
    fput(file_pids);
  if (file_syscalls)
    fput(file_syscalls);

  proc_remove(proc_file); // Remove the proc file on module exit
  pr_info("syscall_sandbox: unloaded\n");
}

module_init(sandbox_init);
module_exit(sandbox_exit);
