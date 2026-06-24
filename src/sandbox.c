#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

/*
 * PTRACE_GET_SYSCALL_INFO was added in Linux 5.3 but many userspace
 * headers don't expose the associated struct.  We define our own copy
 * under a private name so it never collides with system headers.
 */
#ifndef PTRACE_GET_SYSCALL_INFO 
#define PTRACE_GET_SYSCALL_INFO 0x420e
#endif

#define SB_SYSCALL_INFO_NONE 0
#define SB_SYSCALL_INFO_ENTRY 1
#define SB_SYSCALL_INFO_EXIT 2

struct sb_syscall_info {
    uint8_t op;
    uint8_t pad[3];
    uint32_t arch;
    uint64_t instruction_pointer;
    uint64_t stack_pointer;
    union {
        struct {
            uint64_t nr;
            uint64_t args[6];
        } entry;
        struct {
            int64_t rval;
            uint8_t is_error;
        } exit;
  };
};

#define MAX_PROCS 1024

struct proc_state { /* per-process state for multi-process mode */
    pid_t pid;
    bool already_blocked;
};

/* simple fixed-size array */
static struct proc_state proc_states[MAX_PROCS];

/* Find or create a slot for this pid. */
static struct proc_state *get_state(pid_t pid) 
{
    for (int i = 0; i < MAX_PROCS; i++) {
        if (proc_states[i].pid == pid)
            return &proc_states[i];
        if (proc_states[i].pid == 0) {
            proc_states[i].pid = pid;
            proc_states[i].already_blocked = false;
            return &proc_states[i];
        }
    }
    return NULL;
}

/* Free the state for a given pid */
static void free_state(pid_t pid) {
    for (int i = 0; i < MAX_PROCS; i++)
        if (proc_states[i].pid == pid) {
        proc_states[i].pid = 0;
        break;
        }
}

int main(int argc, char *argv[]) 
{
    bool kill_mode = false;
    bool multi_process = false; /* -c flag */
    long long blocked_syscalls[64];
    int blocked_count = 0;
    int target_argv_index = -1;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-b") == 0) {
        if (i + 1 >= argc) {
            fprintf(stderr,"Usage: %s [-c] [-k] -b <syscall_nr> [-b <syscall_nr>]... -- <program> [args...]\n", argv[0]);
            return 1;
        }
            blocked_syscalls[blocked_count++] = atoll(argv[++i]);
        } else if (strcmp(argv[i], "-k") == 0) {
            kill_mode = true;
        } else if (strcmp(argv[i], "-c") == 0) {
            multi_process = true;
        } else if (strcmp(argv[i], "--") == 0) {
            target_argv_index = i + 1;
            break;
        } else {
            fprintf(stderr, "Usage: %s [-c] [-k] -b <syscall_nr> -- <program> [args...]\n", argv[0]);
            return 1;
        }
    }

    if (target_argv_index == -1 || target_argv_index >= argc) {
        fprintf(stderr,
                "Usage: %s [-c] [-k] -b <syscall_nr> -- <program> [args...]\n",
                argv[0]);
        return 1;
    }

    pid_t child = fork();

    if (child < 0) {
        perror("fork");
        return 1;
    }

    if (child == 0) {
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        raise(SIGSTOP);
        execvp(argv[target_argv_index], &argv[target_argv_index]);
        perror("execvp");
        _exit(127);
    }

    int status;
    waitpid(child, &status, 0); /* Wait for the child to stop */

    int opts = PTRACE_O_TRACESYSGOOD; /* ensures bit-7 set in SIGTRAP for syscall stops */
    if (multi_process) {
        opts = PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE;
    }

    ptrace(PTRACE_SETOPTIONS, child, 0, opts);
    ptrace(PTRACE_SYSCALL, child, 0, 0); /* let the child start running */

    int active = 1; /* number of live tracees */

    /* event loop */
    while (active > 0) {
        pid_t pid = waitpid(-1, &status, __WALL); /* Wait for any tracee to stop */
        if (pid < 0) {
            if (errno == ECHILD) break;
            continue;
        }

        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            if (multi_process) free_state(pid);
            active--;
            continue;
        }

        if (!WIFSTOPPED(status)) {
            ptrace(PTRACE_SYSCALL, pid, 0, 0);
            continue;
        }

        /* fork/clone/vfork event: a new grandchild appeared */
        int evt = (status >> 16) & 0xff; /* extract event code */
        if (evt == PTRACE_EVENT_FORK || evt == PTRACE_EVENT_VFORK || evt == PTRACE_EVENT_CLONE) {
            unsigned long new_child_pid = 0;
            ptrace(PTRACE_GETEVENTMSG, pid, 0, &new_child_pid);
            active++;

            if (multi_process && new_child_pid) {
                get_state((pid_t)new_child_pid); /* pre-register the new pid */
            }
            ptrace(PTRACE_SYSCALL, pid, 0, 0);
            continue;
        }

        /* syscall-entry/exit stop: bit 7 set in signal number */
        if (WSTOPSIG(status) & 0x80) {
        /*
        * Use PTRACE_GET_SYSCALL_INFO to reliably determine whether this
        * is a syscall entry or exit.  A simple is_entry toggle breaks
        * when signals (e.g. SIGCHLD) interrupt a blocking syscall and
        * the kernel restarts it, producing an extra entry stop.
        */
        struct sb_syscall_info info;
        ptrace(PTRACE_GET_SYSCALL_INFO, pid, (void *)sizeof(info), &info);

        struct proc_state *st = get_state(pid);
        if (!st) {
            ptrace(PTRACE_SYSCALL, pid, 0, 0);
            continue;
        }

        if (info.op == SB_SYSCALL_INFO_ENTRY) {
            /* ---- syscall ENTRY ---- */
            unsigned long long syscall_nr = info.entry.nr;
            bool should_block = false;
            for (int j = 0; j < blocked_count; j++) {
                if (syscall_nr == (unsigned long long)blocked_syscalls[j]) {
                    should_block = true;
                    break;
                }
            }

            if (should_block) {
                if (kill_mode) {
                    fprintf(stderr, "[sandbox] KILLED (syscall %llu)\n", syscall_nr);
                    kill(pid, SIGKILL);
                    ptrace(PTRACE_SYSCALL, pid, 0, 0);
                    continue;
            } else {
                fprintf(stderr, "[sandbox] Blocked syscall %llu\n", syscall_nr);
                /* Replace the syscall number with -1 so the kernel
                executes an invalid syscall and returns -ENOSYS. */
                struct user_regs_struct regs;
                ptrace(PTRACE_GETREGS, pid, 0, &regs);
                regs.orig_rax = -1;

                ptrace(PTRACE_SETREGS, pid, 0, &regs);
                st->already_blocked = true;
            }
            } else {
                st->already_blocked = false;
            }

        } else if (info.op == SB_SYSCALL_INFO_EXIT) {
            /* ---- syscall EXIT ---- */
            if (st->already_blocked) {
                st->already_blocked = false;
                struct user_regs_struct regs;
                ptrace(PTRACE_GETREGS, pid, 0, &regs);

                regs.rax = (unsigned long long)(-ENOSYS);
                ptrace(PTRACE_SETREGS, pid, 0, &regs);
            }
        }
        /* else: PTRACE_SYSCALL_INFO_SECCOMP or NONE — just continue */

        ptrace(PTRACE_SYSCALL, pid, 0, 0);
        continue;
        }

        /* Non-syscall stop: forward the signal to the tracee unless it is
        a ptrace-injected stop (SIGSTOP for new tracees, SIGTRAP for
        events). */
        int inject_sig = 0;
        if (WSTOPSIG(status) != SIGSTOP && WSTOPSIG(status) != SIGTRAP) {
            inject_sig = WSTOPSIG(status);
        }
        ptrace(PTRACE_SYSCALL, pid, 0, inject_sig);
    }

    return 0;
}
