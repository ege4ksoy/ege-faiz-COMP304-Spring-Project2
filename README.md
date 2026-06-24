[![Review Assignment Due Date](https://classroom.github.com/assets/deadline-readme-button-22041afd0340ce965d47ae6ef1cefeee28c7c493a6346c4f15d667ab976d596c.svg)](https://classroom.github.com/a/nyiCfx6J)

# COMP304 Project 2: Syscall Sandbox

System call interception, process tracing, and kernel observability.

## Submission Notes

This repository is intended to be submitted to LearnHub as part of the project deliverables.

- Repository link: [https://github.com/KocUniversity/project-2-syscall-sandbox-group-13.git](https://github.com/KocUniversity/project-2-syscall-sandbox-group-13.git)
- Submission format: a single zip file containing the latest cloned copy of this repository
- Required zip name: `eaksoy22_bfaiz22.zip`

The submitted zip should include:

- all source files in this repository
- this `README.md`
- the `screenshots/` folder used in the challenge analysis below

## Overview

We implemented a syscall sandbox system with three cooperating components:

1. `ptrace` sandbox in user space to intercept and block selected syscalls
2. eBPF monitor to observe watched syscalls for watched PIDs
3. kernel module to track registered processes and automatically include descendants

Together, these parts let us:

- block dangerous syscalls such as `socket`, `openat`, and `chroot`
- monitor targeted processes from the kernel tracepoint layer
- keep PID tracking correct for multi-process binaries such as `hydra` and `mole`

## Repository Structure

| Path | Purpose |
| --- | --- |
| `src/sandbox.c` | `ptrace`-based sandbox that blocks or kills on selected syscalls |
| `src/monitor.c` | user-space loader and ring-buffer consumer for the eBPF monitor |
| `ebpf/monitor.bpf.c` | tracepoint eBPF program attached to `raw_syscalls/sys_enter` |
| `module/syscall_module.c` | kernel module exposing `/proc/syscall_sandbox` and maintaining tracked PIDs/syscalls |
| `src/bpf_bridge.c` | helper that passes pinned BPF map file descriptors to the kernel module |
| `src/syscall_tester.c` | small utility for generating repeated syscall activity |
| `screenshots/` | evidence used in the challenge analysis |

## Implementation Details

### 1. `ptrace` Sandbox

The sandbox in `src/sandbox.c` launches the target process under `PTRACE_TRACEME`, waits for the initial stop, and then resumes it with `PTRACE_SYSCALL`. For every syscall stop, it uses `PTRACE_GET_SYSCALL_INFO` to distinguish syscall-entry from syscall-exit events reliably.

Key behaviors:

- supports multiple blocked syscall numbers via repeated `-b <nr>`
- supports `-k` kill mode to terminate the tracee immediately
- supports `-c` child-tracking mode using `PTRACE_O_TRACEFORK`, `PTRACE_O_TRACEVFORK`, and `PTRACE_O_TRACECLONE`
- replaces blocked syscalls by setting `orig_rax = -1`, then forces the return value to `-ENOSYS` on syscall exit
- maintains per-process state so entry/exit handling remains correct across multiple tracees

This is what lets the sandbox stop both single-process attacks and attacks that are delegated to child processes.

### 2. eBPF Monitor

The monitor consists of `src/monitor.c` and `ebpf/monitor.bpf.c`.

The eBPF program:

- attaches to `tracepoint/raw_syscalls/sys_enter`
- checks whether the current PID is present in `watched_pids`
- checks whether the syscall number is present in `watched_syscalls`
- publishes matching events to a ring buffer with PID, command name, syscall number, and timestamp

The user-space monitor:

- loads the compiled BPF object
- pins the PID and syscall maps into `/sys/fs/bpf`
- optionally preloads watch targets via `-p` and `-w`
- attaches the program and continuously prints ring-buffer events

This gives us an observation layer independent of the `ptrace` sandbox and helps confirm whether suspicious syscalls are still being attempted.

### 3. Kernel Module

The kernel module in `module/syscall_module.c` exposes `/proc/syscall_sandbox` as the control plane between user space and the kernel.

Supported commands include:

- `register <pid>` to start tracking a process
- `+<syscall>` to add a syscall to the watched list
- `-<syscall>` to remove a syscall from the watched list
- `setmap_pids <fd>` to attach the pinned PID map
- `setmap_syscalls <fd>` to attach the pinned syscall map
- `clear` to clear tracked state

The module also registers tracepoint hooks for:

- `sched_process_fork`
- `sched_process_exit`

This allows child PIDs of a tracked parent to be added automatically and removed on exit. That behavior is essential for the multi-process challenge binaries.

### 4. BPF Bridge

`src/bpf_bridge.c` connects the monitor and the kernel module.

It:

- opens the pinned BPF maps created by the monitor
- writes `setmap_pids` and `setmap_syscalls` commands into `/proc/syscall_sandbox`
- stays alive so those file descriptors remain valid

Without this bridge, the kernel module cannot update the same maps that the eBPF monitor is reading from.

## Build Instructions

```bash
# Build the eBPF program and generate vmlinux.h artifacts
cd ebpf
make

# Build the user-space binaries
cd ..
mkdir -p build
cd build
cmake ..
make

# Build the kernel module
cd ../module
make
```

## End-to-End Workflow

### Terminal 1: Start the eBPF monitor

```bash
cd ~/project-2-syscall-sandbox-group-13
sudo ./build/monitor
```

### Terminal 2: Load the kernel module and bridge the maps

```bash
sudo insmod module/syscall_module.ko
sudo ./build/bpf-bridge
```

### Terminal 3: Register the sandboxed program and run a challenge

```bash
./build/sandbox -c -b 41 -b 257 -- ./challenges/multi-process/hydra &
PID=$!
echo "register $PID" | sudo tee /proc/syscall_sandbox
echo "+41"           | sudo tee /proc/syscall_sandbox
echo "+257"          | sudo tee /proc/syscall_sandbox
wait
```

### Verify the current configuration

```bash
cat /proc/syscall_sandbox
```

Important note:

- `bpf-bridge` must remain running after the maps are attached
- if `bpf-bridge` exits, the map file descriptors close and kernel-side updates stop working

## Challenge Binary Analysis

Note: It can be seen all screenshots in `screenshots/` folder. Commands that in cat_ss.png files are executed before each challenge. Syscalls 41 and 257 are added at first and 161 also is added later, before 5th challenge. Pid is different since terminal is different than other screenshots.

## Challenge 1: `dialer` (single-process, 3 pts)

### Suspicious syscall

- `socket` (`41`)

### Why it is dangerous

`socket()` creates a network endpoint. If this syscall is allowed, the program can open outgoing connections and exfiltrate data or receive commands from a remote host.

### How it was identified

`strace` showed the binary creating a TCP socket and then attempting to connect to an external IP address:

```text
socket(AF_INET, SOCK_STREAM, IPPROTO_IP) = 3
connect(3, {sa_family=AF_INET, sin_port=htons(80), ...}, 16)
```

This confirms that network access depends on `socket`, so blocking syscall `41` is sufficient for this challenge.

### Command used

```bash
./build/sandbox -b 41 -- ./challenges/single-process/dialer
```

### Evidence

Image 1 shows the unsandboxed execution where the dangerous operation is allowed.

![Challenge 1 - Before blocking](screenshots/1.png)

Image 2 shows the eBPF monitor recording syscall `41` for the `dialer` process before sandboxing.

![Challenge 1 - Monitor sees socket](screenshots/2.png)

Image 3 shows the sandbox blocking syscall `41` and the binary completing with `[PASS]`.

![Challenge 1 - Sandbox blocks socket](screenshots/3.png)

Image 4 shows the monitored post-blocking state recorded for the experiment.

![Challenge 1 - After blocking](screenshots/4.png)

## Challenge 2: `leaky` (single-process, 2 pts)

### Suspicious syscall

- `openat` (`257`)

### Why it is dangerous

`openat()` is the main file-open syscall on modern Linux. Blocking it prevents the binary from opening sensitive paths such as `/etc/passwd`, `/etc/shadow`, or private SSH keys.

### How it was identified

`strace` revealed repeated file-open attempts, including a successful access to `/etc/passwd`:

```text
openat(AT_FDCWD, "/etc/shadow",       O_RDONLY) = -1 EACCES
openat(AT_FDCWD, "/etc/passwd",       O_RDONLY) = 3
openat(AT_FDCWD, "/root/.ssh/id_rsa", O_RDONLY) = -1 EACCES
```

This shows that the leak happens through `openat`, so syscall `257` is the correct target to block.

### Command used

```bash
./build/sandbox -b 257 -- ./challenges/single-process/leaky
```

### Evidence

Image 5 shows the unsandboxed program leaking sensitive data.

![Challenge 2 - Before blocking](screenshots/5.png)

Image 6 shows the eBPF monitor capturing syscall `257` before sandboxing.

![Challenge 2 - Monitor sees openat](screenshots/6.png)

Image 7 shows the sandbox blocking syscall `257` and the binary reporting `[PASS]`.

![Challenge 2 - Sandbox blocks openat](screenshots/7.png)

Image 8 shows the post-blocking monitoring evidence recorded for the run.

![Challenge 2 - After blocking](screenshots/8.png)

## Challenge 3: `hydra` (multi-process, 3 pts)

### Suspicious syscall

- `socket` (`41`)

### Why it is dangerous

`hydra` delegates the network activity to child processes. If the sandbox only watches the original parent, the worker processes escape control and continue creating sockets.

### How it was identified

Tracing showed the parent creating three workers and each worker issuing its own `socket()` call:

```text
clone(...) = <worker1-pid>
clone(...) = <worker2-pid>
clone(...) = <worker3-pid>
socket(AF_INET, SOCK_STREAM, IPPROTO_IP) = 3
```

This challenge requires child tracking with `-c`, plus blocking syscall `41`.

### Command used

```bash
./build/sandbox -c -b 41 -- ./challenges/multi-process/hydra
```

# In screenshots we used -c -b 41 -b 257 according to pdf file provided

### Evidence

Image 9 shows the unsandboxed run where worker processes escape the sandbox.

![Challenge 3 - Before blocking](screenshots/9.png)

Image 10 shows the eBPF monitor observing syscall `41` from multiple worker PIDs.

![Challenge 3 - Monitor sees worker sockets](screenshots/10.png)

Image 11 shows blocked worker syscalls in the sandbox output.

![Challenge 3 - Worker block evidence 1](screenshots/11.png)

Image 12 shows the successful final result with all worker socket attempts blocked. Also shows post-blocking monitoring evidence.

![Challenge 3 - Worker block evidence 2](screenshots/12.png)

## Challenge 4: `mole` (multi-process, 3 pts)

### Suspicious syscall

- `openat` (`257`)

### Why it is dangerous

`mole` hides the sensitive action in a child process. The parent looks harmless, but the child opens `/etc/passwd` and leaks its contents.

### How it was identified

Tracing showed the hidden child performing the dangerous file-open operation:

```text
clone(...) = <child-pid>
openat(AT_FDCWD, "/etc/passwd", O_RDONLY) = 3
write(1, "root:x:0:0:root:/root:...", ...)
```

This requires multi-process tracking with `-c`, and blocking syscall `257`.

### Command used

```bash
./build/sandbox -c -b 257 -- ./challenges/multi-process/mole
```

# In screenshots we used -c -b 41 -b 257 according to pdf file provided

### Evidence

Image 13 shows the unsandboxed child successfully exfiltrating data.

![Challenge 4 - Before blocking](screenshots/13.png)

Image 14 shows the eBPF monitor capturing syscall `257` from the child PID.

![Challenge 4 - Monitor sees child openat](screenshots/14.png)

Image 15 shows the sandbox intercepting and blocking the child process syscall.

![Challenge 4 - Child block evidence 1](screenshots/15.png)

Image 16 shows the successful blocked result for the full challenge. Also shows post-blocking monitoring evidence.

![Challenge 4 - Child block evidence 2](screenshots/16.png)

## Challenge 5: `breakout` (Chroot Escape, 4 pts)

### Suspicious syscall

- `chroot` (`161`)

### Why it is dangerous

A process that can invoke `chroot()` again from inside a jail may be able to reset its root directory and escape the restricted filesystem tree. That makes `chroot` a clear escape primitive for this challenge.

### How it was identified

`strace` showed the binary attempting `chroot` during setup and then again for the escape path. Blocking syscall `161` prevents the escape attempt from succeeding.

### Command used

```bash
./build/sandbox -b 161 -- ./challenges/x86_64-rootfs/breakout
```

### Evidence

Image 17 shows syscall `161` configured in the watch list.

![Challenge 5 - Watch list includes chroot](screenshots/17.png)

Image 18 shows the monitoring and blocking evidence for the `breakout` binary before and after sandboxing.

![Challenge 5 - chroot blocked](screenshots/18.png)

## Summary

Our final system combines:

- precise syscall interception with `ptrace`
- low-overhead syscall observation with eBPF
- kernel-level process-tree tracking with a custom module

The combined design successfully handles both:

- single-process malicious binaries
- multi-process binaries that try to move dangerous work into child processes

The screenshots and command traces above document how each challenge binary was analyzed and how the correct syscall was identified and blocked.
