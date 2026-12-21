# ADR 0013: The ephemeral profile is a Firecracker machine without a network

Status: accepted. Implemented in
[`microvm.rs`](../../agent/crates/stit-sandbox/src/microvm.rs) and
[`vm.rs`](../../agent/crates/stit-sandbox/src/vm.rs).

## Context

Short jobs that handle hostile input (file conversion, untrusted archives)
need a boundary that a hole in the host's kernel does not open. Landlock and
seccomp are enforced by that same kernel.

## Decision

1. `microvm` in `require` runs the command in a virtual machine made for it:
   one disk, one vsock channel to the launcher, no network device.
2. The disk is built for each start and holds what the profile grants and the
   launcher, nothing else. Paths keep their meaning, links included.
3. The launcher is the guest's init. It applies the rest of the same profile
   inside, with the same code, so a break out of the job meets the guest's
   Landlock and seccomp first and the hypervisor next.
4. Output and the exit status travel as bounded messages over vsock. The
   machine ends with the job's first process. What the job wrote is gone;
   results leave through stdout.
5. If anything needed is missing, the answer is `microvm` missing and status
   78. There is no fallback to a weaker profile. `check` boots a machine and
   asks it, so "active" is something that was seen to work.
6. A profile that lists TCP ports is refused, at publication and by the
   launcher.

## Alternatives

- *gVisor.* No KVM needed, but a second implementation of Linux to follow, and
  Landlock inside it is not the kernel's.
- *A shared directory (virtio-fs) instead of a disk.* Firecracker has none,
  and it would put a file server for the guest on the host.
- *A network device behind the host's firewall.* Then the profile's strongest
  property depends on rules outside it.

## Consequences

- A start costs a copy of the granted files, a file system and a boot: about
  0.7 s on a hosted CI runner for a small job. Granting all of `/usr` is slow
  and limited by `maxImageMib`.
- Hosts need KVM, Firecracker, a guest kernel with Landlock and a statically
  linked launcher. The guest kernel must be kept up to date like the host's.
- Firecracker runs as the workload's account (when started by root) with its
  own seccomp filter, but not in its jailer: no chroot and no cgroup.
- Someone who already controls Firecracker controls what the evidence of that
  workload says.
