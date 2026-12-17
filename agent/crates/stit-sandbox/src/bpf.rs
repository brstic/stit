//! Generator for the seccomp deny-list filter (classic BPF).
//!
//! The program is deliberately tiny and has no long jumps, so it can be read
//! and verified instruction by instruction:
//!
//! ```text
//!   A = seccomp_data.arch
//!   if A != <native arch>      -> KILL_PROCESS
//!   A = seccomp_data.nr
//!   if A >= 0x40000000         -> ERRNO(EPERM)      (x86_64 only: x32 ABI)
//!   if A == <denied nr #1>     -> ERRNO(EPERM)
//!   ...
//!   ALLOW
//! ```
//!
//! Killing on a foreign architecture is what makes a list of native numbers
//! sound: without it a 32-bit `int 0x80` entry would reach the same kernel
//! functions under different numbers.

use crate::syscalls::Arch;

/// One classic BPF instruction (`struct sock_filter`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

// Opcodes (linux/bpf_common.h).
pub const LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
pub const JMP_JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
pub const JMP_JGE_K: u16 = 0x35; // BPF_JMP | BPF_JGE | BPF_K
pub const RET_K: u16 = 0x06; // BPF_RET | BPF_K

// Offsets into `struct seccomp_data`.
pub const DATA_NR: u32 = 0;
pub const DATA_ARCH: u32 = 4;

// Filter return values (linux/seccomp.h).
pub const RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const RET_ERRNO: u32 = 0x0005_0000;
pub const RET_ALLOW: u32 = 0x7fff_0000;

/// `BPF_MAXINSNS`.
pub const MAX_INSNS: usize = 4096;

/// The filter would not fit in one classic BPF program.
#[derive(Debug, PartialEq, Eq)]
pub struct TooLong(pub usize);

/// Builds the deny-list program for `arch`. `denied` holds system call
/// numbers; duplicates are removed. `errno` is what a denied call returns.
pub fn deny_program(arch: &Arch, denied: &[u32], errno: u16) -> Result<Vec<Insn>, TooLong> {
    let mut numbers: Vec<u32> = denied.to_vec();
    numbers.sort_unstable();
    numbers.dedup();

    let deny = RET_ERRNO | u32::from(errno);
    let mut prog = Vec::with_capacity(6 + 2 * numbers.len());
    prog.push(Insn {
        code: LD_W_ABS,
        jt: 0,
        jf: 0,
        k: DATA_ARCH,
    });
    prog.push(Insn {
        code: JMP_JEQ_K,
        jt: 1,
        jf: 0,
        k: arch.audit_arch,
    });
    prog.push(Insn {
        code: RET_K,
        jt: 0,
        jf: 0,
        k: RET_KILL_PROCESS,
    });
    prog.push(Insn {
        code: LD_W_ABS,
        jt: 0,
        jf: 0,
        k: DATA_NR,
    });
    if let Some(bit) = arch.x32_bit {
        prog.push(Insn {
            code: JMP_JGE_K,
            jt: 0,
            jf: 1,
            k: bit,
        });
        prog.push(Insn {
            code: RET_K,
            jt: 0,
            jf: 0,
            k: deny,
        });
    }
    for nr in numbers {
        prog.push(Insn {
            code: JMP_JEQ_K,
            jt: 0,
            jf: 1,
            k: nr,
        });
        prog.push(Insn {
            code: RET_K,
            jt: 0,
            jf: 0,
            k: deny,
        });
    }
    prog.push(Insn {
        code: RET_K,
        jt: 0,
        jf: 0,
        k: RET_ALLOW,
    });
    if prog.len() > MAX_INSNS {
        return Err(TooLong(prog.len()));
    }
    Ok(prog)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscalls::{Lookup, AARCH64, AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64, X86_64};

    const EPERM: u16 = 1;
    const AUDIT_ARCH_I386: u32 = 0x4000_0003;

    /// Minimal interpreter for exactly the instruction subset the generator
    /// emits; anything else is a test failure. Mirrors the kernel's checks
    /// that every path ends in a return and jumps stay inside the program.
    fn run(prog: &[Insn], arch: u32, nr: u32) -> u32 {
        let mut acc: u32 = 0;
        let mut pc = 0usize;
        for _ in 0..prog.len() + 1 {
            let i = prog.get(pc).expect("fell off the end of the program");
            match i.code {
                LD_W_ABS => {
                    acc = match i.k {
                        DATA_NR => nr,
                        DATA_ARCH => arch,
                        other => panic!("load from unexpected offset {other}"),
                    };
                    pc += 1;
                }
                JMP_JEQ_K => pc += 1 + usize::from(if acc == i.k { i.jt } else { i.jf }),
                JMP_JGE_K => pc += 1 + usize::from(if acc >= i.k { i.jt } else { i.jf }),
                RET_K => return i.k,
                other => panic!("unexpected opcode {other:#x}"),
            }
        }
        panic!("program did not terminate");
    }

    fn nr(arch: &Arch, name: &str) -> u32 {
        match arch.lookup(name) {
            Lookup::Number(n) => n,
            other => panic!("{name}: {other:?}"),
        }
    }

    #[test]
    fn denies_listed_calls_and_allows_the_rest() {
        let names = [
            "ptrace",
            "mount",
            "bpf",
            "kexec_load",
            "init_module",
            "finit_module",
            "setns",
            "unshare",
        ];
        for arch in [&X86_64, &AARCH64] {
            let denied: Vec<u32> = names.iter().map(|n| nr(arch, n)).collect();
            let prog = deny_program(arch, &denied, EPERM).unwrap();
            for n in &denied {
                assert_eq!(
                    run(&prog, arch.audit_arch, *n),
                    RET_ERRNO | 1,
                    "{} nr {n}",
                    arch.name
                );
            }
            for name in ["read", "write", "execve", "openat", "connect", "exit_group"] {
                assert_eq!(
                    run(&prog, arch.audit_arch, nr(arch, name)),
                    RET_ALLOW,
                    "{} {name}",
                    arch.name
                );
            }
            // Exhaustive over the plausible number space: only listed numbers are denied.
            for n in 0..1024u32 {
                let want = if denied.contains(&n) {
                    RET_ERRNO | 1
                } else {
                    RET_ALLOW
                };
                assert_eq!(run(&prog, arch.audit_arch, n), want, "{} nr {n}", arch.name);
            }
        }
    }

    #[test]
    fn foreign_architecture_is_killed() {
        let prog = deny_program(&X86_64, &[101], EPERM).unwrap();
        assert_eq!(run(&prog, AUDIT_ARCH_I386, 26), RET_KILL_PROCESS); // i386 ptrace
        assert_eq!(run(&prog, AUDIT_ARCH_AARCH64, 0), RET_KILL_PROCESS);
        let prog = deny_program(&AARCH64, &[117], EPERM).unwrap();
        assert_eq!(run(&prog, AUDIT_ARCH_X86_64, 0), RET_KILL_PROCESS);
    }

    #[test]
    fn x32_range_is_denied_on_x86_64_only() {
        let prog = deny_program(&X86_64, &[], EPERM).unwrap();
        assert_eq!(
            run(&prog, AUDIT_ARCH_X86_64, 0x4000_0000 + 521),
            RET_ERRNO | 1
        ); // x32 ptrace
        assert_eq!(run(&prog, AUDIT_ARCH_X86_64, 0x4000_0000), RET_ERRNO | 1);
        assert_eq!(run(&prog, AUDIT_ARCH_X86_64, u32::MAX), RET_ERRNO | 1);
        assert_eq!(run(&prog, AUDIT_ARCH_X86_64, 0x3fff_ffff), RET_ALLOW);
        assert_eq!(prog.len(), 7);

        let prog = deny_program(&AARCH64, &[], EPERM).unwrap();
        assert_eq!(prog.len(), 5);
        assert_eq!(run(&prog, AUDIT_ARCH_AARCH64, 0x4000_0000), RET_ALLOW);
    }

    #[test]
    fn duplicates_collapse_and_shape_is_stable() {
        let a = deny_program(&X86_64, &[165, 101, 165, 101], EPERM).unwrap();
        let b = deny_program(&X86_64, &[101, 165], EPERM).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 4 + 2 + 2 * 2 + 1);
        // No instruction jumps past the end, every jump is short.
        for (pc, i) in a.iter().enumerate() {
            if i.code == JMP_JEQ_K || i.code == JMP_JGE_K {
                assert!(pc + 1 + usize::from(i.jt.max(i.jf)) < a.len());
                assert!(i.jt <= 1 && i.jf <= 1);
            }
        }
        assert_eq!(a.last().unwrap().k, RET_ALLOW);
    }

    #[test]
    fn errno_is_encoded_in_the_low_bits() {
        let prog = deny_program(&AARCH64, &[40], 13).unwrap();
        assert_eq!(run(&prog, AUDIT_ARCH_AARCH64, 40), 0x0005_000d);
    }

    #[test]
    fn oversized_lists_are_rejected() {
        let many: Vec<u32> = (0..3000).collect();
        assert!(matches!(
            deny_program(&AARCH64, &many, EPERM),
            Err(TooLong(_))
        ));
        let fits: Vec<u32> = (0..2045).collect();
        assert_eq!(
            deny_program(&AARCH64, &fits, EPERM).unwrap().len(),
            5 + 2 * 2045
        );
    }
}
