//! The programs the kernel runs, instruction by instruction.
//!
//! They count and nothing else: no packet, no argument and no file name is
//! read, every one lets the call go on as it would have without it, and the
//! kernel checks all of that before it accepts them. In short:
//!
//! ```text
//!   connect, sendto:  counts[{account, protocol, port, address}] += 1
//!   execve:           counts[{account, name of the program}] += 1
//!   no room left:     lost += 1
//! ```
//!
//! They use only helpers that are open to programs under any licence.

/// One eBPF instruction (`struct bpf_insn`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn {
    pub code: u8,
    /// Destination in the low four bits, source in the high ones.
    pub regs: u8,
    pub off: i16,
    pub imm: i32,
}

const R0: u8 = 0;
const R1: u8 = 1;
const R2: u8 = 2;
const R3: u8 = 3;
const R4: u8 = 4;
/// Keeps the context across calls.
const R6: u8 = 6;
/// The end of the stack.
const FP: u8 = 10;

const MAP_LOOKUP: i32 = 1;
const MAP_UPDATE: i32 = 2;
const CURRENT_UID_GID: i32 = 15;
const CURRENT_COMM: i32 = 16;

const fn insn(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Insn {
    Insn {
        code,
        regs: dst | src << 4,
        off,
        imm,
    }
}

const fn mov(dst: u8, src: u8) -> Insn {
    insn(0xbf, dst, src, 0, 0)
}
const fn mov_k(dst: u8, k: i32) -> Insn {
    insn(0xb7, dst, 0, 0, k)
}
const fn add_k(dst: u8, k: i32) -> Insn {
    insn(0x07, dst, 0, 0, k)
}
/// `dst = *(u32 *)(src + off)`
const fn load_w(dst: u8, src: u8, off: i16) -> Insn {
    insn(0x61, dst, src, off, 0)
}
/// `*(u32 *)(dst + off) = src`
const fn store_w(dst: u8, off: i16, src: u8) -> Insn {
    insn(0x63, dst, src, off, 0)
}
/// `*(u32 *)(dst + off) = k`
const fn store_w_k(dst: u8, off: i16, k: i32) -> Insn {
    insn(0x62, dst, 0, off, k)
}
const fn store_dw_k(dst: u8, off: i16, k: i32) -> Insn {
    insn(0x7a, dst, 0, off, k)
}
/// `lock *(u64 *)dst += src`
const fn add_atomic(dst: u8, src: u8) -> Insn {
    insn(0xdb, dst, src, 0, 0)
}
const fn jeq_k(dst: u8, k: i32, off: i16) -> Insn {
    insn(0x15, dst, 0, off, k)
}
const fn jump(off: i16) -> Insn {
    insn(0x05, 0, 0, off, 0)
}
const fn call(helper: i32) -> Insn {
    insn(0x85, 0, 0, 0, helper)
}
const fn exit() -> Insn {
    insn(0x95, 0, 0, 0, 0)
}
/// `dst = map` (two instructions).
const fn map(dst: u8, fd: i32) -> [Insn; 2] {
    [insn(0x18, dst, 1, 0, fd), insn(0, 0, 0, 0, 0)]
}

/// Added to the protocol when the call was `connect`.
pub const CONNECT: u32 = 1 << 16;
/// Size of the key of a destination: account, protocol, port (in network
/// order) and address (IPv4 as `::ffff:a.b.c.d`).
pub const DESTINATION_KEY: usize = 28;
/// Size of the key of a program: account and name.
pub const PROGRAM_KEY: usize = 20;
/// Size of a program's name with its final zero (`TASK_COMM_LEN`).
pub const COMM: usize = 16;

/// Counts the key at `fp + key` in `counts` and returns `verdict`.
fn count(p: &mut Vec<Insn>, key: i16, counts: i32, lost: i32, verdict: i32) {
    let one = key - 8;
    let zero = one - 4;
    let mut miss = Vec::new();
    // A new key, unless another processor was faster or there is no room.
    miss.push(store_dw_k(FP, one, 1));
    miss.extend(map(R1, counts));
    miss.extend([
        mov(R2, FP),
        add_k(R2, i32::from(key)),
        mov(R3, FP),
        add_k(R3, i32::from(one)),
        mov_k(R4, 0),
        call(MAP_UPDATE),
    ]);
    let mut full = vec![store_w_k(FP, zero, 0)];
    full.extend(map(R1, lost));
    full.extend([
        mov(R2, FP),
        add_k(R2, i32::from(zero)),
        call(MAP_LOOKUP),
        jeq_k(R0, 0, 2),
        mov_k(R1, 1),
        add_atomic(R0, R1),
    ]);
    miss.push(jeq_k(R0, 0, full.len() as i16));
    miss.extend(full);

    p.extend(map(R1, counts));
    p.extend([
        mov(R2, FP),
        add_k(R2, i32::from(key)),
        call(MAP_LOOKUP),
        jeq_k(R0, 0, 3),
        mov_k(R1, 1),
        add_atomic(R0, R1),
        jump(miss.len() as i16),
    ]);
    p.extend(miss);
    p.extend([mov_k(R0, verdict), exit()]);
}

/// For `connect` and for `sendto` on a socket that is not connected.
/// Offsets are those of `struct bpf_sock_addr`.
pub fn destination(v6: bool, connect: bool, counts: i32, lost: i32) -> Vec<Insn> {
    let mut p = vec![
        mov(R6, R1),
        call(CURRENT_UID_GID),
        store_w(FP, -32, R0),
        load_w(R1, R6, 36), // protocol
        add_k(R1, if connect { CONNECT as i32 } else { 0 }),
        store_w(FP, -28, R1),
        load_w(R1, R6, 24), // user_port
        store_w(FP, -24, R1),
    ];
    if v6 {
        for i in 0..4 {
            p.push(load_w(R1, R6, 8 + 4 * i)); // user_ip6[i]
            p.push(store_w(FP, -20 + 4 * i, R1));
        }
    } else {
        let mapped = i32::from_ne_bytes([0, 0, 0xff, 0xff]);
        p.extend([
            store_w_k(FP, -20, 0),
            store_w_k(FP, -16, 0),
            store_w_k(FP, -12, mapped),
            load_w(R1, R6, 4), // user_ip4
            store_w(FP, -8, R1),
        ]);
    }
    count(&mut p, -32, counts, lost, 1); // 1: go on
    p
}

/// For every program that was started. By then the kernel has given the
/// process the name of the file, cut to fifteen bytes.
pub fn program(counts: i32, lost: i32) -> Vec<Insn> {
    let mut p = vec![
        call(CURRENT_UID_GID),
        store_w(FP, -24, R0),
        mov(R1, FP),
        add_k(R1, -20),
        mov_k(R2, COMM as i32),
        call(CURRENT_COMM),
    ];
    count(&mut p, -24, counts, lost, 0);
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every jump lands on an instruction, never between the two halves of a
    /// wide one, and the last instruction is the only way out.
    #[test]
    fn jumps_stay_inside() {
        for p in [
            destination(false, true, 3, 4),
            destination(true, false, 3, 4),
            program(3, 4),
        ] {
            let second: Vec<bool> = p
                .iter()
                .scan(false, |wide, i| {
                    Some(std::mem::replace(wide, i.code == 0x18))
                })
                .collect();
            for (at, i) in p.iter().enumerate() {
                if matches!(i.code, 0x05 | 0x15) {
                    let to = (at as i64 + 1 + i64::from(i.off)) as usize;
                    assert!(to < p.len() && !second[to], "{at} -> {to}");
                }
                assert_eq!(i.code == 0x95, at == p.len() - 1);
            }
            // The jump over everything ends at the verdict.
            assert_eq!(p[p.len() - 2].code, 0xb7);
        }
    }
}
