// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! What a function leaves in the registers of the processor.
//!
//! Rust cannot see a register, so the call and the reading are one piece of assembly: nothing runs
//! between the return of the function and the copy. Each register gets a mark before the call: a thread
//! starts with those of the one that made it, where this test may have had a secret in its hands, and a mark
//! that is still there after the call shows a register that the function did not change. Those that a function
//! must give back get one too: it writes them to its stack first, where the search would find that secret.

use std::arch::{asm, naked_asm};
use std::ffi::c_void;
use std::ops::Range;

/// The function observed, as assembly calls it.
pub(crate) type ObservedCall = extern "C" fn(*mut c_void);

/// `x0` to `x18`, then `v0` to `v31`.
#[cfg(target_arch = "aarch64")]
pub(crate) const REGISTERS_BYTES: usize = 19 * 8 + 32 * 16;

/// `x18` is one more register for a function to work in, on Linux for one: marked before the call, and
/// read after it.
#[cfg(all(
    target_arch = "aarch64",
    not(any(target_vendor = "apple", target_os = "android", target_os = "windows"))
))]
macro_rules! x18_instruction {
    (mark) => {
        "mov x18, x22"
    };
    (store) => {
        "str x18, [x21], #8"
    };
}

/// These systems keep `x18` for themselves: it is left as it is, and zeros take its place.
#[cfg(all(
    target_arch = "aarch64",
    any(target_vendor = "apple", target_os = "android", target_os = "windows")
))]
macro_rules! x18_instruction {
    (mark) => {
        ""
    };
    (store) => {
        "str xzr, [x21], #8"
    };
}

/// `rax`, `rcx`, `rdx`, `rsi`, `rdi` and `r8` to `r11`; `xmm0` to `xmm15`; then, where the
/// processor has them, the high halves of `ymm0` to `ymm15`, and `zmm16` to `zmm31`. The `memcpy` of a
/// C library uses the widest ones it finds, whatever this program was compiled for.
#[cfg(target_arch = "x86_64")]
pub(crate) const REGISTERS_BYTES: usize = 9 * 8 + 16 * 16 + 16 * 16 + 16 * 64;

/// The widest registers of the processor, that the system lets a program use.
#[cfg(target_arch = "x86_64")]
fn widest_registers() -> u64 {
    if std::arch::is_x86_feature_detected!("avx512f") {
        2
    } else {
        u64::from(std::arch::is_x86_feature_detected!("avx"))
    }
}

/// Runs `call` on `argument`, and returns the registers as it left them.
#[cfg(target_arch = "aarch64")]
#[expect(clippy::too_many_lines, reason = "a line per register")]
pub(crate) fn registers_after(
    call: ObservedCall,
    argument: *mut c_void,
    mark: u64,
) -> [u8; REGISTERS_BYTES] {
    let mut registers = [0; REGISTERS_BYTES];
    // SAFETY: a call of a C function with its one argument, whose changes `clobber_abi` declares.
    // The stores then fill `registers`: 9 pairs of 8 bytes, 8 more, 8 groups of 64.
    unsafe {
        asm!(
            "dup v0.2d, x22",
            "dup v1.2d, x22",
            "dup v2.2d, x22",
            "dup v3.2d, x22",
            "dup v4.2d, x22",
            "dup v5.2d, x22",
            "dup v6.2d, x22",
            "dup v7.2d, x22",
            "dup v8.2d, x22",
            "dup v9.2d, x22",
            "dup v10.2d, x22",
            "dup v11.2d, x22",
            "dup v12.2d, x22",
            "dup v13.2d, x22",
            "dup v14.2d, x22",
            "dup v15.2d, x22",
            "dup v16.2d, x22",
            "dup v17.2d, x22",
            "dup v18.2d, x22",
            "dup v19.2d, x22",
            "dup v20.2d, x22",
            "dup v21.2d, x22",
            "dup v22.2d, x22",
            "dup v23.2d, x22",
            "dup v24.2d, x22",
            "dup v25.2d, x22",
            "dup v26.2d, x22",
            "dup v27.2d, x22",
            "dup v28.2d, x22",
            "dup v29.2d, x22",
            "dup v30.2d, x22",
            "dup v31.2d, x22",
            "mov x1, x22",
            "mov x2, x22",
            "mov x3, x22",
            "mov x4, x22",
            "mov x5, x22",
            "mov x6, x22",
            "mov x7, x22",
            "mov x8, x22",
            "mov x9, x22",
            "mov x10, x22",
            "mov x11, x22",
            "mov x12, x22",
            "mov x13, x22",
            "mov x14, x22",
            "mov x15, x22",
            "mov x16, x22",
            "mov x17, x22",
            x18_instruction!(mark),
            // The compiler keeps `x19` for itself: its value waits where the first of the stores goes.
            "str x19, [x21]",
            "mov x19, x22",
            "mov x23, x22",
            "mov x24, x22",
            "mov x25, x22",
            "mov x26, x22",
            "mov x27, x22",
            "mov x28, x22",
            "blr x20",
            "ldr x19, [x21]",
            "stp x0, x1, [x21], #16",
            "stp x2, x3, [x21], #16",
            "stp x4, x5, [x21], #16",
            "stp x6, x7, [x21], #16",
            "stp x8, x9, [x21], #16",
            "stp x10, x11, [x21], #16",
            "stp x12, x13, [x21], #16",
            "stp x14, x15, [x21], #16",
            "stp x16, x17, [x21], #16",
            x18_instruction!(store),
            "st1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [x21], #64",
            "st1 {{v4.16b, v5.16b, v6.16b, v7.16b}}, [x21], #64",
            "st1 {{v8.16b, v9.16b, v10.16b, v11.16b}}, [x21], #64",
            "st1 {{v12.16b, v13.16b, v14.16b, v15.16b}}, [x21], #64",
            "st1 {{v16.16b, v17.16b, v18.16b, v19.16b}}, [x21], #64",
            "st1 {{v20.16b, v21.16b, v22.16b, v23.16b}}, [x21], #64",
            "st1 {{v24.16b, v25.16b, v26.16b, v27.16b}}, [x21], #64",
            "st1 {{v28.16b, v29.16b, v30.16b, v31.16b}}, [x21], #64",
            in("x20") call,
            in("x22") mark,
            inout("x21") registers.as_mut_ptr() => _,
            inout("x0") argument => _,
            out("x23") _,
            out("x24") _,
            out("x25") _,
            out("x26") _,
            out("x27") _,
            out("x28") _,
            out("v8") _,
            out("v9") _,
            out("v10") _,
            out("v11") _,
            out("v12") _,
            out("v13") _,
            out("v14") _,
            out("v15") _,
            clobber_abi("C"),
        );
    }
    registers
}

/// Runs `call` on `argument`, and returns the registers as it left them.
#[cfg(target_arch = "x86_64")]
#[expect(clippy::too_many_lines, reason = "a line per register")]
pub(crate) fn registers_after(
    call: ObservedCall,
    argument: *mut c_void,
    mark: u64,
) -> [u8; REGISTERS_BYTES] {
    let mut registers = [0; REGISTERS_BYTES];
    // SAFETY: a call of a C function with its one argument, on a stack aligned as its convention
    // asks, whose changes `clobber_abi` declares. The stores then fill `registers`; those of the wide
    // registers run only on a processor that has them.
    unsafe {
        asm!(
            "mov r13, rsp",
            "and rsp, -64",
            "movq xmm0, r15",
            "punpcklqdq xmm0, xmm0",
            "movq xmm1, r15",
            "punpcklqdq xmm1, xmm1",
            "movq xmm2, r15",
            "punpcklqdq xmm2, xmm2",
            "movq xmm3, r15",
            "punpcklqdq xmm3, xmm3",
            "movq xmm4, r15",
            "punpcklqdq xmm4, xmm4",
            "movq xmm5, r15",
            "punpcklqdq xmm5, xmm5",
            "movq xmm6, r15",
            "punpcklqdq xmm6, xmm6",
            "movq xmm7, r15",
            "punpcklqdq xmm7, xmm7",
            "movq xmm8, r15",
            "punpcklqdq xmm8, xmm8",
            "movq xmm9, r15",
            "punpcklqdq xmm9, xmm9",
            "movq xmm10, r15",
            "punpcklqdq xmm10, xmm10",
            "movq xmm11, r15",
            "punpcklqdq xmm11, xmm11",
            "movq xmm12, r15",
            "punpcklqdq xmm12, xmm12",
            "movq xmm13, r15",
            "punpcklqdq xmm13, xmm13",
            "movq xmm14, r15",
            "punpcklqdq xmm14, xmm14",
            "movq xmm15, r15",
            "punpcklqdq xmm15, xmm15",
            "test r14, r14",
            "jz 3f",
            "vinsertf128 ymm0, ymm0, xmm0, 1",
            "vinsertf128 ymm1, ymm1, xmm1, 1",
            "vinsertf128 ymm2, ymm2, xmm2, 1",
            "vinsertf128 ymm3, ymm3, xmm3, 1",
            "vinsertf128 ymm4, ymm4, xmm4, 1",
            "vinsertf128 ymm5, ymm5, xmm5, 1",
            "vinsertf128 ymm6, ymm6, xmm6, 1",
            "vinsertf128 ymm7, ymm7, xmm7, 1",
            "vinsertf128 ymm8, ymm8, xmm8, 1",
            "vinsertf128 ymm9, ymm9, xmm9, 1",
            "vinsertf128 ymm10, ymm10, xmm10, 1",
            "vinsertf128 ymm11, ymm11, xmm11, 1",
            "vinsertf128 ymm12, ymm12, xmm12, 1",
            "vinsertf128 ymm13, ymm13, xmm13, 1",
            "vinsertf128 ymm14, ymm14, xmm14, 1",
            "vinsertf128 ymm15, ymm15, xmm15, 1",
            "cmp r14, 2",
            "jb 3f",
            "vpbroadcastq zmm16, r15",
            "vpbroadcastq zmm17, r15",
            "vpbroadcastq zmm18, r15",
            "vpbroadcastq zmm19, r15",
            "vpbroadcastq zmm20, r15",
            "vpbroadcastq zmm21, r15",
            "vpbroadcastq zmm22, r15",
            "vpbroadcastq zmm23, r15",
            "vpbroadcastq zmm24, r15",
            "vpbroadcastq zmm25, r15",
            "vpbroadcastq zmm26, r15",
            "vpbroadcastq zmm27, r15",
            "vpbroadcastq zmm28, r15",
            "vpbroadcastq zmm29, r15",
            "vpbroadcastq zmm30, r15",
            "vpbroadcastq zmm31, r15",
            "3:",
            "mov rcx, r15",
            "mov rdx, r15",
            "mov rsi, r15",
            "mov r8, r15",
            "mov r9, r15",
            "mov r10, r15",
            "mov r11, r15",
            // The compiler keeps `rbx` and `rbp` for itself: their values wait where the first stores go.
            "mov [r12], rbx",
            "mov [r12 + 8], rbp",
            "mov rbx, r15",
            "mov rbp, r15",
            "call rax",
            "mov rsp, r13",
            "mov rbx, [r12]",
            "mov rbp, [r12 + 8]",
            "mov [r12], rax",
            "mov [r12 + 8], rcx",
            "mov [r12 + 16], rdx",
            "mov [r12 + 24], rsi",
            "mov [r12 + 32], rdi",
            "mov [r12 + 40], r8",
            "mov [r12 + 48], r9",
            "mov [r12 + 56], r10",
            "mov [r12 + 64], r11",
            "movups [r12 + 72], xmm0",
            "movups [r12 + 88], xmm1",
            "movups [r12 + 104], xmm2",
            "movups [r12 + 120], xmm3",
            "movups [r12 + 136], xmm4",
            "movups [r12 + 152], xmm5",
            "movups [r12 + 168], xmm6",
            "movups [r12 + 184], xmm7",
            "movups [r12 + 200], xmm8",
            "movups [r12 + 216], xmm9",
            "movups [r12 + 232], xmm10",
            "movups [r12 + 248], xmm11",
            "movups [r12 + 264], xmm12",
            "movups [r12 + 280], xmm13",
            "movups [r12 + 296], xmm14",
            "movups [r12 + 312], xmm15",
            "test r14, r14",
            "jz 2f",
            "vextractf128 [r12 + 328], ymm0, 1",
            "vextractf128 [r12 + 344], ymm1, 1",
            "vextractf128 [r12 + 360], ymm2, 1",
            "vextractf128 [r12 + 376], ymm3, 1",
            "vextractf128 [r12 + 392], ymm4, 1",
            "vextractf128 [r12 + 408], ymm5, 1",
            "vextractf128 [r12 + 424], ymm6, 1",
            "vextractf128 [r12 + 440], ymm7, 1",
            "vextractf128 [r12 + 456], ymm8, 1",
            "vextractf128 [r12 + 472], ymm9, 1",
            "vextractf128 [r12 + 488], ymm10, 1",
            "vextractf128 [r12 + 504], ymm11, 1",
            "vextractf128 [r12 + 520], ymm12, 1",
            "vextractf128 [r12 + 536], ymm13, 1",
            "vextractf128 [r12 + 552], ymm14, 1",
            "vextractf128 [r12 + 568], ymm15, 1",
            "cmp r14, 2",
            "jb 2f",
            "vmovups [r12 + 584], zmm16",
            "vmovups [r12 + 648], zmm17",
            "vmovups [r12 + 712], zmm18",
            "vmovups [r12 + 776], zmm19",
            "vmovups [r12 + 840], zmm20",
            "vmovups [r12 + 904], zmm21",
            "vmovups [r12 + 968], zmm22",
            "vmovups [r12 + 1032], zmm23",
            "vmovups [r12 + 1096], zmm24",
            "vmovups [r12 + 1160], zmm25",
            "vmovups [r12 + 1224], zmm26",
            "vmovups [r12 + 1288], zmm27",
            "vmovups [r12 + 1352], zmm28",
            "vmovups [r12 + 1416], zmm29",
            "vmovups [r12 + 1480], zmm30",
            "vmovups [r12 + 1544], zmm31",
            "2:",
            in("r12") registers.as_mut_ptr(),
            in("r14") widest_registers(),
            in("r15") mark,
            out("r13") _,
            inout("rax") call => _,
            inout("rdi") argument => _,
            clobber_abi("C"),
        );
    }
    registers
}

/// Leaves 16 bytes in a vector register, as a computation that does not clear it does.
pub(crate) fn leave_in_a_register(bytes: &[u8; 16]) {
    // SAFETY: a load of the 16 bytes of `bytes` into a register that the call may change.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!("ldr q21, [{bytes}]", bytes = in(reg) bytes.as_ptr(), out("v21") _);
    }
    // SAFETY: the same.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        asm!("movups xmm9, [{bytes}]", bytes = in(reg) bytes.as_ptr(), out("xmm9") _);
    }
}

/// Every register that `registers_after` reads: its name, and where it is in what that gives.
#[cfg(target_arch = "aarch64")]
pub(crate) fn every_register() -> Vec<(String, Range<usize>)> {
    let numbered = (0..19).map(|number| (format!("x{number}"), number * 8..(number + 1) * 8));
    let vectors = (0..32).map(|number| {
        let start = 19 * 8 + number * 16;
        (format!("v{number}"), start..start + 16)
    });
    numbered.chain(vectors).collect()
}

/// Every register that `registers_after` reads: its name, and where it is in what that gives.
#[cfg(target_arch = "x86_64")]
pub(crate) fn every_register() -> Vec<(String, Range<usize>)> {
    registers_a_function_may_change()
}

/// The registers that a function may change without giving them back: their names, and where each one is in
/// what `registers_after` gives. Of `v8` to `v15`, a function gives back the low half, and restoring it clears
/// the other one.
#[cfg(target_arch = "aarch64")]
pub(crate) fn registers_a_function_may_change() -> Vec<(String, Range<usize>)> {
    let numbered = (0..18).map(|number| (format!("x{number}"), number * 8..(number + 1) * 8));
    let vectors_start = 19 * 8;
    let vectors = (0..8).chain(16..32).map(|number| {
        let start = vectors_start + number * 16;
        (format!("v{number}"), start..start + 16)
    });
    // On a system that keeps it, zeros take the place of `x18`.
    let kept_by_some = [("x18".to_owned(), 18 * 8..vectors_start)];
    numbered.chain(kept_by_some).chain(vectors).collect()
}

/// The registers that a function may change without giving them back: their names, and where each one is in
/// what `registers_after` gives.
#[cfg(target_arch = "x86_64")]
pub(crate) fn registers_a_function_may_change() -> Vec<(String, Range<usize>)> {
    let names = ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"];
    let numbers = names
        .iter()
        .zip(0..)
        .map(|(name, place)| ((*name).to_owned(), place * 8..(place + 1) * 8));
    let of_a_kind = |name: &'static str, start: usize, first: usize, length: usize| {
        (0..16).map(move |place| {
            let from = start + place * length;
            (format!("{name}{}", first + place), from..from + length)
        })
    };
    let mut registers: Vec<(String, Range<usize>)> =
        numbers.chain(of_a_kind("xmm", 72, 0, 16)).collect();
    if widest_registers() >= 1 {
        registers.extend(of_a_kind("the high half of ymm", 328, 0, 16));
    }
    if widest_registers() >= 2 {
        registers.extend(of_a_kind("zmm", 584, 16, 64));
    }
    registers
}

/// The registers that a function must give back, but those by which [`registers_after`] makes the call.
#[cfg(target_arch = "aarch64")]
pub(crate) const KEPT_REGISTERS: usize = 7;
#[cfg(target_arch = "x86_64")]
pub(crate) const KEPT_REGISTERS: usize = 2;

/// Writes what a function finds in them when it starts to the array that `argument` points to. Without the
/// first instructions of the compiler, that would already use some.
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
pub(crate) extern "C" fn note_kept_registers(argument: *mut c_void) {
    naked_asm!(
        "stp x19, x23, [x0]",
        "stp x24, x25, [x0, #16]",
        "stp x26, x27, [x0, #32]",
        "str x28, [x0, #48]",
        "ret",
    );
}

/// The same, on x86-64.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
pub(crate) extern "C" fn note_kept_registers(argument: *mut c_void) {
    naked_asm!("mov [rdi], rbx", "mov [rdi + 8], rbp", "ret");
}
