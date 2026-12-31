// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Cleaning the registers of the processor, through which secrets come. The wiping test builds this file
//! too, and holds it to every register.

use std::hint::black_box;

/// The lengths copied to clean the registers, in bytes. The function of the system that copies memory chooses
/// its registers by the length: one for each of its ways, on ARM and on x86-64.
const CLEANING_COPIES: [usize; 8] = [16, 32, 64, 96, 128, 256, 512, 1024];
const LONGEST_CLEANING_COPY: usize = 1024;
/// Twice what the processors that are known have, 32 registers of a kind at most.
const NUMBERS_AT_ONCE: usize = 64;

/// Overwrites the registers that a function may change. Code without `unsafe` cannot name one, but it can need
/// them all: the numbers below are more than a processor has registers of each kind, and all are used at once.
/// Then it copies zeroes, for the wider registers in which the system copies memory.
///
/// The tests put a mark in every register, call this, and look for the mark.
#[inline(never)]
pub(crate) fn clean_registers() {
    crowd_the_registers();
    let zeroes = black_box([0_u8; LONGEST_CLEANING_COPY]);
    let mut copy = [0_u8; LONGEST_CLEANING_COPY];
    for length in CLEANING_COPIES {
        // A length that the compiler does not know: the copy is left to the system.
        let length = black_box(length);
        if let Some((source, target)) = zeroes.get(..length).zip(copy.get_mut(..length)) {
            target.copy_from_slice(source);
        }
        black_box(&mut copy);
    }
}

/// Gives a name to each number of an array, adds them all, then changes each one with the sum: every number is
/// needed until its turn comes.
macro_rules! use_all_at_once {
    ($numbers:ident, $add:expr, $change:expr, [$($name:ident)*]) => {
        let [first, $($name),*] = $numbers;
        let mut sum = first;
        $(sum = $add(sum, $name);)*
        $numbers = [$change(first, sum), $($change($name, sum)),*];
    };
}

/// Uses 64 integers, then 64 fractions, at once. A fraction lives in a vector register, and writing it clears
/// the rest of that register.
#[inline(never)]
fn crowd_the_registers() {
    let mut integers = black_box([0_u64; NUMBERS_AT_ONCE]);
    let mut fractions = black_box([0.0_f64; NUMBERS_AT_ONCE]);
    use_all_at_once!(integers, u64::wrapping_add, |number: u64, sum: u64| number ^ sum, [
        n01 n02 n03 n04 n05 n06 n07 n08 n09 n10 n11 n12 n13 n14 n15 n16 n17 n18 n19 n20
        n21 n22 n23 n24 n25 n26 n27 n28 n29 n30 n31 n32 n33 n34 n35 n36 n37 n38 n39 n40
        n41 n42 n43 n44 n45 n46 n47 n48 n49 n50 n51 n52 n53 n54 n55 n56 n57 n58 n59 n60
        n61 n62 n63
    ]);
    use_all_at_once!(fractions, |sum: f64, number: f64| sum + number, |number: f64, sum: f64| number * sum, [
        n01 n02 n03 n04 n05 n06 n07 n08 n09 n10 n11 n12 n13 n14 n15 n16 n17 n18 n19 n20
        n21 n22 n23 n24 n25 n26 n27 n28 n29 n30 n31 n32 n33 n34 n35 n36 n37 n38 n39 n40
        n41 n42 n43 n44 n45 n46 n47 n48 n49 n50 n51 n52 n53 n54 n55 n56 n57 n58 n59 n60
        n61 n62 n63
    ]);
    black_box((&integers, &fractions));
}
