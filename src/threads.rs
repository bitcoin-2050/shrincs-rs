// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Work that falls into pieces which do not wait for each other: one after the other, or on several threads with
//! the feature `parallel`. The result is the same, and so is the number of compressions counted.

use crate::tweakable::TweakableHash;

/// Computes the pieces `0` to `piece_count - 1` with `compute`, and gives each to `take` with its number. The order
/// in which they are taken is not that of the numbers.
#[cfg(not(feature = "parallel"))]
pub(crate) fn for_each_piece<Piece>(
    hashes: &mut TweakableHash,
    piece_count: usize,
    compute: impl Fn(&mut TweakableHash, usize) -> Piece,
    mut take: impl FnMut(usize, Piece),
) {
    for number in 0..piece_count {
        take(number, compute(hashes, number));
    }
}

/// The same, on as many threads as the processor runs at once. The calling thread works too. When the system
/// gives no more threads, those there are do the work.
#[cfg(feature = "parallel")]
pub(crate) fn for_each_piece<Piece: Send>(
    hashes: &mut TweakableHash,
    piece_count: usize,
    compute: impl Fn(&mut TweakableHash, usize) -> Piece + Sync,
    mut take: impl FnMut(usize, Piece),
) {
    use std::num::NonZeroUsize;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    use crate::secret::scrub_stack;

    let processors = thread::available_parallelism().map_or(1, NonZeroUsize::get);
    let next_piece = AtomicUsize::new(0);
    let other_hashes = hashes.with_no_compression_counted();
    let work_on_another_thread = || {
        let mut own_hashes = other_hashes.clone();
        let mut pieces = Vec::new();
        loop {
            let number = next_piece.fetch_add(1, Ordering::Relaxed);
            if number >= piece_count {
                break;
            }
            pieces.push((number, compute(&mut own_hashes, number)));
        }
        // The secrets that this work left on the stack of its thread.
        scrub_stack();
        (pieces, own_hashes.compressions())
    };
    thread::scope(|scope| {
        let mut others = Vec::new();
        for _ in 1..processors.min(piece_count) {
            let builder = thread::Builder::new().stack_size(WORKER_STACK_BYTES);
            let Ok(other) = builder.spawn_scoped(scope, work_on_another_thread) else {
                break;
            };
            others.push(other);
        }
        loop {
            let number = next_piece.fetch_add(1, Ordering::Relaxed);
            if number >= piece_count {
                break;
            }
            take(number, compute(hashes, number));
        }
        for other in others {
            match other.join() {
                Ok((pieces, compressions)) => {
                    hashes.count_compressions(compressions);
                    for (number, piece) in pieces {
                        take(number, piece);
                    }
                }
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
    });
}

/// The stack of a thread that computes on secrets: what [`scrub_stack`](crate::secret::scrub_stack) writes over,
/// and room for the work itself.
#[cfg(feature = "parallel")]
const WORKER_STACK_BYTES: usize = 512 * 1024;

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    use super::for_each_piece;
    use crate::engine::{HashEngine, Sha256Engine};
    use crate::tweakable::TweakableHash;

    fn hashes() -> TweakableHash {
        TweakableHash::new(HashEngine::new(Sha256Engine::fastest()), &[3; 16])
    }

    /// Every piece is computed once, whatever the number of pieces and of threads.
    #[test]
    fn passing_each_piece_is_taken_once_with_its_own_result() {
        for piece_count in [0, 1, 2, 31, 200] {
            let mut taken = vec![0; piece_count];
            for_each_piece(
                &mut hashes(),
                piece_count,
                |_, number| number * number,
                |number, square| {
                    assert_eq!(square, number * number);
                    taken[number] += 1;
                },
            );
            assert_eq!(taken, vec![1; piece_count]);
        }
    }

    /// The compressions of every thread are counted, and those that came before stay. The caller waits at its first
    /// piece until another thread has computed one: alone, it could finish them all before the others start.
    #[test]
    fn derived_the_compressions_of_every_piece_are_counted() {
        let processors = thread::available_parallelism().map_or(1, NonZeroUsize::get);
        let has_other_threads = cfg!(feature = "parallel") && processors > 1;
        let caller = thread::current().id();
        let is_another_thread_counting = AtomicBool::new(!has_other_threads);
        let mut hashes = hashes();
        let before = hashes.compressions();
        let block = [[7; 64]; 3];
        for_each_piece(
            &mut hashes,
            50,
            |hashes, _| {
                let mut outputs = [[0; 16]; 3];
                hashes.hash_blocks(&block, &mut outputs);
                if thread::current().id() != caller {
                    is_another_thread_counting.store(true, Ordering::Relaxed);
                }
                while !is_another_thread_counting.load(Ordering::Relaxed) {
                    thread::yield_now();
                }
                outputs
            },
            |_, _| {},
        );
        assert_eq!(hashes.compressions() - before, 150);
    }
}
