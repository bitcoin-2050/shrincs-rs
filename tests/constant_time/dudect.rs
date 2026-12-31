// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! A timing trial in the way of dudect (Reparaz, Balasch and Verbauwhede, "Dude, is my code constant
//! time?", DATE 2017), the same as that of the C library.
//!
//! Each operation is timed on two classes of secrets, drawn at random: one fixed value, and many random
//! ones. Welch's t-test compares the times of the two classes, on all the measurements and on those below
//! the 90th percentile, which drops the interrupts of a shared machine: |t| above 4.5 is the usual threshold
//! of a leak. An operation whose time follows its input on purpose is timed as well: a trial that does not
//! catch it shows nothing.
//!
//! The trial must see the secret and nothing else, and the time to read a secret follows its address: a place in memory
//! can be slower than its neighbour, by some tenths of a nanosecond, and 100,000 measurements see it. So the
//! measurements go by rounds. A round times each place once, and before it every place receives a class and a secret
//! drawn anew: a slow place slows both classes alike. Two classes with the same values are timed as well: an alarm
//! there is a fault of the trial.
//!
//! It is a measurement on one machine with one compiler. It can show a leak; it cannot prove that there is none.

use std::time::Instant;

/// The measurements of each operation.
pub(crate) const MEASUREMENTS: usize = 100_000;
/// The dudect threshold.
pub(crate) const LEAK_THRESHOLD_T: f64 = 4.5;
/// The cropped test keeps the measurements up to this percentile.
const CROP_PERCENTILE: usize = 90;
const NANOSECONDS_PER_SECOND: f64 = 1e9;
/// The random secrets of an operation.
const RANDOM_SECRET_COUNT: usize = 1024;
/// The places that a round times: few enough for their secrets to stay in the cache.
const PLACE_COUNT: usize = 256;

/// `SplitMix64` (Steele, Lea and Flood, OOPSLA 2014): repeatable, not cryptographic.
pub(crate) struct Randomness {
    state: u64,
}

impl Randomness {
    pub(crate) fn new(seed: u64) -> Randomness {
        Randomness { state: seed }
    }

    pub(crate) fn word(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    /// A number below `limit`, which is small: the bias is of no matter here.
    fn below(&mut self, limit: usize) -> usize {
        usize::try_from(self.word() % limit as u64).unwrap()
    }

    pub(crate) fn bytes<const LENGTH: usize>(&mut self) -> [u8; LENGTH] {
        std::array::from_fn(|_| self.word().to_le_bytes()[0])
    }
}

/// The two classes of secrets of an operation: the bytes they are made from, and how.
pub(crate) struct Secrets<const LENGTH: usize, Make> {
    /// One value, unless both classes have the same ones.
    fixed: Vec<[u8; LENGTH]>,
    random: Vec<[u8; LENGTH]>,
    make: Make,
}

/// What each place holds during one round.
struct Round<Secret> {
    is_fixed: Vec<bool>,
    secrets: Vec<Secret>,
}

impl<const LENGTH: usize, Secret, Make: Fn([u8; LENGTH]) -> Secret> Secrets<LENGTH, Make> {
    pub(crate) fn draw(randomness: &mut Randomness, make: Make) -> Secrets<LENGTH, Make> {
        let fixed_bytes = randomness.bytes();
        Secrets::draw_beside(randomness, fixed_bytes, make)
    }

    /// The same, the fixed secret being given.
    pub(crate) fn draw_beside(
        randomness: &mut Randomness,
        fixed_bytes: [u8; LENGTH],
        make: Make,
    ) -> Secrets<LENGTH, Make> {
        Secrets {
            fixed: vec![fixed_bytes],
            random: draw_values(randomness),
            make,
        }
    }

    /// Two classes that hold the same values: nothing can tell one from the other but the trial itself.
    pub(crate) fn draw_identical(randomness: &mut Randomness, make: Make) -> Secrets<LENGTH, Make> {
        let values = draw_values(randomness);
        Secrets {
            fixed: values.clone(),
            random: values,
            make,
        }
    }

    /// Gives every place a class and a secret, whatever it held before.
    fn draw_round(&self, randomness: &mut Randomness) -> Round<Secret> {
        let is_fixed: Vec<bool> = (0..PLACE_COUNT)
            .map(|_| randomness.word() & 1 == 0)
            .collect();
        let secrets = is_fixed
            .iter()
            .map(|&is_fixed| {
                let values = if is_fixed { &self.fixed } else { &self.random };
                (self.make)(values[randomness.below(values.len())])
            })
            .collect();
        Round { is_fixed, secrets }
    }
}

fn draw_values<const LENGTH: usize>(randomness: &mut Randomness) -> Vec<[u8; LENGTH]> {
    (0..RANDOM_SECRET_COUNT)
        .map(|_| randomness.bytes())
        .collect()
}

/// One timed call.
#[derive(Clone, Copy)]
pub(crate) struct Measurement {
    pub(crate) is_fixed: bool,
    pub(crate) nanoseconds: f64,
}

/// The count, the mean and the variance of the times of one class.
struct ClassTimes {
    count: f64,
    mean: f64,
    variance: f64,
}

fn class_times(measurements: &[Measurement], is_fixed: bool) -> ClassTimes {
    let times: Vec<f64> = measurements
        .iter()
        .filter(|measurement| measurement.is_fixed == is_fixed)
        .map(|measurement| measurement.nanoseconds)
        .collect();
    let count: f64 = times.iter().map(|_| 1.0).sum();
    let mean = times.iter().sum::<f64>() / count;
    let squares: f64 = times.iter().map(|time| (time - mean).powi(2)).sum();
    ClassTimes {
        count,
        mean,
        variance: squares / (count - 1.0),
    }
}

/// Welch's t statistic of the two classes. Zero when all the times are the same.
pub(crate) fn welch_t(measurements: &[Measurement]) -> f64 {
    let (fixed, random) = (
        class_times(measurements, true),
        class_times(measurements, false),
    );
    let spread = (fixed.variance / fixed.count + random.variance / random.count).sqrt();
    if spread == 0.0 {
        return 0.0;
    }
    (fixed.mean - random.mean) / spread
}

/// The measurements up to the 90th percentile of the times.
pub(crate) fn cropped(measurements: &[Measurement]) -> Vec<Measurement> {
    let mut times: Vec<f64> = measurements
        .iter()
        .map(|measurement| measurement.nanoseconds)
        .collect();
    times.sort_by(f64::total_cmp);
    let limit = times[times.len() * CROP_PERCENTILE / 100];
    let mut kept = measurements.to_vec();
    kept.retain(|measurement| measurement.nanoseconds <= limit);
    kept
}

/// Whether the time of an operation is expected to follow its input.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Expected {
    NoLeak,
    /// A control, which the trial must catch.
    Leak,
}

/// The two statistics of an operation: on all the measurements, then on those below the 90th percentile.
struct Statistics {
    all: f64,
    cropped: f64,
}

impl Statistics {
    fn are_alarming(&self) -> bool {
        self.all > LEAK_THRESHOLD_T || self.cropped > LEAK_THRESHOLD_T
    }
}

/// Times each place once, or the first `count` ones.
fn time_round<Secret>(
    round: &Round<Secret>,
    count: usize,
    operation: &mut impl FnMut(&Secret),
) -> Vec<Measurement> {
    let mut measurements = Vec::with_capacity(PLACE_COUNT);
    for (secret, &is_fixed) in round.secrets.iter().zip(&round.is_fixed).take(count) {
        let start = Instant::now();
        operation(secret);
        let nanoseconds = start.elapsed().as_secs_f64() * NANOSECONDS_PER_SECOND;
        measurements.push(Measurement {
            is_fixed,
            nanoseconds,
        });
    }
    measurements
}

fn measure<const LENGTH: usize, Secret>(
    secrets: &Secrets<LENGTH, impl Fn([u8; LENGTH]) -> Secret>,
    randomness: &mut Randomness,
    operation: &mut impl FnMut(&Secret),
) -> Statistics {
    let mut measurements = Vec::with_capacity(MEASUREMENTS);
    while measurements.len() < MEASUREMENTS {
        let round = secrets.draw_round(randomness);
        let left = MEASUREMENTS - measurements.len();
        measurements.extend(time_round(&round, left, operation));
    }
    statistics_of(&measurements)
}

fn statistics_of(measurements: &[Measurement]) -> Statistics {
    Statistics {
        all: welch_t(measurements).abs(),
        cropped: welch_t(&cropped(measurements)).abs(),
    }
}

/// Times an operation, prints a line, and says whether the verdict is the one expected.
pub(crate) fn holds<const LENGTH: usize, Secret>(
    name: &str,
    expected: Expected,
    secrets: &Secrets<LENGTH, impl Fn([u8; LENGTH]) -> Secret>,
    randomness: &mut Randomness,
    mut operation: impl FnMut(&Secret),
) -> bool {
    let statistics = measure(secrets, randomness, &mut operation);
    let leaks = statistics.are_alarming();
    let verdict = match (expected, leaks) {
        (Expected::NoLeak, false) => "no leak",
        (Expected::NoLeak, true) => "LEAK",
        (Expected::Leak, true) => "control caught (expected)",
        (Expected::Leak, false) => "CONTROL NOT CAUGHT: the trial shows nothing",
    };
    println!(
        "{name} | {:.2} | {:.2} | {verdict}",
        statistics.all, statistics.cropped
    );
    leaks == (expected == Expected::Leak)
}

/// How many times the trial raises an alarm on an operation.
pub(crate) fn count_alarms<const LENGTH: usize, Secret>(
    passes: usize,
    randomness: &mut Randomness,
    secrets: &Secrets<LENGTH, impl Fn([u8; LENGTH]) -> Secret>,
    mut operation: impl FnMut(&Secret),
) -> usize {
    (0..passes)
        .filter(|_| measure(secrets, randomness, &mut operation).are_alarming())
        .count()
}

mod tests {
    use super::{
        Measurement, PLACE_COUNT, Randomness, Round, Secrets, cropped, statistics_of, time_round,
        welch_t,
    };

    const SEED: u64 = 0x2026_1225_0031_0031;
    const ROUNDS: usize = 400;
    /// What a slow place adds to the time, which spreads over 16 ns by itself.
    const SLOW_PLACE_NS: f64 = 4.0;
    const TIME_SPREAD_NS: usize = 16;

    fn measurements(fixed: &[f64], random: &[f64]) -> Vec<Measurement> {
        let of_class = |times: &[f64], is_fixed| -> Vec<Measurement> {
            times
                .iter()
                .map(|&nanoseconds| Measurement {
                    is_fixed,
                    nanoseconds,
                })
                .collect()
        };
        [of_class(fixed, true), of_class(random, false)].concat()
    }

    /// Means 2 and 5, variances 1 and 1, three measurements each: -3 over the root of 2/3.
    #[test]
    fn passing_the_statistic_is_the_one_of_welch() {
        let statistic = welch_t(&measurements(&[1.0, 2.0, 3.0], &[4.0, 5.0, 6.0]));
        assert!((statistic + 3.0 / (2.0_f64 / 3.0).sqrt()).abs() < 1e-12);
    }

    #[test]
    fn breaking_two_classes_that_differ_are_above_the_threshold() {
        let (fast, slow) = ([10.0, 11.0].repeat(50), [12.0, 13.0].repeat(50));
        assert!(welch_t(&measurements(&fast, &slow)).abs() > super::LEAK_THRESHOLD_T);
    }

    #[test]
    fn neutral_the_same_times_give_zero() {
        assert!(welch_t(&measurements(&[7.0, 7.0], &[7.0, 7.0])).abs() < f64::EPSILON);
    }

    #[test]
    fn inverse_exchanging_the_classes_changes_the_sign_alone() {
        let (left, right) = ([1.0, 2.0, 4.0], [3.0, 5.0, 9.0]);
        let sum = welch_t(&measurements(&left, &right)) + welch_t(&measurements(&right, &left));
        assert!(sum.abs() < 1e-12);
    }

    /// When the places receive their secrets.
    #[derive(Clone, Copy)]
    enum Drawing {
        EachRound,
        Once,
    }

    /// Times made up here, that follow the place and never the class.
    fn times_with_slow_places(drawing: Drawing) -> Vec<Measurement> {
        let mut randomness = Randomness::new(SEED);
        let is_slow: Vec<bool> = (0..PLACE_COUNT)
            .map(|_| randomness.word() & 1 == 0)
            .collect();
        let secrets = Secrets::draw(&mut randomness, |bytes: [u8; 8]| bytes);
        let mut round = secrets.draw_round(&mut randomness);
        let mut measurements = Vec::new();
        for _ in 0..ROUNDS {
            if matches!(drawing, Drawing::EachRound) {
                round = secrets.draw_round(&mut randomness);
            }
            for (&is_slow_place, &is_fixed) in is_slow.iter().zip(&round.is_fixed) {
                let noise = u32::try_from(randomness.below(TIME_SPREAD_NS)).unwrap();
                let delay = if is_slow_place { SLOW_PLACE_NS } else { 0.0 };
                measurements.push(Measurement {
                    is_fixed,
                    nanoseconds: 100.0 + f64::from(noise) + delay,
                });
            }
        }
        measurements
    }

    #[test]
    fn passing_a_round_times_each_place_once() {
        let round = Round {
            is_fixed: vec![true, false, true],
            secrets: vec![1, 2, 3],
        };
        let mut timed = Vec::new();
        let measurements = time_round(&round, PLACE_COUNT, &mut |&secret| timed.push(secret));
        assert_eq!(timed, [1, 2, 3]);
        let classes: Vec<bool> = measurements
            .iter()
            .map(|measurement| measurement.is_fixed)
            .collect();
        assert_eq!(classes, round.is_fixed);
    }

    /// Why each round draws anew: with one draw for all the rounds, the classes do not share the slow places evenly.
    #[test]
    fn breaking_slow_places_raise_the_alarm_when_their_class_never_changes() {
        let measurements = times_with_slow_places(Drawing::Once);
        assert!(statistics_of(&measurements).are_alarming());
    }

    #[test]
    fn neutral_slow_places_raise_no_alarm() {
        let measurements = times_with_slow_places(Drawing::EachRound);
        assert!(!statistics_of(&measurements).are_alarming());
    }

    /// From the place to its class: the secret there is of the class that the round says.
    #[test]
    fn inverse_each_place_holds_a_secret_of_its_class() {
        let mut randomness = Randomness::new(SEED);
        let secrets = Secrets::draw(&mut randomness, |bytes: [u8; 8]| bytes);
        let round = secrets.draw_round(&mut randomness);
        assert_eq!(round.secrets.len(), PLACE_COUNT);
        for (secret, &is_fixed) in round.secrets.iter().zip(&round.is_fixed) {
            assert_eq!(*secret == secrets.fixed[0], is_fixed);
            assert_eq!(secrets.random.contains(secret), !is_fixed);
        }
    }

    #[test]
    fn derived_each_place_holds_both_classes_about_as_often() {
        let mut randomness = Randomness::new(SEED);
        let secrets = Secrets::draw(&mut randomness, |bytes: [u8; 8]| bytes);
        let mut fixed_rounds = [0; PLACE_COUNT];
        for _ in 0..ROUNDS {
            let round = secrets.draw_round(&mut randomness);
            for (count, is_fixed) in fixed_rounds.iter_mut().zip(round.is_fixed) {
                *count += usize::from(is_fixed);
            }
        }
        for count in fixed_rounds {
            assert!((ROUNDS * 2 / 5..ROUNDS * 3 / 5).contains(&count), "{count}");
        }
    }

    #[test]
    fn derived_the_slowest_tenth_is_left_out() {
        let mut randomness = Randomness::new(1);
        let times: Vec<f64> = (0..1000)
            .map(|_| f64::from(randomness.bytes::<1>()[0]))
            .collect();
        let kept = cropped(&measurements(&times, &[1000.0; 100]));
        assert!(
            kept.iter()
                .all(|measurement| measurement.nanoseconds < 1000.0)
        );
        assert!(kept.len() >= 990);
    }
}
