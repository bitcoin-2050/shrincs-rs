// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! What the crate promises about itself: no dependency, the MIT license, `unsafe` code in three files
//! only, behind off-by-default features, the vectors of the reference pinned, and a README that gives the figures of
//! the code.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

use std::path::{Path, PathBuf};
use std::process::Command;

const SOURCE_HEADER: &str = "// Copyright 2026 Mounir R'Quiba\n// SPDX-License-Identifier: MIT\n";
const SOURCE_DIRECTORIES: [&str; 6] = [
    "src",
    "tests",
    "examples",
    "benches",
    "fuzz/fuzz_targets",
    "wiping-test",
];

fn crate_file(relative_path: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative_path);
    std::fs::read_to_string(path).unwrap()
}

/// The lines of a manifest section, comments and blank lines left out.
fn section_entries(manifest: &str, section: &str) -> Vec<String> {
    let mut entries = Vec::new();
    let mut is_inside = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            is_inside = line == section;
            continue;
        }
        if is_inside && !line.is_empty() && !line.starts_with('#') {
            entries.push(line.to_owned());
        }
    }
    entries
}

#[test]
fn derived_library_has_no_dependency() {
    let manifest = crate_file("Cargo.toml");
    assert_eq!(
        section_entries(&manifest, "[dependencies]"),
        Vec::<String>::new()
    );
}

fn rust_files_under(directory: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() && !path.ends_with("target") {
            files.extend(rust_files_under(&path));
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
    files
}

#[test]
fn derived_every_source_file_names_its_author_and_its_license() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for directory in SOURCE_DIRECTORIES {
        let files = rust_files_under(&root.join(directory));
        assert_ne!(files.len(), 0, "{directory}");
        for path in files {
            let source = std::fs::read_to_string(&path).unwrap();
            assert!(source.starts_with(SOURCE_HEADER), "{}", path.display());
        }
    }
}

#[test]
fn derived_crate_is_mit_with_its_license_file() {
    let manifest = crate_file("Cargo.toml");
    assert!(
        manifest
            .lines()
            .any(|line| line.trim() == "license = \"MIT\"")
    );
    let license = crate_file("LICENSE");
    assert!(license.starts_with("MIT License"));
    assert!(license.contains("Copyright (C) 2026 Mounir R'Quiba"));
}

/// The registry sorts crates by what their manifest says: this one needs the standard library.
#[test]
fn derived_the_manifest_claims_no_std_only_if_the_library_does() {
    let is_claimed = crate_file("Cargo.toml").contains("no-std");
    let is_true = crate_file("src/lib.rs").contains("#![no_std]");
    assert_eq!(is_claimed, is_true);
}

/// The features on instructions are off by default (no `default` feature turns them on), and without
/// them the crate forbids `unsafe` code.
#[test]
fn neutral_default_build_holds_no_unsafe_module() {
    let manifest = crate_file("Cargo.toml");
    let features = section_entries(&manifest, "[features]");
    assert!(
        features.iter().all(|entry| !entry.starts_with("default")),
        "{features:?}"
    );
    let library = crate_file("src/lib.rs");
    for (module, feature) in [
        ("mod sha256_arm_lanes;", "feature = \"arm-sha2\""),
        ("mod sha256_x86_lanes;", "feature = \"x86-sha-ni\""),
    ] {
        let (before_module, _) = library.split_once(module).unwrap();
        let gate_start = before_module.rfind("#[cfg(").unwrap();
        let gate = &before_module[gate_start..];
        assert!(gate.contains(feature), "{gate}");
    }
    let forbids_unsafe_code = "#![cfg_attr(\n    not(any(feature = \"arm-sha2\", feature = \"x86-sha-ni\")),\n    forbid(unsafe_code)\n)]";
    assert!(library.contains(forbids_unsafe_code));
}

/// Whether a line opens unsafe code: a block, a function, an implementation, a trait or an extern
/// block. The name of the lint, `unsafe_code`, is not unsafe code, nor is a text that starts with one of these.
fn is_unsafe_code(line: &str) -> bool {
    [
        "unsafe {",
        "unsafe fn",
        "unsafe impl",
        "unsafe trait",
        "unsafe extern",
    ]
    .iter()
    .any(|keyword_use| line.contains(keyword_use) && !line.contains(&format!("\"{keyword_use}")))
}

/// The modules that reach the instructions of a processor, and the calls into them that each makes.
const MODULES_ON_INSTRUCTIONS: [(&str, usize); 3] = [
    ("sha256_arm_lanes.rs", 2),
    ("sha256_x86_lanes.rs", 2),
    ("avx2_lanes.rs", 1),
];

/// Only the modules on instructions hold unsafe code, as many calls as said above; no other source file does,
/// outside comments.
#[test]
fn breaking_unsafe_code_outside_the_modules_on_instructions_is_absent() {
    let source_directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    for entry in std::fs::read_dir(&source_directory).unwrap() {
        let path = entry.unwrap().path();
        let file_name = path.file_name().unwrap().to_str().unwrap().to_owned();
        let source = std::fs::read_to_string(&path).unwrap();
        let code_lines = source
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"));
        let unsafe_lines = code_lines.filter(|line| is_unsafe_code(line)).count();
        let expected_lines = MODULES_ON_INSTRUCTIONS
            .iter()
            .find(|(module, _)| *module == file_name)
            .map_or(0, |(_, calls)| *calls);
        assert_eq!(unsafe_lines, expected_lines, "{file_name}");
    }
}

/// The tests, the examples, the measures and the fuzz targets hold none. Only the search for what is left of a secret, a
/// program apart, reads memory as it is.
#[test]
fn breaking_unsafe_code_in_a_test_or_an_example_is_absent() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for directory in ["tests", "examples", "benches", "fuzz/fuzz_targets"] {
        for path in rust_files_under(&root.join(directory)) {
            let source = std::fs::read_to_string(&path).unwrap();
            let mut code_lines = source
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"));
            assert!(!code_lines.any(is_unsafe_code), "{}", path.display());
        }
    }
}

/// The text of the BIP that the crate follows is named by its commit, the same everywhere, and the
/// reference that made the vectors by its SHA-256.
#[test]
fn derived_the_reference_is_pinned_in_the_notes_of_the_vectors() {
    let notes = crate_file("tests/data/README.md");
    assert!(notes.contains("ce6c9188bf1dd2fd936decb1246c77a4548afecea51758f30126c6ed7596bead"));
    for file in [
        "tests/data/README.md",
        "README.md",
        "CHANGELOG.md",
        "src/lib.rs",
        "src/params.rs",
    ] {
        assert!(crate_file(file).contains("dfc4508"), "{file}");
    }
}

/// The README compares this crate with the version of the other one that the benchmarks build, and no other.
#[test]
fn derived_the_readme_compares_with_the_version_of_the_benchmarks() {
    let manifest = crate_file("Cargo.toml");
    let (_, after_the_name) = manifest.split_once("\nshrincs = \"=").unwrap();
    let (measured_version, _) = after_the_name.split_once('"').unwrap();

    let readme = crate_file("README.md");
    let compared_versions: Vec<&str> = readme
        .split("`shrincs` ")
        .skip(1)
        .filter(|text| text.starts_with(|first: char| first.is_ascii_digit()))
        .map(|text| text.split([',', ' ', '\n']).next().unwrap())
        .collect();
    assert_ne!(compared_versions, Vec::<&str>::new());
    for version in compared_versions {
        assert_eq!(version, measured_version);
    }
}

/// A line that promises a figure for later is refused.
#[test]
fn neutral_the_readme_promises_no_figure_for_later() {
    let readme = crate_file("README.md");
    for placeholder in ["to be measured", "TODO", "TBD"] {
        assert!(!readme.contains(placeholder), "{placeholder}");
    }
}

/// The text of the README on one line: a sentence goes on from one line to the next.
fn readme_on_one_line() -> String {
    let readme = crate_file("README.md");
    readme.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The name of the Python of this machine. On Windows, `python3` can open a shop and run nothing: the first name that
/// answers is taken.
fn python_that_runs() -> Option<&'static str> {
    ["python3", "python"].into_iter().find(|name| {
        let answer = Command::new(name).args(["-c", ""]).output();
        answer.is_ok_and(|output| output.status.success())
    })
}

/// How many faults `tests/plant_faults.py` plants, by its own count.
#[test]
fn derived_the_readme_counts_the_faults_that_are_planted() {
    let Some(python) = python_that_runs() else {
        println!("no Python here: the faults are not counted");
        return;
    };
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let output = Command::new(python)
        .arg("-I")
        .arg(root.join("tests/plant_faults.py"))
        .arg("--texts")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let counts = String::from_utf8(output.stdout).unwrap();
    let number_after = |label: &str| {
        let (_, after) = counts.split_once(label).unwrap();
        after
            .split(|character: char| !character.is_ascii_digit())
            .next()
            .unwrap()
    };
    let total = number_after("");
    let in_the_code = number_after("in the code: ");
    let on_arm = number_after("on ARM: ");
    let on_x86 = number_after("on x86-64: ");
    let on_avx2 = number_after("on AVX2: ");
    let readme = readme_on_one_line();
    for sentence in [
        format!("finds the text it changes passed {total} faults"),
        format!("and {in_the_code} faults planted in the code one at a time"),
        format!("{on_arm} faults in the ARM engine, {on_x86} in the one on the SHA instructions"),
        format!("and {on_avx2} in the one on AVX2"),
    ] {
        assert!(
            readme.contains(&sentence),
            "README.md does not say \"{sentence}\""
        );
    }
}

/// What the README asks for a thread that signs is more than what the crate writes over.
#[test]
fn derived_the_readme_asks_for_more_stack_than_is_written_over() {
    let source = crate_file("src/secret.rs");
    let (_, after) = source.split_once("STACK_SCRUB_BYTES: usize = ").unwrap();
    let written_kib: u32 = after.split_once(" * 1024;").unwrap().0.parse().unwrap();
    let readme = readme_on_one_line();
    let sentence =
        format!("the stack its work used, {written_kib} KiB: a thread that signs needs ");
    let (_, after_the_sentence) = readme.split_once(&sentence).unwrap();
    let asked_kib: u32 = after_the_sentence
        .split_once(" KiB")
        .unwrap()
        .0
        .parse()
        .unwrap();
    assert!(asked_kib >= written_kib + 16, "{asked_kib}");
    let given_by_the_test = format!("STACK_BYTES: usize = {asked_kib} * 1024;");
    assert!(crate_file("tests/signer.rs").contains(&given_by_the_test));
}

/// Each `unsafe` block says why the build makes it sound.
#[test]
fn derived_every_unsafe_block_says_why_it_is_sound() {
    for (module, calls) in MODULES_ON_INSTRUCTIONS {
        let source = crate_file(&format!("src/{module}"));
        let lines: Vec<&str> = source.lines().collect();
        let mut unsafe_blocks = 0;
        for (position, line) in lines.iter().enumerate() {
            if !line.contains("unsafe {") {
                continue;
            }
            unsafe_blocks += 1;
            let comment_above = lines[..position]
                .iter()
                .rev()
                .take_while(|earlier| earlier.trim_start().starts_with("//"))
                .any(|earlier| earlier.contains("SAFETY:"));
            assert!(
                comment_above,
                "{module}, line {}: an unsafe block without its SAFETY comment",
                position + 1
            );
        }
        assert_eq!(unsafe_blocks, calls, "{module}");
    }
}

/// The files of the engine on AVX2: the one that enters it, then those behind the entry.
const AVX2_ENTRY: &str = "src/avx2_lanes.rs";
const BEHIND_THE_AVX2_ENTRY: [&str; 3] = [
    "src/avx2_hashes.rs",
    "src/avx2_tweakable.rs",
    "src/avx2_vectors.rs",
];

/// One call, whose reason stands right above it, in a file that asks the processor for what the function behind needs.
#[test]
fn derived_avx2_is_entered_by_one_call_after_asking_the_processor() {
    let source = crate_file(AVX2_ENTRY);
    let lines: Vec<&str> = source.lines().collect();
    let calls: Vec<usize> = (0..lines.len())
        .filter(|place| is_unsafe_code(lines[*place]))
        .collect();
    let [call] = calls.as_slice() else {
        panic!("one unsafe call, not {}", calls.len());
    };
    assert!(lines[call - 1].trim_start().starts_with("// SAFETY:"));
    assert!(source.contains("is_x86_feature_detected!(\"avx2\").then_some"));
    let entered = crate_file("src/avx2_tweakable.rs");
    assert!(entered.contains("    clear_registers();\n    compressions\n}"));
    assert!(entered.contains(
        "#[target_feature(enable = \"avx2\")]\npub(crate) fn run(start_state: &Sha256State, work: Work<'_>) -> usize {"
    ));
}

/// Behind the entry, safe code alone, that asks for no other instruction than those that were detected.
#[test]
fn breaking_no_pointer_nor_assembly_is_behind_the_avx2_entry() {
    for file in BEHIND_THE_AVX2_ENTRY {
        let source = crate_file(file);
        let code_lines = source
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"));
        for line in code_lines {
            for refused in [
                "unsafe",
                "asm!",
                "*const",
                "*mut",
                "transmute",
                "unchecked",
                "_load",
                "_store",
                "gather",
            ] {
                let is_an_own_name = refused.starts_with('_') && !line.contains("_mm");
                assert!(is_an_own_name || !line.contains(refused), "{file}: {line}");
            }
            if line.contains("target_feature") {
                assert!(line.contains("(enable = \"avx2\")"), "{file}: {line}");
            }
        }
    }
}

/// The feature is off by default like the others, and brings `x86-sha-ni` with it: without it, the crate forbids
/// `unsafe` code.
#[test]
fn neutral_the_avx2_feature_changes_nothing_until_it_is_asked_for() {
    let features = section_entries(&crate_file("Cargo.toml"), "[features]");
    assert!(features.contains(&"x86-avx2 = [\"x86-sha-ni\"]".to_owned()));
    let library = crate_file("src/lib.rs");
    for file in BEHIND_THE_AVX2_ENTRY.into_iter().chain([AVX2_ENTRY]) {
        let module = file.trim_start_matches("src/").trim_end_matches(".rs");
        let gated =
            format!("#[cfg(all(feature = \"x86-avx2\", target_arch = \"x86_64\"))]\nmod {module};");
        assert!(library.contains(&gated), "{module}");
    }
}
