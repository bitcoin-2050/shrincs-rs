# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""The checks of this crate, in the order they run. ../reproduce.sh calls this program."""

import dataclasses
import os
import pathlib
import platform
import sys

import run_checks
from run_checks import Check, Command

CRATE = pathlib.Path(__file__).resolve().parent.parent
OLDEST_RUST = os.environ.get("OLDEST_RUST", "1.89.0")
NIGHTLY_RUST = os.environ.get("NIGHTLY_RUST", "nightly")
JOBS = str(min(4, os.cpu_count() or 1))

WITHOUT_WIPING = "--cfg bitcoin2050_shrincs_control_without_wiping"
OPTIMISATION_LEVELS = ("0", "1", "2", "3", "s", "z")

PASSED_TESTS = r"^test .* \.\.\. ok$"
FUZZED_INPUTS = r"^stat::number_of_executed_units: (\d+)"
PASSED_UNIT_TESTS = r" \.\.\. ok$"

# What the long comparisons draw. The same words give the same cases.
QUICK_CASES, ALL_CASES, SEED = "300", "5000", "reproduce"
QUICK_ROUNDS, ALL_ROUNDS = "20", "600"
FUZZING_SECONDS = 180

# Some tests start their own program again, which QEMU does not follow: by this variable, they learn which emulator to
# start it with.
EMULATOR_OF_THE_TESTS = "BITCOIN2050_SHRINCS_EMULATOR"


@dataclasses.dataclass(frozen=True)
class Processor:
    """A processor with instructions for SHA-256. The crate asks it at run time whether it has them."""

    # The names of its engine, in the crate and in the answers of the differential oracle.
    engine: str
    oracle_engine: str
    title: str
    # How the names of the faults planted in its engine begin (tests/plant_faults.py).
    faults: str
    # The words by which Linux says that the instructions are there.
    instructions: frozenset
    # The processor that QEMU imitates.
    model: str = "max"
    # What QEMU calls a processor of this kind without the instructions, if it knows one.
    model_without: str = ""


# For each machine, the engine that the crate prefers comes first.
PROCESSORS = {
    "aarch64": (Processor("arm-sha2-lanes", "arm", "64-bit ARM", "ARM: ", frozenset({"sha2"})),),
    "x86_64": (
        Processor("x86-sha-ni-lanes", "x86", "x86-64", "x86-64: ", frozenset({"sha_ni", "sse4_1"}),
                  model_without="Nehalem"),
        Processor("x86-avx2-lanes", "avx2", "x86-64 without SHA instructions", "AVX2: ", frozenset({"avx2"}),
                  model="Haswell"),
    ),
}
PORTABLE_ENGINE = "portable"
# The build that never uses the instructions, even on a processor that has them.
PORTABLE_BUILD = "--cfg bitcoin2050_shrincs_portable"
# The variable by which a test learns which engine it must find.
EXPECTED_ENGINE = "SHRINCS_TEST_EXPECTED_ENGINE"


def native_instructions():
    """This processor, by the first of its engines whose instructions Linux says are there. Elsewhere, cargo decides by
    itself."""
    description = pathlib.Path("/proc/cpuinfo")
    if not description.exists():
        return None
    words = set(description.read_text(encoding="utf-8").split())
    return next((processor for processor in PROCESSORS.get(platform.machine(), ())
                 if processor.instructions <= words), None)


def engine_of_this_processor():
    """The engine that the crate must choose here, by what Linux says of the processor."""
    native = native_instructions()
    return native.engine if native is not None else PORTABLE_ENGINE


class Lists:
    """Makes the checks, given where the programs are built, the reference of the BIP and the C library."""

    def __init__(self, options):
        self.quick = options.quick
        self.work = options.work.resolve()
        self.reference = options.reference.resolve()
        self.known_compilers = options.known_compilers
        self.c_library = pathlib.Path(options.c_library).resolve() if options.c_library else None
        self.native = native_instructions()

    def command(self, *arguments, folder=CRATE, **environment):
        return Command(arguments, folder, environment)

    def cargo(self, target, *arguments, folder=CRATE, toolchain="", flags="", **environment):
        """Runs cargo, what it builds going to a folder of its own."""
        chosen_toolchain = (f"+{toolchain}",) if toolchain else ()
        return self.command("cargo", *chosen_toolchain, *arguments, folder=folder, RUSTFLAGS=flags,
                            CARGO_TARGET_DIR=str(self.work / target), CARGO_BUILD_JOBS=JOBS, **environment)

    def expected_engine(self):
        """The engine that Linux makes us expect. Elsewhere, nothing says it apart from the crate."""
        if platform.system() != "Linux":
            return {}
        return {EXPECTED_ENGINE: engine_of_this_processor()}

    def suites(self):
        title = f"tests, on the instructions of {self.native.title}" if self.native else "tests, optimised"
        return [
            Check(title, (self.cargo("plain", "test", "--release", **self.expected_engine()),), PASSED_TESTS, "tests",
                  is_quick=True),
            Check("tests, the portable engine alone",
                  (self.cargo("portable", "test", "--release", flags=PORTABLE_BUILD,
                              **{EXPECTED_ENGINE: PORTABLE_ENGINE}),), PASSED_TESTS, "tests", is_quick=True),
            Check("tests, on several threads",
                  (self.cargo("parallel", "test", "--release", "--features", "parallel", **self.expected_engine()),),
                  PASSED_TESTS, "tests", is_quick=True),
            Check("tests, debug", (self.cargo("plain", "test"),), PASSED_TESTS, "tests"),
            Check(f"tests, Rust {OLDEST_RUST}, the oldest announced",
                  (self.cargo("oldest", "test", "--release", toolchain=OLDEST_RUST),), PASSED_TESTS, "tests"),
            Check("tests, built for this processor alone",
                  (self.cargo("native", "test", "--release", flags="-C target-cpu=native"),), PASSED_TESTS, "tests"),
        ]

    def other_processors(self):
        """The engines this processor cannot run, compiled for the one that can and run by QEMU, which imitates it."""
        if platform.system() != "Linux":
            return []
        checks = []
        for machine, processors in PROCESSORS.items():
            for processor in processors:
                if processor != self.native:
                    checks += self.imitated_processor(machine, processor)
        return checks

    def imitated_processor(self, machine, processor):
        target, linker, emulator = f"{machine}-unknown-linux-gnu", f"{machine}-linux-gnu-gcc", f"qemu-{machine}"
        libraries = f"-L /usr/{machine}-linux-gnu"
        runner = f"{emulator} -cpu {processor.model} {libraries}"
        faults = self.work / f"faults-{processor.oracle_engine}"
        variable = f"CARGO_TARGET_{target.upper().replace('-', '_')}"
        settings = {f"{variable}_RUNNER": runner, EMULATOR_OF_THE_TESTS: runner, f"{variable}_LINKER": linker,
                    "CARGO_BUILD_TARGET": target}
        folder = f"qemu-{processor.oracle_engine}"
        oracle = self.work / folder / target / "release/examples/differential_oracle"
        needed = (linker, emulator)
        stack_search = Check(f"secrets left on the stack or in a register, {processor.title}, run by QEMU",
                             tuple(self.stack_searches(folder, **settings)), PASSED_TESTS, "tests",
                             needed_programs=needed)
        checks = [
            Check(f"the engine of {processor.title}, run by QEMU",
                  (self.cargo(folder, "test", "--release", "--tests", **settings,
                              **{EXPECTED_ENGINE: processor.engine}),),
                  PASSED_TESTS, "tests", is_quick=True, needed_programs=needed),
            Check(f"every kind and size, by the engine of {processor.title}, run by QEMU",
                  (self.cargo(folder, "build", "--release", "--example", "differential_oracle", **settings),
                   self.script("sign_every_size.py", f"{runner} {oracle}", self.reference)),
                  rf"^(\d+) signatures of .*\(portable, {processor.oracle_engine}\)", "signatures",
                  needed_programs=needed),
            # With QEMU inside an emulated processor, this search takes hours. Without DOCKER_DEFAULT_PLATFORM, the
            # processor is a real one, and it takes less than one.
            *([] if run_checks.is_emulated() else [stack_search]),
            Check(f"faults planted in the engine of {processor.title}, run by QEMU",
                  (self.command("rm", "-rf", faults),
                   self.command(sys.executable, "-I", CRATE / "tests/plant_faults.py", faults, processor.faults,
                                **settings)),
                  r"^\d+ faults planted, (\d+) caught", "faults", needed_programs=needed),
        ]
        if processor.model_without:
            runner_without = f"{emulator} -cpu {processor.model_without} {libraries}"
            without = {**settings, f"{variable}_RUNNER": runner_without, EMULATOR_OF_THE_TESTS: runner_without,
                       EXPECTED_ENGINE: PORTABLE_ENGINE}
            checks.insert(1, Check(
                f"the same build on an {processor.title} processor without the instructions, run by QEMU",
                (self.cargo(folder, "test", "--release", "--tests", **without),),
                PASSED_TESTS, "tests", is_quick=True, needed_programs=needed))
        return checks

    def lints(self):
        """Clippy on the library alone, with and without its feature, then on everything; the format; the pages."""
        # Each version of Rust has warnings of its own, and applies in its own way the rules that Cargo.toml forbids to
        # break: one that we have never seen must not stop anybody.
        level = ("-D", "warnings") if self.known_compilers else ("--cap-lints", "warn")
        strict, strict_pages = ("--", *level), " ".join(level)
        title = "each set of features, without a warning" if self.known_compilers else "each set of features"
        return Check(title, (
            self.cargo("plain", "clippy", "--lib", *strict),
            self.cargo("plain", "clippy", "--lib", "--features", "arm-sha2", *strict),
            self.cargo("plain", "clippy", "--lib", "--features", "x86-sha-ni", *strict),
            self.cargo("plain", "clippy", "--lib", "--features", "x86-avx2", *strict),
            self.cargo("plain", "clippy", "--all-targets", "--all-features", *strict),
            self.cargo("portable", "clippy", "--all-targets", "--all-features", *strict, flags=PORTABLE_BUILD),
            self.cargo("plain", "fmt", "--check"),
            self.cargo("plain", "doc", "--no-deps", "--all-features", RUSTDOCFLAGS=strict_pages),
            self.command("echo", "6 builds"),
        ), r"^(\d+) builds", "builds", is_quick=True)

    def stack_searches(self, folder, **settings):
        """At each level, what the crate leaves on the stack, the threads that it opens included, then the same search
        when nothing is erased."""
        return [self.cargo(f"{folder}-{name}-{level}", "test", "--features", "parallel", folder=CRATE / "wiping-test",
                           flags=flags,
                           CARGO_PROFILE_DEV_OPT_LEVEL=level, **settings)
                for level in OPTIMISATION_LEVELS for name, flags in (("wiped", ""), ("not-wiped", WITHOUT_WIPING))]

    def stack_depth(self):
        """Without optimisation the stack is the deepest: the crate, built to erase nothing, shows how deep it goes."""
        return Check("the stack that each work takes, less than what is erased",
                     (self.cargo("stack-not-wiped-0", "test", "without_wiping", folder=CRATE / "wiping-test",
                                 flags=WITHOUT_WIPING, CARGO_PROFILE_DEV_OPT_LEVEL="0"),), PASSED_TESTS, "tests",
                     is_quick=True)

    def stack_search(self):
        return Check("secrets left on the stack or in a register, six levels", tuple(self.stack_searches("stack")),
                     PASSED_TESTS, "tests")

    def examples(self):
        folder = self.work / "signer"
        signer = self.cargo("plain", "run", "--release", "--example", "stateful_signer", "--", folder, "a message")
        return Check("the examples", (
            self.cargo("plain", "run", "--release", "--example", "sign_and_verify"),
            self.command("rm", "-rf", folder), self.command("mkdir", "-p", folder), signer, signer, signer,
        ), r"^leaf \d+", "leaves", is_quick=True)

    def oracle_build(self):
        return self.cargo("plain", "build", "--release", "--example", "differential_oracle")

    def script(self, name, *arguments):
        return self.command(sys.executable, "-I", CRATE / "tests/differential" / name, *arguments)

    def comparisons(self):
        oracle = self.work / "plain/release/examples/differential_oracle"
        cases = QUICK_CASES if self.quick else ALL_CASES
        checks = [
            Check("a signature of every kind and size, judged by the BIP's reference",
                  (self.oracle_build(), self.script("sign_every_size.py", oracle, self.reference)),
                  r"^(\d+) signatures of", "signatures", is_quick=True),
            Check("drawn cases, valid and damaged, against the BIP's reference",
                  (self.oracle_build(), self.script("compare_with_reference.py", oracle, self.reference, cases, SEED)),
                  r"^(\d+) cases, 0 disagreements", "cases", is_quick=True),
            Check("the test vectors, made again by the BIP's reference",
                  (self.script("check_vectors.py", self.reference),), r"^(\d+) .*, 0 differences$", "vectors"),
        ]
        if self.c_library:
            checks.append(self.comparison_with_c(oracle))
        return checks

    def comparison_with_c(self, oracle):
        folder = self.work / "c-library"
        rounds = QUICK_ROUNDS if self.quick else ALL_ROUNDS
        return Check("Rust against C, answer for answer", (
            self.oracle_build(),
            self.command("cmake", "-S", self.c_library, "-B", folder, "-DBITCOIN2050_SHRINCS_BUILD_DIFFERENTIAL=ON",
                         "-DBITCOIN2050_SHRINCS_BUILD_TESTS=OFF"),
            self.command("cmake", "--build", folder, "--parallel", JOBS),
            self.script("compare_programs.py", folder / "tests/differential/shrincs_oracle", oracle, rounds, SEED),
        ), r"^(\d+) answers, .* no difference$", "answers", is_quick=True)

    def planted_faults(self):
        folder = self.work / "faults"
        return Check("faults planted in the code, each caught by a test",
                     (self.command("rm", "-rf", folder),
                      self.command(sys.executable, "-I", CRATE / "tests/plant_faults.py", folder)),
                     r"^\d+ faults planted, (\d+) caught", "faults")

    def fuzzing(self, title, target):
        corpus = self.work / "corpus"
        return Check(title, (
            self.command(sys.executable, "-I", CRATE / "fuzz/make_seeds.py", corpus),
            self.cargo("fuzz", "fuzz", "run", target, corpus / target, "--", f"-max_total_time={FUZZING_SECONDS}",
                       "-print_final_stats=1", f"-artifact_prefix={self.work}/", toolchain=NIGHTLY_RUST),
        ), FUZZED_INPUTS, "inputs", needed_programs=("cargo-fuzz",))

    def measures(self):
        """An alarm of the trial is a failure, but on an emulated processor, whose times mean nothing."""
        return [
            Check("does the time of the signer follow its secret?",
                  (self.cargo("plain", "test", "--release", "--lib", "constant_time", "--", "--ignored",
                              "--nocapture"),),
                  r"dudect, (\d+) measurements", "measures", is_measure=run_checks.is_emulated(), shown_pattern=r" \| "),
            Check("speeds", (self.cargo("plain", "bench", "--all-features"),),
                  r"[0-9.]+ [mµn]s +│ +\d+ ", "lines", is_measure=True, shown_pattern="│"),
        ]

    def all(self):
        return [
            *self.suites(),
            self.lints(),
            self.examples(),
            self.stack_depth(),
            self.stack_search(),
            *self.other_processors(),
            *self.comparisons(),
            Check("the tests of this command itself",
                  (self.command(sys.executable, "-B", "-m", "unittest", "discover", "-v", "-s",
                                CRATE / "reproduce"),),
                  PASSED_UNIT_TESTS, "tests", is_quick=True),
            Check("each fault to plant finds the text it changes",
                  (self.command(sys.executable, "-I", CRATE / "tests/plant_faults.py", "--texts"),),
                  r"^(\d+) faults find", "faults", is_quick=True),
            self.planted_faults(),
            self.fuzzing("fuzzing the verifier", "verify_engines"),
            self.fuzzing("fuzzing the keys", "decode_keys"),
            self.fuzzing("fuzzing the state record", "state_record"),
            *self.measures(),
        ]


def main():
    parser = run_checks.option_parser(__doc__)
    parser.add_argument("--reference", type=pathlib.Path, required=True, help="the folder reproduce/fetch.sh filled")
    parser.add_argument("--c-library", default="", help="the folder of the C library, or nothing")
    parser.add_argument("--known-compilers", action="store_true", help="those of the image: a warning is an error")
    options = parser.parse_args()
    versions = (("rustc", "--version"), ("rustc", f"+{OLDEST_RUST}", "--version"),
                ("rustc", f"+{NIGHTLY_RUST}", "--version"), (sys.executable, "--version"))
    return run_checks.main(Lists(options).all(), options, versions)


if __name__ == "__main__":
    sys.exit(main())
