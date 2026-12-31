# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""The tests of what checks.py chooses to run: python3 -B -m unittest discover -s reproduce

The name of a test starts with what it proves: passing, breaking, neutral, inverse, derived.
"""

import os
import pathlib
import types
import unittest
import unittest.mock

import checks
import run_checks

X86_64, ARM = "x86_64", "aarch64"
DOCKER_ON_X86_64, DOCKER_ON_ARM, NO_DOCKER = "amd64", "arm64", ""
ARM_SEARCH = "secrets left on the stack or in a register, 64-bit ARM, run by QEMU"
X86_64_SEARCH = "secrets left on the stack or in a register, x86-64, run by QEMU"
AVX2_SEARCH = "secrets left on the stack or in a register, x86-64 without SHA instructions, run by QEMU"
NATIVE_SEARCH = "secrets left on the stack or in a register, six levels"
INSTRUCTIONS = {X86_64: "flags : sha_ni ssse3 sse4_1", ARM: "Features : sha2"}


def chosen_checks(machine, docker, instructions="", arguments=()):
    """The checks that ./reproduce.sh runs with these arguments, on this processor, under a Docker on that one."""
    system = {"DOCKER_ARCHITECTURE": docker}
    with unittest.mock.patch.dict(os.environ, system), \
            unittest.mock.patch("platform.system", return_value="Linux"), \
            unittest.mock.patch("platform.machine", return_value=machine), \
            unittest.mock.patch.object(pathlib.Path, "exists", return_value=True), \
            unittest.mock.patch.object(pathlib.Path, "read_text", return_value=instructions):
        settings = {"work": pathlib.Path("/work"), "reference": pathlib.Path("/reference"), "c_library": None,
                    "known_compilers": True}
        options = types.SimpleNamespace(quick="--quick" in arguments, only="", **settings)
        return run_checks.chosen_checks(checks.Lists(options).all(), options)


def titles(*arguments, **options):
    return [check.title for check in chosen_checks(*arguments, **options)]


class ChosenChecksTests(unittest.TestCase):
    def test_passing_a_real_x86_64_searches_the_arm_engine_without_an_option(self):
        chosen = titles(X86_64, DOCKER_ON_X86_64, INSTRUCTIONS[X86_64])
        self.assertIn(ARM_SEARCH, chosen)
        self.assertIn(NATIVE_SEARCH, chosen)

    def test_breaking_an_emulated_processor_leaves_out_the_search_under_qemu_alone(self):
        real, emulated = titles(X86_64, DOCKER_ON_X86_64), titles(X86_64, DOCKER_ON_ARM)
        self.assertEqual([title for title in real if title not in emulated], [ARM_SEARCH, X86_64_SEARCH, AVX2_SEARCH])
        self.assertEqual([title for title in emulated if title not in real], [])

    def test_neutral_the_short_run_is_the_same_on_a_real_and_on_an_emulated_processor(self):
        real, emulated = (titles(X86_64, docker, arguments=("--quick",)) for docker in (DOCKER_ON_X86_64, DOCKER_ON_ARM))
        self.assertEqual(real, emulated)

    def test_inverse_a_real_arm_searches_the_x86_64_engine(self):
        self.assertIn(X86_64_SEARCH, titles(ARM, DOCKER_ON_ARM, INSTRUCTIONS[ARM]))

    def test_neutral_a_warning_of_an_unknown_version_of_rust_stops_nothing(self):
        for known_compilers, level in ((True, "-D warnings"), (False, "--cap-lints warn")):
            options = types.SimpleNamespace(quick=False, work=pathlib.Path("/work"),
                                            reference=pathlib.Path("/reference"), c_library=None,
                                            known_compilers=known_compilers)
            commands = checks.Lists(options).lints().commands
            tools = [command for command in commands if {"clippy", "doc"} & set(command.arguments)]
            self.assertNotEqual(tools, [])
            for command in tools:
                self.assertIn(level, " ".join([*map(str, command.arguments), *command.environment.values()]))

    def test_derived_only_the_image_says_that_its_compilers_are_known(self):
        folder = checks.CRATE / "reproduce"
        self.assertIn('"--known-compilers"]', (folder / "Dockerfile").read_text(encoding="utf-8"))
        self.assertNotIn("--known-compilers", (checks.CRATE / "reproduce.sh").read_text(encoding="utf-8"))

    def test_derived_each_engine_is_run_with_its_faults_and_against_the_reference(self):
        """On whatever processor: the engine that this one lacks is run by QEMU."""
        for machine, docker in ((X86_64, DOCKER_ON_X86_64), (ARM, DOCKER_ON_ARM)):
            chosen = titles(machine, docker, INSTRUCTIONS[machine])
            for processor in (processor for processors in checks.PROCESSORS.values() for processor in processors):
                if processor.instructions <= set(INSTRUCTIONS[machine].split()):
                    continue
                self.assertIn(f"the engine of {processor.title}, run by QEMU", chosen)
                self.assertIn(f"every kind and size, by the engine of {processor.title}, run by QEMU", chosen)
                self.assertIn(f"faults planted in the engine of {processor.title}, run by QEMU", chosen)

    def test_passing_the_threads_of_the_crate_are_tested_in_the_short_run_too(self):
        self.assertIn("tests, on several threads", titles(X86_64, DOCKER_ON_X86_64, arguments=("--quick",)))

    def test_derived_without_docker_nothing_is_left_out(self):
        self.assertIn(ARM_SEARCH, titles(X86_64, NO_DOCKER, INSTRUCTIONS[X86_64]))

    def test_derived_under_qemu_a_program_that_starts_again_learns_its_emulator(self):
        """On the processor of the image, the system refuses the program of another one."""
        for machine, docker in ((X86_64, DOCKER_ON_X86_64), (ARM, DOCKER_ON_ARM)):
            commands = [command for check in chosen_checks(machine, docker, INSTRUCTIONS[machine])
                        for command in check.commands]
            runners = [(command, value) for command in commands for name, value in command.environment.items()
                       if name.endswith("_RUNNER")]
            self.assertNotEqual(runners, [])
            for command, runner in runners:
                self.assertEqual(command.environment.get(checks.EMULATOR_OF_THE_TESTS), runner)

    def test_neutral_on_this_processor_no_emulator_is_named(self):
        for check in chosen_checks(ARM, DOCKER_ON_ARM, INSTRUCTIONS[ARM]):
            if not check.title.endswith("run by QEMU"):
                for command in check.commands:
                    self.assertNotIn(checks.EMULATOR_OF_THE_TESTS, command.environment)

    def test_inverse_every_test_file_runs_under_qemu(self):
        """None is left out any more, those that start their program again included."""
        suites = [command for check in chosen_checks(ARM, DOCKER_ON_ARM, INSTRUCTIONS[ARM])
                  if check.title.endswith("run by QEMU") for command in check.commands
                  if command.arguments[:3] == ("cargo", "test", "--release")]
        self.assertNotEqual(suites, [])
        for command in suites:
            self.assertEqual(command.arguments[3:], ("--tests",))

    def test_inverse_each_program_of_the_fuzzer_has_its_check(self):
        chosen = titles(X86_64, DOCKER_ON_X86_64)
        targets = list((checks.CRATE / "fuzz/fuzz_targets").glob("*.rs"))
        self.assertEqual(len([title for title in chosen if title.startswith("fuzzing ")]), len(targets))

    def test_derived_the_engine_expected_is_the_one_that_linux_describes(self):
        cases = {(X86_64, "flags : avx2 sha_ni sse4_1"): "x86-sha-ni-lanes", (X86_64, "flags : avx2 sse4_1"): "x86-avx2-lanes",
                 (X86_64, "flags : sse4_1"): "portable", (ARM, "Features : sha2"): "arm-sha2-lanes",
                 (ARM, "Features : avx2"): "portable"}
        for (machine, description), engine in cases.items():
            with unittest.mock.patch("platform.machine", return_value=machine), \
                    unittest.mock.patch.object(pathlib.Path, "exists", return_value=True), \
                    unittest.mock.patch.object(pathlib.Path, "read_text", return_value=description):
                self.assertEqual(checks.engine_of_this_processor(), engine)


if __name__ == "__main__":
    unittest.main()
