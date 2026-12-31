# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""The tests of run_checks.py: python3 -B -m unittest discover -s reproduce

The name of a test starts with what it proves: passing, breaking, neutral, inverse, derived.
"""

import contextlib
import io
import os
import pathlib
import sys
import tempfile
import types
import unittest
import unittest.mock

import run_checks
from run_checks import Check, Command


class RunChecksTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = pathlib.Path(folder.name)

    def python(self, code, **environment):
        return Command((sys.executable, "-c", code), self.folder, environment)

    def check(self, title, *codes, **settings):
        commands = tuple(self.python(code) for code in codes)
        return Check(title, commands, r"^(\d+) tests$", "tests", **settings)

    def run_all(self, *checks):
        """The status, and what was printed."""
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            status = run_checks.run_all(checks, self.folder / "results")
        return status, printed.getvalue()

    def test_passing_numbers_of_every_command_are_added_up(self):
        status, printed = self.run_all(self.check("two builds", "print('38 tests')", "print('4 tests')"))
        self.assertEqual(status, run_checks.STATUS_ALL_PASSED)
        self.assertRegex(printed, r"two builds +passed +42 tests")
        self.assertRegex(printed, r"1 checks in \d+ s: all passed\.")

    def test_passing_what_a_command_needs_reaches_it(self):
        command = self.python("import os; print(os.environ['WANTED'], 'tests')", WANTED="7")
        status, printed = self.run_all(Check("environment", (command,), r"^(\d+) tests$", "tests"))
        self.assertEqual(status, run_checks.STATUS_ALL_PASSED)
        self.assertIn("7 tests", printed)

    def test_passing_a_pattern_without_a_group_counts_its_matches(self):
        command = self.python("print('test one ... ok\\ntest two ... FAILED\\ntest three ... ok')")
        _status, printed = self.run_all(Check("lines", (command,), r"^test .* ok$", "tests"))
        self.assertRegex(printed, r"lines +passed +2 tests")

    def test_breaking_a_command_that_fails_stops_its_check_and_says_why(self):
        status, printed = self.run_all(
            self.check("broken", "print('3 tests'); print('the reason'); raise SystemExit(5)", "print('9 tests')"))
        self.assertEqual(status, run_checks.STATUS_A_FAILURE)
        self.assertRegex(printed, r"broken +FAILED +3 tests")
        self.assertIn("ended with status 5", printed)
        self.assertIn("    | the reason", printed)
        self.assertIn("1 FAILED (broken)", printed)

    def test_breaking_a_check_that_counted_nothing_fails(self):
        status, printed = self.run_all(self.check("empty", "print('0 tests')"), self.check("silent", "pass"))
        self.assertEqual(status, run_checks.STATUS_A_FAILURE)
        self.assertEqual(printed.count("no tests in its output"), 2)

    def test_breaking_a_program_that_does_not_exist_fails(self):
        command = Command((self.folder / "nowhere",), self.folder)
        status, printed = self.run_all(Check("absent", (command,), r"(\d+)", "tests"))
        self.assertEqual(status, run_checks.STATUS_A_FAILURE)
        self.assertIn("cannot start", printed)

    def test_breaking_a_command_that_never_ends_fails(self):
        with unittest.mock.patch.object(run_checks, "TIME_LIMIT_SECONDS", 1):
            status, printed = self.run_all(self.check("endless", "import time; time.sleep(60)"))
        self.assertEqual(status, run_checks.STATUS_A_FAILURE)
        self.assertIn("still running after 1 seconds", printed)

    def test_breaking_an_empty_list_is_not_a_success(self):
        status, printed = self.run_all()
        self.assertEqual(status, run_checks.STATUS_A_FAILURE)
        self.assertIn("No check has that name.", printed)

    def test_neutral_a_measure_never_fails_the_run(self):
        measure = self.check("time", "print('5 tests'); print('t = 9.1'); raise SystemExit(1)", is_measure=True,
                             shown_pattern="^t = ")
        status, printed = self.run_all(measure)
        self.assertEqual(status, run_checks.STATUS_ALL_PASSED)
        self.assertRegex(printed, r"time +measured +5 tests")
        self.assertIn("  t = 9.1", printed)

    def test_neutral_a_check_without_its_program_is_not_a_failure_and_not_a_success(self):
        missing = self.check("musl", "print('5 tests')", needed_programs=("no-such-compiler",))
        status, printed = self.run_all(self.check("fine", "print('5 tests')"), missing)
        self.assertEqual(status, run_checks.STATUS_NOT_ALL_RUN)
        self.assertIn("no-such-compiler is not here", printed)
        self.assertIn("none failed, 1 did not run (musl)", printed)

    def test_inverse_the_options_leave_out_what_they_do_not_name(self):
        checks = [self.check("Fuzzing the verifier"), self.check("GCC", is_quick=True)]
        for quick, only, expected in ((False, "", 2), (True, "", 1), (False, "fuzzing", 1), (True, "fuzzing", 0)):
            options = types.SimpleNamespace(quick=quick, only=only)
            self.assertEqual(len(run_checks.chosen_checks(checks, options)), expected, (quick, only))

    def test_derived_each_check_keeps_its_whole_output_in_a_file_of_its_own(self):
        self.run_all(self.check("GCC, -O0", "print('1 tests')"), self.check("C++ too", "print('2 tests')"))
        names = sorted(path.name for path in (self.folder / "results").iterdir())
        self.assertEqual(names, ["c-too.txt", "gcc-o0.txt"])
        self.assertIn("1 tests", (self.folder / "results/gcc-o0.txt").read_text(encoding="utf-8"))

    def test_derived_an_emulated_processor_is_told(self):
        for of_docker, of_the_system, expected in (("arm64", "x86_64", True), ("arm64", "aarch64", False),
                                                   ("amd64", "x86_64", False), ("", "x86_64", False)):
            with unittest.mock.patch.dict(os.environ, DOCKER_ARCHITECTURE=of_docker), \
                    unittest.mock.patch("platform.machine", return_value=of_the_system):
                self.assertEqual(run_checks.is_emulated(), expected, (of_docker, of_the_system))

    def test_derived_a_time_is_written_in_minutes_from_one_minute_on(self):
        self.assertEqual([run_checks.duration(seconds) for seconds in (0.4, 59, 60, 3725)],
                         ["0 s", "59 s", "1 min 00 s", "62 min 05 s"])


if __name__ == "__main__":
    unittest.main()
