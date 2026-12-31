# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Runs a list of checks one after the other, and prints a line for each: its result, what it counted, its time.

checks.py, beside this file, holds the list of this repository. A check passes when all its commands end with
status 0 and when it counted something: a run in which no test ran is a failure. The full output of each check
goes to a file of its own.
"""

import argparse
import dataclasses
import os
import pathlib
import platform
import re
import shutil
import subprocess
import time

PASSED, FAILED, MEASURED, NOT_RUN = "passed", "FAILED", "measured", "not run"
STATUS_ALL_PASSED, STATUS_A_FAILURE, STATUS_NOT_ALL_RUN = 0, 1, 3
TIME_LIMIT_SECONDS = 4 * 60 * 60
LINES_SHOWN_OF_A_FAILURE = 25
SECONDS_PER_MINUTE = 60
# The names Docker gives to the processors, and those the systems give.
MACHINES_OF_DOCKER = {"amd64": ("x86_64",), "arm64": ("aarch64", "arm64")}


@dataclasses.dataclass(frozen=True)
class Command:
    """A program and its arguments, the folder it runs in, and what is added to its environment."""

    arguments: tuple
    folder: pathlib.Path
    environment: dict = dataclasses.field(default_factory=dict)


@dataclasses.dataclass(frozen=True)
class Check:
    """What to run, and how to read what it counted.

    count_pattern finds numbers in the output, each in its group; they are added up. Without a group, its matches
    are counted. The lines that match shown_pattern are printed after the table. A measure passes no judgement.
    """

    title: str
    commands: tuple
    count_pattern: str
    counted: str
    is_quick: bool = False
    is_measure: bool = False
    shown_pattern: str = ""
    needed_programs: tuple = ()


@dataclasses.dataclass(frozen=True)
class Outcome:
    title: str
    result: str
    count: str
    seconds: float
    reason: str = ""
    shown_lines: tuple = ()


def missing_programs(check):
    return [program for program in check.needed_programs if shutil.which(program) is None]


def failure_of(command, log_file):
    """Runs a command, its output going to the file. Says what went wrong, or nothing."""
    print("$ " + " ".join(map(str, command.arguments)), file=log_file, flush=True)
    try:
        process = subprocess.run([str(argument) for argument in command.arguments], cwd=command.folder,
                                 env={**os.environ, **command.environment}, stdin=subprocess.DEVNULL, stdout=log_file,
                                 stderr=subprocess.STDOUT, timeout=TIME_LIMIT_SECONDS, check=False)
    except FileNotFoundError as error:
        return f"cannot start {command.arguments[0]}: {error.strerror}"
    except subprocess.TimeoutExpired:
        return f"{command.arguments[0]} was still running after {TIME_LIMIT_SECONDS} seconds"
    if process.returncode != 0:
        return f"{command.arguments[0]} ended with status {process.returncode}"
    return ""


def first_failure(check, log_path):
    with open(log_path, "w", encoding="utf-8") as log_file:
        for command in check.commands:
            failure = failure_of(command, log_file)
            if failure:
                return failure
    return ""


def total_counted(check, output):
    pattern = re.compile(check.count_pattern, re.MULTILINE)
    matches = pattern.findall(output)
    if pattern.groups == 0:
        return len(matches)
    return sum(int(number.replace(",", "")) for number in matches)


def log_name(title):
    return re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-") + ".txt"


def run_check(check, results_folder):
    missing = missing_programs(check)
    if missing:
        return Outcome(check.title, NOT_RUN, "", 0.0, f"{', '.join(missing)} is not here")
    log_path = results_folder / log_name(check.title)
    started = time.monotonic()
    failure = first_failure(check, log_path)
    seconds = time.monotonic() - started
    output = log_path.read_text(encoding="utf-8", errors="replace")
    total = total_counted(check, output)
    if not failure and total == 0:
        failure = f"no {check.counted} in its output"
    shown_lines = [line for line in output.splitlines() if check.shown_pattern and re.search(check.shown_pattern, line)]
    if failure and not check.is_measure:
        return Outcome(check.title, FAILED, f"{total:,} {check.counted}", seconds, failure,
                       tuple(output.splitlines()[-LINES_SHOWN_OF_A_FAILURE:]))
    result = MEASURED if check.is_measure else PASSED
    return Outcome(check.title, result, f"{total:,} {check.counted}", seconds, "", tuple(shown_lines))


def duration(seconds):
    if seconds < SECONDS_PER_MINUTE:
        return f"{seconds:.0f} s"
    minutes, rest = divmod(round(seconds), SECONDS_PER_MINUTE)
    return f"{minutes} min {rest:02d} s"


def row(title, result, count, time_taken, title_width):
    return f"{title:<{title_width}}  {result:<8}  {count:<18}  {time_taken:>11}".rstrip()


def print_details(outcome):
    """Under a row that is not a success: why, and the end of the output."""
    if outcome.reason:
        print(f"    {outcome.reason}")
    if outcome.result == FAILED:
        for line in outcome.shown_lines:
            print(f"    | {line}")


def last_line(outcomes, seconds):
    if not outcomes:
        return "No check has that name."
    failed = [outcome.title for outcome in outcomes if outcome.result == FAILED]
    not_run = [outcome.title for outcome in outcomes if outcome.result == NOT_RUN]
    sentence = f"{len(outcomes)} checks in {duration(seconds)}"
    if failed:
        return f"{sentence}: {len(failed)} FAILED ({'; '.join(failed)})."
    if not_run:
        return f"{sentence}: none failed, {len(not_run)} did not run ({'; '.join(not_run)})."
    return f"{sentence}: all passed."


def exit_status(outcomes):
    results = {outcome.result for outcome in outcomes}
    if FAILED in results or not outcomes:
        return STATUS_A_FAILURE
    return STATUS_NOT_ALL_RUN if NOT_RUN in results else STATUS_ALL_PASSED


def run_all(checks, results_folder):
    """Runs the checks, prints the table as it goes, then the lines to show. Returns the status to exit with."""
    results_folder.mkdir(parents=True, exist_ok=True)
    title_width = max((len(check.title) for check in checks), default=0)
    print(row("check", "result", "count", "time", title_width), flush=True)
    outcomes = []
    started = time.monotonic()
    for check in checks:
        outcome = run_check(check, results_folder)
        print(row(outcome.title, outcome.result, outcome.count, duration(outcome.seconds), title_width))
        print_details(outcome)
        outcomes.append(outcome)
        # The table is read while it grows.
        print(end="", flush=True)
    for outcome in outcomes:
        if outcome.result != FAILED and outcome.shown_lines:
            print(f"\n{outcome.title}:", *outcome.shown_lines, sep="\n  ")
    print("\n" + last_line(outcomes, time.monotonic() - started), flush=True)
    return exit_status(outcomes)


def option_parser(description):
    """The options every list of checks has; checks.py adds its own."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--quick", action="store_true", help="the main checks only")
    parser.add_argument("--only", default="", metavar="WORDS", help="the checks whose name holds these words")
    parser.add_argument("--results", type=pathlib.Path, required=True, help="where the output of each check goes")
    parser.add_argument("--work", type=pathlib.Path, required=True, help="where the programs are built")
    return parser


def chosen_checks(checks, options):
    return [check for check in checks
            if (check.is_quick or not options.quick) and options.only.lower() in check.title.lower()]


def is_emulated():
    """Whether Docker imitates this processor on another one: it gives its own in DOCKER_ARCHITECTURE."""
    real_machines = MACHINES_OF_DOCKER.get(os.environ.get("DOCKER_ARCHITECTURE", ""))
    return real_machines is not None and platform.machine() not in real_machines


def first_line_of(arguments):
    try:
        run = subprocess.run(arguments, capture_output=True, text=True, check=False)
    except FileNotFoundError:
        return f"{arguments[0]}: not here"
    return (run.stdout or run.stderr).partition("\n")[0]


def print_machine(version_commands):
    """What the checks run on: the system, the processor and the version of each tool."""
    print(f"{platform.system()} on {platform.machine()}" + (", emulated" if is_emulated() else ""))
    for arguments in version_commands:
        print(f"  {first_line_of(arguments)}")
    if is_emulated():
        print("  This processor is emulated: the times and the speeds below mean nothing.")
    print(flush=True)


def main(checks, options, version_commands):
    """Runs the checks the options ask for, and gives the status to exit with."""
    print_machine(version_commands)
    return run_all(chosen_checks(checks, options), options.results.resolve())
