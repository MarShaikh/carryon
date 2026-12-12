"""Name the jobs a pull request's changed files call for, one per line.

Reads changed paths on stdin and prints `gate=true`, `suite=false` and so on,
the shape $GITHUB_OUTPUT takes. A job is only ever skipped for a file named
below: a file nobody listed runs everything, so a new kind of file is tested
until someone decides it need not be. Within a job nothing is selected - the
suite always runs whole, because nearly every test module reaches nearly every
carryon module through its imports.
"""

import fnmatch
import sys

JOBS = ("gate", "suite", "interop")

# First match wins. A path matching nothing runs every job.
RULES: tuple[tuple[str, frozenset[str]], ...] = (
    ("carryon/*", frozenset(JOBS)),
    ("tests/*", frozenset({"suite"})),
    (".github/gate.py", frozenset({"gate"})),
    (".github/interop.py", frozenset({"interop"})),
    ("docs/*", frozenset()),
    (".claude/*", frozenset()),
    ("*.md", frozenset()),
    ("LICENSE", frozenset()),
)


def jobs_for(path: str) -> frozenset[str]:
    for pattern, jobs in RULES:
        if fnmatch.fnmatchcase(path, pattern):
            return jobs
    return frozenset(JOBS)


def scope(paths: list[str]) -> dict[str, bool]:
    # No paths at all is a failed lookup, not a change that needs nothing
    if not paths:
        return dict.fromkeys(JOBS, True)
    wanted = frozenset[str]().union(*(jobs_for(p) for p in paths))
    return {job: job in wanted for job in JOBS}


def main() -> int:
    paths = [line.strip() for line in sys.stdin if line.strip()]
    for job, run in scope(paths).items():
        print(f"{job}={str(run).lower()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
