"""Run the lint gate over the paths listed in pyproject.toml's [tool.carryon.gate].

A path on the list must be at most max-lines long, carry no per-line escape,
and pass `ruff check --ignore-noqa` and pyright strict. The list only grows.
"""

import pathlib
import re
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
ESCAPE = re.compile(r"#\s*(noqa|type:\s*ignore|pyright:\s*(ignore|basic|strict))")


def problems(path: pathlib.Path, max_lines: int) -> list[str]:
    if not path.is_file():
        return [f"{path}: listed in [tool.carryon.gate] but missing"]
    lines = path.read_text(encoding="utf-8").splitlines()
    found = [f"{path}:{n}: per-line escape" for n, line in enumerate(lines, 1)
             if ESCAPE.search(line)]
    if len(lines) > max_lines:
        found.append(f"{path}: {len(lines)} lines, over the limit of {max_lines}")
    return found


def main() -> int:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    gate = pyproject["tool"]["carryon"]["gate"]
    paths = [ROOT / p for p in gate["paths"]]
    found = [line for p in paths for line in problems(p, gate["max-lines"])]
    for line in found:
        print(line)
    named = [str(p) for p in paths]
    ruff = subprocess.run(["ruff", "check", "--ignore-noqa", *named], check=False)
    pyright = subprocess.run(["pyright", *named], check=False)
    return int(bool(found) or ruff.returncode != 0 or pyright.returncode != 0)


if __name__ == "__main__":
    sys.exit(main())
