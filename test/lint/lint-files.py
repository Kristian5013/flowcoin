#!/usr/bin/env python3
# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit
"""Check the conventions of the repository's files.

Usage:
    test/lint/lint-files.py

Checks every file git knows of, committed or not, except ignored ones:

- source files start with the copyright and MIT license lines, after a
  shebang line in a script;
- headers in src/ have the include guard FLOWCOIN_<PATH>_H;
- text files use LF line ends, end with one newline, and have no trailing
  whitespace and no tabs;
- lines of code are at most 120 columns;
- a file with a shebang line is executable, and no other file is.

Prints one line per problem and exits with 1 if there is any.
"""
import os
import re
import subprocess
import sys

LICENSE_LINES = [
    r"Copyright \(c\) 20\d\d(-20\d\d)? Kristian Pilatovich",
    r"Distributed under the MIT software license, see the accompanying",
    r"file LICENSE or https://opensource\.org/license/mit",
]
COMMENT = {".cpp": "//", ".h": "//", ".py": "#", ".sh": "#", ".cmake": "#", "CMakeLists.txt": "#"}
CODE = (".cpp", ".h", ".py", ".sh", ".cmake", "CMakeLists.txt")
MAX_COLUMNS = 120
BINARY = (".png", ".ico", ".jpg")


def kind(path):
    """The key of COMMENT that applies to path, or None."""
    name = os.path.basename(path)
    if name in COMMENT:
        return name
    extension = os.path.splitext(name)[1]
    return extension if extension in COMMENT else None


def check_license(path, lines, problems):
    comment = COMMENT[kind(path)]
    start = 1 if lines and lines[0].startswith("#!") else 0
    for offset, pattern in enumerate(LICENSE_LINES):
        number = start + offset
        if number >= len(lines) or not re.fullmatch(re.escape(comment) + " " + pattern, lines[number]):
            problems.append(f"{path}:{number + 1}: missing the copyright and license lines")
            return


def check_include_guard(path, lines, problems):
    guard = "FLOWCOIN_" + re.sub(r"[/.]", "_", path[len("src/"):-len(".h")]).upper() + "_H"
    directives = [line for line in lines if line.startswith("#")]
    if (len(directives) < 2 or directives[0] != f"#ifndef {guard}" or directives[1] != f"#define {guard}"
            or lines[-1] != f"#endif // {guard}"):
        problems.append(f"{path}: the include guard must be {guard}")


def check_text(path, data, problems):
    if b"\r" in data:
        problems.append(f"{path}: CR characters; use LF line ends")
    if data and not data.endswith(b"\n"):
        problems.append(f"{path}: no newline at the end of the file")
    if data.endswith(b"\n\n"):
        problems.append(f"{path}: blank lines at the end of the file")
    lines = data.decode("utf-8", errors="replace").split("\n")[:-1]
    for number, line in enumerate(lines, 1):
        if line != line.rstrip():
            problems.append(f"{path}:{number}: trailing whitespace")
        if "\t" in line:
            problems.append(f"{path}:{number}: tab character")
        if path.endswith(CODE) and len(line) > MAX_COLUMNS:
            problems.append(f"{path}:{number}: {len(line)} columns, more than {MAX_COLUMNS}")
    return lines


def main():
    if len(sys.argv) != 1:
        sys.exit(__doc__)
    root = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                          check=True).stdout.strip()
    os.chdir(root)
    paths = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard"],
                           capture_output=True, text=True, check=True).stdout.splitlines()
    problems = []
    for path in sorted(set(paths)):
        if not os.path.isfile(path) or path.endswith(BINARY):
            continue
        if path.startswith("src/leveldb/"):
            continue  # the vendored LevelDB keeps its own license and style
        with open(path, "rb") as f:
            data = f.read()
        lines = check_text(path, data, problems)
        if kind(path) is not None:
            check_license(path, lines, problems)
        if path.startswith("src/") and path.endswith(".h"):
            check_include_guard(path, lines, problems)
        shebang = data.startswith(b"#!")
        executable = os.access(path, os.X_OK)
        if shebang and not executable:
            problems.append(f"{path}: has a shebang line but is not executable")
        if executable and not shebang:
            problems.append(f"{path}: is executable but has no shebang line")
    for problem in problems:
        print(problem)
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
