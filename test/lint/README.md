# Lint checks

`lint-files.py` checks the conventions of every file git knows of,
committed or not:

- source files start with the copyright and MIT license lines;
- headers in `src/` have the include guard `FLOWCOIN_<PATH>_H`;
- text files use LF line ends, end with one newline, and have no trailing
  whitespace and no tabs;
- lines of code are at most 120 columns;
- a file with a shebang line is executable, and no other file is.

Run it from anywhere in the repository:

```sh
test/lint/lint-files.py
```

It prints one line per problem and exits with 1 if it finds any. CI runs
it on every push and pull request.
