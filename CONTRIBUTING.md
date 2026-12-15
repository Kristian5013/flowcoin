# Contributing to FlowCoin

FlowCoin is in early development, and reviews, bug reports and code are
welcome.

Changes to the design, and to consensus rules above all, start as an issue
and then as a change to `doc/SPEC.md`, so that they can be discussed before
any code is written.

Before opening a pull request, build and test with warnings as errors and
with the sanitizers, and run the lint checks:

```sh
cmake --workflow --preset dev
cmake --workflow --preset sanitizers
test/lint/lint-files.py
```

Follow the style, testing and commit conventions in
[doc/developer-notes.md](doc/developer-notes.md). Please report security
issues privately, as [SECURITY.md](SECURITY.md) describes.

By contributing, you agree that your work is released under the MIT
license of the project.
