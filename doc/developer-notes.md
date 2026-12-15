# Developer notes

## Coding style

The code follows Bitcoin Core's style where it applies.

- C++23, built with GCC; the build files also support Clang.
- Four spaces, no tabs, lines of at most 120 columns.
- A function or class opens its brace on a line of its own; a struct, a
  namespace and a control statement open it on the same line. A short `if`
  may keep its statement on the same line.
- Types and functions are `PascalCase` (`BlockHeader`, `CheckBlock`),
  variables and struct fields `snake_case`, private members `m_snake_case`,
  and constants `UPPER_CASE`. Everything lives in namespace `flow`, the
  cryptography in `flow::crypto`.
- Every file starts with the copyright and MIT license lines. A header then
  says in a sentence or two what it is for, and has the include guard
  `FLOWCOIN_<PATH>_H`.
- Includes use angle brackets: the file's own header first, then the
  project's headers, then the standard library's, each group sorted.
- Comments are full English sentences. They say why the code is as it is,
  not what it does line by line. Consensus code names the section of
  `doc/SPEC.md` it implements.

## Consensus code

A consensus rule is described in `doc/SPEC.md` before it is implemented,
and the description changes in the same commit as the code. Where
FlowCoin's design allows, the code follows Bitcoin Core's, with its names
for functions and reject reasons (`CheckBlock`, `bad-txns-vin-empty`).
Every build keeps its assertions.

## Tests

- Every change comes with tests, and every rule is tested at its bounds,
  on both sides.
- Expected values come from an independent source, never from the code
  under test: NIST's ACVP vectors, the BIPs' vectors, or a separate
  implementation such as a Python Keccak. `contrib/testgen` holds the
  scripts that produce them.
- Consensus and cryptographic code goes through mutation testing: typical
  slips (an off-by-one, a swapped operand, a dropped check) are introduced
  one at a time, and the tests must catch each. `doc/SPEC.md` records how
  many were tried.
- A test fails rather than hangs: every loop that waits for something has
  a bound.

## Performance

Code on a hot path gets a benchmark in `src/bench/bench_flowcoin.cpp`, and
is compared with a reference implementation where one exists (XKCP,
OpenSSL). An optimization is judged by its share of the whole task, such as
validating a block, not by its own speed-up; `doc/SPEC.md` records the
measurements and the decision.

## Commits

- The subject names the area and says what the commit does, in the
  imperative and in at most 72 characters: `consensus: add ASERT difficulty
  adjustment`. Areas include `crypto`, `primitives`, `consensus`,
  `serialize`, `build`, `doc`, `test`, `ci` and `contrib`.
- The body, wrapped at 72 columns, says what changed and why, and how it
  was tested.
- Each commit is one logical change, and the tree builds and passes its
  tests at every commit.

## Checks

`test/lint/lint-files.py` checks the copyright lines, include guards,
whitespace and line lengths of the source files. CI runs it on every push
and pull request, and builds and tests the `dev`, `sanitizers` and
`constant-time` presets.
