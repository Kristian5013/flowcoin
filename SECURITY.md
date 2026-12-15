# Security policy

FlowCoin has not been released, and no network runs it yet. Vulnerabilities
in its code still matter, and the cryptography above all.

## Reporting a vulnerability

Please report vulnerabilities privately, through GitHub's private
vulnerability reporting: the "Report a vulnerability" button on the
[Security tab](https://github.com/Kristian5013/flowcoin/security) of this
repository. Do not open a public issue.

A useful report names the code and the commit it concerns, describes the
impact, and says how to reproduce the problem.

## Scope

Of particular interest are:

- the cryptography in `src/crypto`: wrong results, and timing or memory
  access that depends on secrets;
- the consensus rules in `src/consensus` and `src/primitives`;
- the parsing of untrusted data in `src/serialize.h` and `src/streams.h`.

## Supported versions

There are no releases yet; reports concern the `main` branch.
