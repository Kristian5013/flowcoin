# Decisions

The decisions FlowCoin is built on, each with its reason. A decision is
changed here, reason included, before it is changed in the code.

## Security level

Breaking any cryptographic primitive of FlowCoin must cost an attacker with
a quantum computer at least 2^128 operations.

The count is taken literally. Grover's algorithm finds a key or a preimage
among 2^n candidates in about 2^(n/2) steps, so a primitive needs 256 bits
of classical strength to keep 128 against it. NIST's lower security
categories rest on an estimate: that a search this long, which cannot be
split between machines without losing most of its advantage, stays out of
reach. FlowCoin does not rely on an estimate of future hardware. Every
primitive is taken at category 5, the highest that the standards define,
which is the strength of a key search on AES-256. What that costs in bytes
and in time is known today; what a wrong estimate would cost is the ledger.

Every primitive is a NIST standard, used as it is written.

## Signatures: SLH-DSA-SHAKE-256s

FIPS 205, category 5. A public key is 64 bytes and a signature 29 792.

- The security of SLH-DSA rests on its hash function alone. No other
  standardized signature scheme assumes less.
- It keeps no state between signatures. A key restored from a backup signs
  as safely as before, which the stateful hash-based schemes cannot offer.
- Of the SHA-2 and SHAKE forms, SHAKE: the hash of the protocol is SHAKE256
  as well, so signatures and ledger stand on one primitive.
- Of the small and fast parameter sets, the small one. Its signature is
  29 792 bytes against 49 856, and the size of a signature is paid by every
  node that receives and checks it. Its slower signing is paid once, by
  the one who spends.

## Key establishment: ML-KEM-1024

FIPS 203, category 5. Two peers use it to agree on the keys that protect
their connection. An encapsulation key and a ciphertext are 1 568 bytes
each.

## Hashing: SHAKE256

FIPS 202. One function computes every hash of the protocol. It is the
function SLH-DSA-SHAKE-256s is built from, and it gives output of any
length.

A digest is 64 bytes wherever two inputs with the same digest would break
something: the identifiers of transactions and blocks, the nodes of Merkle
trees, the digest of a transaction that a signature covers. Finding a
collision is easier than finding a preimage, for a quantum computer too:
the algorithm of Brassard, Høyer and Tapp takes about 2^(n/3) steps on a
digest of n bits. That is 2^85 for 256 bits and 2^171 for 512.

SHAKE128, SHA3-256 and SHA3-512 are implemented because ML-KEM prescribes
them, and are used nowhere else.

## Ledger

Coins are unspent transaction outputs. A transaction names the outputs it
spends, so transactions that spend different outputs are checked
independently of each other.

A block holds up to 128 megabytes, which a link of 1 Gbit/s carries in
about a second and a link of 100 Mbit/s in about ten.

## Consensus: proof of work and training

Two kinds of work earn new coins.

- A light proof of work on SHAKE256 orders the blocks. It earns a tenth
  of the coins.
- The training of a neural network earns nine tenths. Participants give
  the computation of their graphics cards, a block records which of them
  contributed which updates in an epoch of the training, and a
  contribution is paid once it has been verified.

One graphics card cannot train a large model in a useful time; thousands
of them can. Work that secures a ledger and leaves a trained model behind
is worth more than work that leaves nothing.

Training and inference run on FlowCoin's own kernel: code in this
repository, as every primitive is, and not llama.cpp, vLLM or another
engine. What the network computes is part of what the nodes agree on, and
that is not left to a project that others maintain.

Two things are not decided yet. One is who verifies a contribution to the
training, and what keeps those who verify from agreeing with those who
train. The other is what protects the order of the blocks when the proof
of work earns a tenth of the coins: the reward of the miners is what an
attacker has to outspend.

## Code

- The language is C23 as ISO defines it, in `.h` and `.c` files. C puts
  nothing between the source and the machine that the source does not
  spell out: no hidden call, allocation or initialization. Consensus code
  and constant-time cryptography both have to be read that closely. What
  goes beyond the standard is confined to code that is compiled for one
  architecture: vector instructions and their detection, which have a
  portable equivalent, and the clearing of registers, which C has no
  words for.
- The code lies flat in the repository root, one file per subsystem with
  its header, as in SQLite, zlib and OpenSSH. A subsystem is read from top
  to bottom in one place. Tests, known answers and benchmarks are in
  `test/`, documents in `doc/`.
- A primitive is one file that holds every implementation of it: the
  portable one and those for the vector instructions of a processor. They
  share one description of the algorithm, the fastest that the processor
  supports is chosen when the program runs, and all of them return the
  same bytes.
- Code that works with a secret takes the same steps and reads the same
  memory whatever the secret is. Before it returns to its caller it clears
  the registers and the stack it worked on, in one call that is written
  in assembly. Clearing variables one by one would miss the copies that a
  compiler keeps in registers and on the stack, which have no name in the
  source.
- A name starts with its module or its algorithm: `keccak_absorb`,
  `shake256`, `cpu_features`. There is no project prefix.
- Assertions stay in release builds. An invariant that guards money is
  checked wherever the code runs.
