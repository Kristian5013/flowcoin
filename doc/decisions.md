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

Every primitive is a NIST standard, used as it is written, but two: the
cipher of the connections between peers and the signature of
transactions, each for the reason given there. The signature is no
standard yet, and what breaking it costs is an estimate of its authors
that is younger than the others: the section on signatures says what is
known.

## Signatures: SQIsign

SQIsign in the parameters that its specification calls NIST-V, as version
3.0 of 1 September 2026 states them: the submission to the third round of
NIST's call for additional signatures. A public key is 169 bytes and a
signature 406.

- The size decides. A signature is most of a transaction, and every node
  receives each one. With SLH-DSA-SHAKE-256s, which was the signature
  before, a signature is 29 792 bytes and a transfer 30 kilobytes: a
  block of four thousand transfers took 128 megabytes, and a year of
  full blocks 6.7 terabytes. No machine at home downloads that chain
  after a few years, and a chain that such machines cannot check is
  checked by few. With SQIsign a transfer takes about one kilobyte. No
  post-quantum signature that is known has a smaller key and signature
  together.
- Its security rests on one problem of number theory: to find the
  endomorphisms of a supersingular elliptic curve, which is as hard as
  to find an isogeny between two such curves. A public key is a curve,
  and a signature proves that the signer knows its endomorphisms.
- It is not a standard. NIST took it into the third round in May 2026,
  which lasts about two years, and its authors may still change it. It
  is taken here as version 3.0 states it, for the one prime
  p = 17 * 2^664 - 1, and the ledger names the kind of a key, so that
  keys of other parameters can come beside these.
- The cost of the best known attack fell in 2026, from p^(1/2) to
  p^(1/3) in time and in memory, and the primes of version 3.0 were
  raised for it. Its authors write that the exact security of the
  parameters is uncertain since then. Their estimate for these is 2^285
  bit operations for an attacker with memory for 2^160 curves, and
  2^148 queries for a quantum computer, where FlowCoin asks for 2^128.
- Every coin rests on this one assumption. SLH-DSA, whose security rests
  on its hash function alone, was weighed again as a second kind of key
  that an owner could choose, and was left out: one signature, and
  simpler rules.
- Verifying is slow, and that is the price of the size. The library of
  its authors takes one core 13.5 ms for a signature with the numbers
  of its field in assembly, and 18.5 ms in portable C; it signs in 100
  ms and makes a key pair in 36. FN-DSA-1024, the
  signature on lattices that NIST chose in 2022 for a standard, was
  written here as well: its verification takes 7.7 microseconds, and
  its key and signature 3 073 bytes, so that a transfer takes 3.4
  kilobytes. For a day it was the signature of this ledger, and it was
  given up for its size. What a signature takes in bytes, every node
  receives and an archive keeps for good; what it takes in time is paid
  once, on as many cores as a machine has, and falls as the code gets
  better. ML-DSA-87, a standard of NIST as well, takes 7 219 bytes. So
  a key signs a transaction once, however many of its inputs ask for
  it.
- The code is the library of its authors, github.com/SQISign/the-sqisign
  as it stood on 16 December 2026, commit 4392da5. It lies in the
  directory `SQIsign` as they published it, with no file changed, and
  the code here calls it by its own interface: it makes the keys,
  signs and verifies. No code of this repository stands between.
- A verification was written here from the specification first, with
  the sum and the product of its field in assembly, and was taken out
  again. It took 15.5 ms where the library takes 13.5, what signs was
  not written yet and is several times as much, and the library is the
  code that the authors of the scheme keep. Before it went, it and both
  builds of the library were given the same 332 592 cases, of 48 keys
  with a message and a signature each, as they were signed and with a
  bit or some bytes of them changed, and the three said the same of
  every case. It is in the history of this repository.
- The library has the numbers of its field in portable C and in the
  assembly of the processors of x86-64 that have BMI2 and ADX, and
  which of the two it is, is settled when it is built: it does not
  choose when the program runs. FlowCoin for x86-64 is built with the
  assembly and so runs on the processors that have both, Intel's since
  2014 and AMD's since 2017, which is nearly every one in use. A choice
  of our own in front of the library was written and left out with the
  rest.
- A key and a signature are read as the library reads them. It takes
  bytes that stand for a number of p or more for the number zero and
  goes on, so a key or a signature with zero for one of its numbers
  can be written in more than one way. While the verification was
  written here, such bytes were refused.
- What this document says of the code elsewhere, the library does not
  promise. It takes its randomness from the operating system and not
  from an argument. Its authors write that key generation and signing
  are not free of steps that depend on the secret key, in the
  arithmetic of large integers. Signing takes 190 kilobytes of stack
  and a verification 84. And its release build, which is the build
  here, is without its assertions.
- Anyone can change a signature of SQIsign into another that holds for
  the same message. The identifier of a transaction leaves the
  signatures out, so no identifier changes by it, and a block fixes the
  signatures that it holds.

## Key establishment: ML-KEM-1024

FIPS 203, category 5. Two peers use it to agree on the keys that protect
their connection. An encapsulation key and a ciphertext are 1 568 bytes
each.

## Hashing: SHAKE256

FIPS 202. One function computes every hash of the protocol. It is the
function that SQIsign hashes with as well, and it gives output of any
length.

A digest is 64 bytes wherever two inputs with the same digest would break
something: the identifiers of transactions and blocks, the nodes of Merkle
trees, the digest of a transaction that a signature covers. Finding a
collision is easier than finding a preimage, for a quantum computer too:
the algorithm of Brassard, Høyer and Tapp takes about 2^(n/3) steps on a
digest of n bits. That is 2^85 for 256 bits and 2^171 for 512.

Every digest of the ledger is computed under a name. cSHAKE256
(SP 800-185) is SHAKE256 with a string before what is hashed and other
bits after it, and each string makes a function of its own: the
identifier of a transaction, the identifier of a block, the digest of a
program, what a signature covers and what joins two digests of a tree are
functions of their own, and none of them is the SHAKE256 that SQIsign and
ML-KEM compute inside. So a digest of one kind is never a digest of
another kind for other bytes.

SHAKE128, SHA3-256 and SHA3-512 are implemented because ML-KEM prescribes
them, and are used nowhere else.

## Connections between peers

Everything that two peers send each other is encrypted, and a peer notices
when a byte of it was changed on the way.

- The peer that opens a connection generates an ML-KEM-1024 key pair for
  it and sends the encapsulation key; the other answers with a ciphertext.
  The pair serves one connection and is erased once the keys are derived,
  so a peer holds nothing that opens a connection of the past.
- The keys come from KMAC256 (SP 800-185), the keyed function that NIST
  built on SHAKE256, used as the key derivation of SP 800-108. Its key is
  the secret of the exchange, its label names this protocol and its
  version, and its context is the name of the network and the two messages
  of the exchange. Peers that did not see the same two messages, or that
  belong to different networks, derive different keys, and the first
  packet between them is refused.
- Packets are sealed with ChaCha20-Poly1305 (RFC 8439). It is the one
  primitive that NIST did not standardize. The cipher that it did,
  AES-256-GCM, keeps its key from an observer of the timing only where the
  processor has instructions for it: without them an implementation reads
  tables at places that depend on the key, or is several times slower.
  ChaCha20 is additions, rotations and exclusive-ors, which take the same
  time on every processor. Its key is 256 bits, as that of AES-256, so a
  quantum computer is left the same 2^128 steps.
- The tag of a packet is 128 bits, and it is not a hash to be searched:
  it is computed with a key that is used once. Whoever forges a packet
  without breaking the cipher has to guess, a guess is right with a
  probability of at most 2^-82, and the first packet that fails closes
  the connection.
- Every packet is sealed under a key of its own, computed from the key of
  the packet before it by a function that cannot be run backwards: a
  block of ChaCha20. A key is replaced as soon as its packet is sealed or
  opened, so a peer whose memory is read gives away nothing that was sent
  before. No key seals two packets, so no limit on what one key may
  encrypt is ever approached.
- A packet is 19 bytes longer than its contents. It starts with their
  length in three bytes under a mask that comes with its key, and the tag
  at its end covers them. Whatever follows the exchange therefore looks
  like random bytes. The exchange does not: its first 1 568 bytes can be
  told to be an encapsulation key. To hide that takes an encoding that no
  standard defines, and is left to a later version of the exchange.
- The exchange tells neither peer who the other is: a node of this
  network has no name to prove. So a connection is read only by someone
  who sits in its path while it is made and makes an exchange with each
  end; a record of the traffic opens nothing. The two ends then hold
  different session identifiers, 32 bytes that the key derivation gives
  beside the keys. A peer that is known by a signature key proves itself
  by signing its identifier, in the protocol that runs over the
  connection.
- No exchange on an elliptic curve runs beside ML-KEM. It would add
  nothing against a quantum computer, and it would be one more primitive
  to write and to trust. A connection carries transactions and blocks,
  which every node comes to see: its encryption protects who sent what
  and when, and no coin depends on it.

## Ledger

Coins are unspent transaction outputs. A transaction names the outputs it
spends, so transactions that spend different outputs are checked
independently of each other.

- An output is an amount and the digest of a program, in 73 bytes
  whatever its conditions are. Whoever spends it shows the program and
  what the program starts from, and the output is spent if the program
  then ends with the truth. A condition that is never used is never
  shown. The digest has 64 bytes, as every digest that a collision would
  break: several parties may write a program together, and none of them
  must find a second program with its digest.
- The program is written in the language of Bitcoin's outputs: a stack
  of strings of bytes, and the operations of Bitcoin's Script under the
  numbers that they have there. Several keys, some of a number of keys,
  a secret, a time: such conditions are written in it without a change
  of the protocol, and a program that is written for Bitcoin is written
  for this ledger operation by operation. An output that could only name
  one key was weighed, with every other condition a form that the
  protocol defines, and so was a language of twenty-two operations that
  writes the same conditions: either leaves less inside the rules that
  every node has to agree on, and neither carries over what is known of
  Bitcoin's programs.
- Where the language differs from Bitcoin's, a decision of this ledger
  is the reason. A program takes no signature from its stack: it asks
  whether a key signed. It has one hash, SHAKE256. The hashes of Bitcoin
  are not there: for each of them a quantum computer finds two inputs
  with one digest in fewer than 2^128 steps. The price is that an output
  here and one of Bitcoin cannot be locked by one secret, which an
  exchange of the two coins without a third party would rest on. A lock
  is by the height of a transaction or the age of an output, in blocks,
  and none by the clock. A number has up to eight bytes. And two items
  can be joined, which Bitcoin has switched off.
- A program runs from its first byte to its last and never goes back.
  So it ends, and what it costs is known from its length: it has no
  loop, it may compute one digest for every 64 bytes of itself and of
  what it is given, and its two stacks hold 64 items of 128 bytes. A
  block of programs then costs a node no more than a block of
  signatures: the costliest byte of a program takes one core 7.6 ns, and
  a byte of a signature more than that.
- The language has one way to write a thing. An item is put into a
  program in the fewest bytes that put it there; false is the string of
  no bytes, true the byte 1, a number its bytes without one to spare,
  and an operation that takes one of these refuses anything else. A
  byte without a meaning makes a program wrong also where it would not
  have run. What spends an output is then hard to write a second way
  for someone who only sees it pass.
- A program does not read the ledger. It may ask for the height of its
  transaction and for the age of its input, two numbers that the
  transaction states: a block holds a transaction only at that height or
  above it, and spends an output only when it is that old. So whether a
  program spends depends on the transaction alone and is found once.
- Signatures are not items of a program. A transaction has them in a
  table, each with its public key and each over the whole transaction,
  and a program asks whether a key is in the table. It names the key by
  a digest of it, 64 bytes: a key of SQIsign is 169 bytes, more than an
  item of a program may be, and so the key stands once, in the table,
  and not in the program as well. A signature is
  what a node checks longest: a key that spends a hundred outputs in one
  transaction signs once. A signature that no program asked for makes a
  transaction wrong, or anyone could add theirs to a transaction of
  others.
- A signature covers the identifier of the transaction, the outputs
  that it spends and the chain that it is made for. So whoever signs is
  not told a wrong amount, and a transaction of one chain is none of
  another. It does not cover what the programs are given: a party that
  signs before a secret is known has to be able to.
- The identifier of a transaction is the digest of its bytes up to the
  programs and signatures. Nobody changes the identifier of a
  transaction who cannot sign it, and a node that has checked a
  signature may drop it.
- A transaction lists its inputs in the order of the outputs that they
  name. An output cannot be named twice in a transaction that is written
  so, and no check has to find out. Its signatures stand in the order
  of the digests of their keys.
- Every number of a transaction has one size and one place, so a
  transaction is written in one way only.

A block holds up to 4 MiB, signatures included, and follows the block
before it by ten minutes on average. A transfer from one key takes 891
bytes, of which its key and its signature are 575. While a signature
was 29 792 bytes, a block held 128 megabytes for as many transfers, and
4 MiB held 139 of them. With the 3 073 bytes of FN-DSA it held 16 MiB
for a day.

Of those 4 MiB at most 1 MiB is what stays for good: the bytes that the
identifiers of the transactions cover, their inputs and outputs, which
are 234 of the 891 bytes of a transfer. A program, a key and a signature
are needed to check a block, and whoever has checked it may drop them.
It is the measure of Bitcoin, whose blocks hold 1 MB without their
witnesses. Without it a block could be 4 MiB of outputs alone, 57 000
of them where a block of transfers makes nine thousand, and all of it
kept by every node that keeps the chain. So about 4 480 transfers fill
a block. A year of full blocks is 210 gigabytes to download and check,
of which 55 stay, and the signatures of a full block take one core a
minute, and eight cores eight seconds.

A block does not commit to the outputs that are unspent. A node comes to
them by applying the blocks from the first one on, as in Bitcoin. A root
of them in every header was weighed, with which a node starts from a
recent block and a wallet is shown that an output is unspent. It was
left out: it mends a chain that is too large to download, and a smaller
signature takes that away at its cause.

- A node keeps the unspent outputs in LMDB, a database that is not
  written here, as the signature is not: the one of Howard Chu that
  OpenLDAP and Monero have run on for years. A block is applied in one
  transaction of the database, with what it spends kept beside it, so
  that a node which loses its power has applied a block whole or not at
  all, and a block that a longer chain replaces is taken back. A
  storage of our own would have had to prove that itself. As the code
  stands, with a million outputs in the database, a full block of
  transfers is applied in 16 milliseconds and taken back in 8 where the
  database lies in memory, and in 21 and 12 on a disk, the signatures
  apart, which take a minute.
- What this document says of the code elsewhere, LMDB does not promise.
  It takes its memory from the system, maps the file of the database
  into the memory of the process, and is built with its assertions. A
  call that applies a block takes eleven kilobytes of stack with LMDB
  under it, as measured, where the signatures are checked elsewhere.
- A block is applied to the outputs that the blocks before it left. An
  input names one of them, or one that an earlier transaction of the
  same block made; it is spent once; it is as old as the input says,
  and a hundred blocks old where a block created it, as in Bitcoin:
  coins of a block that a longer chain replaces are gone, and what was
  paid with them. Its program spends, and every signature holds. The
  first transaction pays no more than the tenth of the new coins that
  is for whoever found the block, and what the others leave over. The
  nine tenths of the training are paid by what a block records of the
  training, and by no block before those records are written.

A block is a header of 228 bytes, the number of its transactions and the
transactions. The header names the block before it, the height and the
time of its own, the target of its proof of work, two roots and a nonce,
and the identifier of a block is the digest of its header.

- The header holds two roots: one of the identifiers of the
  transactions, and one of the digests of all their bytes. The first is
  what stays, and whoever keeps no more can still be shown that a
  transaction is in a block. The second ties the programs and signatures
  to the block. Without it, whoever passes a block on could change a
  signature in it, and a node would refuse for good a block that is
  right.
- A root is that of a tree: two digests are joined into one, level by
  level, and a digest with none beside it goes up as it is. Bitcoin
  joins such a digest with itself, and two lists of transactions then
  have one root there. What joins two digests is a function of its own,
  so a node of a tree is never taken for a leaf, as a transaction of 64
  bytes can be in Bitcoin.
- The first transaction of a block creates its coins, and no other
  creates any. It states the height of its block, so no two such
  transactions are the same bytes. No other transaction is of a block
  above the one that it stands in.
- The nonce has 16 bytes and stands last. Whoever looks for a block
  computes over the rest of the header once, and a try is one
  permutation of Keccak. Nobody runs out of nonces: with the four bytes
  that Bitcoin has, a miner changes a transaction to go on.
- A header has one version, and a block of any other is none. Its
  numbers have one size and one place each, as those of a transaction.

## Consensus: proof of work and training

Two kinds of work earn new coins.

- A light proof of work on SHAKE256 orders the blocks: the identifier
  of a block, read as a number of 512 bits, is at most the target of the
  block. It earns a tenth of the coins.
- The training of a neural network earns nine tenths. Participants give
  the computation of their graphics cards, a block records which of them
  contributed which updates in an epoch of the training, and a
  contribution is paid once it has been verified.

One graphics card cannot train a large model in a useful time; thousands
of them can. Work that secures a ledger and leaves a trained model behind
is worth more than work that leaves nothing.

The model has no fixed size. It starts small and grows with the training
that went into it: the number of its parameters follows the number of
training tokens that the blocks record as verified, so a model is never
larger than the work behind it. It grows in small steps, a layer or 64 of
width at a time, and the weights that a step adds are zero: the model
computes after a step what it computed before it, and the training goes
on from there.

The weight of a chain is the proof of work of its blocks together with
the training that they record as verified, and a contribution to the
training names a block that it follows. The proof of work earns a tenth
of the coins: if it alone decided which chain holds, a tenth of what the
network pays would be all that an attacker has to outspend. Who wants to
replace blocks has to bring their training again as well. The work of a
block is the number of tries that its target takes on average: 2^512
divided by the target.

Fifty coins are new in a block, and half as many after every 210 000
blocks, which is about four years. It is the schedule of Bitcoin, and a
coin has 100 000 000 units as there. The first block of a chain creates
none. That comes to 20 999 949.9769 coins, the last unit of them in
block 6 929 999, about 132 years after the first. Of the new coins of a
block a tenth is for whoever found it, rounded down to the unit, and the
rest is for the training.

A reward that falls a little with every block, to the same half in four
years, was weighed: there the income of those who mine and train never
halves from one block to the next. The halving was chosen as the
schedule that is known and that anyone computes.

The target changes every 2016 blocks, as in Bitcoin: by the time that
these took against ten minutes for each, and by four times at most
either way. A target that follows every block was weighed. When nine
tenths of the miners leave, it brings the blocks back to ten minutes in
about a week, while a target that stands for 2016 blocks stands for 140
days then. The rule of Bitcoin was chosen as the simple one that is
known. It is not taken over in three places:

- The time of a period is counted from the last block of the period
  before it. Bitcoin counts from the first block of the period itself,
  which is 2015 intervals for 2016 blocks: the time from the last block
  of a period to the first of the next counts for neither. Miners who
  write the times of the blocks at these places can make every period
  seem longer than it was there, and the target rise without end.
  Counted so, the times of the periods add up to the time from the
  first block to the last, whatever is written between.
- A target is written in four bytes as in Bitcoin, but without a sign,
  so every target is written in one way.
- No target is above that of the first block.

A contribution is not checked by computing it again in full. If every
contribution were, the network would compute everything twice, and a node
that joins would have to repeat the training from the first block.

- A contributor publishes one digest of everything that a step computed
  for it.
- After that it is asked for places of what it computed. They are drawn
  when the digest stands, so they cannot be known before. What it shows
  is checked on a processor, by the code that defines the result: one
  operation at a time, with what the operation was given.
- Who left out a part of the work is found by such a check as often as
  the part is large.
- One operation that was not computed as the engine defines it proves a
  contribution wrong to every node alike, since every node computes that
  operation to the same bytes. One check anywhere is enough, and no node
  has to trust the one that made it.
- A node that joins takes the model by its digest and repeats nothing.

The price is that a card hashes what it computes, and that a
contribution is paid when the time for the checks has passed.

Not decided yet:

- How the digest of a step is laid out, how many places are asked for
  and by whom, for how long, and what a contributor loses that is found
  out. A number that was changed on purpose in a step that was otherwise
  computed is not found by drawing places: what finds it is a share of
  the contributions computed again in full, by cards that are drawn.
- How a step of the training is divided among contributors, and how
  what they computed becomes one model.
- How many tokens stand for a parameter, which sizes the model passes
  through, and where its growth ends.
- What the model is trained on.
- Which times a block may state, which the rule of the target rests on.
- The first block of the chain, and its target.

## Training and inference

Training and inference run on FlowCoin's own engine: code in this
repository, as every primitive is, and not llama.cpp, vLLM or another
one. What the network computes is part of what the nodes agree on, and
that is not left to a project that others maintain.

Every machine computes the same bytes. Whether a part of a contribution
to the training is right is settled by computing that part again, on any
machine, and the nodes agree on a model only if each of them arrives at
the same one. A result that differed in its last bit from one graphics
card to the next would divide them. So every operation of the engine has
one result, defined to the bit, and whatever runs it returns that result.

- The weights, and what they are multiplied with, are numbers in NVFP4:
  elements of four bits in blocks of sixteen, each block with a scale of
  one byte. It is the format that the tensor cores of the RTX 50 graphics
  cards multiply, and at four and a half bits for a weight it is what
  lets the memory of such a card hold a large model.
- A product of matrices is a sum of integers. Every NVFP4 value is an
  integer times a power of two, so the products of values add up exactly.
  Nothing is rounded until a sum is complete, there is no order of
  additions in which two machines could differ, and a card may add in
  whatever order is fastest for it. A sum of floats offers none of this:
  its result depends on the order, and on whether a multiplication is
  fused with the addition that follows it, which no standard for graphics
  cards settles.
- A tensor core returns the exact sum of the 64 products of one
  instruction only while the scales of their four blocks lie close
  together. Beyond that it cuts the sum off in a way that is documented
  nowhere and was found by measurement. So a matrix keeps the scales of
  every four blocks within one exponent of each other, and the
  instruction is never asked for a sum that it would not return exactly.
- A card adds the results of its tensor cores as floats for as long as
  that is exact, and it knows when it is not: it adds twice, rounding
  down and rounding up, and the two sums are the same float only if the
  exact sum is one. Where they differ it goes on in integers. To take
  every result to an integer makes a product take about half as long
  again, and what is exact has no rounding to differ in.
- Whatever else the engine computes is defined in the same way: by
  integer arithmetic on the bits of the numbers, floats among them, so
  that a result is the same bits wherever it is computed. A card computes
  with its own floats only where those give these bits. Vulkan obliges a
  card to round an addition or a multiplication of floats correctly, but
  not to keep a result that is too small to be a normal float: of the
  four devices that this was tried with, three promise nothing about such
  a result. Division, square roots and exponentials are rounded
  differently from card to card.
- Between one product and the next the numbers are floats of 32 bits. A
  product ends in a sum that is rounded to one, and two mantissas of 24
  bits are multiplied exactly in integers of 64 bits, which are the
  widest that every card has. A float too small to have a whole mantissa
  counts as zero, and one that is not finite as the largest: so every
  result is a number, and none depends on what a card makes of the floats
  at the two ends.
- A sum and a square of floats are the floats nearest to the exact
  numbers. A square root, a cosine and an exponential are not asked to
  be: which float is nearest to such a number can take any number of its
  digits to tell. Each is what a few fixed steps in integers come to,
  which is the same on every machine, and the steps are chosen to end
  within about the last bit of a float from the true number: what is
  divided by a root mean square within 2^-23 of it, a cosine and a sine
  within 2^-28, and shares that come to one within 2^-23. For every angle
  and every power that the steps can be given, 2^32 of each, the result
  was compared with that of the C library.
- What training brings back through these functions is defined in the
  same way. A product and a difference of two floats are the nearest
  floats. The sum of the products of two vectors of floats, which the way
  back through a root mean square and through shares takes, is not asked
  to be: the exact sum has no room in integers of 64 bits. Every product
  is brought to the exponent of the largest and cut off 36 bits below it,
  and what is left is added up in integers. No order of the additions
  changes that sum, and it is within 2^-36 of the largest product for
  each product that it adds.
- What training brings back to a layer, the gradients, is rounded to the
  format at random: a number becomes one of the two values that it lies
  between, the nearer of them the more often, and so is right on average.
  Rounded to the nearest value, what is small in a gradient is lost in
  every step alike: a small model of bytes that came to a loss of 1.61 in
  floats and of 1.68 with random rounding stayed at 1.91. The numbers
  that decide come from ChaCha20 under a key, so every machine rounds in
  the same way, and a step is computed again to the same bytes.
- The weights of a layer are multiplied from both sides: with what the
  layer is given, and with what training brings back to it. So a scale of
  the weights is shared by a tile of sixteen elements in each of sixteen
  vectors, and the matrix the other way round is a matrix of the format
  with the same numbers. The way back then differentiates what the way
  forward computed. In the same model the tiles cost nothing that was
  measurable: it came to 1.68 with them and without.
- What a layer is given is quantized in the same way on the way forward,
  with its scales shared by tiles, and so is everything that attention
  multiplies. The way back then multiplies with the very matrices of the
  way forward, the other way round, and what a layer was given is kept in
  the format and not as floats, at a seventh of the memory. A tile holds
  sixteen places of a sequence, and the format keeps the scales of four
  tiles close together: so a sequence is a multiple of 64 tokens, and the
  numbers of a place depend a little on the places that share its tiles,
  later ones among them. The model does not come to rely on that. Six
  runs of the small model, in the form that the engine has, came to 1.660
  on average so, where two runs without such tiles came to 1.647 and
  1.654. The six models came to 1.663 when they were run without the
  tiles that they were trained with, every vector quantized by itself: a
  single one up to 0.02 more or less than with them, about as far as two
  runs of one kind are apart.
- The way back of a product takes the gradient of the product twice,
  each time rounded by numbers of its own: as it is, to multiply with the
  weights the other way round, and the other way round, to multiply with
  what the layer was given. A scale of the format lies along a vector, so
  the two are two matrices. The numbers that decide the rounding are
  named by the block, the sequence and the head, and the matrix, under
  the key of the step: no two gradients are rounded by the same.
- What a block computed on the way forward is computed again on the way
  back, from the vectors that went into the block. Those are all that is
  kept between the two ways, four bytes for a number of a place and a
  block: about a tenth of what the way back takes from the way forward,
  at a third more products for a step. A machine with the memory may keep
  it all and compute the same bytes.
- The loss of a step is the sum over its places and not their mean. The
  gradients of two sets of sequences then add up to those of both, and
  the rule of the step does not ask how large gradients are.
- The code for the processor is the definition. It is portable C that
  computes in integers, and what a graphics card computes is right if it
  is what that code computes.
- No vendor is assumed. The cards of the RTX 50 series are driven through
  NVIDIA's driver, by code in its assembly language that is kept in this
  repository, since their tensor cores are reached in no other way. Every
  other card is driven through Vulkan, which the drivers of all vendors
  implement.
- A card that is driven through Vulkan has version 1.3 of it and integers
  of 64 bits. That version obliges every driver to what the engine builds
  on: memory that a program reaches by its address, and an instruction
  for the sum of the products of the four bytes of two words. With that
  instruction a product of matrices is computed in integers from end to
  end, twice an element being a byte.
- A program for such a card is built by code in this repository,
  instruction by instruction, when a card first runs it. It is not
  written in a shading language: that would take the compiler of another
  project to build FlowCoin, or leave its output here as numbers that
  nobody reads.
- Such a program computes the place of a number in the memory of its
  card itself, in integers of 64 bits, and asks the driver for no more
  than the number at an address. What a driver makes of an index into
  memory is its own. NVIDIA's counts the bytes that an index comes to in
  32 bits, also where the index has 64: on two RTX 5090 through Vulkan,
  a number more than 4 GiB after the address that a program was given
  was read and written less than 4 GiB after it, and the results of a
  product that take more than 4 GiB came out wrong.
- A program that needs nothing of a card but its integers is written
  once, for every card, in the language of none: as a list of steps,
  each an operation on integers, a number of the card's memory that is
  read or written, a loop or a condition. Each way of driving a card has
  code of its own that writes the list out, the one in the assembly
  language of NVIDIA's driver and the other as a module for Vulkan, and
  neither reads what the other wrote. Only what the driver's language
  alone reaches, the tensor cores, is written in it by hand. Two
  descriptions of a computation agree as far as the tests of that
  computation go. One agrees with itself, and what has to be right
  beside it is the writing out, which every program shares. At first the
  list was the module for Vulkan itself, which the code for NVIDIA's
  cards put into their language: the one way of driving a card then
  depended on the code and on the language of the other, and so would a
  third have. A sum of floats that is written so takes 8 ps a float on
  an RTX 5090 in the driver's language, and 10 to 11 through Vulkan.
- The tensor cores are not used through Vulkan. What Vulkan offers of
  them multiplies matrices of bytes and of floats, not of NVFP4 with its
  scale for every sixteen elements. A product of NVFP4 takes three of
  its multiplications of bytes, and on an RTX 5090, where one of them was
  measured, the three come to more time than the product in integers.
- A matrix lies in the memory of every card in one form, at four and a
  half bits for an element, whichever way the card is driven.
- A step of training runs on a card from end to end. The matrices that
  are made of floats, their products, what is computed between two
  products and what training brings back lie in the memory of the card,
  and nothing passes through the processor on the way but the tokens: a
  card that handed its numbers to the processor between two products
  would wait for it. What the heads of attention compute is computed
  for all heads of all sequences by one program at a time, and the
  exponent of a matrix that a card makes stays on the card, where the
  next program reads it. To start a program costs a card more than a
  head does: the products of 256 heads, 256 vectors by 256 of 64
  numbers each, take an RTX 5090 43 fs a multiplication by one program
  and 2.7 ps one head at a time. A step of a model of two blocks, 256
  numbers wide, on four sequences of 256 tokens takes that card 2.6 ms,
  and one core of the processor 365.
- The library of a driver is opened while the program runs, on a machine
  that has it. Nothing of a vendor is needed to build FlowCoin, and a
  machine without a card computes the same bytes on its processor.

## The model

What the engine trains is a model of text: from the tokens before a place
it says which token is likely to follow. It is built of blocks, each with
two halves. The first half is attention, by which a place reads from the
places before it, in heads of 64 numbers. The second half computes on
what was read, with two matrices. What goes into either half is first
divided by its root mean square, and so is what the last matrix turns
into the scores of the tokens.

The choices below were measured with a small model of bytes outside the
repository, 128 numbers wide with three blocks, by its loss on text that
it was not trained on after 2000 steps. Two runs of one kind differ by
up to 0.015.

- Between the two matrices of a block stands the square of what is above
  zero. A square is an exact multiplication: the function needs no table
  and no exponential, and on a card it is a comparison and a
  multiplication for an element. The small model learned as well with it
  as with the gated form of three matrices that current models have,
  1.65 either way with every product in the format and 1.58 in floats,
  and better than with the plain forms of two that are in use, 1.68.
- A token knows its place by a turn of the numbers that attention
  compares, by angles of the place. No table of places is learned, so
  the length of what a model reads is not fixed by one and can grow with
  the model. At the 64 tokens of the small model a table did as well.
- A number takes one term of the format wherever the engine multiplies,
  four and a half bits. The small model came to 1.68 so, where floats
  came to 1.61. With a second term for every number, which holds what
  the first left over, it came to 1.61 as well, at twice the memory of
  the weights and four times the products; a second term for the weights
  alone, or for what they are multiplied with alone, gained 0.01. So the
  number of terms of each place of a model is a parameter of the engine,
  one to begin with, and whether a place gets a second is decided by
  measurements on a larger model. A second term is a matrix of what the
  first left of the numbers. A product of two places is then the products
  of their terms, each rounded to a float as a product is, added up in a
  fixed order.
- While a model is trained its weights are kept exactly, beside the
  matrices of the format that are made of them for every step. A model
  that had the matrices alone, and rounded every change of a weight into
  them at random, did not learn at all.
- The weights that are kept, and the two means that training keeps for
  each of them, are floats of 32 bits. A step changes them by the rule
  that is known as Adam, in twelve operations for a weight, each the
  float nearest to the exact number: sums, products, a quotient and a
  square root. The quotient and the root of floats are found exactly in
  integers of 64 bits, so nothing in a step is left to steps of some
  accuracy. Three runs of the small model came to 1.657, 1.662 and 1.673
  so, and three with doubles in their place to 1.649, 1.660 and 1.660:
  no further apart than runs of one kind are.

## Code

- The language is C23 as ISO defines it, in `.h` and `.c` files. C puts
  nothing between the source and the machine that the source does not
  spell out: no hidden call, allocation or initialization. Consensus code
  and constant-time cryptography both have to be read that closely. What
  goes beyond the standard is confined to code that is compiled for one
  architecture or one operating system: vector instructions and their
  detection, which have a portable equivalent; the clearing of registers,
  which C has no words for; and the opening of a graphics driver's
  library, without which a machine has no cards.
- The code lies in a directory for each part of the system: `base`,
  which every other part stands on, `crypto`, `net`, `chain`, which
  holds the rules of the ledger, and `engine`, which trains the model
  and runs it. `SQIsign` and `LMDB` are not of this code: they are the
  library of the signature's authors and the database of the unspent
  outputs, each as its authors published it. A file is included by its
  path from the root, so where one part uses another, the line says so.
  Tests, known answers and benchmarks are in `test/`, with a directory
  for each module, and documents in `doc/`.
- A module has a header with what it offers and portable code that
  defines every result. Its other implementations return the same bytes,
  and the fastest that the machine supports is chosen when the program
  runs.
- A cryptographic primitive is one file that holds all of them: the
  portable code and the code for the vector instructions of a processor
  share one description of the algorithm and are read against each other.
- The library of SQIsign is built by the build of this repository and
  not by its own, which makes three parameter sets with their tests
  and programs: from here the files are compiled that its build takes
  for the one set of FlowCoin, with the definitions and the options
  that its build gives them. It is then joined into one object in which
  only the five functions of its header keep their names: it has a
  Keccak of its own whose functions are named as those of this code
  are. Its known answers, the keys and the signatures that its authors
  submitted to NIST, are made again by its own program whenever the
  tests run.
- A module of the engine keeps them apart, a file for each, in the
  directory of the back end that runs it: `cpu`, `cuda`, `vulkan`. They
  are written in languages of their own there, the instructions of a
  processor, the assembly language of NVIDIA's cards and a builder of
  SPIR-V, and in one file with these the code that defines the result was
  hard to find. A new operation is one more file in each back end, and a
  new kind of processor is one more directory.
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
