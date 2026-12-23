# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""The mutants of the transport for mutate.py: transport.c, changed
mechanically, the lengths in transport.h, and the work that has to stay
out of the functions that clear the stack behind it."""

import mutate

STAGES = [mutate.RELEASE, mutate.SANITIZERS, mutate.GENERIC]
SUITES = "transport"

# One name put for another of its kind.
NAMES = {
    # The purposes of a nonce and the states of a connection.
    "TRANSPORT_SEALS": ["TRANSPORT_SUCCEEDS"],
    "TRANSPORT_SUCCEEDS": ["TRANSPORT_SEALS"],
    "TRANSPORT_CLOSED": ["TRANSPORT_INITIATED", "TRANSPORT_OPEN"],
    "TRANSPORT_INITIATED": ["TRANSPORT_CLOSED", "TRANSPORT_OPEN"],
    "TRANSPORT_OPEN": ["TRANSPORT_INITIATED", "TRANSPORT_CLOSED"],
    # Lengths.
    "TRANSPORT_LENGTH_BYTES": ["CHACHAPOLY_TAG_BYTES"],
    "TRANSPORT_OVERHEAD": ["TRANSPORT_LENGTH_BYTES"],
    "TRANSPORT_CONTENTS_MAX": ["TRANSPORT_OVERHEAD"],
    "TRANSPORT_DERIVED": ["CHACHAPOLY_KEY_BYTES"],
    "CHACHAPOLY_NONCE_BYTES": ["CHACHAPOLY_TAG_BYTES"],
    "MLKEM_SHARED_SECRET_BYTES": ["MLKEM_SEED_BYTES"],
    # The two ends, the two directions and the two messages.
    "initiator": ["!initiator"],
    "from_initiator": ["to_initiator"],
    "to_initiator": ["from_initiator"],
    "sending": ["receiving"],
    "receiving": ["sending"],
    "initiation": ["response"],
    "response": ["initiation"],
    # What a direction holds, and what the work has at hand.
    "key": ["mask"],
    "mask": ["key"],
    "block": ["nonce"],
    "secret": ["derived"],
    "derived": ["secret"],
    "network": ["initiation"],
    "network_len": ["TRANSPORT_INITIATION_BYTES"],
    "packet": ["sealed"],
    "sealed": ["packet"],
    "contents": ["sealed"],
    "seed": ["initiation"],
    "len": ["packet_len"],
    "packet_len": ["len"],
    "opened": ["true"],
    "valid": ["true"],
    "true": ["false"],
    "false": ["true"],
    # The functions that are called.
    "store64_le": ["store32_le"],
    "store32_le": ["store64_le"],
    "cpu_wipe": ["cpu_wipe_shallow"],
    "cpu_wipe_shallow": ["cpu_wipe"],
    "mlkem_keygen": ["mlkem_decaps"],
    "keccak_absorb": ["keccak_squeeze"],
    "chachapoly_seal": ["chachapoly_open"],
    "transport_succeed": ["transport_wipe"],
}

# The mutants that are expected to pass, with the reason for each.
EQUIVALENT = [
    ("uint8_t block[64] = {0};", "64 -> 65",
     "a byte more of the key stream, which nothing reads"),
    ("uint8_t block[64] = {0};", "64 -> 63",
     "the key and the mask are the first 35 bytes of the block"),
    ("uint8_t nonce[CHACHAPOLY_NONCE_BYTES];",
     "CHACHAPOLY_NONCE_BYTES -> CHACHAPOLY_TAG_BYTES", "a larger array"),
    ("uint8_t secret[MLKEM_SHARED_SECRET_BYTES];",
     "MLKEM_SHARED_SECRET_BYTES -> MLKEM_SEED_BYTES", "a larger array"),
    ("assert(packet_len >= TRANSPORT_OVERHEAD &&",
     "TRANSPORT_OVERHEAD -> TRANSPORT_LENGTH_BYTES",
     "a length below the overhead fails the other half of the assertion as well, where the "
     "difference wraps around"),
]

mutate.mechanical("net/transport.c", STAGES, SUITES, NAMES, EQUIVALENT)

# What the code is not: the label of the key derivation is a string, which
# the mechanical mutants leave alone.
SOURCE = mutate.Region("net/transport.c")
LABEL = 'static const uint8_t transport_label[] = "FlowCoin transport v1";'
for what, other in (("another version", "FlowCoin transport v2"),
                    ("in other letters", "flowcoin transport v1"),
                    ("none", "")):
    mutate.add("the label of the key derivation: %s" % what, "net/transport.c",
               SOURCE.sub(LABEL, LABEL.replace("FlowCoin transport v1", other)), STAGES, SUITES)

# A caller may hand over the secret bytes of an exchange in the connection
# that they start, so a connection is written when they have been read.
mutate.add("initiate: the connection written before the seed is kept", "net/transport.c",
           SOURCE.sub("    memcpy(initiated.seed, seed, TRANSPORT_SEED_BYTES);\n"
                      "    *transport = initiated;\n",
                      "    *transport = initiated;\n"
                      "    memcpy(transport->seed, seed, TRANSPORT_SEED_BYTES);\n"),
           STAGES, SUITES)
mutate.add("respond: the connection written before the random bytes are used", "net/transport.c",
           SOURCE.sub("    if (!mlkem_encaps(response, secret, initiation, random)) {\n"
                      "        *transport = (struct transport){.state = TRANSPORT_CLOSED};\n"
                      "        return false;\n    }\n",
                      "    *transport = (struct transport){.state = TRANSPORT_CLOSED};\n"
                      "    if (!mlkem_encaps(response, secret, initiation, random)) {\n"
                      "        return false;\n    }\n"), STAGES, SUITES)

# The lengths of the interface, and the states.
HEADER = mutate.Region("net/transport.h")


def header(name, old, new, equivalent=None):
    mutate.add("transport.h: " + name, "net/transport.h", HEADER.sub(old, new), STAGES, SUITES,
               equivalent)


for name, value in (("TRANSPORT_INITIATION_BYTES", "MLKEM_ENCAPSULATION_KEY_BYTES"),
                    ("TRANSPORT_RESPONSE_BYTES", "MLKEM_CIPHERTEXT_BYTES"),
                    ("TRANSPORT_SEED_BYTES", "MLKEM_SEED_BYTES"),
                    ("TRANSPORT_RANDOM_BYTES", "MLKEM_RANDOM_BYTES"),
                    ("TRANSPORT_SESSION_BYTES", "32"), ("TRANSPORT_LENGTH_BYTES", "3")):
    for other in (value + " + 1", value + " - 1"):
        header("%s = %s" % (name, other), "%s = %s," % (name, value), "%s = %s," % (name, other))
OVERHEAD = "TRANSPORT_OVERHEAD = TRANSPORT_LENGTH_BYTES + CHACHAPOLY_TAG_BYTES,"
header("no tag in the overhead", OVERHEAD, "TRANSPORT_OVERHEAD = TRANSPORT_LENGTH_BYTES,")
header("a byte more of overhead", OVERHEAD, OVERHEAD.replace("BYTES,", "BYTES + 1,"))
LONGEST = "TRANSPORT_CONTENTS_MAX = ((size_t)1 << 8 * TRANSPORT_LENGTH_BYTES) - 1,"
header("contents of 2^24 bytes", LONGEST, LONGEST.replace(") - 1,", "),"))
header("contents of 2^24 - 2 bytes at most", LONGEST, LONGEST.replace(") - 1,", ") - 2,"))
header("contents of 2^16 - 1 bytes at most", LONGEST,
       LONGEST.replace("TRANSPORT_LENGTH_BYTES)", "(TRANSPORT_LENGTH_BYTES - 1))"))
header("the states: closed is not the first",
       "    TRANSPORT_CLOSED,\n", "    TRANSPORT_CLOSED = 1,\n")
header("the states: open before initiated",
       "    TRANSPORT_INITIATED,\n    // Packets are sealed and opened.\n    TRANSPORT_OPEN,\n",
       "    TRANSPORT_OPEN,\n    // Packets are sealed and opened.\n    TRANSPORT_INITIATED,\n",
       "the states are told apart by their names, and only the closed one has a number that is "
       "asserted: that of a connection of zeros")

# What is cleared behind an operation is the stack below the function that
# was called, so the work must not become part of that function. Where the
# function returns nothing, the build as released does not show it: there
# the function gives its frame back and jumps to the wipe, which then
# clears that frame as well. So these mutants also run in a build that is
# optimized less.
WORK_STAGES = [mutate.RELEASE, mutate.LESS_OPTIMIZED] + STAGES[1:]
OUT_OF_LINE = ("the compiler keeps a function with a frame of this size out of line by itself: "
               "the object code is the same with the attribute and without, at -O1, -O2, -O3 "
               "and -Os, in a generic build and with the sanitizers; the attribute makes a "
               "promise of it")
# A packet function has no key among its own variables. The keys are in the
# frames of what the work calls, the cipher and the step to the next key,
# and while the compiler keeps that step a function of its own, they lie
# below the caller wherever the work is. The attribute is for a compiler
# that decides otherwise, and the last two mutants are that compiler.
KEYS_BELOW = ("the keys are in the frames of the cipher and of transport_succeed(), which is "
              "a function of its own in these builds, so they lie below the frame that is "
              "not cleared; the mutant that inlines that step as well is caught")
WORKS = (
    ("transport_initiate_work", "[[gnu::noinline]] static void\ntransport_initiate_work(",
     OUT_OF_LINE, None),
    ("transport_respond_work", "[[gnu::noinline]] static bool\ntransport_respond_work(",
     None, None),
    ("transport_complete_work", "[[gnu::noinline]] static void\ntransport_complete_work(",
     OUT_OF_LINE, None),
    ("transport_seal_work", "[[gnu::noinline]] static void transport_seal_work(",
     KEYS_BELOW, KEYS_BELOW),
    ("transport_open_work", "[[gnu::noinline]] static bool transport_open_work(",
     KEYS_BELOW, KEYS_BELOW),
)
ATTRIBUTE = "[[gnu::noinline]] static "
INLINED = "[[gnu::always_inline]] static inline "
for worker, old, may, always in WORKS:
    mutate.add("%s: may be inlined" % worker, "net/transport.c",
               SOURCE.sub(old, "static " + old[len(ATTRIBUTE):]), WORK_STAGES, SUITES, may)
    mutate.add("%s: always inlined" % worker, "net/transport.c",
               SOURCE.sub(old, INLINED + old[len(ATTRIBUTE):]), WORK_STAGES, SUITES, always)
STEP = "static void transport_succeed("
for worker, old, _, _ in WORKS[3:]:
    mutate.add("%s: always inlined, and the step to the next key with it" % worker,
               "net/transport.c",
               SOURCE.all(lambda text, old=old: text.replace(old, INLINED + old[len(ATTRIBUTE):])
                          .replace(STEP, INLINED + STEP[len("static "):])),
               WORK_STAGES, SUITES)
