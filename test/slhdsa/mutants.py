# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""The mutants of SLH-DSA for mutate.py: slhdsa.c, changed mechanically, and
the lengths in slhdsa.h."""

import mutate

STAGES = [mutate.RELEASE, mutate.SANITIZERS, mutate.GENERIC]
SUITES = "slhdsa"

# One name put for another of its kind.
NAMES = {
    "ADRS_WOTS_HASH": ["ADRS_WOTS_PRF", "ADRS_WOTS_PK"],
    "ADRS_WOTS_PK": ["ADRS_WOTS_HASH", "ADRS_FORS_ROOTS"],
    "ADRS_TREE": ["ADRS_FORS_TREE", "ADRS_WOTS_HASH"],
    "ADRS_FORS_TREE": ["ADRS_TREE", "ADRS_FORS_PRF"],
    "ADRS_FORS_ROOTS": ["ADRS_WOTS_PK", "ADRS_FORS_TREE"],
    "ADRS_WOTS_PRF": ["ADRS_FORS_PRF", "ADRS_WOTS_HASH"],
    "ADRS_FORS_PRF": ["ADRS_WOTS_PRF", "ADRS_FORS_TREE"],
    "adrs_set_chain_address": ["adrs_set_hash_address", "adrs_set_key_pair_address"],
    "adrs_set_hash_address": ["adrs_set_chain_address"],
    "adrs_set_tree_height": ["adrs_set_tree_index"],
    "adrs_set_tree_index": ["adrs_set_tree_height", "adrs_set_key_pair_address"],
    "adrs_set_key_pair_address": ["adrs_set_chain_address"],
    "SLHDSA_F_BYTES": ["SLHDSA_H_BYTES", "SLHDSA_PREFIX_BYTES"],
    "SLHDSA_H_BYTES": ["SLHDSA_F_BYTES"],
    "SLHDSA_PREFIX_BYTES": ["SLHDSA_N", "SLHDSA_F_BYTES"],
    "WOTS_PK_BYTES": ["WOTS_BYTES"],
    "FORS_PK_BYTES": ["FORS_BYTES"],
    "XMSS_HEIGHT": ["FORS_HEIGHT"],
    "FORS_HEIGHT": ["XMSS_HEIGHT"],
    "WOTS_STEPS": ["WOTS_LEN"],
    "sk_seed": ["pk_seed", "sk_prf"],
    "sk_prf": ["sk_seed"],
    "pk_seed": ["sk_seed"],
    "msg_len": ["ctx_len"],
    "ctx_len": ["msg_len"],
    "shake256_batch": [],
}

# The mutants that are expected to pass, with the reason for each.
EQUIVALENT = [
    ("size_t longest = 0;", "0 -> 1",
     "differs only when no chain has a step, and then the one round planned gives no chain a turn"),
    ("if (steps[i] > longest)", "> -> >=", "assigns the value that is there"),
    ("if (plan->rounds < longest)", "< -> <=", "assigns the value that is there"),
    ("slhdsa_input(work->prf[k], prefix, ADRS_WOTS_PRF, 0);", "0 -> 1",
     "wots_leaves sets the key pair address before every use"),
    ("slhdsa_input(work->f[k], prefix, ADRS_WOTS_HASH, 0);", "0 -> 1",
     "wots_leaves sets the key pair address before every use"),
    ("slhdsa_input(work->ends[k], prefix, ADRS_WOTS_PK, 0);", "0 -> 1",
     "wots_leaves sets the key pair address before every use"),
    ("TREE_PARTS = (size_t)1 << (FORS_HEIGHT - TREE_PART_HEIGHT)", "1 -> 2",
     "only the size of an array, which becomes larger"),
    ("uint8_t h[1][SLHDSA_H_BYTES];", "1 -> 2", "a larger array"),
    ("uint8_t prf[SLHDSA_BATCH][SLHDSA_F_BYTES];", "SLHDSA_F_BYTES -> SLHDSA_H_BYTES",
     "a larger array"),
    ("uint8_t f[SLHDSA_BATCH][SLHDSA_F_BYTES];", "SLHDSA_F_BYTES -> SLHDSA_H_BYTES",
     "a larger array"),
    ("uint8_t f[FORS_TREES][SLHDSA_F_BYTES];", "SLHDSA_F_BYTES -> SLHDSA_H_BYTES",
     "a larger array"),
    ("uint8_t start[SLHDSA_PREFIX_BYTES];", "SLHDSA_PREFIX_BYTES -> SLHDSA_F_BYTES",
     "a larger array"),
    ("uint8_t prefix[SLHDSA_PREFIX_BYTES];", "SLHDSA_PREFIX_BYTES -> SLHDSA_F_BYTES",
     "a larger array"),
    ("for (size_t height = from; height < to; height++)", "< -> <=",
     "the extra level has one node and hashes nothing; the node of a path that it may copy "
     "is the one that the reduction of the roots copies to the same place"),
    ("for (size_t done = 0; done < count; done += SLHDSA_BATCH)", "< -> <=",
     "the extra turn is a group of no hashes"),
    ("const size_t group = count - done < SLHDSA_BATCH ? count - done : SLHDSA_BATCH;", "< -> <=",
     "both sides give 8 where they differ"),
    ("const size_t group = count - done < SLHDSA_BATCH ? count - done : SLHDSA_BATCH;", "- -> +",
     "the nodes of a level are a power of two: below 8 nothing is done yet, from 8 on every "
     "group is full"),
    ("uint32_t total = 0;", "0 -> 1",
     "the bit stays above the bits that are still to be taken, and the mask drops it"),
    ("while (bits < FORS_HEIGHT)", "< -> <=",
     "reads a byte one index early, where it would be read next anyway; the indices take the "
     "same bits and the same 39 bytes are read"),
    ("total = total << 8 | *in++;", "| -> ^", "the low byte is zero after the shift"),
    ("*tree = *tree << 8 | *in++;", "| -> ^", "the low byte is zero after the shift"),
    ("xmss_tree(root, nullptr, 0, sk_seed, prefix);", "0 -> 1",
     "the leaf is used for the authentication path only, and none is asked for"),
]

mutate.mechanical("crypto/slhdsa.c", STAGES, SUITES, NAMES, EQUIVALENT)

# The lengths of the interface.
HEADER = mutate.Region("crypto/slhdsa.h")
for name, value in (("SLHDSA_SEED_BYTES", 96), ("SLHDSA_PUBLIC_KEY_BYTES", 64),
                    ("SLHDSA_SECRET_KEY_BYTES", 128), ("SLHDSA_SIGNATURE_BYTES", 29792),
                    ("SLHDSA_ADDRND_BYTES", 32), ("SLHDSA_CONTEXT_MAX", 255)):
    for other in (value + 1, value - 1):
        mutate.add("slhdsa.h: %s = %d" % (name, other), "crypto/slhdsa.h",
                   HEADER.sub("%s = %d," % (name, value), "%s = %d," % (name, other)), STAGES,
                   SUITES)

# What is cleared behind an operation is the stack below the function that
# was called, so the work must not become part of that function. The build
# as released does not show it: there the function gives its frame back
# and jumps to cpu_wipe(), which then clears that frame as well. So these
# mutants also run in a build that is optimized less.
WORK_STAGES = [mutate.RELEASE, mutate.LESS_OPTIMIZED] + STAGES[1:]
OUT_OF_LINE = ("the compiler keeps a function of this size out of line by itself: the object "
               "code is the same with the attribute and without, at -O1, -O2, -O3 and -Os and "
               "in a generic build; the attribute makes a promise of it")
SOURCE = mutate.Region("crypto/slhdsa.c")
for worker in ("slhdsa_keygen_work", "slhdsa_sign_work"):
    old = "[[gnu::noinline]] static void %s(" % worker
    mutate.add("%s: may be inlined" % worker, "crypto/slhdsa.c",
               SOURCE.sub(old, "static void %s(" % worker), WORK_STAGES, SUITES,
               OUT_OF_LINE if worker == "slhdsa_sign_work" else None)
    mutate.add("%s: always inlined" % worker, "crypto/slhdsa.c",
               SOURCE.sub(old, "[[gnu::always_inline]] static inline void %s(" % worker),
               WORK_STAGES, SUITES)
