# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""The mutants of blocks for mutate.py: block.c, changed mechanically, and
the numbers in block.h."""

import mutate

STAGES = [mutate.RELEASE, mutate.SANITIZERS, mutate.GENERIC]
SUITES = "block"

# One name put for another of its kind.
NAMES = {
    "BLOCK_HEIGHT_AT": ["BLOCK_TARGET_AT"],
    "BLOCK_PREVIOUS_AT": ["BLOCK_TRANSACTIONS_AT"],
    "BLOCK_TIME_AT": ["BLOCK_TARGET_AT"],
    "BLOCK_TARGET_AT": ["BLOCK_HEIGHT_AT", "BLOCK_TIME_AT"],
    "BLOCK_TRANSACTIONS_AT": ["BLOCK_WITNESSES_AT", "BLOCK_PREVIOUS_AT"],
    "BLOCK_WITNESSES_AT": ["BLOCK_TRANSACTIONS_AT"],
    "BLOCK_NONCE_AT": ["BLOCK_WITNESSES_AT"],
    "BLOCK_HEADER_BYTES": ["BLOCK_NONCE_AT"],
    "BLOCK_COUNT_BYTES": ["BLOCK_PREVIOUS_AT"],
    "BLOCK_ID_BYTES": ["BLOCK_NONCE_BYTES"],
    "BLOCK_NONCE_BYTES": ["BLOCK_ID_BYTES"],
    "BLOCK_COINS": ["BLOCK_HALVING"],
    "BLOCK_HALVING": ["BLOCK_VERSION"],
    "block_named": ["block_tree_named"],
    "block_tree_named": ["block_named"],
    "ids": ["wholes"],
    "wholes": ["ids"],
    "left": ["right"],
    "right": ["left"],
    "previous": ["transactions"],
    "transactions": ["witnesses"],
    "witnesses": ["transactions"],
    "transaction_id": ["transaction_whole"],
    "transaction_whole": ["transaction_id"],
    "height": ["halvings", "target"],
    "target": ["height"],
    "halvings": ["height"],
    "store32_le": ["store32_be"],
    "store64_le": ["store64_be"],
}

# The mutants that are expected to pass, with the reason for each.
SHORT = ("bytes that are refused so are a header and a number with less after them than a "
         "transaction takes, and a block has a transaction: what follows refuses them")
EQUIVALENT = [
    ("if (len < BLOCK_HEADER_BYTES + BLOCK_COUNT_BYTES || len > BLOCK_BYTES_MAX ||", "< -> <=",
     SHORT),
    ("if (len < BLOCK_HEADER_BYTES + BLOCK_COUNT_BYTES || len > BLOCK_BYTES_MAX ||",
     "BLOCK_COUNT_BYTES -> BLOCK_PREVIOUS_AT", SHORT),
    ("return height == 0 || halvings >= 64 ? 0 : BLOCK_COINS >> halvings;", "64 -> 63",
     "fifty coins are fewer than 2^33 units, so nothing is left of them after 63 halvings, "
     "whether they are moved by so many bits or not"),
]

mutate.mechanical("chain/block.c", STAGES, SUITES, NAMES, EQUIVALENT)

# The numbers of the interface.
HEADER = mutate.Region("chain/block.h")
for name, value in (("BLOCK_VERSION", "1"), ("BLOCK_HALVING", "210000"),
                    ("BLOCK_ID_BYTES", "64"), ("BLOCK_NONCE_BYTES", "16"),
                    ("BLOCK_HEADER_BYTES", "228"), ("BLOCK_BYTES_MAX", "4194304"),
                    ("BLOCK_IDENTIFIED_MAX", "1048576")):
    for other in (int(value) + 1, int(value) - 1):
        mutate.add("block.h: %s = %d" % (name, other), "chain/block.h",
                   HEADER.sub("%s = %s," % (name, value), "%s = %d," % (name, other)), STAGES,
                   SUITES)
for name, value in (("BLOCK_COINS", 5000000000), ("BLOCK_COINS_ALL", 2099994997690000)):
    for other in (value + 1, value - 1):
        mutate.add("block.h: %s = %d" % (name, other), "chain/block.h",
                   HEADER.sub("%s = UINT64_C(%d)," % (name, value),
                              "%s = UINT64_C(%d)," % (name, other)), STAGES, SUITES)
mutate.add("block.h: a tree of 31 places", "chain/block.h",
           HEADER.sub("uint8_t kept[32][BLOCK_ID_BYTES];", "uint8_t kept[31][BLOCK_ID_BYTES];"),
           STAGES, SUITES)
mutate.add("block.h: a tree of 33 places", "chain/block.h",
           HEADER.sub("uint8_t kept[32][BLOCK_ID_BYTES];", "uint8_t kept[33][BLOCK_ID_BYTES];"),
           STAGES, SUITES, "a larger array")
