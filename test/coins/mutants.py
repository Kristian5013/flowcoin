# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""The mutants of the coins for mutate.py: coins.c, changed mechanically,
and the numbers in coins.h."""

import mutate

STAGES = [mutate.RELEASE, mutate.SANITIZERS, mutate.GENERIC]
SUITES = "coins"

# One name put for another of its kind.
NAMES = {
    # Where the parts of a record lie, and how long they are.
    "COINS_KEY_BYTES": ["TRANSACTION_ID_BYTES"],
    "COINS_HEIGHT_AT": ["COINS_CREATED_AT"],
    "COINS_CREATED_AT": ["COINS_HEIGHT_AT"],
    "COINS_MADE_BYTES": ["COINS_COIN_BYTES"],
    "COINS_COIN_BYTES": ["TRANSACTION_OUTPUT_BYTES", "COINS_MADE_BYTES"],
    "COINS_STATE_BYTES": ["COINS_COIN_BYTES"],
    "COINS_FIRST_AT": ["BLOCK_HEADER_BYTES"],
    "TRANSACTION_OUTPUT_BYTES": ["COINS_COIN_BYTES"],
    "TRANSACTION_ID_BYTES": ["BLOCK_NONCE_BYTES"],
    "TRANSACTION_DIGEST_BYTES": ["BLOCK_NONCE_BYTES"],
    "BLOCK_ID_BYTES": ["BLOCK_NONCE_BYTES"],
    # The tables, and the two identifiers of where the coins stand.
    "unspent": ["spent"],
    "spent": ["unspent", "state"],
    "state": ["spent"],
    "coins_unspent_named": ["coins_spent_named"],
    "coins_spent_named": ["coins_state_named"],
    "coins_state_named": ["coins_unspent_named"],
    "first": ["last"],
    "last": ["first"],
    # What is counted.
    "fee": ["fees"],
    "fees": ["fee", "found"],
    "found": ["fees"],
    "met": ["made"],
    "made": ["met"],
    "BLOCK_COINS_ALL": ["BLOCK_COINS"],
    "height": ["of_height", "age"],
    "of_height": ["height"],
    "age": ["height"],
    "taken": ["left"],
    "left": ["taken"],
    "spent_len": ["taken_len"],
    "taken_len": ["spent_len"],
    "transaction": ["first"],
    "key": ["held"],
    "held": ["key"],
    # The answers, and what LMDB is asked and answers.
    "COINS_DONE": ["COINS_REFUSED"],
    "COINS_REFUSED": ["COINS_FAILED", "COINS_DONE"],
    "COINS_FAILED": ["COINS_REFUSED"],
    "true": ["false"],
    "false": ["true"],
    "MDB_NOTFOUND": ["MDB_KEYEXIST"],
    "MDB_NOOVERWRITE": ["MDB_NODUPDATA"],
    "MDB_NEXT": ["MDB_PREV"],
    "MDB_CREATE": ["MDB_NODUPDATA"],
    "store32_le": ["store32_be"],
    "store32_be": ["store32_le"],
    "load32_le": ["load32_be"],
}

# The mutants that are expected to pass, with the reason for each.
FLAGS = ("LMDB takes of the flags of a transaction the one that it knows, which says that the "
         "transaction only reads, and 1 is not it")
OVERWRITTEN = ("the five bytes more are those that follow the output where it is read, and the "
               "height and the mark are written over them")
EQUIVALENT = [
    ("if (mdb_env_set_maxdbs(environment, 3) != 0 ||", "3 -> 4",
     "room for a table more than there are"),
    ("mdb_txn_begin(environment, nullptr, 0, &writing) != 0) {", "0 -> 1 #1", FLAGS),
    ("if (mdb_txn_begin(coins->environment, nullptr, 0, &writing) != 0) {", "0 -> 1 #1", FLAGS),
    ("memcpy(coin, transaction_output(transaction, i), TRANSACTION_OUTPUT_BYTES);",
     "TRANSACTION_OUTPUT_BYTES -> COINS_COIN_BYTES", OVERWRITTEN),
    ("memcpy(coin, spent + (size_t)n * TRANSACTION_OUTPUT_BYTES, TRANSACTION_OUTPUT_BYTES);",
     "TRANSACTION_OUTPUT_BYTES -> COINS_COIN_BYTES #2", OVERWRITTEN),
]

mutate.mechanical("chain/coins.c", STAGES, SUITES, NAMES, EQUIVALENT)

# The numbers of the interface.
HEADER = mutate.Region("chain/coins.h")
for other in (99, 101):
    mutate.add("coins.h: COINS_MATURITY = %d" % other, "chain/coins.h",
               HEADER.sub("COINS_MATURITY = 100,", "COINS_MATURITY = %d," % other), STAGES,
               SUITES)
for other in (4, 6):
    mutate.add("coins.h: a coin of %d bytes beside its output" % other, "chain/coins.h",
               HEADER.sub("COINS_COIN_BYTES = TRANSACTION_OUTPUT_BYTES + 5,",
                          "COINS_COIN_BYTES = TRANSACTION_OUTPUT_BYTES + %d," % other), STAGES,
               SUITES)
for name, line in (("COINS_INPUTS_MAX",
                    "COINS_INPUTS_MAX = BLOCK_IDENTIFIED_MAX / TRANSACTION_INPUT_BYTES"),
                   ("COINS_SPENT_BYTES",
                    "COINS_SPENT_BYTES = COINS_INPUTS_MAX * COINS_COIN_BYTES")):
    for other in ("+ 1", "- 1"):
        mutate.add("coins.h: %s %s" % (name, other), "chain/coins.h",
                   HEADER.sub(line + ",", "%s %s," % (line, other)), STAGES, SUITES)
mutate.add("coins.h: memory for eight bytes less than a block spends", "chain/coins.h",
           HEADER.sub("uint8_t work[COINS_SPENT_BYTES];", "uint8_t work[COINS_SPENT_BYTES - 8];"),
           STAGES, SUITES)
