# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""The mutants of transactions for mutate.py: transaction.c, changed
mechanically, and the numbers in transaction.h."""

import mutate

STAGES = [mutate.RELEASE, mutate.SANITIZERS, mutate.GENERIC]
SUITES = "transaction"

# One name put for another of its kind.
NAMES = {
    "TRANSACTION_HEIGHT_AT": ["TRANSACTION_INPUTS_AT"],
    "TRANSACTION_INPUTS_AT": ["TRANSACTION_OUTPUTS_AT", "TRANSACTION_HEIGHT_AT"],
    "TRANSACTION_OUTPUTS_AT": ["TRANSACTION_INPUTS_AT"],
    "TRANSACTION_INDEX_AT": ["TRANSACTION_AGE_AT"],
    "TRANSACTION_AGE_AT": ["TRANSACTION_INDEX_AT"],
    "TRANSACTION_FORM_AT": ["TRANSACTION_DIGEST_AT"],
    "TRANSACTION_DIGEST_AT": ["TRANSACTION_FORM_AT"],
    "TRANSACTION_INPUT_BYTES": ["TRANSACTION_OUTPUT_BYTES"],
    "TRANSACTION_OUTPUT_BYTES": ["TRANSACTION_INPUT_BYTES"],
    "TRANSACTION_HEAD_BYTES": ["TRANSACTION_WITNESSED_BYTES"],
    "TRANSACTION_WITNESSED_BYTES": ["TRANSACTION_HEAD_BYTES"],
    "TRANSACTION_SIGNATURE_BYTES": ["TRANSACTION_SQISIGN_BYTES"],
    "TRANSACTION_KEY_BYTES": ["TRANSACTION_SQISIGN_BYTES"],
    "TRANSACTION_SQISIGN_BYTES": ["TRANSACTION_KEY_BYTES"],
    "SCRIPT_PROGRAM_MAX": ["SCRIPT_GIVEN_MAX"],
    "SCRIPT_GIVEN_MAX": ["SCRIPT_PROGRAM_MAX"],
    "inputs": ["outputs"],
    "outputs": ["inputs"],
    "witnesses": ["signatures"],
    "signatures": ["witnesses"],
    "program_len": ["given_len"],
    "given_len": ["program_len"],
    "one": ["other"],
    "other": ["one"],
    "held": ["amount"],
    "transaction_named": ["transaction_signed_named"],
    "transaction_signed_named": ["transaction_whole_named"],
    "transaction_whole_named": ["transaction_named"],
    "store32_le": ["store32_be"],
    "store64_le": ["store64_be"],
}

# The mutants that are expected to pass, with the reason for each.
EQUIVALENT = [
    ("uint8_t wanted[TRANSACTION_SIGNATURES_MAX / 8] = {0};", "8 -> 7", "a larger array"),
    ("unsigned long long len = 0;", "0 -> 1",
     "the library of SQIsign writes the length wherever it returns zero, and the length is "
     "read nowhere else"),
    ("TRANSACTION_LEAST_BYTES = TRANSACTION_HEAD_BYTES + TRANSACTION_WITNESSED_BYTES,",
     "TRANSACTION_HEAD_BYTES -> TRANSACTION_WITNESSED_BYTES",
     "the numbers that are read before anything is known of a transaction take the 16 bytes "
     "that the sum then is, and bytes that are fewer than 24 are refused by the check after "
     "them, which the numbers before the witnesses have no room in"),
]

mutate.mechanical("chain/transaction.c", STAGES, SUITES, NAMES, EQUIVALENT)

# The numbers of the interface.
HEADER = mutate.Region("chain/transaction.h")
for name, value in (("TRANSACTION_VERSION", "1"), ("TRANSACTION_FORM_SCRIPT", "1"),
                    ("TRANSACTION_ID_BYTES", "64"), ("TRANSACTION_DIGEST_BYTES", "64"),
                    ("TRANSACTION_HEAD_BYTES", "16"), ("TRANSACTION_WITNESSED_BYTES", "8"),
                    ("TRANSACTION_INPUT_BYTES", "TRANSACTION_ID_BYTES + 8"),
                    ("TRANSACTION_OUTPUT_BYTES", "9 + TRANSACTION_DIGEST_BYTES"),
                    ("TRANSACTION_WITNESS_BYTES", "8"),
                    ("TRANSACTION_SECRET_BYTES", "549"),
                    ("TRANSACTION_SQISIGN_BYTES", "406"),
                    ("TRANSACTION_SIGNATURES_MAX", "4096")):
    for change in (" + 1", " - 1"):
        mutate.add("transaction.h: %s = %s%s" % (name, value, change), "chain/transaction.h",
                   HEADER.sub("%s = %s," % (name, value), "%s = %s%s," % (name, value, change)),
                   STAGES, SUITES)
