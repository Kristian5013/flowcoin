# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""The mutants of the graphics cards for mutate.py: card.c and the numbers
of card.h, changed mechanically.

Most of them are caught by the tests that put a driver of their own under
the code. Those in the code that finds the driver of the machine are caught
only on a machine with a card, whose tests are told how many cards to find:
FLOWCOIN_CARDS in the environment, see test/check.h."""

import mutate

# The code is the same for every processor.
STAGES = [mutate.RELEASE, mutate.SANITIZERS]
SUITES = "card"

# One name put for another of its kind.
NAMES = {
    "CARD_DRIVER_GENERATION": ["CARD_DRIVER_REVISION"],
    "CARD_DRIVER_REVISION": ["CARD_DRIVER_GENERATION"],
    "CARD_GENERATION": ["CARD_REVISION"],
    "CARD_REVISION": ["CARD_GENERATION"],
    "CARD_BLOCKS": ["CARD_THREADS"],
    "CARD_THREADS": ["CARD_BLOCKS"],
    "generation": ["revision"],
    "revision": ["generation"],
    "card_enter": ["card_leave"],
    "card_leave": ["card_enter"],
    "module": ["function"],
    "function": ["module"],
    "program": ["name"],
    "blocks": ["threads"],
    "threads": ["blocks"],
    "address": ["bytes"],
    "at": ["bytes"],
    "ordinal": ["devices"],
    "context": ["current"],
    "true": ["false"],
    "false": ["true"],
}

EQUIVALENT = [
    ("for (size_t i = 0; i < sizeof card_driver_names / sizeof card_driver_names[0]; i++) {",
     "0 -> 1 #2", "every element of the array has one size"),
    ("*card = (struct card){0};", "0 -> 1",
     "the one is the first byte of the name, which the driver writes over; where it does "
     "not, the card is cleared again", "card_open", 1),
    ("void *const library = dlopen(CARD_DRIVER, RTLD_NOW | RTLD_LOCAL);", "| -> ^",
     "the two share no bit"),
    ("card->context = context;", "context -> current #2",
     "the context that the driver takes from the thread is the one that it has just made "
     "current there, the new one"),
]

# The functions of the driver are declared first, and no name is put for
# another there: a declaration says the same under any names of its
# parameters.
DECLARED = "static struct card_driver card_driver;"

mutate.mechanical("card.c", STAGES, SUITES, {}, [], end=DECLARED)
mutate.mechanical("card.c", STAGES, SUITES, NAMES, EQUIVALENT, begin=DECLARED)
mutate.mechanical("card.h", STAGES, SUITES, {}, [])
