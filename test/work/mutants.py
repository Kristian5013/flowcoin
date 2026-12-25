# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""The mutants of the proof of work for mutate.py: work.c, changed
mechanically, and the numbers in work.h."""

import mutate

STAGES = [mutate.RELEASE, mutate.SANITIZERS, mutate.GENERIC]
SUITES = "work"

# One name put for another of its kind.
NAMES = {
    "len": ["limit_len", "bytes"],
    "limit_len": ["len"],
    "high": ["limit_high"],
    "limit_high": ["high"],
    "form": ["limit"],
    "limit": ["form", "changed"],
    "changed": ["limit"],
    "bytes": ["len", "grown"],
    "grown": ["bytes", "len"],
    "seconds": ["meant"],
    "meant": ["seconds"],
    "total": ["work"],
    "work": ["total", "sum"],
    "sum": ["total"],
    "WORK_BYTES": ["WORK_PERIOD"],
    "WORK_PERIOD": ["WORK_SPACING"],
    "WORK_SPACING": ["WORK_PERIOD"],
    "WORK_HARDEST": ["limit"],
}

# The mutants that are expected to pass, with the reason for each.
SAME = "assigns the value that is there"
EQUIVALENT = [
    ("uint8_t target[WORK_BYTES];", "WORK_BYTES -> WORK_PERIOD", "a larger array"),
    ("if (seconds < meant / 4) {", "< -> <=", SAME),
    ("if (seconds > meant * 4) {", "> -> >=", SAME),
    ("return changed > limit ? limit : changed;", "> -> >=",
     "differs where the two are the same form, and then either is the result"),
]

mutate.mechanical("chain/work.c", STAGES, SUITES, NAMES, EQUIVALENT)

# The numbers of the interface.
HEADER = mutate.Region("chain/work.h")
for name, value in (("WORK_BYTES", "64"), ("WORK_PERIOD", "2016"), ("WORK_SPACING", "600")):
    for other in (int(value) + 1, int(value) - 1):
        mutate.add("work.h: %s = %d" % (name, other), "chain/work.h",
                   HEADER.sub("%s = %s," % (name, value), "%s = %d," % (name, other)), STAGES,
                   SUITES)
for other in ("0x03010001", "0x0300ffff", "0x04010000", "0x02010000"):
    mutate.add("work.h: WORK_HARDEST = %s" % other, "chain/work.h",
               HEADER.sub("WORK_HARDEST = UINT32_C(0x03010000),",
                          "WORK_HARDEST = UINT32_C(%s)," % other), STAGES, SUITES)
