// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef CARD_PTX_H
#define CARD_PTX_H

#include "engine/vulkan/spirv.h"

#include <stddef.h>

// An entry in PTX from the entry that a program builds.
//
// A program that needs nothing of a card but its integers is written once,
// as a function that builds an entry from the operations of
// vulkan/spirv.h. A card of the SPIR-V kind is given the words that the
// function builds. A card of the PTX kind is given a text that says the
// same, instruction for instruction: what is here turns the words into
// that text. So both kinds of card run one description of the program,
// and a text in PTX is written by hand only for what PTX alone has, the
// tensor cores.
//
// The text is for the instructions that spirv.c builds and for no other
// module of SPIR-V: a value is a register, a variable is a register that
// is written again, a place that is jumped to is a label, and the words
// that a block shares are an array of the block.

enum : size_t {
    // The most bytes of a text, the zero at its end included. A module has
    // CARD_WORDS words at most, and nothing that a function of
    // vulkan/spirv.h adds to an entry becomes more than 19 bytes of text
    // for each word that it adds: the most for its words is a choice
    // between two values that are true or false, 110 bytes for six words.
    // With what a text begins with, that is less than 624000 bytes and
    // the name of the entry.
    CARD_PTX_BYTES = (size_t)1 << 20,
};

// Writes the text of a module in PTX, with its entry under the given name,
// and returns the bytes of it without the zero at its end. `text` has
// room for CARD_PTX_BYTES.
//
// The module is one that card_module_take() gave and that is not given
// back yet: what the numbers of a module stand for is noted in one place,
// which is taken with the module.
size_t card_ptx(char *text, const struct card_module *module, const char *entry);

#endif
