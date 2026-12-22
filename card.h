// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef CARD_H
#define CARD_H

#include <stddef.h>
#include <stdint.h>

// Graphics cards: which of them the machine has, the memory of a card, and
// the programs that run on one.
//
// Whatever a card computes for this library the processor computes as
// well, to the same bytes: a card only gets there sooner. The code for a
// card lies in the file of the module that it computes for, beside the
// code for the processor. Here is what every such module needs: the cards,
// memory on a card, and a way to run a program there.
//
// The cards are those that the library has code for: NVIDIA's cards of the
// RTX 50 series, reached through the library that their driver installs.
// It is looked for when the cards are first counted. Nothing of it is
// needed to build this code, and a machine without it has no cards.
//
// A program is text in PTX, the assembly language of that driver, which
// translates it for the card when the first entry of it is run there and
// keeps the translation. A program is told from another by the address of
// its text, and an entry of it by its name: the text and the name stay
// where they are, and as they are, while a card that ran them is open.
//
// A card fails when its driver reports what the caller could not have
// avoided: a program that it does not translate, a fault of the card. A
// card that has failed does nothing more, and every function returns false
// for it until it is closed. A program that was started may fail later,
// while the caller goes on: what it wrote is good once a function that
// waits for it has returned true.
//
// A program that reads or writes where its card has no memory fails more
// than that card. The driver is at an end for the process then: every card
// of the process fails, and none opens again while the process runs.
//
// One thread at a time works with a card that is open; two cards may be at
// work in two threads at once. The driver allocates memory of its own and
// has threads of its own.

enum : size_t {
    // The longest name of a card, the zero at its end included.
    CARD_NAME_BYTES = 64,
    // The entries that a card keeps ready to run, those of all programs
    // together.
    CARD_ENTRIES = 16,
    // The most parameters that an entry takes.
    CARD_PARAMETERS = 16,
    // The most threads in a block, and the most blocks in a run.
    CARD_THREADS = 1024,
    CARD_BLOCKS = INT32_MAX,
};

// A piece of the memory of a card.
struct card_memory {
    // Where it lies: the address at which the programs of the card read
    // and write it.
    uint64_t address;
    size_t bytes;
};

// An entry of a program, ready to run on a card.
struct card_entry {
    const char *program;
    const char *name;
    void *module;
    void *function;
};

// A card that is open. card_open() fills it; only `name`, `bytes` and
// `failure` are for the caller to read.
struct card {
    // What the driver calls the card.
    char name[CARD_NAME_BYTES];
    // All the memory of the card, in bytes, whoever has it in use.
    size_t bytes;
    // Zero, or what the driver answered when the card failed.
    int failure;
    void *context;
    struct card_entry entries[CARD_ENTRIES];
    size_t entries_count;
};

// The number of cards that the machine has. It stays what it is while the
// process runs.
size_t card_count(void);

// Opens the card of the given index, which is below card_count(). Returns
// false if the driver does not give the card out, as when another process
// has taken it for itself; then nothing is open.
[[nodiscard]] bool card_open(struct card *card, size_t index);

// Closes a card that card_open() opened, when the programs that were
// started on it have ended. All memory that was allocated on it is free
// again.
void card_close(struct card *card);

// Allocates bytes of the memory of a card. Returns false if the card has
// not that many left, which does it no harm, or if it has failed; the
// piece is then one of no bytes. What new memory holds is not defined. A
// piece of no bytes is allocated without taking anything.
[[nodiscard]] bool card_allocate(struct card *card, struct card_memory *memory, size_t bytes);

// Frees a piece that card_allocate() gave, when the programs that were
// started before have ended.
void card_free(struct card *card, struct card_memory memory);

// The part of a piece that starts `at` bytes into it and has `bytes`
// bytes, all of them within the piece.
[[nodiscard]] struct card_memory card_part(struct card_memory memory, size_t at, size_t bytes);

// Copies bytes to the start of a piece of the memory of a card, and from
// the start of one. The piece has at least that many. Both wait for the
// programs that were started before.
[[nodiscard]] bool card_write(struct card *card, struct card_memory to, const void *from,
                              size_t bytes);
[[nodiscard]] bool card_read(struct card *card, void *to, struct card_memory from,
                             size_t bytes);

// Starts an entry of a program: `blocks` blocks of `threads` threads each,
// up to CARD_BLOCKS and CARD_THREADS, which the program numbers along its
// first dimension. Every parameter of an entry is 64 bits wide, and
// `count` is the number of them that the entry declares, CARD_PARAMETERS
// at most.
//
// The call does not wait for the program to end. Programs run one after
// another in the order in which they were started. A card runs
// CARD_ENTRIES different entries at most while it is open.
[[nodiscard]] bool card_run(struct card *card, const char *program, const char *entry,
                            size_t blocks, size_t threads, const uint64_t *parameters,
                            size_t count);

// Waits until the programs that were started have ended.
[[nodiscard]] bool card_wait(struct card *card);

#endif
