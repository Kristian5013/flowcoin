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
// There are two kinds of card, and a kind is known by the language of its
// programs. NVIDIA's cards of the RTX 50 series run programs in PTX, the
// assembly language of their driver, which is the one way to their tensor
// cores; they are reached through the library that the driver installs.
// Every other card runs programs in SPIR-V and is reached through Vulkan,
// which the drivers of all vendors implement: a card that has version 1.3
// of it and numbers of 64 bits. The libraries are looked for when the
// cards are first counted. Nothing of them is needed to build this code,
// and a machine without them has no cards.
//
// A program is what a module has for the cards, in one form for each kind
// that it runs on. The form in PTX is text, which the driver translates.
// The form in SPIR-V is a function of the module that builds an entry from
// the operations at the end of this file. Either is made ready when an
// entry is first run on a card, and kept. A program is told from another
// by its address, and an entry of it by its name: the program and the name
// stay where they are, and as they are, while a card that ran them is
// open.
//
// A card fails when its driver reports what the caller could not have
// avoided: a program that it does not translate, a fault of the card. A
// card that has failed does nothing more, and every function returns false
// for it until it is closed. A program that was started may fail later,
// while the caller goes on: what it wrote is good once a function that
// waits for it has returned true.
//
// A program that reads or writes where its card has no memory fails more
// than that card. On a card of the PTX kind the driver is at an end for
// the process then: every such card of the process fails, and none opens
// again while the process runs. On a card of the SPIR-V kind nothing is
// promised, and what happens is up to its driver: the card may fail, the
// program may go on with what it found there, and a driver that computes
// on the processor may end the process.
//
// One thread at a time works with a card that is open; two cards may be at
// work in two threads at once. The drivers allocate memory of their own
// and have threads of their own.

enum : size_t {
    // The longest name of a card, the zero at its end included.
    CARD_NAME_BYTES = 64,
    // The entries that a card keeps ready to run, those of all programs
    // together. An entry in blocks of another size counts as another.
    CARD_ENTRIES = 16,
    // The most parameters that an entry takes.
    CARD_PARAMETERS = 16,
    // The most threads in a block, and the most blocks in a run.
    CARD_THREADS = 1024,
    CARD_BLOCKS = INT32_MAX,
    // For a card of the SPIR-V kind: the pieces of its memory that are
    // allocated at a time, and the programs that are under way at a time.
    CARD_PIECES = 256,
    CARD_RUNS = 8,
    // For an entry in SPIR-V: the words that it is built of, and the bytes
    // that the threads of a block share.
    CARD_WORDS = 32768,
    CARD_SHARED = 16384,
};

// The kinds of card.
enum card_kind : unsigned {
    CARD_PTX = 1u << 0,
    CARD_SPIRV = 1u << 1,
};

// With CARD_SPIRV, for card_limit(): what computes the programs on the
// processor is a card as well.
enum : unsigned { CARD_SOFTWARE = 1u << 2 };

// A maker of cards, by the number that PCI has for it.
enum : uint32_t { CARD_NVIDIA = 0x10de };

// A piece of the memory of a card.
struct card_memory {
    // Where it lies: the address at which the programs of the card read
    // and write it.
    uint64_t address;
    size_t bytes;
};

// An entry in SPIR-V while it is built.
struct card_code;

// A program.
struct card_program {
    // The text of the program in PTX, or null.
    const char *ptx;
    // Builds the entry of the given name in SPIR-V, for blocks of so many
    // threads, or null. It knows every name that it is asked for.
    void (*spirv)(struct card_code *code, const char *entry, size_t threads);
};

// An entry of a program, ready to run on a card in blocks of `threads`
// threads.
struct card_entry {
    const struct card_program *program;
    const char *name;
    size_t threads;
    void *module;
    void *function;
};

// A piece that a card of the SPIR-V kind has allocated.
struct card_piece {
    uint64_t address;
    size_t bytes;
    void *buffer;
    void *memory;
};

// A card that is open. card_open() fills it; only `name`, `bytes`, `kind`,
// `maker`, `threads` and `failure` are for the caller to read.
struct card {
    // What the driver calls the card.
    char name[CARD_NAME_BYTES];
    // All the memory of the card, in bytes, whoever has it in use.
    size_t bytes;
    enum card_kind kind;
    // Who made the card: the number that PCI has for the maker. A program
    // may be laid out for the cards of one.
    uint32_t maker;
    // The most threads that a block has on this card: CARD_THREADS, or
    // fewer on a card of the SPIR-V kind, of which each takes 128.
    size_t threads;
    // Zero, or what the driver answered when the card failed.
    int failure;
    struct card_entry entries[CARD_ENTRIES];
    size_t entries_count;
    // What a card of the PTX kind has open.
    void *context;
    // What a card of the SPIR-V kind has open: the device and its queue;
    // the lists of commands, of which the first `commands_used` may be
    // under way, the last of these still open for more commands where
    // `commands_open` says so; the memory that bytes pass through on
    // their way to the card and from it, where the processor has it, the
    // step in which the driver takes note of bytes there, and how much of
    // it the copies that may be under way pass through; the largest
    // piece; and the pieces that are allocated.
    void *physical;
    void *device;
    void *queue;
    void *pool;
    void *layout;
    void *commands[CARD_RUNS];
    size_t commands_used;
    bool commands_open;
    void *staging;
    void *staging_memory;
    void *staged;
    uint64_t staged_step;
    uint64_t staged_used;
    uint64_t piece_most;
    struct card_piece pieces[CARD_PIECES];
    size_t pieces_count;
};

// Which cards the machine is taken to have: those of the given kinds. A
// card of the RTX 50 series is one of the PTX kind where that kind is
// among them, and one of the SPIR-V kind where it is not. Without a call
// the kinds are both, and nothing that computes on the processor.
//
// Call it before the cards are first counted. After that it changes
// nothing.
void card_limit(unsigned kinds);

// The number of cards that the machine has. It stays what it is while the
// process runs. The cards of the PTX kind come first.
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
// piece is then one of no bytes. A card of the SPIR-V kind has no more
// left when CARD_PIECES pieces are allocated, and none for a piece above
// the largest that its driver makes. What new memory holds is not defined.
// A piece of no bytes is allocated without taking anything.
[[nodiscard]] bool card_allocate(struct card *card, struct card_memory *memory, size_t bytes);

// Frees a piece that card_allocate() gave, when the programs that were
// started before have ended.
void card_free(struct card *card, struct card_memory memory);

// The part of a piece that starts `at` bytes into it and has `bytes`
// bytes, all of them within the piece.
[[nodiscard]] struct card_memory card_part(struct card_memory memory, size_t at, size_t bytes);

// Copies bytes to the start of a piece of the memory of a card, and from
// the start of one. The piece has at least that many. Both come after the
// programs that were started before them, and card_read() waits for them.
//
// card_write() has taken the bytes when it returns. A card of the SPIR-V
// kind may copy them later: they are in the piece for every program and
// every copy that comes after, and if the card fails over them, a later
// call returns false for it.
[[nodiscard]] bool card_write(struct card *card, struct card_memory to, const void *from,
                              size_t bytes);
[[nodiscard]] bool card_read(struct card *card, void *to, struct card_memory from,
                             size_t bytes);

// Starts an entry of a program, which has a form for the kind of the card:
// `blocks` blocks of `threads` threads each, up to CARD_BLOCKS and the
// threads of the card. Every parameter of an entry is 64 bits wide, and
// `count` is the number of them that the entry declares, CARD_PARAMETERS
// at most.
//
// The call does not wait for the program to end, though on a card of the
// SPIR-V kind it waits for those before it when CARD_RUNS of them may be
// under way. Programs run one after another in the order in which they
// were started. A card runs CARD_ENTRIES different entries at most while
// it is open.
[[nodiscard]] bool card_run(struct card *card, const struct card_program *program,
                            const char *entry, size_t blocks, size_t threads,
                            const uint64_t *parameters, size_t count);

// Waits until the programs that were started have ended.
[[nodiscard]] bool card_wait(struct card *card);

// Writes an entry of a program in SPIR-V as a card of that kind is given
// it, for blocks of `threads` threads, CARD_THREADS at most: the words of
// a module, of which there are no more than CARD_WORDS. Returns how many
// they are. This needs no card and counts none, so the entry that the
// cards run can be looked at, and set against the one that was run before,
// on any machine. One thread at a time calls it; cards may be at work in
// others meanwhile.
[[nodiscard]] size_t card_words(const struct card_program *program, const char *entry,
                                size_t threads, uint32_t *words);

// An entry in SPIR-V.
//
// The function of a program that builds an entry calls the functions below,
// each of which adds to the entry what it is named for, in the order of
// the calls. What the entry computes with are values: every function that
// computes one returns a number for it, by which the later ones take it.
// A value is there for what comes after it in the same part of the entry:
// one that was computed within a loop or under a condition is not known
// after it, and what is to last is kept in a variable.
//
// A thread of the entry reads and writes the memory of the card at the
// addresses that it was given as parameters, and words that the threads of
// its block share. A word that one thread wrote is there for another when
// both have passed card_code_barrier() since.
//
// C leaves open in which order the values that one call is given are
// computed. An entry is the same words whatever compiled its program only
// where that order makes no difference: where a call is given one value at
// most that a function below computes on the spot.

// What a value is: true or false, or a number of 32 or of 64 bits. Whether
// a number has a sign is up to the operation that takes it.
enum card_type : unsigned { CARD_BOOL, CARD_WORD, CARD_WIDE };

// The operations, under the names and the numbers that SPIR-V has for
// them. Each takes the values that SPIR-V gives it, in that order, and
// `type` is what its result is.
enum card_op : unsigned {
    // A number made wider or narrower: without a sign, and with one.
    CARD_OP_U_CONVERT = 113,
    CARD_OP_S_CONVERT = 114,
    CARD_OP_I_ADD = 128,
    CARD_OP_I_SUB = 130,
    CARD_OP_I_MUL = 132,
    // The quotient and the remainder of numbers without a sign.
    CARD_OP_U_DIV = 134,
    CARD_OP_U_MOD = 137,
    // Of values that are true or false.
    CARD_OP_LOGICAL_OR = 166,
    CARD_OP_LOGICAL_AND = 167,
    CARD_OP_LOGICAL_NOT = 168,
    // The second value where the first is true, the third where it is not.
    CARD_OP_SELECT = 169,
    CARD_OP_I_EQUAL = 170,
    CARD_OP_I_NOT_EQUAL = 171,
    // Whether the first of two numbers without a sign is the greater, or
    // the less.
    CARD_OP_U_GREATER_THAN = 172,
    CARD_OP_U_LESS_THAN = 176,
    // Shifts by fewer bits than the number has: to the right with zeros
    // coming in, or with copies of the highest bit, and to the left.
    CARD_OP_SHIFT_RIGHT_LOGICAL = 194,
    CARD_OP_SHIFT_RIGHT_ARITHMETIC = 195,
    CARD_OP_SHIFT_LEFT_LOGICAL = 196,
    CARD_OP_BITWISE_OR = 197,
    CARD_OP_BITWISE_XOR = 198,
    CARD_OP_BITWISE_AND = 199,
};

// The value of a number.
uint32_t card_code_number(struct card_code *code, enum card_type type, uint64_t value);

// The result of an operation on `count` values.
uint32_t card_code_do(struct card_code *code, enum card_op op, enum card_type type,
                      const uint32_t *values, size_t count);

// The sum of the four products of the bytes of two words, each byte a
// number with a sign: a word.
uint32_t card_code_dot(struct card_code *code, uint32_t a, uint32_t b);

// The place of the highest bit of a word that is set, from zero for the
// lowest. Of a word of zeros it is the word of ones.
uint32_t card_code_top(struct card_code *code, uint32_t word);

// Parameter `index` of the entry, a wide number.
uint32_t card_code_parameter(struct card_code *code, size_t index);

// The number of the thread in its block, and of its block in the run:
// words.
uint32_t card_code_thread(struct card_code *code);
uint32_t card_code_block(struct card_code *code);

// A variable of the thread, and what it holds. It holds nothing before it
// is set.
uint32_t card_code_variable(struct card_code *code, enum card_type type);
uint32_t card_code_get(struct card_code *code, enum card_type type, uint32_t variable);
void card_code_set(struct card_code *code, uint32_t variable, uint32_t value);

// A number in the memory of the card: the one of the given type that is
// `index` numbers of that type after an address. The address is a wide
// number and a multiple of the bytes of the type; the index is a number of
// either width.
uint32_t card_code_load(struct card_code *code, enum card_type type, uint32_t address,
                        uint32_t index);
void card_code_store(struct card_code *code, enum card_type type, uint32_t address,
                     uint32_t index, uint32_t value);

// Words that the threads of a block share, `words` of them, which with all
// others of the entry take CARD_SHARED bytes at most; and the word of the
// given index among them. They hold nothing before they are stored.
uint32_t card_code_shared(struct card_code *code, size_t words);
uint32_t card_code_shared_load(struct card_code *code, uint32_t shared, uint32_t index);
void card_code_shared_store(struct card_code *code, uint32_t shared, uint32_t index,
                            uint32_t value);

// Where every thread of a block waits for the others. Every thread of a
// block comes to it, and as many times as the others.
void card_code_barrier(struct card_code *code);

// A loop: after card_code_loop() comes what computes its condition, a
// value that is true or false, then card_code_while() with that value,
// what the loop repeats while it is true, and card_code_end().
void card_code_loop(struct card_code *code);
void card_code_while(struct card_code *code, uint32_t condition);

// What runs only where a condition is true: from card_code_if() to
// card_code_end().
void card_code_if(struct card_code *code, uint32_t condition);

// Ends the loop or the condition that was begun last and has not ended.
void card_code_end(struct card_code *code);

#endif
