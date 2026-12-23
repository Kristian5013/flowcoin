// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef NVFP4_H
#define NVFP4_H

#include "engine/card.h"

#include <stddef.h>
#include <stdint.h>

// Numbers of four bits and the products of the matrices that hold them:
// the arithmetic in which the layers of the model multiply. Every machine
// computes it to the same bytes.
//
// The format is NVFP4, which the tensor cores of the RTX 50 graphics cards
// multiply:
//
// - An element is four bits: a sign, two bits of exponent and one of
//   mantissa. It is one of 0, 0.5, 1, 1.5, 2, 3, 4 and 6, or the negative
//   of one of them. The code 8 is a zero as the code 0 is.
// - The sixteen elements of a block share a scale: a byte of four bits of
//   exponent e and three of mantissa m under a zero bit, which stands for
//   (8 + m) * 2^(e - 10), and for m * 2^-9 where e is zero. The scales run
//   from 2^-9 to 448, the byte zero is the scale zero, and the bytes above
//   NVFP4_SCALE_MAX are not used.
// - A matrix has an exponent. NVFP4 lets the scale of a whole tensor be
//   any float; here it is a power of two.
//
// A value is its element times the scale of its block times two to the
// exponent of its matrix. Each of the three is an integer times a power of
// two, so the sum of any products of two values is an integer times a
// power of two as well, and it is computed as that integer: nothing is
// rounded while a product of matrices is summed. So there is no order of
// additions and no width of a register in which two machines could differ,
// and a card may add in any order that suits it.
//
// A matrix is a number of vectors of one length. A product is taken
// between the vectors of two matrices, each of the one with each of the
// other: with the vectors as rows that is A times the transpose of B, so a
// caller keeps the right-hand side of a matrix product by its columns.
//
// The functions run the fastest code the processor features in use allow
// (see cpu.h) and return the same bytes whichever code that is. Those that
// compute on the processor allocate no memory and use less than 32 KiB of
// stack. Nothing here is secret: the time a function takes may depend on
// the numbers.

enum : size_t {
    // The elements that share a scale.
    NVFP4_BLOCK = 16,
    // The elements that a tensor core adds up in one instruction: four
    // blocks. It returns their exact sum while the scales of the four lie
    // close together, so a matrix keeps them so: the scales of a group
    // that are not zero have exponents e that differ by one at most, a
    // scale with e of zero counting as one with e of one. A length is a
    // multiple of this.
    NVFP4_GROUP = 64,
    // The longest vector. The sum of the products of two vectors that long
    // is below 2^62 whatever they hold.
    NVFP4_LENGTH_MAX = (size_t)1 << 19,
};

// The exponents a matrix may have. Within them every value is a float, and
// every product of two matrices is a float that is not subnormal.
enum : int {
    NVFP4_EXPONENT_MIN = -48,
    NVFP4_EXPONENT_MAX = 40,
};

// The largest scale: 448.
enum : uint8_t { NVFP4_SCALE_MAX = 0x7e };

struct nvfp4 {
    // rows * length / 2 bytes, vector after vector. A byte holds two
    // elements, the first of them in its low half.
    uint8_t *elements;
    // rows * length / NVFP4_BLOCK bytes, vector after vector: the scale of
    // each block.
    uint8_t *scales;
    // The number of vectors, and the elements in each.
    size_t rows;
    size_t length;
    // A value is element * scale * 2^exponent.
    int exponent;
};

// The bytes that the two arrays of a matrix take.
static inline size_t nvfp4_elements_bytes(size_t rows, size_t length)
{
    return rows * (length / 2);
}

static inline size_t nvfp4_scales_bytes(size_t rows, size_t length)
{
    return rows * (length / NVFP4_BLOCK);
}

// Whether a matrix is one that can be multiplied: its length is a multiple
// of NVFP4_GROUP and at most NVFP4_LENGTH_MAX, its exponent is within the
// limits, none of its scales is above NVFP4_SCALE_MAX, and the scales of
// each group lie as close together as NVFP4_GROUP says.
[[nodiscard]] bool nvfp4_valid(const struct nvfp4 *matrix);

// Writes the matrix that is nearest to rows * length floats, given vector
// after vector. The caller sets the arrays and the two sizes; the length
// is a multiple of NVFP4_GROUP and at most NVFP4_LENGTH_MAX. The result is
// valid, and it is defined to the bit:
//
// - The exponent is the smallest within the limits at which the largest
//   value of the format, 6 * 448 * 2^exponent, is no less than the largest
//   magnitude among the floats.
// - The scale of a block is the scale nearest to a sixth of the largest
//   magnitude in the block, as a multiple of 2^exponent; of two that are
//   equally near, the one whose byte is even. Beyond the largest scale it
//   is the largest. Then a scale of a group that is too far below the
//   largest of the group is raised to the smallest that is not.
// - An element is the value nearest to its float under that scale; of two
//   that are equally near, the one whose code is even. A float beyond six
//   times the scale becomes six times the scale, and a float that rounds
//   to zero gets the code 0 whatever its sign.
//
// A float that is not finite counts as one beyond every float.
void nvfp4_quantize(struct nvfp4 *matrix, const float *values);

// Writes the rows * length values of a matrix, vector after vector. Each
// is exact: every value of a valid matrix is a float.
void nvfp4_values(float *values, const struct nvfp4 *matrix);

// Writes a->rows * b->rows integers: for each vector of a, the sums of its
// products with each vector of b in turn. A sum counts in units of
// 2^(a->exponent + b->exponent - 20) and is exact.
//
// Both matrices are valid and of one length.
void nvfp4_sums(int64_t *sums, const struct nvfp4 *a, const struct nvfp4 *b);

// The same sums as floats: each is nvfp4_float() of the exact sum.
void nvfp4_product(float *product, const struct nvfp4 *a, const struct nvfp4 *b);

// The float nearest to sum * 2^exponent; of two that are equally near, the
// one whose last bit is zero. The exponent is from -116 to 60, as that of
// a product of two matrices is, so the result is never subnormal.
[[nodiscard]] float nvfp4_float(int64_t sum, int exponent);

// The same products on a graphics card (card.h), which multiplies many
// times as fast as a processor and returns the same bytes. The matrices
// lie in the memory of the card, and so do the results: what a model
// computes from them next, it computes there.
//
// These functions return false if the card has failed, and from then on.
// They call its driver, which allocates memory of its own; what they use
// of the stack themselves is less than 32 KiB.

// The vectors that a card keeps together: a matrix takes memory there as
// if the number of its vectors were a multiple of this.
enum : size_t { NVFP4_CARD_VECTORS = 32 };

// The most vectors of a matrix that a card multiplies. A card numbers
// them in 32 bits, on to the end of a block of 64.
enum : size_t { NVFP4_CARD_ROWS_MAX = UINT32_MAX - 63 };

// A matrix in the memory of a card.
struct nvfp4_card {
    // At least nvfp4_card_bytes() bytes of the card. They hold what the
    // two arrays of a matrix hold, in the order in which the card reads
    // it.
    struct card_memory memory;
    size_t rows;
    size_t length;
    int exponent;
};

// The bytes that a matrix takes in the memory of a card.
static inline size_t nvfp4_card_bytes(size_t rows, size_t length)
{
    const size_t kept = (rows + NVFP4_CARD_VECTORS - 1) / NVFP4_CARD_VECTORS * NVFP4_CARD_VECTORS;

    return nvfp4_elements_bytes(kept, length) + nvfp4_scales_bytes(kept, length);
}

// Copies a valid matrix to a card. The caller sets the memory, which has
// at least nvfp4_card_bytes() bytes for the matrix; the sizes and the
// exponent are written.
[[nodiscard]] bool nvfp4_card_put(struct card *card, struct nvfp4_card *to,
                                  const struct nvfp4 *matrix);

// Copies a matrix from a card. The caller sets the arrays and the two
// sizes, which are those of the matrix on the card; the exponent is
// written.
[[nodiscard]] bool nvfp4_card_get(struct card *card, struct nvfp4 *matrix,
                                  const struct nvfp4_card *from);

// Starts the computation of what nvfp4_sums() computes, from two matrices
// of one length on a card, of NVFP4_CARD_ROWS_MAX vectors each at most,
// into memory of that card: a->rows * b->rows integers of 64 bits, the
// lowest byte first, at an address that is a multiple of eight. The memory
// is none that a matrix lies in.
//
// The call does not wait for the card. The sums are there when a function
// that waits for it has returned true: card_wait(), or the card_read()
// that fetches them.
[[nodiscard]] bool nvfp4_card_sums(struct card *card, struct card_memory sums,
                                   const struct nvfp4_card *a, const struct nvfp4_card *b);

// The same for what nvfp4_product() computes: a->rows * b->rows floats, at
// an address that is a multiple of four.
[[nodiscard]] bool nvfp4_card_product(struct card *card, struct card_memory product,
                                      const struct nvfp4_card *a, const struct nvfp4_card *b);

#endif
