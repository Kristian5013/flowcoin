// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef NVFP4_CARD_H
#define NVFP4_CARD_H

#include "engine/card.h"
#include "engine/nvfp4.h"

#include <stddef.h>
#include <stdint.h>

// The products of nvfp4.h on a graphics card (card.h), which multiplies
// many times as fast as a processor and returns the same bytes. The
// matrices lie in the memory of the card, and so do the results: what a
// model computes from them next, it computes there.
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
