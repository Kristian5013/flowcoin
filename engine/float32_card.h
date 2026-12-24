// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef FLOAT32_CARD_H
#define FLOAT32_CARD_H

#include "engine/card.h"

#include <stddef.h>

// The functions of float32.h on a graphics card (card.h).
//
// What a function of float32.h writes for floats in the memory of this
// machine, the function here that is named after it has a card write for
// floats in memory of its own, to the same bytes: add, square and
// square_back for the floats of a layer, norm and norm_back for its
// vectors, adam for a step of the weights. A float lies in the memory of a
// card as its four bytes, the lowest first, at an address that is a
// multiple of four, and an array of floats is the first of the piece that
// is given for it. An array that is written may be one that is read, and
// overlaps it in no other way; the four arrays of float32_card_adam()
// overlap in no way at all, and the scales of vectors overlap nothing that
// is written with them or beside them.
//
// A call starts a program and does not wait for the card. The floats are
// there when a function that waits for it has returned true: card_wait(),
// or the card_read() that fetches them. The functions return false if the
// card has failed, and from then on. They call its driver, which allocates
// memory of its own; what they use of the stack themselves is less than
// 32 KiB.
[[nodiscard]] bool float32_card_add(struct card *card, struct card_memory sums,
                                    struct card_memory a, struct card_memory b, size_t count);
[[nodiscard]] bool float32_card_square(struct card *card, struct card_memory squares,
                                       struct card_memory values, size_t count);
[[nodiscard]] bool float32_card_square_back(struct card *card, struct card_memory back,
                                            struct card_memory values,
                                            struct card_memory gradients, size_t count);

// float32_norm() for `rows` vectors of `length` floats, one after
// another: `normed` and `values` are pieces for the floats of all of them,
// and `scales` is one for a float of every vector, or a piece of no bytes
// where no scales are asked for. length is from 1 to FLOAT32_LENGTH_MAX.
[[nodiscard]] bool float32_card_norm(struct card *card, struct card_memory normed,
                                     struct card_memory scales, struct card_memory values,
                                     size_t rows, size_t length);

// float32_norm_back() for such vectors: `back`, `normed` and `gradients`
// are pieces for all their floats, and `scales` is one for a float of
// every vector.
[[nodiscard]] bool float32_card_norm_back(struct card *card, struct card_memory back,
                                          struct card_memory normed, struct card_memory scales,
                                          struct card_memory gradients, size_t rows,
                                          size_t length);

[[nodiscard]] bool float32_card_adam(struct card *card, struct card_memory weights,
                                     struct card_memory first, struct card_memory second,
                                     struct card_memory gradients, size_t count, float rate,
                                     float first_part, float second_part, float floor);

#endif
