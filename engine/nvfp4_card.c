// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "engine/nvfp4_backend.h"

#include <assert.h>
#include <string.h>

// The functions of nvfp4.h for a graphics card: they put a matrix into the
// memory of a card, fetch one, and start the program that multiplies two.

static const struct card_program nvfp4_card_program = {
    .ptx = nvfp4_card_ptx,
    .build = nvfp4_card_spirv,
};

// The records that pass through the stack at a time on their way to a card
// or from one.
enum : size_t { NVFP4_CARD_RECORDS = 16 };

// Where word `word` of the eight of a vector's elements lies among them in
// a record.
static inline size_t nvfp4_card_word(size_t word)
{
    return 8 * (word % 4) + 4 * (word / 4);
}

// The records that a matrix has on a card.
static inline size_t nvfp4_card_records(size_t rows, size_t length)
{
    return (rows + NVFP4_CARD_VECTORS - 1) / NVFP4_CARD_VECTORS * (length / NVFP4_GROUP);
}

// The parts of a record that are a vector's: the elements of the vector
// that is `vector` of the record, and its scales.
static inline size_t nvfp4_card_elements(size_t vector)
{
    return vector * NVFP4_CARD_ELEMENTS;
}

static inline size_t nvfp4_card_scales(size_t vector)
{
    return NVFP4_CARD_VECTORS * NVFP4_CARD_ELEMENTS + vector * NVFP4_CARD_SCALES;
}

bool nvfp4_card_put(struct card *card, struct nvfp4_card *to, const struct nvfp4 *matrix)
{
    uint8_t records[NVFP4_CARD_RECORDS * NVFP4_CARD_RECORD];
    const size_t groups = matrix->length / NVFP4_GROUP;
    const size_t count = nvfp4_card_records(matrix->rows, matrix->length);

    assert(nvfp4_valid(matrix));
    assert(to->memory.bytes >= nvfp4_card_bytes(matrix->rows, matrix->length));
    for (size_t first = 0; first < count; first += NVFP4_CARD_RECORDS) {
        const size_t some = count - first < NVFP4_CARD_RECORDS ? count - first
                                                                : NVFP4_CARD_RECORDS;

        // The vectors that the matrix has not are left as zeros.
        memset(records, 0, some * NVFP4_CARD_RECORD);
        for (size_t i = 0; i < some; i++) {
            uint8_t *const record = records + i * NVFP4_CARD_RECORD;
            const size_t row = (first + i) / groups * NVFP4_CARD_VECTORS;
            const size_t group = (first + i) % groups;

            for (size_t v = 0; v < NVFP4_CARD_VECTORS && row + v < matrix->rows; v++) {
                const uint8_t *const elements = matrix->elements +
                                                nvfp4_elements_bytes(row + v, matrix->length) +
                                                group * NVFP4_CARD_ELEMENTS;
                const uint8_t *const scales = matrix->scales +
                                              nvfp4_scales_bytes(row + v, matrix->length) +
                                              group * NVFP4_CARD_SCALES;

                for (size_t word = 0; word < NVFP4_CARD_ELEMENTS / 4; word++) {
                    memcpy(record + nvfp4_card_elements(v) + nvfp4_card_word(word),
                           elements + 4 * word, 4);
                }
                memcpy(record + nvfp4_card_scales(v), scales, NVFP4_CARD_SCALES);
            }
        }
        if (!card_write(card, card_part(to->memory, first * NVFP4_CARD_RECORD,
                                        some * NVFP4_CARD_RECORD),
                        records, some * NVFP4_CARD_RECORD)) {
            return false;
        }
    }
    // A matrix without records is on a card as soon as the card is good.
    if (card->failure != 0) {
        return false;
    }
    to->rows = matrix->rows;
    to->length = matrix->length;
    to->exponent = matrix->exponent;
    return true;
}

bool nvfp4_card_get(struct card *card, struct nvfp4 *matrix, const struct nvfp4_card *from)
{
    uint8_t records[NVFP4_CARD_RECORDS * NVFP4_CARD_RECORD];
    const size_t groups = from->length / NVFP4_GROUP;
    const size_t count = nvfp4_card_records(from->rows, from->length);

    assert(matrix->rows == from->rows && matrix->length == from->length);
    for (size_t first = 0; first < count; first += NVFP4_CARD_RECORDS) {
        const size_t some = count - first < NVFP4_CARD_RECORDS ? count - first
                                                                : NVFP4_CARD_RECORDS;

        if (!card_read(card, records,
                       card_part(from->memory, first * NVFP4_CARD_RECORD,
                                 some * NVFP4_CARD_RECORD),
                       some * NVFP4_CARD_RECORD)) {
            return false;
        }
        for (size_t i = 0; i < some; i++) {
            const uint8_t *const record = records + i * NVFP4_CARD_RECORD;
            const size_t row = (first + i) / groups * NVFP4_CARD_VECTORS;
            const size_t group = (first + i) % groups;

            for (size_t v = 0; v < NVFP4_CARD_VECTORS && row + v < matrix->rows; v++) {
                uint8_t *const elements = matrix->elements +
                                          nvfp4_elements_bytes(row + v, matrix->length) +
                                          group * NVFP4_CARD_ELEMENTS;
                uint8_t *const scales = matrix->scales +
                                        nvfp4_scales_bytes(row + v, matrix->length) +
                                        group * NVFP4_CARD_SCALES;

                for (size_t word = 0; word < NVFP4_CARD_ELEMENTS / 4; word++) {
                    memcpy(elements + 4 * word,
                           record + nvfp4_card_elements(v) + nvfp4_card_word(word), 4);
                }
                memcpy(scales, record + nvfp4_card_scales(v), NVFP4_CARD_SCALES);
            }
        }
    }
    if (card->failure != 0) {
        return false;
    }
    matrix->exponent = from->exponent;
    return true;
}

// Starts an entry of the program on two matrices, in as many blocks as have
// room for every vector of the one with every vector of the other. `bytes`
// is what a sum takes where the entry stores it.
static bool nvfp4_card_multiply(struct card *card, const char *entry, size_t parameters,
                                struct card_memory out, size_t bytes,
                                const struct nvfp4_card *a, const struct nvfp4_card *b)
{
    assert(a->length == b->length);
    assert(a->rows <= NVFP4_CARD_ROWS_MAX && b->rows <= NVFP4_CARD_ROWS_MAX);
    assert(a->memory.bytes >= nvfp4_card_bytes(a->rows, a->length));
    assert(b->memory.bytes >= nvfp4_card_bytes(b->rows, b->length));
    assert(out.address % bytes == 0);
    // A product without sums has nothing to start, and the card takes no
    // run without blocks.
    if (a->rows == 0 || b->rows == 0) {
        return card->failure == 0;
    }
    assert(a->rows <= out.bytes / bytes / b->rows);
    const struct nvfp4_card_block block = card->kind == CARD_SPIRV ? nvfp4_card_spirv_block(card)
                                                                   : nvfp4_card_ptx_block;
    const size_t down = (a->rows + block.vectors_a - 1) / block.vectors_a;
    const size_t across = (b->rows + block.vectors_b - 1) / block.vectors_b;

    assert(down <= CARD_BLOCKS / across);
    const uint64_t values[] = {
        a->memory.address,
        b->memory.address,
        out.address,
        a->rows,
        b->rows,
        a->length / NVFP4_GROUP,
        across,
        // The exponent field of the float of a sum whose highest bit is
        // bit 63, less one: the field of a float is its exponent and 127.
        (uint64_t)(a->exponent + b->exponent + NVFP4_SUM_EXPONENT + 127 + 63 - 1),
    };

    return card_run(card, &nvfp4_card_program, entry, down * across, block.threads, values,
                    parameters);
}

bool nvfp4_card_sums(struct card *card, struct card_memory sums, const struct nvfp4_card *a,
                     const struct nvfp4_card *b)
{
    return nvfp4_card_multiply(card, "nvfp4_sums", 7, sums, sizeof(int64_t), a, b);
}

bool nvfp4_card_product(struct card *card, struct card_memory product,
                        const struct nvfp4_card *a, const struct nvfp4_card *b)
{
    return nvfp4_card_multiply(card, "nvfp4_product", 8, product, sizeof(float), a, b);
}
