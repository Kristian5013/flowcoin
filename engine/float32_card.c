// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "engine/float32_card.h"

#include "engine/card_code.h"

#include <assert.h>
#include <string.h>

// The functions of float32_card.h. Each starts an entry of one program,
// which is written once for every kind of card: a function that describes
// the entry by the functions of card_code.h.
//
// An entry computes what float32.c computes, step for step, on the bits of
// the floats. The parts of that file are here once more, each as the code
// that describes it: float32_take() is float32_code_take(), and so on, and
// a value of an entry stands where that file has a number. Where it has a
// condition on a float, an entry computes both ways and chooses, so that
// every thread of a block takes the same way. Then a value may be computed
// that is asked for by nothing, from what the other way would not have
// touched: no shift of it is by all the bits of a number, and no division
// is by zero.

enum : size_t {
    // The threads of a block, each of which has one float of every array
    // for its own. Every card has blocks of so many.
    FLOAT32_CARD_THREADS = 128,
};

// A number that an entry declares: a word, and a wide number.
static uint32_t float32_code_word(struct card_code *code, uint32_t value)
{
    return card_code_number(code, CARD_WORD, value);
}

static uint32_t float32_code_wide(struct card_code *code, uint64_t value)
{
    return card_code_number(code, CARD_WIDE, value);
}

// A word as a wide number, without a sign, and the low word of a wide
// number.
static uint32_t float32_code_widen(struct card_code *code, uint32_t word)
{
    return card_code_one(code, CARD_OP_U_CONVERT, CARD_WIDE, word);
}

static uint32_t float32_code_low(struct card_code *code, uint32_t wide)
{
    return card_code_one(code, CARD_OP_U_CONVERT, CARD_WORD, wide);
}

// One of two values of a type: the first where a condition holds.
static uint32_t float32_code_pick(struct card_code *code, enum card_type type,
                                  uint32_t condition, uint32_t a, uint32_t b)
{
    return card_code_three(code, CARD_OP_SELECT, type, condition, a, b);
}

// What is false, as a value: no number differs from itself.
static uint32_t float32_code_false(struct card_code *code)
{
    const uint32_t zero = float32_code_word(code, 0);

    return card_code_two(code, CARD_OP_I_NOT_EQUAL, CARD_BOOL, zero, zero);
}

// A float as float32.c takes it, in values of an entry: the mantissa, a
// word with the highest of its 24 bits set, or zero for a zero; the
// exponent field, a word; and whether the float is below zero.
struct float32_code_parts {
    uint32_t mantissa;
    uint32_t field;
    uint32_t negative;
};

// The parts of a float, from its bits: float32_take().
static struct float32_code_parts float32_code_take(struct card_code *code, uint32_t bits)
{
    const uint32_t zero = float32_code_word(code, 0);
    const uint32_t last = float32_code_word(code, 255);
    const uint32_t above = card_code_two(code, CARD_OP_SHIFT_RIGHT_LOGICAL, CARD_WORD, bits,
                                         float32_code_word(code, 23));
    const uint32_t field = card_code_two(code, CARD_OP_BITWISE_AND, CARD_WORD, above, last);
    const uint32_t nothing = card_code_two(code, CARD_OP_I_EQUAL, CARD_BOOL, field, zero);
    const uint32_t beyond = card_code_two(code, CARD_OP_I_EQUAL, CARD_BOOL, field, last);
    const uint32_t below = card_code_two(code, CARD_OP_BITWISE_AND, CARD_WORD, bits,
                                         float32_code_word(code, 0x7fffff));
    const uint32_t whole = card_code_two(code, CARD_OP_BITWISE_OR, CARD_WORD, below,
                                         float32_code_word(code, 0x800000));
    // What is not finite counts as the largest float.
    const uint32_t finite = float32_code_pick(code, CARD_WORD, beyond,
                                              float32_code_word(code, 0xffffff), whole);
    const uint32_t mantissa = float32_code_pick(code, CARD_WORD, nothing, zero, finite);
    const uint32_t taken = float32_code_pick(code, CARD_WORD, beyond,
                                             float32_code_word(code, 254), field);
    // The highest bit of the bits is set, and the float is not a zero.
    const uint32_t minus = card_code_two(code, CARD_OP_U_GREATER_THAN, CARD_BOOL, bits,
                                         float32_code_word(code, 0x7fffffff));
    const uint32_t some = card_code_one(code, CARD_OP_LOGICAL_NOT, CARD_BOOL, nothing);
    const uint32_t negative = card_code_two(code, CARD_OP_LOGICAL_AND, CARD_BOOL, minus, some);

    return (struct float32_code_parts){mantissa, taken, negative};
}

// The bits of the float nearest to magnitude * 2^(field - 150), with a
// sign: float32_make(). The magnitude is a wide number, and the field is a
// word that counts with its sign.
static uint32_t float32_code_make(struct card_code *code, uint32_t negative, uint32_t magnitude,
                                  uint32_t field)
{
    const uint32_t zero = float32_code_word(code, 0);
    const uint32_t one = float32_code_word(code, 1);
    const uint32_t half = float32_code_word(code, 32);
    const uint32_t nothing = card_code_two(code, CARD_OP_I_EQUAL, CARD_BOOL, magnitude,
                                           float32_code_wide(code, 0));
    // The place of the highest bit: it is looked for in the upper word,
    // and in the lower one where the upper is zero.
    const uint32_t above = card_code_two(code, CARD_OP_SHIFT_RIGHT_LOGICAL, CARD_WIDE,
                                         magnitude, half);
    const uint32_t upper = float32_code_low(code, above);
    const uint32_t lower = float32_code_low(code, magnitude);
    const uint32_t top_upper = card_code_two(code, CARD_OP_I_ADD, CARD_WORD,
                                             card_code_top(code, upper), half);
    const uint32_t top_lower = card_code_top(code, lower);
    const uint32_t empty = card_code_two(code, CARD_OP_I_EQUAL, CARD_BOOL, upper, zero);
    const uint32_t top = float32_code_pick(code, CARD_WORD, empty, top_lower, top_upper);
    // With that bit moved to the top of the 64, the mantissa is the upper
    // 24 bits and the 40 below them are what is dropped. Nothing has no
    // such bit, and is not shifted.
    const uint32_t to_top = card_code_two(code, CARD_OP_I_SUB, CARD_WORD,
                                          float32_code_word(code, 63), top);
    const uint32_t up_by = float32_code_pick(code, CARD_WORD, nothing, zero, to_top);
    const uint32_t aligned = card_code_two(code, CARD_OP_SHIFT_LEFT_LOGICAL, CARD_WIDE,
                                           magnitude, up_by);
    const uint32_t kept = card_code_two(code, CARD_OP_SHIFT_RIGHT_LOGICAL, CARD_WIDE, aligned,
                                        float32_code_word(code, 40));
    const uint32_t cut = float32_code_low(code, kept);
    const uint32_t dropped = card_code_two(code, CARD_OP_BITWISE_AND, CARD_WIDE, aligned,
                                           float32_code_wide(code, (UINT64_C(1) << 40) - 1));
    // Up by one from more than half of the last place, and from half of
    // it to an even mantissa.
    const uint32_t odd = float32_code_widen(
        code, card_code_two(code, CARD_OP_BITWISE_AND, CARD_WORD, cut, one));
    const uint32_t weighed = card_code_two(code, CARD_OP_I_ADD, CARD_WIDE, dropped, odd);
    const uint32_t over = card_code_two(code, CARD_OP_U_GREATER_THAN, CARD_BOOL, weighed,
                                        float32_code_wide(code, UINT64_C(1) << 39));
    const uint32_t up = float32_code_pick(code, CARD_WORD, over, one, zero);
    const uint32_t mantissa = card_code_two(code, CARD_OP_I_ADD, CARD_WORD, cut, up);
    // A mantissa of ones that went up is 2^24: the least mantissa of the
    // next exponent, and its bits below the highest are the same zeros.
    const uint32_t carried = card_code_two(code, CARD_OP_SHIFT_RIGHT_LOGICAL, CARD_WORD,
                                           mantissa, float32_code_word(code, 24));
    const uint32_t raised = card_code_two(code, CARD_OP_I_ADD, CARD_WORD, field, top);
    const uint32_t lowered = card_code_two(code, CARD_OP_I_SUB, CARD_WORD, raised,
                                           float32_code_word(code, 23));
    const uint32_t made = card_code_two(code, CARD_OP_I_ADD, CARD_WORD, lowered, carried);
    const uint32_t beyond = card_code_two(code, CARD_OP_S_GREATER_THAN, CARD_BOOL, made,
                                          float32_code_word(code, 254));
    const uint32_t under = card_code_two(code, CARD_OP_S_LESS_THAN, CARD_BOOL, made, one);
    const uint32_t none = card_code_two(code, CARD_OP_LOGICAL_OR, CARD_BOOL, nothing, under);
    const uint32_t high = card_code_two(code, CARD_OP_SHIFT_LEFT_LOGICAL, CARD_WORD, made,
                                        float32_code_word(code, 23));
    const uint32_t low = card_code_two(code, CARD_OP_BITWISE_AND, CARD_WORD, mantissa,
                                       float32_code_word(code, 0x7fffff));
    const uint32_t plain = card_code_two(code, CARD_OP_BITWISE_OR, CARD_WORD, high, low);
    const uint32_t finite = float32_code_pick(code, CARD_WORD, beyond,
                                              float32_code_word(code, 0x7f7fffff), plain);
    const uint32_t size = float32_code_pick(code, CARD_WORD, none, zero, finite);
    // What is below the smallest such float is zero, without a sign.
    const uint32_t some = card_code_one(code, CARD_OP_LOGICAL_NOT, CARD_BOOL, none);
    const uint32_t minus = card_code_two(code, CARD_OP_LOGICAL_AND, CARD_BOOL, negative, some);
    const uint32_t sign = float32_code_pick(code, CARD_WORD, minus,
                                            float32_code_word(code, 0x80000000), zero);

    return card_code_two(code, CARD_OP_BITWISE_OR, CARD_WORD, size, sign);
}

// A wide number with the sign that a float has.
static uint32_t float32_code_signed(struct card_code *code, uint32_t magnitude,
                                    uint32_t negative)
{
    const uint32_t other = card_code_two(code, CARD_OP_I_SUB, CARD_WIDE,
                                         float32_code_wide(code, 0), magnitude);

    return float32_code_pick(code, CARD_WIDE, negative, other, magnitude);
}

// The bits of the float of a wide number with a sign, times
// 2^(field - 150): float32_make_signed().
static uint32_t float32_code_make_signed(struct card_code *code, uint32_t number,
                                         uint32_t field)
{
    const uint32_t zero = float32_code_wide(code, 0);
    const uint32_t negative = card_code_two(code, CARD_OP_S_LESS_THAN, CARD_BOOL, number, zero);
    const uint32_t other = card_code_two(code, CARD_OP_I_SUB, CARD_WIDE, zero, number);
    const uint32_t magnitude = float32_code_pick(code, CARD_WIDE, negative, other, number);

    return float32_code_make(code, negative, magnitude, field);
}

// The bits of the float nearest to the sum of two floats: float32_sum().
static uint32_t float32_code_sum(struct card_code *code, struct float32_code_parts a,
                                 struct float32_code_parts b)
{
    const uint32_t zero = float32_code_word(code, 0);
    // The one with the larger field, and the other.
    const uint32_t swap = card_code_two(code, CARD_OP_U_GREATER_THAN, CARD_BOOL, b.field,
                                        a.field);
    const uint32_t large = float32_code_pick(code, CARD_WORD, swap, b.mantissa, a.mantissa);
    const uint32_t large_field = float32_code_pick(code, CARD_WORD, swap, b.field, a.field);
    const uint32_t large_negative = float32_code_pick(code, CARD_BOOL, swap, b.negative,
                                                      a.negative);
    const uint32_t small = float32_code_pick(code, CARD_WORD, swap, a.mantissa, b.mantissa);
    const uint32_t small_field = float32_code_pick(code, CARD_WORD, swap, a.field, b.field);
    const uint32_t small_negative = float32_code_pick(code, CARD_BOOL, swap, a.negative,
                                                      b.negative);
    const uint32_t apart = card_code_two(code, CARD_OP_I_SUB, CARD_WORD, large_field,
                                         small_field);
    // A float more than 25 exponents below another changes nothing in it:
    // the sum is the larger one, which is what comes of adding nothing to
    // it at its own exponent. Else both are whole numbers of the last
    // place of the smaller, each with its sign.
    const uint32_t far = card_code_two(code, CARD_OP_U_GREATER_THAN, CARD_BOOL, apart,
                                       float32_code_word(code, 25));
    const uint32_t up_by = float32_code_pick(code, CARD_WORD, far, zero, apart);
    const uint32_t added = float32_code_pick(code, CARD_WORD, far, zero, small);
    const uint32_t field = float32_code_pick(code, CARD_WORD, far, large_field, small_field);
    const uint32_t high = card_code_two(code, CARD_OP_SHIFT_LEFT_LOGICAL, CARD_WIDE,
                                        float32_code_widen(code, large), up_by);
    const uint32_t low = float32_code_widen(code, added);
    const uint32_t first = float32_code_signed(code, high, large_negative);
    const uint32_t second = float32_code_signed(code, low, small_negative);
    const uint32_t total = card_code_two(code, CARD_OP_I_ADD, CARD_WIDE, first, second);

    return float32_code_make_signed(code, total, field);
}

// A float with the other sign: float32_minus().
static struct float32_code_parts float32_code_minus(struct card_code *code,
                                                    struct float32_code_parts a)
{
    a.negative = card_code_one(code, CARD_OP_LOGICAL_NOT, CARD_BOOL, a.negative);
    return a;
}

// The bits of the float nearest to the product of two floats times
// 2^power: float32_product().
static uint32_t float32_code_product(struct card_code *code, struct float32_code_parts a,
                                     struct float32_code_parts b, int power)
{
    const uint32_t negative = card_code_two(code, CARD_OP_LOGICAL_NOT_EQUAL, CARD_BOOL,
                                            a.negative, b.negative);
    const uint32_t wide = float32_code_widen(code, a.mantissa);
    const uint32_t magnitude = card_code_two(code, CARD_OP_I_MUL, CARD_WIDE, wide,
                                             float32_code_widen(code, b.mantissa));
    // a.field + b.field - 150 + power, a word with its sign.
    const uint32_t fields = card_code_two(code, CARD_OP_I_ADD, CARD_WORD, a.field, b.field);
    const uint32_t field = card_code_two(code, CARD_OP_I_ADD, CARD_WORD, fields,
                                         float32_code_word(code, (uint32_t)(power - 150)));

    return float32_code_make(code, negative, magnitude, field);
}

// The bits of the float nearest to the quotient of two floats, the second
// of which is not zero: float32_quotient().
static uint32_t float32_code_quotient(struct card_code *code, struct float32_code_parts a,
                                      struct float32_code_parts b)
{
    const uint32_t zero = float32_code_wide(code, 0);
    const uint32_t negative = card_code_two(code, CARD_OP_LOGICAL_NOT_EQUAL, CARD_BOOL,
                                            a.negative, b.negative);
    // The mantissa of the first with 39 zeros below it.
    const uint32_t wide = float32_code_widen(code, a.mantissa);
    const uint32_t raised = card_code_two(code, CARD_OP_SHIFT_LEFT_LOGICAL, CARD_WIDE, wide,
                                          float32_code_word(code, 39));
    const uint32_t by = float32_code_widen(code, b.mantissa);
    const uint32_t whole = card_code_two(code, CARD_OP_U_DIV, CARD_WIDE, raised, by);
    // The division leaves something over where the whole quotient times
    // what divided is not what was divided: one division tells both.
    const uint32_t back = card_code_two(code, CARD_OP_I_MUL, CARD_WIDE, whole, by);
    const uint32_t left = card_code_two(code, CARD_OP_I_NOT_EQUAL, CARD_BOOL, back, raised);
    const uint32_t bit = float32_code_pick(code, CARD_WIDE, left, float32_code_wide(code, 1),
                                           zero);
    const uint32_t quotient = card_code_two(code, CARD_OP_BITWISE_OR, CARD_WIDE, whole, bit);
    // a.field - b.field + 111, a word with its sign.
    const uint32_t fields = card_code_two(code, CARD_OP_I_SUB, CARD_WORD, a.field, b.field);
    const uint32_t field = card_code_two(code, CARD_OP_I_ADD, CARD_WORD, fields,
                                         float32_code_word(code, 111));

    return float32_code_make(code, negative, quotient, field);
}

// The whole part of the square root of a wide number, a word:
// float32_root().
static uint32_t float32_code_root(struct card_code *code, uint32_t number)
{
    const uint32_t zero = float32_code_word(code, 0);
    const uint32_t one = float32_code_word(code, 1);
    const uint32_t root = card_code_variable(code, CARD_WORD);
    const uint32_t bit = card_code_variable(code, CARD_WORD);

    card_code_set(code, root, zero);
    card_code_set(code, bit, float32_code_word(code, 0x80000000));
    // From the highest bit down, each bit that leaves the square within
    // the number.
    card_code_loop(code);
    const uint32_t now = card_code_get(code, CARD_WORD, bit);

    card_code_while(code, card_code_two(code, CARD_OP_I_NOT_EQUAL, CARD_BOOL, now, zero));
    const uint32_t before = card_code_get(code, CARD_WORD, root);
    const uint32_t with = card_code_two(code, CARD_OP_BITWISE_OR, CARD_WORD, before, now);
    const uint32_t wide = float32_code_widen(code, with);
    const uint32_t square = card_code_two(code, CARD_OP_I_MUL, CARD_WIDE, wide, wide);
    const uint32_t beyond = card_code_two(code, CARD_OP_U_GREATER_THAN, CARD_BOOL, square,
                                          number);

    card_code_set(code, root, float32_code_pick(code, CARD_WORD, beyond, before, with));
    card_code_set(code, bit,
                  card_code_two(code, CARD_OP_SHIFT_RIGHT_LOGICAL, CARD_WORD, now, one));
    card_code_end(code);
    return card_code_get(code, CARD_WORD, root);
}

// The bits of the float nearest to the square root of a float, which is
// zero for a float that is not above zero: float32_root_of().
static uint32_t float32_code_root_of(struct card_code *code, struct float32_code_parts a)
{
    const uint32_t zero = float32_code_word(code, 0);
    const uint32_t one = float32_code_word(code, 1);
    // The mantissa with 38 zeros below it, and one more where the field
    // is odd: its root has half that exponent.
    const uint32_t odd = card_code_two(code, CARD_OP_BITWISE_AND, CARD_WORD, a.field, one);
    const uint32_t up_by = card_code_two(code, CARD_OP_I_ADD, CARD_WORD, odd,
                                         float32_code_word(code, 38));
    const uint32_t number = card_code_two(code, CARD_OP_SHIFT_LEFT_LOGICAL, CARD_WIDE,
                                          float32_code_widen(code, a.mantissa), up_by);
    // The last bit says that the whole root leaves something over, which
    // is all that the rounding has to know of it.
    const uint32_t root = card_code_two(code, CARD_OP_BITWISE_OR, CARD_WORD,
                                        float32_code_root(code, number), one);
    // (a.field - 188 - odd) / 2 + 150, a word with its sign: what is
    // halved is even.
    const uint32_t even = card_code_two(code, CARD_OP_I_SUB, CARD_WORD, a.field, odd);
    const uint32_t lowered = card_code_two(code, CARD_OP_I_SUB, CARD_WORD, even,
                                           float32_code_word(code, 188));
    const uint32_t halved = card_code_two(code, CARD_OP_SHIFT_RIGHT_ARITHMETIC, CARD_WORD,
                                          lowered, one);
    const uint32_t field = card_code_two(code, CARD_OP_I_ADD, CARD_WORD, halved,
                                         float32_code_word(code, 150));
    const uint32_t wide = float32_code_widen(code, root);
    const uint32_t made = float32_code_make(code, float32_code_false(code), wide, field);
    const uint32_t empty = card_code_two(code, CARD_OP_I_EQUAL, CARD_BOOL, a.mantissa, zero);
    const uint32_t nothing = card_code_two(code, CARD_OP_LOGICAL_OR, CARD_BOOL, a.negative,
                                           empty);

    return float32_code_pick(code, CARD_WORD, nothing, zero, made);
}

// A float of an array of the card: the parts of the one at an index.
static struct float32_code_parts float32_code_at(struct card_code *code, uint32_t array,
                                                 uint32_t index)
{
    return float32_code_take(code, card_code_load(code, CARD_WORD, array, index));
}

// A float that an entry is given as a parameter, in its low word.
static struct float32_code_parts float32_code_given(struct card_code *code, size_t parameter)
{
    return float32_code_take(code, float32_code_low(code, card_code_parameter(code, parameter)));
}

// float32_add() for the float of a thread: the sums, and the two arrays
// that are added.
static void float32_code_add(struct card_code *code, uint32_t index)
{
    const uint32_t sums = card_code_parameter(code, 1);
    const struct float32_code_parts a =
        float32_code_at(code, card_code_parameter(code, 2), index);
    const struct float32_code_parts b =
        float32_code_at(code, card_code_parameter(code, 3), index);

    card_code_store(code, CARD_WORD, sums, index, float32_code_sum(code, a, b));
}

// float32_square(): the squares, and the floats.
static void float32_code_square(struct card_code *code, uint32_t index)
{
    const uint32_t squares = card_code_parameter(code, 1);
    const struct float32_code_parts value =
        float32_code_at(code, card_code_parameter(code, 2), index);
    const uint32_t zero = float32_code_word(code, 0);
    // What is not above zero has the square zero.
    const uint32_t mantissa = float32_code_widen(
        code, float32_code_pick(code, CARD_WORD, value.negative, zero, value.mantissa));
    const uint32_t magnitude = card_code_two(code, CARD_OP_I_MUL, CARD_WIDE, mantissa, mantissa);
    // 2 * field - 150, a word with its sign.
    const uint32_t twice = card_code_two(code, CARD_OP_I_ADD, CARD_WORD, value.field,
                                         value.field);
    const uint32_t field = card_code_two(code, CARD_OP_I_SUB, CARD_WORD, twice,
                                         float32_code_word(code, 150));

    card_code_store(code, CARD_WORD, squares, index,
                    float32_code_make(code, float32_code_false(code), magnitude, field));
}

// float32_square_back(): what comes back, the floats, and their gradients.
static void float32_code_square_back(struct card_code *code, uint32_t index)
{
    const uint32_t back = card_code_parameter(code, 1);
    struct float32_code_parts value = float32_code_at(code, card_code_parameter(code, 2), index);
    const struct float32_code_parts gradient =
        float32_code_at(code, card_code_parameter(code, 3), index);

    // Nothing comes back to what was not above zero.
    value.mantissa = float32_code_pick(code, CARD_WORD, value.negative,
                                       float32_code_word(code, 0), value.mantissa);
    card_code_store(code, CARD_WORD, back, index,
                    float32_code_product(code, value, gradient, 1));
}

// float32_adam(): the weights, the two means, the gradients, and the four
// numbers of the step, in the order in which float32_adam() takes them.
static void float32_code_adam(struct card_code *code, uint32_t index)
{
    const uint32_t weights = card_code_parameter(code, 1);
    const uint32_t first = card_code_parameter(code, 2);
    const uint32_t second = card_code_parameter(code, 3);
    const struct float32_code_parts g =
        float32_code_at(code, card_code_parameter(code, 4), index);
    const struct float32_code_parts rate = float32_code_given(code, 5);
    const struct float32_code_parts first_part = float32_code_given(code, 6);
    const struct float32_code_parts second_part = float32_code_given(code, 7);
    const struct float32_code_parts least = float32_code_given(code, 8);
    const struct float32_code_parts weight = float32_code_at(code, weights, index);
    const struct float32_code_parts mean = float32_code_at(code, first, index);
    const struct float32_code_parts squares = float32_code_at(code, second, index);

    // Each mean goes a part of the way to what the step brings.
    const uint32_t to_mean = float32_code_sum(code, g, float32_code_minus(code, mean));
    const struct float32_code_parts square =
        float32_code_take(code, float32_code_product(code, g, g, 0));
    const uint32_t to_squares = float32_code_sum(code, square,
                                                 float32_code_minus(code, squares));
    const struct float32_code_parts more = float32_code_take(
        code, float32_code_product(code, float32_code_take(code, to_mean), first_part, 0));
    const struct float32_code_parts more_squares = float32_code_take(
        code, float32_code_product(code, float32_code_take(code, to_squares), second_part, 0));
    const uint32_t mean_now = float32_code_sum(code, mean, more);
    const uint32_t squares_now = float32_code_sum(code, squares, more_squares);

    card_code_store(code, CARD_WORD, first, index, mean_now);
    card_code_store(code, CARD_WORD, second, index, squares_now);
    // The weight goes against the mean, by the rate for a mean as large
    // as the root of the mean of the squares.
    const struct float32_code_parts root = float32_code_take(
        code, float32_code_root_of(code, float32_code_take(code, squares_now)));
    const struct float32_code_parts below =
        float32_code_take(code, float32_code_sum(code, root, least));
    const struct float32_code_parts way = float32_code_take(
        code, float32_code_quotient(code, float32_code_take(code, mean_now), below));
    const struct float32_code_parts change =
        float32_code_take(code, float32_code_product(code, way, rate, 0));

    card_code_store(code, CARD_WORD, weights, index,
                    float32_code_sum(code, weight, float32_code_minus(code, change)));
}

// Describes an entry. The first parameter of each is the number of its
// floats: a thread has the float at its own place among all threads of a
// run, and one whose place is beyond the floats does nothing.
static void float32_card_build(struct card_code *code, const char *entry, size_t threads)
{
    const uint32_t count = card_code_parameter(code, 0);
    const uint32_t block = float32_code_widen(code, card_code_block(code));
    const uint32_t before = card_code_two(code, CARD_OP_I_MUL, CARD_WIDE, block,
                                          float32_code_wide(code, threads));
    const uint32_t thread = float32_code_widen(code, card_code_thread(code));
    const uint32_t index = card_code_two(code, CARD_OP_I_ADD, CARD_WIDE, before, thread);

    assert(threads == FLOAT32_CARD_THREADS);
    card_code_if(code, card_code_two(code, CARD_OP_U_LESS_THAN, CARD_BOOL, index, count));
    if (strcmp(entry, "float32_add") == 0) {
        float32_code_add(code, index);
    } else if (strcmp(entry, "float32_square") == 0) {
        float32_code_square(code, index);
    } else if (strcmp(entry, "float32_square_back") == 0) {
        float32_code_square_back(code, index);
    } else {
        assert(strcmp(entry, "float32_adam") == 0);
        float32_code_adam(code, index);
    }
    card_code_end(code);
}

static const struct card_program float32_card_program = {.build = float32_card_build};

// Whether a piece of the memory of a card has room for `count` floats,
// each at a multiple of four.
static bool float32_card_holds(struct card_memory memory, size_t count)
{
    return memory.address % sizeof(float) == 0 && count <= memory.bytes / sizeof(float);
}

// Whether two arrays of `count` floats overlap in no way.
static bool float32_card_apart(struct card_memory a, struct card_memory b, size_t count)
{
    const uint64_t bytes = (uint64_t)count * sizeof(float);

    return a.address + bytes <= b.address || b.address + bytes <= a.address;
}

// Whether an array that is written is one that is read, or overlaps it in
// no way.
static bool float32_card_writes(struct card_memory written, struct card_memory read,
                                size_t count)
{
    return written.address == read.address || float32_card_apart(written, read, count);
}

// Starts an entry for as many floats as its first parameter says, a thread
// for each. More blocks than a run has, card_run() refuses.
static bool float32_card_start(struct card *card, const char *entry, const uint64_t *values,
                               size_t parameters)
{
    const size_t blocks = (size_t)(values[0] / FLOAT32_CARD_THREADS +
                                   (values[0] % FLOAT32_CARD_THREADS != 0 ? 1 : 0));

    // Nothing to compute is nothing to start, and a card takes no run
    // without blocks.
    if (values[0] == 0) {
        return card->failure == 0;
    }
    return card_run(card, &float32_card_program, entry, blocks, FLOAT32_CARD_THREADS, values,
                    parameters);
}

bool float32_card_add(struct card *card, struct card_memory sums, struct card_memory a,
                      struct card_memory b, size_t count)
{
    const uint64_t values[] = {count, sums.address, a.address, b.address};

    assert(float32_card_holds(sums, count) && float32_card_holds(a, count) &&
           float32_card_holds(b, count));
    assert(float32_card_writes(sums, a, count) && float32_card_writes(sums, b, count));
    return float32_card_start(card, "float32_add", values, 4);
}

bool float32_card_square(struct card *card, struct card_memory squares,
                         struct card_memory values, size_t count)
{
    const uint64_t given[] = {count, squares.address, values.address};

    assert(float32_card_holds(squares, count) && float32_card_holds(values, count));
    assert(float32_card_writes(squares, values, count));
    return float32_card_start(card, "float32_square", given, 3);
}

bool float32_card_square_back(struct card *card, struct card_memory back,
                              struct card_memory values, struct card_memory gradients,
                              size_t count)
{
    const uint64_t given[] = {count, back.address, values.address, gradients.address};

    assert(float32_card_holds(back, count) && float32_card_holds(values, count) &&
           float32_card_holds(gradients, count));
    assert(float32_card_writes(back, values, count) &&
           float32_card_writes(back, gradients, count));
    return float32_card_start(card, "float32_square_back", given, 4);
}

// The bits of a float.
static uint32_t float32_card_bits(float value)
{
    uint32_t bits;

    memcpy(&bits, &value, sizeof bits);
    return bits;
}

bool float32_card_adam(struct card *card, struct card_memory weights, struct card_memory first,
                       struct card_memory second, struct card_memory gradients, size_t count,
                       float rate, float first_part, float second_part, float floor)
{
    const uint32_t least = float32_card_bits(floor);
    const uint64_t given[] = {
        count,
        weights.address,
        first.address,
        second.address,
        gradients.address,
        float32_card_bits(rate),
        float32_card_bits(first_part),
        float32_card_bits(second_part),
        least,
    };

    // Above zero, as float32.c takes a float: its field is not zero, and
    // it has no sign.
    assert(least >> 23 != 0 && least >> 31 == 0);
    assert(float32_card_holds(weights, count) && float32_card_holds(first, count) &&
           float32_card_holds(second, count) && float32_card_holds(gradients, count));
    assert(float32_card_apart(weights, first, count) &&
           float32_card_apart(weights, second, count) &&
           float32_card_apart(weights, gradients, count) &&
           float32_card_apart(first, second, count) &&
           float32_card_apart(first, gradients, count) &&
           float32_card_apart(second, gradients, count));
    return float32_card_start(card, "float32_adam", given, 9);
}
