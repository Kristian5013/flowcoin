#ifndef FLOWCOIN_CRYPTO_KECCAK_H
#define FLOWCOIN_CRYPTO_KECCAK_H

#include <stddef.h>
#include <stdint.h>

#include "status.h"

/* SHAKE128 / SHAKE256 extendable-output functions (FIPS 202).
 *
 * Both absorb an arbitrary-length byte string and squeeze an
 * arbitrary-length output. The rate is 168 bytes for SHAKE128
 * (capacity 256 bits) and 136 bytes for SHAKE256 (capacity 512 bits);
 * the domain-separation suffix is 0x1F.
 *
 * input may be NULL only when input_len is 0. output may be NULL only
 * when output_len is 0. On any invalid argument FC_ERROR_INVALID_ARGUMENT
 * is returned and no output bytes are written. */

fc_status fc_shake128(const uint8_t *input, size_t input_len, uint8_t *output,
                      size_t output_len);
fc_status fc_shake256(const uint8_t *input, size_t input_len, uint8_t *output,
                      size_t output_len);

/* Batch SHAKE: hash count independent messages at once. All inputs must
 * have the same input_len and all outputs the same output_len; this is
 * the shape of SLH-DSA's many fixed-size hash calls. On x86-64 with
 * AVX2, groups of four are processed in parallel with one permutation;
 * the rest fall back to the scalar path. Results are byte-identical to
 * calling fc_shake128 / fc_shake256 per message. count == 0, a NULL
 * array, or a NULL element with non-zero length is an error. */
fc_status fc_shake128_batch(const uint8_t *const inputs[], size_t input_len,
                            uint8_t *const outputs[], size_t output_len,
                            size_t count);
fc_status fc_shake256_batch(const uint8_t *const inputs[], size_t input_len,
                            uint8_t *const outputs[], size_t output_len,
                            size_t count);

#endif /* FLOWCOIN_CRYPTO_KECCAK_H */
