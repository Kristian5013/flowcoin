// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "crypto/slhdsa.h"

#include "base/bytes.h"
#include "base/cpu.h"
#include "crypto/keccak.h"

#include <assert.h>
#include <string.h>

// SLH-DSA-SHAKE-256s as FIPS 205 specifies it. Each function names the
// algorithms of the standard that it computes.
//
// Nearly all of the work is SHAKE256 of 96 or 128 bytes, millions of times
// for a signature and thousands for a verification. Keccak hashes four or
// eight inputs at once where the processor allows (keccak.h), so the work
// is arranged to come in groups of SLHDSA_BATCH hashes with none of the
// group idle: keys and trees are computed eight leaves at a time and level
// by level, and hash chains of different lengths are advanced by a plan
// that keeps eight of them moving (struct slhdsa_plan).
//
// An input is built once, in the buffer it is hashed from. From one hash to
// the next only the bytes that differ are written, and where a hash feeds
// another its output is written into the input of that one.

// The parameters of SLH-DSA-SHAKE-256s (FIPS 205, table 2) and the lengths
// that follow from them.
enum : size_t {
    // n: the bytes of a hash value, of a secret value and of a seed.
    SLHDSA_N = 32,
    // m: the bytes of the digest of a message.
    SLHDSA_DIGEST_BYTES = 47,

    // WOTS+ signs 32 bytes as 64 digits of 4 bits and the 3 digits of
    // their checksum. Each digit has a chain of 15 steps, and a signature
    // is one value from every chain.
    WOTS_LEN = 67,
    WOTS_STEPS = 15,
    WOTS_BYTES = WOTS_LEN * SLHDSA_N,

    // An XMSS tree holds 2^8 WOTS+ keys. Its signature is a WOTS+ signature
    // and the authentication path of the key that made it.
    XMSS_HEIGHT = 8,
    XMSS_BYTES = WOTS_BYTES + XMSS_HEIGHT * SLHDSA_N,

    // The hypertree is 8 layers of XMSS trees.
    HYPERTREE_LAYERS = 8,

    // FORS is 22 trees of 2^14 secret values. Its signature is one value
    // of every tree with the authentication path of that value.
    FORS_TREES = 22,
    FORS_HEIGHT = 14,
    FORS_TREE_BYTES = (1 + FORS_HEIGHT) * SLHDSA_N,
    FORS_BYTES = FORS_TREES * FORS_TREE_BYTES,
};

static_assert(SLHDSA_SEED_BYTES == 3 * SLHDSA_N);
static_assert(SLHDSA_PUBLIC_KEY_BYTES == 2 * SLHDSA_N);
static_assert(SLHDSA_SECRET_KEY_BYTES == 4 * SLHDSA_N);
static_assert(SLHDSA_ADDRND_BYTES == 1 * SLHDSA_N);
static_assert(SLHDSA_SIGNATURE_BYTES == SLHDSA_N + FORS_BYTES + HYPERTREE_LAYERS * XMSS_BYTES);

// Every hash but the two over the message has an input of the form
// PK.seed || ADRS || M (FIPS 205, section 11.1): the public seed, a 32-byte
// address that says which hash of the scheme this is, and the data. The
// first two parts are called the prefix here.
enum : size_t {
    SLHDSA_PREFIX_BYTES = 2 * SLHDSA_N,
    // F and PRF hash one value and H two. T hashes the 67 values of a
    // WOTS+ public key or the 22 roots of a FORS public key.
    SLHDSA_F_BYTES = SLHDSA_PREFIX_BYTES + SLHDSA_N,
    SLHDSA_H_BYTES = SLHDSA_PREFIX_BYTES + 2 * SLHDSA_N,
    WOTS_PK_BYTES = SLHDSA_PREFIX_BYTES + WOTS_BYTES,
    FORS_PK_BYTES = SLHDSA_PREFIX_BYTES + FORS_TREES * SLHDSA_N,
};

// The types of an address (FIPS 205, section 4.2).
enum : uint32_t {
    ADRS_WOTS_HASH = 0,
    ADRS_WOTS_PK = 1,
    ADRS_TREE = 2,
    ADRS_FORS_TREE = 3,
    ADRS_FORS_ROOTS = 4,
    ADRS_WOTS_PRF = 5,
    ADRS_FORS_PRF = 6,
};

// How many hashes are asked of shake256_batch at once wherever the work
// allows any number. Keccak takes four or eight inputs at a time, and
// eight fill either.
enum : size_t { SLHDSA_BATCH = 8 };

// Starts a prefix: PK.seed and an address of zeros with its layer and tree
// set, which is how algorithms 12 and 13 start the address of an XMSS tree.
static void slhdsa_prefix(uint8_t prefix[static SLHDSA_PREFIX_BYTES],
                          const uint8_t pk_seed[static SLHDSA_N], size_t layer, uint64_t tree)
{
    memcpy(prefix, pk_seed, SLHDSA_N);
    memset(prefix + SLHDSA_N, 0, SLHDSA_N);
    store32_be(prefix + 32, (uint32_t)layer);
    // The tree address is 12 bytes, of which the index of a tree fills at
    // most the last 7.
    store64_be(prefix + 40, tree);
}

// Starts the input of one type of hash from the prefix of its tree:
// ADRS.setTypeAndClear followed by ADRS.setKeyPairAddress. The types
// without a key pair address have zero in its place. What follows it in an
// address is zero in a prefix, and so here.
static void slhdsa_input(uint8_t input[static SLHDSA_PREFIX_BYTES],
                         const uint8_t prefix[static SLHDSA_PREFIX_BYTES], uint32_t type,
                         size_t keypair)
{
    memcpy(input, prefix, SLHDSA_PREFIX_BYTES);
    store32_be(input + 48, type);
    store32_be(input + 52, (uint32_t)keypair);
}

// The other member functions of an address (FIPS 205, table 1), applied to
// the address of an input.

static inline void adrs_set_key_pair_address(uint8_t input[static SLHDSA_PREFIX_BYTES],
                                             size_t keypair)
{
    store32_be(input + 52, (uint32_t)keypair);
}

static inline void adrs_set_chain_address(uint8_t input[static SLHDSA_PREFIX_BYTES], size_t chain)
{
    store32_be(input + 56, (uint32_t)chain);
}

static inline void adrs_set_hash_address(uint8_t input[static SLHDSA_PREFIX_BYTES], size_t hash)
{
    store32_be(input + 60, (uint32_t)hash);
}

static inline void adrs_set_tree_height(uint8_t input[static SLHDSA_PREFIX_BYTES], size_t height)
{
    store32_be(input + 56, (uint32_t)height);
}

static inline void adrs_set_tree_index(uint8_t input[static SLHDSA_PREFIX_BYTES], size_t index)
{
    store32_be(input + 60, (uint32_t)index);
}

// A plan for advancing chains of hashes that differ in length,
// SLHDSA_BATCH of them in every round, so that the hashing is done in full
// groups however the lengths fall.
//
// The steps of all chains are laid end to end, and that line is cut into
// SLHDSA_BATCH rows of `rounds` places each. In round t every row advances
// the chain that holds place t of the row. A chain that runs from the end
// of one row into the start of the next is advanced by the next row in the
// early rounds and by its own row in the late ones. The two never meet in
// one round, because no chain is longer than a row, and a chain takes its
// steps in the order of the rounds whichever row gives it the turn.
struct slhdsa_plan {
    // Where each chain ends in the line of all steps.
    uint16_t end[WOTS_LEN];
    size_t chains;
    size_t rounds;
    size_t round;
    // The chain each row has come to.
    uint8_t at[SLHDSA_BATCH];
};

// Plans steps[i] steps for each of at most WOTS_LEN chains.
static void slhdsa_plan_init(struct slhdsa_plan *plan, const uint8_t steps[], size_t chains)
{
    size_t total = 0;
    size_t longest = 0;

    for (size_t i = 0; i < chains; i++) {
        total += steps[i];
        plan->end[i] = (uint16_t)total;
        if (steps[i] > longest) {
            longest = steps[i];
        }
    }
    plan->chains = chains;
    // Rows that hold every step, and the longest chain in one of them.
    plan->rounds = (total + SLHDSA_BATCH - 1) / SLHDSA_BATCH;
    if (plan->rounds < longest) {
        plan->rounds = longest;
    }
    plan->round = 0;
    memset(plan->at, 0, sizeof plan->at);
}

// Gives the chains that take a step in the next round and returns how many
// they are, which is zero once every step has been taken.
static size_t slhdsa_plan_next(struct slhdsa_plan *plan, uint8_t chains[static SLHDSA_BATCH])
{
    size_t count = 0;

    if (plan->round == plan->rounds) {
        return 0;
    }
    for (size_t row = 0; row < SLHDSA_BATCH; row++) {
        const size_t place = row * plan->rounds + plan->round;
        size_t chain = plan->at[row];

        while (chain < plan->chains && plan->end[chain] <= place) {
            chain++;
        }
        plan->at[row] = (uint8_t)chain;
        if (chain < plan->chains) {
            chains[count++] = (uint8_t)chain;
        }
    }
    plan->round++;
    return count;
}

// Lines 1 to 7 of algorithms 7 and 8: the digits of a message followed by
// those of its checksum.
static void wots_digits(uint8_t digits[static WOTS_LEN], const uint8_t message[static SLHDSA_N])
{
    size_t checksum = 0;

    for (size_t i = 0; i < SLHDSA_N; i++) {
        const size_t high = message[i] >> 4;
        const size_t low = message[i] & 15;

        digits[2 * i] = (uint8_t)high;
        digits[2 * i + 1] = (uint8_t)low;
        checksum += 2 * WOTS_STEPS - high - low;
    }
    // At most 64 times 15, which is three digits.
    digits[2 * SLHDSA_N] = (uint8_t)(checksum >> 8);
    digits[2 * SLHDSA_N + 1] = (uint8_t)(checksum >> 4 & 15);
    digits[2 * SLHDSA_N + 2] = (uint8_t)(checksum & 15);
}

// Algorithm 5 for the 67 chains of a WOTS+ key at once: applies F steps[i]
// times to chain i, with hash addresses from first[i] on. chains[i] is the
// input of F for chain i: a prefix that names the chain, then its value,
// which every step replaces.
static void wots_chains(uint8_t chains[static WOTS_LEN][SLHDSA_F_BYTES],
                        const uint8_t first[static WOTS_LEN], const uint8_t steps[static WOTS_LEN])
{
    struct slhdsa_plan plan;
    uint8_t next[WOTS_LEN];
    uint8_t turn[SLHDSA_BATCH];
    size_t count;

    memcpy(next, first, sizeof next);
    slhdsa_plan_init(&plan, steps, WOTS_LEN);
    while ((count = slhdsa_plan_next(&plan, turn)) != 0) {
        const uint8_t *in[SLHDSA_BATCH];
        uint8_t *out[SLHDSA_BATCH];

        for (size_t k = 0; k < count; k++) {
            uint8_t *chain = chains[turn[k]];

            adrs_set_hash_address(chain, next[turn[k]]++);
            in[k] = chain;
            out[k] = chain + SLHDSA_PREFIX_BYTES;
        }
        shake256_batch(out, SLHDSA_N, in, SLHDSA_F_BYTES, count);
    }
}

// Algorithm 7. The prefix is that of the XMSS tree the key belongs to.
static void wots_sign(uint8_t sig[static WOTS_BYTES], const uint8_t message[static SLHDSA_N],
                      const uint8_t sk_seed[static SLHDSA_N],
                      const uint8_t prefix[static SLHDSA_PREFIX_BYTES], size_t keypair)
{
    static const uint8_t first[WOTS_LEN];
    uint8_t digits[WOTS_LEN];
    uint8_t chains[WOTS_LEN][SLHDSA_F_BYTES];
    const uint8_t *in[WOTS_LEN];
    uint8_t *out[WOTS_LEN];

    wots_digits(digits, message);
    // PRF gives each chain its secret value, in the place of the seed.
    for (size_t i = 0; i < WOTS_LEN; i++) {
        slhdsa_input(chains[i], prefix, ADRS_WOTS_PRF, keypair);
        adrs_set_chain_address(chains[i], i);
        memcpy(chains[i] + SLHDSA_PREFIX_BYTES, sk_seed, SLHDSA_N);
        in[i] = chains[i];
        out[i] = chains[i] + SLHDSA_PREFIX_BYTES;
    }
    shake256_batch(out, SLHDSA_N, in, SLHDSA_F_BYTES, WOTS_LEN);
    for (size_t i = 0; i < WOTS_LEN; i++) {
        slhdsa_input(chains[i], prefix, ADRS_WOTS_HASH, keypair);
        adrs_set_chain_address(chains[i], i);
    }
    wots_chains(chains, first, digits);
    for (size_t i = 0; i < WOTS_LEN; i++) {
        memcpy(sig + i * SLHDSA_N, chains[i] + SLHDSA_PREFIX_BYTES, SLHDSA_N);
    }
}

// Algorithm 8.
static void wots_pk_from_sig(uint8_t pk[static SLHDSA_N], const uint8_t sig[static WOTS_BYTES],
                             const uint8_t message[static SLHDSA_N],
                             const uint8_t prefix[static SLHDSA_PREFIX_BYTES], size_t keypair)
{
    uint8_t digits[WOTS_LEN];
    uint8_t steps[WOTS_LEN];
    uint8_t chains[WOTS_LEN][SLHDSA_F_BYTES];
    uint8_t ends[WOTS_PK_BYTES];

    wots_digits(digits, message);
    for (size_t i = 0; i < WOTS_LEN; i++) {
        slhdsa_input(chains[i], prefix, ADRS_WOTS_HASH, keypair);
        adrs_set_chain_address(chains[i], i);
        memcpy(chains[i] + SLHDSA_PREFIX_BYTES, sig + i * SLHDSA_N, SLHDSA_N);
        steps[i] = (uint8_t)(WOTS_STEPS - digits[i]);
    }
    wots_chains(chains, digits, steps);

    slhdsa_input(ends, prefix, ADRS_WOTS_PK, keypair);
    for (size_t i = 0; i < WOTS_LEN; i++) {
        memcpy(ends + SLHDSA_PREFIX_BYTES + i * SLHDSA_N, chains[i] + SLHDSA_PREFIX_BYTES,
               SLHDSA_N);
    }
    shake256(pk, SLHDSA_N, ends, sizeof ends);
}

// What wots_leaves works in. Each of the keys it computes at once has an
// input of PRF and one of F, which all chains of the key pass through, and
// an input of T that collects the ends of the chains.
struct wots_leaves {
    uint8_t prf[SLHDSA_BATCH][SLHDSA_F_BYTES];
    uint8_t f[SLHDSA_BATCH][SLHDSA_F_BYTES];
    uint8_t ends[SLHDSA_BATCH][WOTS_PK_BYTES];
};

static void wots_leaves_init(struct wots_leaves *work, const uint8_t sk_seed[static SLHDSA_N],
                             const uint8_t prefix[static SLHDSA_PREFIX_BYTES])
{
    for (size_t k = 0; k < SLHDSA_BATCH; k++) {
        slhdsa_input(work->prf[k], prefix, ADRS_WOTS_PRF, 0);
        memcpy(work->prf[k] + SLHDSA_PREFIX_BYTES, sk_seed, SLHDSA_N);
        slhdsa_input(work->f[k], prefix, ADRS_WOTS_HASH, 0);
        slhdsa_input(work->ends[k], prefix, ADRS_WOTS_PK, 0);
    }
}

// Algorithm 6 for SLHDSA_BATCH keys at once: writes the public keys of the
// key pairs `first` and up to out, 32 bytes each. All chains of a key are
// 15 steps long, so the keys advance side by side, chain after chain.
static void wots_leaves(uint8_t *out, size_t first, void *source)
{
    struct wots_leaves *work = source;
    const uint8_t *prf_in[SLHDSA_BATCH];
    const uint8_t *f_in[SLHDSA_BATCH];
    uint8_t *f_out[SLHDSA_BATCH];
    const uint8_t *ends_in[SLHDSA_BATCH];
    uint8_t *ends_out[SLHDSA_BATCH];

    for (size_t k = 0; k < SLHDSA_BATCH; k++) {
        adrs_set_key_pair_address(work->prf[k], first + k);
        adrs_set_key_pair_address(work->f[k], first + k);
        adrs_set_key_pair_address(work->ends[k], first + k);
        prf_in[k] = work->prf[k];
        f_in[k] = work->f[k];
        f_out[k] = work->f[k] + SLHDSA_PREFIX_BYTES;
        ends_in[k] = work->ends[k];
        ends_out[k] = out + k * SLHDSA_N;
    }
    for (size_t i = 0; i < WOTS_LEN; i++) {
        for (size_t k = 0; k < SLHDSA_BATCH; k++) {
            adrs_set_chain_address(work->prf[k], i);
            adrs_set_chain_address(work->f[k], i);
        }
        shake256_batch(f_out, SLHDSA_N, prf_in, SLHDSA_F_BYTES, SLHDSA_BATCH);
        for (size_t j = 0; j < WOTS_STEPS; j++) {
            for (size_t k = 0; k < SLHDSA_BATCH; k++) {
                adrs_set_hash_address(work->f[k], j);
            }
            shake256_batch(f_out, SLHDSA_N, f_in, SLHDSA_F_BYTES, SLHDSA_BATCH);
        }
        for (size_t k = 0; k < SLHDSA_BATCH; k++) {
            memcpy(work->ends[k] + SLHDSA_PREFIX_BYTES + i * SLHDSA_N,
                   work->f[k] + SLHDSA_PREFIX_BYTES, SLHDSA_N);
        }
    }
    shake256_batch(ends_out, SLHDSA_N, ends_in, WOTS_PK_BYTES, SLHDSA_BATCH);
}

// What fors_leaves works in: an input of PRF and one of F for each of the
// leaves it computes at once.
struct fors_leaves {
    uint8_t prf[SLHDSA_BATCH][SLHDSA_F_BYTES];
    uint8_t f[SLHDSA_BATCH][SLHDSA_F_BYTES];
};

static void fors_leaves_init(struct fors_leaves *work, const uint8_t sk_seed[static SLHDSA_N],
                             const uint8_t prefix[static SLHDSA_PREFIX_BYTES], size_t keypair)
{
    for (size_t k = 0; k < SLHDSA_BATCH; k++) {
        slhdsa_input(work->prf[k], prefix, ADRS_FORS_PRF, keypair);
        memcpy(work->prf[k] + SLHDSA_PREFIX_BYTES, sk_seed, SLHDSA_N);
        slhdsa_input(work->f[k], prefix, ADRS_FORS_TREE, keypair);
    }
}

// Algorithm 15 at height 0 for SLHDSA_BATCH leaves at once: writes the
// leaves of index `first` and up to out, 32 bytes each.
static void fors_leaves(uint8_t *out, size_t first, void *source)
{
    struct fors_leaves *work = source;
    const uint8_t *prf_in[SLHDSA_BATCH];
    const uint8_t *f_in[SLHDSA_BATCH];
    uint8_t *f_out[SLHDSA_BATCH];
    uint8_t *leaf_out[SLHDSA_BATCH];

    for (size_t k = 0; k < SLHDSA_BATCH; k++) {
        adrs_set_tree_index(work->prf[k], first + k);
        adrs_set_tree_index(work->f[k], first + k);
        prf_in[k] = work->prf[k];
        f_in[k] = work->f[k];
        f_out[k] = work->f[k] + SLHDSA_PREFIX_BYTES;
        leaf_out[k] = out + k * SLHDSA_N;
    }
    shake256_batch(f_out, SLHDSA_N, prf_in, SLHDSA_F_BYTES, SLHDSA_BATCH);
    shake256_batch(leaf_out, SLHDSA_N, f_in, SLHDSA_F_BYTES, SLHDSA_BATCH);
}

// A tree is computed in parts of 2^8 leaves, the size of an XMSS tree. A
// part is reduced to its root before the next is begun, and the roots of
// the parts are reduced to the root of the tree, so the nodes held at any
// time are those of one part and one root for each part.
enum : size_t {
    TREE_PART_HEIGHT = XMSS_HEIGHT,
    TREE_PART = (size_t)1 << TREE_PART_HEIGHT,
    TREE_PARTS = (size_t)1 << (FORS_HEIGHT - TREE_PART_HEIGHT),
};

static_assert(TREE_PART % SLHDSA_BATCH == 0);

// Hashes `count` adjacent nodes of height `from` pairwise, and the results
// again, up to their ancestors of height `to`: algorithms 9 and 15 above
// the leaves, a level at a time. It works in place and leaves the
// ancestors at the start of nodes. `first` is the index that nodes[0] has
// at its height, and `start` the start of the input of H for the tree.
//
// Where auth is not null, it receives the nodes of the authentication path
// of leaf `target` that pass through here: at each height the sibling of
// the ancestor of that leaf, if it is one of the nodes.
static void slhdsa_tree_reduce(uint8_t *nodes, size_t count, size_t from, size_t to, size_t first,
                               uint8_t *auth, size_t target,
                               const uint8_t start[static SLHDSA_PREFIX_BYTES])
{
    uint8_t h[SLHDSA_BATCH][SLHDSA_H_BYTES];
    const uint8_t *in[SLHDSA_BATCH];
    uint8_t *out[SLHDSA_BATCH];

    for (size_t k = 0; k < SLHDSA_BATCH; k++) {
        memcpy(h[k], start, SLHDSA_PREFIX_BYTES);
        in[k] = h[k];
    }
    for (size_t height = from; height < to; height++) {
        if (auth != nullptr) {
            // Where the sibling is among the nodes; far out of range if it
            // lies before them.
            const size_t sibling = (target >> height ^ 1) - first;

            if (sibling < count) {
                memcpy(auth + height * SLHDSA_N, nodes + sibling * SLHDSA_N, SLHDSA_N);
            }
        }
        count /= 2;
        first /= 2;
        for (size_t done = 0; done < count; done += SLHDSA_BATCH) {
            const size_t group = count - done < SLHDSA_BATCH ? count - done : SLHDSA_BATCH;

            // A parent is written over a node of lower index than its
            // children, which by then is in an input.
            for (size_t k = 0; k < group; k++) {
                adrs_set_tree_height(h[k], height + 1);
                adrs_set_tree_index(h[k], first + done + k);
                memcpy(h[k] + SLHDSA_PREFIX_BYTES, nodes + 2 * (done + k) * SLHDSA_N,
                       2 * SLHDSA_N);
                out[k] = nodes + (done + k) * SLHDSA_N;
            }
            shake256_batch(out, SLHDSA_N, in, SLHDSA_H_BYTES, group);
        }
    }
}

// Writes the SLHDSA_BATCH leaves of index `first` and up to out.
typedef void slhdsa_leaves(uint8_t *out, size_t first, void *source);

// Computes the root of a tree of 2^height leaves (algorithm 9 or 15 at the
// root) and, where auth is not null, the authentication path of leaf
// `target` (lines 1 to 4 of algorithm 10, lines 5 to 8 of algorithm 16).
// The leaves have the indices from `first` on and `target` is one of them.
static void slhdsa_tree(uint8_t root[static SLHDSA_N], uint8_t *auth, size_t target, size_t height,
                        size_t first, const uint8_t start[static SLHDSA_PREFIX_BYTES],
                        slhdsa_leaves *leaves, void *source)
{
    uint8_t nodes[TREE_PART * SLHDSA_N];
    uint8_t roots[TREE_PARTS * SLHDSA_N];
    const size_t parts = (size_t)1 << (height - TREE_PART_HEIGHT);

    for (size_t part = 0; part < parts; part++) {
        const size_t leaf = first + part * TREE_PART;

        for (size_t k = 0; k < TREE_PART; k += SLHDSA_BATCH) {
            leaves(nodes + k * SLHDSA_N, leaf + k, source);
        }
        slhdsa_tree_reduce(nodes, TREE_PART, 0, TREE_PART_HEIGHT, leaf, auth, target, start);
        memcpy(roots + part * SLHDSA_N, nodes, SLHDSA_N);
    }
    slhdsa_tree_reduce(roots, parts, TREE_PART_HEIGHT, height, first >> TREE_PART_HEIGHT, auth,
                       target, start);
    memcpy(root, roots, SLHDSA_N);
}

// Lines 6 to 18 of algorithm 11 and lines 7 to 18 of algorithm 17, for at
// most FORS_TREES leaves at once: computes the root that each leaf and its
// authentication path lead to and writes the roots to `roots`, 32 bytes
// each. index[k] is the index of leaf k and auth[k] its path.
//
// h[k] is the input of H for leaf k. The caller has started it for the
// tree and put the leaf into the half that its index gives it: the first
// for an even index, the second for an odd one. Each hash is then written
// into the half where the next one takes it from.
static void slhdsa_roots(uint8_t *roots, uint8_t h[][SLHDSA_H_BYTES], const size_t index[],
                         const uint8_t *const auth[], size_t count, size_t height)
{
    struct slhdsa_plan plan;
    uint8_t steps[FORS_TREES];
    uint8_t level[FORS_TREES] = {};
    uint8_t turn[SLHDSA_BATCH];
    size_t n;

    memset(steps, (int)height, count);
    slhdsa_plan_init(&plan, steps, count);
    while ((n = slhdsa_plan_next(&plan, turn)) != 0) {
        const uint8_t *in[SLHDSA_BATCH];
        uint8_t *out[SLHDSA_BATCH];

        for (size_t j = 0; j < n; j++) {
            const size_t k = turn[j];
            // The node in h[k] and its index among the nodes of its height.
            const size_t z = level[k]++;
            const size_t node = index[k] >> z;
            uint8_t *halves = h[k] + SLHDSA_PREFIX_BYTES;

            adrs_set_tree_height(h[k], z + 1);
            adrs_set_tree_index(h[k], node >> 1);
            memcpy(halves + (~node & 1) * SLHDSA_N, auth[k] + z * SLHDSA_N, SLHDSA_N);
            in[j] = h[k];
            out[j] = z + 1 == height ? roots + k * SLHDSA_N : halves + (node >> 1 & 1) * SLHDSA_N;
        }
        shake256_batch(out, SLHDSA_N, in, SLHDSA_H_BYTES, n);
    }
}

// Algorithm 9 at the root: the public key of an XMSS tree. Where auth is
// not null, also the authentication path of key `leaf`, which is lines 1
// to 4 of algorithm 10.
static void xmss_tree(uint8_t root[static SLHDSA_N], uint8_t *auth, size_t leaf,
                      const uint8_t sk_seed[static SLHDSA_N],
                      const uint8_t prefix[static SLHDSA_PREFIX_BYTES])
{
    struct wots_leaves work;
    uint8_t start[SLHDSA_PREFIX_BYTES];

    wots_leaves_init(&work, sk_seed, prefix);
    slhdsa_input(start, prefix, ADRS_TREE, 0);
    slhdsa_tree(root, auth, leaf, XMSS_HEIGHT, 0, start, wots_leaves, &work);
}

// Algorithm 10, and the public key of the tree that signs, which the next
// layer needs: it comes out of the work that the authentication path takes.
// root may be the same array as message.
static void xmss_sign(uint8_t sig[static XMSS_BYTES], uint8_t root[static SLHDSA_N],
                      const uint8_t message[static SLHDSA_N],
                      const uint8_t sk_seed[static SLHDSA_N],
                      const uint8_t prefix[static SLHDSA_PREFIX_BYTES], size_t leaf)
{
    wots_sign(sig, message, sk_seed, prefix, leaf);
    xmss_tree(root, sig + WOTS_BYTES, leaf, sk_seed, prefix);
}

// Algorithm 11. node is the message on entry and the public key on return.
static void xmss_pk_from_sig(uint8_t node[static SLHDSA_N], const uint8_t sig[static XMSS_BYTES],
                             const uint8_t prefix[static SLHDSA_PREFIX_BYTES], size_t leaf)
{
    uint8_t h[1][SLHDSA_H_BYTES];
    const uint8_t *auth = sig + WOTS_BYTES;

    slhdsa_input(h[0], prefix, ADRS_TREE, 0);
    wots_pk_from_sig(h[0] + SLHDSA_PREFIX_BYTES + (leaf & 1) * SLHDSA_N, sig, node, prefix, leaf);
    slhdsa_roots(node, h, &leaf, &auth, 1, XMSS_HEIGHT);
}

// Algorithm 12. node is the message on entry. On return it is the public
// key of the top tree, which is PK.root.
static void hypertree_sign(uint8_t sig[static HYPERTREE_LAYERS * XMSS_BYTES],
                           uint8_t node[static SLHDSA_N], const uint8_t sk_seed[static SLHDSA_N],
                           const uint8_t pk_seed[static SLHDSA_N], uint64_t tree, size_t leaf)
{
    for (size_t layer = 0; layer < HYPERTREE_LAYERS; layer++) {
        uint8_t prefix[SLHDSA_PREFIX_BYTES];

        slhdsa_prefix(prefix, pk_seed, layer, tree);
        xmss_sign(sig + layer * XMSS_BYTES, node, node, sk_seed, prefix, leaf);
        leaf = (size_t)(tree % ((uint64_t)1 << XMSS_HEIGHT));
        tree >>= XMSS_HEIGHT;
    }
}

// Algorithm 13 up to its comparison. node is the message on entry and the
// public key of the top tree on return.
static void hypertree_root(uint8_t node[static SLHDSA_N],
                           const uint8_t sig[static HYPERTREE_LAYERS * XMSS_BYTES],
                           const uint8_t pk_seed[static SLHDSA_N], uint64_t tree, size_t leaf)
{
    for (size_t layer = 0; layer < HYPERTREE_LAYERS; layer++) {
        uint8_t prefix[SLHDSA_PREFIX_BYTES];

        slhdsa_prefix(prefix, pk_seed, layer, tree);
        xmss_pk_from_sig(node, sig + layer * XMSS_BYTES, prefix, leaf);
        leaf = (size_t)(tree % ((uint64_t)1 << XMSS_HEIGHT));
        tree >>= XMSS_HEIGHT;
    }
}

// Algorithm 16, and the public key of the FORS key that signs (algorithm
// 17), whose parts come out of the work that the authentication paths
// take. indices[i] selects the value of tree i.
static void fors_sign(uint8_t sig[static FORS_BYTES], uint8_t pk[static SLHDSA_N],
                      const uint16_t indices[static FORS_TREES],
                      const uint8_t sk_seed[static SLHDSA_N],
                      const uint8_t prefix[static SLHDSA_PREFIX_BYTES], size_t keypair)
{
    struct fors_leaves work;
    uint8_t start[SLHDSA_PREFIX_BYTES];
    uint8_t roots[FORS_PK_BYTES];

    fors_leaves_init(&work, sk_seed, prefix, keypair);
    slhdsa_input(start, prefix, ADRS_FORS_TREE, keypair);
    slhdsa_input(roots, prefix, ADRS_FORS_ROOTS, keypair);
    for (size_t i = 0; i < FORS_TREES; i++) {
        const size_t first = i << FORS_HEIGHT;
        const size_t target = first + indices[i];
        uint8_t *part = sig + i * FORS_TREE_BYTES;

        // Algorithm 14: the secret value that the signature reveals.
        adrs_set_tree_index(work.prf[0], target);
        shake256(part, SLHDSA_N, work.prf[0], SLHDSA_F_BYTES);
        slhdsa_tree(roots + SLHDSA_PREFIX_BYTES + i * SLHDSA_N, part + SLHDSA_N, target,
                    FORS_HEIGHT, first, start, fors_leaves, &work);
    }
    shake256(pk, SLHDSA_N, roots, sizeof roots);
}

// Algorithm 17.
static void fors_pk_from_sig(uint8_t pk[static SLHDSA_N], const uint8_t sig[static FORS_BYTES],
                             const uint16_t indices[static FORS_TREES],
                             const uint8_t prefix[static SLHDSA_PREFIX_BYTES], size_t keypair)
{
    uint8_t f[FORS_TREES][SLHDSA_F_BYTES];
    uint8_t h[FORS_TREES][SLHDSA_H_BYTES];
    uint8_t roots[FORS_PK_BYTES];
    size_t index[FORS_TREES];
    const uint8_t *auth[FORS_TREES];
    const uint8_t *in[FORS_TREES];
    uint8_t *out[FORS_TREES];

    for (size_t i = 0; i < FORS_TREES; i++) {
        const uint8_t *part = sig + i * FORS_TREE_BYTES;

        index[i] = (i << FORS_HEIGHT) + indices[i];
        auth[i] = part + SLHDSA_N;
        slhdsa_input(f[i], prefix, ADRS_FORS_TREE, keypair);
        adrs_set_tree_index(f[i], index[i]);
        memcpy(f[i] + SLHDSA_PREFIX_BYTES, part, SLHDSA_N);
        slhdsa_input(h[i], prefix, ADRS_FORS_TREE, keypair);
        in[i] = f[i];
        out[i] = h[i] + SLHDSA_PREFIX_BYTES + (index[i] & 1) * SLHDSA_N;
    }
    shake256_batch(out, SLHDSA_N, in, SLHDSA_F_BYTES, FORS_TREES);

    slhdsa_input(roots, prefix, ADRS_FORS_ROOTS, keypair);
    slhdsa_roots(roots + SLHDSA_PREFIX_BYTES, h, index, auth, FORS_TREES, FORS_HEIGHT);
    shake256(pk, SLHDSA_N, roots, sizeof roots);
}

// Absorbs a message as algorithms 22 and 24 hand it on: a zero byte, the
// length of the context, the context, the message.
static void slhdsa_absorb_message(struct keccak *sponge, const uint8_t *msg, size_t msg_len,
                                  const uint8_t *ctx, size_t ctx_len)
{
    const uint8_t header[2] = {0, (uint8_t)ctx_len};

    keccak_absorb(sponge, header, sizeof header);
    keccak_absorb(sponge, ctx, ctx_len);
    keccak_absorb(sponge, msg, msg_len);
}

// Lines 6 to 10 of algorithm 19, which are lines 9 to 13 of algorithm 20:
// splits the digest of a message into the 22 indices that FORS signs, the
// tree of the bottom layer and the leaf of that tree whose keys sign.
static void slhdsa_split(uint16_t indices[static FORS_TREES], uint64_t *tree, size_t *leaf,
                         const uint8_t digest[static SLHDSA_DIGEST_BYTES])
{
    const uint8_t *in = digest;
    uint32_t total = 0;
    size_t bits = 0;

    // Algorithm 4 with 14 bits to a number: the indices from the first 39
    // bytes, most significant bits first.
    for (size_t i = 0; i < FORS_TREES; i++) {
        while (bits < FORS_HEIGHT) {
            total = total << 8 | *in++;
            bits += 8;
        }
        bits -= FORS_HEIGHT;
        indices[i] = (uint16_t)(total >> bits & ((1u << FORS_HEIGHT) - 1));
    }
    // The next 7 bytes are the 56 bits of the tree and the last byte is
    // the 8 bits of the leaf, so neither needs reducing.
    *tree = 0;
    for (size_t i = 0; i < 7; i++) {
        *tree = *tree << 8 | *in++;
    }
    *leaf = *in;
}

// H_msg: the digest of a message, of the randomizer of its signature and
// of the public key.
static void slhdsa_digest(uint8_t digest[static SLHDSA_DIGEST_BYTES],
                          const uint8_t r[static SLHDSA_N],
                          const uint8_t pk[static SLHDSA_PUBLIC_KEY_BYTES], const uint8_t *msg,
                          size_t msg_len, const uint8_t *ctx, size_t ctx_len)
{
    struct keccak sponge;

    shake256_init(&sponge);
    keccak_absorb(&sponge, r, SLHDSA_N);
    keccak_absorb(&sponge, pk, SLHDSA_PUBLIC_KEY_BYTES);
    slhdsa_absorb_message(&sponge, msg, msg_len, ctx, ctx_len);
    keccak_squeeze(&sponge, digest, SLHDSA_DIGEST_BYTES);
}

// Key generation and signing work with the secret key, and what they leave
// behind would give it away: SK.seed in the inputs of PRF, the secret
// values of one-time keys, states of Keccak. No function above clears its
// variables. Each of the two operations is instead one call, and when that
// call has returned, all it had on the stack is cleared at once, and the
// registers with it (cpu_wipe). So nothing rests on knowing which variables
// hold secrets, or what the compiler has put beside them.
//
// Two things make this hold. The call is never inlined, so its variables
// lie below the frame of the function that clears. And it reaches no deeper
// into the stack than is cleared: its largest variables, which are the
// working memory of wots_leaves and the nodes of slhdsa_tree, take less
// than half of that, and all the rest is a few thousand bytes.
static_assert(sizeof(struct wots_leaves) + (TREE_PART + TREE_PARTS) * SLHDSA_N <=
              CPU_WIPE_STACK / 2);

// Algorithm 18.
[[gnu::noinline]] static void slhdsa_keygen_work(uint8_t pk[static SLHDSA_PUBLIC_KEY_BYTES],
                                                 uint8_t sk[static SLHDSA_SECRET_KEY_BYTES],
                                                 const uint8_t seed[static SLHDSA_SEED_BYTES])
{
    const uint8_t *sk_seed = seed;
    const uint8_t *pk_seed = seed + 2 * SLHDSA_N;
    uint8_t prefix[SLHDSA_PREFIX_BYTES];
    uint8_t root[SLHDSA_N];

    slhdsa_prefix(prefix, pk_seed, HYPERTREE_LAYERS - 1, 0);
    xmss_tree(root, nullptr, 0, sk_seed, prefix);

    memcpy(pk, pk_seed, SLHDSA_N);
    memcpy(pk + SLHDSA_N, root, SLHDSA_N);
    memmove(sk, seed, SLHDSA_SEED_BYTES);
    memcpy(sk + SLHDSA_SEED_BYTES, root, SLHDSA_N);
}

void slhdsa_keygen(uint8_t pk[static SLHDSA_PUBLIC_KEY_BYTES],
                   uint8_t sk[static SLHDSA_SECRET_KEY_BYTES],
                   const uint8_t seed[static SLHDSA_SEED_BYTES])
{
    slhdsa_keygen_work(pk, sk, seed);
    cpu_wipe();
}

// Algorithm 22 with algorithm 19 inside it.
[[gnu::noinline]] static void slhdsa_sign_work(uint8_t sig[static SLHDSA_SIGNATURE_BYTES],
                                               const uint8_t sk[static SLHDSA_SECRET_KEY_BYTES],
                                               const uint8_t *msg, size_t msg_len,
                                               const uint8_t *ctx, size_t ctx_len,
                                               const uint8_t *addrnd)
{
    const uint8_t *sk_seed = sk;
    const uint8_t *sk_prf = sk + SLHDSA_N;
    const uint8_t *pk = sk + 2 * SLHDSA_N;
    struct keccak sponge;
    uint8_t digest[SLHDSA_DIGEST_BYTES];
    uint16_t indices[FORS_TREES];
    uint64_t tree;
    size_t leaf;
    uint8_t prefix[SLHDSA_PREFIX_BYTES];
    uint8_t node[SLHDSA_N];

    // The randomizer R, by PRF_msg. Without addrnd, PK.seed stands in.
    shake256_init(&sponge);
    keccak_absorb(&sponge, sk_prf, SLHDSA_N);
    keccak_absorb(&sponge, addrnd != nullptr ? addrnd : pk, SLHDSA_N);
    slhdsa_absorb_message(&sponge, msg, msg_len, ctx, ctx_len);
    keccak_squeeze(&sponge, sig, SLHDSA_N);

    slhdsa_digest(digest, sig, pk, msg, msg_len, ctx, ctx_len);
    slhdsa_split(indices, &tree, &leaf, digest);

    slhdsa_prefix(prefix, pk, 0, tree);
    fors_sign(sig + SLHDSA_N, node, indices, sk_seed, prefix, leaf);
    hypertree_sign(sig + SLHDSA_N + FORS_BYTES, node, sk_seed, pk, tree, leaf);
}

void slhdsa_sign(uint8_t sig[static SLHDSA_SIGNATURE_BYTES],
                 const uint8_t sk[static SLHDSA_SECRET_KEY_BYTES], const uint8_t *msg,
                 size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t *addrnd)
{
    assert(ctx_len <= SLHDSA_CONTEXT_MAX);

    slhdsa_sign_work(sig, sk, msg, msg_len, ctx, ctx_len, addrnd);
    cpu_wipe();
}

// Algorithm 24 with algorithm 20 inside it.
bool slhdsa_verify(const uint8_t pk[static SLHDSA_PUBLIC_KEY_BYTES], const uint8_t *msg,
                   size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t *sig,
                   size_t sig_len)
{
    uint8_t digest[SLHDSA_DIGEST_BYTES];
    uint16_t indices[FORS_TREES];
    uint64_t tree;
    size_t leaf;
    uint8_t prefix[SLHDSA_PREFIX_BYTES];
    uint8_t node[SLHDSA_N];

    if (sig_len != SLHDSA_SIGNATURE_BYTES || ctx_len > SLHDSA_CONTEXT_MAX) {
        return false;
    }
    slhdsa_digest(digest, sig, pk, msg, msg_len, ctx, ctx_len);
    slhdsa_split(indices, &tree, &leaf, digest);

    slhdsa_prefix(prefix, pk, 0, tree);
    fors_pk_from_sig(node, sig + SLHDSA_N, indices, prefix, leaf);
    hypertree_root(node, sig + SLHDSA_N + FORS_BYTES, pk, tree, leaf);
    return memcmp(node, pk + SLHDSA_N, SLHDSA_N) == 0;
}
