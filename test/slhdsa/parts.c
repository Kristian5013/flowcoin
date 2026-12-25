// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Tests of the parts of slhdsa.c. Nothing outside that file can call them,
// and FIPS 205 asks that they not be offered on their own, yet they have
// to be tested directly: a verifier must do what the standard says with
// digits and indices that no signature made here will ever show it, and
// only a call of the part itself can put them there.
//
// So this file is slhdsa.c with tests after it. The three functions that
// slhdsa.c offers are renamed here, to leave the names to the core that
// the other tests call.
#define slhdsa_keygen slhdsa_parts_keygen
#define slhdsa_sign slhdsa_parts_sign
#define slhdsa_verify slhdsa_parts_verify

#include "crypto/slhdsa.c"

#include "test/check.h"
#include "test/slhdsa/vectors.h"
#include "test/suites.h"

enum {
    HASH_LEN = 64,
    // The trees that test_tree computes are at most as high as those of
    // FORS.
    NODES_MAX = 2 << FORS_HEIGHT,
};

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

static uint8_t sk_seed[SLHDSA_N];
static uint8_t pk_seed[SLHDSA_N];

// Runs a plan to its end. It has to give every chain its steps and no
// chain two of them in one round, and it has to take the fewest rounds
// that allows: every group full, as far as the longest chain permits.
// Each row has to remember the chain it has come to, which is where it
// looks on from in the next round.
static void check_plan(const uint8_t steps[], size_t chains)
{
    struct slhdsa_plan plan;
    size_t end[WOTS_LEN];
    uint8_t taken[WOTS_LEN] = {};
    uint8_t turn[SLHDSA_BATCH];
    size_t total = 0;
    size_t longest = 0;
    size_t rounds = 0;
    size_t count;
    bool sound = true;
    bool remembered = true;

    for (size_t i = 0; i < chains; i++) {
        total += steps[i];
        end[i] = total;
        longest = steps[i] > longest ? steps[i] : longest;
    }
    slhdsa_plan_init(&plan, steps, chains);
    // A plan that works takes no more rounds than there are steps.
    while (sound && rounds <= total && (count = slhdsa_plan_next(&plan, turn)) != 0) {
        for (size_t k = 0; k < count && sound; k++) {
            sound = turn[k] < chains && taken[turn[k]] < steps[turn[k]];
            for (size_t j = 0; j < k; j++) {
                sound = sound && turn[j] != turn[k];
            }
            if (sound) {
                taken[turn[k]]++;
            }
        }
        for (size_t row = 0; row < SLHDSA_BATCH; row++) {
            // The place of the row in this round, and the chain that holds
            // it: the first to end beyond the place.
            const size_t place = row * plan.rounds + rounds;
            size_t chain = 0;

            while (chain < chains && end[chain] <= place) {
                chain++;
            }
            remembered = remembered && plan.at[row] == chain;
        }
        rounds++;
    }
    CHECK(sound);
    CHECK(remembered);
    CHECK(memcmp(taken, steps, chains) == 0);

    const size_t full = (total + SLHDSA_BATCH - 1) / SLHDSA_BATCH;
    CHECK(rounds == (full > longest ? full : longest));
    CHECK(slhdsa_plan_next(&plan, turn) == 0);
}

static void test_plan(void)
{
    uint8_t steps[WOTS_LEN];
    uint8_t random[2 * WOTS_LEN];

    // Nothing to do, and the most there can be.
    memset(steps, 0, sizeof steps);
    check_plan(steps, 0);
    check_plan(steps, WOTS_LEN);
    memset(steps, WOTS_STEPS, sizeof steps);
    check_plan(steps, WOTS_LEN);
    memset(steps, 255, sizeof steps);
    check_plan(steps, WOTS_LEN);

    // One chain alone, wherever it is and however long: its steps cannot
    // share a round, so the rounds are as many as the steps.
    for (size_t i = 0; i < WOTS_LEN; i++) {
        for (size_t length = 1; length <= WOTS_STEPS; length++) {
            memset(steps, 0, sizeof steps);
            steps[i] = (uint8_t)length;
            check_plan(steps, WOTS_LEN);
        }
    }

    // Chains of one length: the paths of 1 to 22 trees.
    for (size_t chains = 1; chains <= FORS_TREES; chains++) {
        memset(steps, FORS_HEIGHT, chains);
        check_plan(steps, chains);
        memset(steps, XMSS_HEIGHT, chains);
        check_plan(steps, chains);
    }

    // Lengths as the digits of a message give them, then with most chains
    // at rest, then with fewer chains.
    for (size_t round = 0; round < 256; round++) {
        const uint8_t seed = (uint8_t)round;

        shake256(random, sizeof random, &seed, 1);
        for (size_t i = 0; i < WOTS_LEN; i++) {
            steps[i] = random[i] & 15;
        }
        check_plan(steps, WOTS_LEN);
        check_plan(steps, 1 + round % WOTS_LEN);
        for (size_t i = 0; i < WOTS_LEN; i++) {
            steps[i] = random[WOTS_LEN + i] < 24 ? steps[i] : 0;
        }
        check_plan(steps, WOTS_LEN);
    }
}

// The chains of a key advanced together must end where each ends when it
// is advanced alone, one hash after another.
static void test_chains(void)
{
    uint8_t chains[WOTS_LEN][SLHDSA_F_BYTES];
    uint8_t expected[WOTS_LEN][SLHDSA_F_BYTES];
    uint8_t random[2 * WOTS_LEN];
    uint8_t first[WOTS_LEN];
    uint8_t steps[WOTS_LEN];

    for (size_t round = 0; round < 48; round++) {
        const uint8_t seed = (uint8_t)round;

        shake256(random, sizeof random, &seed, 1);
        for (size_t i = 0; i < WOTS_LEN; i++) {
            first[i] = random[i] & 15;
            steps[i] = (uint8_t)(random[WOTS_LEN + i] % (16 - first[i]));
            // Every third round has most chains at rest.
            if (round % 3 == 2 && random[i] >= 24) {
                steps[i] = 0;
            }
        }
        fill_pattern(chains[0], sizeof chains);
        chains[0][0] ^= seed;
        memcpy(expected, chains, sizeof chains);

        wots_chains(chains, first, steps);
        for (size_t i = 0; i < WOTS_LEN; i++) {
            for (size_t j = first[i]; j < (size_t)first[i] + steps[i]; j++) {
                // The hash address is the last word of the prefix.
                store32_be(expected[i] + 60, (uint32_t)j);
                shake256(expected[i] + 64, 32, expected[i], sizeof expected[i]);
            }
        }
        CHECK(memcmp(chains, expected, sizeof chains) == 0);
    }
}

static void test_wots(void)
{
    uint8_t pattern[WOTS_BYTES];
    uint8_t prefix[SLHDSA_PREFIX_BYTES];
    uint8_t own_pk[SLHDSA_N];
    uint8_t expected[HASH_LEN];
    uint8_t hash[HASH_LEN];
    uint8_t message[SLHDSA_N];
    uint8_t sig[WOTS_BYTES];
    uint8_t pk[SLHDSA_N];
    uint8_t leaves[SLHDSA_BATCH * SLHDSA_N];
    struct wots_leaves work;

    slhdsa_prefix(prefix, pk_seed, SLHDSA_WOTS_LAYER, slhdsa_wots_tree);
    fill_pattern(pattern, sizeof pattern);
    CHECK(unhex(own_pk, sizeof own_pk, slhdsa_wots_pk) == sizeof own_pk);

    for (size_t v = 0; v < COUNT(slhdsa_wots_vectors); v++) {
        const struct slhdsa_wots_vector *vector = &slhdsa_wots_vectors[v];

        CHECK(unhex(message, sizeof message, vector->message) == sizeof message);
        wots_sign(sig, message, sk_seed, prefix, SLHDSA_WOTS_KEY_PAIR);
        shake256(hash, sizeof hash, sig, sizeof sig);
        CHECK(unhex(expected, sizeof expected, vector->signature) == sizeof expected);
        CHECK_BYTES(hash, expected, sizeof expected);

        // The signature leads to the public key of its key pair, and any
        // other bytes lead where the standard says.
        wots_pk_from_sig(pk, sig, message, prefix, SLHDSA_WOTS_KEY_PAIR);
        CHECK_BYTES(pk, own_pk, sizeof own_pk);
        wots_pk_from_sig(pk, pattern, message, prefix, SLHDSA_WOTS_KEY_PAIR);
        CHECK(unhex(expected, SLHDSA_N, vector->pk) == SLHDSA_N);
        CHECK_BYTES(pk, expected, SLHDSA_N);
    }

    // Public keys eight at a time, twice from the same working memory.
    static_assert(COUNT(slhdsa_wots_leaves) == SLHDSA_BATCH);
    wots_leaves_init(&work, sk_seed, prefix);
    wots_leaves(leaves, SLHDSA_WOTS_LEAVES, &work);
    for (size_t k = 0; k < SLHDSA_BATCH; k++) {
        CHECK(unhex(expected, SLHDSA_N, slhdsa_wots_leaves[k]) == SLHDSA_N);
        CHECK_BYTES(leaves + k * SLHDSA_N, expected, SLHDSA_N);
    }
    wots_leaves(leaves, SLHDSA_WOTS_KEY_PAIR, &work);
    CHECK_BYTES(leaves, own_pk, sizeof own_pk);
}

// Leaves that cost one hash each, for trees that are computed many times
// over: leaf i is SHAKE256 of i. The source counts the calls.
static void plain_leaves(uint8_t *out, size_t first, void *source)
{
    size_t *calls = source;

    for (size_t k = 0; k < SLHDSA_BATCH; k++) {
        uint8_t index[8];

        store64_le(index, first + k);
        shake256(out + k * SLHDSA_N, SLHDSA_N, index, sizeof index);
    }
    ++*calls;
}

// The nodes of a tree of such leaves, computed one hash at a time: the
// leaves, then the nodes of height 1, and so on up to the root.
static uint8_t plain_nodes[NODES_MAX * SLHDSA_N];

static uint8_t *plain_node(size_t height, size_t z, size_t i)
{
    const size_t below = ((size_t)2 << height) - ((size_t)2 << (height - z));

    return plain_nodes + (below + i) * SLHDSA_N;
}

static void plain_tree(size_t height, size_t first, const uint8_t start[static SLHDSA_PREFIX_BYTES])
{
    size_t calls = 0;

    for (size_t i = 0; i < (size_t)1 << height; i += SLHDSA_BATCH) {
        plain_leaves(plain_node(height, 0, i), first + i, &calls);
    }
    for (size_t z = 1; z <= height; z++) {
        for (size_t i = 0; i < (size_t)1 << (height - z); i++) {
            uint8_t h[SLHDSA_H_BYTES];

            // The height and the index of a node are the last two words
            // of the prefix.
            memcpy(h, start, SLHDSA_PREFIX_BYTES);
            store32_be(h + 56, (uint32_t)z);
            store32_be(h + 60, (uint32_t)((first >> z) + i));
            memcpy(h + 64, plain_node(height, z - 1, 2 * i), 2 * SLHDSA_N);
            shake256(plain_node(height, z, i), SLHDSA_N, h, sizeof h);
        }
    }
}

// Computes a tree of plain leaves with the path of each target and checks
// both against the nodes computed one by one. Then walks the paths back up
// from the leaves, more of them at once each time.
static void check_tree(size_t height, size_t first, const uint8_t start[static SLHDSA_PREFIX_BYTES],
                       const uint16_t targets[], size_t count)
{
    uint8_t paths[FORS_TREES][FORS_HEIGHT * SLHDSA_N];
    uint8_t h[FORS_TREES][SLHDSA_H_BYTES];
    size_t index[FORS_TREES];
    const uint8_t *auth[FORS_TREES];
    uint8_t roots[FORS_TREES * SLHDSA_N];
    uint8_t expected[FORS_HEIGHT * SLHDSA_N];
    uint8_t path[FORS_HEIGHT * SLHDSA_N];
    uint8_t root[SLHDSA_N];
    size_t calls = 0;

    plain_tree(height, first, start);

    // The root alone.
    slhdsa_tree(root, nullptr, first, height, first, start, plain_leaves, &calls);
    CHECK_BYTES(root, plain_node(height, height, 0), SLHDSA_N);
    // Every leaf is computed once.
    CHECK(calls == ((size_t)1 << height) / SLHDSA_BATCH);

    for (size_t t = 0; t < count; t++) {
        for (size_t z = 0; z < height; z++) {
            memcpy(expected + z * SLHDSA_N, plain_node(height, z, targets[t] >> z ^ 1), SLHDSA_N);
        }
        memset(root, 0, sizeof root);
        slhdsa_tree(root, path, first + targets[t], height, first, start, plain_leaves, &calls);
        CHECK_BYTES(root, plain_node(height, height, 0), SLHDSA_N);
        CHECK(memcmp(path, expected, height * SLHDSA_N) == 0);
        if (t < FORS_TREES) {
            memcpy(paths[t], expected, height * SLHDSA_N);
        }
    }

    for (size_t leaves = 1; leaves <= FORS_TREES && leaves <= count; leaves++) {
        bool all = true;

        for (size_t k = 0; k < leaves; k++) {
            index[k] = first + targets[k];
            auth[k] = paths[k];
            memcpy(h[k], start, SLHDSA_PREFIX_BYTES);
            memcpy(h[k] + SLHDSA_PREFIX_BYTES + (index[k] & 1) * SLHDSA_N,
                   plain_node(height, 0, targets[k]), SLHDSA_N);
        }
        memset(roots, 0, sizeof roots);
        slhdsa_roots(roots, h, index, auth, leaves, height);
        for (size_t k = 0; k < leaves; k++) {
            all = all && memcmp(roots + k * SLHDSA_N, plain_node(height, height, 0), SLHDSA_N) == 0;
        }
        CHECK(all);
    }
}

static void test_tree(void)
{
    // The leaves next to the borders of the parts a tree is computed in,
    // and some inside.
    static const uint16_t fors_targets[] = {
        0,    1,    2,    254,   255,   256,   257,   510,   511,   512,   1023, 1024,
        4660, 8191, 8192, 12345, 16127, 16128, 16129, 16382, 16383, 3,     7777, 9999,
    };
    uint16_t xmss_targets[1 << XMSS_HEIGHT];
    uint8_t prefix[SLHDSA_PREFIX_BYTES];
    uint8_t start[SLHDSA_PREFIX_BYTES];

    // An XMSS tree, with the path of every leaf.
    for (size_t i = 0; i < COUNT(xmss_targets); i++) {
        // Odd multiples reach every leaf, in an order that mixes them.
        xmss_targets[i] = (uint16_t)(i * 37 % COUNT(xmss_targets));
    }
    slhdsa_prefix(prefix, pk_seed, 3, 0x00a1b2c3d4e5f6);
    slhdsa_input(start, prefix, ADRS_TREE, 0);
    check_tree(XMSS_HEIGHT, 0, start, xmss_targets, COUNT(xmss_targets));

    // The first and the last tree of a FORS key.
    slhdsa_prefix(prefix, pk_seed, 0, 0x00ffffffffffff);
    slhdsa_input(start, prefix, ADRS_FORS_TREE, 255);
    check_tree(FORS_HEIGHT, 0, start, fors_targets, COUNT(fors_targets));
    check_tree(FORS_HEIGHT, (FORS_TREES - 1) << FORS_HEIGHT, start, fors_targets,
               COUNT(fors_targets));
}

static void test_xmss(void)
{
    uint8_t sig[XMSS_BYTES];
    uint8_t again[XMSS_BYTES];

    for (size_t v = 0; v < COUNT(slhdsa_xmss_vectors); v++) {
        const struct slhdsa_xmss_vector *vector = &slhdsa_xmss_vectors[v];
        uint8_t prefix[SLHDSA_PREFIX_BYTES];
        uint8_t message[SLHDSA_N];
        uint8_t expected[HASH_LEN];
        uint8_t hash[HASH_LEN];
        uint8_t root[SLHDSA_N];
        uint8_t node[SLHDSA_N];

        slhdsa_prefix(prefix, pk_seed, vector->layer, vector->tree);
        CHECK(unhex(message, sizeof message, vector->message) == sizeof message);
        xmss_sign(sig, root, message, sk_seed, prefix, vector->leaf);
        shake256(hash, sizeof hash, sig, sizeof sig);
        CHECK(unhex(expected, sizeof expected, vector->signature) == sizeof expected);
        CHECK_BYTES(hash, expected, sizeof expected);
        CHECK(unhex(expected, SLHDSA_N, vector->root) == SLHDSA_N);
        CHECK_BYTES(root, expected, SLHDSA_N);

        memcpy(node, message, sizeof node);
        xmss_pk_from_sig(node, sig, prefix, vector->leaf);
        CHECK_BYTES(node, expected, SLHDSA_N);

        // The public key may take the place of the message.
        memcpy(node, message, sizeof node);
        xmss_sign(again, node, node, sk_seed, prefix, vector->leaf);
        CHECK_BYTES(node, expected, SLHDSA_N);
        CHECK(memcmp(again, sig, sizeof sig) == 0);
    }
}

// What signing and verification do once they have the digest of a message,
// for digests that no message will be found to have.
static void test_digest(void)
{
    static uint8_t fors[FORS_BYTES];
    static uint8_t hypertree[HYPERTREE_LAYERS * XMSS_BYTES];
    uint8_t parts_root[SLHDSA_N];

    CHECK(unhex(parts_root, sizeof parts_root, slhdsa_parts_root) == sizeof parts_root);

    for (size_t v = 0; v < COUNT(slhdsa_digest_vectors); v++) {
        const struct slhdsa_digest_vector *vector = &slhdsa_digest_vectors[v];
        uint8_t digest[SLHDSA_DIGEST_BYTES];
        uint16_t indices[FORS_TREES];
        uint64_t tree;
        size_t leaf;
        uint8_t prefix[SLHDSA_PREFIX_BYTES];
        uint8_t expected[HASH_LEN];
        uint8_t hash[HASH_LEN];
        uint8_t pk[SLHDSA_N];
        uint8_t node[SLHDSA_N];

        CHECK(unhex(digest, sizeof digest, vector->digest) == sizeof digest);
        slhdsa_split(indices, &tree, &leaf, digest);
        CHECK(memcmp(indices, vector->indices, sizeof indices) == 0);
        CHECK(tree == vector->tree);
        CHECK(leaf == vector->leaf);

        slhdsa_prefix(prefix, pk_seed, 0, tree);
        fors_sign(fors, pk, indices, sk_seed, prefix, leaf);
        shake256(hash, sizeof hash, fors, sizeof fors);
        CHECK(unhex(expected, sizeof expected, vector->fors) == sizeof expected);
        CHECK_BYTES(hash, expected, sizeof expected);
        CHECK(unhex(expected, SLHDSA_N, vector->pk) == SLHDSA_N);
        CHECK_BYTES(pk, expected, SLHDSA_N);

        memcpy(node, pk, sizeof node);
        hypertree_sign(hypertree, node, sk_seed, pk_seed, tree, leaf);
        shake256(hash, sizeof hash, hypertree, sizeof hypertree);
        CHECK(unhex(expected, sizeof expected, vector->hypertree) == sizeof expected);
        CHECK_BYTES(hash, expected, sizeof expected);
        CHECK_BYTES(node, parts_root, sizeof parts_root);

        memset(node, 0, sizeof node);
        fors_pk_from_sig(node, fors, indices, prefix, leaf);
        CHECK_BYTES(node, pk, sizeof pk);
        hypertree_root(node, hypertree, pk_seed, tree, leaf);
        CHECK_BYTES(node, parts_root, sizeof parts_root);
    }
}

// The work of key generation and of signing, without the clearing that
// follows it. Each is run on a stack of its own, which is then looked at.
// That takes an optimized build: without optimization the work needs more
// stack than is cleared, as cpu.h says, and there is nothing to hold it to.
#if defined(__OPTIMIZE__)

enum : size_t { WORK_MESSAGE_LEN = 64 };

static uint8_t work_seed[SLHDSA_SEED_BYTES];
static uint8_t work_pk[SLHDSA_PUBLIC_KEY_BYTES];
static uint8_t work_sk[SLHDSA_SECRET_KEY_BYTES];
static uint8_t work_message[WORK_MESSAGE_LEN];
static uint8_t work_signature[SLHDSA_SIGNATURE_BYTES];

static void work_of_keygen(void *)
{
    slhdsa_keygen_work(work_pk, work_sk, work_seed);
}

static void work_of_signing(void *)
{
    slhdsa_sign_work(work_signature, work_sk, work_message, WORK_MESSAGE_LEN, nullptr, 0, nullptr);
}

static void check_work(void (*work)(void *))
{
    const struct stack_use use = check_stack(work, nullptr);

    // The work has to stay within the stack that is cleared after it. It
    // takes little more than half of it.
    CHECK(use.len <= CPU_WIPE_STACK / 4 * 3);
#if !defined(__SANITIZE_ADDRESS__)
    // It leaves the secret key there, SK.seed and SK.prf. The same search has
    // to find nothing after the whole operation (tests.c), and this is what
    // shows that it could. Not under AddressSanitizer, which keeps the
    // variables of a function in a place of its own.
    CHECK(check_stack_holds(use, work_seed, 2 * SLHDSA_N));
#endif
}

static void test_workers(void)
{
    fill_pattern(work_seed, sizeof work_seed);
    fill_pattern(work_message, sizeof work_message);
    // Key generation first: it makes the key that signing is given.
    check_work(work_of_keygen);
    check_work(work_of_signing);
    CHECK(slhdsa_verify(work_pk, work_message, WORK_MESSAGE_LEN, nullptr, 0, work_signature,
                        SLHDSA_SIGNATURE_BYTES));
}

#endif

void test_slhdsa_parts(void)
{
    CHECK(unhex(sk_seed, sizeof sk_seed, slhdsa_parts_sk_seed) == sizeof sk_seed);
    CHECK(unhex(pk_seed, sizeof pk_seed, slhdsa_parts_pk_seed) == sizeof pk_seed);

    test_plan();
    test_chains();
    test_wots();
    test_tree();
    test_xmss();
    test_digest();
#if defined(__OPTIMIZE__)
    test_workers();
#endif
}
