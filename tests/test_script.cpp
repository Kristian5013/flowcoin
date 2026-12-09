// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// test_script — the script interpreter: data-push encoding, OP_DUP/OP_EQUAL,
// and the standard scripts (P2PK / P2PKH / P2SH) evaluated against a tx
// (OP_CHECKSIG = SLH-DSA over sighash).

#include "script.h"
#include "main.h"
#include "slh-dsa-shake-128s/slhdsa.h"

#include <cstdio>
#include <cstring>
#include <vector>

static int failures = 0;
static void check(bool ok, const char* what)
{
    if (!ok) { std::printf("FAIL: %s\n", what); failures++; }
}

static void gen_key(uint8_t seed_byte, uint8_t sk[SLHDSA_SK_SIZE],
                    uint8_t pk[SLHDSA_PK_SIZE])
{
    uint8_t seed[SLHDSA_SEED_SIZE] = {0};
    seed[0] = seed_byte;
    slhdsa_keygen(sk, pk, seed);
}

static Uint256 u256(const uint8_t b[32])
{
    Uint256 u;
    std::memcpy(u.b, b, 32);
    return u;
}

// A minimal tx (its sighash is what OP_CHECKSIG verifies over).
static Tx mk_tx()
{
    Tx tx;
    tx.version = 1;
    tx.locktime = 0;
    TxIn in;
    in.prev = OutPoint{};
    tx.vin.push_back(in);    // empty scriptSig — this tx is only a sighash source
    TxOut out;
    out.amount = 1000;
    tx.vout.push_back(out);  // empty scriptPubKey — never evaluated here
    return tx;
}

int main()
{
    const Tx tx = mk_tx();
    const Uint256 sh = sighash(tx, 0, 0);

    uint8_t sk1[SLHDSA_SK_SIZE], pk1[SLHDSA_PK_SIZE];
    uint8_t sk2[SLHDSA_SK_SIZE], pk2[SLHDSA_PK_SIZE];
    gen_key(1, sk1, pk1);
    gen_key(2, sk2, pk2);
    const Uint256 pk1_u = u256(pk1);

    std::vector<uint8_t> sig1(SLHDSA_SIG_SIZE);
    slhdsa_sign(sig1.data(), sk1, sh.b, 32, nullptr);

    std::vector<std::vector<uint8_t>> stack;

    // data-push encoding
    {
        const std::vector<uint8_t> small = {1, 2, 3, 4, 5};
        CScript s;
        PushScript(s, small.data(), small.size());
        check(s.size() == 6 && s[0] == 5, "PushScript direct (<=0x4b)");

        std::vector<uint8_t> big(300, 0xAB);
        CScript b;
        PushScript(b, big.data(), big.size());
        check(b[0] == OP_PUSHDATA2, "PushScript large -> PUSHDATA2");

        // a pushed value round-trips through the interpreter
        CScript x;
        PushScript(x, small.data(), small.size());
        CScript pub;                       // <small> OP_EQUAL  (self-compare)
        PushScript(pub, small.data(), small.size());
        pub.push_back(OP_EQUAL);
        check(EvalScript(x, pub, tx, 0, stack), "push round-trip via OP_EQUAL");
    }

    // OP_DUP + OP_EQUAL
    {
        const std::vector<uint8_t> v = {9, 8, 7};
        CScript x;
        PushScript(x, v.data(), v.size());
        CScript pub;
        pub.push_back(OP_DUP);
        pub.push_back(OP_EQUAL);
        check(EvalScript(x, pub, tx, 0, stack), "OP_DUP + OP_EQUAL (match)");

        const std::vector<uint8_t> w = {1, 2, 3};
        CScript pub2;
        PushScript(pub2, w.data(), w.size());
        pub2.push_back(OP_EQUAL);
        check(!EvalScript(x, pub2, tx, 0, stack), "OP_EQUAL mismatch -> false");
    }

    // P2PK: <pk> OP_CHECKSIG, scriptSig = <sig>
    {
        CScript pub = ScriptP2PK(pk1_u);
        CScript scriptSig;
        PushScript(scriptSig, sig1.data(), sig1.size());
        check(EvalScript(scriptSig, pub, tx, 0, stack), "P2PK valid sig");

        CScript pub_bad = ScriptP2PK(u256(pk2));   // wrong pk, same sig
        check(!EvalScript(scriptSig, pub_bad, tx, 0, stack), "P2PK wrong pk -> false");
    }

    // P2PKH: OP_DUP OP_HASH160 <h> OP_EQUALVERIFY OP_CHECKSIG, scriptSig = <sig> <pk>
    {
        const std::vector<uint8_t> h = Hash160(pk1, 32);
        CScript pub = ScriptP2PKH(h);
        CScript scriptSig;
        PushScript(scriptSig, sig1.data(), sig1.size());
        PushScript(scriptSig, pk1, 32);
        check(EvalScript(scriptSig, pub, tx, 0, stack), "P2PKH valid");

        CScript bad;                          // wrong pk in the scriptSig
        PushScript(bad, sig1.data(), sig1.size());
        PushScript(bad, pk2, 32);
        check(!EvalScript(bad, pub, tx, 0, stack), "P2PKH wrong pk -> false");
    }

    // P2SH: OP_HASH160 <h> OP_EQUAL; the redeem script (P2PK) must also run.
    {
        const CScript redeem = ScriptP2PK(pk1_u);
        const std::vector<uint8_t> h = Hash160(redeem.data(), redeem.size());
        CScript pub = ScriptP2SH(h);
        CScript scriptSig;
        PushScript(scriptSig, sig1.data(), sig1.size());
        PushScript(scriptSig, redeem.data(), redeem.size());
        check(EvalScript(scriptSig, pub, tx, 0, stack), "P2SH valid (redeem runs)");

        CScript bad;                          // redeem hash mismatch
        PushScript(bad, sig1.data(), sig1.size());
        const CScript other_redeem = ScriptP2PK(u256(pk2));
        PushScript(bad, other_redeem.data(), other_redeem.size());
        check(!EvalScript(bad, pub, tx, 0, stack), "P2SH redeem hash mismatch -> false");
    }

    // P2SH-P2MS multisig: a 2-of-2 redeem script + two sigs validate; a 1-of-2
    // validates with one sig.
    {
        const Uint256 pk2_u = u256(pk2);
        std::vector<uint8_t> sig2(SLHDSA_SIG_SIZE);
        slhdsa_sign(sig2.data(), sk2, sh.b, 32, nullptr);

        const CScript redeem2 = ScriptP2MS(2, {pk1_u, pk2_u});   // 2-of-2
        CScript ss2;
        PushScript(ss2, sig1.data(), sig1.size());
        PushScript(ss2, sig2.data(), sig2.size());
        PushScript(ss2, redeem2.data(), redeem2.size());
        const std::vector<uint8_t> rh2 = Hash160(redeem2.data(), redeem2.size());
        std::vector<std::vector<uint8_t>> st2;
        check(EvalScript(ss2, ScriptP2SH(rh2), tx, 0, st2), "P2SH-P2MS 2-of-2 validates");

        const CScript redeem1 = ScriptP2MS(1, {pk1_u, pk2_u});   // 1-of-2
        CScript ss1;
        PushScript(ss1, sig1.data(), sig1.size());
        PushScript(ss1, redeem1.data(), redeem1.size());
        const std::vector<uint8_t> rh1 = Hash160(redeem1.data(), redeem1.size());
        std::vector<std::vector<uint8_t>> st1;
        check(EvalScript(ss1, ScriptP2SH(rh1), tx, 0, st1), "P2SH-P2MS 1-of-2 validates");
    }

    if (failures == 0) std::printf("test_script: ok\n");
    return failures != 0;
}