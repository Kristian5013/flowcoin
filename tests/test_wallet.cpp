// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// test_wallet — CWallet: key management, balance, coin selection, spend
// building + SLH-DSA signing (validate_tx + mempool), serialize roundtrip;
// CWalletDB key roundtrip over LevelDB.

#include "wallet.h"
#include "db.h"    // CWalletDB
#include "main.h"
#include "slh-dsa-shake-128s/slhdsa.h"

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <map>
#include <string>
#include <vector>

#ifdef FLOWCOIN_HAVE_LEVELDB
#include "leveldb/db.h"
#endif

static int failures = 0;
static void check(bool ok, const char* what)
{
    if (!ok) { std::printf("FAIL: %s\n", what); failures++; }
}

// A wallet key from a single seed byte (deterministic keygen).
static WalletKey gen_key(uint8_t seed_byte)
{
    uint8_t seed[SLHDSA_SEED_SIZE] = {0};
    seed[0] = seed_byte;
    uint8_t sk[SLHDSA_SK_SIZE], pk[SLHDSA_PK_SIZE];
    slhdsa_keygen(sk, pk, seed);
    WalletKey k;
    for (int i = 0; i < 32; i++) k.pk.b[i] = pk[i];
    k.sk.assign(sk, sk + SLHDSA_SK_SIZE);
    return k;
}

static Uint256 mkhash(uint8_t b)
{
    Uint256 u;
    for (int i = 0; i < 32; i++) u.b[i] = b;
    return u;
}

static TxOut mkout(uint64_t amount, const Uint256& pk)
{
    TxOut o;
    o.amount = amount;
    o.type = OUT_TYPE_P2PK;
    std::memcpy(o.pk, pk.b, 32);
    return o;
}

int main()
{
    const WalletKey k1 = gen_key(1);
    const WalletKey k2 = gen_key(2);

    // key management
    {
        CWallet w;
        check(w.AddKey(k1), "AddKey k1");
        check(w.AddKey(k2), "AddKey k2");
        check(!w.AddKey(k1), "AddKey dup rejected");
        check(w.HasAddress(k1.pk) && w.HasAddress(k2.pk), "HasAddress");
        check(w.Size() == 2, "Size");
        w.Clear();
        check(w.Size() == 0 && !w.HasAddress(k1.pk), "Clear");
    }

    // balance + coin selection + spend (build + sign + validate + mempool)
    {
        CWallet w;
        w.AddKey(k1);
        w.AddKey(k2);
        UtxoSet utxo;
        // coins: A=100 (k1), B=50 (k1), C=30 (k2)
        utxo.put(OutPoint{mkhash(0xA0), 0}, mkout(100, k1.pk));
        utxo.put(OutPoint{mkhash(0xB0), 0}, mkout(50, k1.pk));
        utxo.put(OutPoint{mkhash(0xC0), 0}, mkout(30, k2.pk));

        check(w.Balance(utxo) == 180, "Balance = all own coins");

        std::vector<OutPoint> sel;
        check(w.SelectCoins(utxo, 120, sel) && sel.size() == 2,
              "SelectCoins covers (greedy largest-first)");
        check(!w.SelectCoins(utxo, 200, sel), "SelectCoins insufficient");

        // spend 120 to k2 → inputs A+B (owner k1), out0=120→k2, out1=30→k1 change
        Tx tx;
        check(w.Send(utxo, k2.pk, 120, tx), "Send builds+signs");
        check(tx.vin.size() == 2 && tx.vout.size() == 2, "Send shape");
        check(tx.vout[0].amount == 120 && tx.vout[1].amount == 30,
              "Send amounts (recipient + change)");
        check(std::memcmp(tx.vout[0].pk, k2.pk.b, 32) == 0, "out0 = recipient");
        check(std::memcmp(tx.vout[1].pk, k1.pk.b, 32) == 0, "out1 = change to owner");

        std::vector<OutPoint> spent;
        check(validate_tx(tx, utxo_as_get, &utxo, spent), "Send tx validates");

        Mempool mp;
        check(mp.add(tx, utxo), "Send tx accepted by mempool");
    }

    // serialize roundtrip
    {
        CWallet w;
        w.AddKey(k1);
        w.AddKey(k2);
        const std::vector<uint8_t> bytes = w.serialize();
        CWallet v;
        check(v.parse(bytes), "CWallet parse");
        check(v.Size() == 2 && v.HasAddress(k1.pk) && v.HasAddress(k2.pk),
              "CWallet roundtrip");
        check(v.keys.at(k1.pk).sk == k1.sk, "sk restored");
    }

    // CWalletDB: key roundtrip over LevelDB
#ifdef FLOWCOIN_HAVE_LEVELDB
    {
        const std::string cpath = "/tmp/flc_walletdb_test";
        std::filesystem::remove_all(cpath);
        CWalletDB wdb;
        check(wdb.Open(cpath), "CWalletDB open");
        if (wdb.IsOpen()) {
            check(wdb.WriteKey(k1.pk, k1.sk) && wdb.WriteKey(k2.pk, k2.sk),
                  "CWalletDB writeKey");
            std::map<Uint256, std::vector<uint8_t>> ks;
            check(wdb.LoadKeys(ks), "CWalletDB loadKeys");
            check(ks.size() == 2 && ks.count(k1.pk) && ks.at(k1.pk) == k1.sk,
                  "CWalletDB roundtrip");
            CWallet w;
            w.LoadKeys(ks);
            check(w.Size() == 2 && w.HasAddress(k2.pk), "CWallet::LoadKeys");
            check(wdb.EraseKey(k1.pk), "CWalletDB eraseKey");
            std::map<Uint256, std::vector<uint8_t>> ks2;
            wdb.LoadKeys(ks2);
            check(ks2.size() == 1 && ks2.count(k2.pk) && !ks2.count(k1.pk),
                  "CWalletDB erase reflected");
            std::filesystem::remove_all(cpath);
        }
    }
#endif

    if (failures == 0) std::printf("test_wallet: ok\n");
    return failures != 0;
}