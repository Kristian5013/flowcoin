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
#include "script.h"
#include "base58.h"   // address_from_pk / base58check_decode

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
    o.scriptPubKey = ScriptP2PK(pk);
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
        // coins sized so the fee (rate x tx size) leaves a positive change
        utxo.put(OutPoint{mkhash(0xA0), 0}, mkout(100000, k1.pk));
        utxo.put(OutPoint{mkhash(0xB0), 0}, mkout(50000, k1.pk));
        utxo.put(OutPoint{mkhash(0xC0), 0}, mkout(30000, k2.pk));

        check(w.Balance(utxo) == 180000, "Balance = all own coins");

        std::vector<OutPoint> sel;
        check(w.SelectCoins(utxo, 120000, sel) && sel.size() == 2,
              "SelectCoins covers (greedy largest-first)");
        check(!w.SelectCoins(utxo, 200000, sel), "SelectCoins insufficient");

        // spend 120000 to k2 -> inputs A+B (owner k1), out0=120000->k2, out1=change->k1
        Tx tx;
        check(w.Send(utxo, k2.pk, 120000, tx), "Send builds+signs");
        check(tx.vin.size() == 2 && tx.vout.size() == 2, "Send shape");
        check(tx.vout[0].amount == 120000, "Send recipient amount");
        check(tx.vout[0].scriptPubKey == ScriptP2PKH(Hash160(k2.pk.b, 32)),
              "out0 = recipient P2PKH");
        check(tx.vout[1].scriptPubKey == ScriptP2PKH(Hash160(k1.pk.b, 32)),
              "out1 = change P2PKH");
        // the fee is deducted from the change: 0 < change < the 30000 excess
        check(tx.vout[1].amount > 0 && tx.vout[1].amount < 30000,
              "change positive and reduced by the fee");

        std::vector<OutPoint> spent;
        check(validate_tx(tx, utxo_as_get, &utxo, spent), "Send tx validates");

        Mempool mp;
        check(mp.add(tx, utxo), "Send tx accepted by mempool");
    }

    // P2PKH: owner_of recognises a P2PKH coin; spending it builds <sig> <pk>;
    // outputs go to P2PKH; the wallet's address is Base58Check(Hash160(pk)).
    {
        CWallet w;
        w.AddKey(k1);
        UtxoSet utxo;
        const std::vector<uint8_t> h = Hash160(k1.pk.b, 32);
        TxOut coin;
        coin.amount = 100000;
        coin.scriptPubKey = ScriptP2PKH(h);
        utxo.put(OutPoint{mkhash(0xD0), 0}, coin);

        check(w.owner_of(coin.scriptPubKey) == k1.pk, "owner_of recognises P2PKH");
        check(w.Balance(utxo) == 100000, "P2PKH coin counts in balance");

        Tx tx;
        check(w.Send(utxo, k2.pk, 400, tx), "P2PKH spend builds");
        check(tx.vout.size() == 2, "P2PKH spend shape");
        check(tx.vout[0].scriptPubKey == ScriptP2PKH(Hash160(k2.pk.b, 32)),
              "P2PKH out0 = recipient");
        std::vector<OutPoint> spent;
        check(validate_tx(tx, utxo_as_get, &utxo, spent), "P2PKH spend validates");

        const std::string a = address_p2pkh(k1.pk);
        check(!a.empty() && a != address_from_pk(k1.pk.b), "address_p2pkh distinct");
        std::vector<uint8_t> back;
        check(base58check_decode(a, back) && back == h,
              "address_p2pkh round-trips to Hash160");
    }

    // P2SH (wrapped P2PKH): owner_of recognises it; spending it builds
    // <sig> <pk> <redeemScript> and validates.
    {
        CWallet w;
        w.AddKey(k1);
        UtxoSet utxo;
        const std::vector<uint8_t> h = Hash160(k1.pk.b, 32);
        const CScript redeem = ScriptP2PKH(h);
        TxOut coin;
        coin.amount = 100000;
        coin.scriptPubKey = ScriptP2SH(Hash160(redeem.data(), redeem.size()));
        utxo.put(OutPoint{mkhash(0xE0), 0}, coin);

        check(w.owner_of(coin.scriptPubKey) == k1.pk, "owner_of recognises P2SH");
        check(w.Balance(utxo) == 100000, "P2SH coin counts in balance");

        Tx tx;
        check(w.Send(utxo, k2.pk, 400, tx), "P2SH spend builds");
        std::vector<OutPoint> spent;
        check(validate_tx(tx, utxo_as_get, &utxo, spent), "P2SH spend validates");
    }

    // address book: labels
    {
        CWallet w;
        w.AddKey(k1);
        const std::string addr = address_p2pkh(k1.pk);
        check(w.GetLabel(addr).empty(), "no label initially");
        w.SetLabel(addr, "savings");
        check(w.GetLabel(addr) == "savings", "SetLabel/GetLabel");
        w.SetLabel(addr, "changed");
        check(w.GetLabel(addr) == "changed", "SetLabel overwrite");
        w.Clear();
        check(w.GetLabel(addr).empty(), "Clear drops labels");
    }

    // tx-history: Send records the spend
    {
        CWallet w;
        w.AddKey(k1);
        UtxoSet utxo;
        utxo.put(OutPoint{mkhash(0xF0), 0}, mkout(100000, k1.pk));
        Tx tx;
        check(w.Send(utxo, k2.pk, 400, tx), "history: Send builds");
        check(w.history.size() == 1, "history records the spend");
        check(w.history.size() == 1 && w.history[0].txid.equal(txid(tx)) &&
                  w.history[0].amount == 400,
              "history entry = txid + amount");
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