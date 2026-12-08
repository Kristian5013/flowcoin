// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// wallet.cpp — CWallet: key management, balance, coin selection, spend
// building + SLH-DSA signing.

#include "wallet.h"

#include "slh-dsa-shake-128s/slhdsa.h"

#include <algorithm>
#include <cstring>

// The node's wallet singleton.
CWallet g_wallet;

namespace {
// A 32-byte pk as a Uint256 (the wallet's map key).
Uint256 u256_from_pk(const uint8_t pk[32])
{
    Uint256 u;
    std::memcpy(u.b, pk, 32);
    return u;
}
} // namespace

/* ---- key management ---- */

bool CWallet::AddKey(const WalletKey& k)
{
    if (k.sk.size() != size_t(SLHDSA_SK_SIZE)) return false;
    if (keys.count(k.pk)) return false;   // duplicate pk
    keys[k.pk] = k;
    return true;
}

void CWallet::LoadKeys(const std::map<Uint256, std::vector<uint8_t>>& ks)
{
    keys.clear();
    for (const auto& kv : ks) {
        WalletKey k;
        k.pk = kv.first;
        k.sk = kv.second;
        keys[k.pk] = k;
    }
}

bool CWallet::HasAddress(const Uint256& pk) const { return keys.count(pk) != 0; }

void CWallet::Clear() { keys.clear(); }

/* ---- balance + coin selection ---- */

int64_t CWallet::Balance(const UtxoSet& utxo) const
{
    int64_t total = 0;
    for (const auto& kv : utxo.map)
        if (HasAddress(u256_from_pk(kv.second.pk)))
            total += int64_t(kv.second.amount);
    return total;
}

bool CWallet::SelectCoins(const UtxoSet& utxo, int64_t amount,
                          std::vector<OutPoint>& sel) const
{
    // owned coins, largest first (deterministic greedy)
    std::vector<std::pair<uint64_t, OutPoint>> coins;
    for (const auto& kv : utxo.map) {
        if (!HasAddress(u256_from_pk(kv.second.pk))) continue;
        coins.push_back({kv.second.amount, kv.first});
    }
    std::sort(coins.begin(), coins.end(),
              [](const auto& a, const auto& b) { return a.first > b.first; });
    sel.clear();
    uint64_t sum = 0;
    for (const auto& c : coins) {
        sel.push_back(c.second);
        sum += c.first;
        if (int64_t(sum) >= amount) return true;
    }
    return int64_t(sum) >= amount;
}

/* ---- spend building + signing ---- */

bool CWallet::Send(const UtxoSet& utxo, const Uint256& to_pk, int64_t amount, Tx& tx)
{
    std::vector<OutPoint> sel;
    if (!SelectCoins(utxo, amount, sel)) return false;   // can't cover

    tx.version = 1;
    tx.locktime = 0;
    tx.vin.clear();
    tx.vout.clear();

    uint64_t sum = 0;
    for (const OutPoint& op : sel) {
        TxOut o;
        if (!utxo.get(op, o)) return false;
        TxIn in;
        in.prev = op;
        std::memcpy(in.pk, o.pk, 32);        // witness pk = the spent output's pk
        in.sig.assign(size_t(SLHDSA_SIG_SIZE), 0);
        tx.vin.push_back(in);
        sum += o.amount;
    }

    TxOut r;                                   // the recipient
    r.amount = uint64_t(amount);
    r.type = OUT_TYPE_P2PK;
    std::memcpy(r.pk, to_pk.b, 32);
    tx.vout.push_back(r);

    if (int64_t(sum) > amount) {               // change back to the wallet
        TxOut c;
        c.amount = uint64_t(sum) - uint64_t(amount);
        c.type = OUT_TYPE_P2PK;
        std::memcpy(c.pk, tx.vin[0].pk, 32);   // to the first input's owner
        tx.vout.push_back(c);
    }

    // sign each input with its owner's sk over sighash (the witness is excluded)
    for (size_t k = 0; k < tx.vin.size(); k++) {
        const Uint256 sh = sighash(tx, uint32_t(k), 0);
        const Uint256 owner = u256_from_pk(tx.vin[k].pk);
        auto it = keys.find(owner);
        if (it == keys.end()) return false;    // owner key missing
        slhdsa_sign(tx.vin[k].sig.data(), it->second.sk.data(), sh.b, 32, nullptr);
    }
    return true;
}

/* ---- persistence ---- */

std::vector<uint8_t> CWallet::serialize() const
{
    Writer w;
    w.varuint(keys.size());
    for (const auto& kv : keys) {
        w.bytes(kv.first.b, 32);
        w.varuint(kv.second.sk.size());
        w.bytes(kv.second.sk.data(), kv.second.sk.size());
    }
    return w.buf;
}

bool CWallet::parse(const std::vector<uint8_t>& bytes)
{
    Reader r(bytes);
    keys.clear();
    const uint64_t n = r.varuint();
    for (uint64_t i = 0; i < n; i++) {
        const auto pk = r.bytes(32);
        WalletKey k;
        std::memcpy(k.pk.b, pk.data(), 32);
        const uint64_t sl = r.varuint();
        const auto sk = r.bytes(sl);
        k.sk.assign(sk.begin(), sk.end());
        keys[k.pk] = k;
    }
    return true;
}