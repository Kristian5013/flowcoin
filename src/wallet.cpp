// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// wallet.cpp — CWallet: key management, balance, coin selection, spend
// building + SLH-DSA signing.

#include "wallet.h"

#include "base58.h"   // base58check_encode (address_p2pkh)
#include "slh-dsa-shake-128s/slhdsa.h"
#include "script.h"   // ScriptP2PK / ScriptP2PKH / Hash160 / PushScript / CScript

#include <algorithm>
#include <cstring>
#include <ctime>

// The node's wallet singleton.
CWallet g_wallet;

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

void CWallet::Clear() { keys.clear(); labels.clear(); history.clear(); }

/* ---- ownership + balance + coin selection ---- */

Uint256 CWallet::owner_of(const std::vector<uint8_t>& pub) const
{
    for (const auto& kv : keys) {
        if (ScriptP2PK(kv.first) == pub) return kv.first;
        const std::vector<uint8_t> h = Hash160(kv.first.b, 32);
        if (ScriptP2PKH(h) == pub) return kv.first;
        // P2SH-wrapped-P2PKH: the redeem script is this key's P2PKH script
        const CScript redeem = ScriptP2PKH(h);
        if (ScriptP2SH(Hash160(redeem.data(), redeem.size())) == pub) return kv.first;
    }
    return Uint256();   // no wallet key owns this script
}

std::string address_p2pkh(const Uint256& pk)
{
    const std::vector<uint8_t> h = Hash160(pk.b, 32);
    return base58check_encode(h.data(), h.size());
}

void CWallet::SetLabel(const std::string& addr, const std::string& label)
{ labels[addr] = label; }

std::string CWallet::GetLabel(const std::string& addr) const
{
    auto it = labels.find(addr);
    return it == labels.end() ? std::string() : it->second;
}

int64_t CWallet::Balance(const UtxoSet& utxo) const
{
    int64_t total = 0;
    for (const auto& kv : utxo.map)
        if (!owner_of(kv.second.scriptPubKey).is_zero())
            total += int64_t(kv.second.amount);
    return total;
}

bool CWallet::SelectCoins(const UtxoSet& utxo, int64_t amount,
                          std::vector<OutPoint>& sel) const
{
    // owned coins, largest first (deterministic greedy)
    std::vector<std::pair<uint64_t, OutPoint>> coins;
    for (const auto& kv : utxo.map) {
        if (owner_of(kv.second.scriptPubKey).is_zero()) continue;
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
    std::vector<Uint256> owners;             // per input, the owner's pk
    std::vector<bool> is_p2pkh;              // per input, whether the coin is P2PKH
    std::vector<bool> is_p2sh;               // per input, whether the coin is P2SH
    for (const OutPoint& op : sel) {
        TxOut o;
        if (!utxo.get(op, o)) return false;
        const Uint256 owner = owner_of(o.scriptPubKey);
        if (owner.is_zero()) return false;   // not a coin we own
        TxIn in;
        in.prev = op;
        tx.vin.push_back(in);                // scriptSig filled after signing
        owners.push_back(owner);
        is_p2pkh.push_back(!o.scriptPubKey.empty() && o.scriptPubKey[0] == OP_DUP);
        is_p2sh.push_back(!o.scriptPubKey.empty() && o.scriptPubKey[0] == OP_HASH160);
        sum += o.amount;
    }

    // outputs go to P2PKH (the wallet's standard address type)
    TxOut r;                                 // the recipient
    r.amount = uint64_t(amount);
    r.scriptPubKey = ScriptP2PKH(Hash160(to_pk.b, 32));
    tx.vout.push_back(r);

    const bool have_change = int64_t(sum) > amount;
    if (have_change) {                       // change back to the wallet (tentative)
        TxOut c;
        c.amount = uint64_t(sum) - uint64_t(amount);
        c.scriptPubKey = ScriptP2PKH(Hash160(owners[0].b, 32));
        tx.vout.push_back(c);
    }

    // sign each input. P2PK -> <sig>; P2PKH -> <sig> <pk>;
    //                        P2SH -> <sig> <pk> <redeemScript>.
    const auto sign_all = [&]() {
        for (size_t k = 0; k < tx.vin.size(); k++) {
            const Uint256 sh = sighash(tx, uint32_t(k), 0);
            auto it = keys.find(owners[k]);
            if (it == keys.end()) return false;  // owner key missing
            std::vector<uint8_t> sig(SLHDSA_SIG_SIZE);
            slhdsa_sign(sig.data(), it->second.sk.data(), sh.b, 32, nullptr);
            const Uint256& owner = owners[k];
            CScript scriptSig;
            PushScript(scriptSig, sig.data(), sig.size());
            if (is_p2pkh[k]) {
                PushScript(scriptSig, owner.b, 32);
            } else if (is_p2sh[k]) {
                PushScript(scriptSig, owner.b, 32);
                const std::vector<uint8_t> h = Hash160(owner.b, 32);
                const CScript redeem = ScriptP2PKH(h);
                PushScript(scriptSig, redeem.data(), redeem.size());
            }
            tx.vin[k].scriptSig = scriptSig;
        }
        return true;
    };
    if (!sign_all()) return false;

    // fee = rate x tx size, deducted from the change. The change output's size
    // is fixed (u64le amount), so the measured size still holds after the
    // deduction; the deduction moves the change amount, hence the sighash,
    // hence a re-sign. The miner keeps the fee (sum(in) - sum(out)).
    const size_t tx_size = tx_serialize(tx, true).size();
    const int64_t fee = FEE_SAT_PER_BYTE * int64_t(tx_size);
    if (have_change) {
        const int64_t change = int64_t(sum) - amount - fee;
        if (change > 0) tx.vout[1].amount = uint64_t(change);
        else tx.vout.pop_back();             // the fee ate the change
        if (!sign_all()) return false;       // re-sign after the change moved
    }

    // record this spend in the wallet's history
    history.push_back(TxHistory{txid(tx), amount, uint32_t(std::time(nullptr))});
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