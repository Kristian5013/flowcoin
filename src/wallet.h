// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// wallet.h — the node's wallet (role wallet.h, Bitcoin 0.1.0): own SLH-DSA
// keys, balance over the utxo set, coin selection, spend-tx building + signing.
// A utxo belongs to the wallet when its scriptPubKey is one of the wallet's
// P2PK (<pk> CHECKSIG), P2PKH (OP_DUP OP_HASH160 <h> OP_EQUALVERIFY
// OP_CHECKSIG) or P2SH-wrapped-P2PKH (OP_HASH160 <h> OP_EQUAL) scripts.
// Outputs go to P2PKH (the standard address type).
// v1: no address-book labels, no tx history, no explicit fee — change is the
// excess of the selected inputs over the amount, sent back to the wallet.
#ifndef FLOWCOIN_WALLET_H
#define FLOWCOIN_WALLET_H

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "main.h"   // Uint256 / OutPoint / TxIn / TxOut / Tx / UtxoSet / sighash

// The wallet's mining-fee rate: satoshi per byte of the signed tx. The fee is
// deducted from the change — validate_tx's sum(out) <= sum(in) leaves room for
// it, and the miner keeps the difference.
static constexpr int64_t FEE_SAT_PER_BYTE = 1;

// One wallet key: the public key (32 B = the address) + the private key
// (SLHDSA_SK_SIZE). The pk is the map key, so addresses stay ordered.
struct WalletKey {
    Uint256 pk;
    std::vector<uint8_t> sk;
};

// One wallet transaction in the history: the txid, the amount sent, and the
// wall-clock time it was built.
struct TxHistory {
    Uint256 txid;
    int64_t amount = 0;
    uint32_t time = 0;
};

// The wallet: a key set + the operations over it.
struct CWallet {
    std::map<Uint256, WalletKey> keys;   // pk → key

    // transaction history (the wallet's spends, newest last)
    std::vector<TxHistory> history;

    // key management
    bool AddKey(const WalletKey& k);            // false on dup pk / wrong sk size
    void LoadKeys(const std::map<Uint256, std::vector<uint8_t>>& ks); // rebuild
    bool HasAddress(const Uint256& pk) const;
    size_t Size() const { return keys.size(); }
    void Clear();

    // the wallet key whose P2PK script matches `pub` (null when none does)
    Uint256 owner_of(const std::vector<uint8_t>& pub) const;

    // address book: address -> label
    std::map<std::string, std::string> labels;
    void SetLabel(const std::string& addr, const std::string& label);
    std::string GetLabel(const std::string& addr) const;

    // balance + coin selection over a utxo set
    int64_t Balance(const UtxoSet& utxo) const;   // sum of the wallet's utxo
    // greedily pick owned inputs (largest first) covering amount; false when the
    // wallet can't cover it. sel = the chosen outpoints.
    bool SelectCoins(const UtxoSet& utxo, int64_t amount,
                     std::vector<OutPoint>& sel) const;

    // build + sign a spend: inputs = the selected coins, out[0] = the recipient
    // (amount), out[1] = change (the excess) back to the wallet. Each input is
    // signed with its owner's sk over sighash. false when it can't cover amount.
    bool Send(const UtxoSet& utxo, const Uint256& to_pk, int64_t amount, Tx& tx);

    // persistence: varuint count || (pk(32) || varuint sklen || sk) per key.
    std::vector<uint8_t> serialize() const;
    bool parse(const std::vector<uint8_t>& bytes);
};

// The wallet's P2PKH address for a pk: Base58Check(Hash160(pk)).
std::string address_p2pkh(const Uint256& pk);

// The node's wallet singleton (defined in wallet.cpp). NodeStore persists it.
extern CWallet g_wallet;

#endif // FLOWCOIN_WALLET_H