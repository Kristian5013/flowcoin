// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// db.h — persistence: the node saves/loads its state (chain, utxo set,
// mempool, received blocks, known inventory) to a file on disk. Zero
// dependencies — plain file I/O + the ledger's own serialization.
#ifndef FLOWCOIN_DB_H
#define FLOWCOIN_DB_H

#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <string>
#include <vector>

#include "main.h"    // BlockHeader (CDiskBlockIndex) + Uint256 / Writer / Reader
#include "wallet.h"  // TxHistory (CWalletDB history records)

// Whole-file I/O. write_file creates/truncates; read_file returns false if
// the path is missing.
bool write_file(const std::string& path, const std::vector<uint8_t>& bytes);
bool read_file(const std::string& path, std::vector<uint8_t>& out);

// Save/load the node-state globals (g_chain / g_mempool / g_blocks / g_known)
// as one blob: each section length-prefixed, in order. The utxo set is NOT
// here — it lives in ChainState (LevelDB), bitcoin-style.
bool SaveNodeState(const std::string& path);
bool LoadNodeState(const std::string& path);

// The node's data directory. When set, StopNode saves the node state here and
// StartNode loads it — the node survives a restart. Empty = no persistence.
void SetNodeDataDir(const std::string& dir);
const std::string& NodeDataDir();

// One-shot node persistence through the stores under dir: utxo -> ChainState,
// addrman -> CAddrDB, chain/mempool/blocks/known -> the blob. With LevelDB
// absent these fall back to the blob snapshot alone.
bool SaveNodeStateDB(const std::string& dir);
bool LoadNodeStateDB(const std::string& dir);

/* ---- CDB: a LevelDB-backed key-value store ----
 * The Satoshi CDB equivalent (his wrapped BerkeleyDB; ours wraps LevelDB).
 * Open/Get/Put/Erase/Exists + a forward Iterator. Keys/values are opaque
 * bytes; the domain dbs (CTxDB / CAddrDB, later) serialize their objects
 * into them. Chainstate/utxo live here too (bitcoin-style). */
namespace leveldb { class DB; class Iterator; }

class CDB {
public:
    CDB() = default;
    ~CDB();
    CDB(const CDB&) = delete;
    CDB& operator=(const CDB&) = delete;

    bool Open(const std::string& path);   // open (or create) the DB at path
    void Close();
    bool IsOpen() const { return pdb != nullptr; }

    bool Get(const std::string& key, std::string& value) const;
    bool Put(const std::string& key, const std::string& value);
    bool Erase(const std::string& key);
    bool Exists(const std::string& key) const;

    // Forward iterator over the keyspace (lexicographic by key, like LevelDB).
    class Iterator {
    public:
        explicit Iterator(leveldb::Iterator* it);
        Iterator(Iterator&& o) noexcept;
        Iterator& operator=(Iterator&& o) noexcept;
        ~Iterator();
        bool Valid() const;
        void ToFirst();
        void Next();
        std::string Key() const;
        std::string Value() const;
    private:
        leveldb::Iterator* pit = nullptr;
    };
    Iterator Begin() const;   // a fresh iterator at the first key

private:
    leveldb::DB* pdb = nullptr;
};

/* ---- disk formats: the tx-index / block-index values ----
 * Satoshi's CDiskTxPos / CTxIndex / CDiskBlockIndex, adapted: FlowCoin stores
 * blocks in LevelDB (no blkNNNNN.dat files), so a tx's location is
 * (block hash, vout) rather than a block-file position. */
struct CDiskTxPos {
    Uint256 hashBlock;
    uint32_t vout = 0;
    void SetNull() { hashBlock = Uint256(); vout = 0; }
    bool IsNull() const { return hashBlock.is_zero(); }
    std::vector<uint8_t> serialize() const
    {
        Writer w; w.bytes(hashBlock.b, 32); w.varuint(vout);
        return std::move(w.buf);
    }
    static CDiskTxPos parse(const std::vector<uint8_t>& bytes)
    {
        CDiskTxPos p; Reader r(bytes);
        const auto h = r.bytes(32);
        std::memcpy(p.hashBlock.b, h.data(), 32);
        p.vout = uint32_t(r.varuint());
        return p;
    }
};

struct CTxIndex {
    CDiskTxPos pos;
    std::vector<CDiskTxPos> vSpent;
    void SetNull() { pos.SetNull(); vSpent.clear(); }
    bool IsNull() const { return pos.IsNull(); }
    std::vector<uint8_t> serialize() const
    {
        Writer w;
        const auto p = pos.serialize();
        w.varuint(p.size()); w.bytes(p.data(), p.size());
        w.varuint(vSpent.size());
        for (const CDiskTxPos& s : vSpent) {
            const auto q = s.serialize();
            w.varuint(q.size()); w.bytes(q.data(), q.size());
        }
        return std::move(w.buf);
    }
    static CTxIndex parse(const std::vector<uint8_t>& bytes)
    {
        CTxIndex t; Reader r(bytes);
        const uint64_t pn = r.varuint();
        const auto pb = r.bytes(pn);
        t.pos = CDiskTxPos::parse(std::vector<uint8_t>(pb.begin(), pb.end()));
        const uint64_t sn = r.varuint();
        t.vSpent.resize(sn);
        for (uint64_t i = 0; i < sn; i++) {
            const uint64_t qn = r.varuint();
            const auto qb = r.bytes(qn);
            t.vSpent[i] = CDiskTxPos::parse(std::vector<uint8_t>(qb.begin(), qb.end()));
        }
        return t;
    }
};

struct CDiskBlockIndex {
    BlockHeader header{};
    Uint256 hashNext;
    int height = -1;
    std::vector<uint8_t> serialize() const
    {
        const auto h = header_serialize(header);          // 80 B
        Writer w; w.bytes(h.data(), h.size());
        w.bytes(hashNext.b, 32); w.varuint(uint64_t(height));
        return std::move(w.buf);
    }
    static CDiskBlockIndex parse(const std::vector<uint8_t>& bytes)
    {
        CDiskBlockIndex bi; Reader r(bytes);
        header_deserialize(bi.header, r);
        const auto hn = r.bytes(32);
        std::memcpy(bi.hashNext.b, hn.data(), 32);
        bi.height = int(r.varuint());
        return bi;
    }
};

/* ---- CTxDB: the tx-index + block-index over a CDB ----
 * Satoshi's CTxDB (BerkeleyDB). Keys: "b"||hash → CDiskBlockIndex,
 * "t"||txid → CTxIndex. The chainstate/utxo live here too (bitcoin-style). */
class CTxDB {
public:
    CTxDB() = default;
    ~CTxDB() = default;
    CTxDB(const CTxDB&) = delete;
    CTxDB& operator=(const CTxDB&) = delete;

    bool Open(const std::string& path) { return db.Open(path); }
    bool IsOpen() const { return db.IsOpen(); }

    // Block-index: block hash → CDiskBlockIndex.
    bool WriteBlockIndex(const Uint256& hash, const CDiskBlockIndex& bi);
    bool ReadBlockIndex(const Uint256& hash, CDiskBlockIndex& bi) const;
    bool EraseBlockIndex(const Uint256& hash);

    // Tx-index: txid → CTxIndex.
    bool AddTxIndex(const Uint256& txid, const CDiskTxPos& pos);
    bool ReadTxIndex(const Uint256& txid, CTxIndex& txindex) const;
    bool ContainsTx(const Uint256& txid) const;

private:
    CDB db;
};

/* ---- CAddrDB: the addrman over a CDB ----
 * Satoshi's CAddrDB (BerkeleyDB → CDB). Persists the known-address table:
 * WriteAddress stores one CAddress; LoadAddresses reads them all back into an
 * AddrMan. Key: "a"||ip(4)||port(2); value: the same 6 bytes. */
struct CAddress;
struct AddrMan;

class CAddrDB {
public:
    CAddrDB() = default;
    ~CAddrDB() = default;
    CAddrDB(const CAddrDB&) = delete;
    CAddrDB& operator=(const CAddrDB&) = delete;

    bool Open(const std::string& path) { return db.Open(path); }
    bool IsOpen() const { return db.IsOpen(); }

    bool WriteAddress(const CAddress& addr);
    bool LoadAddresses(AddrMan& am) const;
    bool Clear();   // erase every stored address

private:
    CDB db;
};

/* ---- CWalletDB: the wallet keys + address book over a CDB ----
 * Key records: pk -> sk ("w"||pk(32) -> sk). Label records: address -> label
 * ("l"||address -> label). */
class CWalletDB {
public:
    CWalletDB() = default;
    ~CWalletDB() = default;
    CWalletDB(const CWalletDB&) = delete;
    CWalletDB& operator=(const CWalletDB&) = delete;

    bool Open(const std::string& path) { return db.Open(path); }
    bool IsOpen() const { return db.IsOpen(); }

    bool WriteKey(const Uint256& pk, const std::vector<uint8_t>& sk);
    bool EraseKey(const Uint256& pk);
    bool LoadKeys(std::map<Uint256, std::vector<uint8_t>>& out) const; // pk -> sk
    bool WriteLabel(const std::string& addr, const std::string& label);
    bool LoadLabels(std::map<std::string, std::string>& out) const;     // address -> label
    bool WriteHistory(const std::vector<TxHistory>& h);
    bool LoadHistory(std::vector<TxHistory>& out) const;
    bool Clear();

private:
    CDB db;
};

/* ---- ChainState: the utxo set on LevelDB (bitcoin-style chainstate) ----
 * Bitcoin's chainstate = the CoinsView (unspent outputs) in LevelDB. Ours:
 * the utxo set lives in LevelDB instead of a snapshot blob. Key:
 * "u"||txid(32)||varuint(vout); value: the TxOut (u64le amount ‖ u8 type ‖
 * pk(32)). */
class ChainState {
public:
    ChainState() = default;
    ~ChainState() = default;
    ChainState(const ChainState&) = delete;
    ChainState& operator=(const ChainState&) = delete;

    bool Open(const std::string& path) { return db.Open(path); }
    bool IsOpen() const { return db.IsOpen(); }

    bool Put(const OutPoint& op, const TxOut& out);
    bool Get(const OutPoint& op, TxOut& out) const;
    bool Erase(const OutPoint& op);
    bool Exists(const OutPoint& op) const;
    size_t Size() const;   // count of live utxo entries
    bool Clear();          // erase every live entry
    // Call fn(op, out) for every live entry, forward order; fn returns false
    // to stop early. Used to load the utxo set back from disk.
    bool Each(const std::function<bool(const OutPoint&, const TxOut&)>& fn) const;

private:
    CDB db;
};

/* ---- NodeStore: the node's persistence over LevelDB (bitcoin-style) ----
 * Bundles the db buildout into the node's save/load. One directory holds the
 * whole node state: utxo -> ChainState (chainstate/), addrman -> CAddrDB
 * (addrman/), and chain/mempool/blocks/known -> a node-state blob. Save/Load
 * move the node globals (g_utxo / g_chain / g_mempool / g_blocks / g_known /
 * Addresses()) across. */
class NodeStore {
public:
    bool Open(const std::string& dir);   // open/create the stores under dir
    bool IsOpen() const { return chainstate.IsOpen(); }

    bool Save();   // flush the node globals through the stores
    bool Load();   // restore the node globals from the stores

private:
    ChainState chainstate;
    CAddrDB addrman;
    CWalletDB walletdb;
    std::string blob_path;
};

#endif // FLOWCOIN_DB_H