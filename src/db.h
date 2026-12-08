// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// db.h — persistence: the node saves/loads its state (chain, utxo set,
// mempool, received blocks, known inventory) to a file on disk. Zero
// dependencies — plain file I/O + the ledger's own serialization.
#ifndef FLOWCOIN_DB_H
#define FLOWCOIN_DB_H

#include <cstdint>
#include <string>
#include <vector>

// Whole-file I/O. write_file creates/truncates; read_file returns false if
// the path is missing.
bool write_file(const std::string& path, const std::vector<uint8_t>& bytes);
bool read_file(const std::string& path, std::vector<uint8_t>& out);

// Save/load the node-state globals (g_chain / g_utxo / g_mempool / g_blocks /
// g_known) as one blob: each section length-prefixed, in order.
bool SaveNodeState(const std::string& path);
bool LoadNodeState(const std::string& path);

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
    Iterator Begin();   // a fresh iterator at the first key

private:
    leveldb::DB* pdb = nullptr;
};

#endif // FLOWCOIN_DB_H