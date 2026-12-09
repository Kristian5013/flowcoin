// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "db.h"

#include <cstdio>
#include <filesystem>
#include <typeinfo>

#include "main.h"
#include "net.h"    // CAddress / AddrMan (CAddrDB)
#include "wallet.h" // CWallet / g_wallet (NodeStore persists the wallet)

#ifdef FLOWCOIN_HAVE_LEVELDB
#include "leveldb/db.h"
namespace {
// Anchor leveldb::DB's typeinfo: ubsan's vptr check + asan's delete on a
// DB* reference it, but LevelDB's db_impl.cc.o emits the vtable + destructor
// without the abstract DB's typeinfo, so anchor a strong reference here and
// the static link pulls it in.
const std::type_info& flc_leveldb_db_typeinfo = typeid(leveldb::DB);
} // namespace
#endif

bool write_file(const std::string& path, const std::vector<uint8_t>& bytes)
{
    std::FILE* f = std::fopen(path.c_str(), "wb");
    if (!f) return false;
    const bool ok =
        bytes.empty() || std::fwrite(bytes.data(), 1, bytes.size(), f) == bytes.size();
    std::fclose(f);
    return ok;
}

bool read_file(const std::string& path, std::vector<uint8_t>& out)
{
    std::FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return false;
    std::fseek(f, 0, SEEK_END);
    const long n = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    if (n < 0) {
        std::fclose(f);
        return false;
    }
    out.resize(size_t(n));
    const bool ok =
        n == 0 || std::fread(out.data(), 1, size_t(n), f) == size_t(n);
    std::fclose(f);
    return ok;
}

bool SaveNodeState(const std::string& path)
{
    Writer w;
    const auto append = [&w](const std::vector<uint8_t>& b) {
        w.varuint(b.size());
        w.bytes(b.data(), b.size());
    };
    append(g_chain.serialize());
    append(g_mempool.serialize());
    w.varuint(g_blocks.size());
    for (const auto& kv : g_blocks) append(block_serialize(kv.second));
    w.varuint(g_known.size());
    for (const Uint256& h : g_known) w.bytes(h.b, 32);
    return write_file(path, w.buf);
}

bool LoadNodeState(const std::string& path)
{
    std::vector<uint8_t> bytes;
    if (!read_file(path, bytes)) return false;
    Reader r(bytes);
    const auto read_blob = [&r]() {
        const uint64_t n = r.varuint();
        const auto s = r.bytes(n);
        return std::vector<uint8_t>(s.begin(), s.end());
    };
    g_chain.parse(read_blob());
    g_mempool.parse(read_blob());
    const uint64_t nb = r.varuint();
    g_blocks.clear();
    for (uint64_t i = 0; i < nb; i++) {
        const auto s = read_blob();
        Block b;
        Reader br(s);
        block_deserialize(b, br);
        g_blocks[block_hash(b.header)] = b;
    }
    const uint64_t nk = r.varuint();
    g_known.clear();
    for (uint64_t i = 0; i < nk; i++) {
        const auto h = r.bytes(32);
        Uint256 u;
        std::memcpy(u.b, h.data(), 32);
        g_known.insert(u);
    }
    return true;
}

/* ---- node data dir + one-shot LevelDB persistence ---- */
std::string g_node_data_dir;
void SetNodeDataDir(const std::string& dir) { g_node_data_dir = dir; }
const std::string& NodeDataDir() { return g_node_data_dir; }

bool SaveNodeStateDB(const std::string& dir)
{
#ifdef FLOWCOIN_HAVE_LEVELDB
    NodeStore ns;
    if (!ns.Open(dir)) return false;
    return ns.Save();
#else
    return SaveNodeState(dir + "/node-state.bin");
#endif
}

bool LoadNodeStateDB(const std::string& dir)
{
#ifdef FLOWCOIN_HAVE_LEVELDB
    NodeStore ns;
    if (!ns.Open(dir)) return false;
    return ns.Load();
#else
    return LoadNodeState(dir + "/node-state.bin");
#endif
}

#ifdef FLOWCOIN_HAVE_LEVELDB
/* ---- CDB (LevelDB-backed key-value store) ---- */
CDB::~CDB() { Close(); }

bool CDB::Open(const std::string& path)
{
    leveldb::Options options;
    options.create_if_missing = true;  // create the DB if the path is absent
    leveldb::DB* db = nullptr;
    const leveldb::Status s = leveldb::DB::Open(options, path, &db);
    if (!s.ok()) return false;
    pdb = db;
    return true;
}

void CDB::Close()
{
    delete pdb;
    pdb = nullptr;
}

bool CDB::Get(const std::string& key, std::string& value) const
{
    leveldb::ReadOptions ro;
    return pdb->Get(ro, key, &value).ok();
}

bool CDB::Put(const std::string& key, const std::string& value)
{
    leveldb::WriteOptions wo;
    return pdb->Put(wo, key, value).ok();
}

bool CDB::Erase(const std::string& key)
{
    leveldb::WriteOptions wo;
    return pdb->Delete(wo, key).ok();
}

bool CDB::Exists(const std::string& key) const
{
    leveldb::ReadOptions ro;
    std::string value;
    return pdb->Get(ro, key, &value).ok();
}

CDB::Iterator CDB::Begin() const
{
    leveldb::ReadOptions ro;
    leveldb::Iterator* it = pdb->NewIterator(ro);
    it->SeekToFirst();
    return Iterator(it);
}

CDB::Iterator::Iterator(leveldb::Iterator* it) : pit(it) {}
CDB::Iterator::Iterator(Iterator&& o) noexcept : pit(o.pit) { o.pit = nullptr; }
CDB::Iterator& CDB::Iterator::operator=(Iterator&& o) noexcept
{
    if (this != &o) { delete pit; pit = o.pit; o.pit = nullptr; }
    return *this;
}
CDB::Iterator::~Iterator() { delete pit; }
bool CDB::Iterator::Valid() const { return pit && pit->Valid(); }
void CDB::Iterator::ToFirst() { if (pit) pit->SeekToFirst(); }
void CDB::Iterator::Next() { if (pit) pit->Next(); }
std::string CDB::Iterator::Key() const { return pit ? pit->key().ToString() : std::string(); }
std::string CDB::Iterator::Value() const { return pit ? pit->value().ToString() : std::string(); }

/* ---- CTxDB (tx-index + block-index over a CDB) ---- */
namespace {
// Key: a 1-byte type tag ("b" block-index, "t" tx-index) + the 32-byte hash.
std::string dbkey(char tag, const Uint256& h)
{
    std::string k(1, tag);
    k.append(reinterpret_cast<const char*>(h.b), 32);
    return k;
}
// CDB values are std::string; the disk formats serialize to bytes.
std::string as_val(const std::vector<uint8_t>& v) { return std::string(v.begin(), v.end()); }
std::vector<uint8_t> as_bytes(const std::string& s) { return std::vector<uint8_t>(s.begin(), s.end()); }
} // namespace
bool CTxDB::WriteBlockIndex(const Uint256& hash, const CDiskBlockIndex& bi)
{
    return db.Put(dbkey('b', hash), as_val(bi.serialize()));
}
bool CTxDB::ReadBlockIndex(const Uint256& hash, CDiskBlockIndex& bi) const
{
    std::string v;
    if (!db.Get(dbkey('b', hash), v)) return false;
    bi = CDiskBlockIndex::parse(as_bytes(v));
    return true;
}
bool CTxDB::EraseBlockIndex(const Uint256& hash)
{
    return db.Erase(dbkey('b', hash));
}
bool CTxDB::AddTxIndex(const Uint256& txid, const CDiskTxPos& pos)
{
    CTxIndex t; t.pos = pos;
    return db.Put(dbkey('t', txid), as_val(t.serialize()));
}
bool CTxDB::ReadTxIndex(const Uint256& txid, CTxIndex& txindex) const
{
    std::string v;
    if (!db.Get(dbkey('t', txid), v)) return false;
    txindex = CTxIndex::parse(as_bytes(v));
    return true;
}
bool CTxDB::ContainsTx(const Uint256& txid) const
{
    return db.Exists(dbkey('t', txid));
}

/* ---- CAddrDB (the addrman over a CDB) ---- */
namespace {
// CAddress key/value: ip(4) || port(2), host byte order.
std::string addr_key(const CAddress& a)
{
    std::string k(1, 'a');
    k.append(reinterpret_cast<const char*>(&a.ip), 4);
    k.append(reinterpret_cast<const char*>(&a.port), 2);
    return k;
}
std::string addr_val(const CAddress& a)
{
    std::string v;
    v.append(reinterpret_cast<const char*>(&a.ip), 4);
    v.append(reinterpret_cast<const char*>(&a.port), 2);
    return v;
}
} // namespace
bool CAddrDB::WriteAddress(const CAddress& addr)
{
    return db.Put(addr_key(addr), addr_val(addr));
}
bool CAddrDB::LoadAddresses(AddrMan& am) const
{
    auto it = db.Begin();
    for (; it.Valid(); it.Next()) {
        const std::string k = it.Key();
        if (k.size() < 1 || k[0] != 'a') continue;      // only address keys
        const std::string v = it.Value();
        if (v.size() < 6) continue;
        CAddress a;
        std::memcpy(&a.ip, v.data(), 4);
        std::memcpy(&a.port, v.data() + 4, 2);
        am.AddAddress(a);
    }
    return true;
}
bool CAddrDB::Clear()
{
    std::vector<std::string> keys;
    auto it = db.Begin();
    for (; it.Valid(); it.Next()) {
        const std::string k = it.Key();
        if (!k.empty() && k[0] == 'a') keys.push_back(k);
    }
    for (const std::string& k : keys) db.Erase(k);
    return true;
}

/* ---- CWalletDB (the wallet keys over a CDB) ---- */
namespace {
std::string wallet_key(const Uint256& pk)
{
    std::string k(1, 'w');
    k.append(reinterpret_cast<const char*>(pk.b), 32);
    return k;
}
} // namespace
bool CWalletDB::WriteKey(const Uint256& pk, const std::vector<uint8_t>& sk)
{
    return db.Put(wallet_key(pk), std::string(sk.begin(), sk.end()));
}
bool CWalletDB::EraseKey(const Uint256& pk) { return db.Erase(wallet_key(pk)); }
bool CWalletDB::LoadKeys(std::map<Uint256, std::vector<uint8_t>>& out) const
{
    auto it = db.Begin();
    for (; it.Valid(); it.Next()) {
        const std::string k = it.Key();
        if (k.size() < 33 || k[0] != 'w') continue;
        Uint256 pk;
        std::memcpy(pk.b, k.data() + 1, 32);
        const std::string v = it.Value();
        out[pk].assign(v.begin(), v.end());
    }
    return true;
}
bool CWalletDB::WriteLabel(const std::string& addr, const std::string& label)
{
    std::string k(1, 'l');
    k.append(addr);
    return db.Put(k, label);
}
bool CWalletDB::LoadLabels(std::map<std::string, std::string>& out) const
{
    auto it = db.Begin();
    for (; it.Valid(); it.Next()) {
        const std::string k = it.Key();
        if (k.size() < 2 || k[0] != 'l') continue;
        out[k.substr(1)] = it.Value();
    }
    return true;
}
bool CWalletDB::WriteHistory(const std::vector<TxHistory>& h)
{
    Writer w;
    w.varuint(h.size());
    for (const TxHistory& e : h) {
        w.bytes(e.txid.b, 32);
        w.u64le(uint64_t(e.amount));
        w.u32le(e.time);
    }
    return db.Put("hist", std::string(w.buf.begin(), w.buf.end()));
}
bool CWalletDB::LoadHistory(std::vector<TxHistory>& out) const
{
    std::string v;
    if (!db.Get("hist", v)) return true;          // no history yet
    const std::vector<uint8_t> bytes(v.begin(), v.end());
    Reader r(bytes.data(), bytes.data() + bytes.size());
    out.clear();
    const uint64_t n = r.varuint();
    for (uint64_t i = 0; i < n; i++) {
        TxHistory e;
        const auto t = r.bytes(32);
        std::memcpy(e.txid.b, t.data(), 32);
        e.amount = int64_t(r.u64le());
        e.time = r.u32le();
        out.push_back(e);
    }
    return true;
}
bool CWalletDB::Clear()
{
    std::vector<std::string> keys;
    auto it = db.Begin();
    for (; it.Valid(); it.Next())          // every record (keys + labels)
        keys.push_back(it.Key());
    for (const std::string& k : keys) db.Erase(k);
    return true;
}

/* ---- ChainState (the utxo set on LevelDB, bitcoin-style) ---- */
namespace {
std::string utxo_key(const OutPoint& op)
{
    Writer w;
    w.u8('u');
    w.bytes(op.txid.b, 32);
    w.varuint(op.vout);
    return std::string(w.buf.begin(), w.buf.end());
}
} // namespace
bool ChainState::Put(const OutPoint& op, const TxOut& out)
{
    Writer w;
    w.u64le(out.amount);
    w.varuint(out.scriptPubKey.size());
    w.bytes(out.scriptPubKey.data(), out.scriptPubKey.size());
    return db.Put(utxo_key(op), std::string(w.buf.begin(), w.buf.end()));
}
bool ChainState::Get(const OutPoint& op, TxOut& out) const
{
    std::string v;
    if (!db.Get(utxo_key(op), v)) return false;
    const std::vector<uint8_t> bytes(v.begin(), v.end());   // Reader points into this
    Reader r(bytes.data(), bytes.data() + bytes.size());
    out.amount = r.u64le();
    const uint64_t n = r.varuint();
    const std::span<const uint8_t> s = r.bytes(n);
    out.scriptPubKey.assign(s.begin(), s.end());
    return true;
}
bool ChainState::Erase(const OutPoint& op)
{
    return db.Erase(utxo_key(op));
}
bool ChainState::Exists(const OutPoint& op) const
{
    return db.Exists(utxo_key(op));
}
size_t ChainState::Size() const
{
    size_t n = 0;
    auto it = db.Begin();
    for (; it.Valid(); it.Next()) {
        const std::string k = it.Key();
        if (!k.empty() && k[0] == 'u') n++;
    }
    return n;
}
bool ChainState::Clear()
{
    std::vector<std::string> keys;
    auto it = db.Begin();
    for (; it.Valid(); it.Next()) {
        const std::string k = it.Key();
        if (!k.empty() && k[0] == 'u') keys.push_back(k);
    }
    for (const std::string& k : keys) db.Erase(k);
    return true;
}
bool ChainState::Each(const std::function<bool(const OutPoint&, const TxOut&)>& fn) const
{
    auto it = db.Begin();
    for (; it.Valid(); it.Next()) {
        const std::string k = it.Key();
        if (k.size() < 34 || k[0] != 'u') continue;     // only utxo keys
        OutPoint op;
        std::memcpy(op.txid.b, k.data() + 1, 32);
        Reader kr(reinterpret_cast<const uint8_t*>(k.data()) + 33,
                  reinterpret_cast<const uint8_t*>(k.data()) + k.size());
        op.vout = uint32_t(kr.varuint());
        const std::string v = it.Value();
        const std::vector<uint8_t> bytes(v.begin(), v.end());
        Reader r(bytes.data(), bytes.data() + bytes.size());
        TxOut out;
        out.amount = r.u64le();
        const uint64_t n = r.varuint();
        const std::span<const uint8_t> s = r.bytes(n);
        out.scriptPubKey.assign(s.begin(), s.end());
        if (!fn(op, out)) return false;
    }
    return true;
}

/* ---- NodeStore (the node's persistence over LevelDB) ---- */
bool NodeStore::Open(const std::string& dir)
{
    std::filesystem::create_directories(dir);   // ensure the node dir exists
    blob_path = dir + "/node-state.bin";
    return chainstate.Open(dir + "/chainstate") && addrman.Open(dir + "/addrman") &&
        walletdb.Open(dir + "/wallet");
}
bool NodeStore::Save()
{
    // utxo -> ChainState (clear, then write every live entry).
    chainstate.Clear();
    for (const auto& kv : g_utxo.map)
        if (!chainstate.Put(kv.first, kv.second)) return false;
    // addrman -> CAddrDB (clear, then write every known address).
    addrman.Clear();
    for (const CAddress& a : Addresses().All())
        if (!addrman.WriteAddress(a)) return false;
    // wallet keys + labels -> CWalletDB (clear, then write every record).
    walletdb.Clear();
    for (const auto& kv : g_wallet.keys)
        if (!walletdb.WriteKey(kv.first, kv.second.sk)) return false;
    for (const auto& kv : g_wallet.labels)
        if (!walletdb.WriteLabel(kv.first, kv.second)) return false;
    if (!walletdb.WriteHistory(g_wallet.history)) return false;
    // chain / mempool / blocks / known -> the node-state blob.
    return SaveNodeState(blob_path);
}
bool NodeStore::Load()
{
    // utxo <- ChainState.
    g_utxo.map.clear();
    chainstate.Each([](const OutPoint& op, const TxOut& out) {
        g_utxo.put(op, out);
        return true;
    });
    // addrman <- CAddrDB.
    Addresses().Clear();
    addrman.LoadAddresses(Addresses());
    // wallet keys + labels <- CWalletDB.
    std::map<Uint256, std::vector<uint8_t>> wks;
    walletdb.LoadKeys(wks);
    g_wallet.LoadKeys(wks);
    g_wallet.labels.clear();
    walletdb.LoadLabels(g_wallet.labels);
    walletdb.LoadHistory(g_wallet.history);
    // chain / mempool / blocks / known <- the node-state blob.
    return LoadNodeState(blob_path);
}
#endif // FLOWCOIN_HAVE_LEVELDB