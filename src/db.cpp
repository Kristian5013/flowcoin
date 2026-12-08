// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "db.h"

#include <cstdio>
#include <typeinfo>

#include "main.h"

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
    append(g_utxo.serialize());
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
    g_utxo.parse(read_blob());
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