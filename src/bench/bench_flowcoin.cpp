// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// bench_flowcoin: micro-benchmarks for the cryptographic primitives, transactions, blocks and
// the coins database.
// Usage: bench_flowcoin [--cpu=N] [--filter=TEXT]

#include <bench/bench.h>

#include <arith_uint256.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/block_check.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <crypto/chacha20.h>
#include <crypto/chacha20poly1305.h>
#include <crypto/cpu_features.h>
#include <crypto/hmac_sha3.h>
#include <crypto/keccak.h>
#include <crypto/mlkem/backend.h>
#include <crypto/mlkem/mlkem.h>
#include <crypto/poly1305.h>
#include <crypto/sha3.h>
#include <crypto/siphash.h>
#include <crypto/slhdsa/slhdsa.h>
#include <dbwrapper.h>
#include <kernel/chainparams.h>
#include <node/blockstorage.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <random.h>
#include <script/witness.h>
#include <serialize.h>
#include <streams.h>
#include <txdb.h>
#include <uint256.h>

#include <leveldb/cache.h>
#include <leveldb/db.h>
#include <leveldb/filter_policy.h>
#include <leveldb/options.h>
#include <leveldb/slice.h>
#include <leveldb/util/crc32c.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <unistd.h>

using namespace flow;
using namespace flow::crypto;

int main(int argc, char** argv)
{
    int cpu = bench::DefaultBenchmarkCpu();
    std::string filter;
    for (int i = 1; i < argc; ++i) {
        const std::string arg{argv[i]};
        if (arg.starts_with("--cpu=")) {
            cpu = std::stoi(arg.substr(6));
        } else if (arg.starts_with("--filter=")) {
            filter = arg.substr(9);
        } else {
            std::fprintf(stderr, "usage: %s [--cpu=N] [--filter=TEXT]\n", argv[0]);
            return 1;
        }
    }

    const bool pinned = bench::PinThreadToCpu(cpu);
    const bench::CycleCounter counter;
    std::printf("CPU features : %s\n", CpuFeaturesToString(GetCpuFeatures()).c_str());
    std::printf("Pinned to CPU: %d%s\n", cpu, pinned ? "" : " (failed, results may be noisy)");
    std::printf("Cycle counter: %s\n\n", counter.Available() ? "perf_event (core cycles)" : "unavailable (ns only)");

    auto want = [&](const std::string& name) { return filter.empty() || name.find(filter) != std::string::npos; };
    const std::string default_backend{KeccakActiveBackend().name};
    const std::string default_kernels{mlkem::detail::ActiveBackend().name};

    // SLH-DSA key for the sign / verify benchmarks (seeds 00 01 .. 2f).
    std::array<uint8_t, slhdsa::SEED_SIZE> slh_seeds{};
    for (size_t i = 0; i < slh_seeds.size(); ++i) slh_seeds[i] = static_cast<uint8_t>(i);
    std::array<uint8_t, slhdsa::SECRET_KEY_SIZE> slh_sk{};
    std::array<uint8_t, slhdsa::PUBLIC_KEY_SIZE> slh_pk{};
    slhdsa::KeyGenFromSeeds(slh_seeds, slh_sk, slh_pk);
    const std::array<uint8_t, 32> slh_msg{}; // a transaction sighash
    std::array<uint8_t, slhdsa::SIGNATURE_SIZE> slh_sig{};
    slhdsa::Sign(slh_sig, slh_msg, {}, slh_sk, {});

    // ML-KEM-768 key pair and ciphertext for the encapsulation / decapsulation benchmarks.
    std::array<uint8_t, mlkem::SEED_SIZE> kem_seed{};
    std::array<uint8_t, mlkem::ENCAPSULATION_SEED_SIZE> kem_m{};
    for (size_t i = 0; i < kem_seed.size(); ++i) kem_seed[i] = static_cast<uint8_t>(i);
    std::array<uint8_t, mlkem::ENCAPSULATION_KEY_SIZE> kem_ek{};
    std::array<uint8_t, mlkem::DECAPSULATION_KEY_SIZE> kem_dk{};
    std::array<uint8_t, mlkem::CIPHERTEXT_SIZE> kem_ct{};
    std::array<uint8_t, mlkem::SHARED_SECRET_SIZE> kem_ss{};
    mlkem::KeyGenFromSeed(kem_seed, kem_ek, kem_dk);
    mlkem::Encapsulate(kem_ek, kem_m, kem_ct, kem_ss);

    bench::PrintTableHeader();
    // The RNG (random.h). Seed it first: the first use takes about 100 ms.
    RandomInit();
    if (const std::string name = "RNG: GetRandBytes, 32 bytes"; want(name)) {
        std::array<uint8_t, 32> out{};
        const auto r = bench::Measure(counter, [&](uint64_t n) {
            for (uint64_t i = 0; i < n; ++i) GetRandBytes(out);
            bench::DoNotOptimize(out.data());
        });
        bench::PrintRow(name, r);
    }
    if (const std::string name = "RNG: GetStrongRandBytes, 32 bytes"; want(name)) {
        std::array<uint8_t, 32> out{};
        const auto r = bench::Measure(counter, [&](uint64_t n) {
            for (uint64_t i = 0; i < n; ++i) GetStrongRandBytes(out);
            bench::DoNotOptimize(out.data());
        });
        bench::PrintRow(name, r);
    }
    if (const std::string name = "RNG: GetOSRand (getentropy), 32 bytes"; want(name)) {
        std::array<uint8_t, 32> out{};
        const auto r = bench::Measure(counter, [&](uint64_t n) {
            for (uint64_t i = 0; i < n; ++i) GetOSRand(out);
            bench::DoNotOptimize(out.data());
        });
        bench::PrintRow(name, r);
    }
    if (const std::string name = "RNG: RandAddEvent"; want(name)) {
        const auto r = bench::Measure(counter, [&](uint64_t n) {
            for (uint64_t i = 0; i < n; ++i) RandAddEvent(static_cast<uint32_t>(i));
        });
        bench::PrintRow(name, r);
    }
    if (const std::string name = "RNG: FastRandomContext::Rand64"; want(name)) {
        FastRandomContext ctx;
        uint64_t acc = 0;
        const auto r = bench::Measure(counter, [&](uint64_t n) {
            for (uint64_t i = 0; i < n; ++i) acc += ctx.Rand64();
            bench::DoNotOptimize(&acc);
        });
        bench::PrintRow(name, r);
    }
    if (const std::string name = "RNG: FastRandomContext::RandRange(1000)"; want(name)) {
        FastRandomContext ctx;
        uint64_t acc = 0;
        const auto r = bench::Measure(counter, [&](uint64_t n) {
            for (uint64_t i = 0; i < n; ++i) acc += ctx.RandRange(1000);
            bench::DoNotOptimize(&acc);
        });
        bench::PrintRow(name, r);
    }
    if (const std::string name = "RNG: FastRandomContext::FillRand, 1 MiB"; want(name)) {
        FastRandomContext ctx;
        std::vector<uint8_t> out(1 << 20);
        const auto r = bench::Measure(counter, [&](uint64_t n) {
            for (uint64_t i = 0; i < n; ++i) ctx.FillRand(out);
            bench::DoNotOptimize(out.data());
        }, 1.0, 5);
        bench::PrintRow(name, r, static_cast<double>(out.size()));
    }
    // SipHash-2-4 of an outpoint, the hash of every UTXO cache lookup.
    if (const std::string name = "SipHash-2-4: an outpoint (txid and index)"; want(name)) {
        uint256 txid;
        txid.data()[0] = 0x11;
        uint64_t acc = 0;
        const auto r = bench::Measure(counter, [&](uint64_t n) {
            for (uint64_t i = 0; i < n; ++i) acc += SipHashUint256Extra(0x0123, 0x4567, txid, static_cast<uint32_t>(i));
            bench::DoNotOptimize(&acc);
        });
        bench::PrintRow(name, r);
    }
    // LevelDB's CRC32C, in software as LevelDB is built here (HAVE_CRC32C
    // off), over a block of the coins database's size.
    if (const std::string name = "LevelDB CRC32C, software: a 4 KiB block"; want(name)) {
        std::vector<char> block(4096);
        for (size_t i = 0; i < block.size(); ++i) block[i] = static_cast<char>(i * 131);
        uint32_t acc = 0;
        const auto r = bench::Measure(counter, [&](uint64_t n) {
            for (uint64_t i = 0; i < n; ++i) acc += leveldb::crc32c::Value(block.data(), block.size());
            bench::DoNotOptimize(&acc);
        });
        bench::PrintRow(name, r, static_cast<double>(block.size()));
    }
    // The coins database (txdb.h) of a million coins, its tables in the page
    // cache: a random coin read through CoinsViewDB, then through LevelDB
    // with the block's CRC32C checked, as FlowCoin reads, and not, to show
    // what the check costs. LevelDB maps its tables into memory and does not
    // keep a mapped block in its block cache, so every read of a coin parses
    // the block again and, checked, hashes all of it again. The database is
    // compacted before the rows, so that none runs beside a compaction, and
    // read through once, so that none pays for first touches of the mapped
    // pages.
    const std::string coin_read = "Coins database: GetCoin, table in the page cache";
    const std::string get_checked = "LevelDB Get of a coin, CRC32C checked";
    const std::string get_unchecked = "LevelDB Get of a coin, CRC32C not checked";
    if (want(coin_read) || want(get_checked) || want(get_unchecked)) {
        const std::string path = (std::filesystem::temp_directory_path() /
                                  ("bench_flowcoin_coins_" + std::to_string(::getpid()))).string();
        std::filesystem::remove_all(path);
        FastRandomContext ctx{/*deterministic=*/true};
        std::vector<OutPoint> outpoints;
        {
            CoinsViewDB db{path, DBWrapper::Options{}, CoinsViewDB::Options{}};
            CoinsMap map{0, SaltedOutpointHasher{true}};
            for (int chunk = 0; chunk < 10; ++chunk) {
                for (int i = 0; i < 100'000; ++i) {
                    std::array<uint8_t, 32> txid{};
                    std::array<uint8_t, 32> key{};
                    ctx.FillRand(txid);
                    ctx.FillRand(key);
                    const OutPoint outpoint{Txid::FromUint256(uint256{std::span<const uint8_t, 32>{txid}}),
                                            ctx.RandRange(uint32_t{4})};
                    const Coin coin{TxOut{ctx.RandRange(50 * COIN), Program{0, key}},
                                    ctx.RandRange(uint32_t{1'000'000}), false};
                    map.emplace(outpoint, CoinsCacheEntry{coin, CoinsCacheEntry::DIRTY});
                    outpoints.push_back(outpoint);
                }
                db.BatchWrite(map, uint256{}, /*erase=*/true);
            }
        }
        std::vector<size_t> order(outpoints.size());
        for (size_t& index : order) index = ctx.RandRange(outpoints.size());
        // LevelDB itself, opened as the wrapper opens it, so that only the
        // check differs between its two rows.
        std::unique_ptr<leveldb::Cache> cache{leveldb::NewLRUCache(DBWrapper::Options{}.block_cache_size)};
        std::unique_ptr<const leveldb::FilterPolicy> bloom{
            leveldb::NewBloomFilterPolicy(DBWrapper::Options{}.bloom_bits_per_key)};
        leveldb::Options options;
        options.paranoid_checks = true;
        options.max_open_files = DBWrapper::Options{}.max_open_files;
        options.max_file_size = DBWrapper::Options{}.max_file_size;
        options.block_cache = cache.get();
        options.filter_policy = bloom.get();
        options.compression = leveldb::kNoCompression;
        leveldb::DB* opened = nullptr;
        if (leveldb::DB::Open(options, path, &opened).ok()) {
            const std::unique_ptr<leveldb::DB> db{opened};
            db->CompactRange(nullptr, nullptr);
            std::vector<std::string> keys;
            for (const OutPoint& outpoint : outpoints) {
                std::vector<uint8_t> key;
                VectorWriter{key} << DB_COIN << outpoint.txid << VARINT(outpoint.index);
                keys.emplace_back(key.begin(), key.end());
            }
            std::string value;
            leveldb::ReadOptions checked;
            checked.verify_checksums = true;
            for (const std::string& key : keys) db->Get(checked, key, &value);
            for (const bool verify : {true, false}) {
                const std::string& name = verify ? get_checked : get_unchecked;
                if (!want(name)) continue;
                leveldb::ReadOptions read_options;
                read_options.verify_checksums = verify;
                size_t next = 0;
                const auto r = bench::Measure(counter, [&](uint64_t n) {
                    for (uint64_t i = 0; i < n; ++i) db->Get(read_options, keys[order[next++ % order.size()]], &value);
                    bench::DoNotOptimize(value.data());
                });
                bench::PrintRow(name, r);
            }
        }
        if (want(coin_read)) {
            CoinsViewDB db{path, DBWrapper::Options{}, CoinsViewDB::Options{}};
            for (const OutPoint& outpoint : outpoints) {
                const std::optional<Coin> coin = db.GetCoin(outpoint);
                bench::DoNotOptimize(&coin);
            }
            size_t next = 0;
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) {
                    const std::optional<Coin> coin = db.GetCoin(outpoints[order[next++ % order.size()]]);
                    bench::DoNotOptimize(&coin);
                }
            });
            bench::PrintRow(coin_read, r);
        }
        std::filesystem::remove_all(path);
    }
    // Transactions: a payment with one input, whose witness is an SLH-DSA
    // signature, and two outputs to v0 programs.
    {
        MutableTransaction payment;
        payment.inputs.resize(1);
        std::array<uint8_t, 32> prev{};
        prev.fill(0x11);
        payment.inputs[0].prevout = OutPoint{Txid::FromUint256(uint256{prev}), 0};
        payment.inputs[0].witness = {std::vector<uint8_t>(slh_sig.begin(), slh_sig.end())};
        payment.outputs = {TxOut{5 * COIN, Program{0, slh_pk}}, TxOut{3 * COIN, Program{0, slh_pk}}};
        std::vector<uint8_t> bytes;
        VectorWriter{bytes} << payment;
        const Transaction tx{payment};
        const std::string size = std::to_string(bytes.size()) + " bytes";
        if (const std::string name = "TX: read a payment, " + size; want(name)) {
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) {
                    SpanReader reader{bytes};
                    const MutableTransaction read{deserialize, reader};
                    bench::DoNotOptimize(&read);
                }
            });
            bench::PrintRow(name, r, static_cast<double>(bytes.size()));
        }
        if (const std::string name = "TX: txid of the payment"; want(name)) {
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) {
                    const Txid txid = payment.GetTxid();
                    bench::DoNotOptimize(&txid);
                }
            });
            bench::PrintRow(name, r);
        }
        if (const std::string name = "TX: wtxid of the payment"; want(name)) {
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) {
                    const Wtxid wtxid = payment.GetWtxid();
                    bench::DoNotOptimize(&wtxid);
                }
            });
            bench::PrintRow(name, r, static_cast<double>(bytes.size()));
        }
        if (const std::string name = "TX: read and hash a payment (Transaction)"; want(name)) {
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) {
                    SpanReader reader{bytes};
                    const Transaction read{deserialize, reader};
                    bench::DoNotOptimize(&read);
                }
            });
            bench::PrintRow(name, r, static_cast<double>(bytes.size()));
        }
        if (const std::string name = "TX: CheckTransaction of the payment"; want(name)) {
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) {
                    TxValidationState state;
                    const bool valid = CheckTransaction(tx, state);
                    bench::DoNotOptimize(&valid);
                }
            });
            bench::PrintRow(name, r);
        }
        // The payment spends an output of 8.0001 FLC locked to the key.
        const std::vector<TxOut> spent{TxOut{8 * COIN + 10'000, Program{0, slh_pk}}};
        if (const std::string name = "TX: sighash of the payment"; want(name)) {
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) {
                    const uint256 sighash = SignatureHash(tx.GetTxid(), spent);
                    bench::DoNotOptimize(&sighash);
                }
            });
            bench::PrintRow(name, r);
        }

        // Blocks: a full one, a coinbase and 16,000 such payments (128 MB),
        // each spending another outpoint.
        constexpr size_t PAYMENTS{16'000};
        const std::string txs = std::to_string(1 + PAYMENTS) + " txs";
        const std::string hash_name = "BLOCK: header hash (proof of work)";
        const std::string tree_name = "BLOCK: merkle root, one tree of " + txs + ", per leaf";
        const std::string roots_name = "BLOCK: merkle root, both trees, " + txs;
        const std::string check_name = "BLOCK: CheckBlock, " + txs + " (128 MB)";
        const std::string read_name = "BLOCK: read and hash a block of " + txs;
        const std::string write_file_name = "BLOCK: write a block of " + txs + " to its file, masked";
        const std::string raw_file_name = "BLOCK: read a block of " + txs + " from its file, raw";
        const std::string read_file_name = "BLOCK: read and check a block of " + txs + " from its file";
        if (want(hash_name) || want(tree_name) || want(roots_name) || want(check_name) || want(read_name) ||
            want(write_file_name) || want(raw_file_name) || want(read_file_name)) {
            MutableTransaction coinbase;
            coinbase.inputs.resize(1);
            coinbase.inputs[0].witness = {std::vector<uint8_t>{0x46, 0x4c, 0x43}};
            coinbase.outputs = {TxOut{50 * COIN, Program{0, slh_pk}}};
            coinbase.locktime = 1;
            Block block;
            block.header.version = 1;
            block.header.time = 1781913600;
            block.header.bits = 0x207fffff;
            block.transactions.reserve(1 + PAYMENTS);
            block.transactions.push_back(MakeTransactionRef(coinbase));
            for (size_t i = 0; i < PAYMENTS; ++i) {
                payment.inputs[0].prevout.index = static_cast<uint32_t>(i);
                block.transactions.push_back(MakeTransactionRef(payment));
            }
            block.header.merkle_root = BlockMerkleRoot(block);
            consensus::Params params;
            params.pow_limit = ArithToUint256(arith_uint256{0x7fffff} << 232);
            while (!CheckProofOfWork(block.header.GetHash(), block.header.bits, params)) ++block.header.nonce;

            if (const std::string& name = hash_name; want(name)) {
                BlockHeader header = block.header;
                const auto r = bench::Measure(counter, [&](uint64_t n) {
                    for (uint64_t i = 0; i < n; ++i) {
                        ++header.nonce;
                        const uint256 hash = header.GetHash();
                        bench::DoNotOptimize(&hash);
                    }
                });
                bench::PrintRow(name, r, static_cast<double>(BlockHeader::SIZE));
            }
            if (const std::string& name = tree_name; want(name)) {
                std::vector<uint256> leaves;
                for (const TransactionRef& ref : block.transactions) leaves.push_back(ref->GetTxid().ToUint256());
                const auto r = bench::Measure(counter, [&](uint64_t n) {
                    for (uint64_t i = 0; i < n; ++i) {
                        const uint256 root = ComputeMerkleRoot(leaves);
                        bench::DoNotOptimize(&root);
                    }
                }, static_cast<double>(leaves.size()), 9, 50.0);
                bench::PrintRow(name, r);
            }
            if (const std::string& name = roots_name; want(name)) {
                const auto r = bench::Measure(counter, [&](uint64_t n) {
                    for (uint64_t i = 0; i < n; ++i) {
                        const uint256 root = BlockMerkleRoot(block);
                        bench::DoNotOptimize(&root);
                    }
                }, 1.0, 9, 50.0);
                bench::PrintRow(name, r);
            }
            if (const std::string& name = check_name; want(name)) {
                const auto r = bench::Measure(counter, [&](uint64_t n) {
                    for (uint64_t i = 0; i < n; ++i) {
                        BlockValidationState state;
                        const bool valid = CheckBlock(block, state, params);
                        if (!valid) std::printf("CheckBlock failed: %s\n", state.ToString().c_str());
                        bench::DoNotOptimize(&valid);
                    }
                }, 1.0, 9, 50.0);
                bench::PrintRow(name, r);
            }
            if (const std::string& name = read_name; want(name)) {
                std::vector<uint8_t> block_bytes;
                VectorWriter{block_bytes} << block;
                const auto r = bench::Measure(counter, [&](uint64_t n) {
                    for (uint64_t i = 0; i < n; ++i) {
                        SpanReader reader{block_bytes};
                        Block read;
                        reader >> read;
                        bench::DoNotOptimize(&read);
                    }
                }, 1.0, 5, 50.0);
                bench::PrintRow(name, r, static_cast<double>(block_bytes.size()));
            }
            if (want(write_file_name) || want(raw_file_name) || want(read_file_name)) {
                // The page cache of a tmpfs, not a disk: what the node adds
                // to a block on its way to and from its file. Each write
                // appends 128 MB, a few in all.
                const std::filesystem::path dir = std::filesystem::temp_directory_path() /
                                                  ("bench_flowcoin_blocks_" + std::to_string(::getpid()));
                std::filesystem::remove_all(dir);
                const auto regtest = ChainParams::RegTest();
                node::BlockManager manager{*regtest, {.blocks_dir = dir}};
                const double block_size = static_cast<double>(GetSerializeSize(block));
                // WriteBlock takes cs_main, as the node's writes do; the bench
                // is single-threaded, so one lock covers the whole region.
                LOCK(cs_main);
                FlatFilePos pos = manager.WriteBlock(block, 1);
                if (const std::string& name = write_file_name; want(name)) {
                    const auto r = bench::Measure(counter, [&](uint64_t n) {
                        LOCK(cs_main);
                        for (uint64_t i = 0; i < n; ++i) pos = manager.WriteBlock(block, 1);
                    }, 1.0, 5, 50.0);
                    bench::PrintRow(name, r, block_size);
                }
                if (const std::string& name = raw_file_name; want(name)) {
                    const auto r = bench::Measure(counter, [&](uint64_t n) {
                        for (uint64_t i = 0; i < n; ++i) {
                            const std::vector<uint8_t> raw = manager.ReadRawBlock(pos);
                            bench::DoNotOptimize(&raw);
                        }
                    }, 1.0, 5, 50.0);
                    bench::PrintRow(name, r, block_size);
                }
                if (const std::string& name = read_file_name; want(name)) {
                    const uint256 hash = block.header.GetHash();
                    const auto r = bench::Measure(counter, [&](uint64_t n) {
                        for (uint64_t i = 0; i < n; ++i) {
                            const Block read = manager.ReadBlock(pos, hash);
                            bench::DoNotOptimize(&read);
                        }
                    }, 1.0, 5, 50.0);
                    bench::PrintRow(name, r, block_size);
                }
                std::filesystem::remove_all(dir);
            }
        }
    }
    for (const KeccakBackend& backend : KeccakAvailableBackends()) {
        const std::string tag = " [" + std::string{backend.name} + "]";

        if (const std::string name = "Keccak-f[1600] x1" + tag; want(name)) {
            alignas(64) uint64_t st[KECCAK_LANES] = {};
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) backend.x1(st);
                bench::DoNotOptimize(st);
            });
            bench::PrintRow(name, r);
        }
        if (const std::string name = "Keccak-f[1600] x4, per permutation" + tag; want(name)) {
            alignas(64) uint64_t st[4 * KECCAK_LANES] = {};
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) backend.x4(st);
                bench::DoNotOptimize(st);
            }, 4.0);
            bench::PrintRow(name, r);
        }
        if (const std::string name = "Keccak-f[1600] x8, per permutation" + tag; want(name)) {
            alignas(64) uint64_t st[8 * KECCAK_LANES] = {};
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) backend.x8(st);
                bench::DoNotOptimize(st);
            }, 8.0);
            bench::PrintRow(name, r);
        }

        KeccakSelectBackend(backend.name);
        if (const std::string name = "SHAKE256, 1 MiB message" + tag; want(name)) {
            const std::vector<uint8_t> msg(1 << 20, 0x5A);
            std::array<uint8_t, 32> out{};
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) Shake256(out, msg);
                bench::DoNotOptimize(out.data());
            }, 1.0, 5);
            bench::PrintRow(name, r, static_cast<double>(msg.size()));
        }
        // As many messages as a payment's wtxid hashes, one at a time and in a batch.
        const std::string one_name = "cSHAKE256, 256 x 8000 bytes, one at a time" + tag;
        const std::string batch_name = "cSHAKE256, 256 x 8000 bytes, CSHAKE256Batch" + tag;
        if (want(one_name) || want(batch_name)) {
            const CSHAKE256 prototype{"FLC/wtxid"};
            const std::vector<uint8_t> msgs(256 * 8000, 0x5A);
            std::vector<std::array<uint8_t, 32>> outs(256);
            std::vector<CSHAKE256Job> jobs;
            for (size_t i = 0; i < outs.size(); ++i) {
                jobs.push_back({&prototype, std::span{msgs}.subspan(i * 8000, 8000), outs[i]});
            }
            if (const std::string& name = one_name; want(name)) {
                const auto r = bench::Measure(counter, [&](uint64_t n) {
                    for (uint64_t i = 0; i < n; ++i) {
                        for (const CSHAKE256Job& job : jobs) CSHAKE256{prototype}.Write(job.message).Squeeze(job.out);
                    }
                    bench::DoNotOptimize(outs.data());
                }, 1.0, 5);
                bench::PrintRow(name, r, static_cast<double>(msgs.size()));
            }
            if (const std::string& name = batch_name; want(name)) {
                const auto r = bench::Measure(counter, [&](uint64_t n) {
                    for (uint64_t i = 0; i < n; ++i) CSHAKE256Batch(jobs);
                    bench::DoNotOptimize(outs.data());
                }, 1.0, 5);
                bench::PrintRow(name, r, static_cast<double>(msgs.size()));
            }
        }
        if (const std::string name = "SHA3-256, 32-byte message" + tag; want(name)) {
            std::array<uint8_t, 32> buf{};
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) buf = Sha3_256(buf);
                bench::DoNotOptimize(buf.data());
            });
            bench::PrintRow(name, r);
        }
        if (const std::string name = "PoW hash: cSHAKE256 midstate + 88-byte header" + tag; want(name)) {
            const CSHAKE256 pow_midstate{"FLC/pow"};
            std::array<uint8_t, 88> header{};
            std::array<uint8_t, 32> hash{};
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) {
                    header[80] = static_cast<uint8_t>(i); // nonce byte
                    CSHAKE256 h = pow_midstate;
                    h.Write(header).Squeeze(hash);
                }
                bench::DoNotOptimize(hash.data());
            });
            bench::PrintRow(name, r);
        }
        if (const std::string name = "HMAC-SHA3-512, new key, 64-byte message" + tag; want(name)) {
            std::array<uint8_t, 64> key{}, mac{};
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) {
                    key[0] = static_cast<uint8_t>(i);
                    HMAC_SHA3_512{key}.Write(mac).Finalize(mac);
                }
                bench::DoNotOptimize(mac.data());
            });
            bench::PrintRow(name, r);
        }
        if (const std::string name = "PBKDF2-HMAC-SHA3-512, per iteration" + tag; want(name)) {
            std::array<uint8_t, 32> password{};
            const std::array<uint8_t, 16> salt{};
            std::array<uint8_t, 64> out{};
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) {
                    password[0] = static_cast<uint8_t>(i);
                    Pbkdf2HmacSha3_512(password, salt, 4096, out);
                }
                bench::DoNotOptimize(out.data());
            }, 4096.0);
            bench::PrintRow(name, r);
        }
        if (const std::string name = "PBKDF2-HMAC-SHA3-512, 2^18 iterations" + tag; want(name)) {
            const std::string_view words{
                "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth "
                "useful legal winner thank year wave sausage worth title"};
            const std::string_view salt_text{"flowcoin-mnemonicpassphrase"};
            const std::vector<uint8_t> mnemonic(words.begin(), words.end());
            std::vector<uint8_t> salt(salt_text.begin(), salt_text.end());
            std::array<uint8_t, 64> seed{};
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) {
                    salt[26] = static_cast<uint8_t>(i);
                    Pbkdf2HmacSha3_512(mnemonic, salt, 262144, seed);
                }
                bench::DoNotOptimize(seed.data());
            }, 1.0, 5);
            bench::PrintRow(name, r);
        }
        // ML-KEM on each kernel back end (NTT, sampling, encoding) with this Keccak.
        for (const mlkem::detail::Backend& kernels : mlkem::detail::AvailableBackends()) {
            mlkem::detail::SelectBackend(kernels.name);
            const std::string kem_tag =
                " [" + std::string{backend.name} + ", kernels " + std::string{kernels.name} + "]";
            if (const std::string name = "ML-KEM-768 keygen" + kem_tag; want(name)) {
                std::array<uint8_t, mlkem::SEED_SIZE> seed = kem_seed;
                std::array<uint8_t, mlkem::ENCAPSULATION_KEY_SIZE> ek{};
                std::array<uint8_t, mlkem::DECAPSULATION_KEY_SIZE> dk{};
                const auto r = bench::Measure(counter, [&](uint64_t n) {
                    for (uint64_t i = 0; i < n; ++i) {
                        seed[0] = static_cast<uint8_t>(i);
                        mlkem::KeyGenFromSeed(seed, ek, dk);
                    }
                    bench::DoNotOptimize(dk.data());
                });
                bench::PrintRow(name, r);
            }
            if (const std::string name = "ML-KEM-768 encapsulate" + kem_tag; want(name)) {
                std::array<uint8_t, mlkem::ENCAPSULATION_SEED_SIZE> m{};
                std::array<uint8_t, mlkem::CIPHERTEXT_SIZE> ct{};
                std::array<uint8_t, mlkem::SHARED_SECRET_SIZE> ss{};
                bool ok = true;
                const auto r = bench::Measure(counter, [&](uint64_t n) {
                    for (uint64_t i = 0; i < n; ++i) {
                        m[0] = static_cast<uint8_t>(i);
                        ok &= mlkem::Encapsulate(kem_ek, m, ct, ss);
                    }
                    bench::DoNotOptimize(ss.data());
                });
                bench::PrintRow(name, r);
                if (!ok) std::printf("ERROR: ML-KEM encapsulation failed\n");
            }
            if (const std::string name = "ML-KEM-768 decapsulate" + kem_tag; want(name)) {
                std::array<uint8_t, mlkem::SHARED_SECRET_SIZE> ss{};
                bool ok = true;
                const auto r = bench::Measure(counter, [&](uint64_t n) {
                    for (uint64_t i = 0; i < n; ++i) ok &= mlkem::Decapsulate(kem_dk, kem_ct, ss);
                    bench::DoNotOptimize(ss.data());
                });
                bench::PrintRow(name, r);
                if (!ok || ss != kem_ss) std::printf("ERROR: ML-KEM decapsulation failed\n");
            }
        }
        mlkem::detail::SelectBackend(default_kernels);
        if (const std::string name = "SLH-DSA-SHAKE-128s keygen" + tag; want(name)) {
            std::array<uint8_t, slhdsa::SEED_SIZE> seeds = slh_seeds;
            std::array<uint8_t, slhdsa::SECRET_KEY_SIZE> sk{};
            std::array<uint8_t, slhdsa::PUBLIC_KEY_SIZE> pk{};
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) {
                    seeds[0] = static_cast<uint8_t>(i);
                    slhdsa::KeyGenFromSeeds(seeds, sk, pk);
                }
                bench::DoNotOptimize(pk.data());
            }, 1.0, 5);
            bench::PrintRow(name, r);
        }
        if (const std::string name = "SLH-DSA-SHAKE-128s sign, 32-byte message" + tag; want(name)) {
            std::array<uint8_t, slhdsa::SIGNATURE_SIZE> sig{};
            std::array<uint8_t, slhdsa::N> addrnd{};
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) {
                    addrnd[0] = static_cast<uint8_t>(i);
                    slhdsa::Sign(sig, slh_msg, {}, slh_sk, addrnd);
                }
                bench::DoNotOptimize(sig.data());
            }, 1.0, 3);
            bench::PrintRow(name, r);
        }
        if (const std::string name = "SLH-DSA-SHAKE-128s verify, 32-byte message" + tag; want(name)) {
            bool ok = true;
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) ok &= slhdsa::Verify(slh_sig, slh_msg, {}, slh_pk);
                bench::DoNotOptimize(&ok);
            });
            bench::PrintRow(name, r);
            if (!ok) std::printf("ERROR: SLH-DSA verification failed\n");
        }
    }
    KeccakSelectBackend(default_backend);

    // ChaCha20, Poly1305 and the AEAD on each of their back ends, at the
    // sizes of a small P2P message, a transaction, and block data. The AEAD
    // pairs the ChaCha20 and Poly1305 back ends of the same name.
    const std::string default_chacha20{ChaCha20ActiveBackend().name};
    const std::string default_poly1305{Poly1305ActiveBackend().name};
    const std::array<uint8_t, 32> aead_key{0x42};
    const ChaCha20Nonce aead_nonce = MakeChaCha20Nonce(1, 2);
    std::vector<uint8_t> text((size_t{1} << 20) + ChaCha20Poly1305::EXPANSION, 0x5a);
    for (const ChaCha20Backend& chacha20 : ChaCha20AvailableBackends()) {
        ChaCha20SelectBackend(chacha20.name);
        const std::string poly1305 =
            Poly1305SelectBackend(chacha20.name) ? std::string{chacha20.name} : default_poly1305;
        Poly1305SelectBackend(poly1305);
        for (const size_t len : {size_t{64}, size_t{256}, size_t{1024}, size_t{16384}, size_t{1} << 20}) {
            const std::span<uint8_t> data = std::span{text}.first(len);
            const std::string size =
                ", " + (len < 1024 ? std::to_string(len) + " B" : std::to_string(len / 1024) + " KiB");
            if (const std::string name = "ChaCha20" + size + " [" + std::string{chacha20.name} + "]"; want(name)) {
                ChaCha20 cipher{aead_key};
                const auto r = bench::Measure(counter, [&](uint64_t n) {
                    for (uint64_t i = 0; i < n; ++i) {
                        cipher.Seek(aead_nonce, 0);
                        cipher.Crypt(data, data);
                    }
                    bench::DoNotOptimize(data.data());
                });
                bench::PrintRow(name, r, static_cast<double>(len));
            }
            if (const std::string name = "Poly1305" + size + " [" + poly1305 + "]"; want(name)) {
                std::array<uint8_t, POLY1305_TAG_SIZE> tag{};
                const auto r = bench::Measure(counter, [&](uint64_t n) {
                    for (uint64_t i = 0; i < n; ++i) Poly1305{aead_key}.Update(data).Finalize(tag);
                    bench::DoNotOptimize(tag.data());
                });
                bench::PrintRow(name, r, static_cast<double>(len));
            }
            const std::string aead_tag = " [" + std::string{chacha20.name} + ", " + poly1305 + "]";
            const std::span<uint8_t> sealed = std::span{text}.first(len + ChaCha20Poly1305::EXPANSION);
            if (const std::string name = "ChaCha20-Poly1305 encrypt" + size + aead_tag; want(name)) {
                ChaCha20Poly1305 aead{aead_key};
                const auto r = bench::Measure(counter, [&](uint64_t n) {
                    for (uint64_t i = 0; i < n; ++i) aead.Encrypt(data, {}, aead_nonce, sealed);
                    bench::DoNotOptimize(sealed.data());
                });
                bench::PrintRow(name, r, static_cast<double>(len));
            }
            if (const std::string name = "ChaCha20-Poly1305 decrypt" + size + aead_tag; want(name)) {
                ChaCha20Poly1305 aead{aead_key};
                std::vector<uint8_t> plain(len);
                aead.Encrypt(plain, {}, aead_nonce, sealed);
                bool ok = true;
                const auto r = bench::Measure(counter, [&](uint64_t n) {
                    for (uint64_t i = 0; i < n; ++i) ok &= aead.Decrypt(sealed, {}, aead_nonce, plain);
                    bench::DoNotOptimize(plain.data());
                });
                bench::PrintRow(name, r, static_cast<double>(len));
                if (!ok) std::printf("ERROR: ChaCha20-Poly1305 decryption failed\n");
            }
        }
    }
    ChaCha20SelectBackend(default_chacha20);
    Poly1305SelectBackend(default_poly1305);
    return 0;
}
