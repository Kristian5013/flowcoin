// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// test_ledger — emission identities + the ledger: varint, tx serialization
// roundtrips, ids (txid/wtxid/sighash), merkle root, header/block roundtrips,
// and the PoW target / bits / retarget math.

#include "main.h"

#include <cstdio>
#include <cstring>
#include <vector>

#include "base58.h"
#include "keccak.h"
#include "script.h"

static int failures = 0;

static void check(bool ok, const char* what)
{
    if (!ok) {
        std::printf("FAIL: %s\n", what);
        failures++;
    }
}

int main()
{
    // Frozen emission identities.
    check(COIN == 100000000, "COIN = 8 decimals");
    check(MAX_MONEY == 21000000 * COIN, "MAX_MONEY = 21M FLC");
    check(2 * HALVING_INTERVAL * INITIAL_REWARD == MAX_MONEY,
          "emission identity: first epoch x2 = supply");

    // Subsidy schedule.
    check(subsidy(0) == INITIAL_REWARD, "subsidy(0) = 50 FLC");
    check(subsidy(HALVING_INTERVAL - 1) == INITIAL_REWARD, "subsidy before halving");
    check(subsidy(HALVING_INTERVAL) == INITIAL_REWARD / 2, "halving at 210,000");
    check(subsidy(2 * HALVING_INTERVAL) == INITIAL_REWARD / 4, "halving at 420,000");
    check(subsidy(33 * HALVING_INTERVAL) == 0, "subsidy reaches zero");

    // Total emission over all epochs: 20,999,999.9769 FLC — the same
    // constant the subsidy schedule converges to on the 50/210k/8dp grid.
    int64_t total = 0;
    for (uint64_t e = 0; e <= 40; e++)
        total += subsidy(e * (uint64_t)HALVING_INTERVAL) * HALVING_INTERVAL;
    check(total == 2099999997690000LL, "total emission = 2099999997690000");

    // Monotone non-increasing across epochs.
    int64_t prev = subsidy(0);
    bool mono = true;
    for (uint64_t e = 1; e <= 40; e++) {
        int64_t s = subsidy(e * (uint64_t)HALVING_INTERVAL);
        if (s > prev)
            mono = false;
        prev = s;
    }
    check(mono, "subsidy monotone");

    /* ---- varint (CompactSize) ---- */
    {
        const uint64_t vals[] = {0, 1, 0xFC, 0xFD, 0xFFFF, 0x10000,
                                 0xFFFFFFFFULL, 0x100000000ULL,
                                 0xFFFFFFFFFFFFFFFFULL};
        for (uint64_t v : vals) {
            std::vector<uint8_t> buf;
            varint_write(buf, v);
            check(buf.size() == varint_len(v), "varint_len matches write");
            const uint8_t* p = buf.data();
            check(varint_read(p, buf.data() + buf.size()) == v, "varint roundtrip");
        }
    }

    /* ---- a representative transaction ---- */
    Tx tx;
    tx.version = 1;
    tx.locktime = 0;
    {
        TxIn in;
        for (int i = 0; i < 32; i++) in.prev.txid.b[i] = uint8_t(i + 1);
        in.prev.vout = 7;
        in.scriptSig.assign(7856, 0xAB); // a witness blob (round-trips in full)
        tx.vin.push_back(in);
        Uint256 pk1, pk2;
        for (int i = 0; i < 32; i++) pk1.b[i] = uint8_t(i);
        for (int i = 0; i < 32; i++) pk2.b[i] = uint8_t(0x10 + i);
        TxOut o1;
        o1.amount = 50 * COIN;
        o1.scriptPubKey = ScriptP2PK(pk1);
        tx.vout.push_back(o1);
        TxOut o2;
        o2.amount = COIN / 2;
        o2.scriptPubKey = ScriptP2PK(pk2);
        tx.vout.push_back(o2);
    }

    /* ---- tx serialization roundtrips ---- */
    {
        const std::vector<uint8_t> full = tx_serialize(tx, true);
        Tx rt;
        Reader r(full);
        tx_deserialize(rt, r, true);
        check(rt.version == tx.version && rt.locktime == tx.locktime,
              "tx full rt: version/locktime");
        check(rt.vin.size() == tx.vin.size() && rt.vout.size() == tx.vout.size(),
              "tx full rt: counts");
        check(rt.vin[0].prev.vout == tx.vin[0].prev.vout &&
                  std::memcmp(rt.vin[0].prev.txid.b, tx.vin[0].prev.txid.b, 32) == 0,
              "tx full rt: outpoint");
        check(rt.vin[0].scriptSig == tx.vin[0].scriptSig, "tx full rt: witness");
        check(rt.vout[0].amount == tx.vout[0].amount &&
                  rt.vout[0].scriptPubKey == tx.vout[0].scriptPubKey,
              "tx full rt: out0");
        check(rt.vout[1].amount == tx.vout[1].amount, "tx full rt: out1");

        const std::vector<uint8_t> idp = tx_serialize(tx, false);
        Tx rt2;
        Reader r2(idp);
        tx_deserialize(rt2, r2, false);
        check(rt2.vin.size() == 1 && rt2.vin[0].scriptSig.empty(), "tx id-part: no witness");
        check(rt2.vout.size() == 2 && rt2.vout[0].amount == tx.vout[0].amount,
              "tx id-part: vout intact");
    }

    /* ---- ids: txid / wtxid / sighash ---- */
    {
        const std::vector<uint8_t> idp = tx_serialize(tx, false);
        const std::vector<uint8_t> full = tx_serialize(tx, true);
        const Uint256 id = txid(tx);
        const Uint256 wid = wtxid(tx);

        Uint256 expect;
        shake256(expect.b, 32, idp.data(), idp.size());
        check(id == expect, "txid = SHAKE256(id-part)");
        Uint256 wexpect;
        shake256(wexpect.b, 32, full.data(), full.size());
        check(wid == wexpect, "wtxid = SHAKE256(full)");
        check(id != wid, "txid != wtxid (witness present)");

        Writer w;
        w.bytes(idp.data(), idp.size());
        w.u32le(0);
        w.u32le(0);
        Uint256 shexpect;
        shake256(shexpect.b, 32, w.buf.data(), w.buf.size());
        check(sighash(tx, 0, 0) == shexpect, "sighash = SHAKE256(id-part||idx||htype)");
        check(sighash(tx, 0, 0) != sighash(tx, 1, 0), "sighash varies with idx");
        check(sighash(tx, 0, 0) != sighash(tx, 0, 1), "sighash varies with htype");
    }

    /* ---- merkle root ---- */
    {
        check(merkle_root({}).is_zero(), "merkle: empty = zero");
        Uint256 a, b, c;
        for (int i = 0; i < 32; i++) {
            a.b[i] = uint8_t(i);
            b.b[i] = uint8_t(0x40 + i);
            c.b[i] = uint8_t(0x80 + i);
        }
        check(merkle_root({a}) == a, "merkle: single = leaf");
        uint8_t ab64[64];
        std::memcpy(ab64, a.b, 32);
        std::memcpy(ab64 + 32, b.b, 32);
        Uint256 ab;
        shake256(ab.b, 32, ab64, 64);
        check(merkle_root({a, b}) == ab, "merkle: pair = SHAKE256(a||b)");
        // 3 leaves: level1 = [hash(a||b), hash(c||c)] (odd c duplicated),
        // root = hash(level1[0] || level1[1]).
        uint8_t cc64[64];
        std::memcpy(cc64, c.b, 32);
        std::memcpy(cc64 + 32, c.b, 32);
        Uint256 cc;
        shake256(cc.b, 32, cc64, 64);
        uint8_t root64[64];
        std::memcpy(root64, ab.b, 32);
        std::memcpy(root64 + 32, cc.b, 32);
        Uint256 abc;
        shake256(abc.b, 32, root64, 64);
        check(merkle_root({a, b, c}) == abc, "merkle: odd node duplicated");
    }

    /* ---- header + block roundtrips ---- */
    {
        BlockHeader h;
        h.version = 1;
        h.time = 1700000000u;
        h.bits = 0x1B7FFFFFu;
        h.nonce = 42;
        for (int i = 0; i < 32; i++) {
            h.prev.b[i] = uint8_t(i);
            h.merkle.b[i] = uint8_t(0x50 + i);
        }
        const std::vector<uint8_t> hs = header_serialize(h);
        check(hs.size() == 80, "header = 80 B");
        BlockHeader h2;
        Reader r(hs);
        header_deserialize(h2, r);
        check(h2.version == h.version && h2.time == h.time && h2.bits == h.bits &&
                  h2.nonce == h.nonce && h2.prev == h.prev && h2.merkle == h.merkle,
              "header roundtrip");
        Uint256 bh;
        shake256(bh.b, 32, hs.data(), hs.size());
        check(block_hash(h) == bh, "block_hash = SHAKE256(header)");

        Block blk;
        blk.header = h;
        blk.txs.push_back(tx);
        const std::vector<uint8_t> bs = block_serialize(blk);
        Block blk2;
        Reader r2(bs);
        block_deserialize(blk2, r2);
        check(blk2.header.bits == h.bits && blk2.txs.size() == 1, "block roundtrip");
        check(wtxid(blk2.txs[0]) == wtxid(tx), "block rt: wtxid preserved");
    }

    /* ---- target / bits / pow ---- */
    {
        const Uint256 t = target_from_bits(0x1B7FFFFFu); // canonical mantissa
        check(bits_from_target(t) == 0x1B7FFFFFu, "bits roundtrip (0x1B7FFFFF)");
        const Uint256 t2 = target_from_bits(0x1E7FFFFFu);
        check(bits_from_target(t2) == 0x1E7FFFFFu, "bits roundtrip (0x1E7FFFFF)");
        const Uint256 tbig = target_from_bits(0x1C7FFFFFu); // larger target
        check(t < tbig, "target monotone in exponent");
        check(pow_ok(t, 0x1B7FFFFFu), "pow_ok: hash == target passes");
        check(!pow_ok(tbig, 0x1B7FFFFFu), "pow_ok: above target fails");
        check(pow_ok(t, 0x1C7FFFFFu), "pow_ok: under larger target passes");
    }

    /* ---- retarget ---- */
    {
        const Uint256 tgt = target_from_bits(0x1B7FFFFFu);
        const uint64_t want = uint64_t(RETARGET_INTERVAL - 1) * TARGET_SPACING;
        check(retarget(tgt, want) == tgt, "retarget: identity at span=want");
        check(retarget(tgt, want * 4) == tgt.mul_small(4), "retarget: 4x at span=4*want");
        check(retarget(tgt, 1) == tgt.div_small(4), "retarget: clamp low → want/4");
        check(retarget(tgt, want * 8) == tgt.mul_small(4), "retarget: clamp high → 4*want");
    }

    /* ---- base58 / address ---- */
    {
        const uint8_t data[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        const std::string enc = base58_encode(data, 8);
        std::vector<uint8_t> dec;
        check(base58_decode(enc, dec) &&
                  dec == std::vector<uint8_t>(data, data + 8),
              "base58 roundtrip");
        const uint8_t z[4] = {0, 0, 1, 2};
        const std::string ez = base58_encode(z, 4);
        check(ez.size() >= 2 && ez[0] == '1' && ez[1] == '1', "base58 leading zeros → '1'");
        std::vector<uint8_t> dz;
        check(base58_decode(ez, dz) && dz == std::vector<uint8_t>(z, z + 4),
              "base58 zero roundtrip");
        uint8_t pk[32];
        for (int i = 0; i < 32; i++) pk[i] = uint8_t(i * 7 + 3);
        const std::string addr = address_from_pk(pk);
        check(addr.size() >= 44 && addr.size() <= 50, "address length 44..50");
        std::vector<uint8_t> pk2;
        check(base58check_decode(addr, pk2) && pk2.size() == 32 &&
                  std::memcmp(pk2.data(), pk, 32) == 0,
              "address roundtrip");
        std::string bad = addr;
        bad[0] = (bad[0] == '1' ? '2' : '1');
        std::vector<uint8_t> pk3;
        check(!base58check_decode(bad, pk3), "base58check bad ck rejected");
    }

    /* ---- genesis ---- */
    uint8_t gsk[SLHDSA_SK_SIZE], gpk[SLHDSA_PK_SIZE];
    Tx gcb;
    BlockHeader gh;
    {
        genesis_keygen(gsk, gpk);
        gcb = genesis_coinbase(gpk);
        check(gcb.vin.size() == 1 && gcb.vin[0].prev.is_null() &&
                  gcb.vin[0].scriptSig.empty(),
              "genesis coinbase: null outpoint + empty witness");
        Uint256 gpk_u;
        std::memcpy(gpk_u.b, gpk, 32);
        check(gcb.vout.size() == 1 && gcb.vout[0].amount == INITIAL_REWARD &&
                  gcb.vout[0].scriptPubKey == ScriptP2PK(gpk_u),
              "genesis coinbase: subsidy(0) P2PK output");
        check(genesis_header(gh, gcb, GENESIS_TIME, 0x1F00FFFFu, 1u << 20),
              "genesis header solved");
        check(pow_ok(block_hash(gh), gh.bits), "genesis pow");
        check(gh.merkle == merkle_root({txid(gcb)}), "genesis merkle");
        std::vector<uint8_t> gsig(SLHDSA_SIG_SIZE);
        genesis_sig(gsig.data(), gsk, txid(gcb));
        check(slhdsa_verify(gpk, txid(gcb).b, 32, gsig.data()),
              "genesis authorship sig");
    }

    /* ---- validate ---- */
    {
        // A regular tx spending the genesis coinbase output.
        Tx tx;
        tx.version = 1;
        tx.locktime = 0;
        TxIn in;
        in.prev.txid = txid(gcb);
        in.prev.vout = 0;
        tx.vin.push_back(in);
        TxOut out;
        out.amount = INITIAL_REWARD;
        Uint256 gpk_u;
        std::memcpy(gpk_u.b, gpk, 32);
        out.scriptPubKey = ScriptP2PK(gpk_u);
        tx.vout.push_back(out);
        const Uint256 sh = sighash(tx, 0, 0);
        std::vector<uint8_t> sig(SLHDSA_SIG_SIZE);
        slhdsa_sign(sig.data(), gsk, sh.b, 32, nullptr);
        CScript scriptSig;
        PushScript(scriptSig, sig.data(), sig.size());
        tx.vin[0].scriptSig = scriptSig;

        Block blk;
        blk.header.version = 1;
        blk.header.prev = Uint256();
        blk.header.time = GENESIS_TIME;
        blk.header.bits = 0x1F00FFFFu;
        blk.header.merkle = merkle_root({txid(gcb), txid(tx)});
        const Uint256 target = target_from_bits(blk.header.bits);
        bool solved = false;
        for (uint64_t n = 0; n < (1ull << 20); n++) {
            blk.header.nonce = uint32_t(n);
            if (block_hash(blk.header) <= target) { solved = true; break; }
        }
        check(solved, "test block solved");
        blk.txs.push_back(gcb);
        blk.txs.push_back(tx);

        auto cb = +[](const OutPoint& op, TxOut& o, void* ctx) -> bool {
            auto* set = static_cast<std::vector<std::pair<OutPoint, TxOut>>*>(ctx);
            for (const auto& kv : *set)
                if (kv.first.txid.equal(op.txid) && kv.first.vout == op.vout) {
                    o = kv.second;
                    return true;
                }
            return false;
        };
        std::vector<std::pair<OutPoint, TxOut>> utxo;
        utxo.push_back({OutPoint{txid(gcb), 0}, gcb.vout[0]});
        check(validate_block(blk, cb, &utxo), "validate_block ok");

        // tamper: corrupt the signature (txid unchanged — witness excluded)
        blk.txs[1].vin[0].scriptSig.back() ^= 0xFF;
        check(!validate_block(blk, cb, &utxo), "validate: bad sig rejected");
        blk.txs[1].vin[0].scriptSig.back() ^= 0xFF;
    }

    if (failures == 0)
        std::printf("test_ledger: ok\n");
    return failures != 0;
}