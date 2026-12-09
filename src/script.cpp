// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// script.cpp — the script interpreter + standard-script builders.

#include "script.h"

#include "keccak.h"
#include "slh-dsa-shake-128s/slhdsa.h"

#include <cstring>

std::vector<uint8_t> Hash160(const uint8_t* data, size_t len)
{
    std::vector<uint8_t> h(20);
    shake256(h.data(), 20, data, len);
    return h;
}

void PushScript(CScript& out, const uint8_t* data, size_t len)
{
    if (len <= 0x4b) {
        out.push_back(uint8_t(len));
    } else if (len <= 0xff) {
        out.push_back(OP_PUSHDATA1);
        out.push_back(uint8_t(len));
    } else if (len <= 0xffff) {
        out.push_back(OP_PUSHDATA2);
        out.push_back(uint8_t(len & 0xff));
        out.push_back(uint8_t((len >> 8) & 0xff));
    } else {
        out.push_back(OP_PUSHDATA4);
        for (int i = 0; i < 4; i++)
            out.push_back(uint8_t((len >> (8 * i)) & 0xff));
    }
    out.insert(out.end(), data, data + len);
}

/* ---- standard-script builders ---- */

CScript ScriptP2PK(const Uint256& pk)
{
    CScript s;
    PushScript(s, pk.b, 32);
    s.push_back(OP_CHECKSIG);
    return s;
}

CScript ScriptP2PKH(const std::vector<uint8_t>& pk_hash)
{
    CScript s;
    s.push_back(OP_DUP);
    s.push_back(OP_HASH160);
    PushScript(s, pk_hash.data(), pk_hash.size());
    s.push_back(OP_EQUALVERIFY);
    s.push_back(OP_CHECKSIG);
    return s;
}

CScript ScriptP2SH(const std::vector<uint8_t>& script_hash)
{
    CScript s;
    s.push_back(OP_HASH160);
    PushScript(s, script_hash.data(), script_hash.size());
    s.push_back(OP_EQUAL);
    return s;
}

CScript ScriptP2MS(int m, const std::vector<Uint256>& pubs)
{
    CScript s;
    const uint8_t mb = uint8_t(m);
    PushScript(s, &mb, 1);                                  // <M>
    for (const Uint256& pk : pubs) PushScript(s, pk.b, 32); // <pub1>..<pubN>
    const uint8_t nb = uint8_t(pubs.size());
    PushScript(s, &nb, 1);                                  // <N>
    s.push_back(OP_CHECKMULTISIG);
    return s;
}

namespace {

// Read the data push at s[i] into out; advance i past it. False when truncated
// or s[i] is not a push opcode.
bool read_push(const CScript& s, size_t& i, std::vector<uint8_t>& out)
{
    const uint8_t op = s[i++];
    size_t n;
    if (op <= 0x4b) {
        n = op;
    } else if (op == OP_PUSHDATA1) {
        if (i >= s.size()) return false;
        n = s[i++];
    } else if (op == OP_PUSHDATA2) {
        if (i + 1 >= s.size()) return false;
        n = size_t(s[i]) | (size_t(s[i + 1]) << 8);
        i += 2;
    } else if (op == OP_PUSHDATA4) {
        if (i + 3 >= s.size()) return false;
        n = size_t(s[i]) | (size_t(s[i + 1]) << 8) |
            (size_t(s[i + 2]) << 16) | (size_t(s[i + 3]) << 24);
        i += 4;
    } else {
        return false;
    }
    if (i + n > s.size()) return false;
    out.assign(s.begin() + i, s.begin() + i + n);
    i += n;
    return true;
}

// One script phase (pushes + ops) over the stack. False on a bad script or a
// failed EQUALVERIFY / unknown op.
bool RunPhase(const CScript& s, std::vector<std::vector<uint8_t>>& stack,
              const Tx& tx, uint32_t idx)
{
    size_t i = 0;
    while (i < s.size()) {
        const uint8_t op = s[i];
        const size_t save = i;
        std::vector<uint8_t> data;
        if (read_push(s, i, data)) { stack.push_back(std::move(data)); continue; }
        i = save + 1;   // an opcode: consume it
        switch (op) {
        case OP_DUP:
            if (stack.empty()) return false;
            stack.push_back(stack.back());
            break;
        case OP_HASH160:
            if (stack.empty()) return false;
            stack.back() = Hash160(stack.back().data(), stack.back().size());
            break;
        case OP_EQUAL: {
            if (stack.size() < 2) return false;
            const std::vector<uint8_t> a = stack.back(); stack.pop_back();
            const std::vector<uint8_t> b = stack.back(); stack.pop_back();
            stack.push_back(a == b ? std::vector<uint8_t>{1}
                                   : std::vector<uint8_t>{});
            break;
        }
        case OP_EQUALVERIFY: {
            if (stack.size() < 2) return false;
            const std::vector<uint8_t> a = stack.back(); stack.pop_back();
            const std::vector<uint8_t> b = stack.back(); stack.pop_back();
            if (a != b) return false;
            break;
        }
        case OP_CHECKSIG: {
            if (stack.size() < 2) return false;
            const std::vector<uint8_t> pk = stack.back(); stack.pop_back();
            const std::vector<uint8_t> sig = stack.back(); stack.pop_back();
            const Uint256 sh = sighash(tx, idx, 0);
            const bool v = pk.size() == 32 && sig.size() == size_t(SLHDSA_SIG_SIZE) &&
                           slhdsa_verify(pk.data(), sh.b, 32, sig.data());
            stack.push_back(v ? std::vector<uint8_t>{1} : std::vector<uint8_t>{});
            break;
        }
        case OP_CHECKMULTISIG: {
            // <M> <pub1>..<pubN> <N> OP_CHECKMULTISIG, with the M sigs already
            // pushed by the scriptSig. Pop N, the N pubkeys, M, the M sigs;
            // each sig must verify against a distinct pubkey at or after the
            // previous match (bitcoin's in-order matching). No dummy pop —
            // FlowCoin does not carry bitcoin's off-by-one quirk.
            const Uint256 sh = sighash(tx, idx, 0);
            if (stack.empty() || stack.back().size() != 1) return false;
            const int N = stack.back()[0];
            stack.pop_back();
            if (N < 0 || int(stack.size()) < N) return false;
            std::vector<std::vector<uint8_t>> pubs;
            pubs.resize(size_t(N));
            for (int i = N - 1; i >= 0; i--) { pubs[size_t(i)] = stack.back(); stack.pop_back(); }
            if (stack.empty() || stack.back().size() != 1) return false;
            const int M = stack.back()[0];
            stack.pop_back();
            if (M < 0 || M > N || int(stack.size()) < M) return false;
            std::vector<std::vector<uint8_t>> sigs;
            sigs.resize(size_t(M));
            for (int i = M - 1; i >= 0; i--) { sigs[size_t(i)] = stack.back(); stack.pop_back(); }
            int pk_idx = 0;
            bool all = true;
            for (int s = 0; s < M; s++) {
                bool matched = false;
                while (pk_idx < N) {
                    const std::vector<uint8_t>& pk = pubs[size_t(pk_idx++)];
                    if (pk.size() == 32 && sigs[size_t(s)].size() == size_t(SLHDSA_SIG_SIZE) &&
                        slhdsa_verify(pk.data(), sh.b, 32, sigs[size_t(s)].data())) {
                        matched = true;
                        break;
                    }
                }
                if (!matched) { all = false; break; }
            }
            stack.push_back(all ? std::vector<uint8_t>{1} : std::vector<uint8_t>{});
            break;
        }
        default:
            return false;
        }
    }
    return true;
}

// True when pub is exactly the P2SH template: OP_HASH160 <push> OP_EQUAL.
bool IsP2SH(const CScript& pub)
{
    if (pub.size() < 3 || pub.back() != OP_EQUAL || pub[0] != OP_HASH160)
        return false;
    size_t i = 1;
    std::vector<uint8_t> data;
    if (!read_push(pub, i, data)) return false;
    return i == pub.size() - 1;
}

// The data pushes in a script, in order (opcodes skipped).
std::vector<std::vector<uint8_t>> pushes_of(const CScript& s)
{
    std::vector<std::vector<uint8_t>> out;
    size_t i = 0;
    while (i < s.size()) {
        const size_t save = i;
        std::vector<uint8_t> data;
        if (read_push(s, i, data)) out.push_back(std::move(data));
        else i = save + 1;
    }
    return out;
}

} // namespace

bool EvalScript(const CScript& sig, const CScript& pub, const Tx& tx, uint32_t idx,
                std::vector<std::vector<uint8_t>>& stack)
{
    stack.clear();
    if (!RunPhase(sig, stack, tx, idx)) return false;
    if (!RunPhase(pub, stack, tx, idx)) return false;
    bool result = !stack.empty() && !stack.back().empty();
    if (!result) return false;

    // P2SH: the redeem script (the last element scriptSig pushed) must also
    // validate. Its scriptSig = the outer scriptSig's other elements.
    if (IsP2SH(pub)) {
        const auto pushes = pushes_of(sig);
        if (pushes.empty()) return false;
        const CScript redeem = pushes.back();
        CScript inner_sig;
        for (size_t k = 0; k + 1 < pushes.size(); k++)
            PushScript(inner_sig, pushes[k]);
        std::vector<std::vector<uint8_t>> sub;
        if (!EvalScript(inner_sig, redeem, tx, idx, sub)) return false;
        result = !sub.empty() && !sub.back().empty();
    }
    return result;
}