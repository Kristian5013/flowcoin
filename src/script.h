// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// script.h — the script layer (role script.h, Bitcoin 0.1.0): CScript (the
// script bytes), the OP codes, a stack-based interpreter (EvalScript), and the
// standard-script builders (P2PK / P2PKH / P2SH). FlowCoin's OP_CHECKSIG is
// SLH-DSA verify over sighash; OP_HASH160 is SHAKE256 truncated to 20 bytes
// (no RIPEMD160 in the stack — SHAKE256 is the house hash). Scoped OP set:
// the standard scripts, not bitcoin's full ~80 ops.
#ifndef FLOWCOIN_SCRIPT_H
#define FLOWCOIN_SCRIPT_H

#include <cstdint>
#include <vector>

#include "main.h"   // Tx / sighash / Uint256

// A script: opaque bytes (data pushes + opcodes).
using CScript = std::vector<uint8_t>;

// OP codes (bitcoin's values, so scripts read like bitcoin's). The scoped set.
enum ScriptOp : uint8_t {
    OP_DUP         = 0x76,
    OP_EQUAL       = 0x87,
    OP_EQUALVERIFY = 0x88,
    OP_HASH160     = 0xa9,
    OP_CHECKSIG    = 0xac,
    OP_CHECKMULTISIG = 0xae,
    OP_PUSHDATA1   = 0x4c,   // a 1-byte length prefix, then the data
    OP_PUSHDATA2   = 0x4d,   // a 2-byte (LE) length prefix, then the data
    OP_PUSHDATA4   = 0x4e,   // a 4-byte (LE) length prefix, then the data
    // 0x01..0x4b = push the next N bytes directly.
};

// Run scriptSig then scriptPubKey as a stack machine over tx/idx (the sighash
// source for OP_CHECKSIG). A P2SH scriptPubKey also runs its redeem script (the
// last element scriptSig pushed). Returns true when the final stack top is
// non-empty (true). `stack` receives the final stack.
bool EvalScript(const CScript& scriptSig, const CScript& scriptPubKey,
                const Tx& tx, uint32_t idx,
                std::vector<std::vector<uint8_t>>& stack);

// Append a data push (minimal encoding: direct <=0x4b, else PUSHDATA1/2/4).
void PushScript(CScript& out, const uint8_t* data, size_t len);
inline void PushScript(CScript& out, const std::vector<uint8_t>& data)
{ PushScript(out, data.data(), data.size()); }

// FlowCoin's hash160: SHAKE256 truncated to 20 bytes (the P2PKH/P2SH hash).
std::vector<uint8_t> Hash160(const uint8_t* data, size_t len);

// Standard-script builders.
CScript ScriptP2PK(const Uint256& pk);                       // <pk> OP_CHECKSIG
CScript ScriptP2PKH(const std::vector<uint8_t>& pk_hash);    // OP_DUP OP_HASH160 <h> OP_EQUALVERIFY OP_CHECKSIG
CScript ScriptP2SH(const std::vector<uint8_t>& script_hash); // OP_HASH160 <h> OP_EQUAL
CScript ScriptP2MS(int m, const std::vector<Uint256>& pubs);  // <M> <pub1>..<pubN> <N> OP_CHECKMULTISIG

#endif // FLOWCOIN_SCRIPT_H