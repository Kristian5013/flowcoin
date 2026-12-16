// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// The addresses of the chains (doc/SPEC.md, section 3.10): the bech32m
// encoding of a witness program under the human-readable part of its chain.
// An address is an encoding, not a consensus rule; the meaning of a program
// (a v0 public key of 32 bytes, a v1 script hash) is the consensus rules'.

#ifndef FLOWCOIN_SCRIPT_ADDRESS_H
#define FLOWCOIN_SCRIPT_ADDRESS_H

#include <primitives/transaction.h>

#include <cstdint>
#include <string>
#include <string_view>

namespace flow {

/** The human-readable part of the addresses of each chain (section 3.2). */
inline constexpr std::string_view MAINNET_HRP{"flc"};
inline constexpr std::string_view TESTNET_HRP{"tflc"};
inline constexpr std::string_view REGTEST_HRP{"rflc"};

/** The highest witness version an address encodes. The version is a single
 *  5-bit value, so the format holds up to 31; BIP 350 assigns 0 to 16 and
 *  FlowCoin does the same. Versions 17 to 255 are valid programs with no
 *  address; giving one of them an address needs no fork, only this bound. */
inline constexpr uint8_t MAX_ADDRESS_VERSION{16};

/** Why an address did not decode, or OK when it did. */
enum class AddressError {
    OK,         ///< the address decoded into its program
    HRP,        ///< the address decodes but not under the expected human-readable part
    VERSION,    ///< the witness version is above MAX_ADDRESS_VERSION
    PROGRAM,    ///< the program is not 2 to 64 bytes, or its padding is not zero
    MALFORMED,  ///< the string is not a Bech32m address of any program
};

/** A name for each AddressError, for the tests and the debug log. */
std::string_view AddressErrorString(AddressError error);

/** Encode a program as an address under the given human-readable part: the
 *  version as one 5-bit value and the program regrouped from 8 to 5 bits,
 *  with the Bech32m checksum. Returns the empty string for a version above
 *  MAX_ADDRESS_VERSION, which has no address. */
std::string EncodeAddress(std::string_view hrp, const Program& program);

/** Decode an address that must carry the given human-readable part into its
 *  program. Every version up to MAX_ADDRESS_VERSION and every 2 to 64 byte
 *  program decodes; whether the program is a valid v0 key or v1 script hash
 *  is decided by the witness rules, not here. */
AddressError DecodeAddress(std::string_view hrp, std::string_view address, Program& out);

} // namespace flow

#endif // FLOWCOIN_SCRIPT_ADDRESS_H
