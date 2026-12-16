// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Bech32 and Bech32m (doc/SPEC.md, section 3.10), after Bitcoin Core's
// bech32.h: the checksummed base-32 string format of the addresses. The
// checksum is a BCH code over GF(32); it detects up to 4 errors within a
// window of 89 characters and up to 3 within 1023 (BIP 173, BIP 350).

#ifndef FLOWCOIN_BECH32_H
#define FLOWCOIN_BECH32_H

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace flow::bech32 {

/** Which checksum a string carries: Bech32 (BIP 173, xored constant 1) or
 *  Bech32m (BIP 350, xored constant 0x2bc830a3). A string is valid as one and
 *  never as both. FlowCoin has no Bech32 legacy: every address is Bech32m. */
enum class Encoding { INVALID, BECH32, BECH32M };

/** Why a Decode failed, or OK when it did not. */
enum class DecodeError {
    OK,            ///< the string decoded
    TOO_LONG,      ///< more than MAX_LENGTH characters
    MIXED_CASE,    ///< upper and lower case mixed in one string
    NO_SEPARATOR,  ///< no separator character '1'
    EMPTY_HRP,     ///< the separator is the first character, so the HRP is empty
    BAD_HRP,       ///< the human-readable part is longer than 83 or has a character outside [33-126]
    BAD_CHARACTER, ///< a data character outside the bech32 charset
    BAD_CHECKSUM,  ///< the checksum does not match, or is shorter than 6 characters
};

/** The longest string the codec accepts. BIP 173 limits a string to 90
 *  characters, which covers Bitcoin's witness programs of at most 40 bytes.
 *  FlowCoin keeps its whole 2 to 64 byte program range addressable, so the
 *  limit is the longest address of any of its human-readable parts: 4 (HRP)
 *  + 1 (separator) + 1 (version) + 103 (a 64-byte program) + 6 (checksum)
 *  = 115. BIP 352 already encodes silent payments up to 1023 characters with
 *  the same checksum. The limit is an encoding choice, not a consensus rule:
 *  it can change without a fork. */
inline constexpr size_t MAX_LENGTH{115};

/** A name for each DecodeError, for the tests and the debug log. */
std::string_view DecodeErrorString(DecodeError error);

/** Encode: the human-readable part and the data as 5-bit values, with the
 *  checksum of the encoding appended. Returns the empty string when the HRP
 *  is empty, longer than 83, or has a character outside [33-126], or when the
 *  result would be longer than MAX_LENGTH. Every data value must be at most
 *  31. */
std::string Encode(Encoding encoding, std::string_view hrp, std::span<const uint8_t> data);

/** Decode: split a string at its last '1', check the case, the characters and
 *  the checksum, and return the human-readable part and the data as 5-bit
 *  values without the checksum. On success the encoding is set to BECH32 or
 *  BECH32M by which constant the checksum matches. */
DecodeError Decode(std::string_view str, std::string& hrp, std::vector<uint8_t>& data, Encoding& encoding);

/** Regroup bits from `from_bits`-wide values to `to_bits`-wide ones, the
 *  convertbits of BIP 173. Pads the last group with zero bits when `pad` is
 *  set; without padding it returns nothing when the data does not end on a
 *  group boundary whose leftover bits are all zero. An input value wider than
 *  `from_bits` also returns nothing. */
std::optional<std::vector<uint8_t>> ConvertBits(std::span<const uint8_t> data, int from_bits, int to_bits, bool pad);

} // namespace flow::bech32

#endif // FLOWCOIN_BECH32_H
