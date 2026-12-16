// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// The addresses of the chains (doc/SPEC.md, section 3.10), the bech32m
// encoding of a witness program under the human-readable part of its chain.

#include <script/address.h>

#include <bech32.h>

#include <cassert>
#include <span>
#include <vector>

namespace flow {

std::string_view AddressErrorString(AddressError error)
{
    switch (error) {
    case AddressError::OK: return "";
    case AddressError::HRP: return "invalid-hrp";
    case AddressError::VERSION: return "witness-version-out-of-range";
    case AddressError::PROGRAM: return "invalid-program";
    case AddressError::MALFORMED: return "malformed-address";
    }
    assert(false);
    return "";
}

std::string EncodeAddress(std::string_view hrp, const Program& program)
{
    // The default Program holds no bytes; every other one is within the range
    // its constructor asserts, and an address of too few bytes would not
    // decode.
    assert(program.size() >= Program::MIN_LENGTH);
    // A version above the address range has no address; the format grows it
    // by raising MAX_ADDRESS_VERSION, which needs no fork.
    if (program.version() > MAX_ADDRESS_VERSION) return {};
    std::vector<uint8_t> data;
    data.reserve(1 + (program.size() * 8 + 4) / 5);
    data.push_back(program.version());
    const auto program_bits = bech32::ConvertBits(program.bytes(), 8, 5, true);
    assert(program_bits.has_value());
    data.insert(data.end(), program_bits->begin(), program_bits->end());
    return bech32::Encode(bech32::Encoding::BECH32M, hrp, data);
}

AddressError DecodeAddress(std::string_view hrp, std::string_view address, Program& out)
{
    std::string decoded_hrp;
    std::vector<uint8_t> data;
    bech32::Encoding encoding;
    if (bech32::Decode(address, decoded_hrp, data, encoding) != bech32::DecodeError::OK) {
        return AddressError::MALFORMED;
    }
    // FlowCoin has no Bech32 legacy, so a Bech32 checksum is not one of its
    // addresses even though the string is a valid Bech32 one.
    if (encoding != bech32::Encoding::BECH32M) return AddressError::MALFORMED;
    if (decoded_hrp != hrp) return AddressError::HRP;
    if (data.empty()) return AddressError::PROGRAM;
    if (data.front() > MAX_ADDRESS_VERSION) return AddressError::VERSION;

    const auto program = bech32::ConvertBits(std::span{data}.subspan(1), 5, 8, false);
    if (!program.has_value() || program->size() < Program::MIN_LENGTH || program->size() > Program::MAX_LENGTH) {
        return AddressError::PROGRAM;
    }
    out = Program{data.front(), *program};
    return AddressError::OK;
}

} // namespace flow
