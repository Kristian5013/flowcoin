// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// The bech32 and bech32m codec (doc/SPEC.md, section 3.10). The checksum is
// the polymod of the expanded human-readable part, the data and the checksum
// over the BCH generator of BIP 173; Bech32m differs from Bech32 only in the
// constant it xors into the checksum (BIP 350).

#include <bech32.h>

#include <array>
#include <cassert>

namespace flow::bech32 {
namespace {

/** The bech32 charset: alphanumeric without '1', 'b', 'i' and 'o', in the
 *  order of the 5-bit values the characters stand for (BIP 173). */
constexpr std::array<char, 32> CHARSET{'q', 'p', 'z', 'r', 'y', '9', 'x', '8', 'g', 'f', '2', 't', 'v',
                                       'd', 'w', '0', 's', '3', 'j', 'n', '5', '4', 'k', 'h', 'c', 'e',
                                       '6', 'm', 'u', 'a', '7', 'l'};

/** A character to its 5-bit value, or -1, in both cases. Built from the
 *  charset so the two tables can never disagree. */
struct CharsetRev
{
    int8_t table[128]{};
    constexpr CharsetRev()
    {
        for (int8_t& value : table) value = -1;
        for (size_t i = 0; i < CHARSET.size(); ++i) {
            const char lower = CHARSET[i];
            table[static_cast<unsigned char>(lower)] = static_cast<int8_t>(i);
            const char upper = lower >= 'a' && lower <= 'z' ? static_cast<char>(lower - ('a' - 'A')) : lower;
            table[static_cast<unsigned char>(upper)] = static_cast<int8_t>(i);
        }
    }
};
constexpr CharsetRev CHARSET_REV{};

/** The generator of the BCH code and the constant each encoding xors into the
 *  checksum (BIP 173, BIP 350). */
constexpr std::array<uint32_t, 5> GENERATOR{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
constexpr uint32_t BECH32_CONST{1};
constexpr uint32_t BECH32M_CONST{0x2bc830a3};

uint32_t EncodingConstant(Encoding encoding)
{
    assert(encoding == Encoding::BECH32 || encoding == Encoding::BECH32M);
    return encoding == Encoding::BECH32M ? BECH32M_CONST : BECH32_CONST;
}

/** The polymod of the expanded human-readable part and the data: the BCH
 *  remainder that makes a string with a valid checksum end at the constant.
 *  The expansion is the high 5 bits of each HRP character, a zero, then the
 *  low 5 bits of each (BIP 173). */
uint32_t Polymod(std::string_view hrp, std::span<const uint8_t> data)
{
    uint32_t chk{1};
    const auto step = [&chk](uint8_t value) {
        const uint32_t top = chk >> 25;
        chk = ((chk & 0x1ffffffu) << 5) ^ value;
        for (int i = 0; i < 5; ++i) chk ^= ((top >> i) & 1u) != 0 ? GENERATOR[static_cast<size_t>(i)] : 0u;
    };
    for (const char c : hrp) step(static_cast<uint8_t>(static_cast<unsigned char>(c) >> 5));
    step(0);
    for (const char c : hrp) step(static_cast<uint8_t>(static_cast<unsigned char>(c) & 31));
    for (const uint8_t value : data) step(value);
    return chk;
}

/** The six checksum values of a human-readable part and data. */
std::array<uint8_t, 6> CreateChecksum(std::string_view hrp, std::span<const uint8_t> data, Encoding encoding)
{
    std::vector<uint8_t> values;
    values.reserve(data.size() + 6);
    values.insert(values.end(), data.begin(), data.end());
    values.insert(values.end(), 6, 0);
    const uint32_t chk = Polymod(hrp, values) ^ EncodingConstant(encoding);
    std::array<uint8_t, 6> checksum{};
    for (int i = 0; i < 6; ++i) checksum[static_cast<size_t>(i)] = static_cast<uint8_t>((chk >> 5 * (5 - i)) & 31);
    return checksum;
}

} // namespace

std::string_view DecodeErrorString(DecodeError error)
{
    switch (error) {
    case DecodeError::OK: return "";
    case DecodeError::TOO_LONG: return "too-long";
    case DecodeError::MIXED_CASE: return "mixed-case";
    case DecodeError::NO_SEPARATOR: return "no-separator";
    case DecodeError::EMPTY_HRP: return "empty-hrp";
    case DecodeError::BAD_HRP: return "bad-hrp";
    case DecodeError::BAD_CHARACTER: return "bad-character";
    case DecodeError::BAD_CHECKSUM: return "bad-checksum";
    }
    assert(false);
    return "";
}

std::string Encode(Encoding encoding, std::string_view hrp, std::span<const uint8_t> data)
{
    assert(encoding == Encoding::BECH32 || encoding == Encoding::BECH32M);
    if (hrp.empty() || hrp.size() > 83) return {};
    for (const char c : hrp) {
        const unsigned char value = static_cast<unsigned char>(c);
        if (value < 33 || value > 126) return {};
        // The data part is written lower case, so an upper-case character in
        // the HRP would make a mixed-case string that Decode rejects.
        assert(c < 'A' || c > 'Z');
    }
    if (hrp.size() + 1 + data.size() + 6 > MAX_LENGTH) return {};
    std::string result;
    result.reserve(hrp.size() + 1 + data.size() + 6);
    result.append(hrp);
    result.push_back('1');
    for (const uint8_t value : data) {
        assert(value <= 31);
        result.push_back(CHARSET[value]);
    }
    const auto checksum = CreateChecksum(hrp, data, encoding);
    for (const uint8_t value : checksum) result.push_back(CHARSET[value]);
    return result;
}

DecodeError Decode(std::string_view str, std::string& hrp, std::vector<uint8_t>& data, Encoding& encoding)
{
    hrp.clear();
    data.clear();
    encoding = Encoding::INVALID;
    if (str.size() > MAX_LENGTH) return DecodeError::TOO_LONG;

    // A string is one case throughout; the encoder writes lower case.
    bool has_lower = false, has_upper = false;
    for (const char c : str) {
        if (c >= 'a' && c <= 'z') has_lower = true;
        else if (c >= 'A' && c <= 'Z') has_upper = true;
    }
    if (has_lower && has_upper) return DecodeError::MIXED_CASE;

    // The BIP 173 reference lowercases the string once the case is uniform,
    // so an upper-case address, as a QR code holds one, decodes to the address
    // of its lower-case form and the checksum is verified against the lower
    // case. The encoder writes lower case, so FlowCoin's addresses round-trip.
    std::string lowered;
    lowered.reserve(str.size());
    for (const char c : str) lowered.push_back(c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c);

    // The separator is the last '1', so an HRP may itself contain '1'. The
    // charset has no '1', so the data part never does.
    const size_t separator = lowered.rfind('1');
    if (separator == std::string_view::npos) return DecodeError::NO_SEPARATOR;
    if (separator == 0) return DecodeError::EMPTY_HRP;

    hrp = lowered.substr(0, separator);
    if (hrp.size() > 83) return DecodeError::BAD_HRP;
    for (const char c : hrp) {
        const unsigned char value = static_cast<unsigned char>(c);
        if (value < 33 || value > 126) return DecodeError::BAD_HRP;
    }

    // The data part owns its bytes: lowered.substr returns a temporary, and a
    // string_view into it would dangle the moment the declaration ends.
    const std::string data_part = lowered.substr(separator + 1);
    std::vector<uint8_t> values;
    values.reserve(data_part.size());
    for (const char c : data_part) {
        const unsigned char value = static_cast<unsigned char>(c);
        const int8_t decoded = value < 128 ? CHARSET_REV.table[value] : -1;
        if (decoded < 0) return DecodeError::BAD_CHARACTER;
        values.push_back(static_cast<uint8_t>(decoded));
    }
    if (values.size() < 6) return DecodeError::BAD_CHECKSUM;

    // The checksum of the whole data part, the payload and the six checksum
    // values together, is the constant of whichever encoding it matches.
    const uint32_t polymod = Polymod(hrp, values);
    if (polymod == BECH32_CONST) encoding = Encoding::BECH32;
    else if (polymod == BECH32M_CONST) encoding = Encoding::BECH32M;
    else return DecodeError::BAD_CHECKSUM;

    data.assign(values.begin(), values.end() - 6);
    return DecodeError::OK;
}

std::optional<std::vector<uint8_t>> ConvertBits(std::span<const uint8_t> data, int from_bits, int to_bits, bool pad)
{
    assert(from_bits >= 1 && from_bits <= 8 && to_bits >= 1 && to_bits <= 8);
    const uint32_t max_value = (1u << to_bits) - 1u;
    const uint32_t max_acc = (1u << (from_bits + to_bits - 1)) - 1u;
    std::vector<uint8_t> result;
    uint32_t acc = 0;
    int bits = 0;
    for (const uint8_t value : data) {
        if (value >> from_bits != 0) return std::nullopt;
        acc = ((acc << from_bits) | value) & max_acc;
        bits += from_bits;
        while (bits >= to_bits) {
            bits -= to_bits;
            result.push_back(static_cast<uint8_t>((acc >> bits) & max_value));
        }
    }
    if (pad) {
        if (bits > 0) result.push_back(static_cast<uint8_t>((acc << (to_bits - bits)) & max_value));
    } else if (bits >= from_bits || ((acc << (to_bits - bits)) & max_value) != 0) {
        return std::nullopt;
    }
    return result;
}

} // namespace flow::bech32
