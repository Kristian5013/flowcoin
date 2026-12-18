// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <primitives/block.h>

#include <crypto/sha3.h>
#include <hash.h>
#include <streams.h>

namespace flow {

uint256 BlockHeader::GetHash() const
{
    static const crypto::CSHAKE256 hasher{"FLC/pow"};
    HashWriter writer{hasher};
    writer << *this;
    return writer.GetHash();
}

void Block::Unserialize(SpanReader& s)
{
    s >> header;
    UnserializeTransactions(s, transactions);
}

} // namespace flow
