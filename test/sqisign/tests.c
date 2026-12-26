// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// SQIsign is the library of its authors, in the directory SQIsign, and it
// has tests of its own: the build runs its known answers, which make the
// keys and the signatures of the submission to NIST again (sqisign_known
// in test/CMakeLists.txt). Here it is called as the code of FlowCoin calls
// it, through its header and linked into this program, and has to answer.

#include "base/cpu.h"
#include "test/check.h"
#include "test/suites.h"

#include <string.h>

#include "SQIsign/include/sig.h"

// The bytes of a public key, a secret key and a signature for these
// parameters, as the library has them (SQIsign/src/nistapi/p664_17/api.h).
enum : size_t { PUBLIC = 169, SECRET = 549, SIGNATURE = 406, MESSAGE = 33 };

// The first record of the known answers of the library, for the parameters
// NIST-V (SQIsign/KAT/PQCsignKAT_549_SQIsign_p664_17.rsp): a public key, a
// message, and the signature of the message, which the record holds in
// front of it. In hex.
static const char known_key[] =
    "549bb0a2966d55e5941b657e68f19f568e410cc9eb7a3d404b0c14a9fb232c53258d19e6b62d609dab05"
    "62115954074551bce47a2d155d73362805100db9f0c09b98390ca19e65068a0a162efa919b3ac0076907"
    "5a4f55f8c80cb15b8111727cc0c522bb3fba1f8fefe573060623999270501c9f10bda692de97e4578deb"
    "50f7da513e3214112f47e6d198dd4274c4468934df5de2774b1c98a8fe1d1c030b8797568b209965b110"
    "08";
static const char known_message[] =
    "d81c4d8d734fcbfbeade3d3f8a039faa2a2c9957e835ad55b22e75bf57bb556ac8";
static const char known_signature[] =
    "8c18127b477ffd59bea23a07a4d02a4d6c9086111d98f1c5dc50f3e4bdcec99e58203f23ba2285361588"
    "43171e10b7be4f822ef0fdcd2690f30b75906c798921fa2fda66c958279a3dc11e21bbf5e46885710b06"
    "621f6e89e7df3b12ec4b01d61f91e84b30398f48fd6aeae35c66d5b866c58d74a635298d84d82736c523"
    "90375d5eb3b9e474015a5a68af3a941e7b2c2ba475d7a9c779cf7f726f4b8d13972b28e093d4ff568310"
    "f537975ebc41683b45b1213ba8f75619507422077aba77d2ba8535f91dec6e94619ab005855923a7ed98"
    "a193354499831ad90141fa3e2307401a680e49198aa71ddb22a7a9b105b3f74dfebdab6231df2b3df40d"
    "e17da57c08b9290c9f766c029c81b7680e026a60b558ebda84b289c4068031aaf840c1de3ea212177ed3"
    "09c8f719d2383230f14654cd64d1f0ec0ebaef2c13afed1c02460205c212a2849877f8cf34134b7f9562"
    "0b5b3137ce3afe8f71e6d965c8cedd7d0a38510f098d07a6a8eeec98ca65862eee6c4902eda308a9a18d"
    "b4d16e0869ad9c8648eb79e64952f77d07161092696e49d214710225";

// Whether this processor runs the library. In a build for x86-64 its
// numbers are computed by instructions of BMI2 and ADX, and FlowCoin runs
// on no processor without them.
static bool runs(void)
{
#if defined(CPU_X86_64)
    const unsigned in_use = cpu_features();

    cpu_limit(~0u);
    const bool both = (cpu_features() & CPU_ADX) != 0;
    cpu_limit(in_use);
    return both;
#else
    return true;
#endif
}

// A known signature verifies, and not with one bit of the message, of the
// key or of the signature changed. The functions of the library return
// zero for yes.
static void test_known(void)
{
    uint8_t key[PUBLIC];
    uint8_t message[MESSAGE];
    uint8_t signature[SIGNATURE];

    CHECK(unhex(key, sizeof key, known_key) == sizeof key);
    CHECK(unhex(message, sizeof message, known_message) == sizeof message);
    CHECK(unhex(signature, sizeof signature, known_signature) == sizeof signature);
    CHECK(sqisign_verify(signature, SIGNATURE, message, MESSAGE, key) == 0);
    message[0] ^= 1;
    CHECK(sqisign_verify(signature, SIGNATURE, message, MESSAGE, key) != 0);
    message[0] ^= 1;
    key[0] ^= 1;
    CHECK(sqisign_verify(signature, SIGNATURE, message, MESSAGE, key) != 0);
    key[0] ^= 1;
    signature[0] ^= 1;
    CHECK(sqisign_verify(signature, SIGNATURE, message, MESSAGE, key) != 0);
    signature[0] ^= 1;
    CHECK(sqisign_verify(signature, SIGNATURE - 1, message, MESSAGE, key) != 0);
    CHECK(sqisign_verify(signature, SIGNATURE, message, MESSAGE, key) == 0);
}

// A key pair that is made here signs, and the signature verifies under
// its key and under no other.
static void test_signs(void)
{
    static const uint8_t message[] = "a transaction of FlowCoin";
    uint8_t key[PUBLIC];
    uint8_t secret[SECRET];
    uint8_t other[PUBLIC];
    uint8_t signature[SIGNATURE];
    unsigned long long len = 0;

    CHECK(sqisign_keypair(key, secret) == 0);
    CHECK(sqisign_sign_signature(signature, &len, message, sizeof message, secret) == 0);
    CHECK(len == SIGNATURE);
    CHECK(sqisign_verify(signature, len, message, sizeof message, key) == 0);
    CHECK(sqisign_verify(signature, len, message, sizeof message - 1, key) != 0);
    CHECK(unhex(other, sizeof other, known_key) == sizeof other);
    CHECK(sqisign_verify(signature, len, message, sizeof message, other) != 0);
}

void test_sqisign(void)
{
    if (!runs()) {
        return;
    }
    test_known();
    test_signs();
}
