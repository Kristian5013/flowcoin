#!/usr/bin/env python3
# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""Writes mlkem_vectors.h, the known answers of the ML-KEM tests.

The answers come from two sources that share nothing with the code under
test. The first is NIST: cases of the ACVP test vectors for ML-KEM-1024,
copied here with the answers NIST gives. The second is the transcription of
FIPS 203 below, which follows the pseudocode of the standard line by line
and takes SHA-3 and SHAKE from Python's hashlib. It computes the answers of
the cases NIST has none for, and it is checked against every NIST case
before it is used.

An encapsulation key and a ciphertext are 1568 bytes and a decapsulation
key is 3168, so where one of them is an answer, a case holds its SHAKE256
in its place.

The accumulated test runs the transcription 10000 times, on every
processor at once. That takes a few minutes of processor time.

Usage: mlkem_vectors.py > mlkem_vectors.h
"""

from hashlib import sha3_256, sha3_512, shake_128, shake_256
from multiprocessing import Pool

# ML-KEM-1024 (FIPS 203, table 2).
N = 256
Q = 3329
K = 4
ETA1 = 2
ETA2 = 2
DU = 11
DV = 5

EK_BYTES = 384 * K + 32
DK_BYTES = 768 * K + 96
CT_BYTES = 32 * (DU * K + DV)


def bit_rev7(r):
    """BitRev7 of section 2.3."""
    return sum((r >> i & 1) << (6 - i) for i in range(7))


# Appendix A: the powers of the root of unity 17 that the transform and the
# multiplication use.
ZETA = [pow(17, bit_rev7(i), Q) for i in range(128)]
GAMMA = [pow(17, 2 * bit_rev7(i) + 1, Q) for i in range(128)]


def prf(eta, s, b):
    """Equation 4.3."""
    assert len(s) == 32
    return shake_256(s + bytes([b])).digest(64 * eta)


def h(s):
    """Equation 4.4."""
    return sha3_256(s).digest()


def j(s):
    """Equation 4.4."""
    return shake_256(s).digest(32)


def g(c):
    """Equation 4.5."""
    digest = sha3_512(c).digest()
    return digest[:32], digest[32:]


class Xof:
    """The wrapper of SHAKE128 in section 4.1."""

    def __init__(self):
        self.ctx = shake_128()
        self.squeezed = 0

    def absorb(self, data):
        self.ctx.update(data)

    def squeeze(self, length):
        self.squeezed += length
        return self.ctx.digest(self.squeezed)[-length:]


def bits_to_bytes(b):
    """Algorithm 3."""
    out = [0] * (len(b) // 8)
    for i in range(len(b)):
        out[i // 8] = out[i // 8] + b[i] * 2 ** (i % 8)
    return bytes(out)


def bytes_to_bits(data):
    """Algorithm 4."""
    c = list(data)
    b = [0] * (8 * len(c))
    for i in range(len(c)):
        for jj in range(8):
            b[8 * i + jj] = c[i] % 2
            c[i] = c[i] // 2
    return b


def round_half_up(numerator, denominator):
    """The rounding of section 2.3, of a fraction of non-negative integers."""
    return (2 * numerator + denominator) // (2 * denominator)


def compress(d, x):
    """Equation 4.7."""
    return round_half_up(2 ** d * x, Q) % 2 ** d


def decompress(d, y):
    """Equation 4.8."""
    return round_half_up(Q * y, 2 ** d)


def byte_encode(d, f):
    """Algorithm 5."""
    b = [0] * (256 * d)
    for i in range(256):
        a = f[i]
        for jj in range(d):
            b[i * d + jj] = a % 2
            a = (a - b[i * d + jj]) // 2
    return bits_to_bytes(b)


def byte_decode(d, data):
    """Algorithm 6."""
    m = 2 ** d if d < 12 else Q
    b = bytes_to_bits(data)
    f = [0] * 256
    for i in range(256):
        f[i] = sum(b[i * d + jj] * 2 ** jj for jj in range(d)) % m
    return f


def sample_ntt(data):
    """Algorithm 7."""
    assert len(data) == 34
    ctx = Xof()
    ctx.absorb(data)
    a = [0] * 256
    jj = 0
    while jj < 256:
        c = ctx.squeeze(3)
        d1 = c[0] + 256 * (c[1] % 16)
        d2 = c[1] // 16 + 16 * c[2]
        if d1 < Q:
            a[jj] = d1
            jj = jj + 1
        if d2 < Q and jj < 256:
            a[jj] = d2
            jj = jj + 1
    return a


def sample_poly_cbd(eta, data):
    """Algorithm 8."""
    assert len(data) == 64 * eta
    b = bytes_to_bits(data)
    f = [0] * 256
    for i in range(256):
        x = sum(b[2 * i * eta + jj] for jj in range(eta))
        y = sum(b[2 * i * eta + eta + jj] for jj in range(eta))
        f[i] = (x - y) % Q
    return f


def ntt(f):
    """Algorithm 9."""
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = ZETA[i]
            i = i + 1
            for jj in range(start, start + length):
                t = zeta * f[jj + length] % Q
                f[jj + length] = (f[jj] - t) % Q
                f[jj] = (f[jj] + t) % Q
        length = length // 2
    return f


def ntt_inverse(f):
    """Algorithm 10."""
    f = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = ZETA[i]
            i = i - 1
            for jj in range(start, start + length):
                t = f[jj]
                f[jj] = (t + f[jj + length]) % Q
                f[jj + length] = zeta * (f[jj + length] - t) % Q
        length = 2 * length
    return [x * 3303 % Q for x in f]


def base_case_multiply(a0, a1, b0, b1, gamma):
    """Algorithm 12."""
    c0 = (a0 * b0 + a1 * b1 * gamma) % Q
    c1 = (a0 * b1 + a1 * b0) % Q
    return c0, c1


def multiply_ntts(f, gg):
    """Algorithm 11."""
    out = [0] * 256
    for i in range(128):
        out[2 * i], out[2 * i + 1] = base_case_multiply(
            f[2 * i], f[2 * i + 1], gg[2 * i], gg[2 * i + 1], GAMMA[i])
    return out


def add(f, gg):
    """The sum of two arrays of integers modulo q (section 2.4.5)."""
    return [(x + y) % Q for x, y in zip(f, gg)]


def subtract(f, gg):
    return [(x - y) % Q for x, y in zip(f, gg)]


def dot(u, v):
    """The product of two vectors of arrays (section 2.4.7)."""
    total = [0] * 256
    for f, gg in zip(u, v):
        total = add(total, multiply_ntts(f, gg))
    return total


def k_pke_keygen(d):
    """Algorithm 13."""
    rho, sigma = g(d + bytes([K]))
    n = 0
    a = [[None] * K for _ in range(K)]
    for i in range(K):
        for jj in range(K):
            a[i][jj] = sample_ntt(rho + bytes([jj, i]))
    s = [None] * K
    for i in range(K):
        s[i] = sample_poly_cbd(ETA1, prf(ETA1, sigma, n))
        n = n + 1
    e = [None] * K
    for i in range(K):
        e[i] = sample_poly_cbd(ETA1, prf(ETA1, sigma, n))
        n = n + 1
    s_hat = [ntt(f) for f in s]
    e_hat = [ntt(f) for f in e]
    t_hat = [add(dot(a[i], s_hat), e_hat[i]) for i in range(K)]
    ek = b"".join(byte_encode(12, f) for f in t_hat) + rho
    dk = b"".join(byte_encode(12, f) for f in s_hat)
    return ek, dk


def k_pke_encrypt(ek, m, r):
    """Algorithm 14."""
    n = 0
    t_hat = [byte_decode(12, ek[384 * i:384 * (i + 1)]) for i in range(K)]
    rho = ek[384 * K:384 * K + 32]
    a = [[None] * K for _ in range(K)]
    for i in range(K):
        for jj in range(K):
            a[i][jj] = sample_ntt(rho + bytes([jj, i]))
    y = [None] * K
    for i in range(K):
        y[i] = sample_poly_cbd(ETA1, prf(ETA1, r, n))
        n = n + 1
    e1 = [None] * K
    for i in range(K):
        e1[i] = sample_poly_cbd(ETA2, prf(ETA2, r, n))
        n = n + 1
    e2 = sample_poly_cbd(ETA2, prf(ETA2, r, n))
    y_hat = [ntt(f) for f in y]
    # The transpose of the matrix times the vector.
    u = [add(ntt_inverse(dot([a[jj][i] for jj in range(K)], y_hat)), e1[i]) for i in range(K)]
    mu = [decompress(1, x) for x in byte_decode(1, m)]
    v = add(add(ntt_inverse(dot(t_hat, y_hat)), e2), mu)
    c1 = b"".join(byte_encode(DU, [compress(DU, x) for x in f]) for f in u)
    c2 = byte_encode(DV, [compress(DV, x) for x in v])
    return c1 + c2


def k_pke_decrypt(dk, c):
    """Algorithm 15."""
    c1 = c[0:32 * DU * K]
    c2 = c[32 * DU * K:32 * (DU * K + DV)]
    u = [[decompress(DU, x) for x in byte_decode(DU, c1[32 * DU * i:32 * DU * (i + 1)])]
         for i in range(K)]
    v = [decompress(DV, x) for x in byte_decode(DV, c2)]
    s_hat = [byte_decode(12, dk[384 * i:384 * (i + 1)]) for i in range(K)]
    w = subtract(v, ntt_inverse(dot(s_hat, [ntt(f) for f in u])))
    return byte_encode(1, [compress(1, x) for x in w])


def keygen_internal(d, z):
    """Algorithm 16."""
    ek_pke, dk_pke = k_pke_keygen(d)
    ek = ek_pke
    dk = dk_pke + ek + h(ek) + z
    return ek, dk


def encaps_internal(ek, m):
    """Algorithm 17."""
    key, r = g(m + h(ek))
    c = k_pke_encrypt(ek, m, r)
    return key, c


def decaps_internal(dk, c):
    """Algorithm 18."""
    dk_pke = dk[0:384 * K]
    ek_pke = dk[384 * K:768 * K + 32]
    hh = dk[768 * K + 32:768 * K + 64]
    z = dk[768 * K + 64:768 * K + 96]
    m = k_pke_decrypt(dk_pke, c)
    key, r = g(m + hh)
    key_bar = j(z + c)
    c_prime = k_pke_encrypt(ek_pke, m, r)
    if c != c_prime:
        key = key_bar
    return key


def encapsulation_key_check(ek):
    """Section 7.2."""
    if len(ek) != 384 * K + 32:
        return False
    test = b"".join(byte_encode(12, byte_decode(12, ek[384 * i:384 * (i + 1)])) for i in range(K))
    return test == ek[0:384 * K]


# The cases of NIST come from github.com/usnistgov/ACVP-Server, directory
# gen-val/json-files, files ML-KEM-keyGen-FIPS203/internalProjection.json
# and ML-KEM-encapDecap-FIPS203/internalProjection.json. They are of the
# test groups of ML-KEM-1024: every case of key generation, the first two
# of encapsulation, and the first of decapsulation with a ciphertext that
# NIST has changed. tcId is the number of the case in its file.

# tcId, d, z, SHAKE256 of ek, SHAKE256 of dk.
NIST_KEYGEN = (
    (51,
     "7c8871d318c2c067887104c7e51c86d10f91ce1ebbfdc1c05584468e878d1114",
     "ef0634e59c78932b723a17fd4053a08b61ceaa9abef3b2b16e0d4babee33a2a0",
     "fe1d9cb39637170b79aaba03c5950ec3a00a594bc631c708b274f7386ccd7cc9"
     "bbd096aa3592eae6231bedd269cfd7557f491e1d60226cc11f13c8c74e00a203",
     "85d5b5fb96a47f60e7250582a2ce178440e28223e9365e70ac0846e06e72f522"
     "9193a49dd753a82669361451aea98e53796c89a33878153b663753ec99d64636"),
    (52,
     "cd659c44257ffb2ed8a6e6b6870913318190cdce705cb1ed4de7ca4464a566bd",
     "c00782a62ba4cccdc05a9e1ee8e17e5f9bffd9cb6d798d500cc8e9f14dbb8877",
     "e7f05ee456c12a9834135cba4f9130b1f03cc1cf99299faa87fb61f455aea45d"
     "f0c75a1f93038212b0b51ff4bbf3e890d0b02d364a778f189fea3655ff7db645",
     "42e80461373513d996f76234a5c63387f88db04858f9ffee537cbcf23224e0d3"
     "2490400acbbe5268cee41016e689e83dd4c22afa93fdb1056dd9c12be11528f0"),
    (53,
     "ed7c6ac984fd503268ae7bca690c37ce70ecccd39c17fcc472c8befec797b0fe",
     "e92de587b66abbc532b2b7d03b4e69b3ba9e304c68a270d20321343fc383e420",
     "6495a3f9f5edf7538638fa030f27b8c86c5049edba96ac1a54b7ecd7ff043d0f"
     "1215b8672bd9c15ed8e0cf833880a5a1c82a8b5dbc57af06d9304a91efc72417",
     "5da71114dd24bb8080c6fb0a4d9dd6fa7a52edda95854e0e3f51f0295a47bb8b"
     "e48a15a2f1d2516b35566467bdea10c9fe14a0f46df157b87755088b34e06493"),
    (54,
     "d09815d0e6b69bd9755c1bf0ffae12d65dbc60c8fd41f5c52ca6e6bf210bc201",
     "6d262d08c0b5c856b8395f09a98b50d395b2a783b3e5c0fda1d686ae0d5312d4",
     "34e3a93684eae002d6a41781e8ccd3e206b1487ca29e3f16dc822506f5ee1132"
     "0ec9b3aa1b5782eeb0e610792cc2a3af630e4741b14a48594cc410406503f9ef",
     "b657bfcb7cc4d97f5cfef70e3a685be7138e03e85fa4c1b988ee9e04cfff39c9"
     "b4ba0b824a7585480c40813d849b92496f8e2d29a38e2b3a679c469af5c2d2e5"),
    (55,
     "b746de354037ba3ab5fc7f36abfcfced616cab97d9e9c327eec6f5a61d555d6e",
     "799d9325b3b7ce3d3fcb292d90aa5dea5803b781f7b8d94a6b91ed0f75f906df",
     "0593311e410fba197d5efb970b8bdeab570f7db4d9abaee0eb1d163725d3a124"
     "b9510e1efae0147076fff80e30249bd1c370df440d8d6b7d6864386a86e656d8",
     "671b05095283dbf7d84fc2d1450d16968de9d061279bedaea355ba9590d90396"
     "3c1959773316e8c76c703a5cba88ec13babc16b73e63e7532bc6f8c7727b37d7"),
    (56,
     "a3e3040b6648f50633aa38c6622b4bc937184bf726c3b66225b41d5a7fe19dcb",
     "46b2a7845c32a8d2097730a3c5371c55f3f2a57ff769c34b68613e0e1bff7d63",
     "723bbebaa9b1122247d49a629126d544e2d3bf60e974950e48a344d13e84a978"
     "c763bb55e860bcc5d0a6c436d3debd30a45e6d5312283ec1470c5885d163a91d",
     "10c2d40db57a12981c4c271e35472cf770ee040808f7295904e7b11e64f57ff0"
     "60264167e8c622feaf119d3d21118bc395e0ebfcb72c1e72d29226c9daa27102"),
    (57,
     "eabcb248065acbfa7451a22b77dbbfab9c5748379255c13b45c0fcae5063715c",
     "af5cbf3024489566e67c267ff6ea580bf6ef3c1d13e35eaaecd6909cc0b1779a",
     "653396c9ab506fe86b6361b24ed26847871a822dd098f37b92fa361d7e1bb9f3"
     "09a23c3de123a8da3bbac04dab5e8261fd8bd1f6996d02160dc3dfaa827aa3ba",
     "0cee27f12b4158b26da6d21947bff6140465824150c28de08f4b7288ed3b3f21"
     "79ec679c47be3f30e43b510ff62c304d5f76d1004ec85d4205473bfcc96a663d"),
    (58,
     "1036c502c1c39afb4a201c19dfdea612487592177a15074a08ff4822589d317d",
     "49b985bdece3a060ee43f19729c5566191a7f2406a68bb96f4b1e56124883e3b",
     "4f925fe4372c499f46d20bb772f0cca52f313d901700fca386903ae5d7106d8d"
     "2aa39e145369db65fad392964337ed61b6af9a58d27af252ff8353416515571a",
     "8095a6e3eaf0657720fb6e4f35055d69725ed72791642cf21d14f182db06e498"
     "1381e21c8d4a4993b4f4b4fb3e7b480ab7fe9db77a531def301e83f542072244"),
    (59,
     "9f686310e11dcfef64385e84ec12c037676726f75507d0a8eea45a28dfa7c04e",
     "55198faf2577003ae0edd40ed38c0e7fe9541c45dbc2212e178988e157afdc38",
     "41d4d30699e9f383fb3ef31c8e6683802ac57f31164242e3365d96a727f57a6a"
     "0689339169dd266aa8c79aab5a35f141ff6c05e8026ceba596dc6187fee02ce4",
     "5a76d31ad363b3200c4c4d17684a058d9f17cdbf8b208b12147f670a1a08c3f5"
     "507870b16603b6b60fcdbef9190e844f834b27792bd7165730809667b2f267e3"),
    (60,
     "5d340f40699be6997e132b82cfb505f11cc8db03eec8177af8d750621a5a2a80",
     "59a944c0ad952f01831fc3d950e7facef85f15a0d377dba1f4bcd6999c6ab942",
     "37483217c24cb143ad944fd04b3b448ece9f344caf4d637ccfba9add6002f25d"
     "6c3f01398e8dc4cfdf8300eabd1d66a105385bdd59b794e96ba5084eb522bc03",
     "c647de63a7e1b19d4ce4c989aba19b1261f925293a888508ee1fcd9153aaf752"
     "7e23858268333ce97907fe27ee96ffe542e9b19ca54a2eb09d319beb17ac4671"),
    (61,
     "ea50f8cf6390de2414f61f300e07984ede69fcf9f0cf5e195e7736b85a497f21",
     "683ecfeb236a1411342e1e07bbe8eac03e18d8741fb6b6ba3b1b3977a2135233",
     "06b332c05c3f327117f810ed06687be036f426b33e5e70d279d88cf3b9fb7697"
     "5919df87ad96ab373da8fcd4c9a7616e2eca1f4e007290bb62d28860ab34d3fc",
     "f09839f54b2852a6cec5537f717801a5dd06c5570822d0edef6282e712ae1c24"
     "7168e5c675844e94b800c9541ae5d56786426ea1dc7dd3f613f2c9e5da736614"),
    (62,
     "67fc5faea3fcee5a226ec55cdd92b589dd079e1212488f4b0ad41bab97f5f53e",
     "6bebc134bdf3af605ed71a7d5fc382de6bc2eb115260f028311da2525d4c313d",
     "6385208092d924796f9c14a4c100edea83b303bca76e9219bbf56026ea16bbf6"
     "89d8fcfe0c4f1b610fa89749afe7457aed204441a833d498d65c1166a4f8b385",
     "f0b9c7cc2687d5df2ca666010e249d61ee13b3c4b2e1b7e68d4fbe773aef9a0f"
     "fdb1f61800c6a9d4f3d5fcd2dd8c8c292f699cc573227a327ce25452c79288c3"),
    (63,
     "afc1052618e899da8b6528a66a16656be86e3583c8c9d7b38bf108241a0e8139",
     "4f826c83cd1f05a0102821175fca69015d547f193c80fe1c45d3461d88a903ac",
     "c7bee46aba29a1f489f91a1c6086cd9e9f80feff4133992250461c9bd11cd29f"
     "46cbf6950ea62e75032bbcfcb59f3f4e1a22e29df84698b44f5f8ab7f962aa97",
     "f37adcf507305121390b4a5e287cd0adb862e23d19a1ec721b9086419ee6056e"
     "9d345923daeef77cb266e3dd7220a32eb351fb88be776f0b5e97f80194d6097a"),
    (64,
     "5d78c65fbea8a6aba6b8f0960a0aa78e2be4067f9473b65cddead4e580bdc7c2",
     "ee434e6c1daa2ea00b589a4de87e312837e7bf627b16dcace4e40aec49b20440",
     "446407a87c55653ec352e7d847f8fef701ececa60a064828d2ac2e8b97e21611"
     "949df155d7eaf1fd8bdadcc25f0c2f7cafaa16f305b1ffeee082848c3b49e188",
     "96df5b0a0424950c67c8ba7be3020f0db75af37dbde8a87e272dc3d7a88e314c"
     "646421537447e808f0e1d34e857aac7a45447567e0cce98e48aca32ac4810324"),
    (65,
     "5396167b08611914ec4b31cb92d45db8f756de5af4053350af37e96a590bab96",
     "ea6c499cc6b1d241d6f640ba84668203c5c97e2c2bbbc49d32dc2ddaa2f00b2d",
     "69591ff31c82f1b509466e9195cb09f95164b0e506f51c92cfd6840addd715e8"
     "376354e51eec7dc668b45fe2800c3acd40165f647e774520887dab352771df2f",
     "73cfbfe8a89a9563db27be92b2cfbc8c7281cffc25f9537c56496dbe77335f60"
     "1da12e70e0624d7d12ede34bff0bb67404cb8269d85c4e57f8034ebd75f48de6"),
    (66,
     "c76ca5364b892bae8bd7cf8b232a8c82114d54d0b3ade171d740ba1e102bac42",
     "bab8daa91c6010db23547fe7b5073c630974d33c3d8760a115c2975c644e020a",
     "489d2634b9ec52a2954fbd1c729fb4c4f30d3ac1c6d4978a64a640b3df2fbd2a"
     "194fd80d78670fa746c6caf8882495aa21c498a8ba16d51ce6de5bf764cde453",
     "9ed45e7435af64abef483b12e92cc06f3e3f92b440591f5b594e9e1f8e881204"
     "32304c7450421b7c85025db54d56865e992dc9b121f60a17558379318bc48b7f"),
    (67,
     "ef9a503a2a5b09d9bbd86564462953bff68f623b5684d49ce53154871f2ea931",
     "471a5e43e1fa741fb18a66d10c1e4e66512d9612033ae54dde31349e7abb6421",
     "04ca22d58be299f22fda1fc61dfe6181c9172f58ccffc9bad4a2142dd5e3892d"
     "a41f97f7e25cac79b5814d5d65fcc8cfeddc75f5ea3502b28a97083767db31e5",
     "dc71c771845469eb0df0d74290fe447af74649da5993b5d1bba77ffdd1cf778c"
     "32656c9dbc45be9ab0e60f535c2fc3e0187a5b9f622cfd9e0fa6f98c7db0819e"),
    (68,
     "94f0ed89f86ecda68ebe09540975a1e88b8781d911b344486cb95bc82d670a7a",
     "bb9f20410965a9b20ba0005ae375e9d716d18d163f5df6b532f6eea120d9468e",
     "2a09d2da60d2cf70724434cc05a6ac9a4b24fd332676ad61f62a5d05a2c4324c"
     "4d0e7f2a89635b59eb352b84471920196c6292ddebea9855f8432661df43e032",
     "0ad7cffda63c24ea0b8cad514e5f8e31a1905ec74252fecb07c3602c53fa3ad9"
     "4cd53e651ee3d8c0532a5a1413c661139a4001e7887c6ade07e63cc8a7879240"),
    (69,
     "6f3351bad5901575c94aaebbccd88319c48fac6d0fe6572c941d04b9191d2136",
     "683c797816529698168caeea9359f1f750a959b2b12318e9ac680d6c292c0178",
     "ccc6240a6ecda11d6a59cea0656ac1bf4bab767f91a04e3ccaaaa00c7c90d45d"
     "8fc02cd8a3aabb60e9824d62ca592ac10385e77dbca3a15ecd23330fdf0bce2b",
     "2aedc5b1417394f880d0e8493960105264037a145889b7ca837c57ec7c5abd3b"
     "e698576fd9160e0b9a22736eb3541100181bfd26c9da2110c3b3ad1ea3d8e808"),
    (70,
     "eb25206071214bc918f0730271c068ad2778f8c832e1638b4b335509bcc751d1",
     "da8c3dc870a957648b1ef2b5ec3b5b86265f1aae1e0bc929ee9009c885d7e70a",
     "8da25a7296ff46547125cc3cb0f2cea5d7a4bd4e24be182655926d4baa41600d"
     "73361bf897387e85bf79e2503816d2e40bdca83253d578eb73e4b3f0fac07315",
     "ebe39d064d955a73c8334528de2e21704ef629a7a3e927cfea49b774f4c6409a"
     "9d001b3549a202eb5df41cf71405035138ec32d6aef017fbf67e8bd80139bbb3"),
    (71,
     "6719928ba3f8c84310bc64ee0f7620cb0f6ac31b1fdb5a3bf4751a98886575ab",
     "724a1d035532967c88086f752aec602a33c006e5ab0f23851ce8be3974504b80",
     "7a2109e9c05f8c90e5742bfa671e9787dac32f9b06f886882ef5581b8ab31698"
     "11d5d25e60ace888efae9962269d691222d39235abe7050362654af52df75b8c",
     "b0b2d994f5c9320442c63f881fd387a9f993de00548cf8a64c6d212e5fc7ad51"
     "585715e00b8e3f1f1e5fb2ae9f3e3a1ea5d1c0c77414e5f6143f277b8deb1ebc"),
    (72,
     "463111fa92a98b84ad02b97735e8327686b2d8bcdf068066132159b1fcae3c9a",
     "640af606039532c110fc4c5c293550703b848f944a41433c37158fc46b9b81f9",
     "ed1cd5d605077515dea0b01220209e7f86eadddc5006dc352898da26f0c13095"
     "7077a2a28edf981cda2c86f2609ff53137bbb9f71a79f20f8fd53311467af4c3",
     "3e12b870da17af6898471c474cd848303e84ca93ec2d1783057a4c50b42b7a26"
     "34829fd17783bad7d8515c7cf28dff0f4378e1df8d8b4f10e92daf3cb4136b6d"),
    (73,
     "7c89e4c2449de8124d9877ac5e80dff9d94ba4eb10659eb5211c134d616a60db",
     "06c324df553ac45a3190e2409a8280545a40eac752673aa1693afc09f719a32f",
     "8b33ab3b9dcab324ba8956def20e27267fa7617d58becbbe096b4a537dcd41b7"
     "4bbe139c1e1327c3434a1d731d3a3ff94b0a86158d0bcd0b0c22e4343e991a03",
     "a9f4c2f287de203b4716fb0572b65cd48c98a4144ceb89f7c96f1450a5d5e484"
     "e6d7bf40ed7b5a45494f33d7fc90320498b31686136fa367a2c252a62368c558"),
    (74,
     "37f027a28ab91806540684b35b8a052730150e46ec8975038ad243b9adb5c8c9",
     "375ccaa204cc97d841ccd31382a3f4e08832ebc4487f7102922c6e219159d327",
     "815c8ff1730e368bbe47134249c21bc9467fd41f839502ca238c84fd03052e6a"
     "5c55cd6bb92342c3dc36fa42a4c8512b01cfcee5fd591fa0583c39d6cf16d1aa",
     "4aa5b07800d5fd38ca7240193f15ceadc95337babab7fca20e851eff1d768ca3"
     "3a71e2b7e9e86883494ff59fea2933bd083d9056c7ac534349d4b4aadd236628"),
    (75,
     "2a10e009e654f118eea350b3342fb8dbd66a9f2434887e5aa7797aa4d0bce08f",
     "7f5d5d48863355f728ec09761380c4e635bdcb5588853c8858673c3b4c1905f7",
     "13ca9750e02abd8c28ca68c6d1e74b1159b28915d7d3a237d59816d3213d9c74"
     "ca43e89d994a36e010791abcc1aa84cd4d5fec881a787ed0b615d8c7f62feb53",
     "a9d06f6ea9da2d921c24403b37f06df6a4f8b29cbab8b1807f0f69d00233de1d"
     "09a62e678cdfd720bc1491700a9e92cec2b6074908c89a2c7b0f9043e36664f7"),
)
# tcId, dk, m, SHAKE256 of c, k. The encapsulation key is part of dk.
NIST_ENCAPS = (
    (51,
     "ab6b1c4e515803f98dac31582cd8b00cabbf1c91657d39158b806b06182d39c2"
     "3003794cc6cca192ec96ccea5c2596236c599d6ebc2ba6000b02fa5688a597f8"
     "361386e0c36e40c71e2a9451529c41e2220c3982bd8541ba6a62dc07209c737e"
     "d6673b481badc972335b756455e41199a5c046843ff881c260546ecad0899672"
     "c1379ac4a9e0275c727445344058074399dc39c5db2d0ee2b098978ccbc08113"
     "a341412b2c9c1bcbf5e015bd886690187e15b3cbaba88d4428b65577b8ce2766"
     "67a245d078b64577b9d7bc0327f15bf2f8511643a2d18a27d3e5796bf1524a06"
     "6a49877c38d9aa1a63ca7f5250b93cb836249304d54948e8b5cf1138a98ca03c"
     "524c0ea4a8a9019607b99a6dfaa0bcd520b62b439774c939229526d76a519357"
     "1da0b36091a149411f56f87f44704dcabb15f4c3a7c447b73b9027e6a37fd64b"
     "cd6a0a9b40088418c19dce293414e6be45ac9c4dd65eabb755070a89ddc7988b"
     "7133ecd07a29972d66c96a36c5502e5938c37914e05bc30524b51b1993cca68e"
     "09078a176948986106e04c26e8c93785536e29aa6cfefa36fc677e58f382aae6"
     "aeec966ac02449648a899df42e98fc6e214a9ea64b0589f19483908353a20901"
     "f9a00eb9970a7c421ae7629aa666a59840f3fc8b021795ca0214fd7002b73632"
     "7a072a1470b08ea27a16d28364134b880c49423699c6c13f809b075f30848142"
     "824da778b5a08fc76940d8ca18d6f1802e21a408c0b8a6798b3f986c0093910a"
     "7c7679857a7cf465f4b783b9bb7fcd8cca43e4a0f6483ca5e923304caca717bd"
     "fd51b00d4c046f10705971158db385228b6d65a945ef41ab7d8b2855c816bcb7"
     "4895e1449e995cf4622099c1b954b955ab20516f8b36a72a07a1948a72ac71c5"
     "21cf13d3aef16ab6aaf2251ac52872991773b04da8d57194f18b2ea394973036"
     "4dd1921648027a563d49aa94db62796429338ac35a8bac963cd16030c93e8d8c"
     "9635d63194b4117df247503567d10202875a13e182b0c361724b6844006c2ec2"
     "e7680d552981e5411cf22d6042a5748825c9b76235a0a953336dcdb74b125a72"
     "2dda8ac9d9bf6b9c7f872b63acf09f162786222616d43513ffd5a8462975b038"
     "c2f7396cf7c09c22c605ff5abd704808bf7ca11c559297b024f6d3ba78074c7c"
     "8a1e52f42688e100cdd93391c80806530d3ef6371cd08d4f2420d500a48c92b9"
     "b826cb8df8ac31712061e59d72144e3eb982d5f5185e011560ca7af42bcfec33"
     "b4581088e6f211f46ac78fe37aba431f0b65240a31cdbc0cb687a229cfeba7d6"
     "50283fa7cb655a6486006ed29071f09065a2352fbe85781b125dcb4320e0fc69"
     "5878c873eab2edc26a3e579f09c4b0a75613a45a3f4d787674331c1b3c8324e8"
     "01644a032fdc7b8baa4c950ac47cdb6cd2259386008bfc77550fe0be73cb0165"
     "d41e3d3b543ff12f06158692290ceb325e41ec6dbce065398142a5ab56742787"
     "5a39b6b20ab9ff06374b8b72d2474cb0396b1a128bf4c95f4ab08ac997b684aa"
     "1186c56c97e4558f9951f41742f4f88134d8c1f037035c494591b1a5488cc196"
     "fa21b0621b23d47d166129533641ae0978b6395e1c55c313f41464366ad0db15"
     "4d92b353d523c985126e598cbc06554c11224a5369c9d21297f980eb6a0d0ed5"
     "2631b49f78f5ac1e1899c6153a53fb6d1c63a3880a34417759b34c4b453904a9"
     "d398aa79c9fcf923414c5a4c229e5ff2474df48dada95ea21593ff850e0cc20c"
     "98f5bdd085c91e00b9fa100c6c308bd0e8603e0002c791c32ee07344431e44aa"
     "9ed0b4260f93a0c9fb73bbbc48232030452c99f556b1187a4a2d9890d06c2459"
     "344de9566fef1ac17d4741e42919b011939a0765d32a5efbe07e9b454a8e3580"
     "20da3d3d838772391f6fe3c3cb024b52391cf5b36f0d33ad53bb8127f43275d0"
     "bbeddb1192b54583d922db116a9e4543bb850adcd8864c2c39a4e73a6552a073"
     "f238c8168da2b8375d00480ae62ecaf0427039347e278a5ed87ec04acdd9663b"
     "e98a3542bc0097040edc478001d41f26c04ecaa86d42e080014305f69a596327"
     "9139b61a54dba792b8b08b6654557a51fdc747f7007051466a9f80a9d0cba623"
     "ab0a0f72c519a457d3e58942e9bf6d17b6afc375ddb55341f1c62ca58c345919"
     "1f83753849743b9400284a1e7847a144706f67597d06fbca0f416841b8c2ceb1"
     "9ff5928dd1b1ae9ddc6ec0fbbe5c113d612a9dc121b48185aa5e40411833426b"
     "41b75ea73114a625f7d8687059849e864cb7c07e97eb39d449823dca6cc0ec3e"
     "4f734ab7401dec2553623a3065d7c0d8211ea250aa709a4c4f574d5b04c4ed66"
     "ccd8b32b09eb17d85004aa9634e1925566bb051d83a5d7a03d71244dae4052e2"
     "d06af4c1b4b1360b17c6333bdaa9a0f198fa275c7003892e197ae5b55360c426"
     "7ff317c1792bfc910f7ef4632458b5d30c78df02c312fc35ef4257da36877c83"
     "c3a2babf52bc120f6c4a962b2902932d9e152457711bee4c700678059384353e"
     "a21463ba032a8b2491823a9591a4f3187e3ca6a9300ac7d350107854066c1b58"
     "0cbbc5ef006de33057e39cae6148c99ab6588fc42b3a0c0d75e26325b72246f0"
     "05d816ceee30c088292b062193c1b0ac5ae1b63de53467192dca6c34276b7308"
     "62b3114495f7b74ba6916275a18461d45e56b35e4bd5253ea24e02640374947b"
     "08f6c9b7562ae141c8716bb0c4f00955e44023dbc73f98af25b34e821a04e575"
     "4070c26a0b3756cda20c5d3267e0686980208eb0507e32722b6cf064eab932b9"
     "f593134500b221484baa282dd2112ac63758d2890f040b20b64803541e5715af"
     "af9a110b516b27eba904a024baf827e8d263d92a86b8e06dda242f17b93c10fa"
     "083a1c3e427b03424006c31a093783c8cd3875fe689c2a1cbf825a0ad4a20b45"
     "683bbf03537d49aa6004ce12c014799159e00534e980a3a4d2082090b4a0e878"
     "780a1ba1e673c9b2a89c9a7c9ee692ce8434b7cc4e4d4438d3722922a35664b8"
     "12ed1ac027ea80c4d87534d14ff6cbb3419b3103453be6989e2796465a3922ef"
     "e8a5a6741aef256c65a9129ce719c1f6c036737603d82945bcbb2ad2caa3a436"
     "132382b4528c60e838f215b265e3c13e67961527bfa382aceaf2112a9040dfc4"
     "06fbabced2b14aa5302757e26cd1a336294a4423ac601c78c039236d58d3abf9"
     "871719c89282a2ac0e98cdc9c169c1e48b872bc2525c12f8110731493e969c70"
     "6a9626bbf153b58aa57e02ba81653d8cb7c53a7327471343e963c115d78c7434"
     "cf22741b31e43295056fff996458ca3b8b00ad4b2b2f5ea02d0a3c1f77ba6fa4"
     "bb28ce0b3a6f6665ed10980df05ac953c7dc708003073dc6f49e27b15234548e"
     "78641a80379928372a09e107d8478c5b1a3f21c96a56658836656eb893793972"
     "cebd68642711bd5fa6647c7b122806959b967aef929d5ff5945eba3ed1497060"
     "360c4e4b764947079d0a4faaa19a223932d7824d5e8b0e5285c364769626f042"
     "be38a8448a8342879e1a211b178769301a6882981e459cab239b924832bb69cb"
     "1c1cd95242630f5fc079c9661ef3a329d413ac456499cb14219262171f8c873f"
     "a089673b9b92256de11714cd47902d69bf9deca6a03b64c7a2621c355be7383e"
     "510b5bdb3723ed0b706c5234dc400b8cd8c08519680359a7fa669453d23b2b8c"
     "44ba049dd5b60ae4c8794c190e95d427d44c6362f74fab5662ffda5e3c9b2d7e"
     "5b7d17822c6d720a0dea06bc541aa95bad36986373f2584b158c9dc900904a89"
     "737c2a029c86acb563325088aef9346de4b7cd467b6ecac31c4bae9a9cbce967"
     "56fd8106b648709f5acb3f7a4130e69271c432f6234aa3e08360232f36472df3"
     "a2161b04c152e4c23e853b45dc51a976841ec1b3ebc9ae5617028d015753342c"
     "9013270a85b301d83306b6c52e772c331b62206a88d98b246696a89476b2ebf2"
     "cf4f22bd7ec861cb09614f5a35a59bc8cdf833f39c73f2a346606065ba10628d"
     "d91a16ccb3e48973d9a38ae5e5309678372528c8e7500988f9bb43834d7a5415"
     "a7030b9fca8075db48926179e2664853d595298b52b7f4426fac4ef76045ef82"
     "a99599b07aeb22ecdb803da220c1e274987617a66365bb851e02810d23679f77"
     "5cce26a18e9d8434e8755994040728a6559c259973831972b059f2f56dee5685"
     "2e7700e56417ac905fc512c3dee2161e6bb979288d9719af3ebcca6e385f5d46"
     "4b8e390f73fc5db1810a22bb5d0c42c446157c18c5ceaa63357f8024b18c3540"
     "e978125b4e3d1a9ab9223fa437887844b62361a55f3884cdf334ae13c8fbac4e"
     "0b67105ce8982fd90c4718d818083e8711907c7eac3ac8f096a93cd49ef97d26"
     "dcad191b0427639787c3115f7e7fe81cbd00c918baa830302a2c66ffb3658977"
     "e2e2c6689ab1b2a6b9158cb5b455f69b26a5fe712400fc883388360802c96332",
     "0772afc48a26f9f9509eb2a0116e272c9c1d32225e10666c259d0fe3e3b189d4",
     "7d3d0c01b5abf949a38240aca79dbf1d4b5e6834d38844acbd0cda4f7a1878cd"
     "0b5f9f91f0b677351c82911866eddf71a67b1f5940d225a1f8bc8ca63ce49222",
     "007aecd6b1c6562157983764f89c0db5dfebcef26002d9f7f2209c1c3de912ca"),
    (52,
     "da178b1381702270827b5c5ff1eb0f1a0cc399392d9ddc179c974738f5998ac3"
     "7ae37c88ba7646e9a1626fd36f6b27b5bc420764a6938c7425dc466c041ba7a3"
     "aa62c7d73cbad312c5146bda6b2cc7f362562921618ca64cf9a9158bc54b54cb"
     "95772e4b6539be17b9d279278fcc02155345e85c6d6ab793171453d89bc7fb93"
     "b53d64c5dda49205a30abe597146cc3ab704af9e7a0d68293d5b96789276b933"
     "4a751d431aa58ab01983640130ccaa0c3f56453cb0e30a85c0940a0c1d953169"
     "d4bb4c116801322818f9850c9fb64515c015cef390787288fbb5cf28724fc787"
     "b235e2ae1390292f1b667a994e8445030f834822e3c94ed3ad5330656bda257b"
     "fabc12f088688772e192c024680c1f40a6d0756fa2478d8b3774c3f2c1c60643"
     "91e14fa643a0d7f75add721001504e50900cfbe04155778e4ce2a97d0bc39670"
     "230534607ba116ba2b37dca91c93ba5668cb3393072a3a7531c3d1434c1436b9"
     "f162bf44c19aa42399a998b1b322b41b7efd5315513277ddfb2dbe2ba9a6b36f"
     "61274f9e794a13fb0239131ae48a7b56ccc6eec95b5be868dce36d2ce9323ea9"
     "854192010e94aef0d015b60acf43c078fcc85b59ea1d13a0b82706b523410757"
     "30840f98066a4a48f2394f09212403804e2ff1589f69733306440e2ba3aebcb8"
     "d4f90d2a441ac94a898a92710aeb2256b56bb6b75f03827fa635081382c9e090"
     "9736a87d109c2bef69567f5b8079b45b3f230b1ef19835c55bf08b43f6626644"
     "a11b086a95a6eb7dc5e05f80878cf3646c3868672d2a26df1493032b1b3e526e"
     "afc10bf08a54a2158105dc6187895eaccb52aef473f6ca4894827608730daa7a"
     "6e05556611ea5557f201c3ab33d34a72c9492c6ba5ce73028ed225701376a002"
     "da871b781a5f44304863209cc5830e7060c56a26d0a50b271a79cbb87f0aa694"
     "9f4694db909d66b86bd4fb06c1421c3ac1135e5a809dc6296a785ba72acfe991"
     "2b843c73c113cd8ba94f3788362bfb0a40c6a789543187f5bef30b1cd91074c6"
     "33182f73b471495ad0447736148c2ea9b387378ccb1c9a5ce37d89b3812efa58"
     "8d95b4ec96c09473461a9538777aa46f8c5cb4dcb9771b8a94282062e163b3b4"
     "5a4c28ca195a31b9a6cc45070e73a1c3e7a6737aabba6e298a62a77e5a760f7c"
     "371db42a194d77b23003a076f9b73ec8360df84aee680d30bbb85a601cd99831"
     "97e0411964cfacc700c986060244540887ba17641f20647bec978dd851a7ea48"
     "5ce7cc41665c852c98a97fcc2be8b6386e0301406acb1a682bb0fb747e332e0f"
     "20457049b93a68822058c128578b6ea62dee16c8dad6217a725e268bcea23cc9"
     "f5f2261b2c468d6c51a0735e758a4c8ae8c5569620d796746782a5312947f6d3"
     "b7d9db43d8516c6684a8e9fa7a369416c0595ce0366dbb847b18d732ec57cdd9"
     "812f09d4365c4669e07ab16efb45414c8d3b8191c3d850a1562bbbd8a47fc3b7"
     "81634616521561a5550756018b876fc4e65d2c6c6542bc62592a81276a4252a8"
     "52432739cb973242f46e1e828cfff2be1b9c5e0dbbcb8b01516304511cb31b3b"
     "635c1f453995280bb673c294e8ac7b027252138ea6420793587e4a0ba3799664"
     "9e097b62da42d53469e0708f50b6c25423ac5aa9076d27858862b51211302b21"
     "c7e394637736c27cb09b075b20ba826de6004cb5b103725491c611b220e97f13"
     "e813fbd02aab90651c929f2bf98ca7c53f882b2a07958b31243e8d770d51135a"
     "b47100a24a70b6e59d8462bbf9e688e9d8479d9306fca38417f637be21c2a871"
     "66b2fb3d32d5691a1a8d215397413cb752c90fececadaef906664265c435662c"
     "708de685843ed42910217da01c78d038a3e0755b9d88c48b02403d338a73a651"
     "55b06cdb327a18c91ba3ba4dfb6877c898a5b7d81bfd4a6bb783ad2e58ce4f30"
     "93be187c6a9329f953a55bda64ddf33d8f14c12fc156702902973346c1874e3c"
     "0780cf52851f131e3c2782b1fa5c09424575220b835bc9c8715d423405019c64"
     "6561b6b5389cfdb4c984086d42c7a8b1603c545b7796f22595949184c78fb7f9"
     "897c6857285502e0ec8198452a4de79adf0022ccc875eba408fbb98b96482bba"
     "83a5afe4637a27282d5a5c43c98db9a9962ef01f85644257a88f29314c51d613"
     "118c6b7ad512f7608948f51ce38b7bba891349499e1a0c5f3fb2ab2481520303"
     "06b8a35c57d43a396c60881898342140ab7c256f168701da688e5194b8382ee7"
     "a42d3400c5de59c38332a56e641306879f9c0b759391ab958377ec49a8efbbbb"
     "343bc815d5127337ce116452c4f40c607a1570939111051dc6c64e4aba8e9dd3"
     "b17c9a24b745533f1339af8780349c9058a7948a8c4b3df27535b22ab1a9c1ff"
     "10314100b863a1882e693f2cb00eed2519dac561ce12b36e7563eb22b186f7b4"
     "92e56f73e4ae48a5249a80c82dc1b612607106ea94886919c7c273e900628f40"
     "3cb655c537b414d78693ca0bce55e3365dac3db8b914e31a8368eb14064479b6"
     "50c010ebb1351038d31271bee3128ac4a5bddcb89264b5faf7a110284b64904a"
     "4dbc88b89385a394641a6a0c5389ad951639f498acc7d1ca2827423b0605f833"
     "ba52fb297597c0a6c00a5eb67eb94c865ac390046c98e86cbdce677a2ccc3768"
     "3b609e094ece0c91e28715bd6a442ec5c65c5aa0b89236f1f95aa79b9122747c"
     "32a951237521260280abb975f29224e6473da92159b7d58b67dab6d2641a9146"
     "943f3c0c62b758d5c101f1a52064d504c2e8971f8a3176f9512f360044469ff0"
     "5976122c56e7e031ab655f3bf2cfaa8705a70b92a78c4be57ab0e0e28fae3bc1"
     "b642ba4cc746c094bd6dc076c4db22400b37f9d38b057038ad99cc17348e5a21"
     "06672c960a0c5fd436cfab9a1d379aad7a14cf44ac4470f03633d4ca53c4c47a"
     "3269bd8326ba5b354db044833b54338335536a6307d8687a8ba271281479e451"
     "b31cb5ea402dcb297a2404869187bd0ac0b483292b38249cf610b4feb5a801a7"
     "c704394fc46a4c96043db3372d8b574339fa1e687a2b1ba397a0d899934a4386"
     "0c21de367050b7a81b673975978be8029736fcac221815232c326d763c8f76b7"
     "3b870ebaf5c3d0a0a60cec4adfe988f47414e851005822059461b1756962752c"
     "315132394aa2429a1b83ded4aaa3592d8160517207107c7b072bd3cfbfd194f5"
     "8a7af8c708e1a744288abfbc9567cc101e9799937e1955695329741c819517c2"
     "0ce686eb4552029607220c8c499054d9458581a76ca3b50318084876910af3b2"
     "ab0573966b1a0bfb1b28fba14d82f9be513398ba8525b2f9a5cafb4b5bba8e0c"
     "2773b0c85a800c1454c0c341dc8b981b789fa8847fc2140b023fc89642c4caa8"
     "cef08510b89ec3466fd80bccc895b4cebc87c7f78a4645bd2fa06cb4049ee459"
     "3f7d3a69d8225c3069c66c1c3a5db79921c94ec9d97f47eb3525611becd80a7e"
     "0c7b2ce62017b71a6a367ef4256661959842c4bc0ff873252b79e5d715322935"
     "725cbd27527e74d193a8b0ad65165e6c5704288ab02cb77a4c1cafdf35b2e107"
     "9b332679ab412d739c02cbd15dc58aca52949c980399ae08205e960450630325"
     "eca78ab0b49e01b5c40520408147a102c1d3b85ce874cab4a048a63b4f2a9a87"
     "ab92cda4f11561b45b7205bf8c0964e81a025836a95a51a2c16b76aea371b8e7"
     "2990730b370c8e24e497dfcc2ddcd91d85cb1649ba2315e9957bc274bd01b3ab"
     "49178f31c6244a3f4deab06e8003d927c09a22617f698105a842b03829172ab1"
     "baf69276195943a494f47c22b2245b384246f2b959a987bf33211c13d2bdfc9b"
     "25c6967bc091659691176c5181d065c56330a42e39b54229c4b10c2db585389f"
     "70ae5596cab2870cc9db30ea9822f012aa4c526d4bb1b9b51c2721327d8a8aa0"
     "62e8aa00c4334b7939423831fb30c6616424256804d7b391be4a10ac4c8df741"
     "9420cb585deb7e187bbe9748ceeaaa006f00859037374678c11edb0daff6b31d"
     "165a2ecb2ba71bba89d20dd5f16147c5633d16612b9648ca42ce88830f710b19"
     "ce1c7c770717f082a4f2010a8ff61b068a1dd63ace72aa452d569216c00e2b95"
     "22f81c71b10092b9da64d2b368c655141cac53937b589fc90c463b0062a18e32"
     "05c441094758b26a5021c03394269d30924ebc0dde084c3a39cbfc288b263386"
     "281bbd7bb96576ec17885a47fb25c0d4c41d8a709cdff094faf09692e42802f1"
     "5569888b4186bec97b90c4c84df8730ddfda6fca70096f4b3e1153ad47680fae"
     "a4b2be58a0e19960907b02e5f1a619227a936385ab52c830205c4ad66a69aa40"
     "8bbc3a4a11d8f460367165ae059fc245aeb12d14c9902238373606d85be1ce31"
     "790cf9a26368b6acb868289c78fe0e1ecad809ef7816e4502f3f869cdb3183bd"
     "aafbfbe82fdd56cab149d374f6266c3bb9542a40c850461f6751171df84ae0fa",
     "7d7656439f6d458495eb01743240fa226a5a6c30992c79652d2d49e67ee4bc55",
     "98436f6a8f8d739952224fbd94362929723a2d6da52d58a09025220086171a5d"
     "6d6a895d8b408b6eae4639e21007c9ca76a9bd277ee17a8699395d86bf6bc902",
     "3ee3257be58d3cabd0cb54b0dc88e2b38e869056014b3e4a9fb63ec556cda29f"),
)
# tcId, dk, c, k.
NIST_DECAPS = (
    (97,
     "fc11a252064871b5498c4a8414f560b6b38fedfb023cba32aaf9304a8056abe1"
     "3fa36b05e3b4b122fa745fb40ff67551911b714a033a0a86c622eaae0ec5726e"
     "e327b81905ec7c21c7f10df50267b14569863c8d57540b1c660276685c442372"
     "d28a2a7b5596777584f1c9821c31b37d0914db92aa044b296f8014db14cc5f2b"
     "24dd9a9da17a00206bcc843859b5772cf1e78aa0f398b515b500f43e38a0b436"
     "eaa2d22a60ef658a92f70a9bb6c33a9a38d4c7268570173e0442b366abebd917"
     "8e7b58f83a2dab747d915106754077b1799f53fc10aec462116aa0d8518a58ca"
     "2e674c7ea16c78674886c8366db6f4b01e3ac267125623e37ce107510a4672a8"
     "9473f33694d5d05671218e77a01296d2c037a9a29b3b39909792c14a0d5d438b"
     "89b10c61f830705c4e8ec700c3a63338f2c0741c4798a5ba3e1b33b7010ad892"
     "61e1698d5463c99ed7b8b34075d4846b70082d6d0cbce89a94a656010701300a"
     "8178bcdb96c864c7e9c101cc2b27ca649209f2a174727806c22988e0aba9b241"
     "7811ab7f7251b62798ad5852b95bb4120abc06bbc0ec61b1972c71ba6918d7a4"
     "2f37557dc90401a14c7609d20e019559ef004815e3134cc00f9ed4880abc5c96"
     "e800e2c2713c352783b952c32668843a64e610a10731afa398365f0060a2e45f"
     "117413af4c32d2350839337ee501592fb247e24326bce208e4081ef0bbcf4902"
     "a0971ac072e26b15503a1e538aba0ca64e301fd06c0656c409af05bf0a529369"
     "e6bd272b8000d3abd2662323905661eb47a45934338acabad50d0a3cce50c437"
     "a3f4a7eef52ccbe28953554966068ce38c624e1a0ee71b0bb0fc0f84b4930d2c"
     "162dd619dc1b9e50e766d9a21ddc589519db970529cc158339989290d4141a13"
     "bbcef2d2763c374b42b0a7b47a13bec2a5ec272bac58b228f78268d467a8754b"
     "2cdc82b7ca13e871c73cab1228561da977185beb4647772b334c310b72a64bf1"
     "454256189cf4c94a23734335a805322584871eb19aa1a48749394cc120c21a45"
     "4aabdad05d3f7bcec4d4c9cec823c7359ac968861b5a4d2858caaeb046cbf358"
     "206292a6917c325ca8c6c0c033546fd4ea53c1193dc07247357b51ef00c78678"
     "adf2fb0007a142bcc227b920b48d3a55b7f54106b76a98c556a4a323a3d67c95"
     "30a111188780c89f72c959f4933f16b18e37d84bd3d55219bb3a4019292c234d"
     "d3087257b23d7384bb41b48d30b98518703b8e31341a8411c410ab9f63a02eb6"
     "9cc8d2ae12a9790082cdba5b2e334aa09a5ac89c47829475bb92b62299772146"
     "f5b44332ad050558b4db08bad1b1758cab2fc9ae6907626eb3a18f1589657178"
     "2945ac12716f0a6942dce13b78467c569103291b8e882a92af8a0558e40a1fd9"
     "18771136f891cd3127660188621cca91ca267146d01c3f039a1bf390113abeff"
     "2641f3c63f164b6e3de51c4d958bcae3a14d58baefe3b7d76634089b2bc9428e"
     "040062c52cccc7e23083ca8c7ab39410e9ae5ec41d537c4e1592b26ec388b5c5"
     "cecb429d064b2c10901c9fd86fa800b5e8d60d3e3400de9b91646aa94f55b800"
     "b37363c065b2ba683a30bd0ac837c6751a878520c284b1977c04559ab086f847"
     "562bb06b420a44d9a5af742910a29ebaaca3c0b899c5fbb9351365505b34bcf6"
     "b78081cdd1e9c696f5c9a06bc0271b2b6beb1dbf34abac46c982147799760398"
     "01b04a954786930d008a51a7136bc0bb07722718e9c2aca1226c6e88b9e4e025"
     "b1c1873958c437561fdf126871f599d1c589289a7bc5f0c203564f6624b7c4f8"
     "9b0720b08bba46c0cbb4b66b90b86bba2bb7bea0ca1699d2ad612ba541177155"
     "e653ce287d969b5d02b635fed43b5af916a45b2a90b8c2568cc2d5a73f6e5963"
     "094197a1f6b8d0328f70d828a9dc6c6de148eb678237f11a1b75a9dcb36a48c4"
     "73ec2c642f692c7e965e70f2b4a2eb4aa92a5c5cf34e33ca366bc3c191a599fa"
     "496de8a68182c26fa5fb310472c19b57a76e3905fd0400ac04abd288410fe006"
     "b7c9c731f39e9f560a24ab7ac75c1ac3198f9c81c836a298e0735731f24420f5"
     "600bfb2861ab09a5e999d4dc6bc532a9045c7bea931be53ac10ba3cf43ec9ffd"
     "68a1a5b54459ec2925141e0467c559c8a097c7af63261cdb05949e9650f027c0"
     "be208fa76096b04127e314c8683c6e906a0dfd420d98b7adde873a2553c7f535"
     "175d7b3518db0ea3282234e162c8e7cd1517b3793815e205a9ecea18355a5804"
     "60c668c8347184a6c7c9c428173af9bb693617486d01b85009b20a466c1db26f"
     "e34736279b0d923c3af7da8003b6a7c7c6ba420679fd568508caa795fc264564"
     "b3cb22a74ab3bc09c331bab3b4d51016d4e69687816baa574fad8a0478124f25"
     "4552b473a34388b04403518ffc64f966c53ca07df5f5246c73beba1b88dbc477"
     "b3699315c9898845a2fd979bc3ca11ca27892a6056df799c37021d01a9403b52"
     "85749b96f9c87f2f694c7aea454780b6c5b9a00be64adfcc6e1478c141f66b0d"
     "3c306f7c9bbf6b432f009aab069bfdd6391c9c66736c450e57513f970a8829b9"
     "03b498dfb819c78c92c606c5c501687aa2b6176753fc6a0613aa14c918219793"
     "88e06095f746092386709b2643abf64834880ac9c59cbe1c60921718ca0614d1"
     "bc490a42543c095407d78b2ca0a95fdca76fbbb081ca03ebd227634b44f2d6bb"
     "14831ecae972e520193054862e191ce657cffa784e847c661a8456f7550ecd10"
     "6a12c08f7d80993a371915c6c4ce42611d7a49a57796d3e815eeb9ba4571aa3a"
     "c37d20d547dc6bbccfba4fa9554e2be24dba17364567551a399d5576a3b61634"
     "0fbb6006c4866091b7e9eabb9a015eb1a85abcbc301be84f495c9873c0acedc4"
     "2e147c3bc76c510cdbba107a41e1f6a471607125db17b99429950368376257b6"
     "639a8db199c1a62bcc34b89652417ab380b34b2326b116ceb3019afb354926c4"
     "03c72202130c12756cb0f55d93eb2d6d51bda343a5b77777d1e3b546d4b7e451"
     "b2e5a0718574029912ab95ea94f0d00a866a83970563a4aa49a2ccaf56f89082"
     "454fab064f5c07b1f3a071bb85236d7936fa073cf461056816317858ade55906"
     "b1f41f7e667fb2a3a4052ab9a612cbc617cb0d4a899e57b96377b8b898b2fe80"
     "589a52874ff52db8e5962775345c5b8966b659f0c0a0cf66695ea4c24e306baa"
     "d06e206179460489372ba3f06736ba0b48f5da46f5a437b3669028b5c907b19b"
     "e4d00e6c004e70a63710c91af87634f135c3f5849ff7d23b20748597cb7b039c"
     "4b77491527c28cbf273895e17c414907c1852d181720f845a968cc6fe0533cf5"
     "3c45f7495c4a8379b331bb18d26f02779888ea119969aaac9143a46382cf3444"
     "a152cf64245202615c6c87ce4ca571c702c60a327c068ba33ff84b8236974332"
     "1116512724ba1ae8052da3932004ab5b86b3c8999798c8fa911d28cbfcf19b1a"
     "b2116f1a5c1f74c70bb4bb887b429354c1a9b42dcda03c20e6932e564d8c40c8"
     "2ff3b9690c14b604515f0ccb8d503f39726710929694888a5ef93e9926585f21"
     "38a1654e9a25899fc102772964f457aa07f13fcec861cf7baa0c7200d6b72711"
     "7103fe0b1f67a4b641d2bfc5478624d4b1b728126968a31f036c5e303031626d"
     "e0a17360aa4d89353739789d7e8c63a833cf1c5cbd156c0267aa48ff598101a0"
     "6985b03c67b24f9f77cec85a934e8206384a490f39629a6627d768743eaa77e6"
     "e97a593ab1a9627b548ccc27cccbd1487df071274ef97b3dba0f2a390f998785"
     "31b84decf47ba5176c45100c381a5f558a235f07acd563bfdd748b9c9514e9cc"
     "895f7c72e14395b7352780b762149865a2a884702028d20b8aa8d2497dca9245"
     "e2ce5b7006023bada7e35537489238ec0e8ca1906ba6cdcfb46fb8fca421db10"
     "b278483c1bbd9cfcb1ca6b80a603471f896faa24b83e8333fc1680afaa911647"
     "c294404a3c662da7f123fae9829dd389e1f85cee1304ae881dab393c28f06d32"
     "01abdd16bd6b42167e7049b4ba67d881b9dbb9bbee8c16f37953bf5c33131418"
     "cc85863a59c6dc491366c76422f64f63eb3fdb455287c357f8753c3b39a63440"
     "cb17929b172a5dd6017bdd1acc8a13545111464212b6ddf0cab1a4a700952ead"
     "e3a07ca0b46258286fe5b95ba4305c3c0b1884ab8e594b540b31e9061f2a6662"
     "da80a9deb84165a917f8ab6c3b9a9aeaa673ada0c9c36394fef3cf1324c07d0c"
     "00467b79ef31351d78187fb985851886f9714866f7b29df20d1237cd5d92472c"
     "2377e876a53eac2ed82b32ae491a43699fe4943499d8323a885d2cda94044039"
     "151a4591439c5f281f0c51606e5d1e2562f439c9da3d1fcb37235cd0d974e761"
     "9acfaa2b2818e3c2f3bc6e5aa1a33d7414a0248f528c461ec930200cab32fdd9"
     "a5974575a6bf6092188d1ce6d9023abdd8d72be708d0d78323daa2417bc95c24",
     "fd88719b5a91dea71edd6f8fbf98d4ad1d1449101631f52e2ab4ce2367d441b3"
     "fa11e10674de1f53ca961baac07d763736a1f885f9f01fdd209f1cad58e11d7b"
     "ca6cbab7da16d105614d70ba4976cb54793486314a75d33afb0bfbf09595be3f"
     "1212e4e89c48075939d2fb76434f02cb2e987e690983f25e92f396bc9264ab21"
     "fa7f0e850933425e711988fea1c07dbf903c3b9e94d3ccdf280d921b581488e5"
     "1c79a555703945d1a0c8aef6754e6c2451107a21d2defec294cc28e05c4df602"
     "6ffd183c7fb9dce85e59fc932051f404d2b59cb1e999c708a6fbb610c77236ea"
     "8c138203888dbe59f91148641afe4179703b9511c1e8c36e8177554a2a249588"
     "2389fb797ea6c9d6d54c21dddf3eef8bd304fdd57cf2dbf6c50268c690c2bca0"
     "1c3d93f853bdec64d0ecc96ac8413f55c530613b37ef524eb74e4a4c515c082d"
     "5a678170738d4eb66f1a141bd0f8b853143d2a4c1244d68252566d5a0d09246e"
     "13717deeb5663eb19ebace645297960d918176381ed7e5009a75069e0aa676a8"
     "5ca7681a7eef15cbf6da89d80e98efb166b7d896bf4c901e262eae2d9d937a44"
     "bcd13dc9d6c9ef2e541d443b02f6d3c119d2098f6cb47e9f17278b1bf336414a"
     "814c206d03060e3d1c4987ae04f3303ef02019f84b146ebb9f1d13e234fb6254"
     "cf2df122e7dc68404e057f0f3ce945131b64c3923160ee27221fa042f02a591f"
     "92016799b1e2aa22df4b30583e19b3a76889539447b8103442cae524da30dc9e"
     "826791409f7d876a2b5c473b5960b9bf8d707908d987a2cb4686c6e62bd3a1e4"
     "e0c59864b0399a4d8ea3819d2ba83a49596a9b069a1929898357a0b0bf20c3a7"
     "d3fd0172352d35ad86dab84b17face3be4c7bd9fc9561409e2a5263569e87b35"
     "03fcdaad071e067dd671aa656568f90d1e2cd9b7387e8ffaad476435c4331d2a"
     "fa0f36dfba0bd5b056cf949f783d304de3bb98e463395ea7be5453314becfcdf"
     "c2074c7d7a78a8e90cc8b17f86fae0db0536d4d2075a7b52c10dc7e84e3b72ea"
     "41e7c19d7b8115e614fd9d3c9ff1fbe2a62b45a0d081ab089c265ddea27faa80"
     "64ec1ba730c45c56fe8854173b3d129a30d00c6645123f77e9e7a49fa6cb36db"
     "2641549148b11da606a9356b087d69720d8f1e354b8e4bef4b8ab16ec8223caf"
     "b804bda133f6bdaa3cb34e071b79fb02bccc103043f17fd7a832179a94d16b77"
     "6d7a30cc466d81855c61311ad826deb958a0808bd18a64ccdc2383b79a5c2217"
     "492db5ec34be611a9f41b19541a5392de08dd4475e42cdcb8ae655220d18d6d8"
     "6085a8b27ab27b5f4e8f109a78885d602ae2367dda113c89c51898566ad5ac72"
     "a015359962ffe9c3bd8276e9f3e18485b272798654223efbb763baaf0f216726"
     "73f3ccf50bf5d4a52658d8f12bce2ea3409a523e5420f71b6937284c42461e70"
     "a29fb7174b130b8c916f60abdacb5d6cfd432476ec90ea3b88be126fae7b9052"
     "84d01fab6d933ba65cb5241d129122c22aa962747794e7cab3b1f2c987a86f37"
     "d1e5286ca54e8001075f1a92717673ca53420fecd970ad37ddf1ca84780437b8"
     "5bf46998d907be762370e5a0111e6ccfc068f39ba8ff3d3cefae6af2eaf370bc"
     "7268b9b4ed5b3510497b40a1942f0804c522ca5ed319c79fc29bd9664c2bf9fd"
     "4351f62d196fa8b37ddc79a62f3cdd9f0afb40414cb8a629ab6b5f70b057c766"
     "4be71aedcd4abb3597cfb025192dbd52c614b8650d3a73c0fa50745781bfe4e8"
     "9c7d9bbbf9bc37a82074e60535b03e8cde43ff47f938cfffbca38b0264244773"
     "f7db98662201239c57e66b74937d432c4a5a8f52d20e1f20a98cabd19ee91544"
     "c42fe33c406a6180dc0bb32ff142ca011085ff692f011a2631e8e85a8b0b795e"
     "9b363843d95fccb43e99ba4fea2c540bf6d243dc563c4cc1b794c93c44f4e402"
     "89b196260ec3423896a7f425b732a8462c16617a86e2ee873dddc24a12b7ee1f"
     "fb5821553feeb17e54defadb831e40141ae7e61f9da751f3bfd4149cdc089434"
     "30c52e93d838b6938a2898e7fcff201883d1ba1989bef754b01ad6bbc1eae41e"
     "cbca4b5251d8d684f76e03ea902108e4d0ad29f62b46465cdf03916f5468f5cb"
     "d4027a7b271193848db0f2e24f34c64efa939683b493f7dcdf2c0e3fea13cb7c"
     "7a0432b6c142fa9142f51b410fe32504e09655abc5d732dda02beb29ec6ba003",
     "5fb73bd81ac6b226b45d6d11f2c16e43cd072ba39f7cee52a3bf409fd17a839c"),
)


def pattern(length, start=0):
    """Bytes of the pattern that the cases made here take their inputs from."""
    return bytes((167 * i + 13) & 0xff for i in range(start, start + length))


def pattern_poly(start):
    """An array of integers modulo q from 512 bytes of the pattern."""
    data = pattern(512, start)
    return [int.from_bytes(data[2 * i:2 * i + 2], "little") % Q for i in range(256)]


def encode(arrays):
    return b"".join(byte_encode(12, f) for f in arrays)


def digest(data):
    return shake_256(data).digest(64)


def fourth_blocks(rho):
    """How many arrays of the matrix take more than three blocks of SHAKE128.

    Three blocks hold 336 numbers of 12 bits, and SampleNTT reads on while
    fewer than 256 of those it has read are below q.
    """
    count = 0
    for i in range(K):
        for jj in range(K):
            data = shake_128(rho + bytes([jj, i])).digest(3 * 168)
            below = 0
            for at in range(0, len(data), 3):
                below += data[at] + 256 * (data[at + 1] % 16) < Q
                below += data[at + 1] // 16 + 16 * data[at + 2] < Q
            count += below < 256
    return count


def first_start(length, wanted):
    """The first start of the pattern from which `length` bytes are wanted."""
    start = 0
    while not wanted(pattern(length, start)):
        start += 1
    return start


def c_hex(data, indent):
    text = data.hex()
    lines = [text[i:i + 64] for i in range(0, len(text), 64)] or [""]
    return ("\n" + " " * indent).join(f'"{line}"' for line in lines)


def c_string(name, data):
    return f"static const char {name}[] =\n    {c_hex(data, 4)};\n"


def c_fields(*fields):
    return "    {" + ",\n     ".join(fields) + "},"


def c_parts(data):
    """A decapsulation key, in two strings of full lines."""
    return "{" + c_hex(data[:1600], 6) + ",\n      " + c_hex(data[1600:], 6) + "}"


# The accumulated test of C2SP CCTV (github.com/C2SP/CCTV, ML-KEM). Its
# inputs are the output of SHAKE128 for the empty string, cut into rounds:
# d, z, m, and a ciphertext of random bytes. Each round generates a key
# pair, encapsulates, decapsulates the ciphertext and then the random one,
# and gives ek, dk, c, K and the secret of the random one to a second
# SHAKE128, whose output of 32 bytes is the answer.
ROUND_BYTES = 32 + 32 + 32 + CT_BYTES
# The answer is taken after each of these numbers of rounds.
ACCUMULATED_ROUNDS = (100, 10000)


def accumulated_round(inputs):
    d, z, m, random_c = (inputs[0:32], inputs[32:64], inputs[64:96], inputs[96:])
    ek, dk = keygen_internal(d, z)
    key, c = encaps_internal(ek, m)
    assert decaps_internal(dk, c) == key
    return ek + dk + c + key + decaps_internal(dk, random_c)


def accumulated():
    rounds = ACCUMULATED_ROUNDS[-1]
    stream = shake_128().digest(rounds * ROUND_BYTES)
    inputs = [stream[i * ROUND_BYTES:(i + 1) * ROUND_BYTES] for i in range(rounds)]
    total = shake_128()
    answers = []
    with Pool() as pool:
        for done, outputs in enumerate(pool.imap(accumulated_round, inputs, chunksize=16), 1):
            total.update(outputs)
            if done in ACCUMULATED_ROUNDS:
                answers.append((done, total.digest(32)))
    return answers


def check_nist():
    """The transcription must give the answers of NIST before it gives any of its own."""
    for _, d, z, ek_hash, dk_hash in NIST_KEYGEN:
        ek, dk = keygen_internal(bytes.fromhex(d), bytes.fromhex(z))
        assert digest(ek) == bytes.fromhex(ek_hash) and digest(dk) == bytes.fromhex(dk_hash)
    for _, dk, m, c_hash, k in NIST_ENCAPS:
        dk, m, k = (bytes.fromhex(x) for x in (dk, m, k))
        ek = dk[384 * K:768 * K + 32]
        assert encapsulation_key_check(ek)
        key, c = encaps_internal(ek, m)
        assert key == k and digest(c) == bytes.fromhex(c_hash)
        assert decaps_internal(dk, c) == k
    for _, dk, c, k in NIST_DECAPS:
        dk, c, k = (bytes.fromhex(x) for x in (dk, c, k))
        assert decaps_internal(dk, c) == k
        # The secret is the one that a ciphertext is rejected with.
        assert k == j(dk[768 * K + 64:] + c)


def main():
    check_nist()

    print("// Copyright (c) 2026 Kristian Pilatovich")
    print("// Distributed under the MIT software license, see the accompanying")
    print("// file LICENSE or https://opensource.org/license/mit.")
    print()
    print("// Known answers for mlkem_tests.c and mlkem_parts_tests.c, written by")
    print("// mlkem_vectors.py from the ACVP test vectors of NIST and a transcription of")
    print("// FIPS 203. Do not edit; run the script again.")
    print()
    print("#ifndef TEST_MLKEM_VECTORS_H")
    print("#define TEST_MLKEM_VECTORS_H")
    print()
    print("#include <stddef.h>")
    print()
    print("// Byte strings are in hex. Where an answer is a key or a ciphertext, it is")
    print("// given by its SHAKE256 of 64 bytes.")
    print()
    print("// Key generation: a seed, which is d followed by z, and both keys.")
    print("struct mlkem_keygen_vector {")
    print("    const char *seed;")
    print("    const char *ek;")
    print("    const char *dk;")
    print("};")
    print()
    print("static const struct mlkem_keygen_vector mlkem_keygen_vectors[] = {")
    for tc_id, d, z, ek_hash, dk_hash in NIST_KEYGEN:
        print(f"    // NIST, tcId {tc_id}.")
        print(c_fields(*(c_hex(bytes.fromhex(x), 5) for x in (d + z, ek_hash, dk_hash))))
    print("};")
    print()

    print("// A decapsulation key in full is given in two parts, since a string of C")
    print("// need not hold more than 4095 characters.")
    print()
    print("// Encapsulation: a decapsulation key in full, whose encapsulation key is")
    print("// the one to encapsulate to, the random bytes, the ciphertext and the")
    print("// shared secret. Decapsulation gives the same secret.")
    print("struct mlkem_encaps_vector {")
    print("    const char *dk[2];")
    print("    const char *random;")
    print("    const char *ciphertext;")
    print("    const char *secret;")
    print("};")
    print()
    print("static const struct mlkem_encaps_vector mlkem_encaps_vectors[] = {")
    for tc_id, dk, m, c_hash, k in NIST_ENCAPS:
        print(f"    // NIST, tcId {tc_id}.")
        print(c_fields(c_parts(bytes.fromhex(dk)),
                       *(c_hex(bytes.fromhex(x), 5) for x in (m, c_hash, k))))
    print("};")
    print()

    print("// Decapsulation of a ciphertext that is not what its message encrypts to:")
    print("// a decapsulation key and a ciphertext, both in full, and the secret.")
    print("struct mlkem_decaps_vector {")
    print("    const char *dk[2];")
    print("    const char *ciphertext;")
    print("    const char *secret;")
    print("};")
    print()
    print("static const struct mlkem_decaps_vector mlkem_decaps_vectors[] = {")
    for tc_id, dk, c, k in NIST_DECAPS:
        print(f"    // NIST, tcId {tc_id}.")
        print(c_fields(c_parts(bytes.fromhex(dk)),
                       *(c_hex(bytes.fromhex(x), 5) for x in (c, k))))
    print("};")
    print()

    # A seed of the pattern whose matrix has an array that SampleNTT reads a
    # fourth block for, which one matrix in ten has, and one whose matrix
    # has none.
    unlucky = first_start(32, lambda d: fourth_blocks(g(d + bytes([K]))[0]) > 0)
    lucky = first_start(32, lambda d: fourth_blocks(g(d + bytes([K]))[0]) == 0)
    own = (
        ("Three blocks of SHAKE128 are enough for every polynomial of the matrix.",
         pattern(64, lucky), pattern(32, 100)),
        ("A polynomial of the matrix takes a fourth block of SHAKE128.",
         pattern(64, unlucky), pattern(32, 200)),
    )
    print("// The three operations for a seed and the random bytes of an encapsulation.")
    print("struct mlkem_seed_vector {")
    print("    const char *seed;")
    print("    const char *random;")
    print("    const char *ek;")
    print("    const char *dk;")
    print("    const char *ciphertext;")
    print("    const char *secret;")
    print("};")
    print()
    print("static const struct mlkem_seed_vector mlkem_seed_vectors[] = {")
    for title, seed, m in own:
        ek, dk = keygen_internal(seed[0:32], seed[32:64])
        key, c = encaps_internal(ek, m)
        assert decaps_internal(dk, c) == key
        print(f"    // {title}")
        print(c_fields(*(c_hex(x, 5) for x in (seed, m, digest(ek), digest(dk), digest(c), key))))
    print("};")
    print()

    print("// The accumulated test of C2SP CCTV: the answer after a number of rounds.")
    print("struct mlkem_accumulated_vector {")
    print("    size_t rounds;")
    print("    const char *answer;")
    print("};")
    print()
    print("static const struct mlkem_accumulated_vector mlkem_accumulated_vectors[] = {")
    for rounds, answer in accumulated():
        print(f"    {{{rounds}, {c_hex(answer, 0)}}},")
    print("};")
    print()

    print("// The parts of the scheme. A polynomial is given as ByteEncode with 12 bits")
    print("// to a coefficient, and several as one after the other.")
    print()
    # A seed of a matrix with an array that takes a fourth block.
    rho = pattern(32, first_start(32, lambda seed: fourth_blocks(seed) > 0))
    matrix = [sample_ntt(rho + bytes([jj, i])) for i in range(K) for jj in range(K)]
    print("// A seed of the matrix, how many of its polynomials take a fourth block of")
    print("// SHAKE128, and the matrix, row after row.")
    print(c_string("mlkem_parts_rho", rho))
    print(f"static const size_t mlkem_parts_fourth_blocks = {fourth_blocks(rho)};")
    print()
    print(c_string("mlkem_parts_matrix", digest(encode(matrix))))

    sigma = pattern(32, 300)
    noise = [sample_poly_cbd(ETA1, prf(ETA1, sigma, n)) for n in range(2 * K + 1)]
    print("// A seed of the noise, and the nine polynomials sampled from PRF(seed, 0)")
    print("// to PRF(seed, 8).")
    print(c_string("mlkem_parts_sigma", sigma))
    print(c_string("mlkem_parts_noise", digest(encode(noise))))

    f = [pattern_poly(1000 + 512 * i) for i in range(K)]
    gg = [pattern_poly(5000 + 512 * i) for i in range(K)]
    print("// For the polynomials f[0] to f[3] and g[0] to g[3], whose coefficient i is")
    print("// the bytes 2i and 2i + 1 of a stretch of the pattern as a number, lowest")
    print("// byte first, modulo q. The stretch of f[k] starts at byte 1000 + 512 k of")
    print("// the pattern and the one of g[k] at byte 5000 + 512 k.")
    print("//")
    print("// NTT(f[0]), the inverse NTT of f[0], and the sum of the four")
    print("// MultiplyNTTs(f[k], g[k]).")
    print(c_string("mlkem_parts_ntt", digest(encode([ntt(f[0])]))))
    print(c_string("mlkem_parts_ntt_inverse", digest(encode([ntt_inverse(f[0])]))))
    print(c_string("mlkem_parts_product", digest(encode([dot(f, gg)]))))

    seed = own[0][1]
    _, dk = keygen_internal(seed[0:32], seed[32:64])
    print("// K-PKE.Decrypt of the first 1568 bytes of the pattern, with the key of")
    print("// the first seed above.")
    print(c_string("mlkem_parts_decrypted", k_pke_decrypt(dk[0:384 * K], pattern(CT_BYTES))))
    print("#endif")


if __name__ == "__main__":
    main()
