#!/usr/bin/env python3
# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""Writes slhdsa_vectors.h, the known answers of the SLH-DSA tests.

The answers come from two sources that share nothing with the code under
test. The first is NIST: cases of the ACVP test vectors for
SLH-DSA-SHAKE-256s, copied here with the answers NIST gives. The second is
the transcription of FIPS 205 below, which follows the pseudocode of the
standard line by line and takes SHAKE256 from Python's hashlib. It computes
the answers of the cases NIST has none for, and it is checked against every
NIST case before it is used.

A signature is 29792 bytes, so a case holds the SHAKE256 of its signature
in place of the signature.

Usage: slhdsa_vectors.py > slhdsa_vectors.h
"""

from hashlib import shake_256

# SLH-DSA-SHAKE-256s (FIPS 205, table 2 and section 5).
N = 32
H = 64
D = 8
HP = H // D
A = 14
K = 22
LGW = 4
M = 47
W = 1 << LGW
LEN1 = 2 * N
LEN2 = 3
LEN = LEN1 + LEN2

WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


def to_int(x, n):
    """Algorithm 2."""
    total = 0
    for i in range(n):
        total = 256 * total + x[i]
    return total


def to_byte(x, n):
    """Algorithm 3."""
    total = x
    s = bytearray(n)
    for i in range(n):
        s[n - 1 - i] = total % 256
        total >>= 8
    return bytes(s)


def base_2b(x, b, out_len):
    """Algorithm 4."""
    i = 0
    bits = 0
    total = 0
    baseb = []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) + x[i]
            i += 1
            bits += 8
        bits -= b
        baseb.append((total >> bits) % (1 << b))
    return baseb


class Adrs:
    """An address (section 4.2) with the member functions of table 1."""

    def __init__(self, value=bytes(32)):
        self.value = bytearray(value)

    def copy(self):
        return Adrs(self.value)

    def set_layer_address(self, layer):
        self.value[0:4] = layer.to_bytes(4, "big")

    def set_tree_address(self, tree):
        self.value[4:16] = tree.to_bytes(12, "big")

    def set_type_and_clear(self, kind):
        self.value[16:32] = kind.to_bytes(4, "big") + bytes(12)

    def set_key_pair_address(self, i):
        self.value[20:24] = i.to_bytes(4, "big")

    def set_chain_address(self, i):
        self.value[24:28] = i.to_bytes(4, "big")

    def set_tree_height(self, i):
        self.value[24:28] = i.to_bytes(4, "big")

    def set_hash_address(self, i):
        self.value[28:32] = i.to_bytes(4, "big")

    def set_tree_index(self, i):
        self.value[28:32] = i.to_bytes(4, "big")

    def get_key_pair_address(self):
        return int.from_bytes(self.value[20:24], "big")

    def get_tree_index(self):
        return int.from_bytes(self.value[28:32], "big")


# The functions of section 11.1.

def h_msg(r, pk_seed, pk_root, m):
    return shake_256(r + pk_seed + pk_root + m).digest(M)


def prf(pk_seed, sk_seed, adrs):
    return shake_256(pk_seed + adrs.value + sk_seed).digest(N)


def prf_msg(sk_prf, opt_rand, m):
    return shake_256(sk_prf + opt_rand + m).digest(N)


def f(pk_seed, adrs, m1):
    return shake_256(pk_seed + adrs.value + m1).digest(N)


def h(pk_seed, adrs, m2):
    return shake_256(pk_seed + adrs.value + m2).digest(N)


def t_l(pk_seed, adrs, ml):
    return shake_256(pk_seed + adrs.value + ml).digest(N)


def chain(x, i, s, pk_seed, adrs):
    """Algorithm 5."""
    tmp = x
    for j in range(i, i + s):
        adrs.set_hash_address(j)
        tmp = f(pk_seed, adrs, tmp)
    return tmp


def wots_pk_gen(sk_seed, pk_seed, adrs):
    """Algorithm 6."""
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(WOTS_PRF)
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    tmp = b""
    for i in range(LEN):
        sk_adrs.set_chain_address(i)
        sk = prf(pk_seed, sk_seed, sk_adrs)
        adrs.set_chain_address(i)
        tmp += chain(sk, 0, W - 1, pk_seed, adrs)
    wotspk_adrs = adrs.copy()
    wotspk_adrs.set_type_and_clear(WOTS_PK)
    wotspk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return t_l(pk_seed, wotspk_adrs, tmp)


def wots_digits(m):
    """Lines 1 to 7 of algorithms 7 and 8."""
    csum = 0
    msg = base_2b(m, LGW, LEN1)
    for i in range(LEN1):
        csum = csum + W - 1 - msg[i]
    csum <<= (8 - ((LEN2 * LGW) % 8)) % 8
    return msg + base_2b(to_byte(csum, (LEN2 * LGW + 7) // 8), LGW, LEN2)


def wots_sign(m, sk_seed, pk_seed, adrs):
    """Algorithm 7."""
    msg = wots_digits(m)
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(WOTS_PRF)
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    sig = b""
    for i in range(LEN):
        sk_adrs.set_chain_address(i)
        sk = prf(pk_seed, sk_seed, sk_adrs)
        adrs.set_chain_address(i)
        sig += chain(sk, 0, msg[i], pk_seed, adrs)
    return sig


def wots_pk_from_sig(sig, m, pk_seed, adrs):
    """Algorithm 8."""
    msg = wots_digits(m)
    tmp = b""
    for i in range(LEN):
        adrs.set_chain_address(i)
        tmp += chain(sig[i * N:(i + 1) * N], msg[i], W - 1 - msg[i], pk_seed, adrs)
    wotspk_adrs = adrs.copy()
    wotspk_adrs.set_type_and_clear(WOTS_PK)
    wotspk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return t_l(pk_seed, wotspk_adrs, tmp)


def xmss_node(sk_seed, i, z, pk_seed, adrs):
    """Algorithm 9."""
    if z == 0:
        adrs.set_type_and_clear(WOTS_HASH)
        adrs.set_key_pair_address(i)
        return wots_pk_gen(sk_seed, pk_seed, adrs)
    lnode = xmss_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
    rnode = xmss_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
    adrs.set_type_and_clear(TREE)
    adrs.set_tree_height(z)
    adrs.set_tree_index(i)
    return h(pk_seed, adrs, lnode + rnode)


def xmss_sign(m, sk_seed, idx, pk_seed, adrs):
    """Algorithm 10."""
    auth = b""
    for j in range(HP):
        k = (idx >> j) ^ 1
        auth += xmss_node(sk_seed, k, j, pk_seed, adrs)
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.set_key_pair_address(idx)
    sig = wots_sign(m, sk_seed, pk_seed, adrs)
    return sig + auth


def xmss_pk_from_sig(idx, sig_xmss, m, pk_seed, adrs):
    """Algorithm 11."""
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.set_key_pair_address(idx)
    sig = sig_xmss[0:LEN * N]
    auth = sig_xmss[LEN * N:(LEN + HP) * N]
    node = wots_pk_from_sig(sig, m, pk_seed, adrs)
    adrs.set_type_and_clear(TREE)
    adrs.set_tree_index(idx)
    for k in range(HP):
        adrs.set_tree_height(k + 1)
        if (idx >> k) % 2 == 0:
            adrs.set_tree_index(adrs.get_tree_index() // 2)
            node = h(pk_seed, adrs, node + auth[k * N:(k + 1) * N])
        else:
            adrs.set_tree_index((adrs.get_tree_index() - 1) // 2)
            node = h(pk_seed, adrs, auth[k * N:(k + 1) * N] + node)
    return node


def ht_sign(m, sk_seed, pk_seed, idx_tree, idx_leaf):
    """Algorithm 12."""
    adrs = Adrs()
    adrs.set_tree_address(idx_tree)
    sig_tmp = xmss_sign(m, sk_seed, idx_leaf, pk_seed, adrs)
    sig_ht = sig_tmp
    root = xmss_pk_from_sig(idx_leaf, sig_tmp, m, pk_seed, adrs)
    for j in range(1, D):
        idx_leaf = idx_tree % (1 << HP)
        idx_tree >>= HP
        adrs.set_layer_address(j)
        adrs.set_tree_address(idx_tree)
        sig_tmp = xmss_sign(root, sk_seed, idx_leaf, pk_seed, adrs)
        sig_ht += sig_tmp
        if j < D - 1:
            root = xmss_pk_from_sig(idx_leaf, sig_tmp, root, pk_seed, adrs)
    return sig_ht


def ht_verify(m, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root):
    """Algorithm 13."""
    adrs = Adrs()
    adrs.set_tree_address(idx_tree)
    sig_tmp = sig_ht[0:(HP + LEN) * N]
    node = xmss_pk_from_sig(idx_leaf, sig_tmp, m, pk_seed, adrs)
    for j in range(1, D):
        idx_leaf = idx_tree % (1 << HP)
        idx_tree >>= HP
        adrs.set_layer_address(j)
        adrs.set_tree_address(idx_tree)
        sig_tmp = sig_ht[j * (HP + LEN) * N:(j + 1) * (HP + LEN) * N]
        node = xmss_pk_from_sig(idx_leaf, sig_tmp, node, pk_seed, adrs)
    return node == pk_root


def fors_sk_gen(sk_seed, pk_seed, adrs, idx):
    """Algorithm 14."""
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(FORS_PRF)
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    sk_adrs.set_tree_index(idx)
    return prf(pk_seed, sk_seed, sk_adrs)


def fors_node(sk_seed, i, z, pk_seed, adrs):
    """Algorithm 15."""
    if z == 0:
        sk = fors_sk_gen(sk_seed, pk_seed, adrs, i)
        adrs.set_tree_height(0)
        adrs.set_tree_index(i)
        return f(pk_seed, adrs, sk)
    lnode = fors_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
    rnode = fors_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
    adrs.set_tree_height(z)
    adrs.set_tree_index(i)
    return h(pk_seed, adrs, lnode + rnode)


def fors_sign(md, sk_seed, pk_seed, adrs):
    """Algorithm 16."""
    sig_fors = b""
    indices = base_2b(md, A, K)
    for i in range(K):
        sig_fors += fors_sk_gen(sk_seed, pk_seed, adrs, (i << A) + indices[i])
        for j in range(A):
            s = (indices[i] >> j) ^ 1
            sig_fors += fors_node(sk_seed, (i << (A - j)) + s, j, pk_seed, adrs)
    return sig_fors


def fors_pk_from_sig(sig_fors, md, pk_seed, adrs):
    """Algorithm 17."""
    indices = base_2b(md, A, K)
    root = b""
    for i in range(K):
        sk = sig_fors[i * (A + 1) * N:(i * (A + 1) + 1) * N]
        adrs.set_tree_height(0)
        adrs.set_tree_index((i << A) + indices[i])
        node = f(pk_seed, adrs, sk)
        auth = sig_fors[(i * (A + 1) + 1) * N:(i + 1) * (A + 1) * N]
        for j in range(A):
            adrs.set_tree_height(j + 1)
            if (indices[i] >> j) % 2 == 0:
                adrs.set_tree_index(adrs.get_tree_index() // 2)
                node = h(pk_seed, adrs, node + auth[j * N:(j + 1) * N])
            else:
                adrs.set_tree_index((adrs.get_tree_index() - 1) // 2)
                node = h(pk_seed, adrs, auth[j * N:(j + 1) * N] + node)
        root += node
    forspk_adrs = adrs.copy()
    forspk_adrs.set_type_and_clear(FORS_ROOTS)
    forspk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return t_l(pk_seed, forspk_adrs, root)


def slh_keygen_internal(sk_seed, sk_prf, pk_seed):
    """Algorithm 18. Returns (SK, PK)."""
    adrs = Adrs()
    adrs.set_layer_address(D - 1)
    pk_root = xmss_node(sk_seed, 0, HP, pk_seed, adrs)
    return sk_seed + sk_prf + pk_seed + pk_root, pk_seed + pk_root


def split_digest(digest):
    """Lines 6 to 10 of algorithm 19, which are lines 9 to 13 of algorithm 20."""
    md_len = (K * A + 7) // 8
    tree_len = (H - H // D + 7) // 8
    leaf_len = (H // D + 7) // 8
    md = digest[0:md_len]
    tmp_idx_tree = digest[md_len:md_len + tree_len]
    tmp_idx_leaf = digest[md_len + tree_len:md_len + tree_len + leaf_len]
    idx_tree = to_int(tmp_idx_tree, tree_len) % (1 << (H - H // D))
    idx_leaf = to_int(tmp_idx_leaf, leaf_len) % (1 << (H // D))
    return md, idx_tree, idx_leaf


def slh_sign_internal(m, sk, addrnd=None):
    """Algorithm 19. Without addrnd it is the deterministic variant."""
    sk_seed, sk_prf, pk_seed, pk_root = (sk[i * N:(i + 1) * N] for i in range(4))
    adrs = Adrs()
    opt_rand = pk_seed if addrnd is None else addrnd
    r = prf_msg(sk_prf, opt_rand, m)
    sig = r
    digest = h_msg(r, pk_seed, pk_root, m)
    md, idx_tree, idx_leaf = split_digest(digest)
    adrs.set_tree_address(idx_tree)
    adrs.set_type_and_clear(FORS_TREE)
    adrs.set_key_pair_address(idx_leaf)
    sig_fors = fors_sign(md, sk_seed, pk_seed, adrs)
    sig += sig_fors
    pk_fors = fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
    sig += ht_sign(pk_fors, sk_seed, pk_seed, idx_tree, idx_leaf)
    return sig


def slh_verify_internal(m, sig, pk):
    """Algorithm 20."""
    if len(sig) != (1 + K * (1 + A) + H + D * LEN) * N:
        return False
    pk_seed, pk_root = pk[0:N], pk[N:2 * N]
    adrs = Adrs()
    r = sig[0:N]
    sig_fors = sig[N:(1 + K * (1 + A)) * N]
    sig_ht = sig[(1 + K * (1 + A)) * N:(1 + K * (1 + A) + H + D * LEN) * N]
    digest = h_msg(r, pk_seed, pk_root, m)
    md, idx_tree, idx_leaf = split_digest(digest)
    adrs.set_tree_address(idx_tree)
    adrs.set_type_and_clear(FORS_TREE)
    adrs.set_key_pair_address(idx_leaf)
    pk_fors = fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
    return ht_verify(pk_fors, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root)


def slh_sign(m, ctx, sk, addrnd=None):
    """Algorithm 22, with the randomness as an argument."""
    if len(ctx) > 255:
        return None
    m_prime = to_byte(0, 1) + to_byte(len(ctx), 1) + ctx + m
    return slh_sign_internal(m_prime, sk, addrnd)


def slh_verify(m, sig, ctx, pk):
    """Algorithm 24."""
    if len(ctx) > 255:
        return False
    m_prime = to_byte(0, 1) + to_byte(len(ctx), 1) + ctx + m
    return slh_verify_internal(m_prime, sig, pk)


# The cases of NIST come from github.com/usnistgov/ACVP-Server, directory
# gen-val/json-files, files SLH-DSA-keyGen-FIPS205/internalProjection.json
# and SLH-DSA-sigGen-FIPS205/internalProjection.json. They are the test
# groups of SLH-DSA-SHAKE-256s: every case of key generation, and the cases
# of pure signing through the external interface whose messages are short.
# tcId is the number of the case in its file.

# tcId, skSeed || skPrf || pkSeed, pk.
NIST_KEYGEN = (
    (91,
     "ff5f8fb96649e664d83377719c089390af3372b8ce8fb1cdb5bc309ffa4c5b9c"
     "3efb56e7b995742825b3e54f49c262beea0e448d0acd9c583895a7d43f73d755"
     "0251db115f174d2470af15cc57a75ed71f4a28a9d544cffee9dbf3ffe1788f52",
     "0251db115f174d2470af15cc57a75ed71f4a28a9d544cffee9dbf3ffe1788f52"
     "343f3c942f389822cb5db8c5fc21e4e7fb7b5becd5b1f1655c8db8755af5b4d6"),
    (92,
     "6a2d33a6383469b29549837bf414eb96e9dc4951cf8ef0bd350650b08a71d627"
     "8a8fcd1b46d8db8ca348a091e8cf3ea2b5e8fd35b1ce222814649ce36cb93407"
     "5af81ec307df15ec67d9456367967f80b45f98b458cbff86f90570901dc824c2",
     "5af81ec307df15ec67d9456367967f80b45f98b458cbff86f90570901dc824c2"
     "bbfa709f797658ef460ff8b870011786a811fabed1e5946aa1d9ddf9f4a55d10"),
    (93,
     "83ba0677915f79295e8569b3cbde45394350e2b557e3194f2273b2f6ae04677c"
     "49aae2527c84a6e212720889fc4f0db6d4d5281fff8ddb6e77d2a9ae3f4838fc"
     "8c245624085c35c6f3fabeb769da8ba4013e85dbd75d6672909411997c5a5f5e",
     "8c245624085c35c6f3fabeb769da8ba4013e85dbd75d6672909411997c5a5f5e"
     "e024fc5fea70c7ea37aab09d77d1cc60da4756975adac1a98be97e00dedd3bfe"),
    (94,
     "3bb479f6e5fdbfebde2aa8d449c42bacc535d6875221931e8141d86aaad40bf5"
     "a58a5cdbabbef5e14d572dd49e7be52ba706f46a4368c4bb243e5793a9d1ed6e"
     "5f4893989ec88495416616fe10ba56b9f674e73f0f8da0ed54318b0599e3e5df",
     "5f4893989ec88495416616fe10ba56b9f674e73f0f8da0ed54318b0599e3e5df"
     "7fa98d331dbb564a14b04ba946d9be994d4851279779fc1964e465704cdda03d"),
    (95,
     "7825bda3b4bb73fd55d2705ecb6468684f10d28929681060b5c9e2256427e253"
     "a2121426b267d110e34af1559ae4ed8c5d843d76d492a4eb65caf51ccde4402e"
     "d63f178e4abd00f63d238ad8b5285eeec0defddeb9e0fe9e723243ee49faf0eb",
     "d63f178e4abd00f63d238ad8b5285eeec0defddeb9e0fe9e723243ee49faf0eb"
     "7a0300fcbefd08b5a1590c64d38d3152790c20c3ffa8a02296ad69aad028f859"),
    (96,
     "8d76b462b6201f946b4b188802ac01457655752e0a6bdadaeb5b4db4e765dac2"
     "2689a42c9453fa8ea97d0a06a537da98de80af3093b8b918f902b234c097ceab"
     "73cd6d5f3a32ed50a087d07c881d429ee43bb85fcee9b2ff924194de5f5edd63",
     "73cd6d5f3a32ed50a087d07c881d429ee43bb85fcee9b2ff924194de5f5edd63"
     "4699a7c1c039352f052100d57818abbba9247a2f33020e2764daf3b18b58acff"),
    (97,
     "b804a94ad22940821362e6bfe40b22e067af1987292ff9995c96dbb34b4633b5"
     "ef11c3b172c832d0ce83b4a5e7edaf8114d74d71414baee833caa485e3c1e07b"
     "258258dc5312f25dc7121dbc9a51146934a1209b10fcd7573be2cb58a6ad77f5",
     "258258dc5312f25dc7121dbc9a51146934a1209b10fcd7573be2cb58a6ad77f5"
     "0b2e8a8714efc3de3e07d7bdd97c28648c41a232e15d558a00c25fc21dc5ef14"),
    (98,
     "d089fb2e887125bd1ca972ca6e707662be0ec9dbf4799ed48160764f990c2a66"
     "d953d70429dbef81f461867ce3104fc5c8a583d3c2ff96b51f6e212c91864d81"
     "de1b45453c1091ecfb54a6eadec3a9803949e77233b8510741927c428d72a814",
     "de1b45453c1091ecfb54a6eadec3a9803949e77233b8510741927c428d72a814"
     "94e856777048bf0b3baa1451304f498f797655286db866caceb741252211e4c3"),
    (99,
     "e183e115d7d20fb388aef19986eeb16ffd43fa4c7b15ecea5aba5616e6a4a5bb"
     "0945e28406331cf7cab65469378042bebc7af5ce7534ac0e78f38c8f069e48d4"
     "2bf4ec59720ed39280774c60d3181695bdba38bced7875bde26d3d5c03a63469",
     "2bf4ec59720ed39280774c60d3181695bdba38bced7875bde26d3d5c03a63469"
     "f9952c260f4facf56558fd17ee44a17998a80c3cd8ccb8a0ba43f2f8e1c6c7a8"),
    (100,
     "ded926b88c6b187dff1f672ee668947adb257bc5a7c46df4bc7fe455c533c19f"
     "cd04f3793d4833a23784e8663e4ab700e921b41234e7e2ef2c8756ca51ac5b30"
     "fbb2490e96af75d747779bdb008c81f6c8ecea804cf73b0c2411d3ce6a76e693",
     "fbb2490e96af75d747779bdb008c81f6c8ecea804cf73b0c2411d3ce6a76e693"
     "6b0ccb98567234b40cec8006cdda7a988d1b6f446638f2976befc6f798dece44"),
)
# tcId, sk, message, context, additionalRandomness if the case is hedged,
# SHAKE256 of the signature.
NIST_SIGGEN = (
    (252,
     "cf4e8b85e8c928e53aa372bdba1ee190f693f05815ffd5bd72e20b4b110f0ad8"
     "32ecfa42232bd46765e6fe939719d9a79eb03659f9a774181fc8c0abe408304c"
     "1edda595d67da3494e3cb771ab402a77afe0a9ca49a2fe18cf4aaee728c93087"
     "3df08068bd056b9c6fa1343b2bcf54cd82723cbda82718012edd43fd2aa48929",
     "87",
     "bc06f3155a65390150893fb890dbcfc2cbf2185b7520ab6321e2599b376322e7"
     "d9cc3a5437a51becc8e80969d140417edb070db7edc6edf65b2abb755101ea59"
     "f211f9d15aaac9d8aa05226217068ddd58aa9d21bc15f8d29e94fe017ec5f2ea"
     "4b206f5f1d99297828cacde5988c8a592b3a3b43ec35796270166b8322f2a377"
     "ebbaefa260b91793ee8957367769e9091821f3213ddea53ac2d019352c17017f"
     "00444e8196a27b1e5b782191703c32894c979a2471a3bc3a3c8545dbd8720b0f"
     "1ac872aaf235a1b24664c5fa18e2c008acf1a838261c4773ee41b73755c18321"
     "723a743144de7bf4d0c141b917ab7cf4bd9b9d5c947e4a8ef9b7886d297274",
     None,
     "d433243e4ee3280dada892f606da5096fd8d388b24461b8edd10f3cff700409f"
     "b3bb3999ae508cfb901ddae1967a9446babe1168c94ff48668ff705b9037d71e"),
    (566,
     "8082c742fb4319f681f3840c472eb9eb42d488c77e9d265ee21dab7e15176882"
     "979f2268641e9574fdc902281ac11726041a07ee88b1af0e373b43e981711cd5"
     "ecced624530c7452d25767052bd43efeef926ad25c39f77da7585216aba91da3"
     "e80af00af4b54572bfd881316378573c9b05abaa3107aa6fc19a6aacd7b7aa4b",
     "0f",
     "54b272047909b7dd30b1ad83358db3435873cea071a6064dd9d69e4083711f7d"
     "09f697ba8e4b16870aa8889c9fa470f5510249e50825caeb6c00508f90c186b8"
     "4d4c28a6820445a259d7c63c92734d2a652f02092a6cc9319c1abed3ee6f5ed1"
     "e41a",
     "dad55c9589a5406ed085c009064bf3a2b86a37e19552ca9a56107fd8c68b1cd4",
     "c9d7ac77ba18428479ce632fc5b3227bbb540ddfba6440007c860f5c9f362e24"
     "0f144e409c130bb79f2b4fe08d4808d2f26f18e194a72ad1a0d56f591837dae8"),
    (570,
     "3dc086d99757bb96144aac2711d6504ca64f1b5bb89b37a3c380ac42849c5253"
     "1ceae95487ed8808a7b3c486443dfef15275cc25d2638772f675e69a8e4177f5"
     "89a1eef9118699c431b77c49daa50546c9ee7848a09ee0db650cc0dae3c35d76"
     "f06083882359f25a6664011916e0b9bff034ce0a4c50c92aedc36c4ab00ac137",
     "a569d7f230789109c75b469d",
     "6d8593e56126cdc28c6372745c1010667c6af7f53772782262738d4651acd578"
     "f63bb10c121371e8758db4bf261c0102143fec6cfa3a401f91a5f9d30f434f41"
     "2399905e1325",
     "8e7c1267788f1f710581dea1fbac9707f17f55424704ba8e75ceed4097824405",
     "9593108a785d2c86e739d87355d51fbdd232230ee093b3b52af8fc872fd692ac"
     "e529a163d83b533ac94a13469b6f347abe2dba5ee74fea4e583cdec5b489a2d1"),
)


def pattern(length, start=0):
    """Bytes of the pattern that the cases made here take their inputs from."""
    return bytes((167 * i + 13) & 0xff for i in range(start, start + length))


def pack(indices):
    """The bytes that base_2b splits into these FORS indices."""
    bits = "".join(f"{index:0{A}b}" for index in indices)
    bits += "0" * (-len(bits) % 8)
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def tree_adrs(layer, tree):
    adrs = Adrs()
    adrs.set_layer_address(layer)
    adrs.set_tree_address(tree)
    return adrs


def wots_adrs(layer, tree, key_pair):
    adrs = tree_adrs(layer, tree)
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.set_key_pair_address(key_pair)
    return adrs


def c_hex(data, indent):
    text = data.hex()
    lines = [text[i:i + 64] for i in range(0, len(text), 64)] or [""]
    return ("\n" + " " * indent).join(f'"{line}"' for line in lines)


def c_string(name, data):
    return f"static const char {name}[] =\n    {c_hex(data, 4)};\n"


def c_fields(*fields):
    return "    {" + ",\n     ".join(fields) + "},"


def signature_hash(signature):
    return shake_256(signature).digest(64)


# The seeds of the cases that test the parts of the scheme one by one.
PARTS_SK_SEED = pattern(N, 1000)
PARTS_PK_SEED = pattern(N, 1100)

# Where the WOTS+ cases are in the hypertree. The tree fills the 7 bytes
# that an index of a tree can have.
WOTS_LAYER = 5
WOTS_TREE = 0x0123456789abcd
WOTS_KEY_PAIR = 200
# The first of eight consecutive key pairs whose public keys are given.
WOTS_LEAVES = 16

# Messages whose digits put the hash chains at their extremes: all of the
# first step, all of the last, alternating, one chain a step short, and
# digits of every value.
WOTS_MESSAGES = (
    bytes(N),
    bytes([0xff]) * N,
    bytes([0x0f]) * N,
    bytes([0xf0]) * N,
    bytes([0xff]) * (N - 1) + bytes([0xfe]),
    pattern(N, 3000),
)

# (layer, tree, leaf, message): the first and the last key of a tree, and
# one inside.
XMSS_CASES = (
    (0, 0, 0, bytes(N)),
    (HP - 1, 0, 255, bytes([0xff]) * N),
    (0, (1 << (H - HP)) - 1, 100, pattern(N, 3100)),
)

# Message digests: all zeros, all ones, and one that selects the values
# next to the borders of the parts that trees are computed in.
DIGESTS = (
    bytes(M),
    bytes([0xff]) * M,
    pack([0, 1, 7, 8, 255, 256, 257, 511, 512, 4095, 4096, 8191, 8192, 8193, 12345, 16127,
          16128, 16129, 16376, 16382, 16383, 9]) + bytes.fromhex("0123456789abcd80"),
)


def check_nist():
    """The transcription must give the answers of NIST before it gives any of its own."""
    for _, seed, pk in NIST_KEYGEN:
        seed = bytes.fromhex(seed)
        sk, computed = slh_keygen_internal(seed[0:N], seed[N:2 * N], seed[2 * N:3 * N])
        assert computed == bytes.fromhex(pk) and sk == seed + computed[N:]
    for _, sk, message, context, addrnd, expected in NIST_SIGGEN:
        sk, message, context = (bytes.fromhex(x) for x in (sk, message, context))
        addrnd = None if addrnd is None else bytes.fromhex(addrnd)
        signature = slh_sign(message, context, sk, addrnd)
        assert signature_hash(signature) == bytes.fromhex(expected)
        assert slh_verify(message, signature, context, sk[2 * N:])


def main():
    check_nist()

    print("// Copyright (c) 2026 Kristian Pilatovich")
    print("// Distributed under the MIT software license, see the accompanying")
    print("// file LICENSE or https://opensource.org/license/mit.")
    print()
    print("// Known answers for slhdsa_tests.c and slhdsa_parts_tests.c, written by")
    print("// slhdsa_vectors.py from the ACVP test vectors of NIST and a transcription of")
    print("// FIPS 205. Do not edit; run the script again.")
    print()
    print("#ifndef TEST_SLHDSA_VECTORS_H")
    print("#define TEST_SLHDSA_VECTORS_H")
    print()
    print("#include <stddef.h>")
    print("#include <stdint.h>")
    print()
    print("// Byte strings are in hex. A signature is given by its SHAKE256 of 64 bytes.")
    print()
    print("// Key generation: a seed and its public key. The secret key is the seed")
    print("// followed by the second half of the public key.")
    print("struct slhdsa_keygen_vector {")
    print("    const char *seed;")
    print("    const char *pk;")
    print("};")
    print()
    print("static const struct slhdsa_keygen_vector slhdsa_keygen_vectors[] = {")
    for tc_id, seed, pk in NIST_KEYGEN:
        print(f"    // NIST, tcId {tc_id}.")
        print(c_fields(c_hex(bytes.fromhex(seed), 5), c_hex(bytes.fromhex(pk), 5)))
    print("};")
    print()

    print("// Signing. addrnd is empty for the deterministic variant.")
    print("struct slhdsa_sign_vector {")
    print("    const char *sk;")
    print("    const char *message;")
    print("    const char *context;")
    print("    const char *addrnd;")
    print("    const char *signature;")
    print("};")
    print()
    print("static const struct slhdsa_sign_vector slhdsa_sign_vectors[] = {")
    for tc_id, sk, message, context, addrnd, expected in NIST_SIGGEN:
        print(f"    // NIST, tcId {tc_id}.")
        print(c_fields(*(c_hex(bytes.fromhex(x or ""), 5)
                         for x in (sk, message, context, addrnd, expected))))
    own = (
        ("A message longer than a context can be, without a context.",
         pattern(3 * N), pattern(300, 500), b"", None),
        ("No message and no context, hedged.",
         pattern(3 * N, 3 * N), b"", b"", pattern(N, 900)),
    )
    for title, seed, message, context, addrnd in own:
        sk, pk = slh_keygen_internal(seed[0:N], seed[N:2 * N], seed[2 * N:3 * N])
        signature = slh_sign(message, context, sk, addrnd)
        assert slh_verify(message, signature, context, pk)
        print(f"    // {title}")
        print(c_fields(*(c_hex(x, 5) for x in (sk, message, context, addrnd or b"",
                                               signature_hash(signature)))))
    print("};")
    print()

    print("// The seeds of the cases below, which test the parts of the scheme one by one,")
    print("// and the public key of the top tree that they give.")
    print(c_string("slhdsa_parts_sk_seed", PARTS_SK_SEED))
    print(c_string("slhdsa_parts_pk_seed", PARTS_PK_SEED))
    parts_root = xmss_node(PARTS_SK_SEED, 0, HP, PARTS_PK_SEED, tree_adrs(D - 1, 0))
    print(c_string("slhdsa_parts_root", parts_root))

    print("// WOTS+, for one key pair of one tree. For each message: its signature, and")
    print("// the public key that the message leads to from a signature made of the bytes")
    print("// 167 * i + 13 modulo 256.")
    print("enum {")
    print(f"    SLHDSA_WOTS_LAYER = {WOTS_LAYER},")
    print(f"    SLHDSA_WOTS_KEY_PAIR = {WOTS_KEY_PAIR},")
    print(f"    SLHDSA_WOTS_LEAVES = {WOTS_LEAVES},")
    print("};")
    print()
    print(f"static const uint64_t slhdsa_wots_tree = 0x{WOTS_TREE:014x};")
    print()
    print("struct slhdsa_wots_vector {")
    print("    const char *message;")
    print("    const char *signature;")
    print("    const char *pk;")
    print("};")
    print()
    print("static const struct slhdsa_wots_vector slhdsa_wots_vectors[] = {")
    for message in WOTS_MESSAGES:
        signature = wots_sign(message, PARTS_SK_SEED, PARTS_PK_SEED,
                              wots_adrs(WOTS_LAYER, WOTS_TREE, WOTS_KEY_PAIR))
        pk = wots_pk_from_sig(pattern(LEN * N), message, PARTS_PK_SEED,
                              wots_adrs(WOTS_LAYER, WOTS_TREE, WOTS_KEY_PAIR))
        own_pk = wots_pk_from_sig(signature, message, PARTS_PK_SEED,
                                  wots_adrs(WOTS_LAYER, WOTS_TREE, WOTS_KEY_PAIR))
        assert own_pk == wots_pk_gen(PARTS_SK_SEED, PARTS_PK_SEED,
                                     wots_adrs(WOTS_LAYER, WOTS_TREE, WOTS_KEY_PAIR))
        print(c_fields(c_hex(message, 5), c_hex(signature_hash(signature), 5), c_hex(pk, 5)))
    print("};")
    print()
    print("// The public keys of the key pairs SLHDSA_WOTS_LEAVES to SLHDSA_WOTS_LEAVES + 7 of")
    print("// that tree, and of key pair SLHDSA_WOTS_KEY_PAIR.")
    print("static const char *const slhdsa_wots_leaves[] = {")
    for key_pair in range(WOTS_LEAVES, WOTS_LEAVES + 8):
        pk = wots_pk_gen(PARTS_SK_SEED, PARTS_PK_SEED, wots_adrs(WOTS_LAYER, WOTS_TREE, key_pair))
        print(f'    "{pk.hex()}",')
    print("};")
    print()
    pk = wots_pk_gen(PARTS_SK_SEED, PARTS_PK_SEED, wots_adrs(WOTS_LAYER, WOTS_TREE, WOTS_KEY_PAIR))
    print(c_string("slhdsa_wots_pk", pk))

    print("// XMSS: the signature of a message by one key of one tree, and the public key")
    print("// of the tree.")
    print("struct slhdsa_xmss_vector {")
    print("    unsigned layer;")
    print("    uint64_t tree;")
    print("    unsigned leaf;")
    print("    const char *message;")
    print("    const char *signature;")
    print("    const char *root;")
    print("};")
    print()
    print("static const struct slhdsa_xmss_vector slhdsa_xmss_vectors[] = {")
    for layer, tree, leaf, message in XMSS_CASES:
        signature = xmss_sign(message, PARTS_SK_SEED, leaf, PARTS_PK_SEED, tree_adrs(layer, tree))
        root = xmss_pk_from_sig(leaf, signature, message, PARTS_PK_SEED, tree_adrs(layer, tree))
        assert root == xmss_node(PARTS_SK_SEED, 0, HP, PARTS_PK_SEED, tree_adrs(layer, tree))
        print(c_fields(f"{layer}, 0x{tree:014x}, {leaf}", c_hex(message, 5),
                       c_hex(signature_hash(signature), 5), c_hex(root, 5)))
    print("};")
    print()

    print("// A message digest, what it splits into, and what a signature is made of from")
    print("// there: the FORS signature, the FORS public key, and the signature of that key")
    print("// by the hypertree, which leads to the public key above.")
    print("struct slhdsa_digest_vector {")
    print("    const char *digest;")
    print(f"    uint16_t indices[{K}];")
    print("    uint64_t tree;")
    print("    unsigned leaf;")
    print("    const char *fors;")
    print("    const char *pk;")
    print("    const char *hypertree;")
    print("};")
    print()
    print("static const struct slhdsa_digest_vector slhdsa_digest_vectors[] = {")
    for digest in DIGESTS:
        assert len(digest) == M
        md, idx_tree, idx_leaf = split_digest(digest)
        indices = base_2b(md, A, K)
        adrs = tree_adrs(0, idx_tree)
        adrs.set_type_and_clear(FORS_TREE)
        adrs.set_key_pair_address(idx_leaf)
        fors = fors_sign(md, PARTS_SK_SEED, PARTS_PK_SEED, adrs)
        pk = fors_pk_from_sig(fors, md, PARTS_PK_SEED, adrs)
        hypertree = ht_sign(pk, PARTS_SK_SEED, PARTS_PK_SEED, idx_tree, idx_leaf)
        assert ht_verify(pk, hypertree, PARTS_PK_SEED, idx_tree, idx_leaf, parts_root)
        rows = [", ".join(str(index) for index in indices[i:i + 11]) for i in range(0, K, 11)]
        print(c_fields(c_hex(digest, 5), "{" + ",\n      ".join(rows) + "}",
                       f"0x{idx_tree:014x}, {idx_leaf}", c_hex(signature_hash(fors), 5),
                       c_hex(pk, 5), c_hex(signature_hash(hypertree), 5)))
    print("};")
    print()
    print("#endif")


if __name__ == "__main__":
    main()
