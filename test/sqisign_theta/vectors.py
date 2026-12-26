#!/usr/bin/env python3
# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""Writes vectors.h, the known answers of the tests of SQIsign's isogenies
in dimension two.

The answers are from a model that shares nothing with the code under test:
the numbers of the field are whole numbers of Python, and every function
here is written after the code of the authors of SQIsign and read against
their specification (version 3.0, section 4.5). With the model of the
curves it verifies the known answers of the submission to NIST that are
copied here, before it gives any answer of its own: the kernels of the
tests are those of these signatures, as they are and changed.

Usage: vectors.py > vectors.h
"""

import os
import sys
from hashlib import shake_256

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from sqisign_curve import vectors as curve  # noqa: E402

field = curve.field
P = curve.P
ZERO = curve.ZERO
ONE = curve.ONE
add = curve.add
sub = curve.sub
neg = curve.neg
mul = curve.mul
sqr = curve.sqr
inv = curve.inv
times_i = curve.times_i
inv_many = curve.inv_many
a24_of = curve.a24_of
xdbl = curve.xdbl
xdbladd = curve.xdbladd
is_two_torsion = curve.is_two_torsion
theta_to_montgomery = curve.theta_to_montgomery

LAMBDA = 256
RESPONSE = 400

# The first records of KAT/PQCsignKAT_549_SQIsign_p664_17.rsp of the
# submission, as it stands in github.com/SQISign/the-sqisign at commit
# 4392da5: a public key, a signature and the message that it signs.
KNOWN = (
    (  # record 0
        "549bb0a2966d55e5941b657e68f19f568e410cc9eb7a3d404b0c14a9fb232c53258d19e6b62d609dab05"
        "62115954074551bce47a2d155d73362805100db9f0c09b98390ca19e65068a0a162efa919b3ac0076907"
        "5a4f55f8c80cb15b8111727cc0c522bb3fba1f8fefe573060623999270501c9f10bda692de97e4578deb"
        "50f7da513e3214112f47e6d198dd4274c4468934df5de2774b1c98a8fe1d1c030b8797568b209965b110"
        "08",
        "8c18127b477ffd59bea23a07a4d02a4d6c9086111d98f1c5dc50f3e4bdcec99e58203f23ba2285361588"
        "43171e10b7be4f822ef0fdcd2690f30b75906c798921fa2fda66c958279a3dc11e21bbf5e46885710b06"
        "621f6e89e7df3b12ec4b01d61f91e84b30398f48fd6aeae35c66d5b866c58d74a635298d84d82736c523"
        "90375d5eb3b9e474015a5a68af3a941e7b2c2ba475d7a9c779cf7f726f4b8d13972b28e093d4ff568310"
        "f537975ebc41683b45b1213ba8f75619507422077aba77d2ba8535f91dec6e94619ab005855923a7ed98"
        "a193354499831ad90141fa3e2307401a680e49198aa71ddb22a7a9b105b3f74dfebdab6231df2b3df40d"
        "e17da57c08b9290c9f766c029c81b7680e026a60b558ebda84b289c4068031aaf840c1de3ea212177ed3"
        "09c8f719d2383230f14654cd64d1f0ec0ebaef2c13afed1c02460205c212a2849877f8cf34134b7f9562"
        "0b5b3137ce3afe8f71e6d965c8cedd7d0a38510f098d07a6a8eeec98ca65862eee6c4902eda308a9a18d"
        "b4d16e0869ad9c8648eb79e64952f77d07161092696e49d214710225",
        "d81c4d8d734fcbfbeade3d3f8a039faa2a2c9957e835ad55b22e75bf57bb556ac8"),
    (  # record 1
        "7589bde8c4973062b52a3cbe63fa9a373c8850be54996e5be112c8014098bbd4689c45384237859812ad"
        "ff46c6cf03b4ccaa6067f180a6fcd41ca7a80824b382d6344f8af5fd517ee7b3e850969b38f02cadb40a"
        "ce0e974d32bf1f99a80a5436be8ed66750a60930af3049d12effa2bae36cfe48a19d42d574a1eada4457"
        "fe29570318472d7337187dad518084e30d082718ce747618c9859d6b0dfda4b18c5e654a5bb71c86ce0d"
        "11",
        "c11ec111eeb40e5c60688454d6d1793f69474d367cc265b4caaca19e678ffdbe43ed62be9dd15d3adae0"
        "a908270823035cba5482c2b4289832340acf6558d056aea2c5da457939bc9aa87fed8b5c32f239415002"
        "887fefe90f8436b5f8321efff4da874ae720d5e7258fe0315c6121ff64061b17642286a9c46acb4ff3b6"
        "d61d8d7ef554636e4818ef733a03e2ac7f8ca714a918a8f66ee03eeeb1b24c39e4654b23b2efe77f7210"
        "5a1418c5715685e71526a52f808774c5a3e21c645ef9741f6b37eff490e7df4159351d5f685a2448be50"
        "8db5cb233f2935e5019b4896e602b79dd9c3a49634c7f7474c049e899da2589509f295707609e84f7751"
        "834fef7339bcc03dc1a8765f0bc251fa0c00a7e64fe2152d94d18d6c5f7515cc41824b92cc5f19821730"
        "fa0a8abf49fd853a91d185653aad73b30f93f0eed1eba7f868d900f3ee2b65d39ab6d619d434e1dbc958"
        "fb88f82e7f9599d1e72d7c5b6d9efe28a68f20581381af3a7ecb3b9d48f7db0faaf42803ef0efadfa0f2"
        "9d98790327568f16ad5e7cd1df64301b75fef7bc49cc6e86f75c020a",
        "225d5ce2ceac61930a07503fb59f7c2f936a3e075481da3ca299a80f8c5df9223a073e7b90e02ebf98ca"
        "2227eba38c1ab2568209e46dba961869c6f83983b17dcd49"),
    (  # record 2
        "c788047d15cd186bebd6667ce2e3a162719453e403c82a4cbde0f86d1979b43d4ff35a0c325906fe199a"
        "5ec76c5cf980f7b552b6cf8bb1a188006f9099a21c6c261c588fe5bf82a8c97b3a5090496b9f507c0703"
        "d098398affc33d8cad64e4412e91eed6f2d726e2a91ab3831ed61526f9584585f146ec2933c75748bd16"
        "2cfc30db49b7acaee0f73db3235ba3a627bf0a952c2cecc03875cb4785c3dc84176155c5161b15fe930c"
        "02",
        "740482cfb1abd709984aa9bf7ce0e0689c5997caebc24211ec89999af3c5a8c8ce3fccf7bdc52f8619c8"
        "37b7e97300d5e0f7fbeafdbe28106da40bcd4481a0dae54451dd09096ed3ff7bb8051a47ab333deb5a0c"
        "3ad1ae965afab00374de013306d7d788bd8902d6f8c29ea5b9de8901cbaa58d1fbd76dd992849018db34"
        "5cbbf19938ae231ab27cef70f05b421868c79d1a12a65e99b419e908f6aa1aeec0fe7c819b96f07db010"
        "1cac843678b0f3ad7aaafeb1c52767d21b52e5308fb841015011df761065a8958a253386f305ea474ded"
        "097edb165dc12f9e00bd05f6a36cbe6133c4fcc18a16e6189e2f2e0a40f9c3481023f4dd560d618da92f"
        "fbcce369f2d6f956c3766f9f030a6cc1900135b2203bc007dffedf24351205be425c234f3c09898c0b2c"
        "3c3d7d6200627861534f92614e39c7a76e542819c1bceda0a41603c4527035c2f8d95163888912285aea"
        "43cc1670c81d01ac03e3fb8daaa33dd60937fca1c3e05bd8b84d9fdea1859cd9e657ab0368f995115d49"
        "8ff1b87f644c4a806609f3b110caddabc5b0a958fbef4878a72a2929",
        "2b8c4b0f29363eaee469a7e33524538aa066ae98980eaa19d1f10593203da2143b9e9e1973f7ff0e6c6a"
        "aa3c0b900e50d003412efe96deece3046d8c46bc7709228789775abdf56aed6416c90033780cb7a49848"
        "15da1b14660dcf34aa34bf82cebbcf"),
    (  # record 3
        "312f5a79d9105d9573357b3561f43225c9efc510bbba44bc4eb789fb6daf0fee96a0275d166efdbd672b"
        "22308242e1717846bb5dabe578a91106a1241bdf474ab706b406c6eaca750f82dd81f5964f7f9e61f406"
        "fa5e639f663e937b6f09c08cf36525fb65dc6b551c7bacffacf2ce26ae4267f48df253986d4eb3ca946e"
        "16010a2e01f10255fe72e982360208866dc06567062c369172f0212792752e3f6426cfd2d6629b201d0f"
        "0b",
        "4dee2ce5495a57f6a86db3388f41a5191958179a5a18faafa3353d0457a2cd009e9a99bfe76d1f0dded9"
        "81cd9b06b7e6f7766732105c2fe3dca7b3c8d2113cb760c74769e162d422bf63aca0c1e6ae5f79654c03"
        "0c055b03d68de004ceb045de018a001155b9895d17b6c90ee6670eaa747e6d0b5fb6a428870af0863300"
        "91a0335e17aa3f90c0b8df8f5ed5e77225913187777b7c7c8a7e032291e3c56dcd8d14fa91f7a6c7bb10"
        "b1801f7445f466c78449aa578403b62a4f5540d6855e1df16a62e55fa42dc5eb6104a88a2074b1f92de7"
        "87427cce0506c1c300b73f0de4179ec79a828f7b8c31c77482fb8f8d8491f22255d1e6c6cc68ea07ee95"
        "6e5acae362d67b54f0421069ad461b6245039f6ee5785b5e3821e358d2352da4d1e49df68d149f26088b"
        "850418223b1535b3f140df1a70fcd0dd8795756837cd1899451d02d850c197c5de8fb5e71811411f132c"
        "da35e2970cdd186d4206aeca941e985c01dfc588c2dcb865e9098a004699e1723e1f470213b35a3bb74b"
        "dfc4954dd14694be0b643a602db18141a0a3afde5b6ee9f093380b06",
        "2f7af5b52a046471efcd720c9384919be05a61cde8e8b01251c5ab885e820fd36ed9ff6fdf45783ec81a"
        "86728cbb74b426adff96123c08fac2bc6c58a9c0dd71761292262c65f20df47751f0831770a6bb7b3760"
        "bb7f5efffb6e11ac35f353a6f24400b80b287834e92c9cf0d3c949d6dca31b0b94e0e3312e8bd02174b1"
        "70c2ca9355fe"),
)


# Theta points are (x, y, z, t).

def hadamard(pt):
    x, y, z, t = pt
    t1, t2, t3, t4 = add(x, y), sub(x, y), add(z, t), sub(z, t)
    return (add(t1, t3), add(t2, t4), sub(t1, t3), sub(t2, t4))


def squares(pt):
    return tuple(sqr(c) for c in pt)


def to_squared_theta(pt):
    return hadamard(squares(pt))


def products(p, q):
    return tuple(mul(a, b) for a, b in zip(p, q))


def invert_point(pt):
    x, y, z, t = pt
    a, d = mul(x, y), mul(z, t)
    return (mul(y, d), mul(x, d), mul(t, a), mul(z, a))


class Structure:
    """theta_structure_t."""

    def __init__(self):
        self.inv_dual = None
        self.dbl_data = None
        self.inv_sqr = None
        self.precomputed = False

    def dual_null(self):
        tmp = mul(self.dbl_data[0], self.dbl_data[3])
        return (mul(tmp, self.dbl_data[1]), mul(tmp, self.dbl_data[2]), self.inv_dual[3],
                self.inv_dual[2])

    def double(self, pt):
        if not self.precomputed:
            self.inv_sqr = invert_point(to_squared_theta(self.dual_null()))
            self.precomputed = True
        out = squares(to_squared_theta(pt))
        out = hadamard(products(out, self.inv_sqr))
        return products(out, self.inv_dual)


def symmetric_element(t1, t2):
    """compute_symmetric_element: the factor and the three elements, and
    which of the six cases it is, 255 for none."""
    r1, s1 = add(t1[0], t1[1]), sub(t1[0], t1[1])
    r2, s2 = add(t2[0], t2[1]), sub(t2[0], t2[1])
    pos = 255
    if s1 == ZERO:
        pos = 0
    if r1 == ZERO:
        pos = 1
    if s2 == ZERO:
        pos = 2
    if r2 == ZERO:
        pos = 3
    s2 = mul(r1, s2)
    r1 = times_i(s2, True)
    r2 = mul(r2, s1)
    if add(r1, r2) == ZERO:
        pos = 4
    if sub(r1, r2) == ZERO:
        pos = 5
    first = pos >> 1 == 0
    tmp1, tmp2 = (t2[0], t2[1]) if first else (t1[0], t1[1])
    s1, s2 = sqr(tmp1), sqr(tmp2)
    delta = sub(s1, s2)
    r1 = add(s1, s2)
    r2 = mul(tmp1, tmp2)
    r2 = add(r2, r2)
    g1 = [neg(r1), r2, neg(r2)]
    g2_01 = delta if pos & 1 else neg(delta)
    g2 = [ZERO, g2_01, g2_01]
    if first:
        g1, g2 = g2, g1
    flg1 = pos in (0, 3, 4)
    flg2 = pos in (1, 2, 5)
    g3 = [times_i(r2, flg1), times_i(r1, flg2), times_i(r1, flg1)]
    if pos >> 1 == 2:
        g2, g3 = g3, g2
    return delta, g1, g2, g3, pos


def gluing_basis(k1_4, k2_4):
    """gluing_basis_compute, or None where the points of a curve are no
    basis of its points of order four: the code of the authors computes
    on there, after a check that leaves no such points."""
    d1, g1, g2, g3, pos1 = symmetric_element(k1_4[0], k2_4[0])
    d2, h1, h2, h3, pos2 = symmetric_element(k1_4[1], k2_4[1])
    if 255 in (pos1, pos2):
        return None
    delta12 = mul(d1, d2)
    m = [[ZERO] * 4 for _ in range(4)]
    m[0][0] = sub(add(add(delta12, mul(g1[0], h1[0])), mul(g2[0], h2[0])), mul(g3[0], h3[0]))
    m[0][1] = sub(add(mul(g1[0], h1[1]), mul(g2[0], h2[1])), mul(g3[0], h3[1]))
    m[0][2] = sub(add(mul(g1[1], h1[0]), mul(g2[1], h2[0])), mul(g3[1], h3[0]))
    m[0][3] = sub(add(mul(g1[1], h1[1]), mul(g2[1], h2[1])), mul(g3[1], h3[1]))
    m[1][0] = add(mul(h2[0], m[0][0]), mul(h2[2], m[0][1]))
    m[1][1] = sub(mul(h2[1], m[0][0]), mul(h2[0], m[0][1]))
    m[1][2] = add(mul(h2[0], m[0][2]), mul(h2[2], m[0][3]))
    m[1][3] = sub(mul(h2[1], m[0][2]), mul(h2[0], m[0][3]))
    m[2][0] = add(mul(g1[0], m[0][0]), mul(g1[2], m[0][2]))
    m[2][1] = add(mul(g1[0], m[0][1]), mul(g1[2], m[0][3]))
    m[2][2] = sub(mul(g1[1], m[0][0]), mul(g1[0], m[0][2]))
    m[2][3] = sub(mul(g1[1], m[0][1]), mul(g1[0], m[0][3]))
    m[3][0] = add(mul(g1[0], m[1][0]), mul(g1[2], m[1][2]))
    m[3][1] = add(mul(g1[0], m[1][1]), mul(g1[2], m[1][3]))
    m[3][2] = sub(mul(g1[1], m[1][0]), mul(g1[0], m[1][2]))
    m[3][3] = sub(mul(g1[1], m[1][1]), mul(g1[0], m[1][3]))
    for i in range(4):
        m[0][i] = mul(m[0][i], delta12)
        m[1][i] = mul(m[1][i], d1)
        m[2][i] = mul(m[2][i], d2)
    return m


def change_coord(m, pt, with_t):
    out = []
    for row in m:
        total = add(add(mul(pt[0], row[0]), mul(pt[1], row[1])), mul(pt[2], row[2]))
        if with_t:
            total = add(total, mul(pt[3], row[3]))
        out.append(total)
    return tuple(out)


def couple_to_theta(m, couple):
    p1, p2 = couple
    null = (mul(p1[0], p2[0]), mul(p1[0], p2[1]), mul(p2[0], p1[1]), mul(p1[1], p2[1]))
    return change_coord(m, null, True)


def point_equal(p, q):
    if p[1] == ZERO or q[1] == ZERO:
        return p[1] == ZERO and q[1] == ZERO
    return mul(p[0], q[1]) == mul(p[1], q[0])


class Gluing:
    pass


# Of every gluing that is computed, which of the six cases of the
# symmetric elements either curve was.
CASES = []


def gluing_compute(curves, k1_8, k2_8, said, order=True):
    """gluing_compute with the checks of a verification, or None; `said`
    takes the name of the check that refuses. Without `order` the first
    of them is left out, which shows what it alone refuses."""
    a1, a2 = curves
    x1, x2 = a24_of(a1), a24_of(a2)
    k1_4 = (xdbl(k1_8[0], x1), xdbl(k1_8[1], x2))
    k2_4 = (xdbl(k2_8[0], x1), xdbl(k2_8[1], x2))
    k1_2 = (xdbl(k1_4[0], x1), xdbl(k1_4[1], x2))
    k2_2 = (xdbl(k2_4[0], x1), xdbl(k2_4[1], x2))
    if order and not (is_two_torsion(k1_2[0], a1) and is_two_torsion(k1_2[1], a2) and
                      is_two_torsion(k2_2[0], a1) and is_two_torsion(k2_2[1], a2)):
        said.append("order")
        return None
    if point_equal(k1_2[0], k2_2[0]) or point_equal(k1_2[1], k2_2[1]):
        said.append("one point")
        return None
    g = Gluing()
    g.m = gluing_basis(k1_4, k2_4)
    if g.m is None:
        # With the first check nothing comes here: the points are a
        # basis of the points of order four.
        assert not order
        said.append("no basis")
        return None
    CASES.append((symmetric_element(k1_4[0], k2_4[0])[4], symmetric_element(k1_4[1], k2_4[1])[4]))
    tt1 = to_squared_theta(couple_to_theta(g.m, k1_8))
    tt2 = to_squared_theta(couple_to_theta(g.m, k2_8))
    if not (tt1[3] == ZERO and tt2[3] == ZERO):
        said.append("no gluing")
        return None
    if ZERO in (tt1[0], tt2[0], tt1[1], tt2[2], tt1[2]):
        said.append("gluing of zero")
        return None
    g.codomain = (mul(tt1[0], tt2[0]), mul(tt1[1], tt2[0]), mul(tt1[0], tt2[2]), ZERO)
    g.inv_dual = (mul(tt1[1], tt2[2]), g.codomain[2], g.codomain[1], ZERO)
    x = mul(tt1[2], g.inv_dual[2])
    z = mul(tt1[0], g.inv_dual[0])
    g.inv_k1 = (x, x, z, z)
    x = mul(tt2[1], g.inv_dual[1])
    y = mul(tt2[0], g.inv_dual[0])
    g.inv_k2 = (x, y, x, y)
    g.codomain = hadamard(g.codomain)
    return g


def bary(p, q, pmq):
    t0 = add(p[0], p[1])
    t1 = sub(p[0], p[1])
    t2 = add(q[0], q[1])
    t3 = sub(q[0], q[1])
    t0 = mul(t0, t3)
    t1 = mul(t1, t2)
    t2 = add(t1, t0)
    t3 = sub(t1, t0)
    t0 = sqr(mul(pmq[1], t2))
    t1 = mul(t3, pmq[0])
    t2 = mul(t3, pmq[1])
    t3 = sqr(t1)
    w = mul(t1, t2)
    return add(t3, t0), sub(t3, t0), add(w, w)


def gluing_eval_bary(c1, c2, g, aux_inv, dual):
    u1, v1, w1 = c1
    u2, v2, w2 = c2
    t1x = add(mul(u1, u2), mul(v1, v2))
    t1 = (t1x, mul(u1, w2), mul(w1, u2), mul(w1, w2))
    t2x = sub(mul(add(u1, v1), add(u2, v2)), t1x)
    t2 = (t2x, mul(v1, w2), mul(w1, v2), ZERO)
    t1 = squares(change_coord(g.m, t1, True))
    t2 = squares(change_coord(g.m, t2, False))
    out = hadamard(tuple(sub(a, b) for a, b in zip(t1, t2)))
    out = products(out, aux_inv)
    return out if dual else hadamard(out)


def theta_chain(n, curves, kernel, said=None):
    """theta_chain_compute_and_eval_verify without points to carry: the
    first curve of the codomain, or None. `said` takes what the chain
    came to: the name of the check that refuses, and before it the
    neutral point of the last surface in its dual form where the chain
    reaches its last step, and how deep the levels went."""
    said = [] if said is None else said
    a1, a2 = curves
    x1, x2 = a24_of(a1), a24_of(a2)
    (t1p1, t1p2), (t2p1, t2p2) = kernel
    zs = inv_many([t1p1[1], t1p2[1], t2p1[1], t2p2[1]])
    pts = [(mul(pt[0], z), ONE) for pt, z in zip((t1p1, t1p2, t2p1, t2p2), zs)]
    infinity = (ONE, ZERO)
    stacks = [[(pt, infinity)] for pt in pts]
    a24s = [x1, x2, x1, x2]
    todo = [n]
    while todo[-1] != 1:
        doublings = todo[-1] // 2 if todo[-1] >= 16 else todo[-1] - 1
        for stack, a24x in zip(stacks, a24s):
            even, odd = stack[-1]
            for _ in range(doublings):
                even, odd = xdbladd(even, odd, stack[0][0], a24x, special=True)
            stack.append((even, odd))
        todo.append(todo[-1] - doublings)
    current = len(todo) - 1
    depths = [current]
    k1_8 = (stacks[0][current][0], stacks[1][current][0])
    k2_8 = (stacks[2][current][0], stacks[3][current][0])
    g = gluing_compute(curves, k1_8, k2_8, said)
    if g is None:
        return None

    def image(first, second, j, aux_inv, dual):
        c1 = bary(stacks[first][j][0], stacks[first][0][0], stacks[first][j][1])
        c2 = bary(stacks[second][j][0], stacks[second][0][0], stacks[second][j][1])
        return gluing_eval_bary(c1, c2, g, aux_inv, dual)

    q1 = [None] * (current + 1)
    q2 = [None] * (current + 1)
    c1 = bary(k1_8[0], stacks[0][0][0], stacks[0][current][1])
    c2 = bary(k1_8[1], stacks[1][0][0], stacks[1][current][1])
    q1[0] = gluing_eval_bary(c1, c2, g, g.inv_k1, True)
    c1 = bary(k2_8[0], stacks[2][0][0], stacks[2][current][1])
    c2 = bary(k2_8[1], stacks[3][0][0], stacks[3][current][1])
    q2[0] = gluing_eval_bary(c1, c2, g, g.inv_k2, True)
    todo[0] -= 1
    inv_k1, inv_k2 = invert_point(q1[0]), invert_point(q2[0])
    q1[0], q2[0] = hadamard(q1[0]), hadamard(q2[0])
    for j in range(1, current):
        q1[j] = image(0, 1, j, inv_k1, False)
        q2[j] = image(2, 3, j, inv_k2, False)
        todo[j] -= 1
    current -= 1
    q1, q2, todo = q1[:current + 1], q2[:current + 1], todo[:current + 1]

    step = Structure()
    step.inv_dual = invert_point(g.codomain)
    step.inv_sqr = invert_point(to_squared_theta(g.codomain))
    step.precomputed = True
    i = 1
    while current >= 0 and todo[current]:
        dual_domain = i != 1
        while todo[current] != 1:
            doublings = todo[current] // 2
            r1, r2 = q1[current], q2[current]
            for _ in range(doublings):
                r1, r2 = step.double(r1), step.double(r2)
            q1.append(r1)
            q2.append(r2)
            todo.append(todo[current] - doublings)
            current += 1
        depths.append(current + 1)
        check = i != n - 1
        tt1, tt2 = q1[current], q2[current]
        if dual_domain:
            tt1, tt2 = hadamard(tt1), hadamard(tt2)
        tt1, tt2 = to_squared_theta(tt1), to_squared_theta(tt2)
        if check and ZERO in (tt2[0], tt2[1], tt2[2], tt2[3], tt1[0], tt1[1]):
            said.append("step %d of zero" % i)
            return None
        t1 = mul(tt1[1], tt2[3])
        t2 = mul(tt1[0], tt2[2])
        step = Structure()
        step.inv_dual = (mul(t1, tt2[2]), mul(t2, tt2[3]), mul(t1, tt2[0]), mul(t2, tt2[1]))
        step.dbl_data = (tt2[0], tt1[0], tt1[1], tt2[1])
        if check and mul(tt1[2], step.inv_dual[2]) != mul(tt1[3], step.inv_dual[3]):
            said.append("step %d of no kernel" % i)
            return None
        for j in range(current):
            for stack in (q1, q2):
                pt = hadamard(stack[j]) if dual_domain else stack[j]
                stack[j] = products(to_squared_theta(pt), step.inv_dual)
            todo[j] -= 1
        q1.pop()
        q2.pop()
        todo.pop()
        current -= 1
        i += 1
    assert current == -1 and i == n

    null = step.dual_null()
    said.append(depths)
    said.append(null)
    x, y, z, t = null
    null = (add(x, z), add(y, t), sub(y, t), sub(x, z))
    if ZERO in null:
        said.append("split of zero")
        return None
    if mul(null[0], null[3]) != mul(null[1], null[2]):
        said.append("no product")
        return None
    th1 = (null[0], null[2])
    th2 = (null[0], null[1])
    if th2[0] == ZERO or th2[1] == ZERO or sqr(sqr(th2[0])) == sqr(sqr(th2[1])):
        said.append("second curve")
        return None
    curve_a = theta_to_montgomery(th1)
    if curve_a is None:
        said.append("first curve")
    return curve_a


def decode(data):
    """An element of F_p^2 from its 168 bytes, or None."""
    re = int.from_bytes(data[:84], "little")
    im = int.from_bytes(data[84:], "little")
    return (re, im) if re < P and im < P else None


class Signed:
    """What a verification computes of a public key and a signature up to
    its isogeny in dimension two: the two curves, the bases of their
    points of order 2^402, and the numbers by which the kernel is made
    of the basis of the first curve."""

    def __init__(self, public, signature):
        self.a_pk = decode(public[:168])
        a_aux = decode(signature[:168])
        entries = [int.from_bytes(signature[168 + 51 * k:168 + 51 * (k + 1)], "little")
                   for k in range(4)]
        self.challenge = signature[372:404]
        hint_aux, hint_chl = signature[404], signature[405]
        basis = curve.basis_from_hint(self.a_pk, LAMBDA + 2, public[168])
        point = curve.ladder3pt(int.from_bytes(self.challenge, "little"), basis[0], basis[1],
                                basis[2], a24_of(self.a_pk), LAMBDA)
        a_chl = curve.isogeny_chain(self.a_pk, point, LAMBDA + 2)
        self.curves = (a_chl, a_aux)
        self.bases = (curve.basis_from_hint(a_chl, RESPONSE + 2, hint_chl),
                      curve.basis_from_hint(a_aux, RESPONSE + 2, hint_aux))
        # The first point of the kernel is [m00]P + [m10]Q of the first
        # curve with P of the second, and the second [m01]P + [m11]Q
        # with Q.
        self.numbers = (((entries[0], entries[2]), (1, 0)), ((entries[1], entries[3]), (0, 1)))
        self.public = public

    def kernel(self, numbers=None):
        """The four points for two pairs of numbers on either curve, or
        None where a sum is not reached."""
        numbers = self.numbers if numbers is None else numbers
        points = []
        for point in numbers:
            for side in range(2):
                m, n = point[side]
                top = 1 << (RESPONSE + 2)
                basis, a = self.bases[side], self.curves[side]
                if m == 1:
                    # P + [n]Q by a ladder, which refuses no sum.
                    sum_ = curve.ladder3pt(n % top, basis[0], basis[1], basis[2], a24_of(a),
                                           RESPONSE + 2)
                else:
                    sum_ = curve.biscalar(m % top, n % top, RESPONSE + 2, basis, a)
                if sum_ is None:
                    return None
                points.append(sum_)
        return ((points[0], points[1]), (points[2], points[3]))

    def verifies(self, message):
        a_com = theta_chain(RESPONSE, self.curves, self.kernel())
        if a_com is None:
            return False
        digest = shake_256(b"SQI" + self.public[:168] + self.public[168:] +
                           field.enc2(a_com) + message).digest(LAMBDA // 8)
        return digest == self.challenge


def lowered(kernel, curves, times):
    """A kernel with each point doubled so many times."""
    out = []
    for point in kernel:
        pair = []
        for pt, a in zip(point, curves):
            for _ in range(times):
                pt = xdbl(pt, a24_of(a))
            pair.append(pt)
        out.append(tuple(pair))
    return tuple(out)


def depth_of(n):
    """How many levels a chain keeps on the way down to its first step,
    and the most that it keeps after it: by its numbers alone."""
    todo = [n]
    while todo[-1] != 1:
        todo.append(todo[-1] - (todo[-1] // 2 if todo[-1] >= 16 else todo[-1] - 1))
    ladders = len(todo) - 1
    todo = [left - 1 for left in todo[:-1]]
    most = len(todo)
    while todo:
        while todo[-1] != 1:
            todo.append(todo[-1] - todo[-1] // 2)
        most = max(most, len(todo))
        todo.pop()
        todo = [left - 1 for left in todo]
    return ladders, most


c_hex = curve.c_hex


def c_point(pt):
    """The x of a point as hex; an empty string for the point at
    infinity."""
    return curve.c_point(pt, 6)


def main():
    out = ["""// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Known answers for the tests of SQIsign's isogenies in dimension two,
// written by vectors.py: do not edit. The model there computes with whole
// numbers after the code of the authors, and verifies the known answers of
// the submission whose kernels these are.
//
// An element of F_p^2 is its 168 bytes in hex, and a point the x that it
// has, with an empty string for the point at infinity.

#ifndef TEST_SQISIGN_THETA_VECTORS_H
#define TEST_SQISIGN_THETA_VECTORS_H

#include <stddef.h>
#include <stdint.h>

// A chain: the coefficients of the two curves; the two points of its
// kernel, the first on either curve and then the second; its length; and
// the coefficient of the first curve that it leads to, empty where the
// chain is refused. `null` is the neutral point of the last surface in its
// dual form, four elements, where the chain comes to its last step, and
// empty strings where it is refused before.
struct theta_vector {
    const char *what;
    const char *first;
    const char *second;
    const char *kernel[4];
    uint16_t length;
    const char *codomain;
    const char *null[4];
};

static const struct theta_vector theta_vectors[] = {"""]
    signed = []
    for public, signature, message in KNOWN:
        one = Signed(bytes.fromhex(public), bytes.fromhex(signature))
        # The model verifies what the submission says verifies, and no
        # other message.
        assert one.verifies(bytes.fromhex(message))
        assert not one.verifies(bytes.fromhex(message) + b"\0")
        signed.append(one)

    counts = {}

    def emit(what, curves, kernel, n, expect=None):
        said = []
        a_com = theta_chain(n, curves, kernel, said)
        reason = "reached" if a_com is not None else said[-1]
        if expect is not None:
            assert reason.startswith(expect), (what, reason, expect)
        counts[reason.split(" ")[0] if reason.startswith("step") else reason] = counts.get(
            reason.split(" ")[0] if reason.startswith("step") else reason, 0) + 1
        null = [c_hex(field.enc2(c), 6) for c in said[1]] if len(said) > 1 and isinstance(
            said[0], list) else ['""'] * 4
        points = [c_point(pt) for point in kernel for pt in point]
        out.append("    {\"%s\",\n     %s,\n     %s,\n     {%s},\n     %d,\n     %s,\n"
                   "     {%s}}," % (
                       what, c_hex(field.enc2(curves[0]), 5), c_hex(field.enc2(curves[1]), 5),
                       ",\n      ".join(points), n,
                       c_hex(b"" if a_com is None else field.enc2(a_com), 5),
                       ",\n      ".join(null)))
        print("%-44s %3d: %s" % (what, n, reason), file=sys.stderr)
        return a_com

    # The kernels of the signatures, which lead to the curve that the
    # challenge is the digest of.
    for index, one in enumerate(signed):
        emit("signature %d" % index, one.curves, one.kernel(), RESPONSE, "reached")

    # Shorter chains from a kernel of a signature doubled down: the
    # first steps of its chain, which end at no product.
    one = signed[0]
    whole = one.kernel()
    for n in (2, 3, 4, 5, 8, 14, 15, 16, 17, 31, 32, 33, 63, 64, 100, 255, 256, 257, 399):
        emit("the first %d steps" % n, one.curves, lowered(whole, one.curves, RESPONSE - n), n,
             "no product")

    # Kernels that are changed. The same kernel by other points over it
    # leads to the same curve.
    (r, p), (s, q) = one.numbers
    top = 1 << (RESPONSE + 2)
    half = top // 2

    def changed(what, numbers, expect, n=RESPONSE):
        kernel = one.kernel(numbers)
        assert kernel is not None, what
        return emit(what, one.curves, kernel, n, expect)

    def plus(a, b, k):
        return ((a[0] + k * b[0]) % top, (a[1] + k * b[1]) % top)

    honest = theta_chain(RESPONSE, one.curves, whole)
    same = changed("the second point plus half the order of the first",
                   ((r, p), (plus(s, r, half), plus(q, p, half))), "reached")
    assert same == honest
    same = changed("the first point plus half the order of the second",
                   ((plus(r, s, half), plus(p, q, half)), (s, q)), "reached")
    assert same == honest
    for what, numbers in (
            ("the two points exchanged", ((s, q), (r, p))),
            ("minus the first point", ((plus((0, 0), r, top - 1), plus((0, 0), p, top - 1)),
                                       (s, q))),
            ("the second point plus the first", ((r, p), (plus(s, r, 1), plus(q, p, 1)))),
            ("three times the first point", ((plus((0, 0), r, 3), plus((0, 0), p, 3)),
                                             (s, q)))):
        same = changed(what, numbers, "reached")
        print("   the same curve" if same == honest else "   ANOTHER CURVE", file=sys.stderr)
    # Points that are no kernel of a chain: of the same order, and with
    # another point on one curve only.
    changed("the first point with another on the second curve", ((r, (1, 1)), (s, q)), None)
    changed("the second point with another on the first curve",
            ((r, p), (plus(s, r, 1), q)), None)
    changed("the second point with half the order more on one curve",
            ((r, p), (plus(s, r, half), q)), None)
    changed("the second point with a quarter of the order more on one curve",
            ((r, p), (plus(s, r, half // 2), q)), None)
    changed("the second point with an eighth of the order more on one curve",
            ((r, p), (plus(s, r, half // 4), q)), None)
    for shift in (3, 398):
        changed("the second point with 2^%d times the first more on one curve" % shift,
                ((r, p), (plus(s, r, 1 << shift), q)), "no product")
    # Points that are no kernel at all: the second times an odd number
    # on one curve only, which from 2^k + 1 shows from about step k on.
    for shift in (1, 2, 3, 4, 9, 100, 399):
        changed("the second point times 2^%d + 1 on the first curve" % shift,
                ((r, p), (plus(s, s, 1 << shift), q)),
                "step %d of no kernel" % max(shift - 1, 1))
    for shift in (1, 3, 399):
        changed("the first point times 2^%d + 1 on the second curve" % shift,
                ((r, plus(p, p, 1 << shift)), (s, q)),
                "step %d of no kernel" % max(shift - 1, 1))
    # The last step is not checked: points that are a kernel up to it
    # lead to a product, and to the same curve.
    for shift in (400, 401):
        same = changed("the second point times 2^%d + 1 on the first curve" % shift,
                       ((r, p), (plus(s, s, 1 << shift), q)), "reached")
        print("   the same curve" if same == honest else "   ANOTHER CURVE", file=sys.stderr)
    # Points of another order.
    changed("twice the first point", ((plus((0, 0), r, 2), plus((0, 0), p, 2)), (s, q)), "order")
    changed("twice the second point on the first curve",
            ((r, p), (plus((0, 0), s, 2), q)), "order")
    changed("twice the second point on the second curve",
            ((r, p), (s, plus((0, 0), q, 2))), "order")
    changed("twice both points", ((plus((0, 0), r, 2), plus((0, 0), p, 2)),
                                  (plus((0, 0), s, 2), plus((0, 0), q, 2))), "order")
    changed("the points of a chain one longer", ((r, p), (s, q)), "order", RESPONSE - 1)
    # Two points that are one on a curve, or one up to the points of
    # low order.
    changed("the second point is the first", ((r, p), (r, p)), "one point")
    changed("the second point is the first on the first curve", ((r, p), (r, q)), "one point")
    changed("the second point is the first on the second curve", ((r, p), (s, p)),
            "one point")
    changed("the points differ by a point of order four on the first curve",
            ((r, p), (plus(r, s, half), q)), "one point")
    for index in (1, 2, 3):
        other = signed[index]
        same = emit("the curves of signature %d exchanged" % index,
                    (other.curves[1], other.curves[0]),
                    tuple((point[1], point[0]) for point in other.kernel()), RESPONSE, None)
        print("   the same curve" if same == theta_chain(RESPONSE, other.curves, other.kernel())
              else "   ANOTHER CURVE", file=sys.stderr)
    # One curve taken twice, with points of which a multiple is the
    # kernel of a map to a product: no gluing.
    twice = (one.curves[0], one.curves[0])
    sums = [curve.biscalar(m, n, RESPONSE + 2, one.bases[0], one.curves[0])
            for m, n in ((1, 5), (7, 1), (2, 5), (0, 5))]
    assert None not in sums
    for n in (2, 9):
        emit("the first curve twice, %d steps" % n, twice,
             lowered(((sums[0], sums[1]), (sums[2], sums[3])), twice, RESPONSE - n), n,
             "gluing of zero")
    # Points with a coordinate of zero.
    infinity = (ONE, ZERO)
    origin = (ZERO, ONE)
    for place in range(4):
        for name, point in (("the point at infinity", infinity), ("the point with x = 0",
                                                                  origin)):
            points = [pt for pair in whole for pt in pair]
            points[place] = point
            emit("%s in place %d" % (name, place), one.curves,
                 ((points[0], points[1]), (points[2], points[3])), RESPONSE, None)
    out.append("""};

// A first step alone: the two curves, the two points of order eight over
// its kernel, the first on either curve and then the second, and whether
// the step is computed. In all but the first of these one point of the
// four is of another order, and nothing else is a reason to refuse them:
// the model computes the step if it does not ask for the order.
struct theta_glue_vector {
    const char *first;
    const char *second;
    const char *points[4];
    bool glued;
};

static const struct theta_glue_vector theta_glue_vectors[] = {""")
    # Points of order sixteen at most: [m]P + [n]Q of the two bases,
    # doubled down.
    def low(numbers):
        points = []
        for side, (m, n) in enumerate(numbers):
            side %= 2
            sum_ = curve.biscalar(m, n, RESPONSE + 2, one.bases[side], one.curves[side])
            assert sum_ is not None
            for _ in range(RESPONSE + 2 - 4):
                sum_ = xdbl(sum_, a24_of(one.curves[side]))
            points.append(sum_)
        return (points[0], points[1]), (points[2], points[3])

    eights = lowered(whole, one.curves, RESPONSE - 1)
    assert gluing_compute(one.curves, eights[0], eights[1], []) is not None
    glues = [(eights, True)]
    for numbers in (((4, 0), (2, 14), (4, 2), (14, 12)), ((10, 14), (15, 7), (10, 12), (8, 6)),
                    ((8, 14), (10, 4), (14, 7), (14, 6)), ((12, 6), (4, 6), (10, 6), (7, 6))):
        points = low(numbers)
        said = []
        assert gluing_compute(one.curves, points[0], points[1], said) is None
        assert said == ["order"]
        assert gluing_compute(one.curves, points[0], points[1], [], order=False) is not None
        # One point of the four is of another order than eight.
        orders = []
        for index, pt in enumerate(points[0] + points[1]):
            a = one.curves[index % 2]
            two = xdbl(xdbl(pt, a24_of(a)), a24_of(a))
            orders.append(is_two_torsion(two, a))
        assert orders.count(False) == 1
        glues.append((points, False))
    assert len({tuple(glue[0]) for glue in glues}) == 5
    for points, glued in glues:
        out.append("    {%s,\n     %s,\n     {%s},\n     %s}," % (
            c_hex(field.enc2(one.curves[0]), 5), c_hex(field.enc2(one.curves[1]), 5),
            ",\n      ".join(c_point(pt) for pair in points for pt in pair),
            "true" if glued else "false"))
    out.append("""};

// The levels that the chains of the lengths above keep: the most below
// the top on the way down to the first step, and the most after it. A
// chain of every length up to 400 stays within them, as counted by the
// numbers alone.
enum : size_t {""")
    ladders, most = zip(*[depth_of(n) for n in range(2, RESPONSE + 1)])
    assert depth_of(RESPONSE) == (max(ladders), max(most))
    out.append("    THETA_VECTORS_LADDERS = %d,\n    THETA_VECTORS_KEPT = %d,\n};\n\n#endif" % (
        max(ladders), max(most)))
    print("; ".join("%s: %d" % item for item in sorted(counts.items())), file=sys.stderr)
    print("cases of the symmetric elements: first curve %s, second curve %s" % (
        sorted({case[0] for case in CASES}), sorted({case[1] for case in CASES})),
        file=sys.stderr)
    assert {case[0] for case in CASES} | {case[1] for case in CASES} == set(range(6))
    print("\n".join(out))


if __name__ == "__main__":
    main()
