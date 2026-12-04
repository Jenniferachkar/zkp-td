"""KZG (Kate) polynomial commitment scheme, on the BN254 curve.

Same steps as in the video "How does PLONK work? Part 10":

SETUP   pick a secret s, publish the SRS {G, [s]G, [s^2]G, ...} (+ [s]H in G2), forget s
COMMIT  com(f) = f0*[1]G + f1*[s]G + f2*[s^2]G + ... = [f(s)]G
OPEN    to prove f(z) = y: compute h(x) = (f(x) - y) / (x - z) and send pi = com(h) = [h(s)]G
VERIFY  f(x) - y = (x - z) * h(x) should hold at x = s, i.e.
        [f(s) - y]G = (s - z) * [h(s)]G
        We can't multiply two group elements, so we use a pairing e : G1 x G2 -> GT:
        e(com(f) - [y]G, H) == e(pi, [s]H - [z]H)

Notation: G = generator of G1, H = generator of G2.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass

from py_ecc.optimized_bn128 import G1, G2, Z1, add, eq, multiply, neg, pairing
from py_ecc.optimized_bn128 import curve_order as R

from . import poly


@dataclass
class SRS:
    """Structured reference string = the public parameters from the setup."""
    g1: list   # [G, [s]G, [s^2]G, ..., [s^d]G]
    g2: list   # [H, [s]H]

    @property
    def max_degree(self) -> int:
        return len(self.g1) - 1


# --------------------------------------------------------------------------- setup
def trusted_setup(max_degree: int, s: int | None = None) -> tuple[SRS, int]:
    """Builds the SRS. Returns s too, ONLY so the demo can show why it must be deleted
    (it's the "toxic waste"). In real life s is thrown away right after."""
    if s is None:
        s = secrets.randbelow(R - 1) + 1
    g1, power = [], 1
    for _ in range(max_degree + 1):
        g1.append(multiply(G1, power))
        power = power * s % R
    return SRS(g1, [G2, multiply(G2, s)]), s


def contribute(srs: SRS, t: int) -> SRS:
    """One step of a "powers of tau" ceremony.

    A participant with a secret t turns [s^i]G into [(s*t)^i]G = t^i * [s^i]G.
    The new secret is s*t: nobody knows it unless ALL participants share their secret.
    """
    g1, power = [], 1
    for point in srs.g1:
        g1.append(multiply(point, power))
        power = power * t % R
    return SRS(g1, [srs.g2[0], multiply(srs.g2[1], t)])


def check_srs(srs: SRS, samples: int = 2) -> bool:
    """Checks with pairings that the SRS really is made of successive powers of one s:
    e([s^(i+1)]G, H) == e([s^i]G, [s]H). We only check a few random i (pairings are slow)."""
    for _ in range(samples):
        i = secrets.randbelow(srs.max_degree)
        if pairing(srs.g2[0], srs.g1[i + 1]) != pairing(srs.g2[1], srs.g1[i]):
            return False
    return True


# --------------------------------------------------------------------------- commit / open / verify
def commit(srs: SRS, f: list[int]):
    """com(f) = sum f_i * [s^i]G = [f(s)]G, computed without knowing s."""
    assert len(f) - 1 <= srs.max_degree, "polynomial degree too big for this SRS"
    c = Z1
    for coef, point in zip(f, srs.g1):
        c = add(c, multiply(point, coef % R))
    return c


def open_at(srs: SRS, f: list[int], z: int):
    """Evaluation proof: returns (y, pi) with y = f(z) and pi = com((f - y) / (x - z))."""
    h, y = poly.div_by_linear(f, z)
    return y, commit(srs, h)


def verify(srs: SRS, c, z: int, y: int, proof) -> bool:
    """Checks e(C - [y]G, H) == e(pi, [s]H - [z]H)."""
    lhs = pairing(srs.g2[0], add(c, neg(multiply(G1, y % R))))
    s_minus_z = add(srs.g2[1], neg(multiply(G2, z % R)))
    rhs = pairing(s_minus_z, proof)
    return lhs == rhs


# --------------------------------------------------------------------------- with the trapdoor s
def proof_from_trapdoor(s: int, c, z: int, y: int):
    """If you know s you can make a proof for ANY claimed value y, without knowing f:
        pi = (C - [y]G) / (s - z)
    - in the wrong hands (s leaked) this means forging proofs (soundness is gone)
    - as a simulator (like in lecture 1) this shows the proof leaks nothing beyond y,
      since it can be computed from public stuff only (C, z, y)."""
    inv = pow((s - z) % R, -1, R)
    return multiply(add(c, neg(multiply(G1, y % R))), inv)


def same_point(p, q) -> bool:
    return eq(p, q)
