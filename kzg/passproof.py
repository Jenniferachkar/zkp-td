"""Zero-knowledge proof that "my committed grade is >= 10", without revealing the grade.

Scenario: Alice applies for an internship. The recruiter only needs to know she passed,
not her exact grade. She proves it from the teacher's public commitment C.

Statement: "the value f(z) inside the gradebook commitment C at my point z is >= 10".
Alice only needs what the teacher gave her: her grade y and the normal KZG proof pi.

Step 1 - hide the value in the KZG opening.
    Normal check: e(C - [y]G, H) == e(pi, [s - z]H), but that reveals y.
    Instead Alice sends a Pedersen commitment of y:
        Cy  = y*G + rho*K       with K = [s]G - [z]G = [s - z]G   (from the SRS)
        pi' = pi - rho*G
    and the check becomes  e(C - Cy, H) == e(pi', [s - z]H).
    It works because f(s) - y - rho(s - z) = (h(s) - rho)(s - z).
    Nobody knows the log of K (it's s - z), so Cy is perfectly hiding and binding.

Step 2 - range proof on the hidden value.
    d = y - 10 must be in [0, 15], so write it with 4 bits: d = b0 + 2*b1 + 4*b2 + 8*b3.
    Commit to each bit: B_j = b_j*G + r_j*K, choosing the r_j so that
        B_0 + 2*B_1 + 4*B_2 + 8*B_3 = Cy - 10*G      (the verifier checks this)
    and prove each B_j hides a 0 or a 1 with an OR proof (Chaum-Pedersen-Schoenmakers):
    "I know r with B_j = r*K"  OR  "I know r with B_j - G = r*K".
    The branch I can't do is simulated (choose the answer first, like the simulator
    in lecture 1), and the challenge comes from a hash (Fiat-Shamir, slide 71).

Since d >= 0 is encoded in 4 bits, this proves 10 <= y <= 25, so y >= 10.
"""
from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

from py_ecc.optimized_bn128 import G1, G2, Z1, add, eq, multiply, neg, normalize, pairing
from py_ecc.optimized_bn128 import curve_order as R

from . import kzg

BITS = 4
PASS_MARK = 10


def _rand() -> int:
    return secrets.randbelow(R - 1) + 1


def _mul(p, a: int):
    return multiply(p, a % R)


def _sub(p, q):
    return add(p, neg(q))


def _point_k(srs: kzg.SRS, z: int):
    """K = [s - z]G, computed from the SRS without knowing s."""
    return _sub(srs.g1[1], _mul(G1, z))


def _hash(*items) -> int:
    h = hashlib.sha256(b"KZG-pass-proof")
    for item in items:
        if isinstance(item, int):
            h.update(b"n" + (item % R).to_bytes(32, "big"))
        elif eq(item, Z1):
            h.update(b"inf")
        else:
            x, y = normalize(item)
            h.update(b"p" + x.n.to_bytes(32, "big") + y.n.to_bytes(32, "big"))
    return int.from_bytes(h.digest(), "big") % R


@dataclass
class BitProof:
    B: object        # commitment to the bit
    a0: object       # first messages of the two branches
    a1: object
    c0: int          # challenges (c0 + c1 = hash)
    c1: int
    s0: int          # answers
    s1: int


@dataclass
class PassProof:
    cy: object               # hidden grade
    pi: object               # hiding KZG opening proof
    bits: list[BitProof]


def _make(srs, C, z, cy, pi, d: int, rho: int, threshold: int) -> PassProof:
    """Builds the bit commitments + OR proofs for d, with blinding values summing to rho.
    Honest use: d = y - threshold. The demo also calls it with wrong values (cheaters)."""
    K = _point_k(srs, z)
    r = [_rand() for _ in range(BITS - 1)]
    r.append((rho - sum(rj << j for j, rj in enumerate(r))) * pow(1 << (BITS - 1), -1, R) % R)
    proofs = []
    for j in range(BITS):
        if d >= 0:
            b = (d >> j) & 1
        else:
            b = d if j == 0 else 0   # cheater with d < 0: puts all of d in "bit" 0
        B = add(_mul(G1, b), _mul(K, r[j]))
        targets = [B, _sub(B, G1)]          # B = r*K   or   B - G = r*K
        c, s, a = [0, 0], [0, 0], [None, None]
        if b in (0, 1):
            fake = 1 - b
            c[fake], s[fake] = _rand(), _rand()
            a[fake] = _sub(_mul(K, s[fake]), _mul(targets[fake], c[fake]))
            w = _rand()
            a[b] = _mul(K, w)
            total = _hash(C, z, cy, pi, threshold, j, B, a[0], a[1])
            c[b] = (total - c[fake]) % R
            s[b] = (w + c[b] * r[j]) % R
        else:
            # not a bit: the cheater can only fake both branches and hope for the hash
            for k in (0, 1):
                c[k], s[k] = _rand(), _rand()
                a[k] = _sub(_mul(K, s[k]), _mul(targets[k], c[k]))
        proofs.append(BitProof(B, a[0], a[1], c[0], c[1], s[0], s[1]))
    return PassProof(cy, pi, proofs)


def prove_pass(srs: kzg.SRS, C, z: int, y: int, pi, threshold: int = PASS_MARK) -> PassProof:
    """Alice's side: she knows her grade y and the teacher's proof pi for point z."""
    d = y - threshold
    if not 0 <= d < (1 << BITS):
        raise ValueError("grade below the pass mark: there is no honest proof")
    rho = _rand()
    cy = add(_mul(G1, y), _mul(_point_k(srs, z), rho))
    return _make(srs, C, z, cy, _sub(pi, _mul(G1, rho)), d, rho, threshold)


def verify_pass(srs: kzg.SRS, C, z: int, proof: PassProof, threshold: int = PASS_MARK) -> bool:
    """The recruiter's side: only uses public stuff (SRS, C, z) and the proof."""
    K = _point_k(srs, z)
    # 1. the hidden value is f(z): e(C - Cy, H) == e(pi', [s - z]H)
    s_minus_z = add(srs.g2[1], neg(multiply(G2, z % R)))
    if pairing(srs.g2[0], _sub(C, proof.cy)) != pairing(s_minus_z, proof.pi):
        return False
    # 2. the bits add up to y - threshold
    total = Z1
    for j, bp in enumerate(proof.bits):
        total = add(total, _mul(bp.B, 1 << j))
    if len(proof.bits) != BITS or not eq(total, _sub(proof.cy, _mul(G1, threshold))):
        return False
    # 3. every B_j hides a 0 or a 1
    for j, bp in enumerate(proof.bits):
        if (bp.c0 + bp.c1) % R != _hash(C, z, proof.cy, proof.pi, threshold, j, bp.B, bp.a0, bp.a1):
            return False
        if not eq(_mul(K, bp.s0), add(bp.a0, _mul(bp.B, bp.c0))):
            return False
        if not eq(_mul(K, bp.s1), add(bp.a1, _mul(_sub(bp.B, G1), bp.c1))):
            return False
    return True


def cheating_attempts(srs: kzg.SRS, C, z: int, y: int, pi,
                      threshold: int = PASS_MARK) -> dict[str, PassProof]:
    """What a student below the pass mark (e.g. y = 9) could try."""
    rho = _rand()
    K = _point_k(srs, z)
    real_cy = add(_mul(G1, y), _mul(K, rho))
    pi2 = _sub(pi, _mul(G1, rho))
    fake_cy = add(_mul(G1, threshold), _mul(K, rho))
    return {
        f"hide {threshold} instead of {y} (with the real KZG proof)":
            _make(srs, C, z, fake_cy, pi2, 0, rho, threshold),
        f"hide the real {y} but give bits for {threshold}":
            _make(srs, C, z, real_cy, pi2, 0, rho, threshold),
        f"hide the real {y}, bit 0 = {y - threshold} (not a bit)":
            _make(srs, C, z, real_cy, pi2, y - threshold, rho, threshold),
    }


def simulate_pass(srs: kzg.SRS, s: int, C, z: int, threshold: int = PASS_MARK) -> PassProof:
    """Simulator: makes a valid proof WITHOUT knowing the grade, using the trapdoor s.
    With s, the log of K is known, so Cy can be "opened" to anything. This shows the
    proof can't contain information about the grade (zero-knowledge in the CRS model)."""
    u = _rand()
    cy = _mul(G1, u)                                  # a random hidden value
    inv = pow((s - z) % R, -1, R)
    pi = _mul(_sub(C, cy), inv)                       # matching opening proof
    rho = (u - threshold) * inv % R                   # cy - threshold*G = 0*G + rho*K
    return _make(srs, C, z, cy, pi, 0, rho, threshold)


def proof_size(proof: PassProof) -> int:
    points = 2 + 3 * len(proof.bits)
    scalars = 4 * len(proof.bits)
    return 64 * points + 32 * scalars
