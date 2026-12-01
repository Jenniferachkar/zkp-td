"""Zero-knowledge proof for quadratic residuosity (lecture 1, slides 18-20).

Language:  QR = {(N, y) : there is an x with y = x^2 mod N}
Witness:   x, a square root of y mod N

One round (same notation as the slides):
    P: picks a random r in Z_N^*, sends s = r^2 mod N
    V: flips a coin b
    P: if b = 1 sends z = r, if b = 0 sends z = r*x mod N
    V: accepts iff z^2 = s * y^(1-b) mod N

Repeat k rounds -> a prover who doesn't know x gets caught with prob 1 - 2^-k.

What's in this file:
    - honest prover / honest verifier          (completeness)
    - cheating prover + replay attack          (soundness)
    - simulators for honest V and for any V*   (zero-knowledge, slides 40-41)
    - rewinding extractor                      (proof of knowledge, slides 45-46)
    - non-interactive version with Fiat-Shamir (slides 71-73), also works as a signature
"""
from __future__ import annotations

import copy
import hashlib
import math
import secrets
from dataclasses import dataclass, field
from typing import Callable

from .numtheory import random_prime, random_unit

Transcript = tuple[int, int, int]  # (s, b, z)


# --------------------------------------------------------------------------- keys
@dataclass(frozen=True)
class PublicKey:
    N: int
    y: int


def keygen(bits: int = 1024) -> tuple[PublicKey, int]:
    """Returns (public key (N, y), secret x) with y = x^2 mod N.

    We throw away p and q: without the factorization, finding x from y is
    as hard as factoring N (slide 7).
    """
    p = random_prime(bits // 2)
    q = random_prime(bits // 2)
    while q == p:
        q = random_prime(bits // 2)
    N = p * q
    x = random_unit(N)
    return PublicKey(N, pow(x, 2, N)), x


def check_round(pk: PublicKey, s: int, b: int, z: int) -> bool:
    """Checks one round: z^2 = s * y^(1-b) mod N.

    We also check that s and z are in Z_N^*. Otherwise a cheater can just send
    s = z = 0 and the equation holds for both challenges (found this while testing).
    """
    N, y = pk.N, pk.y
    if b not in (0, 1) or not (0 < s < N and 0 < z < N):
        return False
    if math.gcd(s, N) != 1 or math.gcd(z, N) != 1:
        return False
    return pow(z, 2, N) == s * pow(y, 1 - b, N) % N


# --------------------------------------------------------------------------- provers / verifiers
class HonestProver:
    """Knows x such that x^2 = y mod N."""

    def __init__(self, pk: PublicKey, x: int):
        assert pow(x, 2, pk.N) == pk.y, "x is not a square root of y"
        self.pk, self._x, self._r = pk, x, None

    def commit(self) -> int:
        self._r = random_unit(self.pk.N)
        return pow(self._r, 2, self.pk.N)

    def respond(self, b: int) -> int:
        return self._r if b == 1 else self._r * self._x % self.pk.N


class CheatingProver:
    """Doesn't know x (y might not even be a square).

    Best strategy: guess the challenge c before committing.
        c = 1: s = r^2      and answer z = r   (works if b = 1)
        c = 0: s = r^2 / y  and answer z = r   (works if b = 0, since z^2 = s*y)
    The guess is right with probability exactly 1/2.
    """

    def __init__(self, pk: PublicKey):
        self.pk, self._r, self._guess = pk, None, None

    def commit(self) -> int:
        N, y = self.pk.N, self.pk.y
        self._guess = secrets.randbelow(2)
        self._r = random_unit(N)
        s = pow(self._r, 2, N)
        return s if self._guess == 1 else s * pow(y, -1, N) % N

    def respond(self, b: int) -> int:
        if b == self._guess:
            return self._r
        return random_unit(self.pk.N)  # wrong guess, can't answer -> random value


class ReplayProver:
    """Attacker who recorded one of Alice's successful logins and replays it."""

    def __init__(self, transcript: list[Transcript]):
        self._t, self._i = transcript, -1

    def commit(self) -> int:
        self._i += 1
        return self._t[self._i][0]

    def respond(self, b: int) -> int:
        return self._t[self._i][2]


class HonestVerifier:
    def __init__(self, pk: PublicKey):
        self.pk, self._s, self._b = pk, None, None

    def challenge(self, s: int) -> int:
        self._s, self._b = s, secrets.randbelow(2)
        return self._b

    def check(self, z: int) -> bool:
        return check_round(self.pk, self._s, self._b, z)


def run_protocol(prover, verifier, rounds: int = 40) -> tuple[bool, list[Transcript]]:
    """Runs k rounds, returns (accepted?, transcript = what the verifier saw)."""
    transcript = []
    for _ in range(rounds):
        s = prover.commit()
        b = verifier.challenge(s)
        z = prover.respond(b)
        transcript.append((s, b, z))
        if not verifier.check(z):
            return False, transcript
    return True, transcript


# --------------------------------------------------------------------------- zero-knowledge
def simulate_round(pk: PublicKey) -> Transcript:
    """Simulator for the honest verifier (slide 40). Does NOT use x.

    Trick: pick the answer first, then build the commitment that matches it:
        b random, z random in Z_N^*, s = z^2 / y^(1-b) mod N
    Same distribution as a real run: b uniform, z uniform in Z_N^*, s fixed by (b, z).
    """
    N, y = pk.N, pk.y
    b = secrets.randbelow(2)
    z = random_unit(N)
    s = pow(z, 2, N) * pow(pow(y, 1 - b, N), -1, N) % N
    return s, b, z


def simulate(pk: PublicKey, rounds: int = 40) -> list[Transcript]:
    return [simulate_round(pk) for _ in range(rounds)]


def simulate_malicious(pk: PublicKey, v_star: Callable[[PublicKey, int], int],
                       rounds: int = 40) -> tuple[list[Transcript], int]:
    """Simulator for any (possibly cheating) verifier V* (slide 41).

    V* can pick b however it wants depending on s. The simulator guesses b,
    builds (s, z), and if V*(s) != b it rewinds and tries again. s doesn't
    depend on b (it's a uniform square either way) so the guess works half
    the time -> 2 tries per round on average.
    Returns (simulated transcript, total number of tries).
    """
    transcript, attempts = [], 0
    for _ in range(rounds):
        while True:
            attempts += 1
            s, b, z = simulate_round(pk)
            if v_star(pk, s) == b:
                transcript.append((s, b, z))
                break
    return transcript, attempts


class MaliciousVerifier(HonestVerifier):
    """V* that computes b from s instead of flipping a real coin."""

    def __init__(self, pk: PublicKey, strategy: Callable[[PublicKey, int], int]):
        super().__init__(pk)
        self.strategy = strategy

    def challenge(self, s: int) -> int:
        self._s, self._b = s, self.strategy(self.pk, s)
        return self._b


# --------------------------------------------------------------------------- proof of knowledge
def extract(pk: PublicKey, prover) -> int | None:
    """Rewinding extractor (slides 45-46).

    Let the prover commit to s, save its state (= rewinding), then ask BOTH
    questions on the same s:
        b = 1 -> z1 = r        b = 0 -> z0 = r*x
    and compute x = z0 / z1 mod N.
    So anyone who can answer both challenges actually knows x.
    Returns None if the prover fails one of the two questions.
    """
    s = prover.commit()
    rewound = copy.deepcopy(prover)
    z1 = prover.respond(1)
    z0 = rewound.respond(0)
    if not (check_round(pk, s, 1, z1) and check_round(pk, s, 0, z0)):
        return None
    return z0 * pow(z1, -1, pk.N) % pk.N


def extract_with_retries(pk: PublicKey, prover, tries: int = 64) -> int | None:
    for _ in range(tries):
        x = extract(pk, prover)
        if x is not None:
            return x
    return None


# --------------------------------------------------------------------------- Fiat-Shamir
def _challenge_bits(pk: PublicKey, message: bytes, commitments: list[int], k: int) -> list[int]:
    """Challenges b_1..b_k = H(N, y, message, s_1..s_k): the hash plays the verifier."""
    h = hashlib.shake_256()
    h.update(b"ZKP-QR-FiatShamir|")
    for v in (pk.N, pk.y, *commitments):
        h.update(v.to_bytes((v.bit_length() + 7) // 8 + 1, "big") + b"|")
    h.update(message)
    digest = int.from_bytes(h.digest((k + 7) // 8), "big")
    return [(digest >> i) & 1 for i in range(k)]


@dataclass
class NIZKProof:
    commitments: list[int] = field(default_factory=list)
    responses: list[int] = field(default_factory=list)


def fs_prove(pk: PublicKey, x: int, message: bytes = b"", rounds: int = 128) -> NIZKProof:
    """Non-interactive proof: k rounds in parallel, challenges come from the hash.

    If we put a message in, it's basically a signature (Fiat-Shamir 1986).
    """
    N = pk.N
    rs = [random_unit(N) for _ in range(rounds)]
    ss = [pow(r, 2, N) for r in rs]
    bits = _challenge_bits(pk, message, ss, rounds)
    zs = [r if b == 1 else r * x % N for r, b in zip(rs, bits)]
    return NIZKProof(ss, zs)


def fs_verify(pk: PublicKey, proof: NIZKProof, message: bytes = b"", rounds: int = 128) -> bool:
    if len(proof.commitments) != rounds or len(proof.responses) != rounds:
        return False
    bits = _challenge_bits(pk, message, proof.commitments, rounds)
    return all(check_round(pk, s, b, z)
               for s, b, z in zip(proof.commitments, bits, proof.responses))
