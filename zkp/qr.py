"""Preuve à divulgation nulle de connaissance pour les résidus quadratiques.

Langage (slide 18) :  QR = {(N, y) : il existe x tel que y = x^2 mod N}
Témoin              :  x, une racine carrée de y modulo N.

Un tour du protocole (notation des slides) :
    P : choisit r aléatoire dans Z_N^*, envoie s = r^2 mod N
    V : tire un bit b
    P : si b = 1 envoie z = r ; si b = 0 envoie z = r*x mod N
    V : accepte ssi z^2 = s * y^(1-b) mod N

On répète k tours : un prouveur qui ne connaît pas x est pris avec probabilité 1 - 2^-k.

Ce module contient tout ce que le cours définit autour de ce protocole :
    - prouveur et vérifieur honnêtes            (complétude)
    - prouveur tricheur et attaque par rejeu    (soundness)
    - simulateurs, vérifieur honnête et V*      (zero-knowledge, slides 40-41)
    - extracteur par rembobinage                (preuve de connaissance, slides 45-46)
    - version non interactive par Fiat-Shamir   (slides 71-73), utilisée aussi comme signature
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


# --------------------------------------------------------------------------- clés
@dataclass(frozen=True)
class PublicKey:
    N: int
    y: int


def keygen(bits: int = 1024) -> tuple[PublicKey, int]:
    """Génère (clé publique (N, y), secret x) avec y = x^2 mod N.

    La factorisation de N est jetée : sans elle, retrouver x à partir de y
    est aussi dur que factoriser N (slide 7).
    """
    p = random_prime(bits // 2)
    q = random_prime(bits // 2)
    while q == p:
        q = random_prime(bits // 2)
    N = p * q
    x = random_unit(N)
    return PublicKey(N, pow(x, 2, N)), x


def check_round(pk: PublicKey, s: int, b: int, z: int) -> bool:
    """Prédicat de vérification d'un tour : z^2 = s * y^(1-b) mod N.

    On impose aussi s, z dans Z_N^* : sinon le tricheur enverrait s = z = 0,
    qui vérifie l'équation pour les deux défis.
    """
    N, y = pk.N, pk.y
    if b not in (0, 1) or not (0 < s < N and 0 < z < N):
        return False
    if math.gcd(s, N) != 1 or math.gcd(z, N) != 1:
        return False
    return pow(z, 2, N) == s * pow(y, 1 - b, N) % N


# --------------------------------------------------------------------------- acteurs
class HonestProver:
    """Connaît x avec x^2 = y mod N."""

    def __init__(self, pk: PublicKey, x: int):
        assert pow(x, 2, pk.N) == pk.y, "x n'est pas une racine de y"
        self.pk, self._x, self._r = pk, x, None

    def commit(self) -> int:
        self._r = random_unit(self.pk.N)
        return pow(self._r, 2, self.pk.N)

    def respond(self, b: int) -> int:
        return self._r if b == 1 else self._r * self._x % self.pk.N


class CheatingProver:
    """Ne connaît pas x (y peut même ne pas être un carré).

    Stratégie optimale : parier sur le défi c avant de s'engager.
        c = 1 : s = r^2        et répondre z = r     (marche si b = 1)
        c = 0 : s = r^2 / y    et répondre z = r     (marche si b = 0, car z^2 = s*y)
    Le pari est bon avec probabilité 1/2 exactement.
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
        return random_unit(self.pk.N)  # ne sait pas répondre : réponse au hasard


class ReplayProver:
    """Attaquant qui a intercepté une authentification réussie et la rejoue."""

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
    """Exécute k tours ; renvoie (accepté ?, transcript = vue du vérifieur)."""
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
    """Simulateur pour le vérifieur honnête (slide 40), SANS connaître x.

    On choisit la réponse d'abord, puis on fabrique l'engagement qui va avec :
        b au hasard, z au hasard dans Z_N^*, s = z^2 / y^(1-b) mod N.
    (s, b, z) a exactement la même loi qu'une vraie exécution :
    b uniforme, z uniforme dans Z_N^*, et s déterminé par (b, z).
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
    """Simulateur pour un vérifieur malhonnête V* quelconque (slide 41).

    V* choisit son défi comme il veut en fonction de s. Le simulateur devine b,
    fabrique (s, z), et « rembobine » V* si V*(s) != b. Comme s ne dépend pas
    de b (s est un carré uniforme dans les deux cas), le pari est bon avec
    probabilité 1/2 : 2 essais en moyenne par tour.
    Renvoie (transcript simulé, nombre total d'essais).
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
    """V* qui ne tire pas son défi au hasard mais le calcule à partir de s."""

    def __init__(self, pk: PublicKey, strategy: Callable[[PublicKey, int], int]):
        super().__init__(pk)
        self.strategy = strategy

    def challenge(self, s: int) -> int:
        self._s, self._b = s, self.strategy(self.pk, s)
        return self._b


# --------------------------------------------------------------------------- preuve de connaissance
def extract(pk: PublicKey, prover) -> int | None:
    """Extracteur par rembobinage (slides 45-46).

    On fait s'engager le prouveur, on photographie son état (rembobinage),
    puis on lui pose LES DEUX questions sur le même engagement s :
        b = 1 -> z1 = r        b = 0 -> z0 = r*x
    et on calcule x = z0 / z1 mod N.
    Un prouveur capable de répondre aux deux défis connaît donc x.
    Renvoie None si le prouveur échoue à l'une des deux questions.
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
    """Défis b_1..b_k = H(N, y, message, s_1..s_k) : le hash remplace le vérifieur."""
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
    """Preuve non interactive : k tours en parallèle, défis tirés du hash.

    Avec un message, c'est un schéma de signature (Fiat-Shamir 1986).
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
