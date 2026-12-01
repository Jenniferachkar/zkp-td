"""Bonus : ZKP pour la 3-coloration de graphe (GMW, slides 54-61).

3-COL est NP-complet : avoir une ZKP pour ce problème donne une ZKP pour tout NP.

Un tour (slide 58) :
    P : permute aléatoirement les 3 couleurs, s'engage sur la couleur de chaque sommet
    V : choisit une arête (a, b) au hasard
    P : ouvre les engagements de a et b
    V : accepte ssi les ouvertures sont valides et f(a) != f(b)

Engagement : c = SHA-256(nonce || couleur), nonce aléatoire de 256 bits.
    - masquant (hiding) : c ne révèle rien de la couleur sans le nonce
    - liant (binding)   : ouvrir c sur deux couleurs différentes = trouver une collision SHA-256
"""
from __future__ import annotations

import hashlib
import itertools
import secrets

Edge = tuple[int, int]


# --------------------------------------------------------------------------- engagements
def commit(value: int) -> tuple[bytes, bytes]:
    nonce = secrets.token_bytes(32)
    return hashlib.sha256(nonce + bytes([value])).digest(), nonce


def open_ok(c: bytes, value: int, nonce: bytes) -> bool:
    return hashlib.sha256(nonce + bytes([value])).digest() == c


# --------------------------------------------------------------------------- graphes
def petersen() -> tuple[int, list[Edge]]:
    outer = [(i, (i + 1) % 5) for i in range(5)]
    inner = [(5 + i, 5 + (i + 2) % 5) for i in range(5)]
    spokes = [(i, i + 5) for i in range(5)]
    return 10, outer + inner + spokes


def k4() -> tuple[int, list[Edge]]:
    return 4, list(itertools.combinations(range(4), 2))


def find_3_coloring(n: int, edges: list[Edge]) -> list[int] | None:
    """Recherche exhaustive (backtracking), pour les petits graphes de démo."""
    adj = {v: set() for v in range(n)}
    for a, b in edges:
        adj[a].add(b)
        adj[b].add(a)
    col = [-1] * n

    def go(v: int) -> bool:
        if v == n:
            return True
        for c in range(3):
            if all(col[u] != c for u in adj[v]):
                col[v] = c
                if go(v + 1):
                    return True
        col[v] = -1
        return False

    return col if go(0) else None


def bad_edges(edges: list[Edge], coloring: list[int]) -> int:
    return sum(coloring[a] == coloring[b] for a, b in edges)


# --------------------------------------------------------------------------- acteurs
class ColoringProver:
    """Prouveur. Si on lui donne un coloriage faux, c'est un tricheur."""

    def __init__(self, n: int, edges: list[Edge], coloring: list[int]):
        self.n, self.edges, self._col = n, edges, coloring
        self._f = self._nonces = None

    def commit(self) -> list[bytes]:
        perm = [0, 1, 2]
        for i in (2, 1):  # Fisher-Yates avec un aléa cryptographique
            j = secrets.randbelow(i + 1)
            perm[i], perm[j] = perm[j], perm[i]
        self._f = [perm[c] for c in self._col]
        commitments, self._nonces = [], []
        for color in self._f:
            c, nonce = commit(color)
            commitments.append(c)
            self._nonces.append(nonce)
        return commitments

    def respond(self, edge: Edge) -> dict[int, tuple[int, bytes]]:
        return {v: (self._f[v], self._nonces[v]) for v in edge}


class ColoringVerifier:
    def __init__(self, n: int, edges: list[Edge]):
        self.n, self.edges = n, edges
        self._com = self._edge = None

    def challenge(self, commitments: list[bytes]) -> Edge:
        self._com = commitments
        self._edge = self.edges[secrets.randbelow(len(self.edges))]
        return self._edge

    def check(self, openings: dict[int, tuple[int, bytes]]) -> bool:
        a, b = self._edge
        if set(openings) != {a, b} or len(self._com) != self.n:
            return False
        (ca, na), (cb, nb) = openings[a], openings[b]
        return (ca in (0, 1, 2) and cb in (0, 1, 2) and ca != cb
                and open_ok(self._com[a], ca, na) and open_ok(self._com[b], cb, nb))


def run_coloring(prover, verifier, rounds: int) -> bool:
    for _ in range(rounds):
        com = prover.commit()
        edge = verifier.challenge(com)
        if not verifier.check(prover.respond(edge)):
            return False
    return True


def simulate_round(n: int, edges: list[Edge]):
    """Simulateur pour vérifieur honnête (slide 60), sans connaître de coloriage.

    Choisit d'avance l'arête (a, b), deux couleurs distinctes au hasard pour a et b,
    et une couleur quelconque (0) pour les autres sommets : grâce au masquage des
    engagements, le vérifieur ne peut pas voir la différence.
    """
    a, b = edges[secrets.randbelow(len(edges))]
    fa = secrets.randbelow(3)
    fb = (fa + 1 + secrets.randbelow(2)) % 3
    colors = [0] * n
    colors[a], colors[b] = fa, fb
    opened = [commit(c) for c in colors]
    commitments = [c for c, _ in opened]
    openings = {a: (fa, opened[a][1]), b: (fb, opened[b][1])}
    return commitments, (a, b), openings
