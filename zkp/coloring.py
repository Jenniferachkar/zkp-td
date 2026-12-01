"""Bonus: ZKP for graph 3-coloring (GMW, slides 54-61).

3-COL is NP-complete, so a ZKP for it gives a ZKP for everything in NP.

One round (slide 58):
    P: randomly permutes the 3 colors, commits to the color of every vertex
    V: picks a random edge (a, b)
    P: opens the commitments of a and b
    V: accepts iff both openings are valid and f(a) != f(b)

Commitment: c = SHA-256(nonce || color) with a random 256-bit nonce.
    - hiding: without the nonce, c says nothing about the color
    - binding: opening c to two different colors = finding a SHA-256 collision
"""
from __future__ import annotations

import hashlib
import itertools
import secrets

Edge = tuple[int, int]


# --------------------------------------------------------------------------- commitments
def commit(value: int) -> tuple[bytes, bytes]:
    nonce = secrets.token_bytes(32)
    return hashlib.sha256(nonce + bytes([value])).digest(), nonce


def open_ok(c: bytes, value: int, nonce: bytes) -> bool:
    return hashlib.sha256(nonce + bytes([value])).digest() == c


# --------------------------------------------------------------------------- graphs
def petersen() -> tuple[int, list[Edge]]:
    outer = [(i, (i + 1) % 5) for i in range(5)]
    inner = [(5 + i, 5 + (i + 2) % 5) for i in range(5)]
    spokes = [(i, i + 5) for i in range(5)]
    return 10, outer + inner + spokes


def k4() -> tuple[int, list[Edge]]:
    return 4, list(itertools.combinations(range(4), 2))


def find_3_coloring(n: int, edges: list[Edge]) -> list[int] | None:
    """Brute force backtracking, fine for the small demo graphs."""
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


# --------------------------------------------------------------------------- prover / verifier
class ColoringProver:
    """Prover. If you give it a wrong coloring, it's a cheater."""

    def __init__(self, n: int, edges: list[Edge], coloring: list[int]):
        self.n, self.edges, self._col = n, edges, coloring
        self._f = self._nonces = None

    def commit(self) -> list[bytes]:
        perm = [0, 1, 2]
        for i in (2, 1):  # Fisher-Yates shuffle with crypto randomness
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
    """Honest-verifier simulator (slide 60), doesn't know any valid coloring.

    Picks the edge (a, b) in advance, gives a and b two different random colors
    and color 0 to everything else. Since the commitments are hiding, the
    verifier can't tell the difference.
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
