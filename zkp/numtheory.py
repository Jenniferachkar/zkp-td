"""Outils d'arithmétique modulaire (bibliothèque standard uniquement)."""
import math
import secrets

_SMALL_PRIMES = [p for p in range(3, 1000, 2) if all(p % d for d in range(3, int(p**0.5) + 1, 2))]


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Test de primalité de Miller-Rabin (erreur <= 4^-rounds)."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits: int) -> int:
    """Nombre premier aléatoire d'exactement `bits` bits."""
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


def random_unit(n: int) -> int:
    """Élément uniforme de Z_n^* (1 <= r < n, pgcd(r, n) = 1)."""
    while True:
        r = secrets.randbelow(n - 1) + 1
        if math.gcd(r, n) == 1:
            return r


def units(n: int) -> list[int]:
    """Liste de Z_n^* (uniquement pour les petits n des expériences)."""
    return [r for r in range(1, n) if math.gcd(r, n) == 1]
