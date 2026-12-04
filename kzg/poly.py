"""Polynomials over F_r, where r is the order of the BN254 curve group.

A polynomial is a list of coefficients, lowest degree first:
    [f0, f1, f2] means f(x) = f0 + f1*x + f2*x^2
"""
from py_ecc.optimized_bn128 import curve_order as R


def trim(f: list[int]) -> list[int]:
    f = [c % R for c in f]
    while len(f) > 1 and f[-1] == 0:
        f.pop()
    return f


def evaluate(f: list[int], x: int) -> int:
    """Horner's method."""
    result = 0
    for c in reversed(f):
        result = (result * x + c) % R
    return result


def add(f: list[int], g: list[int]) -> list[int]:
    n = max(len(f), len(g))
    f, g = f + [0] * (n - len(f)), g + [0] * (n - len(g))
    return trim([a + b for a, b in zip(f, g)])


def sub(f: list[int], g: list[int]) -> list[int]:
    return add(f, [-c for c in g])


def mul(f: list[int], g: list[int]) -> list[int]:
    out = [0] * (len(f) + len(g) - 1)
    for i, a in enumerate(f):
        for j, b in enumerate(g):
            out[i + j] = (out[i + j] + a * b) % R
    return trim(out)


def div_by_linear(f: list[int], z: int) -> tuple[list[int], int]:
    """Divides f(x) by (x - z) with synthetic division.

    Returns (h, remainder) with f(x) = (x - z) * h(x) + remainder.
    The remainder is just f(z), so (x - z) divides f(x) - f(z) exactly.
    """
    if len(f) == 1:
        return [0], f[0] % R
    h = [0] * (len(f) - 1)
    carry = 0
    for i in range(len(f) - 1, 0, -1):
        carry = (carry * z + f[i]) % R
        h[i - 1] = carry
    remainder = (carry * z + f[0]) % R
    return trim(h), remainder


def interpolate(xs: list[int], ys: list[int]) -> list[int]:
    """Lagrange interpolation: the unique polynomial of degree < n with f(xs[i]) = ys[i]."""
    assert len(xs) == len(ys) and len(set(xs)) == len(xs), "need distinct points"
    result = [0]
    for i, (xi, yi) in enumerate(zip(xs, ys)):
        # L_i(x) = prod_{j != i} (x - xj) / (xi - xj)
        num, denom = [1], 1
        for j, xj in enumerate(xs):
            if j != i:
                num = mul(num, [-xj, 1])
                denom = denom * (xi - xj) % R
        coef = yi * pow(denom, -1, R) % R
        result = add(result, [c * coef for c in num])
    return result
