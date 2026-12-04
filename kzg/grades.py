"""Application: a teacher commits to the grades of the whole class.

- The teacher publishes ONE commitment C (a single curve point) for all the grades.
- Each student gets their own grade + a proof that it's the one inside C.
- The teacher can't change a grade afterwards or give a different grade to someone (binding).
- A student learns nothing about the other students' grades (hiding).

Encoding (like in PLONK): student i (1..n) is the point x = i, so f(i) = grade of student i.
For hiding we also put a random value at x = 0 that is never opened (the "blinding" value).
Without it, someone who can guess the other grades can brute force the last one
(only 21 possible grades!), see `brute_force_grade`.
"""
from __future__ import annotations

import secrets

from py_ecc.optimized_bn128 import curve_order as R

from . import kzg, poly

BLIND_POINT = 0


class GradeBook:
    def __init__(self, srs: kzg.SRS, grades: list[int], blinding: bool = True):
        assert len(grades) + 1 <= srs.max_degree + 1, "class too big for this SRS"
        self.srs, self.grades = srs, list(grades)
        xs = [BLIND_POINT] + list(range(1, len(grades) + 1))
        blind = secrets.randbelow(R) if blinding else 0
        self._f = poly.interpolate(xs, [blind] + self.grades)
        self.commitment = kzg.commit(srs, self._f)   # the only thing published

    def prove_grade(self, student: int):
        """Grade + proof for student number `student` (1..n)."""
        assert 1 <= student <= len(self.grades), "no such student"
        return kzg.open_at(self.srs, self._f, student)

    def try_to_lie(self, student: int, fake_grade: int):
        """A dishonest teacher wants to prove student got `fake_grade`.

        Honest recipe: h = (f - fake) / (x - student). But that division only works
        if f(student) = fake. Otherwise there's a remainder, and the best the teacher
        can do is commit to the quotient and ignore the remainder -> the pairing check fails.
        """
        h, remainder = poly.div_by_linear(poly.sub(self._f, [fake_grade]), student)
        return fake_grade, kzg.commit(self.srs, h), remainder


def verify_grade(srs: kzg.SRS, commitment, student: int, grade: int, proof) -> bool:
    return 0 <= grade <= 20 and kzg.verify(srs, commitment, student, grade, proof)


def brute_force_grade(srs: kzg.SRS, commitment, known: dict[int, int], unknown: int,
                      n: int) -> int | None:
    """Attack on a gradebook WITHOUT blinding: a student who knows (or guesses) every
    grade except one tries all 21 possible values and recomputes the commitment.
    Returns the hidden grade if it works, None otherwise."""
    for guess in range(21):
        grades = [guess if i == unknown else known[i] for i in range(1, n + 1)]
        xs = [BLIND_POINT] + list(range(1, n + 1))
        f = poly.interpolate(xs, [0] + grades)  # assumes the blinding value is 0
        if kzg.same_point(kzg.commit(srs, f), commitment):
            return guess
    return None
