"""Tests for the KZG scheme and the gradebook.

Run from the TD folder:  python -m unittest -v   (~20 s because of the pairings)
"""
import secrets
import unittest

from py_ecc.optimized_bn128 import G1, multiply
from py_ecc.optimized_bn128 import curve_order as R

from kzg import grades as gb
from kzg import kzg, poly
from kzg import passproof as pp


class TestPoly(unittest.TestCase):
    def test_evaluate(self):
        self.assertEqual(poly.evaluate([1, 2, 3], 2), 1 + 4 + 12)

    def test_div_by_linear(self):
        f = [secrets.randbelow(R) for _ in range(6)]
        z = secrets.randbelow(R)
        h, rem = poly.div_by_linear(f, z)
        self.assertEqual(rem, poly.evaluate(f, z))
        # f(x) = (x - z) h(x) + f(z)
        self.assertEqual(poly.add(poly.mul([-z, 1], h), [rem]), poly.trim(f))

    def test_interpolate(self):
        xs, ys = [0, 1, 2, 3], [5, 14, 9, 20]
        f = poly.interpolate(xs, ys)
        self.assertEqual([poly.evaluate(f, x) for x in xs], ys)
        self.assertLessEqual(len(f), len(xs))


class TestKZG(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srs, cls.s = kzg.trusted_setup(max_degree=6)
        cls.f = [secrets.randbelow(R) for _ in range(5)]
        cls.C = kzg.commit(cls.srs, cls.f)

    def test_commitment_is_f_of_s(self):
        # com(f) = [f(s)]G
        self.assertTrue(kzg.same_point(self.C, multiply(G1, poly.evaluate(self.f, self.s))))

    def test_completeness(self):
        z = secrets.randbelow(R)
        y, proof = kzg.open_at(self.srs, self.f, z)
        self.assertEqual(y, poly.evaluate(self.f, z))
        self.assertTrue(kzg.verify(self.srs, self.C, z, y, proof))

    def test_wrong_value_rejected(self):
        y, proof = kzg.open_at(self.srs, self.f, 7)
        self.assertFalse(kzg.verify(self.srs, self.C, 7, y + 1, proof))

    def test_trapdoor_forges_and_simulates(self):
        y, real = kzg.open_at(self.srs, self.f, 3)
        self.assertTrue(kzg.same_point(kzg.proof_from_trapdoor(self.s, self.C, 3, y), real))
        fake = kzg.proof_from_trapdoor(self.s, self.C, 3, y + 5)
        self.assertTrue(kzg.verify(self.srs, self.C, 3, y + 5, fake))

    def test_ceremony(self):
        srs, s1 = kzg.trusted_setup(4)
        t = secrets.randbelow(R - 1) + 1
        srs2 = kzg.contribute(srs, t)
        direct, _ = kzg.trusted_setup(4, s=s1 * t % R)
        self.assertTrue(all(kzg.same_point(a, b) for a, b in zip(srs2.g1, direct.g1)))
        self.assertTrue(kzg.same_point(srs2.g2[1], direct.g2[1]))
        self.assertTrue(kzg.check_srs(srs2, samples=1))


class TestGrades(unittest.TestCase):
    GRADES = [14, 9, 17, 12]

    @classmethod
    def setUpClass(cls):
        cls.srs, cls.s = kzg.trusted_setup(max_degree=6)
        cls.book = gb.GradeBook(cls.srs, cls.GRADES)

    def test_student_can_verify(self):
        grade, proof = self.book.prove_grade(2)
        self.assertEqual(grade, 9)
        self.assertTrue(gb.verify_grade(self.srs, self.book.commitment, 2, grade, proof))

    def test_teacher_cannot_lie(self):
        fake, proof, remainder = self.book.try_to_lie(2, 16)
        self.assertNotEqual(remainder, 0)
        self.assertFalse(gb.verify_grade(self.srs, self.book.commitment, 2, fake, proof))

    def test_blinding_stops_brute_force(self):
        known = {2: 9, 3: 17, 4: 12}
        plain = gb.GradeBook(self.srs, self.GRADES, blinding=False)
        self.assertEqual(gb.brute_force_grade(self.srs, plain.commitment, known, 1, 4), 14)
        self.assertIsNone(gb.brute_force_grade(self.srs, self.book.commitment, known, 1, 4))


class TestPassProof(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srs, cls.s = kzg.trusted_setup(max_degree=6)
        cls.book = gb.GradeBook(cls.srs, [14, 9, 10, 20])
        cls.C = cls.book.commitment

    def test_passing_grades(self):
        for i in (1, 3, 4):   # 14, 10 (edge case), 20
            y, pi = self.book.prove_grade(i)
            self.assertTrue(pp.verify_pass(self.srs, self.C, i, pp.prove_pass(self.srs, self.C, i, y, pi)))

    def test_failing_grade(self):
        y, pi = self.book.prove_grade(2)
        with self.assertRaises(ValueError):
            pp.prove_pass(self.srs, self.C, 2, y, pi)
        for proof in pp.cheating_attempts(self.srs, self.C, 2, y, pi).values():
            self.assertFalse(pp.verify_pass(self.srs, self.C, 2, proof))

    def test_proof_bound_to_student(self):
        y, pi = self.book.prove_grade(1)
        proof = pp.prove_pass(self.srs, self.C, 1, y, pi)
        self.assertFalse(pp.verify_pass(self.srs, self.C, 2, proof))  # Bob can't reuse Alice's

    def test_simulator(self):
        self.assertTrue(pp.verify_pass(self.srs, self.C, 2, pp.simulate_pass(self.srs, self.s, self.C, 2)))


if __name__ == "__main__":
    unittest.main()
