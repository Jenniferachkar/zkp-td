"""Tests des propriétés : complétude, soundness, zero-knowledge, preuve de connaissance.

Lancer depuis le dossier du TD :  python -m unittest -v
"""
import unittest

from zkp import coloring, qr
from zkp.numtheory import is_probable_prime, units


class TestNumTheory(unittest.TestCase):
    def test_primality(self):
        self.assertTrue(is_probable_prime(2**127 - 1))       # premier de Mersenne
        self.assertFalse(is_probable_prime(561))              # nombre de Carmichael
        self.assertFalse(is_probable_prime((2**61 - 1) * (2**31 - 1)))


class TestQR(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pk, cls.x = qr.keygen(512)

    def test_completeness(self):
        for _ in range(20):
            ok, _ = qr.run_protocol(qr.HonestProver(self.pk, self.x), qr.HonestVerifier(self.pk), 40)
            self.assertTrue(ok)

    def test_soundness_cheater_rejected(self):
        wins = sum(qr.run_protocol(qr.CheatingProver(self.pk), qr.HonestVerifier(self.pk), 20)[0]
                   for _ in range(200))
        self.assertEqual(wins, 0)  # proba d'un faux positif : 200 * 2^-20

    def test_soundness_one_round_is_half(self):
        n = 4000
        wins = sum(qr.run_protocol(qr.CheatingProver(self.pk), qr.HonestVerifier(self.pk), 1)[0]
                   for _ in range(n))
        self.assertAlmostEqual(wins / n, 0.5, delta=0.05)

    def test_zero_commitment_trick_rejected(self):
        # s = z = 0 vérifie z^2 = s*y^(1-b) pour tout b : doit être refusé
        self.assertFalse(qr.check_round(self.pk, 0, 0, 0))
        self.assertFalse(qr.check_round(self.pk, 0, 1, 0))

    def test_replay_rejected(self):
        _, t = qr.run_protocol(qr.HonestProver(self.pk, self.x), qr.HonestVerifier(self.pk), 40)
        ok, _ = qr.run_protocol(qr.ReplayProver(t), qr.HonestVerifier(self.pk), 40)
        self.assertFalse(ok)

    def test_simulated_transcripts_are_valid(self):
        for s, b, z in qr.simulate(self.pk, 100):
            self.assertTrue(qr.check_round(self.pk, s, b, z))

    def test_simulator_exact_distribution_small_modulus(self):
        # Zero-knowledge PARFAIT : pour chaque b, l'application z -> (s, b, z) est
        # une bijection de Z_N^* vers les transcripts valides, donc réel et simulé
        # sont tous deux uniformes sur le MÊME ensemble de 2*phi(N) transcripts.
        pk = qr.PublicKey(77, pow(9, 2, 77))
        U = units(77)
        real_support = {(r * r % 77, b, r if b else r * 9 % 77) for r in U for b in (0, 1)}
        sim_support = {(z * z * pow(pow(pk.y, 1 - b, 77), -1, 77) % 77, b, z) for z in U for b in (0, 1)}
        self.assertEqual(real_support, sim_support)
        self.assertEqual(len(real_support), 2 * len(U))

    def test_malicious_verifier_simulation(self):
        v_star = lambda pk, s: s & 1  # noqa: E731
        t, attempts = qr.simulate_malicious(self.pk, v_star, 500)
        self.assertTrue(all(b == v_star(self.pk, s) and qr.check_round(self.pk, s, b, z)
                            for s, b, z in t))
        self.assertAlmostEqual(attempts / 500, 2.0, delta=0.3)

    def test_extractor(self):
        x = qr.extract(self.pk, qr.HonestProver(self.pk, self.x))
        self.assertEqual(x, self.x)
        self.assertIsNone(qr.extract_with_retries(self.pk, qr.CheatingProver(self.pk), 32))

    def test_fiat_shamir(self):
        proof = qr.fs_prove(self.pk, self.x, b"msg", rounds=80)
        self.assertTrue(qr.fs_verify(self.pk, proof, b"msg", rounds=80))
        self.assertFalse(qr.fs_verify(self.pk, proof, b"other", rounds=80))
        other_pk, _ = qr.keygen(512)
        self.assertFalse(qr.fs_verify(other_pk, proof, b"msg", rounds=80))


class TestColoring(unittest.TestCase):
    def test_commitment(self):
        c, nonce = coloring.commit(2)
        self.assertTrue(coloring.open_ok(c, 2, nonce))
        self.assertFalse(coloring.open_ok(c, 1, nonce))

    def test_completeness_petersen(self):
        n, e = coloring.petersen()
        col = coloring.find_3_coloring(n, e)
        self.assertEqual(coloring.bad_edges(e, col), 0)
        self.assertTrue(coloring.run_coloring(coloring.ColoringProver(n, e, col),
                                              coloring.ColoringVerifier(n, e), len(e) ** 2))

    def test_soundness_k4(self):
        n, e = coloring.k4()
        self.assertIsNone(coloring.find_3_coloring(n, e))
        acc = sum(coloring.run_coloring(coloring.ColoringProver(n, e, [0, 1, 2, 2]),
                                        coloring.ColoringVerifier(n, e), 100)
                  for _ in range(200))
        self.assertEqual(acc, 0)  # (5/6)^100 ≈ 1e-8 par essai

    def test_simulator_valid(self):
        n, e = coloring.petersen()
        for _ in range(50):
            com, edge, op = coloring.simulate_round(n, e)
            v = coloring.ColoringVerifier(n, e)
            v._com, v._edge = com, edge
            self.assertTrue(v.check(op))


if __name__ == "__main__":
    unittest.main()
