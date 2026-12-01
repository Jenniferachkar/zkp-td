"""ZKP TD - passwordless login with a zero-knowledge proof.

Scenario (slides 51-52): Alice wants to log in to her bank. Instead of sending
a password (which leaks if the bank's database gets hacked), she proves in
zero-knowledge that she knows a square root x of y mod N. The bank only stores
the public key (N, y).

Run:  python demo.py
"""
import hashlib
import secrets
import time
from collections import Counter

from zkp import coloring, qr


def title(text: str) -> None:
    print(f"\n{'=' * 72}\n{text}\n{'=' * 72}")


def tvd(a: Counter, b: Counter) -> float:
    """Total variation distance between two empirical distributions."""
    na, nb = sum(a.values()), sum(b.values())
    return 0.5 * sum(abs(a[k] / na - b[k] / nb) for k in set(a) | set(b))


class Bank:
    """Login server: it ONLY stores public keys."""

    def __init__(self, rounds: int = 40):
        self.users: dict[str, qr.PublicKey] = {}
        self.rounds = rounds

    def register(self, name: str, pk: qr.PublicKey) -> None:
        self.users[name] = pk

    def login(self, name: str, prover) -> tuple[bool, list]:
        verifier = qr.HonestVerifier(self.users[name])
        return qr.run_protocol(prover, verifier, self.rounds)


def main() -> None:
    # ------------------------------------------------------------------ 1
    title("1. Sign up: Alice generates her keys")
    t = time.perf_counter()
    pk, x = qr.keygen(1024)
    print(f"N  ({pk.N.bit_length()} bits)   = {str(pk.N)[:50]}...")
    print(f"y = x^2 mod N           = {str(pk.y)[:50]}...")
    print(f"secret x (Alice keeps it) = {str(x)[:50]}...")
    print(f"(generated in {time.perf_counter() - t:.2f} s)")
    bank = Bank(rounds=40)
    bank.register("alice", pk)
    print("The bank only stores (N, y). If its database leaks, x is still safe:")
    print("computing square roots mod N is as hard as factoring N.")

    # ------------------------------------------------------------------ 2
    title("2. Completeness: Alice (honest prover) logs in")
    alice = qr.HonestProver(pk, x)
    results = [bank.login("alice", alice)[0] for _ in range(50)]
    print(f"50 logins of 40 rounds: {sum(results)}/50 accepted  (expected: 50/50)")

    # ------------------------------------------------------------------ 3
    title("3. Soundness: Eve tries to log in as Alice without knowing x")
    print("Eve's best strategy: guess the challenge b before committing.")
    print(f"{'rounds k':>9} | {'measured success rate':>22} | {'theory 2^-k':>12}")
    trials = 4000
    for k in (1, 2, 3, 5, 8, 10):
        wins = sum(qr.run_protocol(qr.CheatingProver(pk), qr.HonestVerifier(pk), k)[0]
                   for _ in range(trials))
        print(f"{k:>9} | {wins / trials:>22.4f} | {2 ** -k:>12.4f}")
    eve_ok = sum(bank.login("alice", qr.CheatingProver(pk))[0] for _ in range(1000))
    print(f"With the bank's 40 rounds: {eve_ok}/1000 successful impersonations "
          f"(probability 2^-40 ~ {2**-40:.1e})")

    print("\nReplay attack: Eve recorded one of Alice's successful logins.")
    _, recorded = bank.login("alice", alice)
    replays = sum(bank.login("alice", qr.ReplayProver(recorded))[0] for _ in range(1000))
    print(f"Replaying the transcript: {replays}/1000 accepted - the bank picks new challenges.")

    # ------------------------------------------------------------------ 4
    title("4. Zero-knowledge: the verifier learns nothing")
    print("Small modulus N = 7 x 11 = 77 so we can compare the full distributions.")
    small = qr.PublicKey(77, pow(9, 2, 77))
    small_prover = qr.HonestProver(small, 9)
    n = 60_000

    def real_round():
        return qr.run_protocol(small_prover, qr.HonestVerifier(small), 1)[1][0]

    real1 = Counter(real_round() for _ in range(n))
    real2 = Counter(real_round() for _ in range(n))
    sim = Counter(qr.simulate_round(small) for _ in range(n))
    assert all(qr.check_round(small, *t) for t in sim), "invalid simulated transcript"
    print(f"Distinct transcripts (s, b, z): real = {len(real1)}, simulated = {len(sim)} "
          f"(expected 2 x |Z_77^*| = 120)")
    print(f"Total variation distance real / simulated: {tvd(real1, sim):.4f}")
    print(f"Distance real / real (just sampling noise): {tvd(real1, real2):.4f}")
    print("=> both distances are about the same, so the simulator and the real")
    print("   protocol give the same distribution. The simulator does NOT know x,")
    print("   so the transcript can't contain any info about x (perfect ZK).")

    print("\nCheating verifier V*: b = last bit of SHA-256(s) instead of a real coin flip.")

    def v_star(pk_, s):
        return hashlib.sha256(str(s).encode()).digest()[-1] & 1

    real_star = Counter(qr.run_protocol(small_prover, qr.MaliciousVerifier(small, v_star), 1)[1][0]
                        for _ in range(n))
    sim_star_rounds, attempts = qr.simulate_malicious(small, v_star, rounds=n)
    sim_star = Counter(sim_star_rounds)
    print(f"Simulator with rewinding: {attempts / n:.3f} tries per round on average "
          f"(expected 2)")
    print(f"Distance real(V*) / simulated(V*): {tvd(real_star, sim_star):.4f}")

    # ------------------------------------------------------------------ 5
    title("5. Proof of knowledge: the rewinding extractor")
    extracted = qr.extract_with_retries(pk, qr.HonestProver(pk, x))
    print(f"Extractor on Alice: got x back? {extracted == x}  "
          f"(x'^2 = y: {extracted is not None and pow(extracted, 2, pk.N) == pk.y})")
    print("Rewinding Alice after she commits to s gives r (b=1) and r*x (b=0),")
    print("so x = (r*x)/r. Anyone who can answer both challenges knows x.")
    eve_extract = qr.extract_with_retries(pk, qr.CheatingProver(pk))
    print(f"Extractor on Eve: {eve_extract}  (she can never answer both)")

    # ------------------------------------------------------------------ 6
    title("6. Fiat-Shamir: non-interactive proof / signature")
    msg = b"Send 100 EUR to Bob"
    t = time.perf_counter()
    proof = qr.fs_prove(pk, x, msg, rounds=128)
    t_prove = time.perf_counter() - t
    size = sum((v.bit_length() + 7) // 8 for v in proof.commitments + proof.responses)
    print(f"Alice signs {msg!r}: 128 rounds in parallel, challenges = SHAKE-256(N, y, msg, s_1..s_128)")
    print(f"Proof size ~ {size / 1024:.1f} KB, computed in {t_prove * 1000:.0f} ms")
    print(f"Anyone can verify it: {qr.fs_verify(pk, proof, msg)}")
    print(f"Same proof, changed message (1000 EUR): "
          f"{qr.fs_verify(pk, proof, b'Send 1000 EUR to Bob')}")
    forged = qr.NIZKProof(list(proof.commitments), list(proof.responses))
    forged.responses[0] = secrets.randbelow(pk.N)
    print(f"Tampered proof (one response changed): {qr.fs_verify(pk, forged, msg)}")

    # ------------------------------------------------------------------ 7
    title("7. Bonus: 3-coloring (NP-complete => ZKP for all of NP)")
    n_v, edges = coloring.petersen()
    col = coloring.find_3_coloring(n_v, edges)
    k = len(edges) ** 2
    ok = coloring.run_coloring(coloring.ColoringProver(n_v, edges, col),
                               coloring.ColoringVerifier(n_v, edges), k)
    print(f"Petersen graph ({n_v} vertices, {len(edges)} edges), valid coloring, "
          f"k = |E|^2 = {k} rounds: accepted = {ok}")

    n4, e4 = coloring.k4()
    print(f"Is K4 3-colorable? {coloring.find_3_coloring(n4, e4) is not None}")
    cheat_col = [0, 1, 2, 2]  # best you can do: 1 bad edge out of 6
    print(f"Cheater using coloring {cheat_col} ({coloring.bad_edges(e4, cheat_col)} "
          f"bad edge / {len(e4)}):")
    print(f"{'rounds k':>9} | {'measured acceptance':>20} | {'(1 - 1/|E|)^k':>14}")
    for k in (1, 5, 10, 20, 36):
        acc = sum(coloring.run_coloring(coloring.ColoringProver(n4, e4, cheat_col),
                                        coloring.ColoringVerifier(n4, e4), k)
                  for _ in range(2000))
        print(f"{k:>9} | {acc / 2000:>20.4f} | {(5 / 6) ** k:>14.4f}")

    real_pairs, sim_pairs = Counter(), Counter()
    prover = coloring.ColoringProver(n_v, edges, col)
    for _ in range(30_000):
        verifier = coloring.ColoringVerifier(n_v, edges)
        e = verifier.challenge(prover.commit())
        op = prover.respond(e)
        real_pairs[(op[e[0]][0], op[e[1]][0])] += 1
        _, (a, b), sop = coloring.simulate_round(n_v, edges)
        sim_pairs[(sop[a][0], sop[b][0])] += 1
    print(f"Colors revealed on the opened edge, real vs simulated: "
          f"distance = {tvd(real_pairs, sim_pairs):.4f}")
    print("(uniform over the 6 pairs of different colors in both cases: "
          "the random permutation hides the real coloring)")


if __name__ == "__main__":
    main()
