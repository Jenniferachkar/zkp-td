"""ZKP TD - KZG polynomial commitments, with a "committed gradebook" example.

Run:  python demo.py      (takes ~1 min, pairings in pure Python are slow)
"""
import secrets
import time

from py_ecc.optimized_bn128 import curve_order as R
from py_ecc.optimized_bn128 import normalize

from kzg import grades as gb
from kzg import kzg
from kzg import passproof as pp

STUDENTS = ["Alice", "Bob", "Chloe", "David", "Emma", "Farid"]
GRADES = [14, 9, 17, 12, 11, 15]


def title(text: str) -> None:
    print(f"\n{'=' * 72}\n{text}\n{'=' * 72}")


def short(point) -> str:
    x, _ = normalize(point)
    return f"({str(x.n)[:20]}..., ...)"


def main() -> None:
    # ------------------------------------------------------------------ 1
    title("1. Setup: a 'powers of tau' ceremony with 3 participants")
    t = time.perf_counter()
    srs, s1 = kzg.trusted_setup(max_degree=8)   # participant 1
    s2 = secrets.randbelow(R - 1) + 1
    s3 = secrets.randbelow(R - 1) + 1
    srs = kzg.contribute(srs, s2)                # participant 2
    srs = kzg.contribute(srs, s3)                # participant 3
    s = s1 * s2 * s3 % R  # nobody knows this unless all 3 share their secret
    print(f"SRS = {{G, [s]G, ..., [s^{srs.max_degree}]G}} + {{H, [s]H}}, "
          f"built in {time.perf_counter() - t:.2f} s")
    print("The final secret is s = s1*s2*s3: as long as ONE participant deletes")
    print("their secret, nobody can rebuild s.")
    print(f"Pairing check that the SRS really is powers of one s: {kzg.check_srs(srs)}")

    # ------------------------------------------------------------------ 2
    title("2. Commit: the teacher commits to all the grades")
    book = gb.GradeBook(srs, GRADES, blinding=True)
    C = book.commitment
    print("Grades are encoded as a polynomial: f(i) = grade of student i,")
    print("plus a random blinding value at f(0) that is never opened.")
    print(f"Published commitment C = [f(s)]G = {short(C)}")
    print("That's one curve point (64 bytes) for the whole class, whatever its size.")

    # ------------------------------------------------------------------ 3
    title("3. Completeness: every student checks their own grade")
    for i, name in enumerate(STUDENTS, start=1):
        t = time.perf_counter()
        grade, proof = book.prove_grade(i)
        ok = gb.verify_grade(srs, C, i, grade, proof)
        print(f"  {name:<6} gets {grade:>2}/20 + proof -> valid: {ok}  "
              f"({time.perf_counter() - t:.2f} s)")

    # ------------------------------------------------------------------ 4
    title("4. Binding: the teacher can't lie about a grade")
    fake, fake_proof, remainder = book.try_to_lie(2, 16)
    print(f"Teacher tries to prove Bob got {fake}/20 (he really got {GRADES[1]}):")
    signed = remainder - R if remainder > R // 2 else remainder
    print(f"  (f(x) - 16) / (x - 2) has remainder f(2) - 16 = {signed} != 0, "
          f"so no valid h(x) exists")
    print(f"  proof accepted? {gb.verify_grade(srs, C, 2, fake, fake_proof)}")
    grade3, proof3 = book.prove_grade(3)
    print(f"Bob reuses Chloe's proof to claim her {grade3}/20: "
          f"{gb.verify_grade(srs, C, 2, grade3, proof3)}")

    # ------------------------------------------------------------------ 5
    title("5. Hiding / zero-knowledge: students learn nothing about the others")
    known = {i: g for i, g in enumerate(GRADES, start=1) if i != 1}
    print("Attack: Bob somehow knows everyone's grade except Alice's, and tries")
    print("the 21 possible grades until the commitment matches.")
    unblinded = gb.GradeBook(srs, GRADES, blinding=False)
    found = gb.brute_force_grade(srs, unblinded.commitment, known, unknown=1, n=len(GRADES))
    print(f"  without blinding: Alice's grade found = {found}")
    found = gb.brute_force_grade(srs, C, known, unknown=1, n=len(GRADES))
    print(f"  with blinding:    Alice's grade found = {found}")
    print("With the random f(0), C = [f(s)]G is a uniformly random point even if you")
    print("know all the opened grades, so there's nothing to brute force.")

    print("\nSimulator (like in lecture 1): someone with the trapdoor s makes the proof")
    print("for Emma from public info only (C, 5, grade), without knowing f.")
    grade5, real = book.prove_grade(5)
    simulated = kzg.proof_from_trapdoor(s, C, 5, grade5)
    print(f"  simulated proof == real proof? {kzg.same_point(simulated, real)}")
    print("  -> the proof is fully determined by (C, z, y), so it reveals nothing more")
    print("     than the grade itself.")

    # ------------------------------------------------------------------ 6
    title("6. Why the toxic waste must be deleted")
    forged = kzg.proof_from_trapdoor(s, C, 2, 20)
    print(f"If s leaks, the teacher can 'prove' Bob got 20/20: "
          f"accepted = {gb.verify_grade(srs, C, 2, 20, forged)}")
    partial = kzg.proof_from_trapdoor(s1 * s2 % R, C, 2, 20)
    print(f"With only 2 of the 3 secrets (s1*s2): "
          f"accepted = {gb.verify_grade(srs, C, 2, 20, partial)}")

    # ------------------------------------------------------------------ 7
    title("7. The real ZKP: 'my grade is >= 10' without revealing it")
    print("Students apply for an internship. The recruiter only gets the public")
    print("commitment C and a proof that the student's grade is >= 10.")
    for i, name in enumerate(STUDENTS, start=1):
        y, pi = book.prove_grade(i)       # what the teacher gave the student
        try:
            t = time.perf_counter()
            proof = pp.prove_pass(srs, C, i, y, pi)
            ok = pp.verify_pass(srs, C, i, proof)
            print(f"  {name:<6} -> proof accepted: {ok}  "
                  f"({pp.proof_size(proof)} bytes, {time.perf_counter() - t:.2f} s)")
        except ValueError:
            print(f"  {name:<6} -> can't make an honest proof (grade < 10)")

    print("\nBob (9/20) tries to cheat anyway:")
    y, pi = book.prove_grade(2)
    for attempt, proof in pp.cheating_attempts(srs, C, 2, y, pi).items():
        print(f"  {attempt:<52} accepted: {pp.verify_pass(srs, C, 2, proof)}")

    print("\nWhat the recruiter sees for Alice and Farid (14 and 15):")
    for i in (1, 6):
        y, pi = book.prove_grade(i)
        proof = pp.prove_pass(srs, C, i, y, pi)
        print(f"  {STUDENTS[i - 1]:<6} Cy = {short(proof.cy)}  B_0 = {short(proof.bits[0].B)}")
    print("  -> random-looking points: Cy = y*G + rho*K is a Pedersen commitment,")
    print("     perfectly hiding thanks to the random rho.")

    print("\nSimulator: with the trapdoor s, a valid proof for Emma is made WITHOUT her grade:")
    sim = pp.simulate_pass(srs, s, C, 5)
    print(f"  simulated proof accepted: {pp.verify_pass(srs, C, 5, sim)}")
    print("  -> since proofs can be made without the grade, they can't leak it.")
    print("     (and it's one more reason why s must be deleted)")


if __name__ == "__main__":
    main()
