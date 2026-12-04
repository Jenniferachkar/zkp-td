# ZKP TD – "My grade is ≥ 10", proved in zero-knowledge with KZG

```
pip install -r requirements.txt   # only py_ecc (BN254 curve + pairing)
python demo.py                    # full scenario, ~1 min (pairings in pure Python are slow)
python -m unittest -v             # 15 tests
```

## 1. What I want to implement

A teacher publishes **one commitment `C`** for the grades of the whole class. Later a
student applies for an internship, and the recruiter only needs to know that the student
**passed**, not the exact grade.

So the statement I want to prove in zero-knowledge is:

> "The grade committed in `C` for student `z` is **≥ 10**", without revealing the grade.

- **Public:** the teacher's commitment `C`, the student number `z`, the pass mark 10, the setup parameters (SRS)
- **Secret (witness):** the grade `y` and the proof `π` the teacher gave the student

For the commitment I use the **KZG (Kate) polynomial commitment scheme**, which is what PLONK
uses. I learned it from the video *"How does PLONK work? Part 10: The Kate polynomial
commitment scheme"*.

## 2. The method

### Step 1 – Encode the grades as a polynomial

Like in PLONK, the grades are put in a polynomial by interpolation: `f(i) = grade of student i`.
I also add a **random value at `f(0)`**, never opened, so the commitment hides the grades
(see section 5).

### Step 2 – KZG commitment

**Setup.** Pick a secret `s` and publish `SRS = {G, [s]G, [s²]G, ..., [s^d]G}` and `{H, [s]H}`.
Then `s` must be deleted (it's the "toxic waste"). To avoid trusting one person, I did a small
**3-person ceremony**: each participant multiplies `[s^i]G` by `t^i` with their own secret `t`.
The final secret is `s1·s2·s3`, so one honest participant is enough.

**Commit.** `com(f) = f0·G + f1·[s]G + f2·[s²]G + ... = [f(s)]G`. One curve point (64 bytes), whatever the class size.

**Evaluation proof.** `f(z) = y` exactly when `(x - z)` divides `f(x) - y`, so the teacher computes
`h(x) = (f(x) - y) / (x - z)` and gives the student `y` and `π = com(h) = [h(s)]G`.

### Step 3 – Hide the grade in the opening

The normal KZG check uses `y` in the clear. Instead, the student sends a **Pedersen commitment**
of the grade, built from the SRS:

```
K   = [s]G - [z]G = [s - z]G      (nobody knows its log, since nobody knows s)
Cy  = y·G + ρ·K                   (ρ random, so Cy looks completely random)
π'  = π - ρ·G
```

It still verifies because `f(s) - y - ρ(s - z) = (h(s) - ρ)(s - z)`.

### Step 4 – Range proof on the hidden grade

`y ≥ 10` means `d = y - 10 ≥ 0`. I write `d` with 4 bits (`d = b0 + 2b1 + 4b2 + 8b3`) and
commit to each bit: `B_j = b_j·G + r_j·K`. The `r_j` are picked so that
`B0 + 2B1 + 4B2 + 8B3 = Cy - 10·G`.

For each bit, an **OR proof** (a Σ-protocol) shows `B_j` hides 0 **or** 1 without saying which:
"I know `r` with `B_j = r·K`" **or** "I know `r` with `B_j - G = r·K`". The branch the student
can't really do is **simulated** (pick the answer first, then the matching first message, the
same trick as the simulator in lecture 1). **Fiat-Shamir** (slide 71) replaces the verifier's
random challenge with a hash, so the whole proof is non-interactive.

## 3. The circuit

Here is the statement written as constraints over the field F_r, like you would write them for PLONK:

```
public:  C, z, 10            secret:  y, b0, b1, b2, b3

  (1)  f(z) = y           where C = com(f)       -> the grade really comes from the teacher
  (2)  b_j · (b_j - 1) = 0     for j = 0..3      -> each b_j is a bit
  (3)  b0 + 2·b1 + 4·b2 + 8·b3 = y - 10          -> y - 10 is between 0 and 15
```

As a diagram:

```
   C, z ──► [ KZG opening ] ──► y ──► [ - 10 ] ──► d ─────────┐
                                                              ▼
   b0 ──► [ b(b-1)=0 ] ─► ×1 ─┐                          [ equal? ]
   b1 ──► [ b(b-1)=0 ] ─► ×2 ─┤                               ▲
   b2 ──► [ b(b-1)=0 ] ─► ×4 ─┼──► [ sum ] ───────────────────┘
   b3 ──► [ b(b-1)=0 ] ─► ×8 ─┘
```

If all three hold, then `10 ≤ y ≤ 25`, so the grade is ≥ 10.

Honestly, I didn't build a full PLONK prover that compiles this circuit into polynomials. Each
constraint is proved with its own "gadget":

| constraint | how it's proved |
|---|---|
| (1) `f(z) = y` | hiding KZG opening (pairing check) |
| (2) `b_j ∈ {0,1}` | OR proof on the bit commitment `B_j` |
| (3) weighted sum = `y - 10` | homomorphic property: `Σ 2^j·B_j` is a commitment to `Σ 2^j·b_j` |

## 4. The verification

The recruiter gets `(Cy, π', B0..B3, and for each bit a0, a1, c0, c1, s0, s1)`, about 1.4 KB in
total, and checks:

1. **The hidden value is the committed grade (KZG, pairing):**
   `e(C - Cy, H) == e(π', [s]H - [z]H)`
2. **The bits add up to `y - 10`:**
   `B0 + 2·B1 + 4·B2 + 8·B3 == Cy - 10·G`
3. **Each `B_j` hides 0 or 1 (OR proof):**
   - `c0 + c1 == Hash(C, z, Cy, π', 10, j, B_j, a0, a1)` (Fiat-Shamir challenge)
   - `s0·K == a0 + c0·B_j`
   - `s1·K == a1 + c1·(B_j - G)`

If everything passes, the recruiter is convinced the grade is ≥ 10 and learns nothing else.
Proving + verifying takes ~2 s here, mostly the 2 pairings.

For reference, the plain KZG check (when the grade is shown) is just
`e(C - [y]G, H) == e(π, [s]H - [z]H)`. It comes from `f(s) - y = (s - z)·h(s)`: we can't
multiply two hidden values, but the pairing can, since `e([a]G, [b]H) = e(G, H)^(ab)`.

## 5. Why it's a ZKP (the 3 properties from lecture 1)

All numbers come from one run of `demo.py`.

**Completeness.** Every student with ≥ 10 gets an accepted proof (Alice 14, Chloe 17, David 12,
Emma 11, Farid 15). Bob (9) can't even build an honest proof, since `9 - 10 = -1` has no 4-bit
decomposition.

**Soundness.** Bob tries to cheat anyway, and all 3 attempts are rejected:

| Bob's attempt | what catches him |
|---|---|
| hide 10 instead of 9, with his real KZG proof | check 1 (the pairing): `π'` matches 9, not 10 |
| hide the real 9 but give bits for 10 | check 2: the bits don't add up to `Cy - 10G` |
| hide the real 9 with "bit 0" = -1 | check 3: he can't do either branch of the OR proof |

He also can't reuse Alice's proof: it's bound to her student number `z`. Soundness relies on
nobody knowing `s`. With `s`, you can open `Cy` to anything (section 6).

**Zero-knowledge.**
- `Cy = y·G + ρ·K` is a Pedersen commitment. With a random `ρ` it's a uniformly random point,
  whatever `y` is.
- Each OR proof looks the same whether the bit is 0 or 1 (the fake branch has exactly the same
  distribution as the real one).
- **Simulator:** with the trapdoor `s`, the demo builds an accepted proof for Emma **without
  knowing her grade**. Proofs can be made without the grade, so they can't leak it. It's the
  simulation paradigm from the lecture, except the simulator gets its power from the setup
  trapdoor.

**Why the blinding value `f(0)` matters.** Without it there's an easy attack. Grades only go
from 0 to 20, so if Bob knows everyone's grade except Alice's, he can try the 21 values and
recompute `C`. Without blinding: **Alice's grade found (14)**. With blinding: **nothing found**.

## 6. The setup and the toxic waste

Knowing `s` breaks everything: with `π = (C - [y]G) / (s - z)` the teacher can "prove" Bob got
**20/20, and it's accepted**. With only 2 of the 3 ceremony secrets, the forged proof is
**rejected**. That's the point of the ceremony.

## 7. Expected output

The full outputs are saved in [`outputs/demo_output.txt`](outputs/demo_output.txt) and
[`outputs/test_output.txt`](outputs/test_output.txt). Every run uses fresh randomness, so the
curve points and timings change each time. The `True`/`False` results and the grades are
always the same.

Output of `python demo.py`:

```
========================================================================
1. Setup: a 'powers of tau' ceremony with 3 participants
========================================================================
SRS = {G, [s]G, ..., [s^8]G} + {H, [s]H}, built in 0.59 s
The final secret is s = s1*s2*s3: as long as ONE participant deletes
their secret, nobody can rebuild s.
Pairing check that the SRS really is powers of one s: True

========================================================================
2. Commit: the teacher commits to all the grades
========================================================================
Grades are encoded as a polynomial: f(i) = grade of student i,
plus a random blinding value at f(0) that is never opened.
Published commitment C = [f(s)]G = (17822140646846847783..., ...)
That's one curve point (64 bytes) for the whole class, whatever its size.

========================================================================
3. Completeness: every student checks their own grade
========================================================================
  Alice  gets 14/20 + proof -> valid: True  (1.60 s)
  Bob    gets  9/20 + proof -> valid: True  (1.58 s)
  Chloe  gets 17/20 + proof -> valid: True  (1.67 s)
  David  gets 12/20 + proof -> valid: True  (1.66 s)
  Emma   gets 11/20 + proof -> valid: True  (1.58 s)
  Farid  gets 15/20 + proof -> valid: True  (1.55 s)

========================================================================
4. Binding: the teacher can't lie about a grade
========================================================================
Teacher tries to prove Bob got 16/20 (he really got 9):
  (f(x) - 16) / (x - 2) has remainder f(2) - 16 = -7 != 0, so no valid h(x) exists
  proof accepted? False
Bob reuses Chloe's proof to claim her 17/20: False

========================================================================
5. Hiding / zero-knowledge: students learn nothing about the others
========================================================================
Attack: Bob somehow knows everyone's grade except Alice's, and tries
the 21 possible grades until the commitment matches.
  without blinding: Alice's grade found = 14
  with blinding:    Alice's grade found = None
With the random f(0), C = [f(s)]G is a uniformly random point even if you
know all the opened grades, so there's nothing to brute force.

Simulator (like in lecture 1): someone with the trapdoor s makes the proof
for Emma from public info only (C, 5, grade), without knowing f.
  simulated proof == real proof? True
  -> the proof is fully determined by (C, z, y), so it reveals nothing more
     than the grade itself.

========================================================================
6. Why the toxic waste must be deleted
========================================================================
If s leaks, the teacher can 'prove' Bob got 20/20: accepted = True
With only 2 of the 3 secrets (s1*s2): accepted = False

========================================================================
7. The real ZKP: 'my grade is >= 10' without revealing it
========================================================================
Students apply for an internship. The recruiter only gets the public
commitment C and a proof that the student's grade is >= 10.
  Alice  -> proof accepted: True  (1408 bytes, 1.92 s)
  Bob    -> can't make an honest proof (grade < 10)
  Chloe  -> proof accepted: True  (1408 bytes, 2.07 s)
  David  -> proof accepted: True  (1408 bytes, 2.03 s)
  Emma   -> proof accepted: True  (1408 bytes, 1.80 s)
  Farid  -> proof accepted: True  (1408 bytes, 1.80 s)

Bob (9/20) tries to cheat anyway:
  hide 10 instead of 9 (with the real KZG proof)       accepted: False
  hide the real 9 but give bits for 10                 accepted: False
  hide the real 9, bit 0 = -1 (not a bit)              accepted: False

What the recruiter sees for Alice and Farid (14 and 15):
  Alice  Cy = (49267673201395254957..., ...)  B_0 = (10599410547674462616..., ...)
  Farid  Cy = (21569659859558390613..., ...)  B_0 = (46498457092782658027..., ...)
  -> random-looking points: Cy = y*G + rho*K is a Pedersen commitment,
     perfectly hiding thanks to the random rho.

Simulator: with the trapdoor s, a valid proof for Emma is made WITHOUT her grade:
  simulated proof accepted: True
  -> since proofs can be made without the grade, they can't leak it.
     (and it's one more reason why s must be deleted)
```

Output of `python -m unittest -v` (end):

```
test_failing_grade (tests.test_kzg.TestPassProof.test_failing_grade) ... ok
test_passing_grades (tests.test_kzg.TestPassProof.test_passing_grades) ... ok
test_proof_bound_to_student (tests.test_kzg.TestPassProof.test_proof_bound_to_student) ... ok
test_simulator (tests.test_kzg.TestPassProof.test_simulator) ... ok
...
----------------------------------------------------------------------
Ran 15 tests in 21.606s

OK
```

How to read the demo, section by section:

| demo section | what it shows |
|---|---|
| 1 | the setup works: the SRS really is made of powers of the same secret `s` |
| 2 | the whole class fits in one 64-byte commitment |
| 3 | completeness of KZG: every honest opening is accepted |
| 4 | binding: the teacher can't change a grade, and a proof can't be reused for another student |
| 5 | hiding: the blinding value stops the brute force, and proofs leak nothing beyond the opened value |
| 6 | why the setup secret must be destroyed, and why the 3-person ceremony helps |
| 7 | **the main ZKP**: "grade ≥ 10" accepted for passing students, all of Bob's cheats rejected, nothing revealed |

## Files

- `kzg/poly.py` – polynomials over F_r: evaluation, add/mul, division by `(x - z)`, Lagrange interpolation
- `kzg/kzg.py` – setup, ceremony, commit, open, verify, trapdoor proofs
- `kzg/grades.py` – the committed gradebook (blinding, a lying teacher, a brute force attack)
- `kzg/passproof.py` – the "grade ≥ 10" zero-knowledge proof (hiding opening + bits + OR proofs)
- `demo.py` – the whole scenario
- `tests/test_kzg.py` – unit tests
- `outputs/` – saved outputs of the demo and the tests

I used `py_ecc` (Ethereum Foundation) for the elliptic curve and the pairing. Everything else is my code.

## Limits / what I'd improve

- The pairing is slow in pure Python (~0.65 s). Real libraries in Rust or C take about a millisecond.
- 4 bits means the proof shows `10 ≤ y ≤ 25`. That's fine because grades are at most 20.
- A real PLONK prover would compile the whole circuit into polynomials and prove it with a few
  KZG openings. My version uses one gadget per constraint, which is simpler but less general.
- The ceremony is simulated locally, and participants don't prove they did their step correctly.
  I only check the final SRS.
- Fiat-Shamir is secure in the random oracle model, and the formal soundness of KZG relies on
  the q-SDH assumption.
