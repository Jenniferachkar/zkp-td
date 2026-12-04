# ZKP TD – KZG polynomial commitments

For this TD we had to implement something zero-knowledge, and the theme was up to us.
I chose the **KZG (Kate) polynomial commitment scheme**. It's the building block that
PLONK uses, and I learned it from the video *"How does PLONK work? Part 10: The Kate
polynomial commitment scheme"*.

To have a concrete use case, I made a **committed gradebook**: the teacher publishes one
commitment for the grades of the whole class. Each student can check their own grade,
the teacher can't cheat, and students learn nothing about each other's grades.

```
pip install -r requirements.txt   # only py_ecc (for the BN254 curve and the pairing)
python demo.py                    # full scenario, ~30 s (pairings in pure Python are slow)
python -m unittest -v             # 11 tests
```

I didn't code the elliptic curve and the pairing myself, that would be a whole project on
its own. I used `py_ecc` (from the Ethereum Foundation) for that part. Everything about
KZG itself is my code.

## How KZG works

The goal: commit to a polynomial `f(x) = f0 + f1·x + f2·x² + ...` with one small value,
then later prove `f(z) = y` for any `z` without revealing `f`.

**1. Setup.** Pick a random secret `s` and publish the SRS (structured reference string):

```
G, [s]G, [s²]G, [s³]G, ...      (in G1)
H, [s]H                         (in G2, needed for the check)
```

Then `s` must be deleted. It's called the "toxic waste" (see section 6 of the demo).

**2. Commit.** Anyone can compute, without knowing `s`:

```
com(f) = f0·G + f1·[s]G + f2·[s²]G + ... = [f0 + f1·s + f2·s² + ...]G = [f(s)]G
```

So the commitment is just `f(s)` "hidden in the exponent". It's one curve point, whatever the degree.

**3. Evaluation proof.** To prove `f(z) = y`, use the fact that
`f(x) - y` is divisible by `(x - z)` exactly when `f(z) = y`:

```
f(x) - y = (x - z) · h(x)
```

The prover computes `h(x)` (synthetic division) and sends `π = com(h) = [h(s)]G`.

**4. Verification.** If the equation holds as polynomials, it holds at the random point `s`.
The other way around, two different polynomials of degree `d` agree on at most `d` points
(Schwartz-Zippel), so they almost never agree at a random `s`. The verifier wants to check

```
[f(s) - y]G = (s - z) · [h(s)]G
```

but it can't multiply two hidden values together. This is where the pairing
`e : G1 × G2 → GT` comes in, since `e([a]G, [b]H) = e(G, H)^(ab)`:

```
e(com(f) - [y]G, H)  ==  e(π, [s]H - [z]H)
```

## The gradebook

Like in PLONK, the data is encoded as a polynomial through interpolation: student `i` is the
point `x = i`, so `f(i) = grade of student i`. A student's grade + proof is just an evaluation
proof at their point.

There's one extra trick for privacy. I also put a **random value at `x = 0`**, which is never
opened (the "blinding" value). Section 5 explains why.

## Files

- `kzg/poly.py` – polynomials over F_r: evaluation, add/mul, division by `(x - z)`, Lagrange interpolation
- `kzg/kzg.py` – setup, ceremony, commit, open, verify, and proofs made with the trapdoor
- `kzg/grades.py` – the gradebook: commit to grades, prove a grade, a lying teacher, a brute force attack
- `demo.py` – the whole scenario
- `tests/test_kzg.py` – unit tests

## What the demo shows

These results come from one run of `demo.py`.

### 1. Setup ceremony

Trusting one person to delete `s` is a bit weak, so I did a small **powers of tau ceremony**
with 3 participants. Each one takes the current SRS and multiplies `[s^i]G` by `t^i` with
their own secret `t`. The final secret is `s1·s2·s3`, so if even **one** participant deletes
their secret, nobody can rebuild `s`. A pairing check
`e([s^(i+1)]G, H) == e([s^i]G, [s]H)` confirms the SRS is really made of powers of one same `s`.

### 2. Commit

The teacher publishes `C = [f(s)]G`: one point (64 bytes) for the whole class.

### 3. Completeness

All 6 students get their grade + proof, and every proof is accepted (~1.5 s each, mostly the 2 pairings).

### 4. Binding (the teacher can't lie)

- The teacher tries to prove Bob got 16 when he got 9. Then `(f(x) - 16) / (x - 2)` has
  remainder `f(2) - 16 = -7`, so no valid `h(x)` exists. Committing to the quotient anyway
  gets **rejected**.
- Bob tries to reuse Chloe's proof to claim her 17/20 → **rejected** (the proof is tied to the point `z`).

Formally, binding relies on the q-SDH assumption: you can't find `h` for a wrong value
without knowing `s`.

### 5. Hiding / zero-knowledge

At first I didn't have the blinding value, and then I realised there's an easy attack. Grades
only go from 0 to 20, so if Bob knows (or guesses) everyone's grade except Alice's, he can
try the 21 values, recompute the commitment, and compare:

- without blinding: **Alice's grade found (14)**
- with blinding: **nothing found**

With the random `f(0)`, `C = [f(s)]G` is a uniformly random point even if you know all the
opened grades, so there's nothing left to brute force.

**Simulator (link with lecture 1):** someone who knows the trapdoor `s` can compute a proof
from public stuff only, without knowing `f`:

```
π = (C - [y]G) / (s - z)
```

The demo checks that this gives **exactly the same point** as the real proof. So the proof is
fully determined by `(C, z, y)` and reveals nothing beyond the grade itself. It's the same
simulation idea as in the lecture, except the simulator gets its power from the setup
trapdoor instead of from rewinding.

### 6. Why the toxic waste must be deleted

The same formula is also an attack. If `s` leaks, the teacher can "prove" Bob got
**20/20 and it's accepted**. With only 2 of the 3 ceremony secrets the forged proof is
**rejected**, which is the whole point of the ceremony.

## Limits / what I'd improve

- The pairing is slow in pure Python (~0.65 s each). Real libraries in Rust or C do it in about a millisecond.
- `verify` computes 2 pairings. You could merge them into one product with a single final
  exponentiation, but I kept it readable.
- I only did single-point openings. PLONK also uses batch openings (several points or
  several polynomials in one proof).
- The setup is my own small simulation of a ceremony, not a real multi-party protocol over the
  network. Also, participants don't prove they did their step correctly: I only check the
  final SRS.
- The proof does reveal the grade itself. That's on purpose here, since the student is
  supposed to see their own grade.
