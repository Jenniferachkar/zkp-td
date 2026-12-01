# ZKP TD – Passwordless login with a zero-knowledge proof

For this TD we had to implement a zero-knowledge proof, and the theme was up to us.
I went with **logging in to a bank without ever sending a password**, using the
quadratic residuosity ZKP from lecture 1 (slides 18-52). As a bonus I also did the
graph 3-coloring ZKP (slides 54-61), since that's the one that shows all of NP has ZK proofs.

Everything is in Python with only the standard library, so there's nothing to install.

```
python demo.py            # runs the whole scenario + the experiments
python -m unittest -v     # 15 tests
```

(needs Python 3.10+)

## The idea

With a normal password, Alice sends her secret to the server every time she logs in.
If someone listens, or if the bank's database leaks, the secret is gone (slide 51).

With a ZKP (the Fiat-Shamir identification idea from slide 52), Alice proves she
**knows** a secret without showing it:

- **Sign up:** Alice picks a random `x` and computes `y = x² mod N`. The bank only stores `(N, y)`.
- **Login:** Alice proves in zero-knowledge that she knows a square root of `y`.

Getting `x` back from `(N, y)` is as hard as factoring `N` (slide 7), so even if the
bank's database leaks, nobody can log in as Alice. In the demo `N` is 1024 bits.

## The protocol (one round)

```
Alice                                   Bank
picks random r in Z_N*
s = r² mod N         ---- s ---->
                     <--- b ----        flips a coin b in {0,1}
z = r    if b = 1
z = r·x  if b = 0    ---- z ---->
                                        accepts if z² = s · y^(1-b) mod N
                                        (and s, z are in Z_N*)
```

The way I understand it (slide 21): Alice *could* give both answers `r` and `r·x`, but
both together would reveal `x = (r·x)/r`. One answer alone reveals nothing. The bank
picks which one it wants, and after `k` rounds it's convinced.

## Files

- `zkp/numtheory.py` – Miller-Rabin, random primes, random elements of Z_N*
- `zkp/qr.py` – the main protocol: honest prover, cheating prover, replay attacker, honest and cheating verifier, simulators, extractor, Fiat-Shamir
- `zkp/coloring.py` – bonus 3-coloring with SHA-256 commitments
- `demo.py` – the Alice / Eve / bank scenario with all the measurements
- `tests/test_zkp.py` – unit tests

## Checking the properties from the lecture

The numbers below come from one run of `demo.py`. They change a bit each time since everything is random.

### Completeness

If Alice really knows `x` she always gets in: for `b = 0`, `z² = r²x² = s·y`, and for `b = 1`, `z² = r² = s`.

Result: **50/50 logins accepted.**

### Soundness

Eve doesn't know `x`. The best she can do (`CheatingProver`) is guess the challenge before
committing. If she guesses `b = 0` she sends `s = r²/y` and answers `z = r`. That works
half the time, so after `k` rounds she gets in with probability `2^-k`.

| rounds k | Eve's measured success (4000 tries) | 2^-k |
|---:|---:|---:|
| 1 | 0.5148 | 0.5000 |
| 2 | 0.2550 | 0.2500 |
| 3 | 0.1253 | 0.1250 |
| 5 | 0.0288 | 0.0312 |
| 8 | 0.0022 | 0.0039 |
| 10 | 0.0005 | 0.0010 |
| 40 (the bank) | 0 / 1000 | ~9·10⁻¹³ |

I also tried a **replay attack**: Eve records one of Alice's successful logins and plays it
back. 0/1000 got accepted, because the bank picks new random challenges each time.

**Bug I ran into:** at first the verifier only checked the equation. Then Eve can just send
`s = 0, z = 0`: `0 = 0·y^(1-b)` holds for both challenges, so she always passes. So
`check_round` now also checks that `s` and `z` are invertible mod N.

### Zero-knowledge

To show the bank learns nothing, we need a simulator that makes transcripts `(s, b, z)`
**without knowing x**, with the same distribution as real ones (slide 40). The trick is to
pick the answer before the question:

```
b random,  z random in Z_N*,  s = z² / y^(1-b) mod N
```

Note: slide 40 writes `s = z²/y^b`. I think that's just the other convention for `b`.
With the convention from slide 18 (the one I used) it has to be `y^(1-b)`, otherwise the
check fails.

Why this is *perfect* ZK: in a real run `b` is uniform, and `z` is uniform in Z_N* (`r` is
uniform and multiplying by `x` is a bijection). `s` is then fixed by `(b, z)`. The simulator
does exactly the same thing.

To check it in practice I used a tiny modulus `N = 77` and collected 60,000 transcripts of each kind:

| comparison | total variation distance |
|---|---:|
| real vs simulated | 0.0245 |
| real vs real (just noise) | 0.0250 |

Both have the same 120 possible transcripts (= 2 × |Z₇₇*|), and real vs simulated is about
as close as two real samples are to each other. There's also a test that checks the two
supports are exactly equal.

**Cheating verifier V\*** (slide 41): I made a V\* that picks `b = last bit of SHA-256(s)`
instead of flipping a coin. The simulator guesses `b`, and if V\* asks something else it
rewinds and tries again. Since `s` doesn't depend on `b`, the guess works half the time.
Measured: **1.992 tries per round** (theory says 2), and distance real vs simulated = 0.0158.

### Proof of knowledge

The protocol actually proves more than "y is a square". It proves Alice **knows** a square root
(slides 43-46). The extractor lets Alice commit to `s`, copies her state (that's the rewinding),
asks `b = 1` and then `b = 0` on the copy:

```
z1 = r,  z0 = r·x   =>   x = z0 / z1 mod N
```

Against Alice it gets back the real `x`. Against Eve it always fails, because she can never
answer both challenges for the same `s`. That's exactly why she only wins half the time.

### Fiat-Shamir (non-interactive version)

From slides 71-73: replace the verifier with a hash function. Alice runs 128 rounds in
parallel and takes `b1..b128 = SHAKE-256(N, y, message, s1..s128)`. If you put a message in
the hash it becomes a **signature** anyone can check.

- signing "Send 100 EUR to Bob" → valid (proof is ~32 KB, a few ms to compute)
- same proof with the message changed to "1000 EUR" → **rejected**
- one response tampered with → **rejected**

Changing the message changes the challenges, so the old proof doesn't work anymore.

## Bonus: 3-coloring

3-COL is NP-complete, so a ZKP for it gives a ZKP for everything in NP (GMW, slide 54).
Each round the prover shuffles the 3 colors, commits to every vertex with
`SHA-256(nonce || color)`, and only opens the two ends of the edge the verifier asks for.

- Petersen graph (10 vertices, 15 edges) with a valid coloring, `k = |E|² = 225` rounds → accepted
- K4 (not 3-colorable) with the best fake coloring (1 bad edge out of 6) → acceptance follows `(5/6)^k`:

| rounds k | measured | (5/6)^k |
|---:|---:|---:|
| 1 | 0.8260 | 0.8333 |
| 5 | 0.3985 | 0.4019 |
| 10 | 0.1680 | 0.1615 |
| 20 | 0.0235 | 0.0261 |
| 36 | 0.0005 | 0.0014 |

- The colors revealed on the opened edge look the same in real and simulated runs (distance 0.0078):
  both are uniform over the 6 pairs of different colors.

One difference with the QR protocol: here ZK is only **computational** (it depends on the
commitment being hiding), while for QR it's **perfect** (slide 35).

## Limits / what I'd change

- 1024-bit `N` is fine for a TD, but in real life it should be at least 2048 bits.
- 40 rounds for the interactive login (cheating chance 2⁻⁴⁰). Fiat-Shamir needs 128 rounds,
  because there an attacker can try offline as many times as they want.
- Fiat-Shamir is only proven secure in the random oracle model (slide 72). Also, for a
  cheating verifier, ZK is only shown for the sequential version, not the parallel one.
- For 3-coloring I only did the honest-verifier simulator (slide 60).
- In practice people use **Schnorr** (discrete log) instead: one round with a big challenge
  does the same job, so the proofs are way shorter.
