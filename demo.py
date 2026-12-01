"""TD ZKP — Authentification sans mot de passe par preuve à divulgation nulle.

Scénario (slides 51-52) : Alice veut se connecter à sa banque. Au lieu d'envoyer
un mot de passe (qui fuit si la base de la banque est piratée), elle prouve en
zero-knowledge qu'elle connaît une racine carrée x de y mod N. La banque ne
stocke que la clé publique (N, y).

Lancer :  python demo.py
"""
import hashlib
import secrets
import time
from collections import Counter

from zkp import coloring, qr


def title(text: str) -> None:
    print(f"\n{'=' * 72}\n{text}\n{'=' * 72}")


def tvd(a: Counter, b: Counter) -> float:
    """Distance en variation totale entre deux distributions empiriques."""
    na, nb = sum(a.values()), sum(b.values())
    return 0.5 * sum(abs(a[k] / na - b[k] / nb) for k in set(a) | set(b))


class Bank:
    """Serveur d'authentification : ne stocke QUE des clés publiques."""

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
    title("1. Inscription : Alice génère ses clés")
    t = time.perf_counter()
    pk, x = qr.keygen(1024)
    print(f"N  ({pk.N.bit_length()} bits) = {str(pk.N)[:50]}...")
    print(f"y = x^2 mod N             = {str(pk.y)[:50]}...")
    print(f"secret x (gardé par Alice) = {str(x)[:50]}...")
    print(f"(génération en {time.perf_counter() - t:.2f} s)")
    bank = Bank(rounds=40)
    bank.register("alice", pk)
    print("La banque enregistre uniquement (N, y). Une fuite de sa base ne donne pas x :")
    print("calculer une racine carrée mod N est aussi dur que factoriser N.")

    # ------------------------------------------------------------------ 2
    title("2. Complétude : Alice (prouveur honnête) se connecte")
    alice = qr.HonestProver(pk, x)
    results = [bank.login("alice", alice)[0] for _ in range(50)]
    print(f"50 connexions de 40 tours : {sum(results)}/50 acceptées  (attendu : 50/50)")

    # ------------------------------------------------------------------ 3
    title("3. Soundness : Eve essaie de se faire passer pour Alice sans connaître x")
    print("Stratégie optimale d'Eve : deviner le défi b avant de s'engager.")
    print(f"{'tours k':>8} | {'taux de succès mesuré':>22} | {'théorique 2^-k':>14}")
    trials = 4000
    for k in (1, 2, 3, 5, 8, 10):
        wins = sum(qr.run_protocol(qr.CheatingProver(pk), qr.HonestVerifier(pk), k)[0]
                   for _ in range(trials))
        print(f"{k:>8} | {wins / trials:>22.4f} | {2 ** -k:>14.4f}")
    eve_ok = sum(bank.login("alice", qr.CheatingProver(pk))[0] for _ in range(1000))
    print(f"Avec les 40 tours de la banque : {eve_ok}/1000 usurpations réussies "
          f"(probabilité 2^-40 ≈ {2**-40:.1e})")

    print("\nAttaque par rejeu : Eve a enregistré une connexion réussie d'Alice.")
    _, recorded = bank.login("alice", alice)
    replays = sum(bank.login("alice", qr.ReplayProver(recorded))[0] for _ in range(1000))
    print(f"Rejeu du transcript : {replays}/1000 acceptés — la banque tire de nouveaux défis.")

    # ------------------------------------------------------------------ 4
    title("4. Zero-knowledge : le vérifieur n'apprend rien")
    print("Petit modulus N = 7 x 11 = 77 pour pouvoir comparer les distributions exactes.")
    small = qr.PublicKey(77, pow(9, 2, 77))
    small_prover = qr.HonestProver(small, 9)
    n = 60_000

    def real_round():
        return qr.run_protocol(small_prover, qr.HonestVerifier(small), 1)[1][0]

    real1 = Counter(real_round() for _ in range(n))
    real2 = Counter(real_round() for _ in range(n))
    sim = Counter(qr.simulate_round(small) for _ in range(n))
    assert all(qr.check_round(small, *t) for t in sim), "transcript simulé invalide"
    print(f"Transcripts (s, b, z) distincts : réels = {len(real1)}, simulés = {len(sim)} "
          f"(attendu 2 x |Z_77^*| = 120)")
    print(f"Distance en variation totale réel / simulé : {tvd(real1, sim):.4f}")
    print(f"Distance réel / réel (bruit d'échantillonnage) : {tvd(real1, real2):.4f}")
    print("=> les deux distances sont du même ordre : simulateur et vraie exécution")
    print("   ont la même loi. Le simulateur ne connaît PAS x, donc le transcript")
    print("   ne contient aucune information sur x (zero-knowledge parfait).")

    print("\nVérifieur malhonnête V* : b = dernier bit de SHA-256(s) au lieu d'un vrai hasard.")

    def v_star(pk_, s):
        return hashlib.sha256(str(s).encode()).digest()[-1] & 1

    real_star = Counter(qr.run_protocol(small_prover, qr.MaliciousVerifier(small, v_star), 1)[1][0]
                        for _ in range(n))
    sim_star_rounds, attempts = qr.simulate_malicious(small, v_star, rounds=n)
    sim_star = Counter(sim_star_rounds)
    print(f"Simulateur avec rembobinage : {attempts / n:.3f} essais par tour en moyenne "
          f"(attendu 2)")
    print(f"Distance réel(V*) / simulé(V*) : {tvd(real_star, sim_star):.4f}")

    # ------------------------------------------------------------------ 5
    title("5. Preuve de connaissance : l'extracteur par rembobinage")
    extracted = qr.extract_with_retries(pk, qr.HonestProver(pk, x))
    print(f"Extracteur contre Alice : x retrouvé ? {extracted == x}  "
          f"(x'^2 = y : {extracted is not None and pow(extracted, 2, pk.N) == pk.y})")
    print("En rembobinant Alice après son engagement s, on obtient r (b=1) et r*x (b=0),")
    print("d'où x = (r*x)/r. Quiconque sait répondre aux deux défis connaît donc x.")
    eve_extract = qr.extract_with_retries(pk, qr.CheatingProver(pk))
    print(f"Extracteur contre Eve : {eve_extract}  (elle ne sait jamais répondre aux deux)")

    # ------------------------------------------------------------------ 6
    title("6. Fiat-Shamir : preuve non interactive / signature")
    msg = b"Virement de 100 EUR vers Bob"
    t = time.perf_counter()
    proof = qr.fs_prove(pk, x, msg, rounds=128)
    t_prove = time.perf_counter() - t
    size = sum((v.bit_length() + 7) // 8 for v in proof.commitments + proof.responses)
    print(f"Alice signe {msg!r} : 128 tours en parallèle, défis = SHAKE-256(N, y, msg, s_1..s_128)")
    print(f"Taille de la preuve ≈ {size / 1024:.1f} Ko, calculée en {t_prove * 1000:.0f} ms")
    print(f"Vérification par n'importe qui : {qr.fs_verify(pk, proof, msg)}")
    print(f"Même preuve, message modifié (1000 EUR) : "
          f"{qr.fs_verify(pk, proof, b'Virement de 1000 EUR vers Bob')}")
    forged = qr.NIZKProof(list(proof.commitments), list(proof.responses))
    forged.responses[0] = secrets.randbelow(pk.N)
    print(f"Preuve modifiée (une réponse altérée) : {qr.fs_verify(pk, forged, msg)}")

    # ------------------------------------------------------------------ 7
    title("7. Bonus : 3-coloration (NP-complet => ZKP pour tout NP)")
    n_v, edges = coloring.petersen()
    col = coloring.find_3_coloring(n_v, edges)
    k = len(edges) ** 2
    ok = coloring.run_coloring(coloring.ColoringProver(n_v, edges, col),
                               coloring.ColoringVerifier(n_v, edges), k)
    print(f"Graphe de Petersen ({n_v} sommets, {len(edges)} arêtes), coloriage valide, "
          f"k = |E|^2 = {k} tours : accepté = {ok}")

    n4, e4 = coloring.k4()
    print(f"K4 est-il 3-coloriable ? {coloring.find_3_coloring(n4, e4) is not None}")
    cheat_col = [0, 1, 2, 2]  # meilleur coloriage possible : 1 arête sur 6 est mauvaise
    print(f"Tricheur avec le coloriage {cheat_col} ({coloring.bad_edges(e4, cheat_col)} "
          f"mauvaise arête / {len(e4)}) :")
    print(f"{'tours k':>8} | {'acceptation mesurée':>20} | {'(1 - 1/|E|)^k':>14}")
    for k in (1, 5, 10, 20, 36):
        acc = sum(coloring.run_coloring(coloring.ColoringProver(n4, e4, cheat_col),
                                        coloring.ColoringVerifier(n4, e4), k)
                  for _ in range(2000))
        print(f"{k:>8} | {acc / 2000:>20.4f} | {(5 / 6) ** k:>14.4f}")

    real_pairs, sim_pairs = Counter(), Counter()
    prover = coloring.ColoringProver(n_v, edges, col)
    for _ in range(30_000):
        verifier = coloring.ColoringVerifier(n_v, edges)
        e = verifier.challenge(prover.commit())
        op = prover.respond(e)
        real_pairs[(op[e[0]][0], op[e[1]][0])] += 1
        _, (a, b), sop = coloring.simulate_round(n_v, edges)
        sim_pairs[(sop[a][0], sop[b][0])] += 1
    print(f"Couleurs révélées sur l'arête ouverte, réel vs simulé : "
          f"distance = {tvd(real_pairs, sim_pairs):.4f}")
    print("(uniforme sur les 6 paires de couleurs distinctes dans les deux cas : "
          "la permutation aléatoire cache le vrai coloriage)")


if __name__ == "__main__":
    main()
