# TD ZKP : authentification sans mot de passe par preuve à divulgation nulle

Implémentation en Python (bibliothèque standard uniquement) de la preuve
zero-knowledge des **résidus quadratiques** vue en cours (Lecture 1, slides 18-52),
appliquée à un cas concret : **se connecter à sa banque sans jamais envoyer de mot de passe**.
En bonus, la ZKP de **3-coloration de graphe** (slides 54-61), qui montre que tout NP a une ZKP.

```
python demo.py              # scénario complet + expériences chiffrées
python -m unittest -v       # 15 tests des propriétés
```

Python 3.10 ou plus récent, aucune dépendance.

## 1. Le problème

Avec un mot de passe, Alice envoie son secret au serveur. Si la base de la banque fuit,
ou si quelqu'un écoute, le secret est volé (slide 51).

Avec une ZKP (Fiat-Shamir 1986, slide 52), Alice **prouve qu'elle connaît un secret sans le révéler** :

| | Alice (prouveur) | Banque (vérifieur) |
|---|---|---|
| Inscription | tire `x` au hasard, calcule `y = x² mod N` | stocke **uniquement** `(N, y)` |
| Connexion | prouve en ZK qu'elle connaît une racine carrée de `y` | accepte ou refuse |

Retrouver `x` à partir de `(N, y)` est aussi dur que factoriser `N` (slide 7) :
une fuite de la base ne donne rien. N fait 1024 bits dans la démo.

## 2. Le protocole (un tour)

```
Alice                                     Banque
r ← Z_N* au hasard
s = r² mod N          ── s ──────────────►
                      ◄────────────── b ──  b ← {0,1} au hasard
z = r      si b = 1
z = r·x    si b = 0   ── z ──────────────►
                                            accepte ssi  z² = s · y^(1-b)  mod N
                                            (et s, z ∈ Z_N*)
```

L'idée (slide 21) : Alice pourrait donner **deux** réponses, `r` et `r·x`. Les deux ensemble
révèlent `x = (r·x)/r` ; une seule ne révèle rien. La banque choisit laquelle elle veut,
et la répétition sur `k` tours la convainc.

## 3. Organisation du code

| Fichier | Contenu |
|---|---|
| [zkp/numtheory.py](zkp/numtheory.py) | Miller-Rabin, génération de premiers, tirage dans Z_N* |
| [zkp/qr.py](zkp/qr.py) | protocole QR : prouveur honnête, tricheur, rejeu, vérifieur honnête et malhonnête, simulateurs, extracteur, Fiat-Shamir |
| [zkp/coloring.py](zkp/coloring.py) | bonus 3-coloration : engagements SHA-256, prouveur, vérifieur, simulateur |
| [demo.py](demo.py) | le scénario Alice / Eve / banque et toutes les mesures |
| [tests/test_zkp.py](tests/test_zkp.py) | tests unitaires des propriétés |

## 4. Les propriétés du cours, vérifiées par le code

Les chiffres ci-dessous viennent d'une exécution de `demo.py` (ils varient un peu à chaque fois, c'est aléatoire).

### Complétude : si Alice connaît x, elle est toujours acceptée

`z² = (r·x)² = r²·x² = s·y` pour `b = 0`, et `z² = r² = s` pour `b = 1`.
**Mesuré : 50 connexions sur 50 acceptées.**

### Soundness : sans x, Eve est démasquée

La meilleure stratégie d'Eve ([`CheatingProver`](zkp/qr.py)) est de parier sur le défi avant
de s'engager : si elle parie `b = 0`, elle envoie `s = r²/y` et répond `z = r`. Elle gagne
un tour avec probabilité exactement 1/2, donc `k` tours avec probabilité `2^-k`.

| tours k | succès d'Eve mesuré (4000 essais) | théorie 2^-k |
|---:|---:|---:|
| 1 | 0.5070 | 0.5000 |
| 2 | 0.2352 | 0.2500 |
| 3 | 0.1220 | 0.1250 |
| 5 | 0.0312 | 0.0312 |
| 8 | 0.0035 | 0.0039 |
| 10 | 0.0003 | 0.0010 |
| 40 (banque) | 0 / 1000 | 9·10⁻¹³ |

**Rejeu** : Eve enregistre une connexion réussie d'Alice et la rejoue. **0/1000 acceptées**,
car la banque tire de nouveaux défis à chaque connexion.

**Piège trouvé en implémentant** : si le vérifieur ne vérifie pas que `s` et `z` sont
inversibles mod N, Eve envoie `s = 0, z = 0` et l'équation `0 = 0·y^(1-b)` passe pour
les deux défis. [`check_round`](zkp/qr.py) refuse donc tout `s` ou `z` hors de Z_N*.

### Zero-knowledge : la banque n'apprend rien sur x

Il faut un **simulateur** qui, **sans connaître x**, produit des transcripts `(s, b, z)` de même loi
que les vrais (slide 40). On choisit la réponse avant la question :

```
b ← {0,1},   z ← Z_N*,   s = z² / y^(1-b) mod N
```

*(Sur la slide 40 on lit `s = z²/y^b` : c'est la même chose avec l'autre convention pour b.
Avec la convention de la slide 18 que j'utilise, c'est `y^(1-b)`.)*

**Preuve que c'est du ZK parfait** : dans une vraie exécution, `b` est uniforme et `z` est
uniforme dans Z_N* (`r` uniforme, et `r ↦ r·x` est une bijection de Z_N*). `s` est ensuite
entièrement déterminé par `(b, z)`. Le simulateur produit exactement la même loi.

**Vérification expérimentale** avec un petit modulus `N = 77` (60 000 transcripts de chaque) :

| comparaison | distance en variation totale |
|---|---:|
| réel / simulé | 0.0233 |
| réel / réel (bruit d'échantillonnage) | 0.0258 |

Les deux distributions ont le même support (120 = 2 × |Z₇₇*| transcripts) et diffèrent
autant que deux échantillons réels entre eux. Le test
`test_simulator_exact_distribution_small_modulus` vérifie l'égalité exacte des supports.

**Vérifieur malhonnête V\*** (slide 41) : V\* choisit `b = dernier bit de SHA-256(s)`.
Le simulateur devine `b`, et **rembobine** V\* si le pari est faux. Comme `s` ne dépend pas
de `b`, il réussit une fois sur deux. **Mesuré : 2.004 essais par tour en moyenne** (théorie : 2),
distance réel/simulé = 0.0159.

### Preuve de connaissance : l'extracteur

Le protocole prouve plus que « y est un carré » : il prouve qu'Alice **connaît** une racine (slides 43-46).
L'[`extracteur`](zkp/qr.py) fait s'engager Alice, copie son état (rembobinage), pose `b = 1`
puis, sur la copie, `b = 0` :

```
z₁ = r,   z₀ = r·x   ⟹   x = z₀ / z₁ mod N
```

**Résultat : le vrai x est retrouvé contre Alice. Contre Eve, l'extraction échoue toujours**,
car elle ne sait jamais répondre aux deux défis pour un même `s`. C'est exactement ce qui
fait sa probabilité de succès de 1/2.

### Fiat-Shamir : version non interactive et signature

Slides 71-73 : on remplace le vérifieur par une fonction de hachage. Alice fait 128 tours en
parallèle et prend `b₁…b₁₂₈ = SHAKE-256(N, y, message, s₁…s₁₂₈)`. Avec un message,
c'est une **signature** que n'importe qui peut vérifier.

| test | résultat |
|---|---|
| signature de « Virement de 100 EUR vers Bob » | valide (32 Ko, ~11 ms) |
| même preuve, message « 1000 EUR » | **rejetée** |
| une réponse altérée | **rejetée** |

Le message entre dans le hash : modifier le message change les défis, et la preuve ne tient plus.

## 5. Bonus : 3-coloration (tout NP a une ZKP)

3-COL est NP-complet. Une ZKP pour 3-COL donne donc une ZKP pour tout problème NP (GMW, slide 54).
À chaque tour, le prouveur permute les 3 couleurs, s'engage sur chaque sommet avec
`SHA-256(nonce || couleur)`, et n'ouvre que les deux extrémités de l'arête demandée.

| expérience | résultat |
|---|---|
| graphe de Petersen (10 sommets, 15 arêtes), coloriage valide, k = \|E\|² = 225 tours | accepté |
| K4 (non 3-coloriable), meilleur faux coloriage (1 arête mauvaise sur 6) | acceptation mesurée ≈ (5/6)^k : 0.838 / 0.398 / 0.172 / 0.033 / 0.0015 pour k = 1 / 5 / 10 / 20 / 36 |
| couleurs révélées, réel vs simulé | distance 0.005 : uniforme sur les 6 paires distinctes dans les deux cas |

Ici le ZK n'est que **calculatoire** : il repose sur le masquage de l'engagement, alors que
pour QR il est **parfait** (slide 35).

## 6. Limites et remarques

- **Taille des paramètres** : N de 1024 bits suffit pour un TD ; en pratique il faudrait au moins 2048 bits.
- **Nombre de tours** : 40 en interactif, ce qui donne une triche réussie avec probabilité 2⁻⁴⁰.
  Pour Fiat-Shamir il faut 128 tours, car l'attaquant peut essayer hors ligne autant de fois qu'il veut.
- **Fiat-Shamir** n'est prouvé sûr que dans le modèle de l'oracle aléatoire (slide 72), et
  le zero-knowledge face à un vérifieur malhonnête ne vaut que pour la version séquentielle.
- **Simulateur 3-COL** : seul le cas du vérifieur honnête (slide 60) est implémenté.
- En pratique, on utilise plutôt le protocole de **Schnorr** (logarithme discret) : il fait
  la même chose avec un seul tour et un grand défi, d'où des preuves beaucoup plus courtes.
