# ICES, IntrepidCore Engineering Standard

ICES est un standard de scellement cryptographique pour les notes de calcul d'ingénierie. Il rend une décision d'ingénierie **attribuable, datée et non répudiable** : un financeur, un bureau de contrôle ou un assureur peut vérifier, seul et hors ligne, qu'un calcul n'a pas été modifié depuis sa signature et qu'il vient bien de la clé qui l'a signé.

ICES **ne rend pas la fraude physique impossible**. Un sceau atteste l'intégrité et l'origine d'un document ; la validité physique du modèle reste soumise à l'examen de l'ingénieur.

ICES est **gratuit à produire et à vérifier**.

## État du dépôt

Format **0.2**, livre blanc **v4.1**.

- Le **vérificateur Rust** (`verifier/rust/`) lit les formats 0.2 et 0.1, hors ligne et sans secret partagé. Il produit aussi des sceaux 0.2.
- Un sceau 0.2 signe **tout le document**, date et projet compris, avec **deux familles d'algorithmes** (Ed25519 et SLH-DSA), et peut être **daté dans un registre** dont la preuve se renouvelle.
- Le **script Python** (`verifier/python/`) reste la référence du format 0.1.
- **Le format 0.1 ne protège ni la date ni le projet** : voir `CHANGELOG.md` et la section 10 du livre blanc.
- Ne sont pas disponibles : registre public ouvert, Manifeste de Projet, audit cryptographique indépendant.

## Contenu

| Dossier | Contenu | Licence |
|---|---|---|
| `spec/` | Spécification ICES v0.1 (source LaTeX et PDF), schéma JSON du MissionBundle | CC BY 4.0 |
| `whitepaper/` | Livre blanc ICES v4.1 (source LaTeX, PDF, bibliographie, figures) | CC BY 4.0 |
| `test-vectors/` | Sceaux d'exemple 0.1 et 0.2 (`v0.2/`), listes de confiance de démonstration | Apache-2.0 |
| `verifier/python/` | Vérificateur de référence du format 0.1 | Apache-2.0 |
| `verifier/rust/` | Vérificateur de production, formats 0.1 et 0.2 | Apache-2.0 |
| `tests/` | Tests du vérificateur (RFC 8785, did:key, condensat, vecteurs) | Apache-2.0 |
| `tools/` | Générateur des vecteurs de test | Apache-2.0 |
| `assets/` | Logos IntrepidCore et IntrepidLab | **non couverts** (voir plus bas) |

## Vérifier un sceau

```bash
cd verifier/rust && cargo build --release --locked && cd ../..
V=test-vectors/v0.2
verifier/rust/target/release/ices verify $V/example.json --trust $V/trust.json --root $V/root.json
verifier/rust/target/release/ices verify $V/revoked-backdated.json --trust $V/trust.json --root $V/root.json
```

Codes de sortie : `0` conforme, `1` rejeté, `2` non vérifiable, `3` liste de confiance périmée. Les résultats attendus sont dans `test-vectors/v0.2/README.md`. Sans liste de confiance, le vérificateur refuse.

Pour un sceau 0.1, `ices verify sceau.json --trusted-keys cles.json`, ou le script Python (`pip install pynacl`).

Lancer les tests :

```bash
python -m unittest discover -s tests
```

## Licences

- **Code, vecteurs de test, outils et tests** : Apache License 2.0, voir [`LICENSE`](LICENSE).
- **Spécification et livre blanc** : Creative Commons Attribution 4.0 International, voir [`LICENSE-CC-BY-4.0.txt`](LICENSE-CC-BY-4.0.txt). Vous pouvez copier, redistribuer et adapter ces textes, y compris à des fins commerciales, à condition de citer l'auteur.
- **Noms, logos et motifs graphiques** : les logos (`assets/`, `spec/logo.png`), les noms « IntrepidCore », « IntrepidLab » et « ICES » et les motifs de l'Atlas graphique (`whitepaper/ic-motifs.tex`, `whitepaper/ic-editorial.tex`) ne sont pas concédés par ces licences. Pour tout usage de la marque, écrivez à l'adresse ci-dessous.

Chaque fichier source porte, quand le format le permet, un identifiant SPDX.

## Citer ICES

Voir [`CITATION.cff`](CITATION.cff).

## Contribuer et signaler un problème

Voir [`CONTRIBUTING.md`](CONTRIBUTING.md). Pour une faille de sécurité, voir [`SECURITY.md`](SECURITY.md).

## Contact

contact@intrepidcore.net

Copyright 2026 Serge TABE DJATO.
