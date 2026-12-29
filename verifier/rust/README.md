# Vérificateur de production (Rust)

Crate `ices-core` et binaire `ices` : vérifient hors ligne le sceau d'un MissionBundle ICES, selon le livre blanc v4.1 (format 0.2). Les sceaux 0.1 restent lisibles. Aucune dépendance réseau, aucun secret partagé.

```bash
cargo build --release --locked
V=../../test-vectors/v0.2
./target/release/ices verify $V/example.json --trust $V/trust.json --root $V/root.json
```

Produire un sceau 0.2 :

```bash
ices keygen "Prénom NOM" mon-id privee.key publique.json      # clé privée en clair : la garder hors ligne
ices seal bundle.json privee.key sceau.json
ices stamp registre.json mon-registre registre.key sceau.json  # date un lot ; relancée plus tard, renouvelle
ices trust-sign projet.json racine.key liste.json
```

Vérifier un sceau 0.1 :

```bash
./target/release/ices verify ../../test-vectors/example-bundle.json --trusted-keys ../../test-vectors/trusted-keys.json
./target/release/ices verify bundle.json --trusted-keys cles.json --json
./target/release/ices verify bundle.json --integrity-only      # intégrité et signature, sans ancrage
./target/release/ices canon bundle.json                         # formes canoniques de chaque bloc (audit)
```

Codes de sortie : 0 conforme, 1 rejeté, 2 non vérifiable (fichier malformé, option manquante, lecture impossible), 3 liste de confiance périmée. Sans liste de confiance, la vérification est refusée.

## Ce que fait le vérificateur (format 0.2)

1. contrôle la signature de la liste de confiance par la racine, et sa date limite ;
2. arrondi par champ puis JCS (RFC 8785), et condensat SHA3-256 de tous les blocs, en-tête et bloc `protected` compris, chacun précédé de son nom et de sa longueur ;
3. deux signatures exigées, Ed25519 (vérification stricte) et SLH-DSA-SHAKE-192s (FIPS 205) ;
4. jetons du registre daté : preuve d'inclusion, signatures du point de contrôle, renouvellements ;
5. clés enrôlées, du même titulaire ; une clé révoquée n'est acceptée que si un jeton prouve que le sceau existait avant la révocation ;
7. verdict motivé (`reasons` et `warnings` en JSON).

## Sceaux 0.1

Le format 0.1 ne signe ni la date, ni le projet. Le vérificateur le rappelle à chaque lecture et refuse toute clé révoquée, quelle que soit la date affichée.

## Bornes de cette version

- **Étape 6 (Manifeste de Projet)** : non vérifiée, déclarée `NON_VERIFIE`. Elle relève de la Phase 3.
- **Aucun registre public n'est ouvert.** `ices stamp` tient un registre dans un fichier local : il montre le format, il n'apporte pas l'indépendance d'un organisme tiers.
- **La date d'un registre vaut ce que vaut l'organisme qui le tient.** Plusieurs registres et des moniteurs tiers sont nécessaires.
- **Retour à une ancienne liste** : remettre une liste plus ancienne, encore dans sa date limite, n'est pas détecté.
- **SHA3-256** : le renouvellement ne couvre pas un affaiblissement de la fonction de hachage elle-même.
- **Clés privées en clair** dans les fichiers de `ices keygen` : outil de démonstration et d'intégration, pas de coffre.
- **Pas d'audit cryptographique indépendant.** Les auteurs de la bibliothèque `slh-dsa` indiquent qu'elle n'a pas été auditée. Les signatures des vecteurs sont recontrôlées par OpenSSL (`tests/test_0_2.py`).
- **Plateformes** : la version 0.2 a été construite et testée sous macOS, Linux (Ubuntu) et Windows, en x86_64, le 29 décembre 2026 (49 tests Rust, parité avec le script Python, contrôle par OpenSSL). Pas de test sur architecture ARM.

## Écarts connus avec le vérificateur Python (format 0.1)

Les condensats sont identiques sur les six vecteurs publics et sur des milliers de bundles aléatoires (`tests/test_rust_parity.py`). Écarts voulus, sur des entrées hors du domaine normal :

- un nombre dont l'arrondi dépasse 28 chiffres significatifs est refusé (code 2), là où le script Python s'arrête sur une exception décimale ;
- les horodatages doivent être au format RFC 3339 (avec fuseau) ; le script Python accepte aussi des formes ISO 8601 plus larges ;
- un BOM UTF-8 en tête de fichier est toléré.

## Deux pièges trouvés par le test de parité

- `serde_json` lit les flottants avec une méthode rapide mais pas toujours exacte : `333333333.33333329` donnait `333333333.33333325`. La fonctionnalité `float_roundtrip` est donc obligatoire (activée dans `Cargo.toml`).
- Pour la plus courte écriture d'un nombre, la bibliothèque standard de Rust départage mal deux candidats équidistants : `80559923956500.625` s'écrit `…63` alors qu'ECMAScript, JCS et Python écrivent `…62` (chiffre pair). `canon.rs` recalcule donc les chiffres par un arrondi exact à la longueur minimale.

## Tests

```bash
cargo test --release --locked                      # RFC 8785, arrondi, six vecteurs, ancrage, cas limites, fraudes sur le format 0.2 (49 tests)
ICES_BIN=target/release/ices python ../../tests/test_rust_parity.py   # parité avec le script Python, fuzz de bundles et d'octets
ICES_BIN=target/release/ices python ../../tests/test_0_2.py           # seconde implémentation, OpenSSL 3.5 ou plus récent
```

## Dépendances

Toutes sous licence permissive compatible avec Apache-2.0 : `serde_json`, `sha3`, `ed25519-dalek` (BSD-3-Clause), `slh-dsa`, `getrandom`, `bs58`, `base64`, `chrono` (MIT ou Apache-2.0).

Licence : Apache-2.0 (`../../LICENSE`).
