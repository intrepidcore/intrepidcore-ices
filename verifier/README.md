# Vérificateur ICES

Format 0.1 : le vérificateur recalcule le condensat SHA3-256 sur la forme canonique (arrondi par champ puis JCS) des blocs signés, vérifie la signature Ed25519 avec la clé publique du sceau, puis contrôle que cette clé figure dans une liste de clés de confiance. Il fonctionne hors ligne et n'utilise aucun secret partagé.

- `python/` : vérificateur de référence du format 0.1, en ligne de commande, sans interface graphique.
- `rust/` : vérificateur de production (crate `ices-core`, binaire `ices`, sans bibliothèque réseau). Mêmes condensats que le script Python sur les six vecteurs et sur des milliers de bundles aléatoires. Lit et produit le format 0.2. Bornes dans `rust/README.md`.

Licence : Apache-2.0 (`../LICENSE`).
