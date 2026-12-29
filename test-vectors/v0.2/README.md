# Vecteurs de test ICES 0.2

À vérifier avec `trust.json` et `root.json`, à la date du 30 décembre 2026 (`--at 2026-12-30T12:00:00Z`). Clés de démonstration : ne jamais les réutiliser.

| Fichier | Contenu | Verdict attendu | Code |
|---|---|---|---|
| `example.json` | deux signatures, sceau daté le 1er octobre 2026 | CONFORME | 0 |
| `not-stamped.json` | deux signatures, sans jeton | CONFORME, date non prouvée signalée | 0 |
| `renewed.json` | `example.json` renouvelé dans un second registre | CONFORME | 0 |
| `revoked-proven.json` | clé révoquée le 1er novembre, sceau daté avant | CONFORME | 0 |
| `tampered-date.json` | date déclarée modifiée après la signature | REJETÉ | 1 |
| `tampered-project.json` | projet modifié après la signature | REJETÉ | 1 |
| `one-signature.json` | signature SLH-DSA retirée | REJETÉ | 1 |
| `revoked-backdated.json` | clé volée, fausse date d'août, déposé en décembre | REJETÉ | 1 |
| `bundle.json` | document non scellé | NON VÉRIFIABLE | 2 |

`example.json` vérifié après le 31 décembre 2027 rend le code 3 : liste de confiance périmée.

Génération : `ICES_BIN=... python tools/make_vectors_0_2.py`. Le condensat de `example.json` est cité dans l'annexe A du livre blanc.

Licence : Apache-2.0 (`../../LICENSE`).
