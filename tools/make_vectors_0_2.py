#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Serge TABE DJATO
"""Génère les vecteurs de test ICES 0.2 (dossier test-vectors/v0.2/) avec le binaire `ices`.

Utilisation :  ICES_BIN=chemin/vers/ices python tools/make_vectors_0_2.py

Chaque exécution tire de nouvelles clés de démonstration. Les clés privées
restent dans un dossier temporaire et sont détruites : ne jamais les réutiliser.
"""
import copy
import json
import os
import subprocess
import tempfile
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
SORTIE = RACINE / "test-vectors" / "v0.2"
BIN = os.environ["ICES_BIN"]


def ices(*a):
    subprocess.run([BIN, *map(str, a)], check=True, stdout=subprocess.DEVNULL)


def lire(p):
    return json.loads(Path(p).read_text(encoding="utf-8"))


def ecrire(nom, v):
    (SORTIE / nom).write_text(json.dumps(v, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


with tempfile.TemporaryDirectory() as d:
    d = Path(d)
    cles = {}
    for nom, titulaire in {
        "ingenieur": "Ingénieur de démonstration", "revoque": "Ingénieur à la clé volée",
        "registre-a": "Registre de démonstration A", "registre-b": "Registre de démonstration B",
        "racine": "Racine de démonstration",
    }.items():
        ices("keygen", titulaire, f"demo-{nom}", d / f"{nom}.key", d / f"{nom}.json")
        cles[nom] = lire(d / f"{nom}.json")

    base = lire(RACINE / "test-vectors" / "example-bundle.json")
    base.pop("ices_envelope")
    ecrire("bundle.json", base)

    def sceller(cle, date, sortie):
        ices("seal", SORTIE / "bundle.json", d / f"{cle}.key", SORTIE / sortie, "--at", date)

    def dater(log, date, *fichiers):
        ices("stamp", d / f"{log}.log", log, d / f"{log}.key", "--at", date, *[SORTIE / f for f in fichiers])

    sceller("ingenieur", "2026-12-30T09:00:00Z", "not-stamped.json")
    sceller("ingenieur", "2026-09-15T09:00:00Z", "example.json")
    sceller("revoque", "2026-09-20T09:00:00Z", "revoked-proven.json")
    # Un seul point de contrôle signé date tout le lot.
    dater("registre-a", "2026-10-01T00:00:00Z", "example.json", "revoked-proven.json")
    ecrire("renewed.json", lire(SORTIE / "example.json"))
    dater("registre-b", "2026-12-15T00:00:00Z", "renewed.json")
    # Le voleur signe une date ancienne ; le registre, lui, ne ment pas.
    sceller("revoque", "2026-08-01T09:00:00Z", "revoked-backdated.json")
    dater("registre-a", "2026-12-01T00:00:00Z", "revoked-backdated.json")

    bon = lire(SORTIE / "example.json")
    faux = copy.deepcopy(bon)
    faux["ices_envelope"]["protected"]["signed_at"] = "2026-02-01T00:00:00Z"
    ecrire("tampered-date.json", faux)
    faux = copy.deepcopy(bon)
    faux["header"]["project_key"] = "AUTRE-PROJET"
    ecrire("tampered-project.json", faux)
    faux = copy.deepcopy(bon)
    faux["ices_envelope"]["signatures"].pop()
    ecrire("one-signature.json", faux)

    def enrolee(nom, revoquee=None):
        c = cles[nom]
        return [{"holder": c["holder"], "key_id": c["key_id"], **k,
                 "valid_from": "2026-01-01T00:00:00Z", "revoked_at": revoquee} for k in c["keys"]]

    projet = {
        "serial": 1, "issued_at": "2026-12-30T00:00:00Z", "valid_until": "2027-12-31T00:00:00Z",
        "keys": enrolee("ingenieur") + enrolee("revoque", "2026-11-01T00:00:00Z"),
        "logs": [{"log_id": n, "keys": cles[n]["keys"], "revoked_at": None} for n in ("registre-a", "registre-b")],
        "algorithms": [{"alg": a, "distrusted_after": None} for a in ("Ed25519", "SLH-DSA-SHAKE-192s")],
    }
    (d / "projet.json").write_text(json.dumps(projet, ensure_ascii=False), encoding="utf-8")
    ices("trust-sign", d / "projet.json", d / "racine.key", SORTIE / "trust.json")
    ecrire("root.json", cles["racine"])
print("vecteurs 0.2 écrits dans", SORTIE)
