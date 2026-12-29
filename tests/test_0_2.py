#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Serge TABE DJATO
"""Contrôle du format 0.2 par une seconde implémentation, sans une ligne du code Rust.

1. Condensat, feuilles et arbre du registre recalculés ici, avec la
   canonicalisation du script Python de référence et hashlib.
2. Signatures Ed25519 vérifiées par PyNaCl, signatures SLH-DSA par OpenSSL 3.5
   ou plus récent (variable OPENSSL_BIN, sinon `openssl`).
3. Si ICES_BIN est défini, codes de sortie du binaire sur tous les vecteurs.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest
from hashlib import sha3_256
from pathlib import Path

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

RACINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RACINE / "verifier" / "python"))
from ices_verify import forme_canonique, jcs  # noqa: E402

V = RACINE / "test-vectors" / "v0.2"
OPENSSL = os.environ.get("OPENSSL_BIN", "openssl")
BIN = os.environ.get("ICES_BIN")
# SubjectPublicKeyInfo de id-slh-dsa-shake-192s (2.16.840.1.101.3.4.3.28), clé de 48 octets.
SPKI = bytes.fromhex("3040300b060960864801650304031c033100")


def lire(nom):
    return json.loads((V / nom).read_text(encoding="utf-8"))


def message(usage: str, contenu: bytes = b"") -> bytes:
    return b"ICES/0.2/" + usage.encode() + b"\0" + contenu


def condensat(b: dict) -> bytes:
    h = sha3_256(message("bundle"))
    blocs = [(n, forme_canonique(b[n])) for n in ("header", "inputs", "scenario", "outputs", "gates") if n in b]
    blocs.append(("protected", jcs(b["ices_envelope"]["protected"]).encode()))
    for nom, c in blocs:
        h.update(len(nom).to_bytes(4, "big") + nom.encode() + len(c).to_bytes(8, "big") + c)
    return h.digest()


def exacte(cle: dict, msg: bytes, sig: str) -> bool:
    pub, sig_ = base64.b64decode(cle["pubkey"]), base64.b64decode(sig)
    if cle["alg"] == "Ed25519":
        try:
            VerifyKey(pub).verify(msg, sig_)
            return True
        except BadSignatureError:
            return False
    assert cle["alg"] == "SLH-DSA-SHAKE-192s"
    with tempfile.TemporaryDirectory() as d:
        k, m, s = (Path(d) / n for n in ("k.der", "m", "s"))
        k.write_bytes(SPKI + pub)
        m.write_bytes(msg)
        s.write_bytes(sig_)
        r = subprocess.run([OPENSSL, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", str(k),
                            "-rawin", "-in", str(m), "-sigfile", str(s)], capture_output=True, text=True)
        if "Verified Successfully" not in r.stdout and "Verification Failure" not in r.stdout + r.stderr:
            raise RuntimeError(f"OpenSSL 3.5 ou plus récent est nécessaire : {r.stderr[:300]}")
        return r.returncode == 0


def racine_par_preuve(feuille: bytes, i: int, n: int, chemin: list[bytes]) -> bytes:
    """Racine reconstruite par descente récursive (autre méthode que le code Rust)."""
    if n == 1:
        assert not chemin
        return sha3_256(b"\0" + feuille).digest()
    k = 1
    while k * 2 < n:
        k *= 2
    if i < k:
        return sha3_256(b"\1" + racine_par_preuve(feuille, i, k, chemin[:-1]) + chemin[-1]).digest()
    return sha3_256(b"\1" + chemin[-1] + racine_par_preuve(feuille, i - k, n - k, chemin[:-1])).digest()


def jetons_exacts(env: dict) -> list[bool]:
    res = []
    for i, j in enumerate(env["timestamps"]):
        f = {"digest": env["digest"], "signatures": env["signatures"], "timestamps": env["timestamps"][:i]}
        feuille = sha3_256(message("leaf", jcs(f).encode())).digest()
        p = j["checkpoint"]
        r = racine_par_preuve(feuille, j["leaf_index"], p["tree_size"], [bytes.fromhex(x) for x in j["path"]])
        msg = message("checkpoint", jcs(p).encode())
        res.append(r.hex() == p["root"] and all(map(exacte, p["signers"], [msg] * 2, j["signatures"])))
    return res


class SecondeImplementation(unittest.TestCase):
    def test_sceaux_exacts(self):
        for nom in ("not-stamped.json", "example.json", "renewed.json", "revoked-proven.json", "revoked-backdated.json"):
            with self.subTest(nom):
                b = lire(nom)
                env = b["ices_envelope"]
                c = condensat(b)
                self.assertEqual(c.hex(), env["digest"])
                cles = env["protected"]["signers"]
                self.assertEqual([k["alg"] for k in cles], ["Ed25519", "SLH-DSA-SHAKE-192s"])
                self.assertTrue(all(map(exacte, cles, [message("signature", c)] * 2, env["signatures"])))
                self.assertTrue(all(jetons_exacts(env)))

    def test_falsifications_vues(self):
        for nom in ("tampered-date.json", "tampered-project.json"):
            b = lire(nom)
            env, c = b["ices_envelope"], condensat(b)
            self.assertNotEqual(c.hex(), env["digest"])
            for k, s in zip(env["protected"]["signers"], env["signatures"]):
                self.assertFalse(exacte(k, message("signature", c), s), (nom, k["alg"]))

    def test_liste_de_confiance(self):
        t, r = lire("trust.json"), lire("root.json")
        self.assertEqual(t["protected"]["signers"], r["keys"])
        msg = message("trust", jcs(t["protected"]).encode())
        self.assertTrue(all(map(exacte, r["keys"], [msg] * 2, t["signatures"])))


@unittest.skipUnless(BIN, "ICES_BIN non défini")
class Binaire(unittest.TestCase):
    LE_30 = "2026-12-30T12:00:00Z"
    ATTENDUS = {"example.json": 0, "not-stamped.json": 0, "renewed.json": 0, "revoked-proven.json": 0,
                "tampered-date.json": 1, "tampered-project.json": 1, "one-signature.json": 1,
                "revoked-backdated.json": 1, "bundle.json": 2}

    def lancer(self, nom, le):
        r = subprocess.run([BIN, "verify", str(V / nom), "--trust", str(V / "trust.json"),
                            "--root", str(V / "root.json"), "--at", le], capture_output=True)
        return r.returncode, r.stdout.decode("utf-8") + r.stderr.decode("utf-8")

    def test_codes_de_sortie(self):
        for nom, code in self.ATTENDUS.items():
            with self.subTest(nom):
                obtenu, sortie = self.lancer(nom, self.LE_30)
                self.assertEqual(obtenu, code, sortie)

    def test_liste_perimee(self):
        self.assertEqual(self.lancer("example.json", "2028-01-15T00:00:00Z")[0], 3)

    def test_refus_sans_racine(self):
        r = subprocess.run([BIN, "verify", str(V / "example.json")], capture_output=True)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
