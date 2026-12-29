// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Serge TABE DJATO
//! Registre daté à ajout seul : arbre de Merkle (construction de la RFC 9162,
//! avec SHA3-256), point de contrôle signé et preuve d'inclusion. Une preuve
//! établit que l'empreinte existait au plus tard à la date du point de contrôle.

use crate::error::{Malformed, Result};
use crate::sig::{liste, message_json, texte, ClePublique, ClesPrivees};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};

pub type Empreinte = [u8; 32];

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn lire_empreinte(s: &str) -> Result<Empreinte> {
    let mauvais = || Malformed::new("empreinte : 64 caractères hexadécimaux minuscules attendus");
    if s.len() != 64 || !s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(mauvais());
    }
    let mut e = [0u8; 32];
    for (i, o) in e.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| mauvais())?;
    }
    Ok(e)
}

fn feuille(e: &Empreinte) -> Empreinte {
    let mut h = Sha3_256::new();
    h.update([0u8]);
    h.update(e);
    h.finalize().into()
}

fn noeud(g: &Empreinte, d: &Empreinte) -> Empreinte {
    let mut h = Sha3_256::new();
    h.update([1u8]);
    h.update(g);
    h.update(d);
    h.finalize().into()
}

/// Plus grande puissance de deux strictement inférieure à `n` (n > 1).
fn coupe(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

pub fn racine(e: &[Empreinte]) -> Empreinte {
    match e.len() {
        0 => Sha3_256::new().finalize().into(),
        1 => feuille(&e[0]),
        n => {
            let k = coupe(n);
            noeud(&racine(&e[..k]), &racine(&e[k..]))
        }
    }
}

pub fn chemin(i: usize, e: &[Empreinte]) -> Vec<Empreinte> {
    if e.len() <= 1 {
        return Vec::new();
    }
    let k = coupe(e.len());
    let (mut c, frere) = if i < k {
        (chemin(i, &e[..k]), racine(&e[k..]))
    } else {
        (chemin(i - k, &e[k..]), racine(&e[..k]))
    };
    c.push(frere);
    c
}

/// Vérification d'une preuve d'inclusion (RFC 9162, section 2.1.3.2).
pub fn inclusion(e: &Empreinte, index: u64, taille: u64, chemin: &[Empreinte], rac: &Empreinte) -> bool {
    if index >= taille {
        return false;
    }
    let (mut f, mut s) = (index, taille - 1);
    let mut r = feuille(e);
    for p in chemin {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            r = noeud(p, &r);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            r = noeud(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    s == 0 && r == *rac
}

/// Registre tenu dans un fichier local. Le format ne dépend d'aucun service.
pub struct Registre {
    pub log_id: String,
    pub empreintes: Vec<Empreinte>,
}

impl Registre {
    pub fn nouveau(log_id: &str) -> Registre {
        Registre { log_id: log_id.into(), empreintes: Vec::new() }
    }

    pub fn lire(v: &Value) -> Result<Registre> {
        Ok(Registre {
            log_id: texte(v, "log_id")?.into(),
            empreintes: liste(v, "leaves")?
                .iter()
                .map(|x| lire_empreinte(x.as_str().unwrap_or_default()))
                .collect::<Result<_>>()?,
        })
    }

    pub fn json(&self) -> Value {
        json!({
            "type": "ices-log",
            "log_id": self.log_id,
            "leaves": self.empreintes.iter().map(|e| hex(e)).collect::<Vec<_>>(),
        })
    }

    /// Ajoute des empreintes et rend un jeton par empreinte. Un seul point de
    /// contrôle, donc une seule paire de signatures, sert à tout le lot.
    pub fn ajouter(&mut self, lot: &[Empreinte], date: &str, cles: &ClesPrivees) -> Result<Vec<Value>> {
        let debut = self.empreintes.len();
        self.empreintes.extend_from_slice(lot);
        let point = json!({
            "log_id": self.log_id,
            "tree_size": self.empreintes.len(),
            "root": hex(&racine(&self.empreintes)),
            "logged_at": date,
            "signers": cles.publiques().iter().map(ClePublique::json).collect::<Vec<_>>(),
        });
        let sigs = cles.signer(&message_json("checkpoint", &point)?)?;
        Ok((debut..self.empreintes.len())
            .map(|i| {
                json!({
                    "checkpoint": point,
                    "signatures": sigs,
                    "leaf_index": i,
                    "path": chemin(i, &self.empreintes).iter().map(|e| hex(e)).collect::<Vec<_>>(),
                })
            })
            .collect())
    }
}
