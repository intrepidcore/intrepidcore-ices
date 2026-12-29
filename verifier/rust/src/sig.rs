// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Serge TABE DJATO
//! Signatures d'ICES 0.2 : deux algorithmes, issus de deux familles de
//! problèmes mathématiques. Un ensemble de signatures n'est recevable que si
//! toutes sont exactes et si elles couvrent les deux familles.

use crate::canon::jcs;
use crate::error::{Malformed, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::Signer as _;
use serde_json::{json, Value};
use slh_dsa::signature::Verifier as _;
use slh_dsa::Shake192s;

/// Algorithmes de signature admis par ICES 0.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Alg {
    /// Courbe elliptique (RFC 8032).
    Ed25519,
    /// Fonctions de hachage (FIPS 205), catégorie de sécurité 3.
    SlhDsaShake192s,
}

/// Familles de problèmes mathématiques.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Famille {
    CourbeElliptique,
    Hachage,
}

impl Alg {
    pub const TOUS: [Alg; 2] = [Alg::Ed25519, Alg::SlhDsaShake192s];

    pub fn nom(self) -> &'static str {
        match self {
            Alg::Ed25519 => "Ed25519",
            Alg::SlhDsaShake192s => "SLH-DSA-SHAKE-192s",
        }
    }

    pub fn famille(self) -> Famille {
        match self {
            Alg::Ed25519 => Famille::CourbeElliptique,
            Alg::SlhDsaShake192s => Famille::Hachage,
        }
    }

    pub fn lire(nom: &str) -> Result<Alg> {
        Alg::TOUS
            .into_iter()
            .find(|a| a.nom() == nom)
            .ok_or_else(|| Malformed::new(format!("algorithme de signature inconnu : {nom}")))
    }
}

/// Clé publique accompagnée de son algorithme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClePublique {
    pub alg: Alg,
    pub octets: Vec<u8>,
}

impl ClePublique {
    pub fn b64(&self) -> String {
        STANDARD.encode(&self.octets)
    }

    pub fn json(&self) -> Value {
        json!({"alg": self.alg.nom(), "pubkey": self.b64()})
    }

    pub fn lire(v: &Value) -> Result<ClePublique> {
        let alg = Alg::lire(texte(v, "alg")?)?;
        let octets = STANDARD
            .decode(texte(v, "pubkey")?)
            .map_err(|e| Malformed::new(format!("clé publique illisible : {e}")))?;
        let attendu = match alg {
            Alg::Ed25519 => 32,
            Alg::SlhDsaShake192s => 48,
        };
        if octets.len() != attendu {
            return Err(Malformed::new(format!(
                "clé publique {} : {attendu} octets attendus",
                alg.nom()
            )));
        }
        Ok(ClePublique { alg, octets })
    }

    /// Vrai si `sig` (base64) est une signature exacte de `message`. Une entrée
    /// illisible donne une signature fausse, pas une erreur.
    pub fn verifie(&self, message: &[u8], sig: &str) -> bool {
        let Ok(sig) = STANDARD.decode(sig) else { return false };
        match self.alg {
            Alg::Ed25519 => {
                let Ok(cle) = <[u8; 32]>::try_from(self.octets.as_slice()) else { return false };
                let (Ok(vk), Ok(s)) = (
                    ed25519_dalek::VerifyingKey::from_bytes(&cle),
                    ed25519_dalek::Signature::from_slice(&sig),
                ) else {
                    return false;
                };
                vk.verify_strict(message, &s).is_ok()
            }
            Alg::SlhDsaShake192s => {
                let (Ok(vk), Ok(s)) = (
                    slh_dsa::VerifyingKey::<Shake192s>::try_from(self.octets.as_slice()),
                    slh_dsa::Signature::<Shake192s>::try_from(sig.as_slice()),
                ) else {
                    return false;
                };
                vk.verify(message, &s).is_ok()
            }
        }
    }
}

/// Paire de clés privées d'un titulaire : une par famille.
pub struct ClesPrivees {
    pub titulaire: String,
    pub key_id: String,
    ed: ed25519_dalek::SigningKey,
    slh: Box<slh_dsa::SigningKey<Shake192s>>,
}

impl ClesPrivees {
    /// Construit la paire depuis 104 octets d'aléa (32 pour Ed25519, 72 pour SLH-DSA).
    pub fn depuis_alea(titulaire: &str, key_id: &str, alea: &[u8; 104]) -> ClesPrivees {
        let mut graine = [0u8; 32];
        graine.copy_from_slice(&alea[..32]);
        ClesPrivees {
            titulaire: titulaire.into(),
            key_id: key_id.into(),
            ed: ed25519_dalek::SigningKey::from_bytes(&graine),
            slh: Box::new(slh_dsa::SigningKey::slh_keygen_internal(
                &alea[32..56],
                &alea[56..80],
                &alea[80..104],
            )),
        }
    }

    /// Tire une nouvelle paire avec le générateur aléatoire du système.
    pub fn generer(titulaire: &str, key_id: &str) -> Result<ClesPrivees> {
        let mut alea = [0u8; 104];
        getrandom::fill(&mut alea)
            .map_err(|e| Malformed::new(format!("aléa du système indisponible : {e}")))?;
        Ok(Self::depuis_alea(titulaire, key_id, &alea))
    }

    pub fn json(&self) -> Value {
        json!({
            "type": "ices-private-key",
            "holder": self.titulaire,
            "key_id": self.key_id,
            "keys": [
                {"alg": Alg::Ed25519.nom(), "secret": STANDARD.encode(self.ed.to_bytes())},
                {"alg": Alg::SlhDsaShake192s.nom(), "secret": STANDARD.encode(self.slh.to_vec())},
            ],
        })
    }

    pub fn lire(v: &Value) -> Result<ClesPrivees> {
        let mut ed = None;
        let mut slh = None;
        for k in liste(v, "keys")? {
            let secret = STANDARD
                .decode(texte(k, "secret")?)
                .map_err(|_| Malformed::new("clé privée illisible"))?;
            match Alg::lire(texte(k, "alg")?)? {
                Alg::Ed25519 => {
                    let g: [u8; 32] =
                        secret.try_into().map_err(|_| Malformed::new("clé privée Ed25519 illisible"))?;
                    ed = Some(ed25519_dalek::SigningKey::from_bytes(&g));
                }
                Alg::SlhDsaShake192s => {
                    slh = Some(Box::new(
                        slh_dsa::SigningKey::try_from(secret.as_slice())
                            .map_err(|_| Malformed::new("clé privée SLH-DSA illisible"))?,
                    ));
                }
            }
        }
        Ok(ClesPrivees {
            titulaire: texte(v, "holder")?.into(),
            key_id: texte(v, "key_id")?.into(),
            ed: ed.ok_or_else(|| Malformed::new("clé privée Ed25519 absente"))?,
            slh: slh.ok_or_else(|| Malformed::new("clé privée SLH-DSA absente"))?,
        })
    }

    pub fn publiques(&self) -> Vec<ClePublique> {
        use slh_dsa::signature::Keypair as _;
        vec![
            ClePublique { alg: Alg::Ed25519, octets: self.ed.verifying_key().to_bytes().to_vec() },
            ClePublique { alg: Alg::SlhDsaShake192s, octets: self.slh.verifying_key().to_vec() },
        ]
    }

    /// Signatures en base64, dans l'ordre de [`ClesPrivees::publiques`].
    pub fn signer(&self, message: &[u8]) -> Result<Vec<String>> {
        let slh = self
            .slh
            .try_sign_with_context(message, &[], None)
            .map_err(|_| Malformed::new("signature SLH-DSA impossible"))?;
        Ok(vec![
            STANDARD.encode(self.ed.sign(message).to_bytes()),
            STANDARD.encode(slh.to_vec()),
        ])
    }
}

/// Message signé : un usage nommé, un octet nul, puis le contenu. Une signature
/// produite pour un usage n'est donc jamais recevable pour un autre.
pub fn message(usage: &str, contenu: &[u8]) -> Vec<u8> {
    let mut m = format!("ICES/0.2/{usage}").into_bytes();
    m.push(0);
    m.extend_from_slice(contenu);
    m
}

/// Message signé dont le contenu est un objet JSON canonique.
pub fn message_json(usage: &str, contenu: &Value) -> Result<Vec<u8>> {
    Ok(message(usage, jcs(contenu)?.as_bytes()))
}

/// Vrai si les deux familles de problèmes mathématiques sont représentées.
pub fn deux_familles(cles: &[ClePublique]) -> bool {
    [Famille::CourbeElliptique, Famille::Hachage]
        .iter()
        .all(|f| cles.iter().any(|c| c.alg.famille() == *f))
}

/// Toutes les signatures sont exactes, une par clé et dans le même ordre.
pub fn toutes_exactes(cles: &[ClePublique], message: &[u8], sigs: &Value) -> bool {
    let Some(sigs) = sigs.as_array() else { return false };
    !cles.is_empty()
        && sigs.len() == cles.len()
        && cles.iter().zip(sigs).all(|(c, s)| s.as_str().is_some_and(|s| c.verifie(message, s)))
}

pub fn texte<'a>(v: &'a Value, nom: &str) -> Result<&'a str> {
    v.get(nom)
        .and_then(Value::as_str)
        .ok_or_else(|| Malformed::new(format!("champ obligatoire absent ou non textuel : {nom}")))
}

pub fn liste<'a>(v: &'a Value, nom: &str) -> Result<&'a Vec<Value>> {
    v.get(nom)
        .and_then(Value::as_array)
        .ok_or_else(|| Malformed::new(format!("liste obligatoire absente : {nom}")))
}
