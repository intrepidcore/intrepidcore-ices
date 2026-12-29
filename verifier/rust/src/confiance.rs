// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Serge TABE DJATO
//! Liste de confiance d'ICES 0.2 : clés enrôlées, registres reconnus et état
//! des algorithmes. Elle est signée par la clé racine, porte une date limite,
//! et se transporte par clé USB sans perdre son authenticité.

use crate::error::{Malformed, Result};
use crate::sig::{deux_familles, liste, message_json, texte, toutes_exactes, Alg, ClePublique, ClesPrivees};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};

pub type Date = DateTime<Utc>;

pub fn lire_date(s: &str) -> Result<Date> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|e| Malformed::new(format!("date illisible « {s} » : {e}")))
}

fn date_option(v: &Value, nom: &str) -> Result<Option<Date>> {
    match v.get(nom) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => lire_date(s).map(Some),
        Some(_) => Err(Malformed::new(format!("{nom} : une date RFC 3339 est attendue"))),
    }
}

/// Clé enrôlée d'un signataire.
#[derive(Debug, Clone)]
pub struct CleEnrolee {
    pub titulaire: String,
    pub cle: ClePublique,
    pub debut: Option<Date>,
    pub revoquee: Option<Date>,
}

/// Registre daté reconnu.
#[derive(Debug, Clone)]
pub struct RegistreReconnu {
    pub log_id: String,
    pub cles: Vec<ClePublique>,
    pub revoque: Option<Date>,
}

#[derive(Debug, Clone)]
pub struct Confiance {
    pub numero: u64,
    pub limite: Date,
    pub cles: Vec<CleEnrolee>,
    pub registres: Vec<RegistreReconnu>,
    pub algorithmes: Vec<(Alg, Date)>,
}

fn cles_de(v: &Value, nom: &str) -> Result<Vec<ClePublique>> {
    liste(v, nom)?.iter().map(ClePublique::lire).collect()
}

/// Signe un projet de liste avec la clé racine.
pub fn signer_liste(projet: &Value, racine: &ClesPrivees) -> Result<Value> {
    let mut p = projet.clone();
    let o = p.as_object_mut().ok_or_else(|| Malformed::new("la liste de confiance doit être un objet"))?;
    o.insert("type".into(), json!("ices-trust"));
    o.insert("version".into(), json!("0.2"));
    o.insert("signers".into(), racine.publiques().iter().map(ClePublique::json).collect());
    let sigs = racine.signer(&message_json("trust", &p)?)?;
    let signee = json!({"protected": p, "signatures": sigs});
    Confiance::lire(&signee, &racine.publiques())?;
    Ok(signee)
}

/// Clés publiques de la racine : fichier remis en main propre avec l'outil.
pub fn lire_racine(v: &Value) -> Result<Vec<ClePublique>> {
    let c = cles_de(v, "keys")?;
    if !deux_familles(&c) {
        return Err(Malformed::new("la racine doit porter une clé de chaque famille"));
    }
    Ok(c)
}

impl Confiance {
    /// Lit la liste et vérifie qu'elle vient bien de la racine attendue.
    pub fn lire(v: &Value, racine: &[ClePublique]) -> Result<Confiance> {
        let p = v
            .get("protected")
            .ok_or_else(|| Malformed::new("liste de confiance : bloc protected absent"))?;
        if texte(p, "type")? != "ices-trust" || texte(p, "version")? != "0.2" {
            return Err(Malformed::new("liste de confiance : type ou version inconnus"));
        }
        if cles_de(p, "signers")? != racine
            || !deux_familles(racine)
            || !toutes_exactes(racine, &message_json("trust", p)?, &v["signatures"])
        {
            return Err(Malformed::new("liste de confiance : signature de la racine invalide"));
        }
        let cles = liste(p, "keys")?
            .iter()
            .map(|k| {
                Ok(CleEnrolee {
                    titulaire: texte(k, "holder")?.into(),
                    cle: ClePublique::lire(k)?,
                    debut: date_option(k, "valid_from")?,
                    revoquee: date_option(k, "revoked_at")?,
                })
            })
            .collect::<Result<_>>()?;
        let registres = liste(p, "logs")?
            .iter()
            .map(|l| {
                Ok(RegistreReconnu {
                    log_id: texte(l, "log_id")?.into(),
                    cles: cles_de(l, "keys")?,
                    revoque: date_option(l, "revoked_at")?,
                })
            })
            .collect::<Result<_>>()?;
        let mut algorithmes = Vec::new();
        for a in liste(p, "algorithms")? {
            if let Some(d) = date_option(a, "distrusted_after")? {
                algorithmes.push((Alg::lire(texte(a, "alg")?)?, d));
            }
        }
        Ok(Confiance {
            numero: p
                .get("serial")
                .and_then(Value::as_u64)
                .ok_or_else(|| Malformed::new("liste de confiance : numéro absent"))?,
            limite: lire_date(texte(p, "valid_until")?)?,
            cles,
            registres,
            algorithmes,
        })
    }

    /// Un algorithme déclaré affaibli n'est plus reconnu à partir de cette date.
    pub fn alg_sur(&self, alg: Alg, instant: Date) -> bool {
        !self.algorithmes.iter().any(|(a, d)| *a == alg && instant >= *d)
    }

    /// Au moins une des familles employées est encore reconnue à cet instant.
    pub fn encore_solide(&self, cles: &[ClePublique], instant: Date) -> bool {
        cles.iter().any(|c| self.alg_sur(c.alg, instant))
    }
}
