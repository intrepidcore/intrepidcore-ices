// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Serge TABE DJATO
//! Sceau ICES 0.2 : tout le document est signé, y compris l'en-tête, la date
//! déclarée et la liste des signataires ; deux signatures de familles
//! différentes ; jetons d'un registre daté, renouvelables.

use crate::canon::{forme_canonique, jcs};
use crate::confiance::{lire_date, Confiance, Date};
use crate::error::{Malformed, Result};
use crate::registre::{hex, inclusion, lire_empreinte, Empreinte};
use crate::sig::{
    deux_familles, liste, message, message_json, texte, toutes_exactes, ClePublique, ClesPrivees,
};
use chrono::Duration;
use serde_json::{json, Map, Value};
use sha3::{Digest, Sha3_256};

pub const VERSION: &str = "0.2";
const BLOCS: [(&str, bool); 5] =
    [("header", true), ("inputs", true), ("scenario", false), ("outputs", true), ("gates", true)];
/// Écart d'horloge toléré entre deux machines.
const TOLERANCE_MIN: i64 = 5;

/// Un bloc nommé et mesuré : aucun déplacement d'octets d'un bloc à l'autre ne
/// peut donner le même condensat.
fn ajouter(h: &mut Sha3_256, nom: &str, contenu: &[u8]) {
    h.update((nom.len() as u32).to_be_bytes());
    h.update(nom.as_bytes());
    h.update((contenu.len() as u64).to_be_bytes());
    h.update(contenu);
}

/// Condensat 0.2 : `header`, `inputs`, `scenario` s'il existe, `outputs`,
/// `gates`, puis le bloc protégé de l'enveloppe. Un bloc inconnu est refusé :
/// rien dans le fichier ne reste hors de la signature sans être signalé.
pub fn condensat(bundle: &Value, protege: &Value) -> Result<Empreinte> {
    let o = bundle.as_object().ok_or_else(|| Malformed::new("le bundle doit être un objet JSON"))?;
    if let Some(k) = o.keys().find(|k| *k != "ices_envelope" && !BLOCS.iter().any(|(n, _)| n == k)) {
        return Err(Malformed::new(format!("bloc inconnu, donc non signé : {k}")));
    }
    let mut h = Sha3_256::new();
    h.update(message("bundle", b""));
    for (nom, requis) in BLOCS {
        match o.get(nom) {
            Some(v) => ajouter(&mut h, nom, &forme_canonique(v)?),
            None if requis => return Err(Malformed::new(format!("champ obligatoire absent : {nom}"))),
            None => {}
        }
    }
    ajouter(&mut h, "protected", jcs(protege)?.as_bytes());
    Ok(h.finalize().into())
}

/// Scelle un bundle. Un sceau existant est remplacé.
pub fn sceller(bundle: &Value, cles: &ClesPrivees, date: &str) -> Result<Value> {
    lire_date(date)?;
    let protege = json!({
        "ices_version": VERSION,
        "digest_alg": "SHA3-256",
        "signed_at": date,
        "signers": cles.publiques().iter().map(|c| {
            let mut v = c.json();
            v["key_id"] = json!(cles.key_id);
            v
        }).collect::<Vec<_>>(),
    });
    let c = condensat(bundle, &protege)?;
    let mut b = bundle.clone();
    b["ices_envelope"] = json!({
        "protected": protege,
        "digest": hex(&c),
        "signatures": cles.signer(&message("signature", &c))?,
        "timestamps": [],
    });
    Ok(b)
}

/// Empreinte déposée au registre : le sceau, ses signatures et tous les jetons
/// déjà obtenus. Le jeton suivant protège donc les précédents.
pub fn empreinte_a_dater(env: &Value, n: usize) -> Result<Empreinte> {
    let jetons = liste(env, "timestamps")?;
    let avant = jetons.get(..n).ok_or_else(|| Malformed::new("jeton absent"))?;
    let e = json!({
        "digest": texte(env, "digest")?,
        "signatures": liste(env, "signatures")?,
        "timestamps": avant,
    });
    Ok(Sha3_256::digest(message_json("leaf", &e)?).into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Etat {
    Conforme,
    Rejete,
    /// Le sceau est exact, mais la liste de confiance a dépassé sa date limite.
    AMettreAJour,
}

#[derive(Debug, Clone)]
pub struct Verdict2 {
    pub etat: Etat,
    pub titulaire: Option<String>,
    pub projet: Option<String>,
    pub condensat: String,
    pub date_declaree: String,
    /// Date avant laquelle le sceau existait, prouvée par un registre.
    pub date_prouvee: Option<String>,
    pub renouvellements: usize,
    pub liste_numero: u64,
    pub liste_limite: String,
    pub controles_en_echec: Vec<String>,
    pub motifs: Vec<String>,
    pub avertissements: Vec<String>,
}

impl Verdict2 {
    pub fn to_json(&self) -> Value {
        json!({
            "ices_version": VERSION,
            "valid": self.etat == Etat::Conforme,
            "status": match self.etat {
                Etat::Conforme => "CONFORME",
                Etat::Rejete => "REJETE",
                Etat::AMettreAJour => "A_METTRE_A_JOUR",
            },
            "holder": self.titulaire,
            "project_key": self.projet,
            "digest": self.condensat,
            "declared_date": self.date_declaree,
            "proven_before": self.date_prouvee,
            "renewals": self.renouvellements,
            "trust_serial": self.liste_numero,
            "trust_valid_until": self.liste_limite,
            "gates_failed": self.controles_en_echec,
            "manifest": "NON_VERIFIE",
            "reasons": self.motifs,
            "warnings": self.avertissements,
        })
    }
}

struct Jeton {
    log_id: String,
    date: Date,
    cles: Vec<ClePublique>,
    exact: bool,
}

fn champs_connus(o: &Map<String, Value>, noms: &[&str]) -> Result<()> {
    match o.keys().find(|k| !noms.contains(&k.as_str())) {
        Some(k) => Err(Malformed::new(format!("champ inconnu dans l'enveloppe : {k}"))),
        None => Ok(()),
    }
}

fn lire_jeton(j: &Value, attendue: &Empreinte) -> Result<Jeton> {
    let p = j.get("checkpoint").ok_or_else(|| Malformed::new("jeton : point de contrôle absent"))?;
    let entier = |v: &Value, nom: &str| {
        v.get(nom)
            .and_then(Value::as_u64)
            .ok_or_else(|| Malformed::new(format!("jeton : {nom} absent ou invalide")))
    };
    let cles = liste(p, "signers")?.iter().map(ClePublique::lire).collect::<Result<Vec<_>>>()?;
    let chemin = liste(j, "path")?
        .iter()
        .map(|x| lire_empreinte(x.as_str().unwrap_or_default()))
        .collect::<Result<Vec<_>>>()?;
    let inclus = inclusion(
        attendue,
        entier(j, "leaf_index")?,
        entier(p, "tree_size")?,
        &chemin,
        &lire_empreinte(texte(p, "root")?)?,
    );
    let exact = inclus
        && deux_familles(&cles)
        && toutes_exactes(&cles, &message_json("checkpoint", p)?, &j["signatures"]);
    Ok(Jeton {
        log_id: texte(p, "log_id")?.into(),
        date: lire_date(texte(p, "logged_at")?)?,
        cles,
        exact,
    })
}

/// Vérifie un sceau 0.2 à l'instant `maintenant`.
pub fn verifier(bundle: &Value, confiance: &Confiance, maintenant: Date) -> Result<Verdict2> {
    let env = bundle
        .get("ices_envelope")
        .and_then(Value::as_object)
        .ok_or_else(|| Malformed::new("bundle non scellé (ices_envelope absent)"))?;
    champs_connus(env, &["protected", "digest", "signatures", "timestamps"])?;
    let env = &bundle["ices_envelope"];
    let p = env.get("protected").ok_or_else(|| Malformed::new("bloc protected absent"))?;
    if texte(p, "ices_version")? != VERSION || texte(p, "digest_alg")? != "SHA3-256" {
        return Err(Malformed::new("version ou algorithme de condensat non pris en charge"));
    }
    let tolerance = Duration::minutes(TOLERANCE_MIN);
    let declaree = lire_date(texte(p, "signed_at")?)?;
    let cles = liste(p, "signers")?.iter().map(ClePublique::lire).collect::<Result<Vec<_>>>()?;
    let mut motifs: Vec<String> = Vec::new();
    let mut avertissements: Vec<String> = Vec::new();

    // 1. Contenu et signatures.
    let recalcule = condensat(bundle, p)?;
    if hex(&recalcule) != texte(env, "digest")? {
        motifs.push("condensat divergent : le document a changé après la signature".into());
    }
    if !deux_familles(&cles) {
        motifs.push("une signature de chaque famille mathématique est exigée".into());
    }
    if !toutes_exactes(&cles, &message("signature", &recalcule), &env["signatures"]) {
        motifs.push("signature invalide ou manquante".into());
    }

    // 2. Jetons du registre, du plus ancien au plus récent.
    let brut = liste(env, "timestamps")?;
    let mut jetons = Vec::new();
    for (i, j) in brut.iter().enumerate() {
        jetons.push(lire_jeton(j, &empreinte_a_dater(env, i)?)?);
    }
    for (i, j) in jetons.iter().enumerate() {
        // Instant auquel ce jeton doit encore être solide : celui du jeton
        // suivant, qui le protège, ou maintenant pour le dernier.
        let instant = jetons.get(i + 1).map_or(maintenant, |s| s.date);
        let rang = i + 1;
        if !j.exact {
            motifs.push(format!("jeton {rang} : preuve du registre invalide"));
        }
        match confiance.registres.iter().find(|r| r.log_id == j.log_id && r.cles == j.cles) {
            None => motifs.push(format!("jeton {rang} : registre non reconnu")),
            Some(r) if r.revoque.is_some_and(|d| instant >= d) => {
                motifs.push(format!("jeton {rang} : registre révoqué avant le renouvellement"));
            }
            Some(_) => {}
        }
        if !confiance.encore_solide(&j.cles, instant) {
            motifs.push(format!("jeton {rang} : algorithmes périmés avant le renouvellement"));
        }
        if j.date > maintenant + tolerance || (i > 0 && j.date < jetons[i - 1].date) {
            motifs.push(format!("jeton {rang} : date incohérente"));
        }
    }
    let prouvee = jetons.first().map(|j| j.date);
    let reference = prouvee.unwrap_or(maintenant);

    // 3. Dates du signataire.
    if declaree > reference + tolerance {
        motifs.push("la date déclarée est postérieure à la preuve ou à aujourd'hui".into());
    }
    if !confiance.encore_solide(&cles, reference) {
        motifs.push("les algorithmes de signature étaient périmés à la date de référence".into());
    } else if prouvee.is_none() && cles.iter().any(|c| !confiance.alg_sur(c.alg, maintenant)) {
        avertissements.push("une des deux familles n'est plus reconnue : faire dater ce sceau".into());
    }

    // 4. Clés : enrôlées, du même titulaire, valides à la date de référence.
    let mut titulaire: Option<String> = None;
    for c in &cles {
        let Some(k) = confiance.cles.iter().find(|k| k.cle == *c) else {
            motifs.push(format!("clé {} non enrôlée", c.alg.nom()));
            continue;
        };
        if titulaire.get_or_insert_with(|| k.titulaire.clone()) != &k.titulaire {
            motifs.push("les deux clés n'appartiennent pas au même titulaire".into());
        }
        if k.debut.is_some_and(|d| declaree < d) {
            motifs.push(format!("clé {} pas encore valide à la date déclarée", c.alg.nom()));
        }
        match (k.revoquee, prouvee) {
            (Some(d), Some(t)) if t < d => {}
            (Some(_), Some(_)) => {
                motifs.push(format!("clé {} révoquée avant la date prouvée", c.alg.nom()));
            }
            (Some(_), None) => motifs.push(format!(
                "clé {} révoquée, et aucun registre ne prouve que le sceau existait avant",
                c.alg.nom()
            )),
            (None, _) => {}
        }
    }
    if prouvee.is_none() {
        avertissements.push("date déclarée par le signataire, non prouvée par un registre".into());
    }

    let perimee = maintenant > confiance.limite;
    let etat = if !motifs.is_empty() {
        Etat::Rejete
    } else if perimee {
        motifs.push("liste de confiance périmée : mettre l'outil à jour".into());
        Etat::AMettreAJour
    } else {
        Etat::Conforme
    };
    let iso = |d: Date| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    Ok(Verdict2 {
        etat,
        titulaire,
        projet: bundle["header"].get("project_key").and_then(Value::as_str).map(str::to_owned),
        condensat: hex(&recalcule),
        date_declaree: iso(declaree),
        date_prouvee: prouvee.map(iso),
        renouvellements: jetons.len().saturating_sub(1),
        liste_numero: confiance.numero,
        liste_limite: iso(confiance.limite),
        controles_en_echec: bundle["gates"]
            .as_array()
            .map(|g| {
                g.iter()
                    .filter(|x| x["status"] == "FAIL")
                    .map(|x| x["id"].as_str().unwrap_or("null").to_owned())
                    .collect()
            })
            .unwrap_or_default(),
        motifs,
        avertissements,
    })
}
