// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Serge TABE DJATO
//! Sceau 0.2 : fraudes rejouées, registre daté, renouvellement, liste périmée.

use ices_core::confiance::{lire_date, signer_liste, Confiance};
use ices_core::registre::{chemin, hex, inclusion, racine, Empreinte, Registre};
use ices_core::sceau::{condensat, empreinte_a_dater, sceller, verifier, Etat, Verdict2};
use ices_core::sig::{message, ClesPrivees};
use serde_json::{json, Value};
use std::sync::OnceLock;

const REVOCATION: &str = "2030-01-01T00:00:00Z";
const AVANT: &str = "2027-01-02T00:00:00Z";
const APRES: &str = "2030-02-01T00:00:00Z";
const PRESENT: &str = "2030-06-01T00:00:00Z";

fn cles(n: u8, nom: &str) -> ClesPrivees {
    let mut a = [n; 104];
    a[33] = n.wrapping_add(1);
    ClesPrivees::depuis_alea(nom, &format!("{nom}-01"), &a)
}

struct Decor {
    ing: ClesPrivees,
    autre: ClesPrivees,
    log: ClesPrivees,
    log2: ClesPrivees,
    racine: ClesPrivees,
    /// Sceau de l'ingénieur, non daté.
    nu: Value,
    /// Le même, daté avant la révocation.
    date_avant: Value,
    /// Le même, daté après la révocation.
    date_apres: Value,
    /// Daté en 2027 par le premier registre, renouvelé en 2029 par le second.
    renouvele: Value,
}

fn bundle() -> Value {
    json!({
        "header": {"schema_version": 2, "project_key": "DEMO-AEP", "domain": "aep",
                   "engine_version": "a1b2c3d", "created_utc": "2027-01-01T10:00:00Z"},
        "inputs": {"debit_m3h": 12.5}, "outputs": {"diametre_mm": 110},
        "gates": [{"id": "P0", "status": "PASS"}]
    })
}

fn dater(b: &Value, r: &mut Registre, date: &str, k: &ClesPrivees) -> Value {
    let mut b = b.clone();
    let n = b["ices_envelope"]["timestamps"].as_array().unwrap().len();
    let e = empreinte_a_dater(&b["ices_envelope"], n).unwrap();
    let bruit = [[7u8; 32], [8u8; 32]];
    r.ajouter(&bruit, date, k).unwrap();
    let j = r.ajouter(&[e], date, k).unwrap().remove(0);
    b["ices_envelope"]["timestamps"].as_array_mut().unwrap().push(j);
    b
}

fn decor() -> &'static Decor {
    static D: OnceLock<Decor> = OnceLock::new();
    D.get_or_init(|| {
        let (ing, autre) = (cles(1, "ingenieur"), cles(2, "autre"));
        let (log, log2, racine) = (cles(3, "registre-a"), cles(4, "registre-b"), cles(5, "racine"));
        let nu = sceller(&bundle(), &ing, "2027-01-01T10:00:01Z").unwrap();
        let date_avant = dater(&nu, &mut Registre::nouveau("A"), AVANT, &log);
        let date_apres = dater(&nu, &mut Registre::nouveau("A"), APRES, &log);
        let renouvele = dater(&date_avant, &mut Registre::nouveau("B"), "2029-01-01T00:00:00Z", &log2);
        Decor { ing, autre, log, log2, racine, nu, date_avant, date_apres, renouvele }
    })
}

/// Liste de confiance lue comme le ferait l'outil, après `modifier`.
fn liste(modifier: impl Fn(&mut Value)) -> Confiance {
    let d = decor();
    let enrolee = |c: &ClesPrivees| -> Vec<Value> {
        c.publiques()
            .iter()
            .map(|k| {
                let mut v = k.json();
                v["holder"] = json!(c.titulaire);
                v["key_id"] = json!(c.key_id);
                v["valid_from"] = json!("2026-01-01T00:00:00Z");
                v["revoked_at"] = Value::Null;
                v
            })
            .collect()
    };
    let pubs = |c: &ClesPrivees| c.publiques().iter().map(|k| k.json()).collect::<Vec<_>>();
    let toutes = [enrolee(&d.ing), enrolee(&d.autre)].concat();
    let mut p = json!({
        "serial": 4, "issued_at": "2027-01-01T00:00:00Z", "valid_until": "2031-01-01T00:00:00Z",
        "keys": toutes,
        "logs": [{"log_id": "A", "keys": pubs(&d.log), "revoked_at": null},
                 {"log_id": "B", "keys": pubs(&d.log2), "revoked_at": null}],
        "algorithms": [],
    });
    modifier(&mut p);
    Confiance::lire(&signer_liste(&p, &d.racine).unwrap(), &d.racine.publiques()).unwrap()
}

fn revoquer(p: &mut Value) {
    for i in 0..2 {
        p["keys"][i]["revoked_at"] = json!(REVOCATION);
    }
}

fn juger(b: &Value, c: &Confiance, quand: &str) -> Verdict2 {
    verifier(b, c, lire_date(quand).unwrap()).unwrap()
}

fn rejete(b: &Value, c: &Confiance, motif: &str) {
    let v = juger(b, c, PRESENT);
    assert_eq!(v.etat, Etat::Rejete, "{motif} : accepté à tort");
    assert!(v.motifs.iter().any(|m| m.contains(motif)), "motif « {motif} » absent : {:?}", v.motifs);
}

#[test]
fn sceau_date_conforme() {
    let v = juger(&decor().date_avant, &liste(|_| ()), PRESENT);
    assert_eq!(v.etat, Etat::Conforme, "{:?}", v.motifs);
    assert_eq!(v.date_prouvee.as_deref(), Some(AVANT));
    assert_eq!(v.titulaire.as_deref(), Some("ingenieur"));
}

#[test]
fn sceau_non_date_conforme_mais_signale() {
    let v = juger(&decor().nu, &liste(|_| ()), PRESENT);
    assert_eq!(v.etat, Etat::Conforme);
    assert!(v.avertissements[0].contains("non prouvée"));
}

#[test]
fn toute_modification_est_detectee() {
    let c = liste(|_| ());
    for (chemin, valeur) in [
        ("/ices_envelope/protected/signed_at", json!("2026-02-01T00:00:00Z")),
        ("/ices_envelope/protected/signers/0/key_id", json!("autre")),
        ("/header/project_key", json!("AUTRE-PROJET")),
        ("/header/created_utc", json!("2020-01-01T00:00:00Z")),
        ("/header/domain", json!("hydro")),
        ("/outputs/diametre_mm", json!(90)),
        ("/gates/0/status", json!("WARN")),
    ] {
        let mut b = decor().date_avant.clone();
        *b.pointer_mut(chemin).unwrap() = valeur;
        rejete(&b, &c, "condensat divergent");
    }
}

#[test]
fn bloc_ajoute_ou_champ_inconnu_refuse() {
    let c = liste(|_| ());
    let mut b = decor().nu.clone();
    b["note"] = json!("ajout");
    assert!(verifier(&b, &c, lire_date(PRESENT).unwrap()).is_err());
    let mut b = decor().nu.clone();
    b["ices_envelope"]["note"] = json!("ajout");
    assert!(verifier(&b, &c, lire_date(PRESENT).unwrap()).is_err());
}

#[test]
fn deplacer_des_octets_entre_blocs_change_le_condensat() {
    let p = json!({});
    let a = json!({"header": {}, "inputs": [], "outputs": [], "gates": []});
    let b = json!({"header": {}, "inputs": [], "scenario": [], "outputs": [], "gates": []});
    assert_ne!(condensat(&a, &p).unwrap(), condensat(&b, &p).unwrap());
}

#[test]
fn cle_revoquee_seule_une_preuve_anterieure_sauve_le_sceau() {
    let (d, c) = (decor(), liste(revoquer));
    assert_eq!(juger(&d.date_avant, &c, PRESENT).etat, Etat::Conforme);
    rejete(&d.nu, &c, "aucun registre ne prouve");
    rejete(&d.date_apres, &c, "révoquée avant la date prouvée");
}

#[test]
fn voleur_qui_signe_une_fausse_date_ancienne_est_refuse() {
    // Le voleur a la vraie clé : il signe « 2026 » en 2030. La signature est exacte.
    let d = decor();
    let faux = sceller(&bundle(), &d.ing, "2026-06-01T00:00:00Z").unwrap();
    let faux = dater(&faux, &mut Registre::nouveau("A"), APRES, &d.log);
    rejete(&faux, &liste(revoquer), "révoquée avant la date prouvée");
}

#[test]
fn casser_une_seule_famille_ne_suffit_pas() {
    // L'attaquant sait imiter Ed25519, pas SLH-DSA : on lui prête la vraie clé Ed25519.
    let (d, c) = (decor(), liste(|_| ()));
    let mut b = bundle();
    b["outputs"]["diametre_mm"] = json!(90);
    let vrai = sceller(&b, &d.ing, "2027-01-01T10:00:01Z").unwrap();
    let mut faux = vrai.clone();
    faux["ices_envelope"]["signatures"][1] = d.nu["ices_envelope"]["signatures"][1].clone();
    rejete(&faux, &c, "signature invalide");
    // Retirer la seconde signature, ou aussi son signataire, ne passe pas non plus.
    let mut faux = vrai.clone();
    faux["ices_envelope"]["signatures"].as_array_mut().unwrap().pop();
    rejete(&faux, &c, "signature invalide ou manquante");
    let mut faux = vrai;
    faux["ices_envelope"]["protected"]["signers"].as_array_mut().unwrap().pop();
    let e = condensat(&faux, &faux["ices_envelope"]["protected"]).unwrap();
    faux["ices_envelope"]["digest"] = json!(hex(&e));
    faux["ices_envelope"]["signatures"] = json!([d.ing.signer(&message("signature", &e)).unwrap()[0]]);
    rejete(&faux, &c, "chaque famille");
}

#[test]
fn les_deux_cles_doivent_etre_du_meme_titulaire_et_enrolees() {
    let d = decor();
    let c = liste(|p| p["keys"][1]["holder"] = json!("autre"));
    rejete(&d.nu, &c, "même titulaire");
    let c = liste(|p| {
        p["keys"].as_array_mut().unwrap().drain(..2);
    });
    rejete(&d.nu, &c, "non enrôlée");
    rejete(&sceller(&bundle(), &d.autre, "2025-01-01T00:00:00Z").unwrap(), &c, "pas encore valide");
}

#[test]
fn jeton_falsifie_ou_registre_inconnu_refuse() {
    let d = decor();
    let c = liste(|_| ());
    let mut b = d.date_apres.clone();
    b["ices_envelope"]["timestamps"][0]["checkpoint"]["logged_at"] = json!(AVANT);
    rejete(&b, &c, "preuve du registre invalide");
    let mut b = d.date_avant.clone();
    b["ices_envelope"]["timestamps"][0]["leaf_index"] = json!(0);
    rejete(&b, &c, "preuve du registre invalide");
    rejete(&d.date_avant, &liste(|p| p["logs"] = json!([])), "registre non reconnu");
    let faux_registre = dater(&d.nu, &mut Registre::nouveau("A"), AVANT, &d.autre);
    rejete(&faux_registre, &c, "registre non reconnu");
}

#[test]
fn renouvellement_avant_la_chute_des_algorithmes() {
    let d = decor();
    let chute = |date: &'static str| {
        move |p: &mut Value| {
            p["algorithms"] = json!([{"alg": "Ed25519", "distrusted_after": date},
                                     {"alg": "SLH-DSA-SHAKE-192s", "distrusted_after": date}]);
        }
    };
    // Une seule famille tombe : le sceau tient.
    let une = liste(|p| p["algorithms"] = json!([{"alg": "Ed25519", "distrusted_after": "2028-01-01T00:00:00Z"}]));
    assert_eq!(juger(&d.date_avant, &une, PRESENT).etat, Etat::Conforme);
    assert!(juger(&d.nu, &une, PRESENT).avertissements.iter().any(|a| a.contains("faire dater")));
    // Les deux tombent en 2030 : ce que le premier registre a signé ne vaut plus...
    rejete(&d.date_avant, &liste(chute("2030-01-01T00:00:00Z")), "algorithmes périmés");
    // ... et le second jeton, de même algorithme, tombe avec lui. Il protège en
    // revanche le premier contre la révocation du registre A.
    rejete(&d.renouvele, &liste(chute("2030-01-01T00:00:00Z")), "jeton 2 : algorithmes périmés");
    let a_revoque = liste(|p| p["logs"][0]["revoked_at"] = json!("2029-06-01T00:00:00Z"));
    rejete(&d.date_avant, &a_revoque, "registre révoqué");
    let v = juger(&d.renouvele, &a_revoque, PRESENT);
    assert_eq!((v.etat, v.renouvellements), (Etat::Conforme, 1), "{:?}", v.motifs);
}

#[test]
fn retirer_le_premier_jeton_casse_le_second() {
    let mut b = decor().renouvele.clone();
    b["ices_envelope"]["timestamps"].as_array_mut().unwrap().remove(0);
    rejete(&b, &liste(|_| ()), "preuve du registre invalide");
}

#[test]
fn liste_perimee_demande_une_mise_a_jour() {
    let v = juger(&decor().date_avant, &liste(|_| ()), "2031-02-01T00:00:00Z");
    assert_eq!(v.etat, Etat::AMettreAJour);
    assert_eq!(v.to_json()["valid"], json!(false));
}

#[test]
fn liste_modifiee_ou_signee_par_un_autre_refusee() {
    let d = decor();
    let p = json!({"serial": 1, "valid_until": "2031-01-01T00:00:00Z", "keys": [], "logs": [], "algorithms": []});
    let mut l = signer_liste(&p, &d.racine).unwrap();
    assert!(Confiance::lire(&l, &d.autre.publiques()).is_err());
    l["protected"]["serial"] = json!(2);
    assert!(Confiance::lire(&l, &d.racine.publiques()).is_err());
}

#[test]
fn date_future_refusee() {
    let b = sceller(&bundle(), &decor().ing, "2030-07-01T00:00:00Z").unwrap();
    rejete(&b, &liste(|_| ()), "postérieure");
}

#[test]
fn preuves_d_inclusion_de_toutes_les_tailles() {
    let e: Vec<Empreinte> = (0..70u8).map(|i| [i; 32]).collect();
    for n in 1..=e.len() {
        let r = racine(&e[..n]);
        for i in 0..n {
            let c = chemin(i, &e[..n]);
            assert!(inclusion(&e[i], i as u64, n as u64, &c, &r));
            assert!(!inclusion(&[255; 32], i as u64, n as u64, &c, &r));
            assert!(!inclusion(&e[i], n as u64, n as u64, &c, &r));
            if n > 1 {
                assert!(!inclusion(&e[i], ((i + 1) % n) as u64, n as u64, &c, &r));
                assert!(!inclusion(&e[i], i as u64, n as u64, &c[1..], &r));
            }
        }
    }
}
