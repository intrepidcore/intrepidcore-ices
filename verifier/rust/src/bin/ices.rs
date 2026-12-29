// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Serge TABE DJATO
//! `ices verify` : vérifie hors ligne un MissionBundle ICES.
//!
//! Codes de sortie : 0 conforme, 1 rejeté, 2 non vérifiable (fichier malformé,
//! option manquante, erreur de lecture), 3 liste de confiance périmée.

use ices_core::confiance::{lire_date, lire_racine, signer_liste, Confiance};
use ices_core::registre::Registre;
use ices_core::sceau::{empreinte_a_dater, sceller, verifier, Etat, Verdict2};
use ices_core::sig::{ClePublique, ClesPrivees};
use ices_core::verify::LIMITES_0_1;
use ices_core::{blocs_canoniques, verify_bundle, Ancrage, Malformed, Verdict};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const AIDE: &str = "\
Usage : ices [verify] <bundle.json> --trust <liste.json> --root <racine.json> [--at <date>] [--json]
            vérifie un sceau 0.2 (format reconnu automatiquement)
        ices [verify] <bundle.json> --trusted-keys <cles.json> [--json]
        ices [verify] <bundle.json> --integrity-only [--json]
            vérifie un sceau 0.1
        ices canon <bundle.json>      affiche la forme canonique de chaque bloc signé (0.1, audit)
        ices keygen <titulaire> <key_id> <privee.key> <publique.json>
        ices seal <bundle.json> <privee.key> <sortie.json> [--at <date>]
        ices stamp <registre.json> <log_id> <privee.key> [--at <date>] <sceau.json>...
            date un lot de sceaux dans un registre ; relancée plus tard, renouvelle leur protection
        ices trust-sign <projet.json> <racine.key> <liste.json>

  --trust <f>          liste de confiance 0.2, signée par la racine
  --root <f>           clés publiques de la racine, remises avec l'outil
  --at <date>          instant de référence (RFC 3339), par défaut l'horloge de la machine
  --trusted-keys <f>   liste JSON des clés de confiance 0.1 (key_id, pubkey, valid_from, revoked_at)
  --integrity-only     0.1 : intégrité et signature, sans ancrage de confiance
  --json               sortie JSON
  --version            affiche la version

Sans liste de confiance, la vérification est refusée (refus par défaut).
Codes de sortie : 0 conforme, 1 rejeté, 2 non vérifiable, 3 liste de confiance périmée.";

struct Options {
    bundle: PathBuf,
    trusted_keys: Option<PathBuf>,
    integrity_only: bool,
    json: bool,
    canon: bool,
    trust: Option<PathBuf>,
    root: Option<PathBuf>,
    at: Option<String>,
}

enum Commande {
    Verifier(Options),
    Aide,
    Version,
}

fn lire_arguments(args: &[String]) -> Result<Commande, Malformed> {
    let mut bundle = None;
    let mut trusted_keys = None;
    let mut integrity_only = false;
    let mut json = false;
    let mut canon = false;
    let (mut trust, mut root, mut at) = (None, None, None);
    let mut it = args.iter().peekable();
    match it.peek().map(|s| s.as_str()) {
        Some("verify") => {
            it.next();
        }
        Some("canon") => {
            it.next();
            canon = true;
        }
        _ => {}
    }
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => return Ok(Commande::Aide),
            "--version" | "-V" => return Ok(Commande::Version),
            "--integrity-only" => integrity_only = true,
            "--json" => json = true,
            "--trusted-keys" => {
                let v = it
                    .next()
                    .ok_or_else(|| Malformed::new("--trusted-keys attend un chemin"))?;
                trusted_keys = Some(PathBuf::from(v));
            }
            option @ ("--trust" | "--root" | "--at") => {
                let v = it.next().ok_or_else(|| Malformed::new(format!("{option} attend une valeur")))?;
                match option {
                    "--trust" => trust = Some(PathBuf::from(v)),
                    "--root" => root = Some(PathBuf::from(v)),
                    _ => at = Some(v.clone()),
                }
            }
            autre if autre.starts_with("--trusted-keys=") => {
                trusted_keys = Some(PathBuf::from(&autre["--trusted-keys=".len()..]));
            }
            autre if autre.starts_with('-') => {
                return Err(Malformed::new(format!("option inconnue : {autre}")))
            }
            chemin => {
                if bundle.replace(PathBuf::from(chemin)).is_some() {
                    return Err(Malformed::new("un seul fichier de bundle est attendu"));
                }
            }
        }
    }
    let bundle = bundle.ok_or_else(|| Malformed::new("chemin du MissionBundle absent"))?;
    Ok(Commande::Verifier(Options { bundle, trusted_keys, integrity_only, json, canon, trust, root, at }))
}

fn lire_json(chemin: &Path) -> Result<Value, Malformed> {
    let brut = std::fs::read(chemin)
        .map_err(|e| Malformed::new(format!("lecture de {} impossible : {e}", chemin.display())))?;
    let brut = brut.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&brut);
    serde_json::from_slice(brut)
        .map_err(|e| Malformed::new(format!("JSON invalide dans {} : {e}", chemin.display())))
}

fn ligne(libelle: &str, valeur: &str) -> String {
    let points = 38usize.saturating_sub(libelle.chars().count()).max(2);
    format!("{libelle} {} {valeur}", ".".repeat(points))
}

fn libelle_ancrage(a: Ancrage) -> &'static str {
    match a {
        Ancrage::Enrolee => "clé enrôlée",
        Ancrage::NonEnrolee => "CLÉ NON ENRÔLÉE",
        Ancrage::Revoquee => "CLÉ RÉVOQUÉE ou pas encore valide",
        Ancrage::NonVerifie => "non vérifié (--integrity-only)",
    }
}

fn afficher(v: &Verdict) {
    let signataire = v.signer.clone().unwrap_or_else(|| "null".into());
    let signed_at = v.signed_at.clone().unwrap_or_else(|| "null".into());
    let domaine = v.domain.clone().unwrap_or_else(|| "null".into());
    println!("{}", ligne("Sceau ICES", if v.valid { "CONFORME" } else { "REJETÉ" }));
    println!("{}", ligne("Condensat SHA3-256", &v.recomputed_digest));
    println!(
        "{}",
        ligne(
            "Intégrité (recalcul)",
            if v.integrity { "OK" } else { "ÉCHEC : le contenu a changé après la signature" }
        )
    );
    println!("{}", ligne("Signature Ed25519", if v.signature { "VALIDE" } else { "INVALIDE" }));
    println!("{}", ligne("Signataire", &format!("{signataire} ({})", libelle_ancrage(v.anchoring))));
    println!("{}", ligne("Identifiant de clé", &v.signer_did));
    println!(
        "{}",
        ligne("Horodatage", &format!("{signed_at} (date déclarée, NON PROTÉGÉE par le format 0.1)"))
    );
    println!("{}", ligne("Manifeste de Projet", "non vérifié (Phase 3 de la feuille de route)"));
    println!("{}", ligne("Domaine, moteur", &format!("{domaine}, {}", v.engine_version)));
    if !v.gates_failed.is_empty() {
        let ids: Vec<String> = v
            .gates_failed
            .iter()
            .map(|g| g.as_str().map(str::to_owned).unwrap_or_else(|| "null".into()))
            .collect();
        println!("{}", ligne("Contrôles en échec", &ids.join(", ")));
    }
    if !v.reasons.is_empty() {
        println!("{}", ligne("Motifs du rejet", &v.reasons.join(" ; ")));
    }
    for l in LIMITES_0_1 {
        println!("{}", ligne("Attention", l));
    }
}

fn afficher2(v: &Verdict2) {
    let titre = match v.etat {
        Etat::Conforme => "CONFORME",
        Etat::Rejete => "REJETÉ",
        Etat::AMettreAJour => "À CONFIRMER : outil à mettre à jour",
    };
    let ou = |o: &Option<String>| o.clone().unwrap_or_else(|| "inconnu".into());
    println!("{}", ligne("Sceau ICES 0.2", titre));
    println!("{}", ligne("Projet", &ou(&v.projet)));
    println!("{}", ligne("Signataire", &ou(&v.titulaire)));
    println!("{}", ligne("Condensat SHA3-256", &v.condensat));
    println!("{}", ligne("Date déclarée et signée", &v.date_declaree));
    println!(
        "{}",
        ligne("Existait au plus tard le", v.date_prouvee.as_deref().unwrap_or("non prouvé"))
    );
    println!("{}", ligne("Renouvellements", &v.renouvellements.to_string()));
    println!(
        "{}",
        ligne("Liste de confiance", &format!("n° {}, valable jusqu'au {}", v.liste_numero, v.liste_limite))
    );
    println!("{}", ligne("Manifeste de Projet", "non vérifié (Phase 3 de la feuille de route)"));
    if !v.controles_en_echec.is_empty() {
        println!("{}", ligne("Contrôles en échec", &v.controles_en_echec.join(", ")));
    }
    for m in &v.motifs {
        println!("{}", ligne("Motif", m));
    }
    for a in &v.avertissements {
        println!("{}", ligne("Attention", a));
    }
}

fn ecrire_json(chemin: &Path, v: &Value) -> Result<(), Malformed> {
    let t = serde_json::to_string_pretty(v).expect("sérialisation JSON") + "\n";
    std::fs::write(chemin, t)
        .map_err(|e| Malformed::new(format!("écriture de {} impossible : {e}", chemin.display())))
}

fn maintenant() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Retire `--at <date>` des arguments et rend l'instant choisi.
fn extraire_date(args: &mut Vec<String>) -> Result<String, Malformed> {
    let Some(i) = args.iter().position(|a| a == "--at") else { return Ok(maintenant()) };
    if i + 1 >= args.len() {
        return Err(Malformed::new("--at attend une date"));
    }
    let d = args.remove(i + 1);
    args.remove(i);
    lire_date(&d)?;
    Ok(d)
}

/// Commandes de production d'un sceau. Rend `false` si ce n'en est pas une.
fn produire(args: &[String]) -> Result<bool, Malformed> {
    let Some(cmd) = args.first().map(String::as_str) else { return Ok(false) };
    if !["keygen", "seal", "stamp", "trust-sign"].contains(&cmd) {
        return Ok(false);
    }
    let mut a = args[1..].to_vec();
    if a.iter().any(|x| x == "--help" || x == "-h") {
        println!("{AIDE}");
        return Ok(true);
    }
    let date = extraire_date(&mut a)?;
    let p = |i: usize| Path::new(&a[i]);
    match (cmd, a.len()) {
        ("keygen", 4) => {
            if p(2).exists() {
                return Err(Malformed::new("le fichier de clé privée existe déjà : il n'est pas remplacé"));
            }
            let c = ClesPrivees::generer(&a[0], &a[1])?;
            ecrire_json(p(2), &c.json())?;
            let cles: Vec<Value> = c.publiques().iter().map(ClePublique::json).collect();
            ecrire_json(p(3), &json!({"holder": a[0], "key_id": a[1], "keys": cles}))?;
            println!("Clé privée en clair dans {} : la garder hors ligne, ne jamais la transmettre.", a[2]);
        }
        ("seal", 3) => {
            let c = ClesPrivees::lire(&lire_json(p(1))?)?;
            ecrire_json(p(2), &sceller(&lire_json(p(0))?, &c, &date)?)?;
        }
        ("stamp", n) if n >= 4 => {
            let mut r = if p(0).exists() { Registre::lire(&lire_json(p(0))?)? } else { Registre::nouveau(&a[1]) };
            if r.log_id != a[1] {
                return Err(Malformed::new("ce fichier appartient à un autre registre"));
            }
            let c = ClesPrivees::lire(&lire_json(p(2))?)?;
            let mut sceaux = a[3..].iter().map(|f| lire_json(Path::new(f))).collect::<Result<Vec<_>, _>>()?;
            let lot = sceaux
                .iter()
                .map(|s| {
                    let env = &s["ices_envelope"];
                    empreinte_a_dater(env, env["timestamps"].as_array().map_or(0, Vec::len))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let jetons = r.ajouter(&lot, &date, &c)?;
            ecrire_json(p(0), &r.json())?;
            for ((s, j), f) in sceaux.iter_mut().zip(jetons).zip(&a[3..]) {
                if let Some(t) = s["ices_envelope"]["timestamps"].as_array_mut() {
                    t.push(j);
                }
                ecrire_json(Path::new(f), s)?;
            }
            println!("{} sceau(x) daté(s) au registre {}, {} entrée(s).", lot.len(), a[1], r.empreintes.len());
        }
        ("trust-sign", 3) => {
            let c = ClesPrivees::lire(&lire_json(p(1))?)?;
            ecrire_json(p(2), &signer_liste(&lire_json(p(0))?, &c)?)?;
        }
        _ => return Err(Malformed::new(format!("arguments de « {cmd} » incorrects (--help)"))),
    }
    Ok(true)
}

fn code(valide: bool) -> u8 {
    u8::from(!valide)
}

fn executer(args: &[String]) -> Result<u8, Malformed> {
    if produire(args)? {
        return Ok(0);
    }
    let opts = match lire_arguments(args)? {
        Commande::Aide => {
            println!("{AIDE}");
            return Ok(0);
        }
        Commande::Version => {
            println!("ices {}", env!("CARGO_PKG_VERSION"));
            return Ok(0);
        }
        Commande::Verifier(o) => o,
    };
    if opts.canon {
        let bundle = lire_json(&opts.bundle)?;
        for (nom, forme) in blocs_canoniques(&bundle)? {
            println!("{nom}	{forme}");
        }
        return Ok(0);
    }
    let bundle = lire_json(&opts.bundle)?;
    if bundle["ices_envelope"].get("protected").is_some() {
        let (Some(t), Some(r)) = (&opts.trust, &opts.root) else {
            return Err(Malformed::new(
                "sceau 0.2 : --trust et --root sont nécessaires (refus par défaut)",
            ));
        };
        let confiance = Confiance::lire(&lire_json(t)?, &lire_racine(&lire_json(r)?)?)?;
        let v = verifier(&bundle, &confiance, lire_date(&opts.at.clone().unwrap_or_else(maintenant))?)?;
        if opts.json {
            println!("{}", serde_json::to_string_pretty(&v.to_json()).expect("sérialisation JSON"));
        } else {
            afficher2(&v);
        }
        return Ok(match v.etat {
            Etat::Conforme => 0,
            Etat::Rejete => 1,
            Etat::AMettreAJour => 3,
        });
    }
    if opts.trusted_keys.is_none() && !opts.integrity_only {
        return Err(Malformed::new(
            "aucune liste de clés de confiance (--trusted-keys) : refus par défaut ; \
             --integrity-only limite la vérification à l'intégrité",
        ));
    }
    let cles = match &opts.trusted_keys {
        Some(p) => match lire_json(p)? {
            Value::Array(a) => Some(a),
            _ => return Err(Malformed::new("la liste de clés de confiance doit être un tableau JSON")),
        },
        None => None,
    };
    let verdict = verify_bundle(&bundle, cles.as_deref(), opts.integrity_only)?;
    if opts.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&verdict.to_json()).expect("sérialisation JSON")
        );
    } else {
        afficher(&verdict);
    }
    Ok(code(verdict.valid))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match executer(&args) {
        Ok(c) => ExitCode::from(c),
        Err(e) => {
            eprintln!("ICES : vérification impossible : {e}");
            ExitCode::from(2)
        }
    }
}
