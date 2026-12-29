// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Serge TABE DJATO
//! `ices-core` : vérificateur hors ligne de sceaux ICES.
//!
//! Aucune dépendance réseau, aucun secret partagé : le vérificateur recalcule
//! le condensat SHA3-256 sur la forme canonique (arrondi par champ puis JCS),
//! vérifie les signatures et contrôle les clés contre une liste de confiance
//! fournie à l'exécution.
//!
//! Deux formats sont lus : 0.2 (module `sceau`), où tout le document est signé
//! par deux familles d'algorithmes et daté par un registre, et 0.1 (module
//! `verify`), conservé pour les sceaux existants, dont la date et le projet ne
//! sont pas protégés.

pub mod canon;
pub mod confiance;
pub mod error;
pub mod keys;
pub mod registre;
pub mod sceau;
pub mod sig;
pub mod verify;

pub use error::{Malformed, Result};
pub use keys::Ancrage;
pub use verify::{blocs_canoniques, compute_digest, verify_bundle, Verdict};
