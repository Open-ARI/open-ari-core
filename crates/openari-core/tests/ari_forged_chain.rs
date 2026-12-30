// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ncdents, LLC.
//! Forged certificate chains that copy the name of the real Apple root but
//! are signed with a different key. The root must come only from the
//! configured trust anchors, never from the file.

mod common;

use common::*;
use der::Decode;
use openari_core::{APPLE_PROVE_ROOT_DER, Decision, Reason, VerificationReport, Verifier};
use std::str::FromStr;
use x509_cert::{Certificate, name::Name};

const NOT_AFTER: u64 = 2_000_000_000;

fn apple_root_name() -> Name {
    Certificate::from_der(APPLE_PROVE_ROOT_DER)
        .unwrap()
        .tbs_certificate
        .subject
}

fn name(cn: &str) -> Name {
    Name::from_str(&format!("CN={cn},O=OpenARI")).unwrap()
}

/// A certificate signed by the test key, not by the issuer it names.
fn forged(subject: &Name, issuer: &Name, ca: bool) -> Vec<u8> {
    cert_named(&key(), subject.clone(), issuer.clone(), ca, NOT_AFTER)
}

/// Verifies against the built-in Apple root, as a user would.
fn verify(certificates: Vec<Vec<u8>>) -> VerificationReport {
    let built = build(&Options {
        embedded_certificates: Some(certificates),
        ..Options::default()
    });
    Verifier::default()
        .with_evaluation_time(DEVELOPED + 86_400)
        .verify(&built.outer)
        .unwrap()
}

#[test]
fn issuing_ca_that_only_names_the_root_is_rejected() {
    let (root, ca, signer) = (apple_root_name(), name("CA"), name("Signer"));
    let report = verify(vec![forged(&signer, &ca, false), forged(&ca, &root, true)]);
    assert_eq!(report.decision, Decision::Rejected, "{report:?}");
    assert_eq!(report.reason, Reason::CertificateChainInvalid);
}

#[test]
fn embedded_impostor_root_is_rejected() {
    let (root, signer) = (apple_root_name(), name("Signer"));
    let report = verify(vec![
        forged(&signer, &root, false),
        forged(&root, &root, true),
    ]);
    assert_eq!(report.decision, Decision::Rejected, "{report:?}");
    assert_eq!(report.reason, Reason::CertificateChainInvalid);
}

#[test]
fn certificates_that_sign_each_other_never_verify() {
    let (root, ca, signer) = (apple_root_name(), name("CA"), name("Signer"));
    let cycle = verify(vec![
        forged(&signer, &ca, false),
        forged(&ca, &root, true),
        forged(&root, &ca, true),
    ]);
    assert_eq!(cycle.decision, Decision::Rejected, "{cycle:?}");

    // The same cycle in the two certificates the profile allows.
    let short = verify(vec![
        forged(&signer, &root, false),
        forged(&root, &signer, true),
    ]);
    assert_ne!(short.decision, Decision::Verified, "{short:?}");
}
