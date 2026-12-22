// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ncdents, LLC.
//! End-to-end tests on synthetic JPEG Reference Images. Not Apple data. The
//! real-file check is in `ari_real.rs`; HEIC tests are in `ari_heic.rs`.

mod common;

use common::*;
use openari_core::{CheckStatus, Decision, Reason, Verifier};

#[test]
fn synthetic_reference_image_verifies() {
    let built = build(&Options::default());
    let report = verifier(&built.root).verify(&built.outer).unwrap();
    assert_eq!(report.decision, Decision::Verified, "{report:?}");
    assert_eq!(report.reason, Reason::Verified);
    assert_eq!(report.signature, CheckStatus::Pass);
    assert_eq!(report.trust, CheckStatus::Pass);
    assert_eq!(report.revocation, CheckStatus::Unavailable);
    assert_eq!(
        report.inspection.ari_version.as_ref().unwrap().identifier,
        "1.3"
    );
    let interval = report.capture_interval.unwrap();
    assert_eq!(
        (interval.lower_unix_seconds, interval.upper_unix_seconds),
        (1_793_712_218, 1_793_713_136)
    );
    let evidence = report.evidence.unwrap();
    assert_eq!(evidence.signed_object, "embedded_reference_jpeg");
    assert!(evidence.root.unwrap().subject.contains("OpenARI Test Root"));
    assert!(!report.limitations.is_empty());

    let reference = Verifier::default()
        .reference_jpeg(&built.outer)
        .unwrap()
        .unwrap();
    assert!(reference.starts_with(&[0xff, 0xd8]));
}

#[test]
fn strict_policy_and_unknown_anchor_do_not_verify() {
    let built = build(&Options::default());
    let strict = verifier(&built.root).strict().verify(&built.outer).unwrap();
    assert_eq!(strict.decision, Decision::Indeterminate);
    assert_eq!(strict.reason, Reason::RevocationUnavailable);
    assert_eq!(strict.signature, CheckStatus::Pass);

    let apple_root_only = Verifier::default().verify(&built.outer).unwrap();
    assert_eq!(apple_root_only.decision, Decision::Indeterminate);
    assert_eq!(apple_root_only.reason, Reason::UnknownTrustAnchor);
}

#[test]
fn changes_to_signed_bytes_are_rejected() {
    let reference_len = Verifier::default()
        .reference_jpeg(&build(&Options::default()).outer)
        .unwrap()
        .unwrap()
        .len();
    // A preamble byte, a byte inside the signed part of the signature segment
    // (the development-time trailer), and a pixel byte near the end.
    let built = build(&Options::default());
    let reference = Verifier::default()
        .reference_jpeg(&built.outer)
        .unwrap()
        .unwrap();
    let trailer = reference
        .windows(4)
        .position(|w| w == u32::try_from(DEVELOPED).unwrap().to_be_bytes())
        .unwrap();
    for at in [10, trailer, reference_len - 100] {
        let built = build(&Options {
            corrupt_reference: Some(at),
            ..Options::default()
        });
        let report = verifier(&built.root).verify(&built.outer).unwrap();
        assert_eq!(report.decision, Decision::Rejected, "byte {at}: {report:?}");
    }
}

#[test]
fn unsupported_and_ambiguous_evidence() {
    let built = build(&Options {
        spec_version: (1, 4),
        ..Options::default()
    });
    let report = verifier(&built.root).verify(&built.outer).unwrap();
    assert_eq!(report.decision, Decision::Indeterminate);
    assert_eq!(report.reason, Reason::UnsupportedEvidence);

    let built = build(&Options {
        duplicate_signature_box: true,
        ..Options::default()
    });
    let report = verifier(&built.root).verify(&built.outer).unwrap();
    assert_eq!(report.decision, Decision::Rejected);
    assert_eq!(report.reason, Reason::MalformedEvidence);
}

#[test]
fn expired_signer_and_future_development_time() {
    let built = build(&Options {
        signer_not_after: DEVELOPED - 1,
        ..Options::default()
    });
    let report = verifier(&built.root).verify(&built.outer).unwrap();
    assert_eq!(report.decision, Decision::Rejected);
    assert_eq!(report.reason, Reason::CertificateNotValidAtDevelopment);

    let built = build(&Options::default());
    let report = Verifier::default()
        .with_trust_anchors(vec![built.root.clone()])
        .unwrap()
        .with_evaluation_time(DEVELOPED - 3600)
        .verify(&built.outer)
        .unwrap();
    assert_eq!(report.decision, Decision::Indeterminate);
    assert_eq!(report.reason, Reason::DevelopmentTimeInFuture);
}

#[test]
fn missing_chunks_and_truncation_never_verify() {
    let built = build(&Options::default());
    let v = verifier(&built.root);
    // Remove the second APP3 chunk.
    let id_at: Vec<usize> = built
        .outer
        .windows(CHUNK_ID.len())
        .enumerate()
        .filter(|(_, w)| *w == CHUNK_ID)
        .map(|(i, _)| i - 4)
        .collect();
    let mut missing = built.outer[..id_at[1]].to_vec();
    missing.extend_from_slice(&built.outer[id_at[2]..]);
    let report = v.verify(&missing).unwrap();
    assert_eq!(report.decision, Decision::Rejected);
    assert_eq!(report.reason, Reason::MalformedEvidence);

    for length in (0..built.outer.len()).step_by(97) {
        let report = v.verify(&built.outer[..length]).unwrap();
        assert_ne!(report.decision, Decision::Verified, "length {length}");
    }
}

#[test]
fn ordinary_jpeg_has_no_reference_image() {
    let jpeg = [
        0xff, 0xd8, 0xff, 0xe0, 0x00, 0x04, 0x00, 0x00, 0xff, 0xda, 0x00, 0x02, 0x00, 0xff, 0xd9,
    ];
    let report = Verifier::default().verify(&jpeg).unwrap();
    assert_eq!(report.decision, Decision::Indeterminate);
    assert_eq!(report.reason, Reason::NoReferenceImage);
}
