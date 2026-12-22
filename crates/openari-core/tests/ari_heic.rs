// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ncdents, LLC.
//! HEIC carrier and stripped-data diagnosis on synthetic files. Not Apple
//! data: no real Apple HEIC has been available to OpenARI yet.

mod common;

use common::*;
use openari_core::{CarrierKind, CheckStatus, Decision, HEIC_LIMITATION, Reason, Verifier};

fn heic(opts: Options) -> Built {
    build(&Options {
        container: Container::Heic,
        ..opts
    })
}

#[test]
fn synthetic_heic_verifies_and_is_labeled_unconfirmed() {
    let built = heic(Options::default());
    let report = verifier(&built.root).verify(&built.outer).unwrap();
    assert_eq!(report.decision, Decision::Verified, "{report:?}");
    assert_eq!(report.signature, CheckStatus::Pass);
    assert_eq!(report.revocation, CheckStatus::Unavailable);
    let profile = report.profile.unwrap();
    assert_eq!(profile.id, "apple-ari/heic-item/spec-1.3");
    assert!(!profile.confirmed_on_real_files);
    assert!(report.limitations.contains(&HEIC_LIMITATION));
    assert_eq!(report.inspection.apple_reference_flag, Some(8));
    let evidence = report.evidence.unwrap();
    assert_eq!(evidence.carrier, CarrierKind::HeicItem);
    assert_eq!(evidence.describes_primary_item, Some(true));

    // The same reference JPEG verifies identically inside a JPEG export.
    assert_eq!(
        Verifier::default()
            .reference_jpeg(&built.outer)
            .unwrap()
            .unwrap(),
        built.reference
    );
}

#[test]
fn split_extents_and_unlinked_items() {
    let built = heic(Options {
        heic_extents: 5,
        ..Options::default()
    });
    let report = verifier(&built.root).verify(&built.outer).unwrap();
    assert_eq!(report.decision, Decision::Verified, "{report:?}");
    assert_eq!(report.evidence.unwrap().chunk_count, 5);

    let built = heic(Options {
        heic_link_primary: false,
        ..Options::default()
    });
    let report = verifier(&built.root).verify(&built.outer).unwrap();
    assert_eq!(report.decision, Decision::Verified);
    assert_eq!(report.evidence.unwrap().describes_primary_item, Some(false));
    assert!(report.limitations.iter().any(|l| l.contains("not linked")));
}

#[test]
fn heic_tampering_and_ambiguity() {
    let len = heic(Options::default()).reference.len();
    for at in [10, len - 100] {
        let built = heic(Options {
            corrupt_reference: Some(at),
            ..Options::default()
        });
        let report = verifier(&built.root).verify(&built.outer).unwrap();
        assert_eq!(report.decision, Decision::Rejected, "byte {at}");
        assert_eq!(report.reason, Reason::SignatureInvalid);
    }

    let built = heic(Options {
        heic_duplicate_item: true,
        ..Options::default()
    });
    let report = verifier(&built.root).verify(&built.outer).unwrap();
    assert_eq!(report.decision, Decision::Rejected);
    assert_eq!(report.reason, Reason::MalformedEvidence);

    let built = heic(Options {
        heic_construction_method: 1,
        ..Options::default()
    });
    let report = verifier(&built.root).verify(&built.outer).unwrap();
    assert_eq!(report.decision, Decision::Indeterminate);
    assert_eq!(report.reason, Reason::UnsupportedEvidence);
}

#[test]
fn heic_truncation_never_verifies() {
    let built = heic(Options::default());
    let v = verifier(&built.root);
    for length in (0..built.outer.len()).step_by(89) {
        let report = v.verify(&built.outer[..length]).unwrap();
        assert_ne!(report.decision, Decision::Verified, "length {length}");
    }
}

#[test]
fn stripped_reference_images_are_diagnosed() {
    for container in [Container::Jpeg, Container::Heic] {
        let stripped = build(&Options {
            container,
            omit_reference: true,
            ..Options::default()
        });
        let report = Verifier::default().verify(&stripped.outer).unwrap();
        assert_eq!(report.decision, Decision::Indeterminate, "{container:?}");
        assert_eq!(
            report.reason,
            Reason::ReferenceImageMissing,
            "{container:?}"
        );
        assert_eq!(report.inspection.apple_reference_flag, Some(8));

        let never = build(&Options {
            container,
            omit_reference: true,
            reference_flag: None,
            ..Options::default()
        });
        let report = Verifier::default().verify(&never.outer).unwrap();
        assert_eq!(report.reason, Reason::NoReferenceImage, "{container:?}");
        assert_eq!(report.inspection.apple_reference_flag, None);
    }
}
