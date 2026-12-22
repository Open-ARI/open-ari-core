// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ncdents, LLC.
//! Published conformance vectors in `tests/vectors/reference-image/`.
//!
//! `committed_vectors_match_expected` runs in CI. To regenerate the files
//! (signatures are randomized, so every file changes):
//!
//! ```sh
//! OPENARI_WRITE_VECTORS=1 cargo test -p openari-core --test ari_vectors -- --ignored
//! ```

mod common;

use common::*;
use openari_core::{Decision, Verifier};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf};

fn vector_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/reference-image")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Evaluation time used for every vector: one day after development.
const EVALUATION_TIME: u64 = DEVELOPED + 86_400;

fn cases() -> Vec<(&'static str, &'static str, Options)> {
    let heic = || Options {
        container: Container::Heic,
        ..Options::default()
    };
    vec![
        ("valid.jpg", "A valid JPEG export", Options::default()),
        ("valid.heic", "A valid HEIC", heic()),
        (
            "valid-split-extents.heic",
            "A valid HEIC whose reference item has three iloc extents",
            Options {
                heic_extents: 3,
                ..heic()
            },
        ),
        (
            "tampered-reference.jpg",
            "One byte of the reference JPEG's pixel data changed",
            Options {
                corrupt_reference: Some(usize::MAX),
                ..Options::default()
            },
        ),
        (
            "tampered-reference.heic",
            "One byte of the reference JPEG's pixel data changed",
            Options {
                corrupt_reference: Some(usize::MAX),
                ..heic()
            },
        ),
        (
            "stripped.jpg",
            "MakerNote flag 8 but no reference image, as after a sharing app removes it",
            Options {
                omit_reference: true,
                ..Options::default()
            },
        ),
        (
            "stripped.heic",
            "MakerNote flag 8 but no provenance item",
            Options {
                omit_reference: true,
                ..heic()
            },
        ),
        (
            "unsupported-version.jpg",
            "Header box declares format version 1.4",
            Options {
                spec_version: (1, 4),
                ..Options::default()
            },
        ),
        (
            "duplicate-signature-box.jpg",
            "Two signature boxes in the reference JPEG",
            Options {
                duplicate_signature_box: true,
                ..Options::default()
            },
        ),
        (
            "expired-signer.jpg",
            "Signer certificate expired before the development time",
            Options {
                signer_not_after: DEVELOPED - 1,
                ..Options::default()
            },
        ),
    ]
}

#[test]
#[ignore = "regenerates committed files; run with OPENARI_WRITE_VECTORS=1"]
fn write_vectors() {
    assert!(
        std::env::var_os("OPENARI_WRITE_VECTORS").is_some(),
        "set OPENARI_WRITE_VECTORS=1 to overwrite the committed vectors"
    );
    let dir = vector_dir();
    fs::create_dir_all(&dir).unwrap();
    let mut root = None;
    let mut entries = Vec::new();
    for (file, description, mut opts) in cases() {
        if opts.corrupt_reference == Some(usize::MAX) {
            let len = build(&Options {
                container: opts.container,
                ..Options::default()
            })
            .reference
            .len();
            opts.corrupt_reference = Some(len - 100);
        }
        let built = build(&opts);
        let shared = root.get_or_insert_with(|| built.root.clone());
        assert_eq!(*shared, built.root, "every vector must share one test root");
        let v = Verifier::default()
            .with_trust_anchors(vec![built.root.clone()])
            .unwrap()
            .with_evaluation_time(EVALUATION_TIME);
        let report = v.verify(&built.outer).unwrap();
        fs::write(dir.join(file), &built.outer).unwrap();
        entries.push(json!({
            "file": file,
            "description": description,
            "sha256": hex(&Sha256::digest(&built.outer)),
            "decision": report.decision,
            "reason": report.reason,
            "combined_hash": report.evidence.as_ref().map(|e| e.combined_hash.clone()),
        }));
    }
    let manifest = json!({
        "schema_version": 1,
        "description": "Synthetic Apple Reference Image conformance vectors in the observed format 1.3 layout. Signed with the IETF draft-ietf-lamps-pq-composite-sigs-13 test key under a test certificate chain. Not Apple data; they verify only with the listed trust anchor.",
        "trust_anchor": "test-root.der",
        "evaluation_time_unix": EVALUATION_TIME,
        "policy_id": "openari.offline/1",
        "cases": entries,
    });
    fs::write(dir.join("test-root.der"), root.unwrap()).unwrap();
    fs::write(
        dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap() + "\n",
    )
    .unwrap();
}

#[test]
fn committed_vectors_match_expected() {
    let dir = vector_dir();
    let manifest: Value =
        serde_json::from_str(&fs::read_to_string(dir.join("manifest.json")).unwrap()).unwrap();
    let cases = manifest["cases"].as_array().unwrap();
    assert_eq!(cases.len(), self::cases().len());
    let mut verified = 0;
    for case in cases {
        let file = case["file"].as_str().unwrap();
        let bytes = fs::read(dir.join(file)).unwrap();
        assert_eq!(
            hex(&Sha256::digest(&bytes)),
            case["sha256"],
            "{file} changed"
        );
        let root = fs::read(dir.join(manifest["trust_anchor"].as_str().unwrap())).unwrap();
        let report = Verifier::default()
            .with_trust_anchors(vec![root])
            .unwrap()
            .with_evaluation_time(manifest["evaluation_time_unix"].as_u64().unwrap())
            .verify(&bytes)
            .unwrap();
        assert_eq!(json!(report.decision), case["decision"], "{file}");
        assert_eq!(json!(report.reason), case["reason"], "{file}");
        assert_eq!(
            json!(report.evidence.map(|e| e.combined_hash)),
            case["combined_hash"],
            "{file}"
        );
        if report.decision == Decision::Verified {
            verified += 1;
        }
        // Without the test root, nothing verifies.
        let builtin = Verifier::default().verify(&bytes).unwrap();
        assert_ne!(
            builtin.decision,
            Decision::Verified,
            "{file} verified against the Apple root"
        );
    }
    assert_eq!(verified, 3);
}
