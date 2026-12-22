// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ncdents, LLC.
//! Checks against real iPhone Reference Images. They are not committed: set
//! OPENARI_REAL_SAMPLES to a directory containing them. Expected values come
//! from an independent implementation (pps-lab/reference-image 0.2.0) and
//! must match exactly. See tests/fixtures/README.md.

use openari_core::{CheckStatus, Decision, Reason, Verifier};
use std::{env, fs, path::PathBuf};

struct Expected {
    file: &'static str,
    sha256: &'static str,
    combined_hash: &'static str,
    excluded: (usize, usize),
}

const SAMPLES: &[Expected] = &[Expected {
    // iPhone 18 Pro, iOS 27.0.1, JPEG export. Published by PPS Lab as the
    // example in "Verifying Apple Reference Images" (2026-11-02).
    file: "IMG_0104.jpeg",
    sha256: "284b52b1f33243d3020527c50487f33bd8b428fbc7455708eb4df3ecca945005",
    combined_hash: "62b7aabdd9651e0bf8a7d0ea08bcefd299b2b053f1233e3dd0e136dda7943d91\
d96bff231f04767983e2530356d05c785622a41a52e7797b8335d364ff41c757",
    excluded: (1809, 6840),
}];

fn sample_dir() -> Option<PathBuf> {
    env::var_os("OPENARI_REAL_SAMPLES").map(PathBuf::from)
}

#[test]
fn real_reference_images_verify() {
    let Some(dir) = sample_dir() else {
        eprintln!("OPENARI_REAL_SAMPLES not set; skipping real-file checks");
        return;
    };
    for expected in SAMPLES {
        let path = dir.join(expected.file);
        let Ok(bytes) = fs::read(&path) else {
            eprintln!("{} not present; skipping", path.display());
            continue;
        };
        use sha2::Digest;
        let digest: String = sha2::Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            digest, expected.sha256,
            "{} is not the expected file",
            expected.file
        );

        let report = Verifier::default()
            .with_evaluation_time(1_798_000_000)
            .verify(&bytes)
            .unwrap();
        assert_eq!(report.decision, Decision::Verified, "{report:?}");
        assert_eq!(report.reason, Reason::Verified);
        assert_eq!(report.revocation, CheckStatus::Unavailable);
        let evidence = report.evidence.unwrap();
        assert_eq!(evidence.combined_hash, expected.combined_hash);
        assert_eq!(evidence.signed_ranges.excluded, expected.excluded);
        assert!(
            evidence
                .root
                .unwrap()
                .subject
                .contains("Apple Prove ML-DSA RSA Root CA G1")
        );

        // The signature covers the reference JPEG, so changing one of its
        // bytes must be rejected.
        let reference = Verifier::default().reference_jpeg(&bytes).unwrap().unwrap();
        let at = bytes
            .windows(64)
            .position(|w| w == &reference[reference.len() / 2..reference.len() / 2 + 64])
            .unwrap();
        let mut tampered = bytes.clone();
        tampered[at] ^= 1;
        let report = Verifier::default().verify(&tampered).unwrap();
        assert_eq!(report.decision, Decision::Rejected);
        assert_eq!(report.reason, Reason::SignatureInvalid);
    }
}
