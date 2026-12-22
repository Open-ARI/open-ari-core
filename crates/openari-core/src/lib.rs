// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ncdents, LLC.
//! OpenARI inspection and offline verification of Apple Reference Images.
//!
//! Format version 1.3 is supported in JPEG exports, as observed on iPhone 18
//! Pro and iOS 27, and in HEIC files, whose container layout is described by
//! PPS Lab but not yet confirmed by OpenARI on a real file. Apple has not published a format
//! specification; see `docs/format-status.md` for the evidence behind this
//! profile. Revocation cannot be checked offline and is always reported as
//! unavailable. A verified result covers the embedded reference JPEG only,
//! never the outer photo.
#![forbid(unsafe_code)]

pub mod ari;
pub mod structure;

pub use ari::CarrierKind;
use ari::{
    Extraction, SignedRanges,
    chain::{self, CertificateSummary, ChainOutcome},
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fmt;

pub const REPORT_SCHEMA_VERSION: u32 = 2;
pub const DEFAULT_MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;
/// Default policy: signature, image integrity, and trust must pass; revocation
/// is reported as unavailable because no offline source exists.
pub const POLICY_OFFLINE: &str = "openari.offline/1";
/// Like `openari.offline/1` but never verifies without a revocation check.
/// No revocation source exists yet, so it cannot return `verified`.
pub const POLICY_STRICT: &str = "openari.strict/1";

/// The Apple Prove ML-DSA RSA Root CA G1 certificate, SHA-256
/// 8d7224ae1ccb6163201ebcbb9bb43907bd3491ccde20e0c711960ca8af358a5b.
/// Apple has not published it; it was recovered from the iOS 27.1 trust
/// bundle by the Privacy Preserving Systems Lab. See `anchors/README.md`.
pub const APPLE_PROVE_ROOT_DER: &[u8] =
    include_bytes!("../anchors/apple-prove-ml-dsa-rsa-root-ca-g1.der");
pub const APPLE_PROVE_ROOT_SHA256: &str =
    "8d7224ae1ccb6163201ebcbb9bb43907bd3491ccde20e0c711960ca8af358a5b";

/// Limits that apply to every verified result under these policies.
pub const LIMITATIONS: &[&str] = &[
    "The signature covers the embedded reference JPEG, not the outer photo's pixels or metadata.",
    "Revocation was not checked: Apple's revocation data is not available offline.",
    "The signer is Apple's development service key, shared by many photos, not the capturing device.",
    "The format profile is observed from iOS 27 files, not documented by Apple.",
    "Capture interval semantics are observed, not documented by Apple.",
];

/// Added to HEIC results until the HEIC carrier is confirmed on a real file.
pub const HEIC_LIMITATION: &str =
    "HEIC container handling has been tested on synthetic files only, not on a real Apple HEIC.";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ContainerHint {
    Jpeg,
    Tiff,
    Isobmff,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Decision {
    Verified,
    Rejected,
    Indeterminate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CheckStatus {
    Pass,
    Fail,
    NotChecked,
    Unavailable,
}

/// Stable reason codes. Human-readable text in `detail` is not an API.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Reason {
    /// All required checks passed under the policy.
    Verified,
    UnrecognizedContainer,
    /// TIFF/DNG and other containers are not covered by a supported profile.
    ContainerNotSupported,
    /// The outer JPEG could not be walked far enough to look for evidence.
    MalformedContainer,
    /// No Reference Image data. This says nothing about whether the photo is genuine.
    NoReferenceImage,
    /// Apple's MakerNote marks a developed Reference Image, but the signed
    /// data is absent, usually because it was removed on export or sharing.
    ReferenceImageMissing,
    /// Evidence uses a version or layout this engine does not support.
    UnsupportedEvidence,
    /// Evidence is present but malformed or ambiguous.
    MalformedEvidence,
    SignatureInvalid,
    CertificateChainInvalid,
    /// The chain does not lead to a configured trust anchor.
    UnknownTrustAnchor,
    CertificateNotValidAtDevelopment,
    /// The signed development time is later than the supplied evaluation time.
    DevelopmentTimeInFuture,
    /// The strict policy requires a revocation check that is not available.
    RevocationUnavailable,
}

/// The on-wire format version Apple writes. OpenARI does not invent version numbers.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AriVersion {
    pub identifier: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Inspection {
    pub schema_version: u32,
    pub input_bytes: usize,
    pub container_hint: ContainerHint,
    pub ari_version: Option<AriVersion>,
    /// Apple MakerNote tag 0x0063 of the outer photo, if readable: 8 marks a
    /// developed Reference Image. Unsigned; informational only.
    pub apple_reference_flag: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Profile {
    pub id: &'static str,
    /// `observed`: reverse-engineered, not documented by Apple.
    pub status: &'static str,
    /// Whether OpenARI has checked this profile against a real Apple file.
    pub confirmed_on_real_files: bool,
}

/// Capture time bounds signed by Apple. Field meaning is observed: the first two
/// signed timestamps bracket the capture time in tested files.
#[derive(Clone, Debug, Serialize)]
pub struct CaptureInterval {
    pub lower_unix_seconds: u64,
    pub upper_unix_seconds: u64,
    pub basis: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct Evidence {
    /// What the signature covers: always the embedded reference JPEG.
    pub signed_object: &'static str,
    pub reference_jpeg_bytes: usize,
    pub reference_jpeg_sha256: String,
    pub carrier: CarrierKind,
    /// APP3 chunks (JPEG) or item extents (HEIC).
    pub chunk_count: usize,
    /// HEIC only: whether the provenance item is linked to the primary image.
    pub describes_primary_item: Option<bool>,
    pub signed_ranges: SignedRanges,
    pub combined_hash: String,
    pub signed_timestamps_unix: Vec<u64>,
    pub development_time_unix: Option<u32>,
    pub signer: Option<CertificateSummary>,
    pub issuing_ca: Option<CertificateSummary>,
    pub root: Option<CertificateSummary>,
}

#[derive(Clone, Debug, Serialize)]
pub struct VerificationReport {
    pub schema_version: u32,
    pub engine_version: &'static str,
    pub policy_id: &'static str,
    pub inspection: Inspection,
    pub decision: Decision,
    pub reason: Reason,
    pub detail: Option<String>,
    pub profile: Option<Profile>,
    pub structure: CheckStatus,
    pub image_integrity: CheckStatus,
    pub signature: CheckStatus,
    pub trust: CheckStatus,
    pub revocation: CheckStatus,
    pub capture_interval: Option<CaptureInterval>,
    pub evidence: Option<Evidence>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Capabilities {
    pub schema_version: u32,
    pub engine_version: &'static str,
    pub supported_ari_versions: Vec<AriVersion>,
    pub supported_containers: Vec<&'static str>,
    pub policies: Vec<&'static str>,
    pub cryptographic_verification: bool,
    pub revocation_checking: bool,
    pub network_access: bool,
    pub accelerators: Vec<&'static str>,
}

pub fn capabilities() -> Capabilities {
    Capabilities {
        schema_version: REPORT_SCHEMA_VERSION,
        engine_version: env!("CARGO_PKG_VERSION"),
        supported_ari_versions: vec![AriVersion {
            identifier: format!(
                "{}.{}",
                ari::SUPPORTED_SPEC_VERSION.0,
                ari::SUPPORTED_SPEC_VERSION.1
            ),
        }],
        supported_containers: vec!["jpeg", "heic"],
        policies: vec![POLICY_OFFLINE, POLICY_STRICT],
        cryptographic_verification: true,
        revocation_checking: false,
        network_access: false,
        accelerators: Vec::new(),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    InputTooLarge { limit: usize, actual: usize },
    InvalidTrustAnchor(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge { limit, actual } => {
                write!(f, "input has {actual} bytes; limit is {limit}")
            }
            Self::InvalidTrustAnchor(e) => write!(f, "trust anchor rejected: {e}"),
        }
    }
}
impl std::error::Error for Error {}

/// Immutable, reusable verifier. No I/O, clock reads, or mutable global state.
#[derive(Clone, Debug)]
pub struct Verifier {
    max_input_bytes: usize,
    trust_anchors: Option<Vec<Vec<u8>>>,
    evaluation_time_unix: Option<u64>,
    strict: bool,
}

impl Default for Verifier {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_INPUT_BYTES)
    }
}

fn container_hint(input: &[u8]) -> ContainerHint {
    if input.starts_with(&[0xff, 0xd8, 0xff]) {
        ContainerHint::Jpeg
    } else if input.starts_with(b"II\x2a\x00")
        || input.starts_with(b"MM\x00\x2a")
        || input.starts_with(b"II\x2b\x00")
        || input.starts_with(b"MM\x00\x2b")
    {
        ContainerHint::Tiff
    } else if input.len() >= 8 && &input[4..8] == b"ftyp" {
        ContainerHint::Isobmff
    } else {
        ContainerHint::Unknown
    }
}

impl Verifier {
    /// Offline policy, built-in Apple Prove root, no evaluation time.
    pub const fn new(max_input_bytes: usize) -> Self {
        Self {
            max_input_bytes,
            trust_anchors: None,
            evaluation_time_unix: None,
            strict: false,
        }
    }

    /// Replaces the built-in Apple Prove root with these DER certificates.
    pub fn with_trust_anchors(mut self, anchors: Vec<Vec<u8>>) -> Result<Self, Error> {
        if anchors.is_empty() {
            return Err(Error::InvalidTrustAnchor(
                "no trust anchors supplied".into(),
            ));
        }
        for a in &anchors {
            chain::Parsed::new(a).map_err(Error::InvalidTrustAnchor)?;
        }
        self.trust_anchors = Some(anchors);
        Ok(self)
    }

    /// The caller's trusted current time. Without it, a development time in
    /// the future cannot be detected.
    pub const fn with_evaluation_time(mut self, unix_seconds: u64) -> Self {
        self.evaluation_time_unix = Some(unix_seconds);
        self
    }

    /// Use `openari.strict/1`, which requires a revocation check.
    pub const fn strict(mut self) -> Self {
        self.strict = true;
        self
    }

    fn policy_id(&self) -> &'static str {
        if self.strict {
            POLICY_STRICT
        } else {
            POLICY_OFFLINE
        }
    }

    fn check_size(&self, input: &[u8]) -> Result<(), Error> {
        if input.len() > self.max_input_bytes {
            return Err(Error::InputTooLarge {
                limit: self.max_input_bytes,
                actual: input.len(),
            });
        }
        Ok(())
    }

    pub fn inspect(&self, input: &[u8]) -> Result<Inspection, Error> {
        self.check_size(input)?;
        let container_hint = container_hint(input);
        let carries = matches!(container_hint, ContainerHint::Jpeg | ContainerHint::Isobmff);
        let ari_version = match carries.then(|| ari::extract(input)) {
            Some(Extraction::Found(e)) => Some(AriVersion {
                identifier: format!("{}.{}", e.spec_version.0, e.spec_version.1),
            }),
            _ => None,
        };
        Ok(Inspection {
            schema_version: REPORT_SCHEMA_VERSION,
            input_bytes: input.len(),
            container_hint,
            ari_version,
            apple_reference_flag: carries.then(|| ari::outer_reference_flag(input)).flatten(),
        })
    }

    /// Returns the embedded reference JPEG, the object the signature covers,
    /// without verifying it. `Ok(None)` means the file carries none.
    pub fn reference_jpeg(&self, input: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        self.check_size(input)?;
        if !matches!(
            container_hint(input),
            ContainerHint::Jpeg | ContainerHint::Isobmff
        ) {
            return Ok(None);
        }
        Ok(ari::extract_reference_jpeg(input).unwrap_or(None))
    }

    /// `Ok(report)` means evaluation completed. Read `decision`: only
    /// `verified` means every check the policy requires passed.
    pub fn verify(&self, input: &[u8]) -> Result<VerificationReport, Error> {
        self.check_size(input)?;
        let container_hint = container_hint(input);
        let mut report = VerificationReport {
            schema_version: REPORT_SCHEMA_VERSION,
            engine_version: env!("CARGO_PKG_VERSION"),
            policy_id: self.policy_id(),
            inspection: Inspection {
                schema_version: REPORT_SCHEMA_VERSION,
                input_bytes: input.len(),
                container_hint,
                ari_version: None,
                apple_reference_flag: None,
            },
            decision: Decision::Indeterminate,
            reason: Reason::UnrecognizedContainer,
            detail: None,
            profile: None,
            structure: CheckStatus::NotChecked,
            image_integrity: CheckStatus::NotChecked,
            signature: CheckStatus::NotChecked,
            trust: CheckStatus::NotChecked,
            revocation: CheckStatus::NotChecked,
            capture_interval: None,
            evidence: None,
            limitations: Vec::new(),
        };
        match container_hint {
            ContainerHint::Jpeg | ContainerHint::Isobmff => {
                report.inspection.apple_reference_flag = ari::outer_reference_flag(input);
            }
            ContainerHint::Tiff => {
                report.reason = Reason::ContainerNotSupported;
                report.detail = Some(
                    "TIFF/DNG files, including undeveloped negatives, are not verified".into(),
                );
                return Ok(report);
            }
            _ => return Ok(report),
        }

        let evidence = match ari::extract(input) {
            Extraction::Found(e) => e,
            Extraction::NotPresent => {
                if report.inspection.apple_reference_flag == Some(8) {
                    report.reason = Reason::ReferenceImageMissing;
                    report.detail = Some(
                        "Apple's MakerNote marks a developed Reference Image (0x0063 = 8), but the signed \
                         reference image is missing; it was likely removed on export or sharing"
                            .into(),
                    );
                } else {
                    report.reason = Reason::NoReferenceImage;
                }
                return Ok(report);
            }
            Extraction::MalformedContainer(d) => {
                report.reason = Reason::MalformedContainer;
                report.detail = Some(d);
                return Ok(report);
            }
            Extraction::Unsupported(d) => {
                report.reason = Reason::UnsupportedEvidence;
                report.detail = Some(d);
                return Ok(report);
            }
            Extraction::Malformed(d) => {
                report.decision = Decision::Rejected;
                report.reason = Reason::MalformedEvidence;
                report.structure = CheckStatus::Fail;
                report.detail = Some(d);
                return Ok(report);
            }
        };

        report.structure = CheckStatus::Pass;
        report.inspection.ari_version = Some(AriVersion {
            identifier: format!("{}.{}", evidence.spec_version.0, evidence.spec_version.1),
        });
        let carrier = evidence.carrier;
        report.profile = Some(Profile {
            id: carrier.kind.profile_id(),
            status: "observed",
            confirmed_on_real_files: carrier.kind.confirmed_on_real_files(),
        });
        report.limitations = LIMITATIONS.to_vec();
        if !carrier.kind.confirmed_on_real_files() {
            report.limitations.push(HEIC_LIMITATION);
        }
        if carrier.describes_primary == Some(false) {
            report
                .limitations
                .push("The provenance item is not linked to the HEIC's primary image.");
        }
        let mut summary = Evidence {
            signed_object: "embedded_reference_jpeg",
            reference_jpeg_bytes: evidence.reference_jpeg.len(),
            reference_jpeg_sha256: chain::hex(&Sha256::digest(&evidence.reference_jpeg)),
            carrier: carrier.kind,
            chunk_count: carrier.parts,
            describes_primary_item: carrier.describes_primary,
            signed_ranges: evidence.ranges,
            combined_hash: chain::hex(&evidence.combined_hash),
            signed_timestamps_unix: evidence.signed_timestamps.clone(),
            development_time_unix: evidence.development_time,
            signer: None,
            issuing_ca: None,
            root: None,
        };

        let Some(developed) = evidence.development_time.map(u64::from) else {
            report.reason = Reason::UnsupportedEvidence;
            report.detail = Some("signature box has no development time".into());
            report.evidence = Some(summary);
            return Ok(report);
        };
        let builtin = [APPLE_PROVE_ROOT_DER.to_vec()];
        let anchors = self.trust_anchors.as_deref().unwrap_or(&builtin);
        let finish = |mut r: VerificationReport, s: Evidence| {
            r.evidence = Some(s);
            Ok(r)
        };

        let (signer, issuing_ca, root) =
            match chain::evaluate(&evidence.certificates, anchors, developed) {
                ChainOutcome::Valid {
                    signer,
                    issuing_ca,
                    root,
                } => (signer, issuing_ca, root),
                ChainOutcome::UnknownAnchor {
                    signer,
                    issuing_ca,
                    issuer_name,
                } => {
                    summary.signer = Some(signer.summary());
                    summary.issuing_ca = Some(issuing_ca.summary());
                    report.trust = CheckStatus::Fail;
                    report.reason = Reason::UnknownTrustAnchor;
                    report.detail = Some(format!("no trust anchor named {issuer_name}"));
                    return finish(report, summary);
                }
                ChainOutcome::NotValidAt(d) => {
                    report.trust = CheckStatus::Fail;
                    report.decision = Decision::Rejected;
                    report.reason = Reason::CertificateNotValidAtDevelopment;
                    report.detail = Some(d);
                    return finish(report, summary);
                }
                ChainOutcome::Invalid(d) => {
                    report.trust = CheckStatus::Fail;
                    report.decision = Decision::Rejected;
                    report.reason = Reason::CertificateChainInvalid;
                    report.detail = Some(d);
                    return finish(report, summary);
                }
            };
        summary.signer = Some(signer.summary());
        summary.issuing_ca = Some(issuing_ca.summary());
        summary.root = Some(root.summary());
        report.trust = CheckStatus::Pass;

        let signature_ok = signer.key().and_then(|k| {
            k.verify_prehash(&evidence.combined_hash, b"", &evidence.signature)
                .map_err(|e| e.to_string())
        });
        if let Err(d) = signature_ok {
            report.signature = CheckStatus::Fail;
            report.image_integrity = CheckStatus::Fail;
            report.decision = Decision::Rejected;
            report.reason = Reason::SignatureInvalid;
            report.detail = Some(d);
            return finish(report, summary);
        }
        report.signature = CheckStatus::Pass;
        report.image_integrity = CheckStatus::Pass;
        if let [lower, upper, ..] = evidence.signed_timestamps[..]
            && lower <= upper
        {
            report.capture_interval = Some(CaptureInterval {
                lower_unix_seconds: lower,
                upper_unix_seconds: upper,
                basis: "apple_signed_timestamps_observed_meaning",
            });
        }

        if let Some(now) = self.evaluation_time_unix
            && developed > now
        {
            report.reason = Reason::DevelopmentTimeInFuture;
            report.detail = Some(format!(
                "signed development time {developed} is after evaluation time {now}"
            ));
            return finish(report, summary);
        }
        report.revocation = CheckStatus::Unavailable;
        if self.strict {
            report.reason = Reason::RevocationUnavailable;
            return finish(report, summary);
        }
        report.decision = Decision::Verified;
        report.reason = Reason::Verified;
        finish(report, summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arbitrary_and_truncated_inputs_never_verify() {
        let verifier = Verifier::default();
        for seed in [
            b"\xff\xd8\xffpayload".as_slice(),
            b"II\x2a\x00payload",
            b"MM\x00\x2bpayload",
            b"\x00\x00\x00\x18ftypheic",
            b"ordinary upload",
        ] {
            for length in 0..=seed.len() {
                let report = verifier.verify(&seed[..length]).unwrap();
                assert_eq!(report.decision, Decision::Indeterminate);
                assert_eq!(report.signature, CheckStatus::NotChecked);
                assert!(report.inspection.ari_version.is_none());
            }
        }
    }

    #[test]
    fn limits_apply_before_detection() {
        let verifier = Verifier::new(3);
        assert!(verifier.inspect(b"abc").is_ok());
        assert_eq!(
            verifier.verify(b"abcd").unwrap_err(),
            Error::InputTooLarge {
                limit: 3,
                actual: 4
            }
        );
    }

    #[test]
    fn tiff_is_not_claimed_to_be_dng() {
        let report = Verifier::default().inspect(b"II\x2a\x00").unwrap();
        assert_eq!(report.container_hint, ContainerHint::Tiff);
        assert!(report.ari_version.is_none());
    }

    #[test]
    fn built_in_root_matches_its_pin() {
        assert_eq!(
            chain::hex(&Sha256::digest(APPLE_PROVE_ROOT_DER)),
            APPLE_PROVE_ROOT_SHA256
        );
        let root = chain::Parsed::new(APPLE_PROVE_ROOT_DER).unwrap();
        assert!(
            root.summary()
                .subject
                .contains("Apple Prove ML-DSA RSA Root CA G1")
        );
        root.key().unwrap();
    }

    #[test]
    fn empty_trust_anchor_list_is_refused() {
        assert!(Verifier::default().with_trust_anchors(Vec::new()).is_err());
        assert!(
            Verifier::default()
                .with_trust_anchors(vec![b"junk".to_vec()])
                .is_err()
        );
    }
}
