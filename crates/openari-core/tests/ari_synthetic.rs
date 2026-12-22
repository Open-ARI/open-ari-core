// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ncdents, LLC.
//! End-to-end tests on synthetic Reference Images built in the observed
//! layout and signed with the published IETF draft-13 test key under a test
//! certificate chain. Not Apple data. The real-file check is in `ari_real.rs`.

use der::{
    Decode, Encode, Sequence,
    asn1::{BitString, ObjectIdentifier, OctetString, UtcTime},
};
use openari_core::{CheckStatus, Decision, Reason, Verifier};
use openari_crypto::mldsa87_rsa3072_pss_sha512::{LABEL, message_representative, prehash};
use rand_core::OsRng;
use rsa::{Pss, RsaPrivateKey, pkcs1::DecodeRsaPrivateKey};
use sha2::{Digest, Sha256, Sha512};
use std::{str::FromStr, time::Duration};
use x509_cert::{
    Certificate, TbsCertificate,
    certificate::Version,
    ext::{Extension, pkix::BasicConstraints},
    name::Name,
    serial_number::SerialNumber,
    spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned},
    time::{Time, Validity},
};

const COMPOSITE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.52");
const CHUNK_ID: &[u8] = b"tag:apple.com,2025:chunked_binary_metadata:\
tag:apple.com,2025:photo:metadata:provenance:processedimage\0";
const DEVELOPED: u64 = 1_793_714_777;
const SIG_PLACEHOLDER: usize = 5011;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn uuid(text: &str) -> Vec<u8> {
    hex(text)
}

struct Key {
    public: Vec<u8>,
    mldsa: ml_dsa::SigningKey<ml_dsa::MlDsa87>,
    rsa: RsaPrivateKey,
}

fn key() -> Key {
    let json: serde_json::Value = serde_json::from_str(include_str!(
        "../../openari-crypto/tests/vectors/draft13-mldsa87-rsa3072-pss-sha512.json"
    ))
    .unwrap();
    let sk = hex(json["sk"].as_str().unwrap());
    let seed = ml_dsa::Seed::try_from(&sk[..32]).unwrap();
    Key {
        public: hex(json["pk"].as_str().unwrap()),
        mldsa: ml_dsa::SigningKey::from_seed(&seed),
        rsa: RsaPrivateKey::from_pkcs1_der(&sk[32..]).unwrap(),
    }
}

impl Key {
    fn sign_prehash(&self, ph: &[u8; 64]) -> Vec<u8> {
        let representative = message_representative(ph, b"").unwrap();
        let mut sig = self
            .mldsa
            .expanded_key()
            .sign_deterministic(&representative, LABEL)
            .unwrap()
            .encode()
            .to_vec();
        sig.extend(
            self.rsa
                .sign_with_rng(
                    &mut OsRng,
                    Pss::new_with_salt::<Sha256>(32),
                    &Sha256::digest(&representative),
                )
                .unwrap(),
        );
        sig
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.sign_prehash(&prehash(message))
    }
}

fn time(unix: u64) -> Time {
    Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(unix)).unwrap())
}

/// A composite certificate. All three test certificates share the IETF key.
fn cert(key: &Key, subject: &str, issuer: &str, ca: bool, not_after: u64) -> Vec<u8> {
    let alg = AlgorithmIdentifierOwned {
        oid: COMPOSITE,
        parameters: None,
    };
    let bc = BasicConstraints {
        ca,
        path_len_constraint: None,
    };
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&[0x01]).unwrap(),
        signature: alg.clone(),
        issuer: Name::from_str(issuer).unwrap(),
        validity: Validity {
            not_before: time(1_773_000_000),
            not_after: time(not_after),
        },
        subject: Name::from_str(subject).unwrap(),
        subject_public_key_info: SubjectPublicKeyInfoOwned {
            algorithm: alg.clone(),
            subject_public_key: BitString::from_bytes(&key.public).unwrap(),
        },
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(vec![Extension {
            extn_id: ObjectIdentifier::new_unwrap("2.5.29.19"),
            critical: true,
            extn_value: OctetString::new(bc.to_der().unwrap()).unwrap(),
        }]),
    };
    let signature = key.sign(&tbs.to_der().unwrap());
    Certificate {
        tbs_certificate: tbs,
        signature_algorithm: alg,
        signature: BitString::from_bytes(&signature).unwrap(),
    }
    .to_der()
    .unwrap()
}

#[derive(Sequence)]
struct StructureVersion {
    major: u16,
    minor: u16,
}

#[derive(Sequence)]
struct SignatureData {
    version: StructureVersion,
    signature: OctetString,
}

#[derive(Sequence)]
struct AlgorithmId {
    oid: ObjectIdentifier,
}

#[derive(Sequence)]
struct SignatureParameters {
    version: StructureVersion,
    algorithm: AlgorithmId,
    certificates: Vec<der::Any>,
}

fn segment(marker: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0xff, marker];
    out.extend_from_slice(&u16::try_from(payload.len() + 2).unwrap().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn uuid_box(id: &[u8], content: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(24 + content.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(b"uuid");
    out.extend_from_slice(id);
    out.extend_from_slice(content);
    out
}

fn jumbf_segment(instance: u16, boxed: &[u8]) -> Vec<u8> {
    let mut payload = b"JP".to_vec();
    payload.extend_from_slice(&instance.to_be_bytes());
    payload.extend_from_slice(&1u32.to_be_bytes());
    payload.extend_from_slice(boxed);
    segment(0xeb, &payload)
}

struct Options {
    spec_version: (u16, u16),
    signer_not_after: u64,
    duplicate_signature_box: bool,
    corrupt_reference: Option<usize>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            spec_version: (1, 3),
            signer_not_after: 2_000_000_000,
            duplicate_signature_box: false,
            corrupt_reference: None,
        }
    }
}

struct Built {
    outer: Vec<u8>,
    root: Vec<u8>,
}

fn build(opts: &Options) -> Built {
    let key = key();
    let root = cert(
        &key,
        "CN=OpenARI Test Root,O=OpenARI",
        "CN=OpenARI Test Root,O=OpenARI",
        true,
        2_100_000_000,
    );
    let issuing = cert(
        &key,
        "CN=OpenARI Test Issuing CA,O=OpenARI",
        "CN=OpenARI Test Root,O=OpenARI",
        true,
        2_100_000_000,
    );
    let signer = cert(
        &key,
        "CN=OpenARI Test Signer,O=OpenARI",
        "CN=OpenARI Test Issuing CA,O=OpenARI",
        false,
        opts.signer_not_after,
    );

    let mut header = vec![0, 0, 0, 0];
    header.extend_from_slice(&opts.spec_version.0.to_be_bytes());
    header.extend_from_slice(&opts.spec_version.1.to_be_bytes());
    header.push(2);
    for id in [
        "3cd5877f704144deb48c6fc34ae3ee6a",
        "f3c1115feee7401b99399749f4467d66",
    ] {
        header.extend_from_slice(b"uuid");
        header.extend_from_slice(&uuid(id));
    }
    let mut ts_inner = vec![0, 0, 0, 0];
    for t in [1_793_712_218u64, 1_793_713_136, DEVELOPED] {
        ts_inner.extend_from_slice(&t.to_be_bytes());
    }
    let timestamps = uuid_box(
        &uuid("1c4f261e61844f47bada217c1c41d242"),
        &uuid_box(&uuid("3cd5877f704144deb48c6fc34ae3ee6a"), &ts_inner),
    );

    let sig_der = |sig: &[u8]| {
        SignatureData {
            version: StructureVersion { major: 1, minor: 0 },
            signature: OctetString::new(sig.to_vec()).unwrap(),
        }
        .to_der()
        .unwrap()
    };
    let bundle = SignatureParameters {
        version: StructureVersion { major: 1, minor: 0 },
        algorithm: AlgorithmId { oid: COMPOSITE },
        certificates: [&signer, &issuing]
            .iter()
            .map(|c| der::Any::from_der(c).unwrap())
            .collect(),
    }
    .to_der()
    .unwrap();
    let placeholder = sig_der(&[0u8; SIG_PLACEHOLDER]);
    let sig_inner_content = |sig_der: &[u8]| {
        let mut c = vec![0, 0, 0, 0];
        c.extend_from_slice(&u32::try_from(sig_der.len()).unwrap().to_be_bytes());
        c.extend_from_slice(sig_der);
        c.extend_from_slice(&u32::try_from(bundle.len()).unwrap().to_be_bytes());
        c.extend_from_slice(&bundle);
        c.extend_from_slice(&[0, 1, 0, 0, 0, 0]);
        c.extend_from_slice(&u32::try_from(DEVELOPED).unwrap().to_be_bytes());
        c
    };
    let signature_segment = |sig_der: &[u8]| {
        jumbf_segment(
            3,
            &uuid_box(
                &uuid("620307361e8d403db1ceef0744a9c392"),
                &uuid_box(
                    &uuid("f3c1115feee7401b99399749f4467d66"),
                    &sig_inner_content(sig_der),
                ),
            ),
        )
    };

    let mut preamble = vec![0xff, 0xd8];
    preamble.extend(segment(0xe0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0"));
    preamble.extend(jumbf_segment(
        1,
        &uuid_box(&uuid("3c32166fae98414ca0b1da48dc9cd85e"), &header),
    ));
    preamble.extend(jumbf_segment(2, &timestamps));
    let mut content = segment(0xdb, &[0u8; 65]);
    content.extend(segment(0xc0, &[8, 0, 16, 0, 16, 1, 1, 0x11, 0]));
    content.extend(segment(0xda, &[1, 1, 0, 0, 63, 0]));
    content.extend((0..4000u32).map(|i| (i * 7 % 251) as u8));
    content.extend([0xff, 0xd9]);

    // Hash tree as described: P, S without the length field and signature DER, C.
    let seg = signature_segment(&placeholder);
    // Segment marker and length, JUMBF "JP" header, outer and inner uuid box
    // headers, and the 4-byte field before the signature length.
    let excluded_start = 4 + 8 + 24 + 24 + 4;
    let excluded_end = excluded_start + 4 + placeholder.len();
    let mut s = Sha512::new();
    s.update(&seg[..excluded_start]);
    s.update(&seg[excluded_end..]);
    let mut combined = Sha512::new();
    combined.update(Sha512::digest(&preamble));
    combined.update(s.finalize());
    combined.update(Sha512::digest(&content));
    let combined: [u8; 64] = combined.finalize().into();
    let signature = key.sign_prehash(&combined);
    assert_eq!(signature.len(), SIG_PLACEHOLDER);

    let mut reference = preamble;
    reference.extend(signature_segment(&sig_der(&signature)));
    if opts.duplicate_signature_box {
        reference.extend(signature_segment(&sig_der(&signature)));
    }
    reference.extend(content);
    if let Some(at) = opts.corrupt_reference {
        reference[at] ^= 1;
    }

    let mut carried = vec![0, 0, 0, 0];
    carried.extend(reference);
    let chunks: Vec<&[u8]> = carried.chunks(4_000).collect();
    let mut outer = vec![0xff, 0xd8];
    outer.extend(segment(0xe1, b"Exif\0\0MM\0*\0\0\0\x08\0\0"));
    for (i, chunk) in chunks.iter().enumerate() {
        let mut payload = CHUNK_ID.to_vec();
        payload.extend_from_slice(&u16::try_from(i + 1).unwrap().to_be_bytes());
        payload.extend_from_slice(&u16::try_from(chunks.len()).unwrap().to_be_bytes());
        payload.extend_from_slice(chunk);
        outer.extend(segment(0xe3, &payload));
    }
    outer.extend(segment(0xda, &[1, 1, 0, 0, 63, 0]));
    outer.extend([0x12, 0x34, 0xff, 0xd9]);
    Built { outer, root }
}

fn verifier(root: &[u8]) -> Verifier {
    Verifier::default()
        .with_trust_anchors(vec![root.to_vec()])
        .unwrap()
        .with_evaluation_time(DEVELOPED + 86_400)
}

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
