// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ncdents, LLC.
//! Builds synthetic Reference Images in the observed layout, signed with the
//! published IETF draft-13 test key under a test certificate chain. Not Apple
//! data. Shared by the synthetic tests and the conformance vector generator.
#![allow(dead_code)]

use der::{
    Decode, Encode, Sequence,
    asn1::{BitString, ObjectIdentifier, OctetString, UtcTime},
};
use openari_core::Verifier;
use openari_crypto::mldsa87_rsa3072_pss_sha512::{LABEL, message_representative, prehash};
use rand_core::OsRng;
use rsa::{Pss, RsaPrivateKey, pkcs1::DecodeRsaPrivateKey};
use sha2::{Digest, Sha256, Sha512};
use std::{
    collections::HashMap,
    str::FromStr,
    sync::{Mutex, OnceLock},
    time::Duration,
};
use x509_cert::{
    Certificate, TbsCertificate,
    certificate::Version,
    ext::{Extension, pkix::BasicConstraints},
    name::Name,
    serial_number::SerialNumber,
    spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned},
    time::{Time, Validity},
};

pub const COMPOSITE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.52");
pub const CHUNK_ID: &[u8] = b"tag:apple.com,2025:chunked_binary_metadata:\
tag:apple.com,2025:photo:metadata:provenance:processedimage\0";
pub const DEVELOPED: u64 = 1_793_714_777;
pub const SIG_PLACEHOLDER: usize = 5011;

pub fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

pub fn uuid(text: &str) -> Vec<u8> {
    hex(text)
}

pub struct Key {
    pub public: Vec<u8>,
    mldsa: ml_dsa::SigningKey<ml_dsa::MlDsa87>,
    rsa: RsaPrivateKey,
}

pub fn key() -> Key {
    let json: serde_json::Value = serde_json::from_str(include_str!(
        "../../../openari-crypto/tests/vectors/draft13-mldsa87-rsa3072-pss-sha512.json"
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
    pub fn sign_prehash(&self, ph: &[u8; 64]) -> Vec<u8> {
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

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.sign_prehash(&prehash(message))
    }
}

pub fn time(unix: u64) -> Time {
    Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(unix)).unwrap())
}

/// A composite certificate. All three test certificates share the IETF key.
pub fn cert(key: &Key, subject: &str, issuer: &str, ca: bool, not_after: u64) -> Vec<u8> {
    cert_named(
        key,
        Name::from_str(subject).unwrap(),
        Name::from_str(issuer).unwrap(),
        ca,
        not_after,
    )
}

/// Like `cert`, with names taken as they are, so a forgery can copy a real one.
pub fn cert_named(key: &Key, subject: Name, issuer: Name, ca: bool, not_after: u64) -> Vec<u8> {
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
        issuer,
        validity: Validity {
            not_before: time(1_773_000_000),
            not_after: time(not_after),
        },
        subject,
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

pub fn segment(marker: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0xff, marker];
    out.extend_from_slice(&u16::try_from(payload.len() + 2).unwrap().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn uuid_box(id: &[u8], content: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(24 + content.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(b"uuid");
    out.extend_from_slice(id);
    out.extend_from_slice(content);
    out
}

pub fn jumbf_segment(instance: u16, boxed: &[u8]) -> Vec<u8> {
    let mut payload = b"JP".to_vec();
    payload.extend_from_slice(&instance.to_be_bytes());
    payload.extend_from_slice(&1u32.to_be_bytes());
    payload.extend_from_slice(boxed);
    segment(0xeb, &payload)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Container {
    Jpeg,
    Heic,
}

pub struct Options {
    pub container: Container,
    pub spec_version: (u16, u16),
    pub signer_not_after: u64,
    pub duplicate_signature_box: bool,
    pub corrupt_reference: Option<usize>,
    /// Leave the reference image out, as a sharing app that strips it would.
    pub omit_reference: bool,
    /// Apple MakerNote tag 0x0063 to write in the outer Exif.
    pub reference_flag: Option<u64>,
    /// HEIC: number of iloc extents the reference item is split into.
    pub heic_extents: usize,
    /// HEIC: iloc construction method for the reference item.
    pub heic_construction_method: u16,
    /// HEIC: add a second provenance item.
    pub heic_duplicate_item: bool,
    /// HEIC: link the provenance item to the primary image with cdsc.
    pub heic_link_primary: bool,
    /// Embed these certificates instead of the test signer and issuing CA.
    pub embedded_certificates: Option<Vec<Vec<u8>>>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            container: Container::Jpeg,
            spec_version: (1, 3),
            signer_not_after: 2_000_000_000,
            duplicate_signature_box: false,
            corrupt_reference: None,
            omit_reference: false,
            reference_flag: Some(8),
            heic_extents: 1,
            heic_construction_method: 0,
            heic_duplicate_item: false,
            heic_link_primary: true,
            embedded_certificates: None,
        }
    }
}

pub struct Built {
    pub outer: Vec<u8>,
    pub root: Vec<u8>,
    pub reference: Vec<u8>,
}

/// Test chain, created once per process so every file shares one root.
/// Returns (root, issuing CA, signer) DER.
pub fn chain(key: &Key, signer_not_after: u64) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    static CAS: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    static SIGNERS: OnceLock<Mutex<HashMap<u64, Vec<u8>>>> = OnceLock::new();
    let (root, issuing) = CAS.get_or_init(|| {
        let root = cert(
            key,
            "CN=OpenARI Test Root,O=OpenARI",
            "CN=OpenARI Test Root,O=OpenARI",
            true,
            2_100_000_000,
        );
        let issuing = cert(
            key,
            "CN=OpenARI Test Issuing CA,O=OpenARI",
            "CN=OpenARI Test Root,O=OpenARI",
            true,
            2_100_000_000,
        );
        (root, issuing)
    });
    let signer = SIGNERS
        .get_or_init(Default::default)
        .lock()
        .unwrap()
        .entry(signer_not_after)
        .or_insert_with(|| {
            cert(
                key,
                "CN=OpenARI Test Signer,O=OpenARI",
                "CN=OpenARI Test Issuing CA,O=OpenARI",
                false,
                signer_not_after,
            )
        })
        .clone();
    (root.clone(), issuing.clone(), signer)
}

pub fn build(opts: &Options) -> Built {
    let key = key();
    let (root, issuing, signer) = chain(&key, opts.signer_not_after);

    let embedded = opts
        .embedded_certificates
        .clone()
        .unwrap_or_else(|| vec![signer, issuing]);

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
        certificates: embedded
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

    let outer = match opts.container {
        Container::Jpeg => jpeg_wrap(&reference, opts),
        Container::Heic => heic_wrap(&reference, opts),
    };
    Built {
        outer,
        root,
        reference,
    }
}

/// Big-endian TIFF with an Exif IFD whose MakerNote is Apple's, carrying
/// tag 0x0063 when `flag` is set.
pub fn apple_exif(flag: Option<u64>) -> Vec<u8> {
    let mut note = b"Apple iOS\0\0\x01MM".to_vec();
    match flag {
        Some(v) => {
            note.extend_from_slice(&1u16.to_be_bytes());
            note.extend_from_slice(&0x0063u16.to_be_bytes());
            note.extend_from_slice(&4u16.to_be_bytes());
            note.extend_from_slice(&1u32.to_be_bytes());
            note.extend_from_slice(&u32::try_from(v).unwrap().to_be_bytes());
        }
        None => note.extend_from_slice(&0u16.to_be_bytes()),
    }
    note.extend_from_slice(&0u32.to_be_bytes());
    let entry = |tag: u16, kind: u16, count: u32, value: u32| {
        let mut e = tag.to_be_bytes().to_vec();
        e.extend_from_slice(&kind.to_be_bytes());
        e.extend_from_slice(&count.to_be_bytes());
        e.extend_from_slice(&value.to_be_bytes());
        e
    };
    // Header (8), IFD0 at 8 with one entry (18), Exif IFD at 26 (18), note at 44.
    let mut t = b"MM\0*\0\0\0\x08".to_vec();
    t.extend_from_slice(&1u16.to_be_bytes());
    t.extend(entry(0x8769, 4, 1, 26));
    t.extend_from_slice(&0u32.to_be_bytes());
    t.extend_from_slice(&1u16.to_be_bytes());
    t.extend(entry(0x927c, 7, u32::try_from(note.len()).unwrap(), 44));
    t.extend_from_slice(&0u32.to_be_bytes());
    t.extend(note);
    t
}

fn jpeg_wrap(reference: &[u8], opts: &Options) -> Vec<u8> {
    let mut outer = vec![0xff, 0xd8];
    let mut exif = b"Exif\0\0".to_vec();
    exif.extend(apple_exif(opts.reference_flag));
    outer.extend(segment(0xe1, &exif));
    if !opts.omit_reference {
        let mut carried = vec![0, 0, 0, 0];
        carried.extend_from_slice(reference);
        let chunks: Vec<&[u8]> = carried.chunks(4_000).collect();
        for (i, chunk) in chunks.iter().enumerate() {
            let mut payload = CHUNK_ID.to_vec();
            payload.extend_from_slice(&u16::try_from(i + 1).unwrap().to_be_bytes());
            payload.extend_from_slice(&u16::try_from(chunks.len()).unwrap().to_be_bytes());
            payload.extend_from_slice(chunk);
            outer.extend(segment(0xe3, &payload));
        }
    }
    outer.extend(segment(0xda, &[1, 1, 0, 0, 63, 0]));
    outer.extend([0x12, 0x34, 0xff, 0xd9]);
    outer
}

pub fn iso_box(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(body.len() + 8)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(kind);
    out.extend_from_slice(body);
    out
}

fn full_box(kind: &[u8; 4], version: u8, body: &[u8]) -> Vec<u8> {
    let mut b = vec![version, 0, 0, 0];
    b.extend_from_slice(body);
    iso_box(kind, &b)
}

fn infe(id: u16, kind: &[u8; 4], extra: &[u8]) -> Vec<u8> {
    let mut b = id.to_be_bytes().to_vec();
    b.extend_from_slice(&0u16.to_be_bytes());
    b.extend_from_slice(kind);
    b.push(0); // empty item name
    b.extend_from_slice(extra);
    full_box(b"infe", 2, &b)
}

pub const PROVENANCE_URI: &[u8] = b"tag:apple.com,2025:photo:metadata:provenance:processedimage";

/// HEIC with a placeholder primary image (item 1), the provenance `uri `
/// item (item 2), and an Exif item (item 3), all located by iloc version 1.
fn heic_wrap(reference: &[u8], opts: &Options) -> Vec<u8> {
    let primary = [0u8; 64];
    let mut exif = 0u32.to_be_bytes().to_vec();
    exif.extend(apple_exif(opts.reference_flag));
    let mut uri = PROVENANCE_URI.to_vec();
    uri.push(0);

    struct HeicItem<'a> {
        id: u16,
        infe: Vec<u8>,
        data: &'a [u8],
        method: u16,
        extents: usize,
    }
    let item = |id, infe, data, method, extents| HeicItem {
        id,
        infe,
        data,
        method,
        extents,
    };
    let mut items = vec![
        item(1, infe(1, b"hvc1", &[]), &primary[..], 0, 1),
        item(3, infe(3, b"Exif", &[]), &exif[..], 0, 1),
    ];
    if !opts.omit_reference {
        items.push(item(
            2,
            infe(2, b"uri ", &uri),
            reference,
            opts.heic_construction_method,
            opts.heic_extents,
        ));
        if opts.heic_duplicate_item {
            items.push(item(4, infe(4, b"uri ", &uri), reference, 0, 1));
        }
    }

    let build_meta = |base: u64| -> (Vec<u8>, Vec<(u16, u64)>) {
        // Item data is laid out in mdat in item order, starting at `base`.
        let mut offsets = Vec::new();
        let mut at = base;
        for it in &items {
            offsets.push((it.id, at));
            at += it.data.len() as u64;
        }
        let mut iinf = u16::try_from(items.len()).unwrap().to_be_bytes().to_vec();
        for it in &items {
            iinf.extend_from_slice(&it.infe);
        }
        let mut iloc = vec![0x44, 0x00]; // offset_size 4, length_size 4, base 0, index 0
        iloc.extend_from_slice(&u16::try_from(items.len()).unwrap().to_be_bytes());
        for (it, (_, offset)) in items.iter().zip(&offsets) {
            let (id, data, method, extents) = (&it.id, it.data, &it.method, &it.extents);
            iloc.extend_from_slice(&id.to_be_bytes());
            iloc.extend_from_slice(&method.to_be_bytes());
            iloc.extend_from_slice(&0u16.to_be_bytes());
            iloc.extend_from_slice(&u16::try_from(*extents).unwrap().to_be_bytes());
            let piece = data.len().div_ceil(*extents);
            let mut start = 0;
            for _ in 0..*extents {
                let len = piece.min(data.len() - start);
                iloc.extend_from_slice(
                    &u32::try_from(*offset + start as u64).unwrap().to_be_bytes(),
                );
                iloc.extend_from_slice(&u32::try_from(len).unwrap().to_be_bytes());
                start += len;
            }
        }
        let mut iref = Vec::new();
        if opts.heic_link_primary && !opts.omit_reference {
            let mut r = 2u16.to_be_bytes().to_vec();
            r.extend_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&1u16.to_be_bytes());
            iref = full_box(b"iref", 0, &iso_box(b"cdsc", &r));
        }
        let mut hdlr = vec![0u8; 4];
        hdlr.extend_from_slice(b"pict");
        hdlr.extend_from_slice(&[0u8; 13]);
        let mut body = full_box(b"hdlr", 0, &hdlr);
        body.extend(full_box(b"pitm", 0, &1u16.to_be_bytes()));
        body.extend(full_box(b"iinf", 0, &iinf));
        body.extend(full_box(b"iloc", 1, &iloc));
        body.extend(iref);
        (full_box(b"meta", 0, &body), offsets)
    };
    let mut ftyp = b"heic".to_vec();
    ftyp.extend_from_slice(&0u32.to_be_bytes());
    ftyp.extend_from_slice(b"mif1heic");
    let ftyp = iso_box(b"ftyp", &ftyp);
    // Lay out once to learn the meta size, then again with real offsets.
    let (meta, _) = build_meta(0);
    let base = (ftyp.len() + meta.len() + 8) as u64;
    let (meta, _) = build_meta(base);
    let mut mdat = Vec::new();
    for it in &items {
        mdat.extend_from_slice(it.data);
    }
    let mut out = ftyp;
    out.extend(meta);
    out.extend(iso_box(b"mdat", &mdat));
    assert_eq!(out.len() as u64, base + mdat.len() as u64);
    out
}

pub fn verifier(root: &[u8]) -> Verifier {
    Verifier::default()
        .with_trust_anchors(vec![root.to_vec()])
        .unwrap()
        .with_evaluation_time(DEVELOPED + 86_400)
}
