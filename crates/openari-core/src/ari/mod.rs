// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ncdents, LLC.
//! Apple Reference Image evidence extraction for the observed JPEG profile.
//!
//! Apple has not published a format specification. This profile follows the
//! layout described by the Privacy Preserving Systems Lab (University of
//! Toronto), "Verifying Apple Reference Images", 2026-11-02, reverse-engineered
//! from iOS 27.0.1, and was checked independently against a real iPhone 18 Pro
//! file. It is an observed profile, not a documented one.
//!
//! A JPEG export carries a second, signed JPEG (the reference image) split
//! across APP3 segments; a HEIC carries it as a `uri ` item. Inside it, three
//! APP11 segments hold JUMBF boxes:
//! a header with the format version, signed timestamps, and the signature box.
//! The signature covers the reference JPEG only, never the outer photo.

pub(crate) mod chain;
pub(crate) mod exif;
pub(crate) mod heic;

use der::{
    Decode, Encode, Sequence,
    asn1::{ObjectIdentifier, OctetString},
};
use sha2::{Digest, Sha512};

/// On-wire format version this profile supports, from the JUMBF header box.
pub const SUPPORTED_SPEC_VERSION: (u16, u16) = (1, 3);
/// OpenARI's profile identifiers. Not Apple identifiers.
pub const PROFILE_JPEG: &str = "apple-ari/jpeg-app3/spec-1.3";
pub const PROFILE_HEIC: &str = "apple-ari/heic-item/spec-1.3";

const CHUNK_ID: &[u8] = b"tag:apple.com,2025:chunked_binary_metadata:\
tag:apple.com,2025:photo:metadata:provenance:processedimage\0";
const UUID_HEADER: [u8; 16] = uuid("3c32166fae98414ca0b1da48dc9cd85e");
const UUID_TIMESTAMPS: [u8; 16] = uuid("1c4f261e61844f47bada217c1c41d242");
const UUID_SIGNATURE: [u8; 16] = uuid("620307361e8d403db1ceef0744a9c392");
const UUID_TIMESTAMPS_INNER: [u8; 16] = uuid("3cd5877f704144deb48c6fc34ae3ee6a");
const UUID_SIGNATURE_INNER: [u8; 16] = uuid("f3c1115feee7401b99399749f4467d66");
const COMPOSITE_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.52");

const MAX_SEGMENTS: usize = 16_384;
const MAX_CHUNKS: usize = 4096;
const MAX_TIMESTAMPS: usize = 16;

const fn uuid(hex: &str) -> [u8; 16] {
    let b = hex.as_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("invalid hex"),
    }
}

/// Byte ranges of the reference JPEG that feed Apple's hash tree.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub struct SignedRanges {
    /// `[0, signature_segment.0)`: hashed as P.
    pub preamble: (usize, usize),
    /// The whole APP11 segment holding the signature box: hashed as S,
    /// minus `excluded`.
    pub signature_segment: (usize, usize),
    /// The signature length field and signature DER, left out of S.
    pub excluded: (usize, usize),
    /// `[signature_segment.1, len)`: hashed as C.
    pub content: (usize, usize),
}

/// Where the reference JPEG was carried.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CarrierKind {
    /// APP3 chunks in a JPEG export.
    JpegApp3,
    /// A `uri ` item in a HEIC.
    HeicItem,
}

impl CarrierKind {
    pub fn profile_id(self) -> &'static str {
        match self {
            Self::JpegApp3 => PROFILE_JPEG,
            Self::HeicItem => PROFILE_HEIC,
        }
    }

    /// Whether OpenARI has checked this carrier on a real Apple file.
    pub fn confirmed_on_real_files(self) -> bool {
        matches!(self, Self::JpegApp3)
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Carrier {
    pub kind: CarrierKind,
    /// APP3 chunks or item extents.
    pub parts: usize,
    /// HEIC only: whether a `cdsc` reference links the item to the primary image.
    pub describes_primary: Option<bool>,
}

/// Evidence extracted from a photo file. Nothing here is verified yet.
#[derive(Clone, Debug)]
pub(crate) struct Evidence {
    pub reference_jpeg: Vec<u8>,
    pub carrier: Carrier,
    pub spec_version: (u16, u16),
    pub signed_timestamps: Vec<u64>,
    pub development_time: Option<u32>,
    pub ranges: SignedRanges,
    pub combined_hash: [u8; 64],
    pub signature: Vec<u8>,
    pub certificates: Vec<Vec<u8>>,
}

/// Outcome of looking for Reference Image evidence.
#[derive(Debug)]
pub(crate) enum Extraction {
    /// The outer JPEG could not be walked far enough to look for evidence.
    MalformedContainer(String),
    /// No provenance chunks: this file does not carry a reference image.
    NotPresent,
    /// Evidence exists but uses a layout or version this profile does not cover.
    Unsupported(String),
    /// Evidence exists but is malformed or ambiguous.
    Malformed(String),
    Found(Box<Evidence>),
}

#[derive(Clone, Copy, Debug)]
struct Segment {
    marker: u8,
    start: usize,
    payload: usize,
    end: usize,
}

/// Marker segments from SOI up to and including SOS.
fn header_segments(data: &[u8]) -> Result<Vec<Segment>, String> {
    if !data.starts_with(&[0xff, 0xd8]) {
        return Err("does not start with SOI".into());
    }
    let mut out = Vec::new();
    let mut pos = 2;
    loop {
        if out.len() >= MAX_SEGMENTS {
            return Err(format!("more than {MAX_SEGMENTS} segments"));
        }
        if data.get(pos) != Some(&0xff) {
            return Err(format!("expected a marker at offset {pos}"));
        }
        let start = pos;
        while data.get(pos) == Some(&0xff) {
            pos += 1;
        }
        let marker = *data.get(pos).ok_or("input ends inside a marker")?;
        pos += 1;
        if marker == 0x01 || (0xd0..=0xd9).contains(&marker) {
            if marker == 0xd9 {
                return Err("EOI before SOS".into());
            }
            out.push(Segment {
                marker,
                start,
                payload: pos,
                end: pos,
            });
            continue;
        }
        let len_bytes = data
            .get(pos..pos + 2)
            .ok_or("input ends inside a segment length")?;
        let len = usize::from(u16::from_be_bytes([len_bytes[0], len_bytes[1]]));
        if len < 2 || pos + len > data.len() {
            return Err(format!(
                "segment at offset {start} has invalid length {len}"
            ));
        }
        out.push(Segment {
            marker,
            start,
            payload: pos + 2,
            end: pos + len,
        });
        pos += len;
        if marker == 0xda {
            return Ok(out);
        }
    }
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn be64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// A JUMBF `uuid` box: `size | "uuid" | uuid[16] | content`.
#[derive(Clone, Copy, Debug)]
struct UuidBox {
    uuid: [u8; 16],
    content: usize,
    end: usize,
}

fn uuid_box(b: &[u8], at: usize, limit: usize) -> Option<UuidBox> {
    let size = be32(b, at)? as usize;
    let end = at.checked_add(size)?;
    if size < 24 || end > limit || b.get(at + 4..at + 8)? != b"uuid" {
        return None;
    }
    let uuid = b.get(at + 8..at + 24)?.try_into().ok()?;
    Some(UuidBox {
        uuid,
        content: at + 24,
        end,
    })
}

#[derive(Sequence)]
struct StructureVersion {
    major: u16,
    minor: u16,
}

/// Apple's container for the composite signature value.
#[derive(Sequence)]
struct SignatureData {
    version: StructureVersion,
    signature: OctetString,
}

#[derive(Sequence)]
struct AlgorithmId {
    oid: ObjectIdentifier,
    #[asn1(optional = "true")]
    parameters: Option<der::Any>,
}

/// Apple's container for the signing algorithm and certificates.
#[derive(Sequence)]
struct SignatureParameters {
    version: StructureVersion,
    algorithm: AlgorithmId,
    certificates: Vec<der::Any>,
}

/// Finds the reference JPEG in a JPEG export or HEIC.
fn reference_jpeg(input: &[u8]) -> Result<Option<(Vec<u8>, Carrier)>, Extraction> {
    if input.starts_with(&[0xff, 0xd8]) {
        jpeg_carrier(input)
    } else if input.get(4..8) == Some(b"ftyp") {
        heic::carrier(input)
    } else {
        Ok(None)
    }
}

/// The Apple MakerNote Reference Image flag of the outer photo, if readable.
pub(crate) fn outer_reference_flag(input: &[u8]) -> Option<u64> {
    let tiff = if input.starts_with(&[0xff, 0xd8]) {
        let segments = header_segments(input).ok()?;
        let app1 = segments
            .iter()
            .find(|s| s.marker == 0xe1 && input[s.payload..s.end].starts_with(b"Exif\0\0"))?;
        input[app1.payload + 6..app1.end].to_vec()
    } else {
        heic::exif_tiff(input)?
    };
    exif::reference_flag(&tiff)
}

/// Reassembles the reference JPEG from the outer file's APP3 chunks.
fn jpeg_carrier(input: &[u8]) -> Result<Option<(Vec<u8>, Carrier)>, Extraction> {
    let segments = header_segments(input).map_err(Extraction::MalformedContainer)?;
    let mut chunks: Vec<(u16, u16, &[u8])> = Vec::new();
    for s in segments.iter().filter(|s| s.marker == 0xe3) {
        let payload = &input[s.payload..s.end];
        if let Some(rest) = payload.strip_prefix(CHUNK_ID) {
            let (Some(seq), Some(total)) = (be16(rest, 0), be16(rest, 2)) else {
                return Err(Extraction::Malformed(
                    "provenance chunk header is truncated".into(),
                ));
            };
            chunks.push((seq, total, &rest[4..]));
        }
    }
    if chunks.is_empty() {
        return Ok(None);
    }
    let total = chunks[0].1;
    if chunks.len() > MAX_CHUNKS || chunks.iter().any(|c| c.1 != total) {
        return Err(Extraction::Malformed(
            "provenance chunk counts disagree".into(),
        ));
    }
    chunks.sort_by_key(|c| c.0);
    let sequential = chunks
        .iter()
        .enumerate()
        .all(|(i, c)| usize::from(c.0) == i + 1);
    if usize::from(total) != chunks.len() || !sequential {
        return Err(Extraction::Malformed(format!(
            "provenance chunks are incomplete or repeated: {} present, {total} declared",
            chunks.len()
        )));
    }
    let mut joined = Vec::with_capacity(chunks.iter().map(|c| c.2.len()).sum());
    for c in &chunks {
        joined.extend_from_slice(c.2);
    }
    match be32(&joined, 0) {
        None => Err(Extraction::Malformed(
            "provenance payload is too short".into(),
        )),
        Some(0) => Ok(Some((
            joined.split_off(4),
            Carrier {
                kind: CarrierKind::JpegApp3,
                parts: chunks.len(),
                describes_primary: None,
            },
        ))),
        Some(other) => Err(Extraction::Unsupported(format!(
            "provenance payload leading field is {other}; only 0 has been observed"
        ))),
    }
}

/// Returns the embedded reference JPEG without verifying it.
pub(crate) fn extract_reference_jpeg(input: &[u8]) -> Result<Option<Vec<u8>>, String> {
    match reference_jpeg(input) {
        Ok(found) => Ok(found.map(|(jpeg, _)| jpeg)),
        Err(
            Extraction::MalformedContainer(e)
            | Extraction::Malformed(e)
            | Extraction::Unsupported(e),
        ) => Err(e),
        Err(_) => Err("unexpected extraction state".into()),
    }
}

/// Finds and parses Reference Image evidence. Performs hashing but no
/// signature or trust checks.
pub(crate) fn extract(input: &[u8]) -> Extraction {
    let (jpeg, carrier) = match reference_jpeg(input) {
        Ok(Some(found)) => found,
        Ok(None) => return Extraction::NotPresent,
        Err(e) => return e,
    };
    let malformed = |m: &str| Extraction::Malformed(format!("reference JPEG: {m}"));
    let segments = match header_segments(&jpeg) {
        Ok(s) => s,
        Err(e) => return malformed(&e),
    };

    let (mut header, mut timestamps, mut signature) = (None, None, None);
    for s in segments.iter().filter(|s| s.marker == 0xeb) {
        if jpeg.get(s.payload..s.payload + 2) != Some(b"JP") {
            continue;
        }
        let Some(b) = uuid_box(&jpeg, s.payload + 8, s.end) else {
            continue;
        };
        let slot = match b.uuid {
            UUID_HEADER => &mut header,
            UUID_TIMESTAMPS => &mut timestamps,
            UUID_SIGNATURE => &mut signature,
            _ => continue,
        };
        if slot.replace((*s, b)).is_some() {
            return malformed("a provenance box appears more than once");
        }
    }
    let Some((_, hdr)) = header else {
        return Extraction::Unsupported("reference JPEG has no provenance header box".into());
    };
    let Some((sig_segment, sig_box)) = signature else {
        return malformed("signature box is missing");
    };
    let spec_version = match (be16(&jpeg, hdr.content + 4), be16(&jpeg, hdr.content + 6)) {
        (Some(major), Some(minor)) if hdr.content + 8 <= hdr.end => (major, minor),
        _ => return malformed("header box is too short"),
    };
    if spec_version != SUPPORTED_SPEC_VERSION {
        return Extraction::Unsupported(format!(
            "format version {}.{} is not supported; this profile covers {}.{}",
            spec_version.0, spec_version.1, SUPPORTED_SPEC_VERSION.0, SUPPORTED_SPEC_VERSION.1
        ));
    }

    let mut signed_timestamps = Vec::new();
    if let Some((_, ts)) = timestamps {
        let Some(inner) = uuid_box(&jpeg, ts.content, ts.end) else {
            return malformed("timestamps box is malformed");
        };
        if inner.uuid != UUID_TIMESTAMPS_INNER {
            return malformed("timestamps box has an unexpected inner box");
        }
        let mut at = inner.content + 4;
        while at + 8 <= inner.end && signed_timestamps.len() < MAX_TIMESTAMPS {
            signed_timestamps.push(be64(&jpeg, at).unwrap_or_default());
            at += 8;
        }
    }

    let Some(inner) = uuid_box(&jpeg, sig_box.content, sig_box.end) else {
        return malformed("signature box is malformed");
    };
    if inner.uuid != UUID_SIGNATURE_INNER {
        return malformed("signature box has an unexpected inner box");
    }
    let sig_len_at = inner.content + 4;
    let Some(sig_len) = be32(&jpeg, sig_len_at).map(|n| n as usize) else {
        return malformed("signature box is too short");
    };
    let sig_der_at = sig_len_at + 4;
    let bundle_len_at = sig_der_at.saturating_add(sig_len);
    let Some(bundle_len) = be32(&jpeg, bundle_len_at).map(|n| n as usize) else {
        return malformed("signature length exceeds the box");
    };
    let bundle_at = bundle_len_at + 4;
    let trailer_at = bundle_at.saturating_add(bundle_len);
    if bundle_len_at + 4 > inner.end || trailer_at > inner.end {
        return malformed("signature box lengths exceed the box");
    }
    let development_time = (inner.end - trailer_at >= 4)
        .then(|| be32(&jpeg, inner.end - 4))
        .flatten();

    let ranges = SignedRanges {
        preamble: (0, sig_segment.start),
        signature_segment: (sig_segment.start, sig_segment.end),
        excluded: (sig_len_at, sig_der_at + sig_len),
        content: (sig_segment.end, jpeg.len()),
    };
    let p = Sha512::digest(&jpeg[..sig_segment.start]);
    let mut s = Sha512::new();
    s.update(&jpeg[sig_segment.start..sig_len_at]);
    s.update(&jpeg[sig_der_at + sig_len..sig_segment.end]);
    let s = s.finalize();
    let c = Sha512::digest(&jpeg[sig_segment.end..]);
    let mut combined = Sha512::new();
    combined.update(p);
    combined.update(s);
    combined.update(c);
    let combined_hash: [u8; 64] = combined.finalize().into();

    let Ok(sig_data) = SignatureData::from_der(&jpeg[sig_der_at..sig_der_at + sig_len]) else {
        return malformed("signature value is not valid DER");
    };
    let Ok(params) = SignatureParameters::from_der(&jpeg[bundle_at..trailer_at]) else {
        return malformed("signature parameters are not valid DER");
    };
    for (name, v) in [
        ("signature", &sig_data.version),
        ("parameters", &params.version),
    ] {
        if (v.major, v.minor) != (1, 0) {
            return Extraction::Unsupported(format!(
                "{name} structure version {}.{} is not supported",
                v.major, v.minor
            ));
        }
    }
    if params.algorithm.oid != COMPOSITE_OID || params.algorithm.parameters.is_some() {
        return Extraction::Unsupported(format!(
            "signature algorithm {} is not supported",
            params.algorithm.oid
        ));
    }
    let mut certificates = Vec::with_capacity(params.certificates.len());
    for cert in &params.certificates {
        match cert.to_der() {
            Ok(der) => certificates.push(der),
            Err(_) => return malformed("certificate could not be re-encoded"),
        }
    }

    Extraction::Found(Box::new(Evidence {
        reference_jpeg: jpeg,
        carrier,
        spec_version,
        signed_timestamps,
        development_time,
        ranges,
        combined_hash,
        signature: sig_data.signature.into_bytes(),
        certificates,
    }))
}
