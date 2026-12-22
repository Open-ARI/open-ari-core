// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ncdents, LLC.
//! Certificate chain checks for the observed Reference Image profile:
//! signer, embedded issuing CA, and a configured trust anchor, all using
//! composite ML-DSA-87 + RSA-3072-PSS-SHA512.

use der::{Decode, asn1::ObjectIdentifier};
use openari_crypto::mldsa87_rsa3072_pss_sha512::VerifyingKey;
use serde::Serialize;
use sha2::{Digest, Sha256};
use x509_cert::{Certificate, ext::pkix::BasicConstraints};

const COMPOSITE_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.52");
const BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const MAX_CERTIFICATE_BYTES: usize = 64 * 1024;

/// Report summary of one certificate.
#[derive(Clone, Debug, Serialize)]
pub struct CertificateSummary {
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    pub sha256: String,
}

#[derive(Debug)]
pub(crate) struct Parsed {
    pub der: Vec<u8>,
    pub cert: Certificate,
}

impl Parsed {
    pub fn new(der: &[u8]) -> Result<Self, String> {
        if der.len() > MAX_CERTIFICATE_BYTES {
            return Err("certificate is too large".into());
        }
        let cert =
            Certificate::from_der(der).map_err(|e| format!("certificate is not valid DER: {e}"))?;
        Ok(Self {
            der: der.to_vec(),
            cert,
        })
    }

    pub fn summary(&self) -> CertificateSummary {
        let tbs = &self.cert.tbs_certificate;
        CertificateSummary {
            subject: tbs.subject.to_string(),
            issuer: tbs.issuer.to_string(),
            serial: hex(tbs.serial_number.as_bytes()),
            not_before_unix: tbs.validity.not_before.to_unix_duration().as_secs(),
            not_after_unix: tbs.validity.not_after.to_unix_duration().as_secs(),
            sha256: hex(&Sha256::digest(&self.der)),
        }
    }

    /// The composite public key, after checking the key algorithm.
    pub fn key(&self) -> Result<VerifyingKey, String> {
        let spki = &self.cert.tbs_certificate.subject_public_key_info;
        if spki.algorithm.oid != COMPOSITE_OID {
            return Err(format!(
                "{}: key algorithm {} is not supported",
                self.cn(),
                spki.algorithm.oid
            ));
        }
        VerifyingKey::from_bytes(spki.subject_public_key.raw_bytes())
            .map_err(|e| format!("{}: public key rejected: {e}", self.cn()))
    }

    fn cn(&self) -> String {
        self.cert.tbs_certificate.subject.to_string()
    }

    fn is_ca(&self) -> Result<bool, String> {
        let Some(exts) = &self.cert.tbs_certificate.extensions else {
            return Ok(false);
        };
        match exts.iter().find(|e| e.extn_id == BASIC_CONSTRAINTS) {
            None => Ok(false),
            Some(e) => BasicConstraints::from_der(e.extn_value.as_bytes())
                .map(|bc| bc.ca)
                .map_err(|_| format!("{}: basic constraints are malformed", self.cn())),
        }
    }

    fn valid_at(&self, unix: u64) -> bool {
        let v = &self.cert.tbs_certificate.validity;
        v.not_before.to_unix_duration().as_secs() <= unix
            && unix <= v.not_after.to_unix_duration().as_secs()
    }

    /// Checks that `issuer` signed this certificate.
    fn signed_by(&self, issuer: &Parsed) -> Result<(), String> {
        if self.cert.signature_algorithm.oid != COMPOSITE_OID
            || self.cert.signature_algorithm.parameters.is_some()
        {
            return Err(format!(
                "{}: signature algorithm is not supported",
                self.cn()
            ));
        }
        if self.cert.tbs_certificate.issuer != issuer.cert.tbs_certificate.subject {
            return Err(format!(
                "{}: issuer name does not match {}",
                self.cn(),
                issuer.cn()
            ));
        }
        let tbs = tbs_bytes(&self.der).ok_or("certificate structure is malformed")?;
        let signature = self
            .cert
            .signature
            .as_bytes()
            .ok_or("certificate signature has unused bits")?;
        issuer.key()?.verify(tbs, b"", signature).map_err(|e| {
            format!(
                "{}: signature by {} is invalid: {e}",
                self.cn(),
                issuer.cn()
            )
        })
    }
}

/// The raw TBSCertificate: the first element of the outer SEQUENCE.
fn tbs_bytes(der: &[u8]) -> Option<&[u8]> {
    fn header(b: &[u8], at: usize) -> Option<(usize, usize)> {
        if *b.get(at)? != 0x30 {
            return None;
        }
        let first = *b.get(at + 1)?;
        if first & 0x80 == 0 {
            return Some((2, usize::from(first)));
        }
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let len = b
            .get(at + 2..at + 2 + n)?
            .iter()
            .fold(0usize, |a, &x| a << 8 | usize::from(x));
        Some((2 + n, len))
    }
    let (outer, _) = header(der, 0)?;
    let (hdr, len) = header(der, outer)?;
    der.get(outer..outer.checked_add(hdr)?.checked_add(len)?)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Result of chain evaluation.
#[derive(Debug)]
pub(crate) enum ChainOutcome {
    Valid {
        signer: Box<Parsed>,
        issuing_ca: Box<Parsed>,
        root: Box<Parsed>,
    },
    /// The embedded chain does not lead to any configured trust anchor.
    UnknownAnchor {
        signer: Box<Parsed>,
        issuing_ca: Box<Parsed>,
        issuer_name: String,
    },
    /// A certificate was outside its validity period at `at_unix`.
    NotValidAt(String),
    Invalid(String),
}

/// Evaluates `[signer, issuing CA]` against `anchors` at `at_unix`.
pub(crate) fn evaluate(embedded: &[Vec<u8>], anchors: &[Vec<u8>], at_unix: u64) -> ChainOutcome {
    use ChainOutcome::Invalid;
    if embedded.len() != 2 {
        return Invalid(format!(
            "expected 2 embedded certificates, found {}",
            embedded.len()
        ));
    }
    let (signer, issuing_ca) = match (Parsed::new(&embedded[0]), Parsed::new(&embedded[1])) {
        (Ok(s), Ok(i)) => (s, i),
        (Err(e), _) | (_, Err(e)) => return Invalid(e),
    };
    let issuer_name = issuing_ca.cert.tbs_certificate.issuer.clone();
    let Some(root) = anchors
        .iter()
        .filter_map(|a| Parsed::new(a).ok())
        .find(|a| a.cert.tbs_certificate.subject == issuer_name)
    else {
        return ChainOutcome::UnknownAnchor {
            signer: Box::new(signer),
            issuing_ca: Box::new(issuing_ca),
            issuer_name: issuer_name.to_string(),
        };
    };

    for (cert, must_be_ca) in [(&signer, false), (&issuing_ca, true), (&root, true)] {
        match cert.is_ca() {
            Err(e) => return Invalid(e),
            Ok(is_ca) if is_ca != must_be_ca => {
                return Invalid(format!(
                    "{}: basic constraints say CA={is_ca}, expected CA={must_be_ca}",
                    cert.cn()
                ));
            }
            Ok(_) => {}
        }
    }
    for (cert, issuer) in [(&signer, &issuing_ca), (&issuing_ca, &root), (&root, &root)] {
        if let Err(e) = cert.signed_by(issuer) {
            return Invalid(e);
        }
    }
    for cert in [&signer, &issuing_ca, &root] {
        if !cert.valid_at(at_unix) {
            return ChainOutcome::NotValidAt(format!(
                "{} is not valid at the development time {at_unix}",
                cert.cn()
            ));
        }
    }
    ChainOutcome::Valid {
        signer: Box::new(signer),
        issuing_ca: Box::new(issuing_ca),
        root: Box::new(root),
    }
}
