# Format status

Last reviewed: 2026-12-22. Supported Apple ARI revision: **1.3, observed
profile**: JPEG exports (confirmed on a real file) and HEIC (unconfirmed).

Apple has published a design description, user documentation, and a viewing
API, but no file format specification, certificates, revocation list format,
or test images. On 2026-11-02 the Privacy Preserving Systems Lab (PPS Lab,
University of Toronto) published a reverse-engineered description of the
format and an MIT-licensed verifier. OpenARI implements the JPEG profile
independently and agrees with that verifier on a real iPhone 18 Pro file.
Revocation remains unavailable offline.

Confidence labels: **documented** means stated by Apple. **Observed** means
seen in Apple-published code or a third-party sample, not stated as a format
rule. **Unresolved** means no usable evidence yet. Observed encodings do not
become normative because one source uses them.

## Sources reviewed

| Source | Date | Retrieved | What it establishes |
| --- | --- | --- | --- |
| [Apple Security Research: Apple Reference Image](https://security.apple.com/blog/apple-reference-image/) | 2026-09-15 | 2026-10-31 | Capture, development, signing, time, and revocation design (documented) |
| [Apple Support 128064](https://support.apple.com/en-us/128064) | 2026-09-17 | 2026-10-31 | Storage sizes, sharing and transfer behavior, network needs (documented) |
| [iPhone User Guide: view reference images](https://support.apple.com/guide/iphone/view-reference-images-iphwvm89mgxhnqr/ios) | 2026 | 2026-10-31 | Deferred development when offline, transfer settings (documented) |
| [Apple Newsroom: iPhone 18 Pro](https://www.apple.com/newsroom/2026/09/apple-debuts-iphone-18-pro-and-iphone-18-pro-max/) | 2026-09-09 | 2026-10-31 | Third-party APIs are for viewing (documented) |
| [PhotoKit `PHReferenceImageInfo`](https://developer.apple.com/documentation/photos/phreferenceimageinfo) | 2026 | 2026-10-31 | Detection API accepts HEIC, JPEG, or DNG files (documented) |
| [apple/security-pcc](https://github.com/apple/security-pcc), release "Private Cloud Compute 2026-10-23" | 2026-10-23 | 2026-10-31 | Signing-service algorithm identifier and API shape (observed) |
| [draft-ietf-lamps-pq-composite-sigs-13](https://github.com/lamps-wg/draft-composite-sigs/tree/draft-ietf-lamps-pq-composite-sigs-13) | 2025-10-21 | 2026-10-31 | Composite ML-DSA construction, sizes, OIDs, test vectors |
| [PPS Lab: Verifying Apple Reference Images](https://pps-lab.com/blog/verifying-apple-reference-image/) | 2026-11-02 | 2026-12-22 | Carrier, JUMBF boxes, hash tree, signature and certificate encoding (observed from iOS 27.0.1) |
| [pps-lab/reference-image-verifier-js](https://github.com/pps-lab/reference-image-verifier-js) 0.3.0 | 2026-11-03 | 2026-12-22 | Independent implementation; source of the Apple Prove root certificate |
| PPS Lab example image `IMG_0104.jpeg`, SHA-256 `284b52b1…945005` | 2026-11-03 capture | 2026-12-22 | Real iPhone 18 Pro, iOS 27.0.1 JPEG export; verified by both implementations |

Secondary sources are listed under [Unconfirmed claims](#unconfirmed-claims).
The apple/security-pcc material is under a restrictive Apple license. OpenARI
records facts about it and does not copy or redistribute its code.

## What Apple documents

**Capture (secure digital negative).**

- Each image sensor generates an ECDSA P-256 key pair at manufacture. A
  factory certificate authority certifies the public key and records it in
  the device hardware manifest. The Secure Enclave has a separate key certified
  by Apple's Basic Attestation Authority (BAA) under another CA. A third CA
  signs the device manifest that binds the sensor key and Secure Enclave key.
- In Reference mode the sensor accepts one input from the OS: a SHA-256 digest
  of the latest timestamp token, the device manifest, and the secure boot
  manifest. The sensor embeds it "at a fixed location in the captured frame's
  metadata" and signs it with the pixels.
- The Secure Enclave signs a commitment to the sensor signature together with
  OS-derived metadata (digital zoom, exposure, lens parameters).
- The negative is stored in DNG format, linked to the conventional photo. It
  contains the pixels, both signatures, the timestamps, the metadata, the device
  manifest, and the secure boot manifest. It can be shared undeveloped.

**Capture time.**

- Lower bound: an RFC 3161 timestamp token from Apple's timestamp service,
  signed with ECDSA P-256 over SHA-256, delivered with the APNs heartbeat
  (about every 15 minutes on average). The device keeps the latest one.
- Upper bound: a second RFC 3161 token over a SHA-256 commitment to the Secure
  Enclave signature, requested after capture. If the device is offline, a
  background process inserts it later.
- During development, if the lower bound fails verification PCC substitutes
  2026-03-31. If the upper bound is missing or invalid PCC substitutes the
  development time. A verifier must therefore report whether each bound is a
  verified token or a substitute.

**Development and the reference image.**

- Development requires a network connection and runs in Private Cloud Compute.
  PCC verifies the sensor, Secure Enclave, and manifest chains and checks that
  the sensor and Secure Enclave belong to one device.
- PCC computes a confidence score with a model whose weights are not published,
  develops the image, compresses it as JPEG, and hashes the JPEG. That hash is
  the value signed and "supplies the bits used for the photo GUID".
- A companion service records the GUID, hash, score, and sensor ID and checks
  sensor revocation. Apple's signing service then signs the commitment with
  the composite MLDSA87-RSA-3072-PSS-SHA512 scheme. The signature is embedded
  in the JPEG.
- The developed negative moves to Recently Deleted and is purged after 30 days
  unless recovered.

**Verification on Apple devices.** When displayed, the client verifies the
final signature on the JPEG and checks that its photo GUID is not on the
current revocation list. Apple devices fetch revocation lists on a regular
cadence and check locally.

**Distribution.** Users choose whether to include the reference image when
sharing. "Transfer Reference Image" includes the data when copying to a Mac or
PC. Viewing requires iOS 27, iPadOS 27, or macOS 27. Approximate sizes:
undeveloped data 8 to 10 MB (12 or 24 MP) or 35 to 40 MB (48 MP); developed
data about 3 MB or 7 to 8 MB. An undeveloped negative may include the device
serial number and the full frame regardless of zoom.

**Platform API.** `PHReferenceImageInfo(fileURL:)` accepts a HEIC, JPEG, or DNG
file, and `imageContainsReferenceImageData` reports whether Reference Image data
is present. `photosReferenceImageViewer` presents Apple's viewer. Its completion
returns `Result<PHAsset, Error>` and exposes no verification outcome.

## Observed JPEG profile (format version 1.3)

Observed by PPS Lab and confirmed by OpenARI on the sample above:

1. **Carrier.** The outer JPEG holds APP3 segments whose payload starts with
   `tag:apple.com,2025:chunked_binary_metadata:tag:apple.com,2025:photo:metadata:provenance:processedimage`
   and a NUL, then `u16 sequence` (from 1) and `u16 total`. Concatenated in
   order, they give a 4-byte field (0 in all observed files) followed by the
   reference JPEG. The sample has 46 chunks and a 2705x2029 reference JPEG.
   Apple's MakerNote tag 0x0063 is 8 in developed Reference Images; OpenARI
   reads it to report `reference_image_missing` when the data was stripped.
   In a HEIC, the reference JPEG is instead a `uri ` item with item URI
   `tag:apple.com,2025:photo:metadata:provenance:processedimage`, stored
   without the 4-byte field and linked to the primary image by `cdsc`
   (described by PPS Lab; OpenARI has no real HEIC sample).
2. **Boxes.** The reference JPEG has three APP11 segments with JUMBF `uuid`
   boxes: a header (`3c32166f-…`) whose bytes 4 to 8 hold the format version
   1.3, timestamps (`1c4f261e-…`), and the signature box (`62030736-…`).
3. **Signed bytes.** With the signature box's whole APP11 segment as S, and
   the signature length field plus signature DER excluded from it:
   `SHA-512(SHA-512(before S) || SHA-512(S minus excluded) || SHA-512(after S))`.
   The certificates and development time are signed; only the signature is not.
4. **Signature.** A DER `SEQUENCE { version {1,0}, OCTET STRING }` holding a
   5011-byte composite `id-MLDSA87-RSA3072-PSS-SHA512` signature (OID
   1.3.6.1.5.5.7.6.52, draft 13) over the 64-byte combined hash, used as the
   pre-hash, with an empty context.
5. **Certificates.** A DER `SEQUENCE { version {1,0}, algorithm, certificates }`
   with the signer ("Apple Prove ML-DSA RSA Signer") and "Apple Prove ML-DSA
   RSA Issuing CA 1 - G1". Both, and the root "Apple Prove ML-DSA RSA Root CA
   G1", use the same composite algorithm. Apple has not published the root;
   PPS Lab recovered it from the iOS 27.1 trust bundle.
6. **Times.** The timestamps box holds three Unix times. In the sample they
   are 13:23:38, 13:38:56, and 14:06:17 UTC on 2026-11-03; the third equals
   the development time in the signature trailer. The photo's Exif capture
   time, 14:36:24 at UTC+01:00 (13:36:24 UTC), falls between the first two. OpenARI reports the first two as
   the capture interval, labeled as an observed interpretation.

## Evidence register

| Requirement | Evidence | Status |
| --- | --- | --- |
| Version detection | Header box version 1.3 in all observed files | Observed; other versions fail closed |
| Container placement | APP3 chunks in JPEG exports; a `uri ` item in HEIC | JPEG confirmed on a real file; HEIC implemented from PPS Lab's description, synthetic tests only |
| Signed bytes | Three-part SHA-512 tree with the signature excluded | Observed; two implementations agree on real data |
| Composite verification | Draft-13, empty context, combined hash as pre-hash | Observed; matches Apple's PCC identifier `MLDSA87_RSA3072_PSS_SHA512_DR13` |
| Trust | Three-certificate composite chain to "Apple Prove ML-DSA RSA Root CA G1" | Observed; root recovered from iOS, not published by Apple |
| Capture bounds | Three signed Unix times | Values observed; meaning inferred from one sample |
| Revocation | PPS Lab reports iOS checks a per-photo digest with an Apple service. Apple's write-up describes on-device lists | Not available offline; mechanism disputed |
| HEIC | `uri ` item linked with `cdsc`, file-offset `iloc` extents | Implemented, unconfirmed; other construction methods fail closed |
| DNG negative | Contents documented by Apple; layout unknown | Not implemented |
| Conformance | One real JPEG sample, not redistributable yet; ten published synthetic vectors (`tests/vectors/reference-image`) signed with the IETF test key, checked in CI against pps-lab/reference-image 0.3.0 | Partial |

Each future finding must include a source URL or sample hash, retrieval date,
revision, provenance, and confidence. Store no invented Apple version number,
segment name, or OID as a supported profile.

## Limits of an offline result

- **Revocation.** No list is published, so a revoked image still verifies
  offline. Reports always say `revocation: unavailable`; `openari.strict/1`
  refuses to verify for this reason.
- **What is signed.** The signature covers the embedded reference JPEG only.
  Editing the outer photo does not change the result, which is why Photos shows
  both for comparison.
- **Trust anchor.** The root comes from Apple's iOS trust bundle by way of PPS
  Lab, not from an Apple publication. Its fingerprint is pinned and its
  self-signature is checked.
- **Privacy.** A developed reference image carries Apple's service signature,
  not a device credential. An undeveloped negative carries device-unique
  certificates.

## Unconfirmed claims

| Claim | Source | Status |
| --- | --- | --- |
| Apple plans to publish documentation "next year" (written in 2026) so Windows, Android, and browsers can verify reference images | [c2paviewer.com](https://c2paviewer.com/articles/apple-reference-image-vs-c2pa) | No Apple source found. The newsroom release mentions only viewing APIs |
| Apple intends to support verification outside its ecosystem | [Tech Policy Press](https://www.techpolicy.press/will-apples-reference-image-feature-help-defend-against-ai-manipulation/), author briefed by Apple | Stated intention, no detail |
| iOS rejects provenance developed more than five years ago | PPS Lab verifier notes | Not checked by OpenARI |

As of 2026-12-22 the only other public verifier is PPS Lab's. ExifTool 13.70
(2026-12-21) does not decode Reference Image data. No other public sample
files were found.

## Compatibility matrix

| Apple format | Detect | Inspect payload | Verify | Trust | Revocation |
| --- | --- | --- | --- | --- | --- |
| 1.3, JPEG export (`apple-ari/jpeg-app3/spec-1.3`) | Yes | Yes | Yes | Pinned Apple Prove root | Unavailable |
| 1.3, HEIC (`apple-ari/heic-item/spec-1.3`, unconfirmed) | Yes | Yes | Yes | Pinned Apple Prove root | Unavailable |
| DNG negative | No | Structure listing only | No | No | No |
| Other versions | Version reported | No | Fails closed (`unsupported_evidence`) | No | No |

Add actual revision identifiers only after their meaning is confirmed. Every
entry must name fixtures, supported algorithms, and remaining limitations.

OpenARI will verify evidence made available by Apple's system. It will not
recreate Apple's capture hardware, private signing service, or PCC confidence
assessment. A future application receipt is an OpenARI verification receipt,
not a new Apple attestation.
