# Changelog

## Unreleased

- Update `rsa` to 0.10.0 and `sha2` to 0.11. This resolves RUSTSEC-2023-0071, so
  the audit exception is removed. OpenARI only verifies with public keys and was
  not exposed to that advisory.
- Add tests that forged certificate chains copying the Apple root's name are
  refused. This is the flaw fixed in pps-lab/reference-image 0.3.1. OpenARI was
  not affected, because it takes the root only from the configured trust anchors.
- Add a Differential workflow that runs pps-lab/reference-image 0.3.1, pinned
  with integrity hashes, on the published vectors and fails on any
  disagreement in verdict or combined hash.
- Verify HEIC Reference Images: find the `uri ` provenance item through `iinf`,
  read it through file-offset `iloc` extents, and report whether `iref` links
  it to the primary image. Marked `confirmed_on_real_files: false` until a
  real Apple HEIC confirms the layout.
- New reason `reference_image_missing` when Apple's MakerNote (0x0063 = 8)
  shows a developed Reference Image whose signed data was removed. Reports
  include `inspection.apple_reference_flag`, `evidence.carrier`, and
  `evidence.describes_primary_item` (additive schema 2 fields).
- Publish ten synthetic conformance vectors with expected results in
  `tests/vectors/reference-image`.
- Verify Apple Reference Image JPEG exports offline (format 1.3, observed
  profile): reassemble the embedded reference JPEG, recompute Apple's SHA-512
  hash tree, verify the composite ML-DSA-87 + RSA-3072-PSS signature, and
  validate the certificate chain to the pinned Apple Prove root at the signed
  development time. Cross-checked against pps-lab/reference-image on a real
  iPhone 18 Pro file.
- Breaking: verification report schema 2 (`schemas/verification-report-v2.json`).
  New decisions `verified` and `rejected`, reason codes, evidence summary,
  capture interval, and limitations. Policy IDs `openari.offline/1` (default)
  and `openari.strict/1` replace `openari.pre-spec/1`.
- `openari verify` exits 0 verified, 1 rejected, 3 indeterminate; adds
  `--trust-anchor` and `--strict`. New `openari reference` writes the signed
  reference JPEG.
- Revocation is never checked offline and is reported as `unavailable`. HEIC
  and DNG files return `container_not_supported`.

- Add `openari structure` and `openari_core::structure`: bounded listings of JPEG
  segments, TIFF/DNG directories, and ISOBMFF/HEIC boxes and items, with a
  separate report schema (`schemas/structure-report-v1.json`) and fuzz target.
- Add `openari-crypto` with composite ML-DSA-87 + RSA-3072-PSS-SHA512 verification
  per draft-ietf-lamps-pq-composite-sigs-13, tested against the IETF vector.
  It is not connected to `verify`.
- Add `openari_crypto::rfc3161`: offline verification of RFC 3161 timestamp
  tokens signed with ECDSA P-256 against a caller-supplied certificate, with
  OpenSSL-generated fixtures and a fuzz target.
- Record Apple's published Reference Image design and the PCC signing-service
  identifier in the format evidence register. No Apple revision is supported.
- Add the dependency review and a scoped RUSTSEC-2023-0071 exception.
- Update serde_json to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659), and replace yanked serde 1.0.229 and ecdsa 0.17.0.

- Name the CLI executable `openari` and its Rust package `openari-cli`.
- Name the native library target `openari_ffi` to avoid Windows debug-symbol collisions.

- Add the Rust workspace, bounded container hints, JSON reports, and CLI.
- Add an experimental versioned C interface and C consumer test.
- Document format research, compatibility, security, upload integration, and performance plans.
- No Apple ARI revision is supported; verification remains indeterminate.
