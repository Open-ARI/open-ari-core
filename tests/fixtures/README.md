# Fixtures

The committed corpus contains hex-encoded synthetic prefixes, not photographs
or valid image files. It checks that malformed and unrelated input never
verifies. Positive end-to-end coverage uses synthetic Reference Images built in
the observed layout and signed with the IETF draft-13 test key
(`crates/openari-core/tests/ari_synthetic.rs`).

Published conformance vectors, including HEIC and stripped files, are in
`tests/vectors/reference-image` with their own manifest.

Real Apple files are not committed because redistribution rights have not been
granted. `crates/openari-core/tests/ari_real.rs` checks them when
`OPENARI_REAL_SAMPLES` points at a directory holding them, against values from
an independent implementation (pps-lab/reference-image). The first is
`IMG_0104.jpeg`, SHA-256
`284b52b1f33243d3020527c50487f33bd8b428fbc7455708eb4df3ecca945005`, the example
image from PPS Lab's "Verifying Apple Reference Images" (2026-11-02).

`schema.json` defines the manifest format. `manifest.json` pins each input by
SHA-256 and records expected results. The Python check verifies corpus integrity
and runs every case through the CLI. It is not a general JSON Schema validator.

Future cases need independently established per-stage outcomes, real format IDs,
evaluation time, trust/revocation snapshots, provenance, redistribution rights,
and corpus revision. Null context here means no such checks are implemented.
Never mix synthetic test roots with production anchors. Large licensed corpora
can move to immutable corpus releases without requiring Git submodules.
