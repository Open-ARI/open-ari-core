# Reference Image conformance vectors

Synthetic files in the observed Apple Reference Image format 1.3 layout, for
testing any verifier. They are **not Apple data**: every file is signed with
the published IETF `draft-ietf-lamps-pq-composite-sigs-13` test key
(`id-MLDSA87-RSA3072-PSS-SHA512`) under a test chain, so they verify only with
`test-root.der` as the trust anchor, never with the Apple Prove root.

`manifest.json` lists each file with its SHA-256, the expected OpenARI
decision and reason under `openari.offline/1` at `evaluation_time_unix`, and
the combined hash Apple's hash tree yields. The decisions map to other tools
as follows: `verified` should pass, `rejected` should fail, and
`indeterminate` means the evidence is absent or unsupported.

| File | Expected |
| --- | --- |
| `valid.jpg`, `valid.heic`, `valid-split-extents.heic` | verified |
| `tampered-reference.jpg`, `tampered-reference.heic` | rejected: one pixel byte of the reference JPEG changed |
| `stripped.jpg`, `stripped.heic` | indeterminate: MakerNote 0x0063 = 8, reference image removed |
| `unsupported-version.jpg` | indeterminate: header declares 1.4 |
| `duplicate-signature-box.jpg` | rejected: ambiguous evidence |
| `expired-signer.jpg` | rejected: signer expired before development |

CI runs PPS Lab's verifier on these files and requires agreement; see
`tests/differential`. The HEIC files follow the layout PPS Lab describes; OpenARI has not yet seen
a real Apple HEIC, so they test container handling, not Apple conformance.

Regenerate with
`OPENARI_WRITE_VECTORS=1 cargo test -p openari-core --test ari_vectors -- --ignored`.
Signatures are randomized, so every file changes; review the manifest diff.

License: Apache-2.0, except that the signing key is the IETF test key covered
by the notice in `THIRD_PARTY_NOTICES.txt`.
