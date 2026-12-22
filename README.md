<p align="center">
  <a href="https://openari.org"><img src="assets/openari-logo.png" alt="OpenARI mosaic logo" width="128" height="128"></a>
</p>

<h1 align="center">OpenARI</h1>

<p align="center">
  Independent open-source tools for Apple Reference Image.
</p>

<p align="center">
  <a href="https://github.com/open-ari/open-ari-core/actions/workflows/ci.yml"><img src="https://github.com/open-ari/open-ari-core/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
  <a href="docs/format-status.md"><img src="https://img.shields.io/badge/status-pre--spec-orange" alt="Pre-spec development status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/open-ari/open-ari-core" alt="Apache 2.0 license"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.88%2B-000000?logo=rust&amp;logoColor=white" alt="Minimum supported Rust version: 1.88"></a>
  <a href="https://openari.org"><img src="https://img.shields.io/badge/docs-openari.org-007D79" alt="OpenARI documentation"></a>
  <a href="https://github.com/sponsors/shoon"><img src="https://img.shields.io/badge/Sponsor-shoon-EA4AAA?logo=githubsponsors&amp;logoColor=white" alt="Sponsor shoon on GitHub"></a>
</p>

OpenARI is building a shared verification engine for applications that accept
image uploads, forensic tools, and language libraries. This repository contains
the Rust core, the `openari` CLI, and an experimental C interface.

**Development status:** `openari verify` checks Apple Reference Image JPEG
exports offline: the composite ML-DSA-87 + RSA-3072-PSS signature, Apple's hash
tree over the embedded reference image, and the certificate chain to the Apple
Prove root. The format profile (version 1.3) is observed, not documented by
Apple. It follows the reverse-engineering by the
[Privacy Preserving Systems Lab](https://pps-lab.com/blog/verifying-apple-reference-image/)
and agrees with their verifier on a real iPhone 18 Pro file
([format status](docs/format-status.md)).

Limits:
- **Revocation is not checked.** Apple's revocation data is not available
  offline. Reports say `revocation: unavailable`.
- **The signature covers the embedded reference image, not the photo people
  see.** Compare the two, or use `openari reference` to extract it.
- **HEIC support is unconfirmed on real files.** It follows PPS Lab's
  description and is tested on synthetic files; reports mark it with
  `confirmed_on_real_files: false`.
- Undeveloped DNG negatives are not verified.

When a photo's Apple MakerNote says it had a Reference Image but the signed
data is gone, usually removed by a sharing app, the reason is
`reference_image_missing`. Synthetic conformance vectors for other
implementations are in [`tests/vectors/reference-image`](tests/vectors/reference-image/README.md).

No security audit has occurred.

This project is not affiliated with or endorsed by Apple. See [TRADEMARKS.md](TRADEMARKS.md).

Independent camera signing is planned separately in
[OpenARI Capture](https://github.com/open-ari/open-ari-capture). That repository is
an architecture-only scaffold with its own capture profiles and trust model.
It cannot issue Apple ARI attestations.

## Try it

Requires the Rust toolchain in `rust-toolchain.toml`.

```sh
cargo run -p openari-cli -- capabilities
cargo run -p openari-cli -- inspect photo.jpg
cargo run -p openari-cli -- structure photo.jpg
cargo run -p openari-cli -- verify photo.jpg
cargo run -p openari-cli -- reference photo.jpg reference.jpg
cargo test --workspace --locked
```

`verify` exits 0 when verified, 1 when rejected, 3 when indeterminate, and 2 on
usage or I/O errors. `--strict` requires a revocation check and so never
verifies today. `--trust-anchor root.der` replaces the built-in Apple root.

Input is limited to 64 MiB by default. The CLI accepts regular files and outputs
JSON. Inspection success means a report was produced, not that a valid image or
an ARI signature was verified. `structure` lists segments, directories, or boxes
with offsets and SHA-256 digests; its output can include identifying metadata
such as camera make and model. No file contents are uploaded anywhere.

## Documentation

| Guide | Contents |
| --- | --- |
| [Roadmap](docs/roadmap.md) | Milestones, dependencies, and acceptance criteria |
| [Format status](docs/format-status.md) | Published facts, missing details, and supported revisions |
| [Architecture](docs/architecture.md) | Core, providers, bindings, and evidence flow |
| [Versioning](docs/versioning.md) | Apple revisions, ABI, schemas, policy, and compatibility |
| [Verification policy](docs/verification-policy.md) | Decisions, trust, time, revocation, and attestation |
| [Security model](docs/threat-model.md) | Threats, limits, and review requirements |
| [Dependencies](docs/dependencies.md) | Licenses, crypto review, and advisory exceptions |
| [Upload integration](docs/upload-integration.md) | Admission control and application examples |
| [Performance](docs/performance.md) | Benchmarks, CPU acceleration, and batch processing |
| [Releases](docs/releases.md) | Artifact plans and release gates |
| [Bindings](bindings/README.md) | C ABI and language packaging plans |

## Contributing and security

Use Apache-2.0 licensing, SPDX source headers, and DCO-signed commits. Start with
[CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately using
[SECURITY.md](SECURITY.md). Repository CI checks the scaffold; it is not evidence
that Apple verification has been implemented or audited.

## Support development

[Sponsor Shaun Murphy](https://github.com/sponsors/shoon) to support OpenARI and
the other open-source projects he maintains.

## License

[Apache License 2.0](LICENSE). Copyright 2026 ncdents, LLC.
