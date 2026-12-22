# Built-in trust anchor

`apple-prove-ml-dsa-rsa-root-ca-g1.der` is the root that anchors Apple
Reference Image certificate chains.

| Field | Value |
| --- | --- |
| Subject | C=US, O=Apple Inc., CN=Apple Prove ML-DSA RSA Root CA G1 |
| Algorithm | id-MLDSA87-RSA3072-PSS-SHA512 (1.3.6.1.5.5.7.6.52) |
| Validity | 2026-03-18 to 2046-03-13 |
| SHA-256 | `8d7224ae1ccb6163201ebcbb9bb43907bd3491ccde20e0c711960ca8af358a5b` |

Provenance: Apple has not published this certificate on its certificate
authority pages as of 2026-12-22. The Privacy Preserving Systems Lab recovered
it from the iOS 27.1 certificate bundle and ships it in
[pps-lab/reference-image-verifier-js](https://github.com/pps-lab/reference-image-verifier-js)
(`src/anchors.ts`, release 0.3.0). OpenARI took the DER from that file,
checked the fingerprint above, checked its composite self-signature with
`openari-crypto`, and confirmed it anchors the chain of a real iPhone 18 Pro
Reference Image.

The fingerprint is pinned in `APPLE_PROVE_ROOT_SHA256` and tested. Replace the
anchor with `Verifier::with_trust_anchors` or `openari verify --trust-anchor`.
Changing the built-in file is a release-noted change.
