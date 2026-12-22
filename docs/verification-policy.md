# Verification policy

Status: implemented for the observed JPEG profile. Two policies exist.

| Policy | `verified` requires | Revocation |
| --- | --- | --- |
| `openari.offline/1` (default) | Structure, image integrity, composite signature, and the chain to a configured trust anchor pass; development time not after the supplied evaluation time | Reported as `unavailable`; the report's `limitations` say so |
| `openari.strict/1` | Everything above plus a revocation check | No source exists, so the result is `indeterminate` with reason `revocation_unavailable` |

Results from a profile not yet confirmed on real files (currently HEIC) can
be `verified`, because a parsing error there can only make a genuine file fail
to verify. Such reports set `profile.confirmed_on_real_files` to false and add
a limitation. `reference_image_missing` reports a photo whose unsigned Apple
MakerNote says it had a Reference Image that is no longer present; it is
`indeterminate`, never evidence of forgery.

The chain is evaluated at the signed development time, so an image stays
verifiable after its signer certificate expires. Without a supplied evaluation
time, a development time in the future cannot be detected; the CLI supplies the
system clock.

## Decision contract

The intended report distinguishes verified, rejected, and indeterminate.
Only a complete, supported evaluation under an identified policy can produce
verified. `Result::Ok`, an FFI success code, or valid JSON only means evaluation
or serialization completed. A signature check alone is insufficient.

Record independent outcomes for structure, signed-image integrity, composite
signature, trust, capture-time evidence, and revocation. Attach stable reason
codes; human-readable text is not an API. Unsupported algorithms and missing
authoritative evidence remain indeterminate. Malformed supported evidence,
signature mismatch, invalid chains, and authenticated revocation reject.
An internally valid chain to an unconfigured root is `indeterminate`
(`unknown_trust_anchor`), so a future Apple root rotation does not read as forgery.

Do not infer that absent ARI evidence means an image is fake. Do not infer a
scene's truth, the photographer's identity, or an edited preview's authenticity
from a verified reference image. Bind results to the exact reference bytes.
The signature covers the embedded reference JPEG only; reports name it as the
signed object and give its SHA-256.

## Required report context

When implemented, include input digest and size, authenticated byte ranges,
actual Apple profile, engine/build and crypto provider identity, policy ID,
trust and revocation snapshot hashes/generations, supplied evaluation time,
capture interval with evidence provenance, freshness deadlines, and per-check
outcomes. Do not log raw pixels, device identifiers, or sensitive metadata.
Unavailable context is explicitly absent, never represented by invented values.

## Trust and time

Allow only profile-approved trust anchors, algorithms, key usages, constraints,
and certificate paths. An attacker-supplied certificate is evidence, not an
anchor. No network retrieval from untrusted certificate URLs or image metadata.
Define signing-time versus evaluation-time rules from the authoritative profile.
Certificate expiry must not be confused with an image or timestamp expiring.

Revocation snapshots require authenticated source, bounded parsing, generation
and freshness checks, atomic updates, and rollback protection where the format
allows it. Missing or stale revocation evidence cannot become 'not revoked'.
Offline policy reports exactly which snapshot was evaluated and its age.
Use a supplied trusted clock; detect unreasonable clock rollback in the updater.

Apple documents RFC 3161 tokens (ECDSA P-256, SHA-256) for both capture
bounds, and substitutes 2026-03-31 or the development time when a token fails
or is missing. Report each bound with its provenance: verified token,
documented substitute, or absent. A substitute is never a timestamp.

Apple derives the photo GUID from the hash of the developed JPEG. If Apple
publishes an authenticated revocation list, the GUID can be computed locally
and revocation checked offline without revealing which image is being viewed.

## Attestation and receipts

Apple capture attestation, verification of Apple evidence, and an OpenARI service
receipt are three separate claims. OpenARI cannot issue Apple capture attestations.
A future optional receipt signs the input digest, policy, complete evidence
context, decision, and validity interval with the operator's identity. Define
canonical serialization, replay semantics, audience binding where needed,
key rotation, revocation, and independent receipt verification before shipping.

Do not create a new centralized trust dependency for local verification. A
receipt must not remain valid indefinitely after its underlying evidence grows
stale. Cached decisions require the full input/profile/policy/trust/revocation/
provider context and expire no later than the relevant evidence deadline.
