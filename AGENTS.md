# Contributor instructions

- Read README.md and the relevant design documents before editing.
- Support an Apple ARI revision only with conformance evidence: real files, and agreement with an independent implementation or an Apple specification. Label reverse-engineered profiles as observed.
- Unknown versions, layouts, and containers fail closed. Never treat missing evidence, including unchecked revocation, as success except where a named policy states it.
- Keep Apple format, library, ABI, schema, policy, and trust-data versions separate.
- Keep core verification deterministic and offline. Bound attacker-controlled work.
- Use plain, factual writing. No em dashes or AI filler.
- Use the owner-approved logo. Do not generate or redesign artwork unless requested.
- Keep the README header consistent with shoon/fv-ssh-unlock: centered logo, title, summary, and badges for license, documentation, sponsorship, and applicable CI or development status.
- Use Apache-2.0 SPDX headers and DCO sign-off. Run the relevant CI checks.
- Do not publish packages or claim audit coverage without the documented release gates.
