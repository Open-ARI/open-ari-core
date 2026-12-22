# Differential testing

`compare.mjs` runs PPS Lab's independent verifier,
[`reference-image`](https://github.com/pps-lab/reference-image-verifier-js)
(MIT), on the published conformance vectors in `../vectors/reference-image`
and checks that both implementations agree:

| OpenARI result | PPS Lab verdict required |
| --- | --- |
| `verified` | `pass`, with the same combined hash |
| `rejected` | anything but `pass` |
| `reference_image_missing`, `no_reference_image` | `not-reference-image` |
| `unsupported_evidence` | none; reported for information, because OpenARI fails closed on unknown format versions |

Where both compute Apple's combined hash, the values must match.

The verifier version and its dependencies are pinned with integrity hashes in
`package-lock.json`. CI installs them with `npm ci --ignore-scripts`, so no
package install scripts run. Dependabot proposes updates weekly; each update
is tested by this job before it can merge.

Run locally with Node 20 or later:

```sh
npm ci --ignore-scripts
node compare.mjs
```
