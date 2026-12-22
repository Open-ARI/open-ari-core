// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ncdents, LLC.
//
// Differential check: run PPS Lab's independent verifier (npm
// `reference-image`) on OpenARI's published conformance vectors and compare
// its results with the expectations OpenARI records in manifest.json.
// Exits 1 on any hard disagreement.
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyReferenceImage, VERSION } from "reference-image";

const here = dirname(fileURLToPath(import.meta.url));
const vectors = join(here, "..", "vectors", "reference-image");
const manifest = JSON.parse(readFileSync(join(vectors, "manifest.json"), "utf8"));
const anchor = new Uint8Array(readFileSync(join(vectors, manifest.trust_anchor)));
const now = new Date(manifest.evaluation_time_unix * 1000);

// What PPS Lab's verdict must be for each OpenARI outcome.
//   verified                      -> "pass", same combined hash
//   rejected                      -> anything but "pass"
//   reference_image_missing,
//   no_reference_image            -> "not-reference-image"
//   unsupported_evidence          -> informational: OpenARI fails closed on
//                                    unknown format versions by design
function expectation(c) {
  if (c.decision === "verified") return { hard: true, ok: (s) => s === "pass", want: "pass" };
  if (c.decision === "rejected") return { hard: true, ok: (s) => s !== "pass", want: "not pass" };
  if (c.reason === "reference_image_missing" || c.reason === "no_reference_image")
    return { hard: true, ok: (s) => s === "not-reference-image", want: "not-reference-image" };
  return { hard: false, ok: () => true, want: "any (informational)" };
}

let failures = 0;
console.log(`reference-image ${VERSION} against ${manifest.cases.length} OpenARI vectors`);
console.log(`trust anchor ${manifest.trust_anchor}, evaluation time ${now.toISOString()}\n`);
for (const c of manifest.cases) {
  const bytes = new Uint8Array(readFileSync(join(vectors, c.file)));
  const { report } = await verifyReferenceImage(bytes, {
    fileName: c.file,
    now,
    trustAnchors: [anchor],
  });
  const status = report.verdict.status;
  const exp = expectation(c);
  const problems = [];
  if (!exp.ok(status)) problems.push(`verdict ${status}, expected ${exp.want}`);
  const theirs = report.hashing?.combinedHash ?? null;
  if (c.combined_hash && theirs && theirs.toLowerCase() !== c.combined_hash)
    problems.push(`combined hash differs: ${theirs.slice(0, 16)}… vs ${c.combined_hash.slice(0, 16)}…`);
  if (c.decision === "verified" && theirs === null) problems.push("no combined hash reported");

  const hard = exp.hard && problems.length > 0;
  if (hard) failures++;
  const mark = hard ? "FAIL" : problems.length ? "note" : "ok  ";
  console.log(`${mark}  ${c.file.padEnd(28)} openari=${`${c.decision}/${c.reason}`.padEnd(48)} pps=${status}`);
  for (const p of problems) console.log(`      ${p}`);
  if (hard) for (const r of report.verdict.reasons) console.log(`      pps: ${r}`);
}
console.log(`\n${failures === 0 ? "No" : failures} hard disagreement${failures === 1 ? "" : "s"}.`);
process.exit(failures === 0 ? 0 : 1);
