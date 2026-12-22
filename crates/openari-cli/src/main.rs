// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ncdents, LLC.
use clap::{Parser, Subcommand};
use openari_core::{
    DEFAULT_MAX_INPUT_BYTES, Decision, Verifier, capabilities,
    structure::{StructureLimits, describe},
};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::PathBuf,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Parser)]
#[command(
    name = "openari",
    version,
    about = "Offline Apple Reference Image verification. Revocation is not checked."
)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print supported format versions, containers, and policies as JSON.
    Capabilities,
    /// Report the container and the Reference Image format version, if present.
    Inspect { file: PathBuf },
    /// List JPEG segments, TIFF/DNG directories, or ISOBMFF/HEIC boxes with
    /// offsets, lengths, and SHA-256 digests.
    Structure { file: PathBuf },
    /// Verify an Apple Reference Image offline and print a JSON report.
    /// Exit status: 0 verified, 1 rejected, 3 indeterminate, 2 usage or I/O error.
    Verify {
        file: PathBuf,
        /// DER root certificate to trust instead of the built-in Apple Prove
        /// root. Repeat for several.
        #[arg(long = "trust-anchor")]
        trust_anchors: Vec<PathBuf>,
        /// Use openari.strict/1, which requires a revocation check. No
        /// revocation source exists yet, so this never verifies.
        #[arg(long)]
        strict: bool,
    },
    /// Write the embedded reference JPEG, the object the signature covers, to
    /// OUTPUT without verifying it.
    Reference { file: PathBuf, output: PathBuf },
}

fn read_bounded(path: &PathBuf) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err("input must be a regular file".into());
    }
    let mut input = Vec::new();
    file.take(DEFAULT_MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut input)?;
    if input.len() > DEFAULT_MAX_INPUT_BYTES {
        return Err("input exceeds the 64 MiB limit".into());
    }
    Ok(input)
}

fn run(args: Args) -> Result<u8, Box<dyn std::error::Error>> {
    let (output, status) = match args.command {
        Command::Capabilities => (serde_json::to_vec_pretty(&capabilities())?, 0),
        Command::Inspect { file } => (
            serde_json::to_vec_pretty(&Verifier::default().inspect(&read_bounded(&file)?)?)?,
            0,
        ),
        Command::Structure { file } => (
            serde_json::to_vec_pretty(&describe(
                &read_bounded(&file)?,
                &StructureLimits::default(),
            )?)?,
            0,
        ),
        Command::Verify {
            file,
            trust_anchors,
            strict,
        } => {
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let mut verifier = Verifier::default().with_evaluation_time(now);
            if !trust_anchors.is_empty() {
                let anchors = trust_anchors
                    .iter()
                    .map(fs::read)
                    .collect::<Result<Vec<_>, _>>()?;
                verifier = verifier.with_trust_anchors(anchors)?;
            }
            if strict {
                verifier = verifier.strict();
            }
            let report = verifier.verify(&read_bounded(&file)?)?;
            let status = match report.decision {
                Decision::Verified => 0,
                Decision::Rejected => 1,
                _ => 3,
            };
            (serde_json::to_vec_pretty(&report)?, status)
        }
        Command::Reference { file, output } => {
            let Some(jpeg) = Verifier::default().reference_jpeg(&read_bounded(&file)?)? else {
                return Err("the file carries no readable reference image".into());
            };
            fs::write(&output, &jpeg)?;
            (
                serde_json::to_vec_pretty(&serde_json::json!({
                    "written": output.display().to_string(),
                    "bytes": jpeg.len(),
                    "verified": false,
                }))?,
                0,
            )
        }
    };
    let mut stdout = io::stdout().lock();
    stdout.write_all(&output)?;
    stdout.write_all(b"\n")?;
    Ok(status)
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("openari: {error}");
            ExitCode::from(2)
        }
    }
}
