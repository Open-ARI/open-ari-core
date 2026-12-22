// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ncdents, LLC.
//! Reads Apple's MakerNote tag 0x0063, which is 8 in developed Reference
//! Images (observed by PPS Lab). The tag is unsigned and outside the signed
//! reference JPEG, so it only explains why evidence is missing; it never
//! affects a verification decision.

const EXIF_IFD: u16 = 0x8769;
const MAKER_NOTE: u16 = 0x927c;
const REFERENCE_FLAG: u16 = 0x0063;
const MAX_ENTRIES: usize = 512;

#[derive(Clone, Copy)]
struct Tiff<'a> {
    data: &'a [u8],
    little: bool,
}

impl Tiff<'_> {
    fn uint(&self, at: usize, n: usize) -> Option<u64> {
        let b = self.data.get(at..at.checked_add(n)?)?;
        let fold = |a: u64, &x: &u8| a << 8 | u64::from(x);
        Some(if self.little {
            b.iter().rev().fold(0, fold)
        } else {
            b.iter().fold(0, fold)
        })
    }

    /// Finds `tag` in the IFD at `ifd`; returns (type, count, entry offset).
    fn entry(&self, ifd: usize, tag: u16) -> Option<(u16, u32, usize)> {
        let count = (self.uint(ifd, 2)? as usize).min(MAX_ENTRIES);
        (0..count).find_map(|k| {
            let at = ifd + 2 + 12 * k;
            (self.uint(at, 2)? as u16 == tag)
                .then(|| {
                    Some((
                        self.uint(at + 2, 2)? as u16,
                        self.uint(at + 4, 4)? as u32,
                        at,
                    ))
                })
                .flatten()
        })
    }
}

/// The value of Apple MakerNote tag 0x0063, given TIFF bytes from an Exif block.
pub(crate) fn reference_flag(tiff: &[u8]) -> Option<u64> {
    let little = match tiff.get(..4)? {
        b"II*\0" => true,
        b"MM\0*" => false,
        _ => return None,
    };
    let t = Tiff { data: tiff, little };
    let ifd0 = t.uint(4, 4)? as usize;
    let (_, _, exif_at) = t.entry(ifd0, EXIF_IFD)?;
    let exif = t.uint(exif_at + 8, 4)? as usize;
    let (_, len, note_at) = t.entry(exif, MAKER_NOTE)?;
    let start = t.uint(note_at + 8, 4)? as usize;
    let note = tiff.get(start..start.checked_add(len as usize)?)?;
    if !note.starts_with(b"Apple iOS\0") {
        return None;
    }
    let n = Tiff {
        data: note,
        little: note.get(12..14)? == b"II",
    };
    let (kind, count, at) = n.entry(14, REFERENCE_FLAG)?;
    match (kind, count) {
        (3, 1) => n.uint(at + 8, 2),
        (4, 1) => n.uint(at + 8, 4),
        // LONG8 does not fit in the entry; its offset is relative to the MakerNote.
        (16, 1) => n.uint(n.uint(at + 8, 4)? as usize, 8),
        _ => None,
    }
}
