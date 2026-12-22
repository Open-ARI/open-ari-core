// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ncdents, LLC.
//! HEIC carrier for the reference JPEG (ISO/IEC 23008-12 item structure).
//!
//! In a HEIC, the signed reference JPEG is a `uri ` item whose item URI is
//! `tag:apple.com,2025:photo:metadata:provenance:processedimage`, located with
//! `iloc` and linked to the primary image with a `cdsc` reference. The item
//! data is the reference JPEG itself. This layout is described by PPS Lab;
//! OpenARI has not yet confirmed it on a real HEIC file.

use super::{Carrier, CarrierKind, Extraction};

pub(crate) const PROVENANCE_URI: &[u8] =
    b"tag:apple.com,2025:photo:metadata:provenance:processedimage";

const MAX_BOXES: usize = 4096;
const MAX_ITEMS: usize = 4096;
const MAX_EXTENTS: usize = 1024;

#[derive(Clone, Copy, Debug)]
struct IsoBox {
    kind: [u8; 4],
    /// First payload byte, after the size and type fields.
    body: usize,
    end: usize,
}

fn be(b: &[u8], at: usize, n: usize) -> Option<u64> {
    let bytes = b.get(at..at.checked_add(n)?)?;
    Some(bytes.iter().fold(0u64, |a, &x| a << 8 | u64::from(x)))
}

fn boxes(b: &[u8], start: usize, end: usize) -> Result<Vec<IsoBox>, String> {
    let mut out = Vec::new();
    let mut at = start;
    while at < end {
        if out.len() >= MAX_BOXES {
            return Err(format!("more than {MAX_BOXES} boxes"));
        }
        let size32 = be(b, at, 4).ok_or("truncated box header")?;
        let kind: [u8; 4] = b
            .get(at + 4..at + 8)
            .ok_or("truncated box header")?
            .try_into()
            .map_err(|_| "truncated box header")?;
        let (size, header) = match size32 {
            0 => ((end - at) as u64, 8),
            1 => (be(b, at + 8, 8).ok_or("truncated 64-bit box size")?, 16),
            n => (n, 8),
        };
        let box_end = usize::try_from(size)
            .ok()
            .and_then(|s| at.checked_add(s))
            .filter(|&e| e <= end && size >= header as u64)
            .ok_or_else(|| {
                format!(
                    "box '{}' at {at} has invalid size {size}",
                    String::from_utf8_lossy(&kind)
                )
            })?;
        out.push(IsoBox {
            kind,
            body: at + header,
            end: box_end,
        });
        at = box_end;
    }
    Ok(out)
}

/// Version byte of a full box and the offset after version and flags.
fn full_box(b: &[u8], bx: &IsoBox) -> Result<(u8, usize), String> {
    let version = *b.get(bx.body).ok_or("truncated full box")?;
    if bx.body + 4 > bx.end {
        return Err("truncated full box".into());
    }
    Ok((version, bx.body + 4))
}

fn cstring(b: &[u8], at: usize, end: usize) -> (&[u8], usize) {
    let rest = b.get(at..end).unwrap_or(&[]);
    let len = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
    (&rest[..len], (at + len + 1).min(end))
}

#[derive(Clone, Debug)]
pub(crate) struct Item {
    pub id: u32,
    pub kind: [u8; 4],
    pub uri: Vec<u8>,
}

#[derive(Clone, Debug)]
struct Location {
    method: u8,
    data_reference: u16,
    extents: Vec<(u64, u64)>,
}

#[derive(Debug, Default)]
pub(crate) struct Meta {
    primary: Option<u32>,
    pub items: Vec<Item>,
    locations: Vec<(u32, Location)>,
    references: Vec<([u8; 4], u32, Vec<u32>)>,
}

fn parse_iinf(b: &[u8], bx: &IsoBox, meta: &mut Meta) -> Result<(), String> {
    let (version, at) = full_box(b, bx)?;
    let first = at + if version == 0 { 2 } else { 4 };
    for e in boxes(b, first.min(bx.end), bx.end)? {
        if &e.kind != b"infe" {
            continue;
        }
        if meta.items.len() >= MAX_ITEMS {
            return Err(format!("more than {MAX_ITEMS} items"));
        }
        let (v, mut at) = full_box(b, &e)?;
        if v < 2 {
            continue;
        }
        let id_size = if v == 2 { 2 } else { 4 };
        let id = be(b, at, id_size).ok_or("truncated infe")? as u32;
        at += id_size + 2; // item_protection_index
        let kind: [u8; 4] = b
            .get(at..at + 4)
            .ok_or("truncated infe")?
            .try_into()
            .map_err(|_| "truncated infe")?;
        let (_, after_name) = cstring(b, at + 4, e.end);
        let uri = if &kind == b"uri " {
            cstring(b, after_name, e.end).0.to_vec()
        } else {
            Vec::new()
        };
        meta.items.push(Item { id, kind, uri });
    }
    Ok(())
}

fn parse_iloc(b: &[u8], bx: &IsoBox, meta: &mut Meta) -> Result<(), String> {
    let (version, mut at) = full_box(b, bx)?;
    if version > 2 {
        return Err(format!("iloc version {version} is not supported"));
    }
    let sizes = be(b, at, 2).ok_or("truncated iloc")?;
    let offset_size = (sizes >> 12) as usize;
    let length_size = ((sizes >> 8) & 0xf) as usize;
    let base_size = ((sizes >> 4) & 0xf) as usize;
    let index_size = if version >= 1 {
        (sizes & 0xf) as usize
    } else {
        0
    };
    for size in [offset_size, length_size, base_size, index_size] {
        if !matches!(size, 0 | 4 | 8) {
            return Err(format!("iloc field size {size} is invalid"));
        }
    }
    at += 2;
    let count_size = if version < 2 { 2 } else { 4 };
    let count = be(b, at, count_size).ok_or("truncated iloc")? as usize;
    at += count_size;
    if count > MAX_ITEMS {
        return Err(format!("iloc lists more than {MAX_ITEMS} items"));
    }
    let read = |n: usize, at: &mut usize| -> Result<u64, String> {
        let v = if n == 0 {
            0
        } else {
            be(b, *at, n).ok_or("truncated iloc entry")?
        };
        *at += n;
        Ok(v)
    };
    for _ in 0..count {
        let id = read(count_size, &mut at)? as u32;
        let method = if version >= 1 {
            (read(2, &mut at)? & 0xf) as u8
        } else {
            0
        };
        let data_reference = read(2, &mut at)? as u16;
        let base = read(base_size, &mut at)?;
        let extent_count = read(2, &mut at)? as usize;
        if extent_count > MAX_EXTENTS {
            return Err(format!("item {id} has more than {MAX_EXTENTS} extents"));
        }
        let mut extents = Vec::with_capacity(extent_count);
        for _ in 0..extent_count {
            read(index_size, &mut at)?;
            let offset = base
                .checked_add(read(offset_size, &mut at)?)
                .ok_or("extent offset overflows")?;
            let length = read(length_size, &mut at)?;
            extents.push((offset, length));
        }
        if at > bx.end {
            return Err("iloc entries exceed the box".into());
        }
        meta.locations.push((
            id,
            Location {
                method,
                data_reference,
                extents,
            },
        ));
    }
    Ok(())
}

fn parse_iref(b: &[u8], bx: &IsoBox, meta: &mut Meta) -> Result<(), String> {
    let (version, at) = full_box(b, bx)?;
    let id_size = if version == 0 { 2 } else { 4 };
    for r in boxes(b, at, bx.end)? {
        let from = be(b, r.body, id_size).ok_or("truncated iref")? as u32;
        let count = be(b, r.body + id_size, 2).ok_or("truncated iref")? as usize;
        let mut to = Vec::with_capacity(count.min(MAX_ITEMS));
        for k in 0..count.min(MAX_ITEMS) {
            let at = r.body + id_size + 2 + k * id_size;
            if at + id_size > r.end {
                return Err("iref entry exceeds its box".into());
            }
            to.push(be(b, at, id_size).ok_or("truncated iref")? as u32);
        }
        meta.references.push((r.kind, from, to));
    }
    Ok(())
}

/// Parses the top-level `meta` box. `Ok(None)` when the file has none.
pub(crate) fn parse_meta(input: &[u8]) -> Result<Option<Meta>, String> {
    let top = boxes(input, 0, input.len())?;
    if top.first().map(|b| &b.kind) != Some(b"ftyp") {
        return Err("first box is not ftyp".into());
    }
    let metas: Vec<_> = top.iter().filter(|b| &b.kind == b"meta").collect();
    let meta_box = match metas.as_slice() {
        [] => return Ok(None),
        [one] => *one,
        _ => return Err("more than one top-level meta box".into()),
    };
    let (_, at) = full_box(input, meta_box)?;
    let mut meta = Meta::default();
    for bx in boxes(input, at, meta_box.end)? {
        match &bx.kind {
            b"pitm" => {
                let (v, at) = full_box(input, &bx)?;
                meta.primary = be(input, at, if v == 0 { 2 } else { 4 }).map(|v| v as u32);
            }
            b"iinf" => parse_iinf(input, &bx, &mut meta)?,
            b"iloc" => parse_iloc(input, &bx, &mut meta)?,
            b"iref" => parse_iref(input, &bx, &mut meta)?,
            _ => {}
        }
    }
    Ok(Some(meta))
}

/// The bytes of item `id`, for file-offset items only.
pub(crate) fn item_bytes(input: &[u8], meta: &Meta, id: u32) -> Result<Vec<u8>, Extraction> {
    let mut found = meta.locations.iter().filter(|(i, _)| *i == id);
    let loc = match (found.next(), found.next()) {
        (Some((_, loc)), None) => loc,
        (None, _) => return Err(Extraction::Malformed(format!("item {id} has no location"))),
        _ => {
            return Err(Extraction::Malformed(format!(
                "item {id} has more than one location"
            )));
        }
    };
    if loc.method != 0 || loc.data_reference != 0 {
        return Err(Extraction::Unsupported(format!(
            "item {id} uses construction method {} and data reference {}; only file offsets are supported",
            loc.method, loc.data_reference
        )));
    }
    if loc.extents.is_empty() {
        return Err(Extraction::Malformed(format!("item {id} has no extents")));
    }
    let mut out = Vec::new();
    for &(offset, length) in &loc.extents {
        let range = usize::try_from(offset)
            .ok()
            .zip(usize::try_from(length).ok())
            .filter(|&(_, l)| l > 0)
            .and_then(|(o, l)| Some(o..o.checked_add(l)?))
            .filter(|r| r.end <= input.len())
            .ok_or_else(|| {
                Extraction::Malformed(format!("item {id} extent is outside the file"))
            })?;
        if out.len() + range.len() > input.len() {
            return Err(Extraction::Malformed(format!(
                "item {id} extents exceed the file size"
            )));
        }
        out.extend_from_slice(&input[range]);
    }
    Ok(out)
}

/// Finds the provenance item and returns the reference JPEG it holds.
pub(crate) fn carrier(input: &[u8]) -> Result<Option<(Vec<u8>, Carrier)>, Extraction> {
    let Some(meta) = parse_meta(input).map_err(Extraction::MalformedContainer)? else {
        return Ok(None);
    };
    let mut provenance = meta
        .items
        .iter()
        .filter(|i| &i.kind == b"uri " && i.uri == PROVENANCE_URI);
    let item = match (provenance.next(), provenance.next()) {
        (None, _) => return Ok(None),
        (Some(item), None) => item,
        _ => {
            return Err(Extraction::Malformed(
                "more than one provenance item".into(),
            ));
        }
    };
    let jpeg = item_bytes(input, &meta, item.id)?;
    let describes_primary = meta.primary.is_some_and(|primary| {
        meta.references
            .iter()
            .any(|(kind, from, to)| kind == b"cdsc" && *from == item.id && to.contains(&primary))
    });
    let parts = meta
        .locations
        .iter()
        .find(|(i, _)| *i == item.id)
        .map_or(0, |(_, l)| l.extents.len());
    Ok(Some((
        jpeg,
        Carrier {
            kind: CarrierKind::HeicItem,
            parts,
            describes_primary: Some(describes_primary),
        },
    )))
}

/// The TIFF bytes of the Exif item, if any. Best effort.
pub(crate) fn exif_tiff(input: &[u8]) -> Option<Vec<u8>> {
    let meta = parse_meta(input).ok()??;
    let item = meta.items.iter().find(|i| &i.kind == b"Exif")?;
    let data = item_bytes(input, &meta, item.id).ok()?;
    let offset = usize::try_from(be(&data, 0, 4)?).ok()?;
    data.get(4usize.checked_add(offset)?..).map(<[u8]>::to_vec)
}
