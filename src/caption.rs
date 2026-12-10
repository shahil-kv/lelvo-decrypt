use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::crypto::{decrypt_caption, MasterKey};

/// Parsed Lelvo item caption (CLOUD_FORMAT.md §3.1).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ItemCaption {
    pub v: u32,
    pub id: String,
    pub r: String,
    pub k: String,
    pub h: String,
    pub n: String,
    #[serde(default)]
    pub m: Option<String>,
    pub s: u64,
    #[serde(default)]
    pub t: Option<i64>,
    #[serde(default)]
    pub tz: Option<i32>,
    #[serde(default)]
    pub g: Option<Vec<f64>>,
    #[serde(default)]
    pub wh: Option<Vec<u32>>,
    #[serde(default)]
    pub d: Option<f64>,
    #[serde(default)]
    pub c: Option<String>,
    #[serde(default)]
    pub hdr: Option<u8>,
    #[serde(default)]
    pub a: Option<Vec<String>>,
    #[serde(default)]
    pub fav: Option<u8>,
    /// Split info: `[part_index, part_count, part_size_bytes]`.
    #[serde(default)]
    pub p: Option<[u64; 3]>,
    #[serde(default)]
    pub e: Option<u8>,
    #[serde(default)]
    pub src: Option<String>,
    #[serde(default)]
    pub ed: Option<u8>,
    #[serde(default)]
    pub hid: Option<u8>,
}

impl ItemCaption {
    pub fn is_encrypted_file(&self) -> bool {
        self.e == Some(1)
    }

    pub fn part_index(&self) -> u64 {
        self.p.map(|p| p[0]).unwrap_or(0)
    }

    pub fn part_count(&self) -> u64 {
        self.p.map(|p| p[1]).unwrap_or(1)
    }
}

/// Header caption for a Recently Deleted (`CGT1`/`CGT1E`) or Metadata (`CGM1`/`CGM1E`) note.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NoteCaption {
    pub v: u32,
    pub n: u64,
    pub h: String,
}

/// Body of a Recently Deleted note (CLOUD_FORMAT.md §7.2).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TrashNoteBody {
    pub v: u32,
    pub op: String,
    pub ids: Vec<String>,
}

/// Body of a Favorites / Albums / Locked Folder note (CLOUD_FORMAT.md §7.3).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MetaNoteBody {
    pub v: u32,
    pub op: String,
    pub ids: Vec<String>,
    #[serde(default)]
    pub album: Option<String>,
}

/// Extra metadata stored in an `r: "md"` resource (CLOUD_FORMAT.md §2).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ExtraMetadata {
    #[serde(default)]
    pub a: Option<Vec<String>>,
}

#[derive(Debug, Clone)]
pub enum ParsedCaption {
    Item(Box<ItemCaption>),
    TrashNote { caption: NoteCaption, encrypted: bool },
    MetaNote { caption: NoteCaption, encrypted: bool },
    Snapshot,
}

/// Parse a message caption string if it is a Lelvo caption.
/// Returns `Ok(None)` for non-Lelvo messages.
pub fn parse_caption(text: &str, master: Option<&MasterKey>) -> Result<Option<ParsedCaption>> {
    let trimmed = text.trim();
    if let Some(json_str) = trimmed.strip_prefix("CG1:") {
        let cap: ItemCaption =
            serde_json::from_str(json_str).context("failed to parse CG1 caption JSON")?;
        return Ok(Some(ParsedCaption::Item(Box::new(cap))));
    }
    if let Some(b64) = trimmed.strip_prefix("CG1E:") {
        let key = master.context("found encrypted CG1E caption in a plain library")?;
        let json_str = decrypt_caption(key, "CG1E", b64)?;
        let cap: ItemCaption =
            serde_json::from_str(&json_str).context("failed to parse decrypted CG1E JSON")?;
        return Ok(Some(ParsedCaption::Item(Box::new(cap))));
    }
    if let Some(json_str) = trimmed.strip_prefix("CGT1:") {
        let cap: NoteCaption =
            serde_json::from_str(json_str).context("failed to parse CGT1 caption JSON")?;
        return Ok(Some(ParsedCaption::TrashNote {
            caption: cap,
            encrypted: false,
        }));
    }
    if let Some(b64) = trimmed.strip_prefix("CGT1E:") {
        let key = master.context("found encrypted CGT1E note in a plain library")?;
        let json_str = decrypt_caption(key, "CGT1E", b64)?;
        let cap: NoteCaption =
            serde_json::from_str(&json_str).context("failed to parse decrypted CGT1E JSON")?;
        return Ok(Some(ParsedCaption::TrashNote {
            caption: cap,
            encrypted: true,
        }));
    }
    if let Some(json_str) = trimmed.strip_prefix("CGM1:") {
        let cap: NoteCaption =
            serde_json::from_str(json_str).context("failed to parse CGM1 caption JSON")?;
        return Ok(Some(ParsedCaption::MetaNote {
            caption: cap,
            encrypted: false,
        }));
    }
    if let Some(b64) = trimmed.strip_prefix("CGM1E:") {
        let key = master.context("found encrypted CGM1E note in a plain library")?;
        let json_str = decrypt_caption(key, "CGM1E", b64)?;
        let cap: NoteCaption =
            serde_json::from_str(&json_str).context("failed to parse decrypted CGM1E JSON")?;
        return Ok(Some(ParsedCaption::MetaNote {
            caption: cap,
            encrypted: true,
        }));
    }
    if trimmed.starts_with("CGX1:") || trimmed.starts_with("CGX1E:") {
        return Ok(Some(ParsedCaption::Snapshot));
    }

    Ok(None)
}
