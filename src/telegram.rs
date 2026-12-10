use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::caption::{
    parse_caption, ExtraMetadata, ItemCaption, MetaNoteBody, NoteCaption, ParsedCaption,
    TrashNoteBody,
};
use crate::crypto::{decrypt_cgfe_stream, MasterKey};
use crate::header::LibraryHeader;

#[derive(Debug, Deserialize)]
pub struct TelegramExport {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(rename = "type", default)]
    pub chat_type: Option<String>,
    #[serde(default)]
    pub id: Option<i64>,
    #[serde(default)]
    pub messages: Vec<TelegramMessage>,
}

#[derive(Debug, Deserialize)]
pub struct TelegramMessage {
    pub id: i64,
    #[serde(rename = "type", default)]
    pub msg_type: Option<String>,
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub file_name: Option<String>,
    #[serde(default)]
    pub text: Option<serde_json::Value>,
}

impl TelegramMessage {
    /// Flatten Telegram Desktop's polymorphic `text` field into a single String.
    pub fn plain_text(&self) -> String {
        match &self.text {
            None => String::new(),
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(serde_json::Value::Array(arr)) => {
                let mut out = String::new();
                for elem in arr {
                    match elem {
                        serde_json::Value::String(s) => out.push_str(s),
                        serde_json::Value::Object(map) => {
                            if let Some(serde_json::Value::String(t)) = map.get("text") {
                                out.push_str(t);
                            }
                        }
                        _ => {}
                    }
                }
                out
            }
            _ => String::new(),
        }
    }

    /// Resolve the exported file path relative to `export_dir`, distinguishing between
    /// present files and Telegram Desktop "not included / exceeds maximum size" placeholders.
    pub fn resolve_file(&self, export_dir: &Path) -> FileRef {
        match self.file.as_deref() {
            None => FileRef::Missing("message has no attached file".into()),
            Some(s) if s.starts_with('(') && s.ends_with(')') => {
                FileRef::SkippedByTelegram(s.to_string())
            }
            Some(rel) => {
                let full = export_dir.join(rel);
                if full.is_file() {
                    FileRef::Present(full)
                } else {
                    FileRef::Missing(format!("file not found on disk: {}", full.display()))
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub enum FileRef {
    Present(PathBuf),
    SkippedByTelegram(String),
    Missing(String),
}

#[derive(Debug, Clone)]
pub struct StoredPart {
    pub message_id: i64,
    pub caption: ItemCaption,
    pub file: FileRef,
}

#[derive(Debug, Clone)]
pub struct StoredResource {
    pub role: String,
    pub caption: ItemCaption,
    /// Part index -> StoredPart (lowest message_id wins on duplicates).
    pub parts: BTreeMap<u64, StoredPart>,
}

impl StoredResource {
    pub fn expected_part_count(&self) -> u64 {
        self.caption.part_count()
    }

    pub fn is_complete(&self) -> bool {
        let count = self.expected_part_count();
        if self.parts.len() as u64 != count {
            return false;
        }
        (0..count).all(|idx| {
            self.parts
                .get(&idx)
                .is_some_and(|p| matches!(p.file, FileRef::Present(_)))
        })
    }

    pub fn missing_reason(&self) -> Option<String> {
        let count = self.expected_part_count();
        for idx in 0..count {
            match self.parts.get(&idx) {
                None => return Some(format!("missing split part {idx}/{count}")),
                Some(p) => match &p.file {
                    FileRef::Present(_) => {}
                    FileRef::SkippedByTelegram(msg) => return Some(msg.clone()),
                    FileRef::Missing(msg) => return Some(msg.clone()),
                },
            }
        }
        None
    }
}

#[derive(Debug, Clone)]
pub struct LibraryItem {
    pub id: String,
    pub kind: String,
    pub resources: HashMap<String, StoredResource>,
    pub in_trash: bool,
    pub favorite: bool,
    pub locked: bool,
    pub albums: BTreeSet<String>,
}

impl LibraryItem {
    pub fn original(&self) -> Option<&StoredResource> {
        self.resources.get("o")
    }
}

#[derive(Debug)]
pub struct ParsedLibrary {
    pub export_dir: PathBuf,
    pub channel_name: String,
    pub header: LibraryHeader,
    pub items: Vec<LibraryItem>,
    pub skipped_by_telegram_count: usize,
    pub orphan_message_count: usize,
    pub total_messages: usize,
}

/// Resolve an input path (either the export directory or `result.json`) into `(export_dir, json_path)`.
pub fn resolve_export_paths(input: &Path) -> Result<(PathBuf, PathBuf)> {
    if input.is_file() {
        let dir = input
            .parent()
            .ok_or_else(|| anyhow!("cannot determine parent directory of {}", input.display()))?
            .to_path_buf();
        Ok((dir, input.to_path_buf()))
    } else if input.is_dir() {
        let json_path = input.join("result.json");
        if !json_path.is_file() {
            bail!(
                "no result.json found in {}\n\nMake sure you exported your channel from Telegram Desktop in \"Machine-readable JSON\" format (not HTML).",
                input.display()
            );
        }
        Ok((input.to_path_buf(), json_path))
    } else {
        bail!("input path does not exist: {}", input.display());
    }
}

pub fn load_telegram_export(input: &Path) -> Result<(PathBuf, TelegramExport)> {
    let (export_dir, json_path) = resolve_export_paths(input)?;
    let file = File::open(&json_path)
        .with_context(|| format!("failed to open {}", json_path.display()))?;
    let export: TelegramExport = serde_json::from_reader(BufReader::new(file))
        .with_context(|| format!("failed to parse {}", json_path.display()))?;
    Ok((export_dir, export))
}

/// Find the Lelvo library header in a Telegram Desktop export.
pub fn find_header(export: &TelegramExport) -> Result<LibraryHeader> {
    let mut best: Option<(u32, LibraryHeader)> = None;
    for msg in &export.messages {
        let text = msg.plain_text();
        if text.is_empty() {
            continue;
        }
        if let Some(h) = LibraryHeader::parse_from_text(&text)? {
            let rank = match h {
                LibraryHeader::Plain | LibraryHeader::E2eV1(_) => 1,
                LibraryHeader::E2eV2(_) => 2,
            };
            if best.as_ref().is_none_or(|(r, _)| rank > *r) {
                best = Some((rank, h));
            }
        }
    }
    best.map(|(_, h)| h).ok_or_else(|| {
        anyhow!(
            "no Lelvo library header (#cloudgallery-library) found in result.json.\n\
             Make sure you exported the Lelvo Library channel, or pass --header manually."
        )
    })
}

/// Index all items, split parts, Recently Deleted notes, and Metadata notes from the export.
pub fn index_export(
    export_dir: &Path,
    export: &TelegramExport,
    header: LibraryHeader,
    master: Option<&MasterKey>,
) -> Result<ParsedLibrary> {
    let mut raw_items: HashMap<String, HashMap<String, StoredResource>> = HashMap::new();
    let mut trash_notes: Vec<(i64, NoteCaption, bool, FileRef)> = Vec::new();
    let mut meta_notes: Vec<(i64, NoteCaption, bool, FileRef)> = Vec::new();
    let mut skipped_by_telegram_count = 0usize;
    let mut orphan_message_count = 0usize;

    for msg in &export.messages {
        let text = msg.plain_text();
        if text.is_empty() {
            continue;
        }

        let parsed = match parse_caption(&text, master) {
            Ok(Some(p)) => p,
            Ok(None) => continue,
            Err(_) => continue,
        };

        let file_ref = msg.resolve_file(export_dir);
        if matches!(file_ref, FileRef::SkippedByTelegram(_)) {
            skipped_by_telegram_count += 1;
        }

        match parsed {
            ParsedCaption::Item(cap) => {
                let cap = *cap;
                let part_idx = cap.part_index();
                let res_map = raw_items.entry(cap.id.clone()).or_default();
                let resource = res_map
                    .entry(cap.r.clone())
                    .or_insert_with(|| StoredResource {
                        role: cap.r.clone(),
                        caption: cap.clone(),
                        parts: BTreeMap::new(),
                    });

                // Per CLOUD_FORMAT.md §7: if the same (id, r, part) appears more than once,
                // keep the message with the lowest message ID.
                match resource.parts.get(&part_idx) {
                    Some(existing) if existing.message_id <= msg.id => {
                        orphan_message_count += 1;
                    }
                    Some(_) => {
                        orphan_message_count += 1;
                        resource.parts.insert(
                            part_idx,
                            StoredPart {
                                message_id: msg.id,
                                caption: cap,
                                file: file_ref,
                            },
                        );
                    }
                    None => {
                        resource.parts.insert(
                            part_idx,
                            StoredPart {
                                message_id: msg.id,
                                caption: cap,
                                file: file_ref,
                            },
                        );
                    }
                }
            }
            ParsedCaption::TrashNote { caption, encrypted } => {
                trash_notes.push((msg.id, caption, encrypted, file_ref));
            }
            ParsedCaption::MetaNote { caption, encrypted } => {
                meta_notes.push((msg.id, caption, encrypted, file_ref));
            }
            ParsedCaption::Snapshot => {}
        }
    }

    // Build LibraryItems, dropping orphan-only IDs (no 'o' resource per CLOUD_FORMAT.md §7).
    let mut items_map: HashMap<String, LibraryItem> = HashMap::new();
    for (id, resources) in raw_items {
        let Some(orig) = resources.get("o") else {
            orphan_message_count += resources.values().map(|r| r.parts.len()).sum::<usize>();
            continue;
        };

        let mut albums: BTreeSet<String> = orig
            .caption
            .a
            .clone()
            .unwrap_or_default()
            .into_iter()
            .collect();

        // Merge overflow metadata from `r: "md"` if present (CLOUD_FORMAT.md §2).
        if let Some(md_res) = resources.get("md") {
            if let Ok(bytes) = read_small_resource(md_res, master) {
                if let Ok(extra) = serde_json::from_slice::<ExtraMetadata>(&bytes) {
                    if let Some(md_albums) = extra.a {
                        albums = md_albums.into_iter().collect();
                    }
                }
            }
        }

        let item = LibraryItem {
            id: id.clone(),
            kind: orig.caption.k.clone(),
            favorite: orig.caption.fav == Some(1),
            locked: false,
            in_trash: false,
            albums,
            resources,
        };
        items_map.insert(id, item);
    }

    // Apply Recently Deleted notes in ascending message_id order (highest wins).
    trash_notes.sort_by_key(|(mid, _, _, _)| *mid);
    for (_, note_cap, encrypted, file_ref) in trash_notes {
        if let Ok(bytes) = read_note_file(&file_ref, &note_cap, encrypted, master) {
            if let Ok(body) = serde_json::from_slice::<TrashNoteBody>(&bytes) {
                if body.v == 1 {
                    for id in body.ids {
                        if let Some(item) = items_map.get_mut(&id) {
                            match body.op.as_str() {
                                "del" => item.in_trash = true,
                                "recover" => item.in_trash = false,
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }

    // Apply Favorites / Albums / Locked Folder notes in ascending message_id order (highest wins).
    meta_notes.sort_by_key(|(mid, _, _, _)| *mid);
    for (_, note_cap, encrypted, file_ref) in meta_notes {
        if let Ok(bytes) = read_note_file(&file_ref, &note_cap, encrypted, master) {
            if let Ok(body) = serde_json::from_slice::<MetaNoteBody>(&bytes) {
                if body.v == 1 {
                    for id in body.ids {
                        if let Some(item) = items_map.get_mut(&id) {
                            match (body.op.as_str(), body.album.as_deref()) {
                                ("fav", None) => item.favorite = true,
                                ("unfav", None) => item.favorite = false,
                                ("lock", None) => item.locked = true,
                                ("unlock", None) => item.locked = false,
                                ("album-add", Some(alb)) if !alb.trim().is_empty() => {
                                    item.albums.insert(alb.trim().to_string());
                                }
                                ("album-remove", Some(alb)) if !alb.trim().is_empty() => {
                                    item.albums.remove(alb.trim());
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }

    let mut items: Vec<LibraryItem> = items_map.into_values().collect();
    items.sort_by_key(|it| {
        it.original()
            .and_then(|r| r.caption.t)
            .unwrap_or(i64::MAX)
    });

    Ok(ParsedLibrary {
        export_dir: export_dir.to_path_buf(),
        channel_name: export
            .name
            .clone()
            .unwrap_or_else(|| "Lelvo Library".to_string()),
        header,
        items,
        skipped_by_telegram_count,
        orphan_message_count,
        total_messages: export.messages.len(),
    })
}

fn read_small_resource(res: &StoredResource, master: Option<&MasterKey>) -> Result<Vec<u8>> {
    if !res.is_complete() || res.parts.len() != 1 {
        bail!("incomplete small resource");
    }
    let part = res.parts.values().next().unwrap();
    let FileRef::Present(path) = &part.file else {
        bail!("missing file");
    };
    let meta = std::fs::metadata(path)?;
    let file = File::open(path)?;
    let mut out = Vec::new();
    let (_, hash) = if res.caption.is_encrypted_file() {
        let key = master.context("missing master key")?;
        decrypt_cgfe_stream(key, BufReader::new(file), meta.len(), &mut out)?
    } else {
        std::io::copy(&mut BufReader::new(file), &mut out)?;
        let h = hex::encode(Sha256::digest(&out));
        (out.len() as u64, h)
    };
    if hash != res.caption.h {
        bail!("checksum mismatch on resource {}", res.role);
    }
    Ok(out)
}

fn read_note_file(
    file_ref: &FileRef,
    caption: &NoteCaption,
    encrypted: bool,
    master: Option<&MasterKey>,
) -> Result<Vec<u8>> {
    let FileRef::Present(path) = file_ref else {
        bail!("note file not present");
    };
    let meta = std::fs::metadata(path)?;
    let file = File::open(path)?;
    let mut out = Vec::new();
    let (_, hash) = if encrypted {
        let key = master.context("missing master key for encrypted note")?;
        decrypt_cgfe_stream(key, BufReader::new(file), meta.len(), &mut out)?
    } else {
        std::io::copy(&mut BufReader::new(file), &mut out)?;
        let h = hex::encode(Sha256::digest(&out));
        (out.len() as u64, h)
    };
    if hash != caption.h {
        bail!("note checksum mismatch");
    }
    Ok(out)
}
