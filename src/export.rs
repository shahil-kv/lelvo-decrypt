use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Datelike, Utc};
use std::time::{Duration, UNIX_EPOCH};
use indicatif::{ProgressBar, ProgressStyle};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::crypto::{decrypt_cgfe_stream, MasterKey};
use crate::telegram::{FileRef, LibraryItem, ParsedLibrary, StoredResource};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderLayout {
    YearMonth,
    Flat,
}

#[derive(Debug, Clone)]
pub struct ExportOptions {
    pub output_dir: PathBuf,
    pub layout: FolderLayout,
    pub include_deleted: bool,
    pub include_locked: bool,
    pub include_edits: bool,
    pub include_raw: bool,
    pub write_manifest: bool,
    pub show_progress: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct ExportSummary {
    pub restored_files: usize,
    pub skipped_existing: usize,
    pub skipped_deleted: usize,
    pub skipped_locked: usize,
    pub incomplete_or_failed: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Serialize)]
struct ManifestEntry {
    id: String,
    kind: String,
    role: String,
    original_name: String,
    output_path: String,
    size_bytes: u64,
    sha256: String,
    capture_time_utc: Option<i64>,
    favorite: bool,
    locked: bool,
    in_trash: bool,
    albums: Vec<String>,
}

/// Chains multiple split part files into a single continuous `Read` stream.
struct MultiPartReader {
    paths: Vec<PathBuf>,
    current_idx: usize,
    current_reader: Option<BufReader<File>>,
}

impl MultiPartReader {
    fn open(paths: Vec<PathBuf>) -> Result<(Self, u64)> {
        let mut total_len = 0u64;
        for p in &paths {
            let m = fs::metadata(p)
                .with_context(|| format!("failed to stat part file {}", p.display()))?;
            total_len += m.len();
        }
        Ok((
            Self {
                paths,
                current_idx: 0,
                current_reader: None,
            },
            total_len,
        ))
    }
}

impl Read for MultiPartReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.current_reader.is_none() {
                if self.current_idx >= self.paths.len() {
                    return Ok(0);
                }
                let f = File::open(&self.paths[self.current_idx])?;
                self.current_reader = Some(BufReader::new(f));
                self.current_idx += 1;
            }

            let reader = self.current_reader.as_mut().unwrap();
            let n = reader.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            self.current_reader = None;
        }
    }
}

pub fn export_library(
    lib: &ParsedLibrary,
    master: Option<&MasterKey>,
    opts: &ExportOptions,
) -> Result<ExportSummary> {
    fs::create_dir_all(&opts.output_dir)
        .with_context(|| format!("failed to create output dir {}", opts.output_dir.display()))?;

    let mut summary = ExportSummary::default();
    let mut used_paths: HashSet<PathBuf> = HashSet::new();
    let mut manifest: Vec<ManifestEntry> = Vec::new();

    let pb = if opts.show_progress {
        let pb = ProgressBar::new(lib.items.len() as u64);
        pb.set_style(
            ProgressStyle::with_template(
                "{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {pos}/{len} items ({eta})",
            )
            .unwrap()
            .progress_chars("#>-"),
        );
        Some(pb)
    } else {
        None
    };

    for item in &lib.items {
        if item.in_trash && !opts.include_deleted {
            summary.skipped_deleted += 1;
            if let Some(pb) = &pb {
                pb.inc(1);
            }
            continue;
        }
        if item.locked && !opts.include_locked {
            summary.skipped_locked += 1;
            if let Some(pb) = &pb {
                pb.inc(1);
            }
            continue;
        }

        let mut roles_to_export: Vec<&str> = vec!["o"];
        if item.resources.contains_key("pv") {
            roles_to_export.push("pv");
        }
        if opts.include_edits && item.resources.contains_key("e") {
            roles_to_export.push("e");
        }
        if opts.include_raw && item.resources.contains_key("ra") {
            roles_to_export.push("ra");
        }

        for role in roles_to_export {
            let Some(res) = item.resources.get(role) else {
                continue;
            };

            match export_single_resource(item, res, master, opts, &mut used_paths) {
                Ok(ExportOutcome::Restored(rel_path)) => {
                    summary.restored_files += 1;
                    manifest.push(make_manifest_entry(item, res, rel_path));
                }
                Ok(ExportOutcome::SkippedExisting(rel_path)) => {
                    summary.skipped_existing += 1;
                    manifest.push(make_manifest_entry(item, res, rel_path));
                }
                Err(err) => {
                    summary.incomplete_or_failed += 1;
                    summary.errors.push(format!(
                        "{} (id={}, role={}): {err:#}",
                        res.caption.n, item.id, role
                    ));
                }
            }
        }

        if let Some(pb) = &pb {
            pb.inc(1);
        }
    }

    if let Some(pb) = pb {
        pb.finish_and_clear();
    }

    if opts.write_manifest {
        let manifest_path = opts.output_dir.join("library-manifest.json");
        let f = File::create(&manifest_path)
            .with_context(|| format!("failed to create {}", manifest_path.display()))?;
        serde_json::to_writer_pretty(BufWriter::new(f), &manifest)
            .context("failed to write library-manifest.json")?;
    }

    Ok(summary)
}

enum ExportOutcome {
    Restored(String),
    SkippedExisting(String),
}

fn make_manifest_entry(
    item: &LibraryItem,
    res: &StoredResource,
    rel_path: String,
) -> ManifestEntry {
    ManifestEntry {
        id: item.id.clone(),
        kind: item.kind.clone(),
        role: res.role.clone(),
        original_name: res.caption.n.clone(),
        output_path: rel_path,
        size_bytes: res.caption.s,
        sha256: res.caption.h.clone(),
        capture_time_utc: res.caption.t,
        favorite: item.favorite,
        locked: item.locked,
        in_trash: item.in_trash,
        albums: item.albums.iter().cloned().collect(),
    }
}

fn export_single_resource(
    item: &LibraryItem,
    res: &StoredResource,
    master: Option<&MasterKey>,
    opts: &ExportOptions,
    used_paths: &mut HashSet<PathBuf>,
) -> Result<ExportOutcome> {
    if let Some(reason) = res.missing_reason() {
        bail!("{reason}");
    }

    let part_paths: Vec<PathBuf> = (0..res.expected_part_count())
        .map(|idx| match &res.parts[&idx].file {
            FileRef::Present(p) => p.clone(),
            _ => unreachable!("checked by missing_reason"),
        })
        .collect();

    let dest_dir = destination_dir(item, res, opts);
    fs::create_dir_all(&dest_dir)
        .with_context(|| format!("failed to create {}", dest_dir.display()))?;

    let base_filename = sanitize_filename(&res.caption.n, &res.role, &item.id);
    let dest_path = pick_unique_path(&dest_dir, &base_filename, &item.id, used_paths);
    let rel_path = dest_path
        .strip_prefix(&opts.output_dir)
        .unwrap_or(&dest_path)
        .to_string_lossy()
        .to_string();

    // Resumability: if file already exists with exact expected size and SHA-256, skip it.
    if dest_path.is_file() {
        if let Ok(meta) = fs::metadata(&dest_path) {
            if meta.len() == res.caption.s && file_sha256(&dest_path).ok().as_deref() == Some(res.caption.h.as_str()) {
                return Ok(ExportOutcome::SkippedExisting(rel_path));
            }
        }
    }

    // Write to a temporary file first, then atomically rename on checksum verification.
    let tmp_path = dest_path.with_extension(format!(
        "{}.lelvo.tmp",
        dest_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("part")
    ));

    let result = (|| -> Result<()> {
        let (mut reader, total_len) = MultiPartReader::open(part_paths)?;
        let out_file = File::create(&tmp_path)
            .with_context(|| format!("failed to create {}", tmp_path.display()))?;
        let mut writer = BufWriter::new(out_file);

        let (plain_len, digest) = if res.caption.is_encrypted_file() {
            let key = master.context("missing master key for encrypted file")?;
            decrypt_cgfe_stream(key, &mut reader, total_len, &mut writer)?
        } else {
            copy_and_hash(&mut reader, &mut writer)?
        };

        writer.flush()?;
        drop(writer);

        if plain_len != res.caption.s {
            bail!(
                "decrypted size mismatch: got {plain_len} bytes, expected {}",
                res.caption.s
            );
        }
        if digest != res.caption.h {
            bail!(
                "SHA-256 mismatch: got {digest}, expected {}",
                res.caption.h
            );
        }

        if let Some(ts) = res.caption.t {
            if ts >= 0 {
                let mtime = UNIX_EPOCH + Duration::from_secs(ts as u64);
                if let Ok(f) = fs::OpenOptions::new().write(true).open(&tmp_path) {
                    let _ = f.set_modified(mtime);
                }
            }
        }

        fs::rename(&tmp_path, &dest_path).with_context(|| {
            format!(
                "failed to move {} to {}",
                tmp_path.display(),
                dest_path.display()
            )
        })?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result?;

    Ok(ExportOutcome::Restored(rel_path))
}

fn destination_dir(item: &LibraryItem, res: &StoredResource, opts: &ExportOptions) -> PathBuf {
    let mut dir = opts.output_dir.clone();
    if item.in_trash {
        dir = dir.join("Recently Deleted");
    } else if item.locked {
        dir = dir.join("Locked Folder");
    }

    match opts.layout {
        FolderLayout::Flat => dir,
        FolderLayout::YearMonth => {
            if let Some(ts) = res.caption.t {
                if let Some(dt) = DateTime::<Utc>::from_timestamp(ts, 0) {
                    return dir
                        .join(format!("{:04}", dt.year()))
                        .join(format!("{:02}", dt.month()));
                }
            }
            dir.join("Unknown Date")
        }
    }
}

fn sanitize_filename(raw: &str, role: &str, id: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unnamed");
    let cleaned: String = base
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0' => '_',
            _ => c,
        })
        .collect();
    let cleaned = if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        format!("{id}.bin")
    } else {
        cleaned
    };

    if role == "e" {
        let p = Path::new(&cleaned);
        let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or(&cleaned);
        match p.extension().and_then(|e| e.to_str()) {
            Some(ext) => format!("{stem}_edited.{ext}"),
            None => format!("{stem}_edited"),
        }
    } else {
        cleaned
    }
}

fn pick_unique_path(
    dir: &Path,
    filename: &str,
    id: &str,
    used: &mut HashSet<PathBuf>,
) -> PathBuf {
    let candidate = dir.join(filename);
    if used.insert(candidate.clone()) {
        return candidate;
    }
    let short_id = &id[..id.len().min(8)];
    let p = Path::new(filename);
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or(filename);
    let unique_name = match p.extension().and_then(|e| e.to_str()) {
        Some(ext) => format!("{stem}_{short_id}.{ext}"),
        None => format!("{stem}_{short_id}"),
    };
    let candidate = dir.join(unique_name);
    used.insert(candidate.clone());
    candidate
}

fn copy_and_hash<R: Read, W: Write>(reader: &mut R, writer: &mut W) -> Result<(u64, String)> {
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex::encode(hasher.finalize())))
}

fn file_sha256(path: &Path) -> Result<String> {
    let mut f = BufReader::new(File::open(path)?);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}
