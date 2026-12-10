use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use zeroize::Zeroize;

use lelvo_decrypt::crypto::{unlock_with_passphrase, unlock_with_recovery_key, MasterKey};
use lelvo_decrypt::export::{export_library, ExportOptions, FolderLayout};
use lelvo_decrypt::header::LibraryHeader;
use lelvo_decrypt::telegram::{find_header, index_export, load_telegram_export};

#[derive(Parser)]
#[command(
    name = "lelvo-decrypt",
    version,
    about = "Offline decryptor for Lelvo photo & video libraries exported from Telegram Desktop",
    long_about = "Decrypts and restores original photos and videos from a Telegram Desktop JSON export\n\
                  of your Lelvo Library channel. Runs 100% offline with zero network access."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Decrypt and restore photos & videos from a Telegram Desktop export folder
    Decrypt {
        /// Path to the Telegram Desktop export folder (or result.json)
        input: PathBuf,

        /// Destination directory for restored photos and videos
        #[arg(short, long)]
        output: PathBuf,

        /// Folder organization for restored files
        #[arg(long, value_enum, default_value_t = LayoutArg::YearMonth)]
        layout: LayoutArg,

        /// Unlock with your 52-character recovery key instead of passphrase
        #[arg(long)]
        recovery_key: bool,

        /// Read passphrase from a file (avoids shell history)
        #[arg(long, conflicts_with = "recovery_key_file")]
        passphrase_file: Option<PathBuf>,

        /// Read recovery key from a file (avoids shell history)
        #[arg(long, conflicts_with = "passphrase_file")]
        recovery_key_file: Option<PathBuf>,

        /// Override the library header string (if the pinned header message was deleted)
        #[arg(long)]
        header: Option<String>,

        /// Also restore items currently in Recently Deleted (into a "Recently Deleted" folder)
        #[arg(long)]
        include_deleted: bool,

        /// Also restore items in Locked Folder (into a "Locked Folder" folder)
        #[arg(long)]
        include_locked: bool,

        /// Skip edited versions (restore only untouched originals)
        #[arg(long)]
        no_edits: bool,

        /// Skip RAW counterparts of RAW+JPEG pairs
        #[arg(long)]
        no_raw: bool,

        /// Do not write library-manifest.json in the output folder
        #[arg(long)]
        no_manifest: bool,
    },

    /// Inspect a Telegram Desktop export without writing any files
    Inspect {
        /// Path to the Telegram Desktop export folder (or result.json)
        input: PathBuf,

        /// Unlock with your 52-character recovery key instead of passphrase
        #[arg(long)]
        recovery_key: bool,

        /// Read passphrase from a file
        #[arg(long, conflicts_with = "recovery_key_file")]
        passphrase_file: Option<PathBuf>,

        /// Read recovery key from a file
        #[arg(long, conflicts_with = "passphrase_file")]
        recovery_key_file: Option<PathBuf>,

        /// Override the library header string
        #[arg(long)]
        header: Option<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum LayoutArg {
    /// Organize into YYYY/MM folders by capture date
    YearMonth,
    /// Put all restored files directly in the output folder
    Flat,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Decrypt {
            input,
            output,
            layout,
            recovery_key,
            passphrase_file,
            recovery_key_file,
            header,
            include_deleted,
            include_locked,
            no_edits,
            no_raw,
            no_manifest,
        } => {
            let (export_dir, export) = load_telegram_export(&input)?;
            let lib_header = resolve_header(&export, header.as_deref())?;
            print_header_info(&lib_header);

            let master = unlock_if_needed(
                &lib_header,
                recovery_key,
                passphrase_file.as_deref(),
                recovery_key_file.as_deref(),
            )?;

            println!("Scanning export messages...");
            let parsed = index_export(&export_dir, &export, lib_header, master.as_ref())?;
            println!(
                "Found {} items in \"{}\" ({} messages).",
                parsed.items.len(),
                parsed.channel_name,
                parsed.total_messages
            );

            if parsed.skipped_by_telegram_count > 0 {
                eprintln!(
                    "Warning: {} file(s) were skipped by Telegram Desktop during export (likely due to the size limit setting).\n\
                     Re-export in Telegram Desktop with \"Files\" checked and the size limit slider set to maximum.",
                    parsed.skipped_by_telegram_count
                );
            }

            let opts = ExportOptions {
                output_dir: output.clone(),
                layout: match layout {
                    LayoutArg::YearMonth => FolderLayout::YearMonth,
                    LayoutArg::Flat => FolderLayout::Flat,
                },
                include_deleted,
                include_locked,
                include_edits: !no_edits,
                include_raw: !no_raw,
                write_manifest: !no_manifest,
                show_progress: true,
            };

            let summary = export_library(&parsed, master.as_ref(), &opts)?;

            println!();
            println!("Done.");
            println!("  Restored:        {}", summary.restored_files);
            if summary.skipped_existing > 0 {
                println!("  Already present: {}", summary.skipped_existing);
            }
            if summary.skipped_deleted > 0 {
                println!(
                    "  Recently Deleted (skipped; pass --include-deleted to restore): {}",
                    summary.skipped_deleted
                );
            }
            if summary.skipped_locked > 0 {
                println!(
                    "  Locked Folder (skipped; pass --include-locked to restore): {}",
                    summary.skipped_locked
                );
            }
            if summary.incomplete_or_failed > 0 {
                eprintln!("  Incomplete/Failed: {}", summary.incomplete_or_failed);
                for err in &summary.errors {
                    eprintln!("    - {err}");
                }
            }
            println!("  Output folder:   {}", output.display());
            Ok(())
        }

        Commands::Inspect {
            input,
            recovery_key,
            passphrase_file,
            recovery_key_file,
            header,
        } => {
            let (export_dir, export) = load_telegram_export(&input)?;
            let lib_header = resolve_header(&export, header.as_deref())?;
            print_header_info(&lib_header);

            let master = unlock_if_needed(
                &lib_header,
                recovery_key,
                passphrase_file.as_deref(),
                recovery_key_file.as_deref(),
            )?;

            let parsed = index_export(&export_dir, &export, lib_header, master.as_ref())?;
            let photos = parsed.items.iter().filter(|i| i.kind == "p").count();
            let videos = parsed.items.iter().filter(|i| i.kind == "v").count();
            let live = parsed.items.iter().filter(|i| i.kind == "l").count();
            let trashed = parsed.items.iter().filter(|i| i.in_trash).count();
            let locked = parsed.items.iter().filter(|i| i.locked).count();
            let complete = parsed
                .items
                .iter()
                .filter(|i| i.original().is_some_and(|r| r.is_complete()))
                .count();
            let total_bytes: u64 = parsed
                .items
                .iter()
                .filter_map(|i| i.original())
                .map(|r| r.caption.s)
                .sum();

            println!("Channel:           {}", parsed.channel_name);
            println!("Total messages:    {}", parsed.total_messages);
            println!("Items found:       {}", parsed.items.len());
            println!("  Photos:          {photos}");
            println!("  Videos:          {videos}");
            println!("  Live Photos:     {live}");
            println!("  Complete files:  {complete}/{}", parsed.items.len());
            println!("  Recently Deleted:{trashed}");
            println!("  Locked Folder:   {locked}");
            println!(
                "  Original size:   {:.2} MB",
                total_bytes as f64 / (1024.0 * 1024.0)
            );
            if parsed.skipped_by_telegram_count > 0 {
                eprintln!(
                    "Warning: {} file(s) were skipped by Telegram Desktop during export. Increase the export size limit in Telegram Desktop.",
                    parsed.skipped_by_telegram_count
                );
            }
            Ok(())
        }
    }
}

fn resolve_header(
    export: &lelvo_decrypt::telegram::TelegramExport,
    override_header: Option<&str>,
) -> Result<LibraryHeader> {
    if let Some(raw) = override_header {
        return LibraryHeader::parse_from_text(raw)?
            .ok_or_else(|| anyhow::anyhow!("--header did not contain a valid cg: header"));
    }
    find_header(export)
}

fn print_header_info(header: &LibraryHeader) {
    match header {
        LibraryHeader::Plain => println!("Library format: Plain (unencrypted cg:1)"),
        LibraryHeader::E2eV1(h) => println!(
            "Library format: End-to-end encrypted (format 1, PBKDF2 {} iterations)",
            h.iterations
        ),
        LibraryHeader::E2eV2(h) => println!(
            "Library format: End-to-end encrypted (format 2, Argon2id t={}, m={} KiB, p={})",
            h.time_cost, h.memory_kib, h.parallelism
        ),
    }
}

fn unlock_if_needed(
    header: &LibraryHeader,
    use_recovery_key: bool,
    passphrase_file: Option<&Path>,
    recovery_key_file: Option<&Path>,
) -> Result<Option<MasterKey>> {
    if !header.is_encrypted() {
        return Ok(None);
    }

    if let Some(path) = recovery_key_file {
        let mut rk = fs::read_to_string(path)
            .with_context(|| format!("failed to read recovery key file {}", path.display()))?;
        let res = unlock_with_recovery_key(header, rk.trim());
        rk.zeroize();
        return Ok(Some(res?));
    }

    if let Some(path) = passphrase_file {
        let mut pw = fs::read_to_string(path)
            .with_context(|| format!("failed to read passphrase file {}", path.display()))?;
        // Strip only a single trailing newline (\n or \r\n) so intentional spaces survive.
        if pw.ends_with('\n') {
            pw.pop();
            if pw.ends_with('\r') {
                pw.pop();
            }
        }
        println!("Unlocking library...");
        let res = unlock_with_passphrase(header, &pw);
        pw.zeroize();
        return Ok(Some(res?));
    }

    if use_recovery_key {
        let mut rk = rpassword::prompt_password("Recovery key: ")
            .context("failed to read recovery key")?;
        if rk.trim().is_empty() {
            bail!("recovery key cannot be empty");
        }
        let res = unlock_with_recovery_key(header, rk.trim());
        rk.zeroize();
        return Ok(Some(res?));
    }

    let mut pw = rpassword::prompt_password("Library passphrase: ")
        .context("failed to read passphrase")?;
    println!("Unlocking library...");
    let res = unlock_with_passphrase(header, &pw);
    pw.zeroize();
    Ok(Some(res?))
}
