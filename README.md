# lelvo-decrypt

A standalone, 100% offline command-line tool to decrypt and restore your [Lelvo](https://github.com/shahil-kv/Lelvo) photo and video library from a **Telegram Desktop** export.

## Why this exists

Your photos are encrypted on your device before they ever reach Telegram, and Lelvo's [storage format](https://github.com/shahil-kv/Lelvo/blob/main/docs/CLOUD_FORMAT.md) is completely open.

If you ever stop using Lelvo—or even if Telegram blocks third-party API apps or Lelvo ceases to exist—you can still download your private channel using the official **Telegram Desktop** app and recover every original photo, video, Live Photo, edit, and capture date with this tool and your passphrase or recovery key.

- **Zero network access** — runs completely offline (works in Airplane Mode).
- **No Telegram API key needed** — reads standard Telegram Desktop JSON exports directly.
- **Bit-for-bit verified** — verifies the SHA-256 checksum of every restored file against its encrypted caption.
- **Full format support** — Format 2 (Argon2id + recovery key), Format 1 (PBKDF2), plain libraries, split files (>2 GB / >4 GB), Live Photos, edits, RAW pairs, Recently Deleted notes, and Favorites/Albums/Locked Folder notes.
- **Resumable** — re-running on the same output folder skips files already restored and verified.

---

## Step 1: Export your channel from Telegram Desktop

1. Open the official **Telegram Desktop** app on Mac, Windows, or Linux.
2. Open your private **Lelvo Library** channel.
3. Click the **⋮** menu (top right) → **Export chat history**.
4. Make sure these settings are selected:
   - Check **Files** (you can uncheck everything else like Photos/Videos/Voice messages — Lelvo stores everything as Documents/Files).
   - Set **Size limit** to the maximum (drag the slider all the way to the right, e.g. **4000 MB** or **2000 MB**) so large videos are included.
   - Under **Format**, choose **Machine-readable JSON** (not HTML).
5. Click **Export** and wait for Telegram Desktop to finish downloading your channel into a folder (it will contain `result.json` and a `files/` folder).

---

## Step 2: Install `lelvo-decrypt`

### Option A: Download a pre-built binary
Download the archive for your OS from the [Releases](https://github.com/shahil-kv/lelvo-decrypt/releases/latest) page (macOS Apple Silicon, macOS Intel, Windows, or Linux).

### Option B: Build from source
Requires [Rust](https://rustup.rs/) (1.80+):

```sh
git clone https://github.com/shahil-kv/lelvo-decrypt.git
cd lelvo-decrypt
cargo build --release
# Binary is at ./target/release/lelvo-decrypt
```

---

## Step 3: Decrypt your library

### Restore everything (interactive passphrase prompt)
```sh
lelvo-decrypt decrypt /path/to/ChatExport_YYYY-MM-DD -o /path/to/RestoredPhotos
```

You will be prompted securely for your library passphrase (input is hidden).

### Unlock with your 52-character recovery key instead
```sh
lelvo-decrypt decrypt /path/to/ChatExport_YYYY-MM-DD -o /path/to/RestoredPhotos --recovery-key
```

### Inspect an export without writing any files
```sh
lelvo-decrypt inspect /path/to/ChatExport_YYYY-MM-DD
```

---

## Useful options

| Flag | Description |
|---|---|
| `--layout year-month` *(default)* | Organizes files into `YYYY/MM/` folders using the original capture date |
| `--layout flat` | Places all restored files directly in the output folder |
| `--recovery-key` | Prompt for your 52-character recovery key instead of passphrase |
| `--passphrase-file <PATH>` | Read passphrase from a file (keeps it out of shell history) |
| `--recovery-key-file <PATH>` | Read recovery key from a file |
| `--include-deleted` | Also restore items currently in Recently Deleted (into `Recently Deleted/`) |
| `--include-locked` | Also restore items from Locked Folder (into `Locked Folder/`) |
| `--no-edits` | Restore only untouched originals (skip rendered edits) |
| `--no-raw` | Skip RAW counterparts of RAW+JPEG pairs |
| `--no-manifest` | Do not write `library-manifest.json` |
| `--header <STRING>` | Supply the `cg:...` header manually if the pinned message was deleted |

---

## Output structure

By default, `lelvo-decrypt`:
- Restores files with their **original filenames** and **original capture timestamps** (`mtime`).
- Organizes them into `YYYY/MM/` folders (or `Unknown Date/` if no capture timestamp was recorded).
- Writes `library-manifest.json` containing every item's original filename, SHA-256 checksum, capture date, favorite status, and albums.

---

## Verification & Cryptography

`lelvo-decrypt` implements [Lelvo Cloud Format v1 & v2](https://github.com/shahil-kv/Lelvo/blob/main/docs/CLOUD_FORMAT.md) using audited RustCrypto crates (`argon2`, `pbkdf2`, `hkdf`, `hmac`, `sha2`, `aes-gcm`, `zeroize`) and is tested directly against Lelvo's official test vectors in `tests/vectors/`:

```sh
cargo test
```

## License

Licensed under the [GPL-3.0 license](LICENSE).
