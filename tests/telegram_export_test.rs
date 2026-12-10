use std::fs;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use lelvo_decrypt::crypto::{
    unlock_with_recovery_key, MasterKey, CGFE_HEADER_LEN, CGFE_MAGIC, CGFE_VERSION,
};
use lelvo_decrypt::export::{export_library, ExportOptions, FolderLayout};
use lelvo_decrypt::telegram::{find_header, index_export, load_telegram_export};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Format2HeaderVector {
    header: String,
    recovery_key: String,
}

fn encrypt_cgfe(master: &MasterKey, plaintext: &[u8], chunk_size: u32, salt: [u8; 16]) -> Vec<u8> {
    let mut header = [0u8; CGFE_HEADER_LEN];
    header[0..4].copy_from_slice(CGFE_MAGIC);
    header[4] = CGFE_VERSION;
    header[5..9].copy_from_slice(&chunk_size.to_be_bytes());
    header[9..25].copy_from_slice(&salt);

    let fk = master.file_key(&salt);
    let cipher = Aes256Gcm::new_from_slice(&fk).unwrap();

    let mut out = Vec::new();
    out.extend_from_slice(&header);

    let chunks: Vec<&[u8]> = if plaintext.is_empty() {
        vec![&[]]
    } else {
        plaintext.chunks(chunk_size as usize).collect()
    };

    for (i, chunk) in chunks.iter().enumerate() {
        let is_last = i + 1 == chunks.len();
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[0] = (i as u8).wrapping_add(1);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let mut aad = [0u8; CGFE_HEADER_LEN + 8 + 1];
        aad[..CGFE_HEADER_LEN].copy_from_slice(&header);
        aad[CGFE_HEADER_LEN..CGFE_HEADER_LEN + 8].copy_from_slice(&(i as u64).to_be_bytes());
        aad[CGFE_HEADER_LEN + 8] = if is_last { 0x01 } else { 0x00 };

        let ct = cipher
            .encrypt(nonce, Payload { msg: chunk, aad: &aad })
            .unwrap();
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
    }
    out
}

fn encrypt_caption_str(master: &MasterKey, prefix: &str, json: &str) -> String {
    let ck = master.caption_key();
    let cipher = Aes256Gcm::new_from_slice(&ck).unwrap();
    let nonce_bytes = [7u8; 12];
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: json.as_bytes(),
                aad: prefix.as_bytes(),
            },
        )
        .unwrap();
    let mut raw = Vec::new();
    raw.extend_from_slice(&nonce_bytes);
    raw.extend_from_slice(&ct);
    format!("{prefix}:{}", BASE64.encode(raw))
}

#[test]
fn end_to_end_telegram_export_with_split_files_and_notes() {
    let v: Format2HeaderVector =
        serde_json::from_str(include_str!("vectors/format2-header.json")).unwrap();

    let tmp = TempDir::new().unwrap();
    let export_dir = tmp.path().join("ChatExport");
    let files_dir = export_dir.join("files");
    let out_dir = tmp.path().join("Restored");
    fs::create_dir_all(&files_dir).unwrap();

    let header_parsed = lelvo_decrypt::header::LibraryHeader::parse(&v.header).unwrap();
    let master = unlock_with_recovery_key(&header_parsed, &v.recovery_key).unwrap();

    // 1) Normal encrypted photo
    let photo_bytes = b"fake-heic-photo-content-1234567890";
    let photo_sha = hex::encode(Sha256::digest(photo_bytes));
    let photo_cipher = encrypt_cgfe(&master, photo_bytes, 4096, [1u8; 16]);
    fs::write(files_dir.join("photo.cge"), &photo_cipher).unwrap();
    let photo_cap = encrypt_caption_str(
        &master,
        "CG1E",
        &format!(
            r#"{{"v":1,"id":"item-photo-1","r":"o","k":"p","h":"{photo_sha}","n":"IMG_0001.HEIC","s":{},"t":1729677600,"e":1}}"#,
            photo_bytes.len()
        ),
    );

    // 2) Split encrypted video across 2 parts
    let video_bytes: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
    let video_sha = hex::encode(Sha256::digest(&video_bytes));
    let video_cipher = encrypt_cgfe(&master, &video_bytes, 4096, [2u8; 16]);
    let split_at = video_cipher.len() / 2;
    fs::write(files_dir.join("video.p001.cge"), &video_cipher[..split_at]).unwrap();
    fs::write(files_dir.join("video.p002.cge"), &video_cipher[split_at..]).unwrap();

    let vid_cap_0 = encrypt_caption_str(
        &master,
        "CG1E",
        &format!(
            r#"{{"v":1,"id":"item-video-1","r":"o","k":"v","h":"{video_sha}","n":"VID_0002.MOV","s":{},"t":1729677600,"p":[0,2,{split_at}],"e":1}}"#,
            video_bytes.len()
        ),
    );
    let vid_cap_1 = encrypt_caption_str(
        &master,
        "CG1E",
        &format!(
            r#"{{"v":1,"id":"item-video-1","r":"o","k":"v","h":"{video_sha}","n":"VID_0002.MOV","s":{},"t":1729677600,"p":[1,2,{split_at}],"e":1}}"#,
            video_bytes.len()
        ),
    );

    // 3) Trashed photo (marked deleted by a CGT1E note)
    let trash_bytes = b"trashed-photo";
    let trash_sha = hex::encode(Sha256::digest(trash_bytes));
    let trash_cipher = encrypt_cgfe(&master, trash_bytes, 4096, [3u8; 16]);
    fs::write(files_dir.join("trashed.cge"), &trash_cipher).unwrap();
    let trash_item_cap = encrypt_caption_str(
        &master,
        "CG1E",
        &format!(
            r#"{{"v":1,"id":"item-trash-1","r":"o","k":"p","h":"{trash_sha}","n":"DEL_0003.JPG","s":{},"t":1729677600,"e":1}}"#,
            trash_bytes.len()
        ),
    );

    let trash_note_body = r#"{"ids":["item-trash-1"],"op":"del","v":1}"#;
    let trash_note_sha = hex::encode(Sha256::digest(trash_note_body.as_bytes()));
    let trash_note_cipher = encrypt_cgfe(&master, trash_note_body.as_bytes(), 4096, [4u8; 16]);
    fs::write(files_dir.join("trashnote.cge"), &trash_note_cipher).unwrap();
    let trash_note_cap = encrypt_caption_str(
        &master,
        "CGT1E",
        &format!(r#"{{"h":"{trash_note_sha}","n":1,"v":1}}"#),
    );

    // Telegram Desktop result.json with array-formatted pinned header message!
    let result_json = serde_json::json!({
        "name": "Lelvo Library",
        "type": "private_channel",
        "id": 99999,
        "messages": [
            {
                "id": 2,
                "type": "message",
                "text": [
                    { "type": "hashtag", "text": "#cloudgallery-library" },
                    format!(" {}\n", v.header),
                    { "type": "hashtag", "text": "#cloudgallery-library" },
                    " cg:1;e2e:1;it:600000;s:AAECAwQFBgcICQoLDA0ODw==;kc:AAAAAAAAAAAAAAAAAAAAAA=="
                ]
            },
            {
                "id": 10,
                "type": "message",
                "file": "files/photo.cge",
                "text": photo_cap
            },
            {
                "id": 11,
                "type": "message",
                "file": "files/video.p001.cge",
                "text": vid_cap_0
            },
            {
                "id": 12,
                "type": "message",
                "file": "files/video.p002.cge",
                "text": vid_cap_1
            },
            {
                "id": 13,
                "type": "message",
                "file": "files/trashed.cge",
                "text": trash_item_cap
            },
            {
                "id": 14,
                "type": "message",
                "file": "files/trashnote.cge",
                "text": trash_note_cap
            }
        ]
    });
    fs::write(
        export_dir.join("result.json"),
        serde_json::to_vec_pretty(&result_json).unwrap(),
    )
    .unwrap();

    // Run the full pipeline
    let (resolved_dir, export) = load_telegram_export(&export_dir).unwrap();
    let found_header = find_header(&export).unwrap();
    let unlocked = unlock_with_recovery_key(&found_header, &v.recovery_key).unwrap();
    let parsed = index_export(&resolved_dir, &export, found_header, Some(&unlocked)).unwrap();

    assert_eq!(parsed.items.len(), 3);

    let opts = ExportOptions {
        output_dir: out_dir.clone(),
        layout: FolderLayout::YearMonth,
        include_deleted: false,
        include_locked: false,
        include_edits: true,
        include_raw: true,
        write_manifest: true,
        show_progress: false,
    };

    let summary = export_library(&parsed, Some(&unlocked), &opts).unwrap();
    assert_eq!(summary.restored_files, 2);
    assert_eq!(summary.skipped_deleted, 1);
    assert_eq!(summary.incomplete_or_failed, 0);

    // 1729677600 = 2024-10-23T10:00:00Z -> 2024/10/
    assert_eq!(
        fs::read(out_dir.join("2024/10/IMG_0001.HEIC")).unwrap(),
        photo_bytes
    );
    assert_eq!(
        fs::read(out_dir.join("2024/10/VID_0002.MOV")).unwrap(),
        video_bytes
    );
    assert!(out_dir.join("library-manifest.json").is_file());

    // Re-running is resumable and skips already-restored verified files
    let summary2 = export_library(&parsed, Some(&unlocked), &opts).unwrap();
    assert_eq!(summary2.restored_files, 0);
    assert_eq!(summary2.skipped_existing, 2);
    assert_eq!(summary2.skipped_deleted, 1);
}
