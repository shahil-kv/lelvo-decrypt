use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::Deserialize;

use lelvo_decrypt::caption::{parse_caption, ParsedCaption};
use lelvo_decrypt::crypto::{
    decrypt_caption, decrypt_cgfe_stream, derive_v2_passphrase_key, derive_v2_recovery_lock_key,
    decode_recovery_key, normalize_smart_punctuation, unlock_with_passphrase,
    unlock_with_recovery_key, MasterKey,
};
use lelvo_decrypt::header::LibraryHeader;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Format1Vector {
    header: String,
    passphrase: String,
    master_hex: String,
    #[serde(rename = "captionJSON")]
    caption_json: String,
    plain_caption: String,
    encrypted_caption: String,
    file_cipher_b64: String,
    file_plaintext_length: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Format2HeaderVector {
    header: String,
    passphrase: String,
    master_hex: String,
    passphrase_key_hex: String,
    recovery_key: String,
    recovery_lock_key_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NoteVector {
    master_hex: String,
    plain_caption: String,
    encrypted_caption: String,
}

#[test]
fn format1_official_vector() {
    let raw = include_str!("vectors/format1.json");
    let v: Format1Vector = serde_json::from_str(raw).unwrap();

    let header = LibraryHeader::parse(&v.header).unwrap();
    let master = unlock_with_passphrase(&header, &v.passphrase).unwrap();
    assert_eq!(hex::encode(master.as_bytes()), v.master_hex);

    assert!(unlock_with_passphrase(&header, "wrong passphrase").is_err());

    let b64 = v.encrypted_caption.strip_prefix("CG1E:").unwrap();
    let decrypted_json = decrypt_caption(&master, "CG1E", b64).unwrap();
    assert_eq!(decrypted_json, v.caption_json);

    let parsed_enc = parse_caption(&v.encrypted_caption, Some(&master))
        .unwrap()
        .unwrap();
    let parsed_plain = parse_caption(&v.plain_caption, None).unwrap().unwrap();
    match (parsed_enc, parsed_plain) {
        (ParsedCaption::Item(a), ParsedCaption::Item(b)) => {
            assert_eq!(a.id, b.id);
            assert_eq!(a.n, b.n);
            assert_eq!(a.s, b.s);
            assert_eq!(a.h, b.h);
        }
        _ => panic!("expected Item captions"),
    }

    let cipher_bytes = BASE64.decode(&v.file_cipher_b64).unwrap();
    let mut out = Vec::new();
    let (plain_len, _sha) = decrypt_cgfe_stream(
        &master,
        cipher_bytes.as_slice(),
        cipher_bytes.len() as u64,
        &mut out,
    )
    .unwrap();
    assert_eq!(plain_len, v.file_plaintext_length);
    assert_eq!(out.len() as u64, v.file_plaintext_length);
}

#[test]
fn format2_header_official_vector() {
    let raw = include_str!("vectors/format2-header.json");
    let v: Format2HeaderVector = serde_json::from_str(raw).unwrap();

    let header = LibraryHeader::parse(&v.header).unwrap();
    let h2 = match &header {
        LibraryHeader::E2eV2(h) => h,
        _ => panic!("expected E2eV2 header"),
    };

    let pk = derive_v2_passphrase_key(h2, &v.passphrase).unwrap();
    assert_eq!(hex::encode(pk), v.passphrase_key_hex);

    let master_from_pw = unlock_with_passphrase(&header, &v.passphrase).unwrap();
    assert_eq!(hex::encode(master_from_pw.as_bytes()), v.master_hex);

    let rk_bytes = decode_recovery_key(&v.recovery_key).unwrap();
    let rkk = derive_v2_recovery_lock_key(&rk_bytes);
    assert_eq!(hex::encode(rkk), v.recovery_lock_key_hex);

    let master_from_rk = unlock_with_recovery_key(&header, &v.recovery_key).unwrap();
    assert_eq!(hex::encode(master_from_rk.as_bytes()), v.master_hex);

    // Lowercase, spaces, and 0/1/8 -> O/I/B tolerance per CLOUD_FORMAT.md §6.1
    let messy_rk = v
        .recovery_key
        .to_lowercase()
        .replace('-', " ")
        .replace('o', "0")
        .replace('i', "1")
        .replace('b', "8");
    let master_messy = unlock_with_recovery_key(&header, &messy_rk).unwrap();
    assert_eq!(hex::encode(master_messy.as_bytes()), v.master_hex);

    // Pinned message with both cg:2 and decoy cg:1 picks cg:2
    let pinned = format!(
        "#cloudgallery-library {}\n#cloudgallery-library cg:1;e2e:1;it:600000;s:AAECAwQFBgcICQoLDA0ODw==;kc:AAAAAAAAAAAAAAAAAAAAAA==",
        v.header
    );
    let picked = LibraryHeader::parse_from_text(&pinned).unwrap().unwrap();
    assert!(matches!(picked, LibraryHeader::E2eV2(_)));
}

#[test]
fn trashlog_and_metalog_official_vectors() {
    for raw in [
        include_str!("vectors/trashlog1.json"),
        include_str!("vectors/metalog1.json"),
    ] {
        let v: NoteVector = serde_json::from_str(raw).unwrap();
        let master_bytes: [u8; 32] = hex::decode(&v.master_hex).unwrap().try_into().unwrap();
        let master = MasterKey::from_bytes(master_bytes);

        let enc = parse_caption(&v.encrypted_caption, Some(&master))
            .unwrap()
            .unwrap();
        let plain = parse_caption(&v.plain_caption, None).unwrap().unwrap();

        match (enc, plain) {
            (
                ParsedCaption::TrashNote { caption: a, .. },
                ParsedCaption::TrashNote { caption: b, .. },
            )
            | (
                ParsedCaption::MetaNote { caption: a, .. },
                ParsedCaption::MetaNote { caption: b, .. },
            ) => {
                assert_eq!(a.h, b.h);
                assert_eq!(a.n, b.n);
                assert_eq!(a.v, b.v);
            }
            _ => panic!("mismatched note types"),
        }
    }
}

#[test]
fn smart_punctuation_normalization() {
    assert_eq!(
        normalize_smart_punctuation("it\u{2019}s \u{201C}quoted\u{201D} \u{2014} end\u{2026}\u{00A0}ok"),
        "it's \"quoted\" -- end... ok"
    );
}
