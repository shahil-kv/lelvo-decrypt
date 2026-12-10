use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;

pub const HEADER_TAG: &str = "#cloudgallery-library";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LibraryHeader {
    Plain,
    E2eV1(E2eV1Header),
    E2eV2(E2eV2Header),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct E2eV1Header {
    pub iterations: u32,
    pub salt: Vec<u8>,
    pub key_check: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct E2eV2Header {
    pub time_cost: u32,
    pub memory_kib: u32,
    pub parallelism: u32,
    pub salt: Vec<u8>,
    pub wrapped_passphrase: Vec<u8>,
    pub wrapped_recovery: Vec<u8>,
}

impl LibraryHeader {
    pub fn is_encrypted(&self) -> bool {
        !matches!(self, LibraryHeader::Plain)
    }

    /// Parse a single header string (`cg:1`, `cg:1;e2e:1;...`, `cg:2;e2e:1;...`).
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let mut parts = trimmed.split(';');
        let version_part = parts
            .next()
            .ok_or_else(|| anyhow!("empty library header"))?;
        let version: u32 = version_part
            .strip_prefix("cg:")
            .ok_or_else(|| anyhow!("header does not start with cg:"))?
            .parse()
            .context("invalid header format version")?;

        if version > 2 {
            bail!(
                "library uses newer format version cg:{version}; please update lelvo-decrypt"
            );
        }

        let mut kv = std::collections::HashMap::new();
        for pair in parts {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair
                .split_once(':')
                .ok_or_else(|| anyhow!("malformed header field: {pair}"))?;
            kv.insert(k, v);
        }

        let e2e = kv.get("e2e").copied() == Some("1");

        match (version, e2e) {
            (1, false) => Ok(LibraryHeader::Plain),
            (1, true) => {
                let iterations: u32 = kv
                    .get("it")
                    .ok_or_else(|| anyhow!("missing 'it' in cg:1 e2e header"))?
                    .parse()
                    .context("invalid PBKDF2 iterations")?;
                if iterations < 100_000 {
                    bail!("PBKDF2 iterations ({iterations}) below minimum 100000");
                }
                if iterations > 10_000_000 {
                    bail!("PBKDF2 iterations ({iterations}) above maximum 10000000");
                }
                let salt = decode_b64(kv.get("s"), "s")?;
                let key_check = decode_b64(kv.get("kc"), "kc")?;
                if salt.len() != 16 {
                    bail!("unexpected salt length: {}", salt.len());
                }
                if key_check.len() != 16 {
                    bail!("unexpected key-check length: {}", key_check.len());
                }
                Ok(LibraryHeader::E2eV1(E2eV1Header {
                    iterations,
                    salt,
                    key_check,
                }))
            }
            (2, true) => {
                let a2 = kv
                    .get("a2")
                    .ok_or_else(|| anyhow!("missing 'a2' in cg:2 e2e header"))?;
                let nums: Vec<u32> = a2
                    .split(',')
                    .map(|s| s.parse::<u32>().context("invalid argon2id parameter"))
                    .collect::<Result<Vec<_>>>()?;
                if nums.len() != 3 {
                    bail!("expected 3 argon2id parameters in a2, got {}", nums.len());
                }
                let (time_cost, memory_kib, parallelism) = (nums[0], nums[1], nums[2]);
                if memory_kib < 19_456 {
                    bail!("Argon2id memory ({memory_kib} KiB) below minimum 19456 KiB");
                }
                if memory_kib > 1_048_576 {
                    bail!("Argon2id memory ({memory_kib} KiB) above maximum 1048576 KiB");
                }
                if time_cost == 0 || time_cost > 10 {
                    bail!("Argon2id time cost ({time_cost}) out of range 1..=10");
                }
                if parallelism == 0 {
                    bail!("Argon2id parallelism must be >= 1");
                }
                let salt = decode_b64(kv.get("s"), "s")?;
                let wrapped_passphrase = decode_b64(kv.get("wk"), "wk")?;
                let wrapped_recovery = decode_b64(kv.get("rk"), "rk")?;
                if salt.len() != 16 {
                    bail!("unexpected salt length: {}", salt.len());
                }
                Ok(LibraryHeader::E2eV2(E2eV2Header {
                    time_cost,
                    memory_kib,
                    parallelism,
                    salt,
                    wrapped_passphrase,
                    wrapped_recovery,
                }))
            }
            (2, false) => bail!("cg:2 header without e2e:1 is not valid"),
            _ => bail!("unsupported header version cg:{version}"),
        }
    }

    /// Extract the newest supported header from a pinned message or channel description.
    /// Per CLOUD_FORMAT.md §1, a cg:2 pinned message also includes a decoy cg:1 line for old
    /// readers, so we always pick the highest supported version found.
    pub fn parse_from_text(text: &str) -> Result<Option<Self>> {
        let mut best: Option<(u32, LibraryHeader)> = None;
        for line in text.lines() {
            let trimmed = line.trim();
            let candidate = if let Some(rest) = trimmed.strip_prefix(HEADER_TAG) {
                rest.trim()
            } else if trimmed.starts_with("cg:") {
                trimmed
            } else {
                continue;
            };

            if !candidate.starts_with("cg:") {
                continue;
            }

            let parsed = Self::parse(candidate)?;
            let rank = match parsed {
                LibraryHeader::Plain => 1,
                LibraryHeader::E2eV1(_) => 1,
                LibraryHeader::E2eV2(_) => 2,
            };
            if best.as_ref().is_none_or(|(r, _)| rank > *r) {
                best = Some((rank, parsed));
            }
        }
        Ok(best.map(|(_, h)| h))
    }
}

fn decode_b64(val: Option<&&str>, name: &str) -> Result<Vec<u8>> {
    let raw = val.ok_or_else(|| anyhow!("missing '{name}' in header"))?;
    BASE64
        .decode(raw)
        .with_context(|| format!("invalid base64 for header field '{name}'"))
}
