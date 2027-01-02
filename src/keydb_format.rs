//! AACS Key Database parsing — KEYDB.cfg format.
//!
//! The one parser, serialiser and set of row rules for the format. It started as a copy of
//! libfreemkv's `aacs::keydb`, which is gone; there is no original to keep it in step with.
//! [`crate::KeydbSource`] and its line index run the same row checks as [`KeyDb::parse`], so a
//! change to which rows load belongs here. [`KeyDb::load`] returns a plain
//! [`std::io::Result`], not libfreemkv's error type.

use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::fs::File;
use std::io::{self, Read as _};
use std::path::Path;
use std::sync::Arc;

use libfreemkv::aacs::types::{DeviceKey, HostCert};
use libfreemkv::hex::{
    parse_hex_bytes, parse_hex_fixed, parse_hex_u8, parse_hex_u16, parse_hex_u32,
};

/// A keydb per-disc unit key: the CPS-unit number paired with its 16-byte key.
pub type NumberedUnitKey = (u32, [u8; 16]);

/// Upper bound on the keydb.cfg byte size (the public UHD keydb is ~62 MiB;
/// 128 MiB bounds a hostile/corrupt file). The SINGLE definition for the crate:
/// [`KeyDb::load`] uses it as the on-disk load cap and [`crate::KeydbSource`]
/// re-uses it as the decompression-bomb cap on the save/update path, so the two
/// can never drift out of lockstep.
pub(crate) const MAX_KEYDB_BYTES: u64 = 128 * 1024 * 1024;

/// Parsed AACS key database.
///
/// NO `#[derive(Debug)]`: see the hand-written redacting impl below. The
/// derive dumped every processing key and all ~181k discs' key material into
/// any `{:?}`.
pub struct KeyDb {
    /// Device keys for MKB processing
    pub device_keys: Vec<DeviceKey>,
    /// Processing keys (pre-computed media keys for specific MKB versions)
    pub processing_keys: Vec<[u8; 16]>,
    /// Host certificate + private key for SCSI authentication, paired with the
    /// keydb's revocation metadata (libfreemkv's `HostCert` stays pure; the
    /// `Revoked in MKBv<N>` annotation is tracked in this crate).
    pub host_certs: Vec<KeydbHostCert>,
    /// Per-disc VUK entries indexed by disc hash (hex lowercase).
    ///
    /// The key is `Arc<str>` and is the SAME allocation as the entry's own
    /// [`DiscEntry::disc_hash`], so a loaded db holds each hash once, not twice
    /// (~13 MB across the public keydb's 181k entries).
    /// `Arc<str>: Borrow<str>`, so lookups still take a plain `&str`.
    pub disc_entries: HashMap<Arc<str>, DiscEntry>,
}

// Key material must never leak via `{:?}`; both types below carry raw AACS key bytes.

impl fmt::Debug for KeyDb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyDb")
            .field("device_keys_len", &self.device_keys.len())
            .field("processing_keys_len", &self.processing_keys.len())
            .field("host_certs_len", &self.host_certs.len())
            .field("disc_entries_len", &self.disc_entries.len())
            .finish()
    }
}

impl fmt::Debug for DiscEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscEntry")
            .field("disc_hash", &self.disc_hash)
            .field("title", &self.title)
            .field("media_key", &self.media_key.map(|_| "<redacted>"))
            .field("vid", &self.vid.map(|_| "<redacted>"))
            .field("vuk", &self.vuk.map(|_| "<redacted>"))
            .field("unit_keys_len", &self.unit_keys.len())
            .field("mkb_version", &self.mkb_version)
            .field("volume_size", &self.volume_size)
            .field("is_uhd", &self.is_uhd)
            .finish()
    }
}

/// A keydb host certificate together with its revocation generation.
///
/// libfreemkv's [`HostCert`] is intentionally crypto-pure and carries no
/// revocation state; the keydb's `; Revoked in MKBv<N>` comment is parsed
/// here and stored alongside the cert so callers can filter by MKB generation
/// without modifying the library type.
#[derive(Debug, Clone)]
pub struct KeydbHostCert {
    /// The pure libfreemkv host certificate + private key(s).
    pub cert: HostCert,
    /// The MKB generation at which this host cert was revoked, parsed from a
    /// `; Revoked in MKBv<N>` comment. `None` when the cert carries no such
    /// annotation (treated as never-revoked).
    pub revoked_at_mkb: Option<u32>,
}

/// A per-disc entry from the key database.
///
/// NO `#[derive(Debug)]`: see the hand-written redacting impl above.
#[derive(Clone)]
pub struct DiscEntry {
    /// Disc hash (20 bytes, hex). `Arc<str>` so the entry and the
    /// [`KeyDb::disc_entries`] key that points at it share ONE allocation
    /// instead of two.
    pub disc_hash: Arc<str>,
    /// Disc title
    pub title: String,
    /// Media Key (16 bytes) — from MKB processing
    pub media_key: Option<[u8; 16]>,
    /// Volume ID — the AACS VID (the keydb `I` token), 16 bytes. NOT the disc's
    /// identity (that's `disc_hash`); this is the per-disc Volume ID used to
    /// derive the VUK.
    pub vid: Option<[u8; 16]>,
    /// Volume Unique Key (16 bytes) — decrypts title keys
    pub vuk: Option<[u8; 16]>,
    /// Unit keys (title keys) indexed by CPS unit number
    pub unit_keys: Vec<NumberedUnitKey>,
    /// MKB version parsed from the trailing `; MKBv<N>` comment, if present.
    pub mkb_version: Option<u32>,
    /// Volume size in bytes parsed from `VolumeSize: <N>` in the comment.
    pub volume_size: Option<u64>,
    /// True if the comment contains the literal `(UHD)` flag.
    pub is_uhd: bool,
}

// What follows `name` in `line`, up to the next `|`.
fn field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    Some(line.split(name).nth(1)?.split('|').next()?.trim())
}

// `value` without the `; comment` glued onto it.
fn uncommented(value: &str) -> &str {
    value.split(';').next().unwrap_or_default().trim()
}

// The number right after the first `marker` in `text`, as in `MKBv<N>` and `VolumeSize: <N>`.
fn parse_digits_after<T: std::str::FromStr>(text: &str, marker: &str) -> Option<T> {
    let digits = text.split_once(marker)?.1.trim_ascii_start();
    let end = digits.find(|c: char| !c.is_ascii_digit());
    digits[..end.unwrap_or(digits.len())].parse().ok()
}

// | DK | DEVICE_KEY 0x... | DEVICE_NODE 0x... | KEY_UV 0x... | KEY_U_MASK_SHIFT 0x...
fn parse_device_key(line: &str) -> Option<DeviceKey> {
    Some(DeviceKey {
        key: parse_hex_fixed(field(line, "DEVICE_KEY")?)?,
        node: parse_hex_u16(field(line, "DEVICE_NODE")?)?,
        uv: parse_hex_u32(field(line, "KEY_UV")?)?,
        u_mask_shift: parse_hex_u8(uncommented(field(line, "KEY_U_MASK_SHIFT")?))?,
    })
}

// An orphan DK row: only `DEVICE_KEY`, treated as terminal by the brute walker. `None` if a
// position field is present: that is a positioned DK (`parse_device_key`).
fn parse_orphan_dk(line: &str) -> Option<[u8; 16]> {
    let position = ["DEVICE_NODE", "KEY_UV", "KEY_U_MASK_SHIFT"];
    if position.iter().any(|name| line.contains(name)) {
        return None;
    }
    parse_hex_fixed(uncommented(field(line, "DEVICE_KEY")?))
}

// | PK | 0x...
fn parse_processing_key(line: &str) -> Option<[u8; 16]> {
    parse_hex_fixed(uncommented(line.split('|').nth(2)?))
}

// `| HC | HOST_PRIV_KEY 0x... | HOST_CERT 0x... ; Revoked in MKBv<N>`, or `| HC2 |` for AACS 2.0:
// the private key, the certificate and the revocation note. A certificate under `min_cert` bytes
// is dropped here, so that no handshake is tried with it.
fn parse_host_cert<const N: usize>(
    line: &str,
    min_cert: usize,
) -> Option<([u8; N], Vec<u8>, Option<u32>)> {
    let private_key = parse_hex_fixed(field(line, "HOST_PRIV_KEY")?)?;
    let certificate = parse_hex_bytes(uncommented(field(line, "HOST_CERT")?))?;
    let revoked_at_mkb = parse_digits_after(line, "Revoked in MKBv");
    (certificate.len() >= min_cert).then_some((private_key, certificate, revoked_at_mkb))
}

// What `KeyDb::parse` threw away, by reason.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParseStats {
    /// `| DK` rows that parsed as neither a positioned nor an orphan device key.
    pub dk_rejected: usize,
    /// `| PK` rows whose key field did not yield 16 bytes.
    pub pk_rejected: usize,
    /// `| HC` rows rejected (bad hex, short cert, missing field).
    pub hc_rejected: usize,
    /// `| HC2` rows rejected (bad hex, wrong priv length, short cert).
    pub hc2_rejected: usize,
    /// `0x… = …` disc rows the field parser refused outright.
    pub disc_rejected: usize,
    /// Disc rows that loaded with an `M`, `I`, `V` or `U` value that does not parse.
    pub disc_damaged: usize,
    /// Disc rows that REPLACED an earlier row with the same hash (last wins).
    /// Not necessarily corruption, but never something to discover silently:
    /// a duplicated hash means one of the two rows' keys is now unreachable.
    pub disc_duplicate: usize,
}

impl ParseStats {
    /// Total rows the parser refused. Excludes duplicates, which were parsed
    /// successfully and merely overwrote a sibling.
    fn rejected(&self) -> usize {
        self.dk_rejected
            + self.pk_rejected
            + self.hc_rejected
            + self.hc2_rejected
            + self.disc_rejected
            + self.disc_damaged
    }

    // Emit the one summary line, if there is anything to say; returns whether
    // it fired (tests use this). `pub(crate)` so `KeydbSource` can re-emit it
    // on a cache hit too, keeping the warning from going silent forever.
    pub(crate) fn log(&self) -> bool {
        if self.rejected() == 0 && self.disc_duplicate == 0 {
            return false;
        }
        tracing::warn!(
            target: "freemkv::keysource",
            dk_rejected = self.dk_rejected,
            pk_rejected = self.pk_rejected,
            hc_rejected = self.hc_rejected,
            hc2_rejected = self.hc2_rejected,
            disc_rejected = self.disc_rejected,
            disc_damaged = self.disc_damaged,
            disc_duplicate = self.disc_duplicate,
            "keydb.cfg lines were rejected while parsing; the file may be truncated or corrupt (keys past the damage will not resolve)"
        );
        true
    }
}

/// True when `line` is a row `KeyDb::parse` would actually ACCEPT into the db, not merely one
/// carrying the right prefix. `KeydbSource::save`'s "won't persist unparseable content" guard
/// counts entries with THIS, through [`dispatch_line`], so the count cannot drift from the parser.
pub(crate) fn is_parseable_entry_line(line: &str) -> bool {
    let mut keys = GlobalKeys::default();
    match dispatch_line(line, &mut keys, &mut ParseStats::default()) {
        Some(row) => disc_row_hash(row).is_some(),
        None => {
            !keys.device_keys.is_empty()
                || !keys.processing_keys.is_empty()
                || !keys.host_certs.is_empty()
        }
    }
}

/// The keydb's global (non-disc) rows: device keys, processing keys, host certs.
/// A few hundred rows at most, unlike the ~181k disc rows.
#[derive(Default)]
pub(crate) struct GlobalKeys {
    pub device_keys: Vec<DeviceKey>,
    pub processing_keys: Vec<[u8; 16]>,
    pub host_certs: Vec<KeydbHostCert>,
    // An `HC` row was rejected after the last one that loaded: a following `HC2` row
    // belongs to the rejected one.
    hc_broken: bool,
}

/// One keydb line, as `str::lines` yields it (a leading BOM already stripped):
/// DK/PK/HC/HC2 rows go into `keys` (rejections counted in `stats`), comments
/// and blank lines are skipped, and a `0x`/`0X` row is returned trimmed for the
/// caller's disc-row handling. The ONE dispatch [`KeyDb::parse_counted`] and the
/// keydb index both run, so the two cannot drift.
pub(crate) fn dispatch_line<'a>(
    line: &'a str,
    keys: &mut GlobalKeys,
    stats: &mut ParseStats,
) -> Option<&'a str> {
    let line = line.trim();
    if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
        return None;
    }

    // Positioned rows -> `device_keys` (tree walk); orphan rows (no position fields) ->
    // `processing_keys` (brute walker). Per AACS a "PK" IS a DK at terminal position.
    if line.starts_with("| DK") {
        if let Some(dk) = parse_device_key(line) {
            keys.device_keys.push(dk);
        } else if let Some(key) = parse_orphan_dk(line) {
            keys.processing_keys.push(key);
        } else {
            stats.dk_rejected += 1;
        }
        return None;
    }

    if line.starts_with("| PK") {
        match parse_processing_key(line) {
            Some(pk) => keys.processing_keys.push(pk),
            None => stats.pk_rejected += 1,
        }
        return None;
    }

    // Host Certificate (AACS 2.0). Augments the preceding HC (AACS 1.0) row. With no HC
    // row of its own (first in the file, after another HC2 row or a rejected HC row) it
    // is carried on a HostCert with an empty v1 cert, never written over another's.
    if line.starts_with("| HC2") {
        let Some((private_key, certificate, revoked_at_mkb)) = parse_host_cert(line, 132) else {
            stats.hc2_rejected += 1;
            return None;
        };
        let own_hc = keys
            .host_certs
            .last_mut()
            .filter(|hc| hc.cert.private_key_v2.is_none() && !keys.hc_broken);
        if let Some(hc) = own_hc {
            hc.cert.private_key_v2 = Some(private_key);
            hc.cert.certificate_v2 = Some(certificate);
            // The note can stand on the HC2 line instead of the HC line.
            hc.revoked_at_mkb = hc.revoked_at_mkb.or(revoked_at_mkb);
        } else {
            keys.host_certs.push(KeydbHostCert {
                cert: HostCert {
                    private_key: [0u8; 20],
                    certificate: Vec::new(),
                    private_key_v2: Some(private_key),
                    certificate_v2: Some(certificate),
                },
                revoked_at_mkb,
            });
        }
        return None;
    }

    // Host Certificate (AACS 1.0), 92 bytes.
    if line.starts_with("| HC") {
        let parsed = parse_host_cert(line, 92);
        keys.hc_broken = parsed.is_none();
        match parsed {
            Some((private_key, certificate, revoked_at_mkb)) => {
                keys.host_certs.push(KeydbHostCert {
                    cert: HostCert {
                        private_key,
                        certificate,
                        private_key_v2: None,
                        certificate_v2: None,
                    },
                    revoked_at_mkb,
                });
            }
            None => stats.hc_rejected += 1,
        }
        return None;
    }

    // Gate on the `0x` PREFIX alone, not the ` = ` a disc row also needs: the caller COUNTS a
    // malformed `0x…` row as rejected, never silently dropping it.
    (line.starts_with("0x") || line.starts_with("0X")).then_some(line)
}

// One value of a disc row's `| TAG | value` fields.
enum DiscField {
    MediaKey([u8; 16]),
    Vid([u8; 16]),
    Vuk([u8; 16]),
    UnitKey(u32, [u8; 16]),
}

// Hands `found` each value that parses in `rest` (a disc row after its ` = `) and returns
// how many did not. Allocation-free: the keydb index runs it on every row.
fn scan_disc_fields(rest: &str, mut found: impl FnMut(DiscField)) -> usize {
    let mut damaged = 0;
    // The first chunk is ALWAYS the title; skipping it stops a title matching a field
    // tag ("M"/"I"/"V"/"U") from being eaten as one and shadowing the real field.
    let mut parts = rest.split(" | ").skip(1);
    while let Some(part) = parts.next() {
        let tag = part.trim();
        if !matches!(tag, "M" | "I" | "V" | "U") {
            continue;
        }
        let Some(value) = parts.next() else {
            break;
        };
        let value = uncommented(value);
        if tag == "U" {
            // Unit keys: "1-0xKEY 2-0xKEY".
            for pair in value.split(' ').map(str::trim) {
                if pair.is_empty() || pair == "|" {
                    continue;
                }
                let parsed = pair
                    .split_once('-')
                    .and_then(|(n, k)| Some((n.parse::<u32>().ok()?, parse_hex_fixed(k)?)));
                match parsed {
                    Some((n, k)) => found(DiscField::UnitKey(n, k)),
                    None => damaged += 1,
                }
            }
        } else if !value.is_empty() {
            match parse_hex_fixed(value) {
                Some(k) => found(match tag {
                    "M" => DiscField::MediaKey(k),
                    "I" => DiscField::Vid(k),
                    _ => DiscField::Vuk(k),
                }),
                None => damaged += 1,
            }
        }
    }
    damaged
}

/// Whether an accepted disc row holds a key value that does not parse.
pub(crate) fn disc_row_damaged(line: &str) -> bool {
    line.split_once(" = ")
        .is_some_and(|(_, rest)| scan_disc_fields(rest, |_| {}) > 0)
}

/// The trimmed `0x…` hash field of a disc row, exactly when
/// [`KeyDb::parse_disc_entry`] accepts the row (its only failure modes are a
/// missing ` = ` and a bad hash). Allocation-free. The hash keeps its original
/// case; the stored form is its ASCII lowercase.
pub(crate) fn disc_row_hash(line: &str) -> Option<&str> {
    let (hash_part, _) = line.split_once(" = ")?;
    // The hash must be `0x` + hex digits and nothing else. Anything looser
    // (whitespace, a stray `=`) would load here but re-parse under a
    // different hash after `to_keydb_cfg`, colliding with another row.
    let hash = hash_part.trim();
    let digits = hash
        .strip_prefix("0x")
        .or_else(|| hash.strip_prefix("0X"))?;
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit())).then_some(hash)
}

/// A disc hash as a caller may write it (any case, padded, with or without `0x`), in the form
/// the disc rows are stored under.
pub(crate) fn stored_hash(disc_hash: &str) -> String {
    let lower = disc_hash.trim().to_lowercase();
    format!("0x{}", lower.trim_start_matches("0x"))
}

/// Every host cert, best first, with no disc input: certs with no `Revoked in MKBv<N>` note in
/// file order, then revoked ones by latest revocation (a later one is the better bet without
/// knowing the disc's generation).
pub(crate) fn rank_host_certs(certs: &[KeydbHostCert]) -> Vec<HostCert> {
    let mut ranked: Vec<&KeydbHostCert> = certs.iter().collect();
    ranked.sort_by_key(|hc| {
        let r = hc.revoked_at_mkb;
        (r.is_some(), std::cmp::Reverse(r))
    });
    ranked.into_iter().map(|hc| hc.cert.clone()).collect()
}

/// The over-the-cap load error (the same text from every loader).
pub(crate) fn over_cap_error(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "keydb.cfg exceeds {MAX_KEYDB_BYTES} byte cap: {}",
            path.display()
        ),
    )
}

/// The not-UTF-8 load error (the same text from every loader).
pub(crate) fn not_utf8_error(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("keydb.cfg is not valid UTF-8: {}", path.display()),
    )
}

// Bytes as a keydb holds them: `0x` and lower-case digits.
struct Hex<'a>(&'a [u8]);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("0x")?;
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl KeyDb {
    /// An empty KeyDb, to fill by hand; [`KeyDb::load`] and [`KeyDb::parse`] give a populated one.
    pub fn empty() -> Self {
        KeyDb {
            device_keys: Vec::new(),
            processing_keys: Vec::new(),
            host_certs: Vec::new(),
            disc_entries: HashMap::new(),
        }
    }

    /// Parse a KEYDB.cfg file from a string.
    ///
    /// Lines the parser cannot use are counted and summarised in ONE
    /// `tracing::warn!` — they are never dropped silently.
    pub fn parse(data: &str) -> Self {
        let (db, stats) = Self::parse_counted(data);
        stats.log();
        db
    }

    // `Self::parse` without the log, and what it counted.
    pub(crate) fn parse_counted(data: &str) -> (Self, ParseStats) {
        let mut stats = ParseStats::default();
        let mut keys = GlobalKeys::default();
        let mut disc_entries: HashMap<Arc<str>, DiscEntry> = HashMap::new();

        // Strip a leading UTF-8 BOM (U+FEFF): it is NOT trim()-able whitespace, so
        // it would cling to line 1's `0x…` hash and silently drop the first disc
        // row (a keydb saved by a Windows editor).
        let data = data.strip_prefix('\u{feff}').unwrap_or(data);

        // No entry cap — a keydb must hold every row.
        for line in data.lines() {
            let Some(line) = dispatch_line(line, &mut keys, &mut stats) else {
                continue;
            };
            let Some(entry) = Self::parse_disc_entry(line) else {
                stats.disc_rejected += 1;
                continue;
            };
            stats.disc_damaged += usize::from(disc_row_damaged(line));
            // The map key IS the entry's own `disc_hash` allocation, not a second copy.
            let replaced = disc_entries.insert(entry.disc_hash.clone(), entry);
            stats.disc_duplicate += usize::from(replaced.is_some());
        }

        let db = KeyDb {
            device_keys: keys.device_keys,
            processing_keys: keys.processing_keys,
            host_certs: keys.host_certs,
            disc_entries,
        };
        (db, stats)
    }

    /// Load a KEYDB.cfg from disk.
    ///
    /// A read failure (missing/unreadable file, non-UTF-8 content) surfaces
    /// as an [`std::io::Error`] (the cap-exceeded case as
    /// [`std::io::ErrorKind::InvalidData`]). Note that [`Self::parse`] itself
    /// is lenient: a syntactically valid but key-less file parses to an empty
    /// [`KeyDb`] rather than an error — callers needing a non-empty db must
    /// check the parsed contents.
    pub fn load(path: &Path) -> io::Result<Self> {
        let (db, stats) = Self::load_counted(File::open(path)?, path)?;
        stats.log();
        Ok(db)
    }

    // `Self::load` from an ALREADY-OPEN file, without the log.
    pub(crate) fn load_counted(f: File, path: &Path) -> io::Result<(Self, ParseStats)> {
        // Read through a hard `take` cap rather than trusting a stat: a `metadata`
        // pre-check reports len 0 for a FIFO/char device (e.g. would read `/dev/zero` forever).
        let mut buf = Vec::new();
        f.take(MAX_KEYDB_BYTES + 1).read_to_end(&mut buf)?;
        if buf.len() as u64 > MAX_KEYDB_BYTES {
            return Err(over_cap_error(path));
        }
        let data = String::from_utf8(buf).map_err(|_| not_utf8_error(path))?;
        Ok(Self::parse_counted(&data))
    }

    /// Look up a disc by its hash, in any case, with or without the `0x`.
    pub fn find_disc(&self, disc_hash: &str) -> Option<&DiscEntry> {
        self.disc_entries.get(stored_hash(disc_hash).as_str())
    }

    /// Serialize back to keydb.cfg text — the INVERSE of [`Self::parse`], so the
    /// keydb wire format lives in ONE place (parse + emit together). Emits, in a
    /// deterministic order: host certs, device keys, processing keys, then one
    /// line per disc entry (sorted by hash). `parse(to_keydb_cfg(kd))` reproduces
    /// every field. Used by the key-import tool to export a complete keydb.cfg (keys + host certs + VIDs).
    pub fn to_keydb_cfg(&self) -> String {
        let mut out = String::new();
        // Writing to a `String` cannot fail.
        let _ = self.write_cfg(&mut out);
        out
    }

    fn write_cfg(&self, out: &mut String) -> fmt::Result {
        // A cert with only the AACS 2.0 half goes first: behind an `HC` row without one, the
        // parser would give it to that row.
        let (hc2_only, with_hc): (Vec<_>, Vec<_>) = self.host_certs.iter().partition(|hc| {
            hc.cert.certificate.is_empty()
                && hc.cert.private_key_v2.is_some()
                && hc.cert.certificate_v2.is_some()
        });
        let hc2_only = hc2_only.into_iter().map(|hc| (hc, false));
        for (hc, has_hc_row) in hc2_only.chain(with_hc.into_iter().map(|hc| (hc, true))) {
            let cert = &hc.cert;
            let mut revoked = hc
                .revoked_at_mkb
                .map(|n| format!(" ; Revoked in MKBv{n}"))
                .unwrap_or_default();
            if has_hc_row {
                let (key, cert) = (Hex(&cert.private_key), Hex(&cert.certificate));
                writeln!(
                    out,
                    "| HC | HOST_PRIV_KEY {key} | HOST_CERT {cert}{revoked}"
                )?;
                revoked.clear();
            }
            if let (Some(key), Some(cert)) = (&cert.private_key_v2, &cert.certificate_v2) {
                let (key, cert) = (Hex(key), Hex(cert));
                writeln!(
                    out,
                    "| HC2 | HOST_PRIV_KEY {key} | HOST_CERT {cert}{revoked}"
                )?;
            }
        }

        for dk in &self.device_keys {
            writeln!(
                out,
                "| DK | DEVICE_KEY {} | DEVICE_NODE 0x{:04x} | KEY_UV 0x{:08x} | KEY_U_MASK_SHIFT 0x{:02x}",
                Hex(&dk.key),
                dk.node,
                dk.uv,
                dk.u_mask_shift
            )?;
        }
        for pk in &self.processing_keys {
            writeln!(out, "| PK | {}", Hex(pk))?;
        }

        // Sorted by hash for a deterministic, diff-friendly file.
        let mut discs: Vec<_> = self.disc_entries.iter().collect();
        discs.sort_unstable_by_key(|(hash, _)| *hash);
        for (hash, d) in discs {
            // The stored hash carries its `0x`, and the title is kept as it was read.
            let title = if d.title.is_empty() {
                "Unknown"
            } else {
                &d.title
            };
            write!(out, "{hash} = {title}")?;
            for (tag, key) in [("M", d.media_key), ("I", d.vid), ("V", d.vuk)] {
                if let Some(key) = key {
                    write!(out, " | {tag} | {}", Hex(&key))?;
                }
            }
            if !d.unit_keys.is_empty() {
                out.push_str(" | U |");
                for (n, k) in &d.unit_keys {
                    write!(out, " {n}-{}", Hex(k))?;
                }
            }
            // After the last field, whichever it is: every value is cut at the `;`.
            if d.mkb_version.is_some() || d.volume_size.is_some() || d.is_uhd {
                out.push_str(" ;");
                if let Some(v) = d.mkb_version {
                    write!(out, " MKBv{v}")?;
                }
                if let Some(size) = d.volume_size {
                    write!(out, " VolumeSize: {size}")?;
                }
                if d.is_uhd {
                    out.push_str(" (UHD)");
                }
            }
            out.push('\n');
        }
        Ok(())
    }

    // 0x<hash> = <title> | D | <date> | M | 0x<mk> | I | 0x<id> | V | 0x<vuk> | U | <unit_keys> ; <comment>
    pub(crate) fn parse_disc_entry(line: &str) -> Option<DiscEntry> {
        let (_, rest) = line.split_once(" = ")?;
        // `disc_row_hash` is the whole accept/reject decision: the rest cannot fail.
        let disc_hash: Arc<str> = Arc::from(disc_row_hash(line)?.to_ascii_lowercase());

        // Title kept VERBATIM (trimmed), a faithful copy for exact round-trip. The `;`
        // comment follows the last key field; only a title-only row carries it in the
        // title's own chunk, so a `;` in any other title belongs to the title.
        let (title, comment) = match rest.split_once(" | ") {
            Some((title, fields)) => (title, fields.split_once(';').map_or("", |(_, c)| c)),
            None => rest.split_once(';').unwrap_or((rest, "")),
        };
        let mut entry = DiscEntry {
            disc_hash,
            title: title.trim().to_string(),
            media_key: None,
            vid: None,
            vuk: None,
            unit_keys: Vec::new(),
            // e.g. "; MKBv76/BEE/FindVUK 1.74 - VolumeSize: 81309007872 (UHD)"
            mkb_version: parse_digits_after(comment, "MKBv"),
            volume_size: parse_digits_after(comment, "VolumeSize:"),
            is_uhd: comment.contains("(UHD)"),
        };
        scan_disc_fields(rest, |field| match field {
            DiscField::MediaKey(k) => entry.media_key = Some(k),
            DiscField::Vid(k) => entry.vid = Some(k),
            DiscField::Vuk(k) => entry.vuk = Some(k),
            DiscField::UnitKey(n, k) => entry.unit_keys.push((n, k)),
        });
        Some(entry)
    }
}

#[cfg(test)]
#[path = "keydb_format_tests.rs"]
mod tests;
