//! AACS Key Database parsing — KEYDB.cfg format.
//!
//! The one parser, serialiser and set of row rules for the format. It started as a copy of
//! libfreemkv's `aacs::keydb`, which is gone; there is no original to keep it in step with.
//! [`crate::KeydbSource`] and its line index run the same row checks as [`KeyDb::parse`], so a
//! change to which rows load belongs here. [`KeyDb::load`] returns a plain
//! [`std::io::Result`], not libfreemkv's error type.
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::Arc;

use libfreemkv::aacs::types::{DeviceKey, HostCert};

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

impl std::fmt::Debug for KeyDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyDb")
            .field("device_keys_len", &self.device_keys.len())
            .field("processing_keys_len", &self.processing_keys.len())
            .field("host_certs_len", &self.host_certs.len())
            .field("disc_entries_len", &self.disc_entries.len())
            .finish()
    }
}

impl std::fmt::Debug for DiscEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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

// Parse a hex string like "0xABCD..." into bytes. Operates on bytes, not
// `&str` char boundaries: the keydb is third-party content, so a non-ASCII
// scalar must not panic on a mid-codepoint slice. Non-hex byte -> `None`.
pub(crate) fn parse_hex(s: &str) -> Option<Vec<u8>> {
    // The one workspace hex parser (strips an optional 0x/0X, byte-based).
    libfreemkv::hex::parse_hex_bytes(s)
}

// Read digits right after the first `marker` in `text`. Byte-based so
// untrusted comment text never panics on a char boundary; skips whitespace
// before the digits, serving both `MKBv<N>` and `VolumeSize: <N>`.
fn parse_digits_after<T: std::str::FromStr>(text: &str, marker: &str) -> Option<T> {
    let bytes = text.as_bytes();
    let start = text.find(marker)? + marker.len();
    let mut i = start;
    // Skip any whitespace between the marker and the digits.
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let digit_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == digit_start {
        return None;
    }
    // The digit run is pure ASCII, so this slice is a valid str.
    std::str::from_utf8(&bytes[digit_start..i])
        .ok()?
        .parse()
        .ok()
}

/// Parse the host-cert revocation generation from a `Revoked in MKBv<N>`
/// comment on a `| HC |`/`| HC2 |` line. `None` when absent.
fn parse_revoked_at_mkb(line: &str) -> Option<u32> {
    parse_digits_after(line, "Revoked in MKBv")
}

/// Parse hex into a fixed-size array.
pub(crate) fn parse_hex16(s: &str) -> Option<[u8; 16]> {
    libfreemkv::hex::parse_hex_fixed::<16>(s)
}

pub(crate) fn parse_hex20(s: &str) -> Option<[u8; 20]> {
    libfreemkv::hex::parse_hex_fixed::<20>(s)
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

/// True when `line` is a row `KeyDb::parse` would actually ACCEPT into the db: a disc row, or a
/// DK/PK/HC/HC2 row its real parser accepts, not merely one carrying the right prefix.
/// `KeydbSource::save`'s "won't persist unparseable content" guard counts entries with THIS,
/// through [`dispatch_line`], so the count cannot drift from the parser.
pub(crate) fn is_parseable_entry_line(line: &str) -> bool {
    let mut keys = GlobalKeys::default();
    match dispatch_line(line, &mut keys, &mut ParseStats::default()) {
        Some(row) => KeyDb::parse_disc_entry(row).is_some(),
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

    // Skip comments and empty lines
    if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
        return None;
    }

    // Device Key: positioned rows -> `device_keys` (tree walk); orphan
    // rows (no position fields) -> `processing_keys` (brute walker).
    // Per AACS a "PK" IS a DK at terminal position, so both are DKs here.
    if line.starts_with("| DK") {
        if let Some(dk) = KeyDb::parse_device_key(line) {
            keys.device_keys.push(dk);
        } else if let Some(key) = KeyDb::parse_orphan_dk(line) {
            keys.processing_keys.push(key);
        } else {
            stats.dk_rejected += 1;
        }
        return None;
    }

    // Processing Key
    if line.starts_with("| PK") {
        if let Some(pk) = KeyDb::parse_processing_key(line) {
            keys.processing_keys.push(pk);
        } else {
            stats.pk_rejected += 1;
        }
        return None;
    }

    // Host Certificate (AACS 2.0). Augments the preceding HC (AACS 1.0) row. With no HC
    // row of its own (first in the file, after another HC2 row or a rejected HC row) it
    // is carried on a HostCert with an empty v1 cert, never written over another's.
    if line.starts_with("| HC2") {
        if let Some((pk, cert, revoked_at_mkb)) = KeyDb::parse_host_cert_v2(line) {
            let own_hc = keys
                .host_certs
                .last_mut()
                .filter(|hc| hc.cert.private_key_v2.is_none() && !keys.hc_broken);
            if let Some(hc) = own_hc {
                hc.cert.private_key_v2 = Some(pk);
                hc.cert.certificate_v2 = Some(cert);
                // The revocation annotation can live on the HC2 line
                // instead of the HC line; carry it onto the combined
                // cert if the HC line had none, so it isn't lost.
                if hc.revoked_at_mkb.is_none() {
                    hc.revoked_at_mkb = revoked_at_mkb;
                }
            } else {
                keys.host_certs.push(KeydbHostCert {
                    cert: HostCert {
                        private_key: [0u8; 20],
                        certificate: Vec::new(),
                        private_key_v2: Some(pk),
                        certificate_v2: Some(cert),
                    },
                    revoked_at_mkb,
                });
            }
        } else {
            stats.hc2_rejected += 1;
        }
        return None;
    }

    // Host Certificate (AACS 1.0)
    if line.starts_with("| HC") {
        if let Some(hc) = KeyDb::parse_host_cert(line) {
            keys.host_certs.push(hc);
            keys.hc_broken = false;
        } else {
            stats.hc_rejected += 1;
            keys.hc_broken = true;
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
        // A trailing `; comment` is glued onto the row's last value.
        let value = value.split(';').next().unwrap_or("").trim();
        if tag == "U" {
            // Unit keys: "1-0xKEY 2-0xKEY".
            for pair in value.split(' ').map(str::trim) {
                if pair.is_empty() || pair == "|" {
                    continue;
                }
                let parsed = pair
                    .split_once('-')
                    .and_then(|(n, k)| Some((n.parse::<u32>().ok()?, parse_hex16(k)?)));
                match parsed {
                    Some((n, k)) => found(DiscField::UnitKey(n, k)),
                    None => damaged += 1,
                }
            }
        } else if !value.is_empty() {
            match parse_hex16(value) {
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
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(hash)
}

/// Every host cert, best first (see [`KeyDb::host_certs_ranked`]).
pub(crate) fn rank_host_certs(certs: &[KeydbHostCert]) -> Vec<HostCert> {
    let mut ranked: Vec<&KeydbHostCert> = certs.iter().collect();
    // Stable sort: ties (every unannotated cert, equal revocations) keep file order.
    ranked.sort_by_key(|hc| {
        let r = hc.revoked_at_mkb;
        (r.is_some(), std::cmp::Reverse(r.unwrap_or(0)))
    });
    ranked.into_iter().map(|hc| hc.cert.clone()).collect()
}

/// The over-the-cap load error (the same text from every loader).
pub(crate) fn over_cap_error(path: &std::path::Path) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!(
            "keydb.cfg exceeds {MAX_KEYDB_BYTES} byte cap: {}",
            path.display()
        ),
    )
}

/// The not-UTF-8 load error (the same text from every loader).
pub(crate) fn not_utf8_error(path: &std::path::Path) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("keydb.cfg is not valid UTF-8: {}", path.display()),
    )
}

impl KeyDb {
    /// Construct an empty KeyDb. Used by unit tests; production code
    /// reaches a populated KeyDb via [`KeyDb::load`] or [`KeyDb::parse`].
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

    /// [`Self::parse`] without the log — the seam the rejection-counting tests
    /// assert on (a `tracing` subscriber would be the only other way to observe
    /// a count, and the count is the thing under test, not its formatting).
    pub(crate) fn parse_counted(data: &str) -> (Self, ParseStats) {
        let mut stats = ParseStats::default();
        let mut keys = GlobalKeys::default();
        let mut disc_entries: HashMap<Arc<str>, DiscEntry> = HashMap::new();

        // Strip a leading UTF-8 BOM (U+FEFF): it is NOT trim()-able whitespace, so
        // it would cling to line 1's `0x…` hash and silently drop the first disc
        // row (a keydb saved by a Windows editor).
        let data = data.strip_prefix('\u{feff}').unwrap_or(data);

        for line in data.lines() {
            // A malformed `0x…` row is COUNTED as rejected, never silently
            // dropped. No entry cap — a keydb must hold every row.
            let Some(line) = dispatch_line(line, &mut keys, &mut stats) else {
                continue;
            };
            match Self::parse_disc_entry(line) {
                // The map key IS the entry's own `disc_hash` allocation
                // (`Arc` clone, no second copy of the string).
                Some(entry) => {
                    stats.disc_damaged += usize::from(disc_row_damaged(line));
                    if disc_entries
                        .insert(entry.disc_hash.clone(), entry)
                        .is_some()
                    {
                        stats.disc_duplicate += 1;
                    }
                }
                None => stats.disc_rejected += 1,
            }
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
    pub fn load(path: &std::path::Path) -> std::io::Result<Self> {
        let (db, stats) = Self::load_counted(std::fs::File::open(path)?, path)?;
        stats.log();
        Ok(db)
    }

    // `Self::load` from an ALREADY-OPEN file, without the log.
    pub(crate) fn load_counted(
        f: std::fs::File,
        path: &std::path::Path,
    ) -> std::io::Result<(Self, ParseStats)> {
        // Read through a hard `take` cap rather than trusting a stat: a
        // `metadata` pre-check reports len 0 for a FIFO/char device (e.g. would
        // read `/dev/zero` forever). One byte past cap matches `read_capped_to_string`.
        use std::io::Read;
        let mut buf = Vec::new();
        f.take(MAX_KEYDB_BYTES + 1).read_to_end(&mut buf)?;
        if buf.len() as u64 > MAX_KEYDB_BYTES {
            return Err(over_cap_error(path));
        }
        let data = String::from_utf8(buf).map_err(|_| not_utf8_error(path))?;
        Ok(Self::parse_counted(&data))
    }

    /// Look up a disc by its hash. Returns the VUK if found.
    pub fn find_vuk(&self, disc_hash: &str) -> Option<[u8; 16]> {
        let hash = disc_hash
            .trim()
            .to_lowercase()
            .trim_start_matches("0x")
            .to_string();
        // Try with 0x prefix and without; every stored key currently carries
        // the prefix, so the no-prefix fallback is a defensive match kept for
        // the prefix-agnostic lookup contract.
        self.disc_entries
            .get(format!("0x{hash}").as_str())
            .or_else(|| self.disc_entries.get(hash.as_str()))
            .and_then(|e| e.vuk)
    }

    /// Look up a disc by its hash. Returns the full entry.
    pub fn find_disc(&self, disc_hash: &str) -> Option<&DiscEntry> {
        let hash = disc_hash
            .trim()
            .to_lowercase()
            .trim_start_matches("0x")
            .to_string();
        // No-prefix fallback below (every stored key carries "0x", see
        // find_vuk); kept as a defensive match for the lookup contract.
        self.disc_entries
            .get(format!("0x{hash}").as_str())
            .or_else(|| self.disc_entries.get(hash.as_str()))
    }

    /// Iterate every disc entry.
    pub fn iter_disc_entries(&self) -> impl Iterator<Item = &DiscEntry> {
        self.disc_entries.values()
    }

    /// The host certs usable at MKB generation `mkb`.
    ///
    /// A cert annotated `Revoked in MKBv<R>` is unusable once the disc's MKB
    /// generation reaches `R` (an AACS MKB revokes a cert from its own
    /// generation onward), so it is included only while `gen < R`. When `mkb`
    /// is `None` the disc's generation is unknown and cannot be filtered, so
    /// every cert is returned; certs with no revocation annotation are always
    /// returned.
    #[deprecated(note = "use host_certs_ranked; host cert selection takes no disc input")]
    pub fn host_certs(&self, mkb: Option<u32>) -> Vec<HostCert> {
        self.host_certs
            .iter()
            .filter(|hc| match (hc.revoked_at_mkb, mkb) {
                (None, _) => true,
                (Some(_), None) => true,
                (Some(revoked), Some(disc_gen)) => disc_gen < revoked,
            })
            .map(|hc| hc.cert.clone())
            .collect()
    }

    /// Every host cert, best first, with no disc input: certs with no `Revoked in
    /// MKBv<N>` note in file order, then revoked ones by latest revocation (a later
    /// revocation is the better bet without knowing the disc's generation).
    pub fn host_certs_ranked(&self) -> Vec<HostCert> {
        rank_host_certs(&self.host_certs)
    }

    /// Standalone keydb accessor: the disc's Volume ID (the keydb `I` token),
    /// looked up by the same disc-hash form [`Self::find_disc`] accepts. Pure
    /// file lookup; no crypto/derivation.
    pub fn get_vid(&self, disc_hash: &str) -> Option<[u8; 16]> {
        self.find_disc(disc_hash).and_then(|e| e.vid)
    }

    /// Standalone keydb accessor: the disc's stored unit (title) keys, cloned.
    /// Empty when the disc is absent or carries no unit keys. Pure file lookup.
    pub fn get_uk(&self, disc_hash: &str) -> Vec<NumberedUnitKey> {
        self.find_disc(disc_hash)
            .map(|e| e.unit_keys.clone())
            .unwrap_or_default()
    }

    /// Standalone keydb accessor: `(disc_hash, unit_keys)` for every disc entry
    /// that carries at least one unit key. Pure file lookup.
    pub fn get_uks(&self) -> Vec<(String, Vec<NumberedUnitKey>)> {
        self.disc_entries
            .values()
            .filter(|e| !e.unit_keys.is_empty())
            .map(|e| (e.disc_hash.to_string(), e.unit_keys.clone()))
            .collect()
    }

    /// Serialize back to keydb.cfg text — the INVERSE of [`Self::parse`], so the
    /// keydb wire format lives in ONE place (parse + emit together). Emits, in a
    /// deterministic order: host certs, device keys, processing keys, then one
    /// line per disc entry (sorted by hash). `parse(to_keydb_cfg(kd))` reproduces
    /// every field (see `round_trips_through_parse`). Used by the key-import tool
    /// to export a complete keydb.cfg (keys + host certs + VIDs).
    pub fn to_keydb_cfg(&self) -> String {
        fn hx(b: &[u8]) -> String {
            use std::fmt::Write;
            let mut s = String::with_capacity(b.len() * 2);
            for x in b {
                let _ = write!(s, "{x:02x}");
            }
            s
        }
        let mut out = String::new();

        // Host certs (AACS 1.0): | HC | HOST_PRIV_KEY 0x.. | HOST_CERT 0x.. ; Revoked in MKBv<N>
        // AACS 2.0 credentials ride a sibling `| HC2 |` line; emit it too so a
        // round-trip through `to_keydb_cfg` never silently drops v2 host certs.
        // A cert with only an AACS 2.0 half is an `| HC2 |` row alone (an `HC` row with no
        // cert does not parse). Those go first: behind an `HC` row with no v2 half the
        // parser would give the credential to that row.
        let (hc2_only, with_v1): (Vec<_>, Vec<_>) = self.host_certs.iter().partition(|hc| {
            hc.cert.certificate.is_empty()
                && hc.cert.private_key_v2.is_some()
                && hc.cert.certificate_v2.is_some()
        });
        let hc2_count = hc2_only.len();
        for (i, hc) in hc2_only.into_iter().chain(with_v1).enumerate() {
            let revoked = hc
                .revoked_at_mkb
                .map(|n| format!(" ; Revoked in MKBv{n}"))
                .unwrap_or_default();
            let has_hc_row = i >= hc2_count;
            if has_hc_row {
                out.push_str("| HC | HOST_PRIV_KEY 0x");
                out.push_str(&hx(&hc.cert.private_key));
                out.push_str(" | HOST_CERT 0x");
                out.push_str(&hx(&hc.cert.certificate));
                out.push_str(&revoked);
                out.push('\n');
            }
            // AACS 2.0 (HC2): inverse of `parse_host_cert_v2`.
            if let (Some(pk2), Some(cert2)) = (
                hc.cert.private_key_v2.as_ref(),
                hc.cert.certificate_v2.as_ref(),
            ) {
                out.push_str("| HC2 | HOST_PRIV_KEY 0x");
                out.push_str(&hx(pk2));
                out.push_str(" | HOST_CERT 0x");
                out.push_str(&hx(cert2));
                if !has_hc_row {
                    out.push_str(&revoked);
                }
                out.push('\n');
            }
        }

        // Device keys: | DK | DEVICE_KEY 0x.. | DEVICE_NODE 0x.. | KEY_UV 0x.. | KEY_U_MASK_SHIFT 0x..
        for dk in &self.device_keys {
            out.push_str("| DK | DEVICE_KEY 0x");
            out.push_str(&hx(&dk.key));
            out.push_str(&format!(
                " | DEVICE_NODE 0x{:04x} | KEY_UV 0x{:08x} | KEY_U_MASK_SHIFT 0x{:02x}\n",
                dk.node, dk.uv, dk.u_mask_shift
            ));
        }

        // Processing keys: | PK | 0x..
        for pk in &self.processing_keys {
            out.push_str("| PK | 0x");
            out.push_str(&hx(pk));
            out.push('\n');
        }

        // Per-disc entries, sorted by hash for a deterministic, diff-friendly file.
        let mut hashes: Vec<&Arc<str>> = self.disc_entries.keys().collect();
        hashes.sort();
        for h in hashes {
            let d = &self.disc_entries[&**h];
            // `parse` keeps the `hash_part` verbatim, so the stored `disc_hash`
            // already carries its `0x` prefix — emit it as-is (prefixing another
            // `0x` would double it on re-parse).
            out.push_str(h);
            out.push_str(" = ");
            // Parse stores the title VERBATIM (parens and all), so emitting it
            // bare round-trips through parse. Empty → "Unknown".
            if d.title.is_empty() {
                out.push_str("Unknown");
            } else {
                out.push_str(&d.title);
            }
            if let Some(mk) = d.media_key {
                out.push_str(" | M | 0x");
                out.push_str(&hx(&mk));
            }
            if let Some(id) = d.vid {
                out.push_str(" | I | 0x");
                out.push_str(&hx(&id));
            }
            if let Some(vuk) = d.vuk {
                out.push_str(" | V | 0x");
                out.push_str(&hx(&vuk));
            }
            if !d.unit_keys.is_empty() {
                out.push_str(" | U |");
                for (n, k) in &d.unit_keys {
                    out.push_str(&format!(" {}-0x{}", n, hx(k)));
                }
            }
            // After the last field, whichever it is: every value arm cuts at the `;`.
            if d.mkb_version.is_some() || d.volume_size.is_some() || d.is_uhd {
                out.push_str(" ;");
                if let Some(v) = d.mkb_version {
                    out.push_str(&format!(" MKBv{v}"));
                }
                if let Some(sz) = d.volume_size {
                    out.push_str(&format!(" VolumeSize: {sz}"));
                }
                if d.is_uhd {
                    out.push_str(" (UHD)");
                }
            }
            out.push('\n');
        }
        out
    }
}

// ── Private parsers (re-open the inherent impl) ─────────────────────────────

impl KeyDb {
    fn parse_device_key(line: &str) -> Option<DeviceKey> {
        // | DK | DEVICE_KEY 0x... | DEVICE_NODE 0x... | KEY_UV 0x... | KEY_U_MASK_SHIFT 0x...
        let key_str = line.split("DEVICE_KEY").nth(1)?.split('|').next()?.trim();
        let node_str = line.split("DEVICE_NODE").nth(1)?.split('|').next()?.trim();
        let uv_str = line.split("KEY_UV").nth(1)?.split('|').next()?.trim();
        let shift_str = line
            .split("KEY_U_MASK_SHIFT")
            .nth(1)?
            .split(';')
            .next()?
            .split('|')
            .next()?
            .trim();

        Some(DeviceKey {
            key: parse_hex16(key_str)?,
            // Canonical hex parsers (one prefix/case rule for the whole workspace)
            // — NOT an ad-hoc `from_str_radix(trim_start_matches("0x"))`, whose
            // case-sensitive strip silently dropped an uppercase-`0X` value.
            node: libfreemkv::hex::parse_hex_u16(node_str)?,
            uv: libfreemkv::hex::parse_hex_u32(uv_str)?,
            u_mask_shift: libfreemkv::hex::parse_hex_u8(shift_str)?,
        })
    }

    fn parse_processing_key(line: &str) -> Option<[u8; 16]> {
        // | PK | 0x...
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() >= 3 {
            let key_str = parts[2].split(';').next()?.trim();
            return parse_hex16(key_str);
        }
        None
    }

    // Parse an orphan DK row: `| DK |` with only `DEVICE_KEY` (no position
    // metadata), treated as terminal/unpositioned by the brute walker. `None`
    // if a position field is present — those are positioned DKs (`parse_device_key`).
    fn parse_orphan_dk(line: &str) -> Option<[u8; 16]> {
        if line.contains("DEVICE_NODE")
            || line.contains("KEY_UV")
            || line.contains("KEY_U_MASK_SHIFT")
        {
            return None;
        }
        let key_str = line
            .split("DEVICE_KEY")
            .nth(1)?
            .split('|')
            .next()?
            .split(';')
            .next()?
            .trim();
        parse_hex16(key_str)
    }

    fn parse_host_cert(line: &str) -> Option<KeydbHostCert> {
        // | HC | HOST_PRIV_KEY 0x... | HOST_CERT 0x... ; Revoked in MKBv<N>
        let priv_str = line
            .split("HOST_PRIV_KEY")
            .nth(1)?
            .split('|')
            .next()?
            .trim();
        let cert_str = line
            .split("HOST_CERT")
            .nth(1)?
            .split(';')
            .next()?
            .split('|')
            .next()?
            .trim();

        let certificate = parse_hex(cert_str)?;
        // AACS 1.0 host certs are 92 bytes; drop malformed/short rows at
        // parse time so the handshake never attempts junk (mirrors the v2
        // path, which enforces >= 132).
        if certificate.len() < 92 {
            return None;
        }

        Some(KeydbHostCert {
            cert: HostCert {
                private_key: parse_hex20(priv_str)?,
                certificate,
                private_key_v2: None,
                certificate_v2: None,
            },
            revoked_at_mkb: parse_revoked_at_mkb(line),
        })
    }

    /// Parse AACS 2.0 host cert: `| HC2 | HOST_PRIV_KEY 0x... | HOST_CERT 0x...`
    /// Returns the private key, the cert bytes, and the `Revoked in MKBv<N>`
    /// generation (if the line carries that comment).
    fn parse_host_cert_v2(line: &str) -> Option<([u8; 32], Vec<u8>, Option<u32>)> {
        let priv_str = line
            .split("HOST_PRIV_KEY")
            .nth(1)?
            .split('|')
            .next()?
            .trim();
        let cert_str = line
            .split("HOST_CERT")
            .nth(1)?
            .split(';')
            .next()?
            .split('|')
            .next()?
            .trim();

        let priv_bytes = parse_hex(priv_str)?;
        if priv_bytes.len() != 32 {
            return None;
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&priv_bytes);

        let cert = parse_hex(cert_str)?;
        if cert.len() < 132 {
            return None;
        }

        Some((pk, cert, parse_revoked_at_mkb(line)))
    }

    // `pub(crate)`: the keydb index re-parses one row with it at lookup time.
    pub(crate) fn parse_disc_entry(line: &str) -> Option<DiscEntry> {
        // 0x<hash> = <title> | D | <date> | M | 0x<mk> | I | 0x<id> | V | 0x<vuk> | U | <unit_keys> ; <comment>
        let (_, rest) = line.split_once(" = ")?;
        // `disc_row_hash` is the whole accept/reject decision (the rest of this
        // parse cannot fail); it guarantees an ASCII `0x`/`0X` + hex digits hash.
        let disc_hash: Arc<str> = Arc::from(disc_row_hash(line)?.to_ascii_lowercase());

        // Title kept VERBATIM (trimmed), a faithful copy for exact round-trip. The `;`
        // comment follows the last key field; only a title-only row carries it in the
        // title's own chunk, so a `;` in any other title belongs to the title.
        let (title, comment) = match rest.split_once(" | ") {
            Some((title, fields)) => (title, fields.split_once(';').map_or("", |(_, c)| c)),
            None => rest.split_once(';').unwrap_or((rest, "")),
        };
        let title = title.trim().to_string();

        // The comment (e.g. "; MKBv76/BEE/FindVUK 1.74 - VolumeSize: 81309007872 (UHD)")
        // carries metadata the key fields don't.
        let mkb_version: Option<u32> = parse_digits_after(comment, "MKBv");
        let volume_size: Option<u64> = parse_digits_after(comment, "VolumeSize:");
        let is_uhd = comment.contains("(UHD)");

        // Parse fields by tag
        let mut media_key = None;
        let mut vid = None;
        let mut vuk = None;
        let mut unit_keys = Vec::new();
        scan_disc_fields(rest, |field| match field {
            DiscField::MediaKey(k) => media_key = Some(k),
            DiscField::Vid(k) => vid = Some(k),
            DiscField::Vuk(k) => vuk = Some(k),
            DiscField::UnitKey(n, k) => unit_keys.push((n, k)),
        });

        Some(DiscEntry {
            disc_hash,
            title,
            media_key,
            vid,
            vuk,
            unit_keys,
            mkb_version,
            volume_size,
            is_uhd,
        })
    }
}

#[cfg(test)]
#[path = "keydb_format_tests.rs"]
mod tests;
