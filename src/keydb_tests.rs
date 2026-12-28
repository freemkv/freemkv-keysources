use super::*;
use crate::keydb_format::DiscEntry;

/// A fixed, in-the-past mtime — `touch -t CCYYMMDDhhmm.ss`.
#[cfg(unix)]
const PINNED_MTIME: &str = "202601011200.00";

// Force a file's mtime to PINNED_MTIME so two different files can be made bit-identical to
// a (len, mtime) stamp on purpose, rather than hoping the filesystem produces that case.
#[cfg(unix)]
fn pin_mtime(p: &std::path::Path) {
    let ok = std::process::Command::new("touch")
        .arg("-t")
        .arg(PINNED_MTIME)
        .arg(p)
        .status()
        .expect("touch must run")
        .success();
    assert!(ok, "touch -t failed");
}

use libfreemkv::aacs::derive::derive_vuk;
use libfreemkv::aacs::types::DeviceKey;
use std::collections::HashMap;

// ── A test ResolveCtx, so get_unit_keys's path selection can be exercised without
//    a real Disc. Each accessor returns exactly what a case needs. ──────────
struct MockCtx {
    disc_hash: String,
    vid: Option<Vid>,
    mkb: Vec<u8>,
    enc_title_keys: Vec<[u8; 16]>,
}
impl ResolveCtx for MockCtx {
    fn disc_hash(&self) -> &str {
        &self.disc_hash
    }
    fn title(&self) -> Option<&str> {
        None
    }
    fn vid(&self) -> Option<Vid> {
        self.vid
    }
    fn mkb(&self) -> Result<&[u8], Error> {
        Ok(&self.mkb)
    }
    fn enc_title_keys(&self) -> Result<&[[u8; 16]], Error> {
        Ok(&self.enc_title_keys)
    }
    fn samples(&self, _n: usize) -> Result<Vec<Vec<u8>>, Error> {
        Ok(Vec::new())
    }
}

fn ctx(hash: &str, enc: Vec<[u8; 16]>, vid: Option<Vid>) -> MockCtx {
    MockCtx {
        disc_hash: hash.into(),
        vid,
        mkb: Vec::new(),
        enc_title_keys: enc,
    }
}

fn dk() -> DeviceKey {
    DeviceKey {
        key: [0x22u8; 16],
        node: 1,
        uv: 2,
        u_mask_shift: 0,
    }
}

fn blank_entry(hash: &str) -> DiscEntry {
    DiscEntry {
        disc_hash: hash.into(),
        title: String::new(),
        media_key: None,
        vid: None,
        vuk: None,
        unit_keys: Vec::new(),
        mkb_version: None,
        volume_size: None,
        is_uhd: false,
    }
}

fn db_with(entry: DiscEntry, device_keys: Vec<DeviceKey>) -> KeyDb {
    let mut entries = HashMap::new();
    entries.insert(entry.disc_hash.clone(), entry);
    KeyDb {
        device_keys,
        processing_keys: Vec::new(),
        host_certs: Vec::new(),
        disc_entries: entries,
    }
}

// The committed (cps, key) pairs resolve_and_apply derives from a source's Unit Keys (idx
// -> idx + 1). KATs compare against THIS.
fn committed(uks: &[UnitKey]) -> Vec<(u32, [u8; 16])> {
    uks.iter()
        .map(|u| (u.idx.saturating_add(1), u.key))
        .collect()
}

const HASH: &str = "0xaabb";

// MockCtx implements the full trait so it can stand in for a real disc,
// but KeydbSource never calls title()/samples(); exercise them directly
// so the mock's trait surface is proven correct too.
#[test]
fn mock_ctx_title_and_samples_are_stubbed_correctly() {
    let c = ctx(HASH, Vec::new(), None);
    assert_eq!(c.title(), None);
    assert_eq!(c.samples(4).unwrap(), Vec::<Vec<u8>>::new());
}

// Issue #46 — de-conflated resolution: a matched entry with a Media Key but
// NO VID on this path (locked VID-per-path rule) is reported `matched` with a
// `NoVid` miss path — the exact case behind the reporter's "no entry".
#[test]
fn resolve_matched_media_key_without_vid_reports_no_vid_not_a_miss() {
    let mut e = blank_entry(HASH);
    e.media_key = Some([0x33u8; 16]);
    let db = db_with(e, Vec::new());
    // enc_title_keys present so derivation is attempted; ctx supplies no VID.
    let r = KeydbSource::resolve_from(&db, &ctx(HASH, vec![[0x44u8; 16]], None));
    assert!(r.keys.is_empty(), "no VID -> nothing derivable");
    assert!(r.matched, "the disc WAS found — not a true miss");
    assert_eq!(r.miss_path, vec![KeyNode::NoVid]);
    let shape = r.shape.expect("a matched entry carries a shape");
    assert!(shape.has_media_key);
    assert!(!shape.has_vuk);
    assert!(!shape.has_unit_keys);
    assert_eq!(shape.enc_title_keys_len, 1);
    assert!(!shape.vid_available);
}

// KU J23: stored unit keys for SOME CPS units plus a Media Key with no VID. The stored
// keys come back, and the miss path still says `NoVid`: the VID would derive the rest.
#[test]
fn partial_stored_keys_with_a_media_key_and_no_vid_report_no_vid() {
    let mut e = blank_entry(HASH);
    e.media_key = Some([0x33u8; 16]);
    e.unit_keys = vec![(1, [0x55u8; 16])];
    let db = db_with(e, Vec::new());
    let r = KeydbSource::resolve_from(&db, &ctx(HASH, vec![[0x44u8; 16]; 2], None));
    assert_eq!(r.keys.len(), 1, "the stored key");
    assert_eq!(r.miss_path, vec![KeyNode::NoVid]);
}

// A hash that is NOT in the keydb is the one true miss: not matched, no
// shape, no miss path (the library renders this as `no entry`).
#[test]
fn resolve_unmatched_hash_is_a_true_miss() {
    let db = db_with(blank_entry(HASH), Vec::new());
    let r = KeydbSource::resolve_from(&db, &ctx("0xdeadbeef", Vec::new(), None));
    assert!(!r.matched);
    assert!(r.keys.is_empty());
    assert!(r.shape.is_none());
    assert!(r.miss_path.is_empty());
    // The store size travels with the miss so the verdict can name it.
    assert_eq!(r.entries_loaded, 1);
}

// Matched but no derivation material at all (no stored keys, no enc title
// keys): matched with an EMPTY miss path, which the library renders as the
// generic `no derivable key` — still distinct from a true miss.
#[test]
fn resolve_matched_with_no_material_has_empty_miss_path() {
    let db = db_with(blank_entry(HASH), Vec::new());
    let r = KeydbSource::resolve_from(&db, &ctx(HASH, Vec::new(), None));
    assert!(r.matched);
    assert!(r.keys.is_empty());
    assert!(
        r.miss_path.is_empty(),
        "no specific reason -> library supplies NoDerivableKey"
    );
    let shape = r.shape.expect("matched -> shape present");
    assert!(!shape.has_vuk && !shape.has_media_key && !shape.has_unit_keys);
}

// Matched entry that DOES resolve: keys present, matched, empty miss path,
// and the shape reflects the stored unit keys.
#[test]
fn resolve_matched_with_stored_unit_keys_reports_keys_and_shape() {
    let mut e = blank_entry(HASH);
    e.unit_keys = vec![(1, [0xA0u8; 16])];
    let db = db_with(e, Vec::new());
    let r = KeydbSource::resolve_from(&db, &ctx(HASH, Vec::new(), None));
    assert!(!r.keys.is_empty());
    assert!(r.matched);
    assert!(r.miss_path.is_empty());
    let shape = r.shape.expect("matched -> shape");
    assert!(shape.has_unit_keys);
    assert_eq!(shape.unit_keys_len, 1);
}

// KAT (a): disc with terminal Unit Keys, no enc_title_keys. Stored terminal unit keys are
// returned with CPS numbering preserved.
#[test]
fn kat_a_disc_with_unit_keys_is_terminal_and_preserves_cps_numbering() {
    let mut e = blank_entry(HASH);
    e.unit_keys = vec![(1, [0xA0u8; 16]), (2, [0xB1u8; 16])];
    // VUK present but no enc_title_keys → nothing to boil, stored stands.
    e.vuk = Some([0x11u8; 16]);
    let db = db_with(e, Vec::new());

    let got = KeydbSource::unit_keys_from(&db, &ctx(HASH, Vec::new(), None));
    assert_eq!(
        committed(&got),
        vec![(1u32, [0xA0u8; 16]), (2u32, [0xB1u8; 16])],
        "terminal keydb unit keys must commit byte-identically to the stored (cps, key) pairs"
    );
}

// A CPS unit number of 0 is invalid (valid numbering is >= 1); it must be
// skipped, not mapped to idx 0 where `num - 1` would collide with unit 1.
#[test]
fn stored_unit_key_with_cps_number_zero_is_skipped() {
    let mut e = blank_entry(HASH);
    e.unit_keys = vec![(0, [0xEEu8; 16]), (1, [0xA0u8; 16])];
    let db = db_with(e, Vec::new());
    let got = KeydbSource::unit_keys_from(&db, &ctx(HASH, Vec::new(), None));
    let keys: Vec<[u8; 16]> = got.iter().map(|u| u.key).collect();
    assert!(
        !keys.contains(&[0xEEu8; 16]),
        "a unit-0 key must be dropped, never mapped onto idx 0"
    );
    assert_eq!(committed(&got), vec![(1u32, [0xA0u8; 16])]);
}

// Orphan-unit completeness (the real keydb bug): a PARTIAL stored list plus a VUK that
// boils BOTH declared units must return BOTH, not shadow the VUK with the partial list.
#[test]
fn union_partial_stored_plus_vuk_yields_all_declared_units() {
    let vuk = [0x5Au8; 16];
    let enc = vec![[0x31u8; 16], [0xCDu8; 16]]; // two declared CPS units
    let derived = crate::uks_from_vuk(&vuk, &enc); // [d0, d1]

    let mut e = blank_entry(HASH);
    e.unit_keys = vec![(1, [0xA0u8; 16])]; // PARTIAL: only uk1 stored
    e.vuk = Some(vuk);
    let db = db_with(e, Vec::new());

    let got = KeydbSource::unit_keys_from(&db, &ctx(HASH, enc.clone(), None));
    let got_keys: Vec<[u8; 16]> = got.iter().map(|u| u.key).collect();
    assert!(got_keys.contains(&[0xA0u8; 16]), "the stored uk1 is kept");
    assert!(
        got_keys.contains(&derived[1].key),
        "the VUK-derived SECOND CPS unit is added, not shadowed by the partial stored list"
    );
    assert!(
        got.len() >= 2,
        "a partial stored list must no longer shadow the complete VUK"
    );
}

// ── KAT (b): disc with VUK ────────────────────────────────────────────────
/// A hash hit with only a VUK derives the terminal keys via `uk_from_vuk`
/// over the disc's encrypted title keys — byte-identical to the OLD
/// `Key::Volume(vuk)` → resolver path (which called the same primitive).
#[test]
fn kat_b_disc_with_vuk_derives_via_uk_from_vuk() {
    let vuk = [0x5Au8; 16];
    // Two encrypted title keys (arbitrary ciphertext; both sides decrypt the
    // SAME bytes, which is the parity claim).
    let enc = vec![[0x31u8; 16], [0xCDu8; 16]];

    let mut e = blank_entry(HASH);
    e.vuk = Some(vuk);
    let db = db_with(e, Vec::new());

    let got = KeydbSource::unit_keys_from(&db, &ctx(HASH, enc.clone(), None));
    // Reference: the boil primitive directly — the OLD derivation.
    let expect = crate::uks_from_vuk(&vuk, &enc);
    assert_eq!(
        got, expect,
        "VUK path must equal uk_from_vuk(vuk, enc_title_keys)"
    );
    // And the committed numbering is 1-based positional.
    assert_eq!(
        committed(&got).iter().map(|(n, _)| *n).collect::<Vec<_>>(),
        vec![1, 2]
    );
}

// KAT (c): MK + physical (unlock) VID derives MK -> VUK -> UK. The PHYSICAL VID must win
// over the keydb's stored VID.
#[test]
fn kat_c_disc_with_mk_uses_physical_vid_over_keydb_vid() {
    let mk = [0x77u8; 16];
    let vid_phys = [0x42u8; 16];
    let vid_keydb = [0x99u8; 16]; // deliberately different — must NOT be used
    let enc = vec![[0x10u8; 16]];

    let mut e = blank_entry(HASH);
    e.media_key = Some(mk);
    e.vid = Some(vid_keydb);
    let db = db_with(e, Vec::new());

    let got = KeydbSource::unit_keys_from(&db, &ctx(HASH, enc.clone(), Some(Vid(vid_phys))));
    // Reference uses the PHYSICAL VID.
    let expect = crate::uks_from_vuk(&derive_vuk(&mk, &vid_phys), &enc);
    assert_eq!(got, expect, "MK path must use the physical (unlock) VID");
    // Sanity: it must NOT match the keydb-VID derivation (different VID →
    // different VUK → different keys), proving the right VID was selected.
    let wrong = crate::uks_from_vuk(&derive_vuk(&mk, &vid_keydb), &enc);
    assert_ne!(
        got, wrong,
        "must not derive with the keydb VID when a physical VID exists"
    );
}

// ── KAT (d): disc with MK + keydb VID (ISO path, no physical VID) ──────────
/// A hash hit with a Media Key but NO physical VID falls back to the keydb
/// entry's stored VID (`vid`, the `I` field) — the non-physical / ISO
/// path — and derives `MK → VUK → UK` against it.
#[test]
fn kat_d_disc_with_mk_falls_back_to_keydb_vid() {
    let mk = [0x77u8; 16];
    let vid_keydb = [0x99u8; 16];
    let enc = vec![[0x10u8; 16], [0x20u8; 16]];

    let mut e = blank_entry(HASH);
    e.media_key = Some(mk);
    e.vid = Some(vid_keydb);
    let db = db_with(e, Vec::new());

    // ctx.vid() == None → ISO path.
    let got = KeydbSource::unit_keys_from(&db, &ctx(HASH, enc.clone(), None));
    let expect = crate::uks_from_vuk(&derive_vuk(&mk, &vid_keydb), &enc);
    assert_eq!(
        got, expect,
        "MK path must use the keydb VID when no physical VID is present"
    );
}

// ── KAT (e): disc with MK + NO VID anywhere → empty ───────────────────────
/// A hash hit with a Media Key but neither a physical VID nor a stored keydb
/// VID cannot derive a VUK — the locked VID-per-path rule. It must return
/// EMPTY, never a guessed/zero-VID key (wrong-keys safety).
#[test]
fn kat_e_disc_with_mk_no_vid_returns_empty() {
    let mut e = blank_entry(HASH);
    e.media_key = Some([0x77u8; 16]);
    e.vid = None; // no keydb VID
    let db = db_with(e, Vec::new());

    // ctx.vid() == None and no keydb VID → cannot derive.
    let got = KeydbSource::unit_keys_from(&db, &ctx(HASH, vec![[0x10u8; 16]], None));
    assert!(
        got.is_empty(),
        "MK with no VID source must yield no keys, never a guess"
    );
}

/// Build a 4-byte MKB record header (type + 3-byte big-endian total length,
/// header included) and append `body`. No crypto — just the record framing
/// libfreemkv's MKB parser expects.
fn mkb_record(rec_type: u8, body: &[u8]) -> Vec<u8> {
    let total = 4 + body.len();
    let mut rec = vec![
        rec_type,
        ((total >> 16) & 0xFF) as u8,
        ((total >> 8) & 0xFF) as u8,
        (total & 0xFF) as u8,
    ];
    rec.extend_from_slice(body);
    rec
}

// KAT (f): disc with NO per-disc MK, resolved via the keydb PK pool (PK -> MK -> VUK -> UK)
// with a known-answer MKB/PK construction.
#[test]
fn kat_f_disc_with_pk_pool_yields_uks() {
    // Planted PK and the MK it resolves to (see libfreemkv boil.rs KAT).
    let pk: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x00,
    ];
    let mk: [u8; 16] = [
        0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE,
        0xAF,
    ];
    // cvalue = AES-E(pk, mk_raw); verify = AES-E(mk, magic||pad); SD uv.
    let cv: [u8; 16] = [
        0x72, 0x23, 0x96, 0x80, 0xB5, 0xC5, 0x2B, 0x9D, 0x63, 0xE9, 0xEC, 0x92, 0xCF, 0xAF, 0xDE,
        0x1B,
    ];
    let mk_dv: [u8; 16] = [
        0x05, 0xA7, 0x4C, 0xC9, 0xD0, 0x2E, 0x9F, 0x4B, 0x42, 0xDF, 0x2C, 0x0A, 0xAD, 0x79, 0x58,
        0xF4,
    ];
    let uv: [u8; 4] = [0x00, 0x00, 0x04, 0x00];

    // Synthetic MKB: type/version (0x10), verify (0x86), one-entry SD index
    // (0x04 = [u_mask_shift=0][uv]), one-entry cvalue table (0x05).
    let mut sd = vec![0u8];
    sd.extend_from_slice(&uv);
    let mut mkb = Vec::new();
    mkb.extend_from_slice(&mkb_record(0x10, &[0, 0, 0, 0x20, 0, 0, 0, 0x52]));
    mkb.extend_from_slice(&mkb_record(0x86, &mk_dv));
    mkb.extend_from_slice(&mkb_record(0x04, &sd));
    mkb.extend_from_slice(&mkb_record(0x05, &cv));

    // Disc entry with NO stored MK/VUK/UK — only the global PK pool can resolve.
    let e = blank_entry(HASH);
    let mut db = db_with(e, Vec::new());
    db.processing_keys = vec![pk];

    let enc = vec![[0x10u8; 16], [0x20u8; 16]];
    let vid_phys = [0x42u8; 16];
    let ctx = MockCtx {
        disc_hash: HASH.into(),
        vid: Some(Vid(vid_phys)),
        mkb,
        enc_title_keys: enc.clone(),
    };

    let got = KeydbSource::unit_keys_from(&db, &ctx);
    assert!(!got.is_empty(), "PK pool must yield Unit Keys for the disc");
    // Byte-identical to deriving from the recovered MK via the public chain.
    let expect = crate::uks_from_vuk(&derive_vuk(&mk, &vid_phys), &enc);
    assert_eq!(
        got, expect,
        "PK path must equal MK → VUK → UK from the recovered Media Key"
    );
}

/// A PK pool that does NOT resolve the disc's MKB yields nothing — never a
/// wrong key. (Same MKB as KAT (f) but a corrupt PK.)
#[test]
fn pk_pool_that_does_not_validate_yields_no_key() {
    let mk_dv: [u8; 16] = [
        0x05, 0xA7, 0x4C, 0xC9, 0xD0, 0x2E, 0x9F, 0x4B, 0x42, 0xDF, 0x2C, 0x0A, 0xAD, 0x79, 0x58,
        0xF4,
    ];
    let cv: [u8; 16] = [
        0x72, 0x23, 0x96, 0x80, 0xB5, 0xC5, 0x2B, 0x9D, 0x63, 0xE9, 0xEC, 0x92, 0xCF, 0xAF, 0xDE,
        0x1B,
    ];
    let uv: [u8; 4] = [0x00, 0x00, 0x04, 0x00];
    let mut sd = vec![0u8];
    sd.extend_from_slice(&uv);
    let mut mkb = Vec::new();
    mkb.extend_from_slice(&mkb_record(0x10, &[0, 0, 0, 0x20, 0, 0, 0, 0x52]));
    mkb.extend_from_slice(&mkb_record(0x86, &mk_dv));
    mkb.extend_from_slice(&mkb_record(0x04, &sd));
    mkb.extend_from_slice(&mkb_record(0x05, &cv));

    let mut db = db_with(blank_entry(HASH), Vec::new());
    db.processing_keys = vec![[0x00u8; 16]]; // does not validate

    let ctx = MockCtx {
        disc_hash: HASH.into(),
        vid: Some(Vid([0x42u8; 16])),
        mkb,
        enc_title_keys: vec![[0x10u8; 16]],
    };
    assert!(
        KeydbSource::unit_keys_from(&db, &ctx).is_empty(),
        "a non-validating PK pool must resolve nothing, never a wrong key"
    );
}

/// No per-disc entry → no key, even with a universal device-key pool present.
/// Without a matched entry there is no per-disc anchor, so the global pools
/// are never consulted (the cross-disc MK-pool brute stays retired).
#[test]
fn no_disc_hit_yields_no_key() {
    let db = db_with(blank_entry("0xother"), vec![dk()]);
    let got =
        KeydbSource::unit_keys_from(&db, &ctx(HASH, vec![[0x10u8; 16]], Some(Vid([1u8; 16]))));
    assert!(
        got.is_empty(),
        "a hash miss resolves nothing from the keydb"
    );
}

/// Empty keydb resolves nothing.
#[test]
fn empty_keydb_yields_no_key() {
    let db = KeyDb {
        device_keys: Vec::new(),
        processing_keys: Vec::new(),
        host_certs: Vec::new(),
        disc_entries: HashMap::new(),
    };
    assert!(KeydbSource::unit_keys_from(&db, &ctx(HASH, Vec::new(), None)).is_empty());
}

/// A missing keydb file is silent (Ok empty), never an error.
#[test]
fn get_uk_missing_keydb_is_ok_empty() {
    let src = KeydbSource::new("/nonexistent/path/keydb.cfg");
    let got = src
        .get_unit_keys(&ctx(HASH, Vec::new(), None))
        .expect("missing keydb is not an error");
    assert!(got.is_empty());
}

#[test]
fn label_is_keydb() {
    assert_eq!(KeydbSource::new("/nonexistent/keydb.cfg").label(), "keydb");
}

// KSK1: keyed by disc hash, so `resolve` asks it once per rip, not once per
// piece (KU §2.3 step 8, N-KU10).
#[test]
fn keydb_source_answer_does_not_depend_on_samples() {
    assert!(!KeydbSource::new("/nonexistent/keydb.cfg").answer_depends_on_samples());
    // KU J23: a keydb's VID need is per disc (its `NoVid` miss path), not blanket.
    assert!(!KeydbSource::new("/nonexistent/keydb.cfg").uses_vid());
}

// A stamp with no mtime (mtime-less FS) or a future mtime (clock skew) must
// not be stuck un-settled forever — it now settles via the inode-identity
// fallback once the observation has aged past the granularity.
#[test]
fn is_settled_falls_back_when_mtime_is_absent_or_in_the_future() {
    use std::time::{Duration, SystemTime};
    let entry = |modified: Option<SystemTime>, stamped_at: SystemTime| CacheEntry {
        stamp: FileStamp {
            dev: 1,
            ino: 2,
            len: 3,
            modified,
        },
        stamped_at,
        index: Arc::new(KeydbIndex::default()),
    };
    let gran = Duration::from_secs(2);
    let now = SystemTime::now();

    // None mtime, stamped well in the past → settled via the fallback.
    assert!(
        entry(None, now - Duration::from_secs(3600)).is_settled(gran),
        "a mtime-less entry must settle once it has aged past the granularity"
    );
    // None mtime, just stamped → still inside the settle window, NOT settled.
    assert!(
        !entry(None, now).is_settled(gran),
        "a freshly stamped mtime-less entry is too young to trust yet"
    );
    // A FUTURE mtime (clock skew) with an old stamp → still settles via the
    // fallback rather than being wedged un-settled forever.
    assert!(
        entry(
            Some(now + Duration::from_secs(3600)),
            now - Duration::from_secs(3600)
        )
        .is_settled(gran),
        "a future mtime must not wedge the entry un-settled forever"
    );
    // Sanity: a real past mtime still settles the normal way.
    assert!(
        entry(Some(now - Duration::from_secs(3600)), now).is_settled(gran),
        "a normal past mtime still settles"
    );
}

/// Best-first with no disc input: unannotated certs in file order, then revoked
/// ones by latest revocation. The trait ignores its MKB argument.
#[test]
fn host_certs_ranked_orders_unannotated_then_latest_revocation_first() {
    let dir = scratch("ranked");
    let path = dir.join("keydb.cfg");
    let hc = |marker: u8, note: &str| {
        format!(
            "| HC | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}{}\n",
            "00".repeat(20),
            format!("{marker:02x}").repeat(92),
            note
        )
    };
    let cfg = [
        hc(0x68, " ; Revoked in MKBv68"),
        hc(0xA1, ""),
        hc(0x72, " ; Revoked in MKBv72"),
        hc(0xB2, ""),
    ]
    .concat();
    std::fs::write(&path, cfg).unwrap();
    let src = KeydbSource::new(&path);
    let markers =
        |certs: Vec<HostCert>| -> Vec<u8> { certs.iter().map(|c| c.certificate[0]).collect() };
    let want = vec![0xA1, 0xB2, 0x72, 0x68];
    assert_eq!(
        markers(src.host_certs()),
        want,
        "inherent (production credentials)"
    );
    assert_eq!(
        markers(KeySource::host_certs(&src, Some(99))),
        want,
        "trait ignores mkb"
    );
    assert_eq!(markers(KeySource::host_certs(&src, None)), want);
    std::fs::remove_dir_all(&dir).ok();
}

/// No keydb → no host credentials, not an error (inherent and trait forms).
#[test]
fn host_certs_empty_when_keydb_missing() {
    let src = KeydbSource::new("/nonexistent/path/keydb.cfg");
    assert!(src.host_certs().is_empty());
    assert!(KeySource::host_certs(&src, None).is_empty());
    assert!(KeySource::host_certs(&src, Some(68)).is_empty());
}

/// The TRAIT `host_certs` surfaces a `| HC |` row for any `mkb` argument.
/// Placeholder all-zero material (never a real key).
#[test]
fn trait_host_certs_returns_keydb_hc_row() {
    let dir = std::env::temp_dir().join(format!("fmk_hc_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("keydb.cfg");
    let line = format!(
        "| HC | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}\n",
        "00".repeat(20),
        "00".repeat(92)
    );
    std::fs::write(&path, line).unwrap();

    let src = KeydbSource::new(&path);
    // A cert with no revocation annotation is returned for ANY mkb arg.
    let certs = KeySource::host_certs(&src, Some(70));
    assert_eq!(certs.len(), 1, "trait host_certs must surface the HC row");
    assert_eq!(certs[0].certificate.len(), 92);

    std::fs::remove_dir_all(&dir).ok();
}

// Caching: the 62 MiB / 181k-entry keydb is parsed ONCE. A single AACS-cert rip drives this
// source at least three times; the mtime is pinned into the PAST first, since an entry is
// only trusted once settled.
#[cfg(unix)]
#[test]
fn repeated_lookups_parse_the_keydb_once() {
    let dir = scratch("cache-hit");
    let path = dir.join("keydb.cfg");
    let line = format!(
        "| HC | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}\n",
        "00".repeat(20),
        "00".repeat(92)
    );
    std::fs::write(&path, &line).unwrap();
    pin_mtime(&path);

    let src = KeydbSource::new(&path);
    assert_eq!(src.host_certs().len(), 1);
    assert_eq!(KeySource::host_certs(&src, Some(70)).len(), 1);
    assert!(
        src.get_unit_keys(&ctx(HASH, Vec::new(), None))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        src.parse_count(),
        1,
        "three lookups over an unchanged file must parse it once"
    );
}

// The cache must not go stale: a keydb replaced UNDERNEATH the source has a different
// size/mtime stamp and must be re-read.
#[test]
fn a_changed_keydb_file_is_reparsed() {
    let dir = scratch("cache-stamp");
    let path = dir.join("keydb.cfg");
    let hc = |b: &str, n: usize| {
        format!(
            "| HC | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}\n",
            "00".repeat(20),
            b.repeat(n)
        )
    };
    std::fs::write(&path, hc("00", 92)).unwrap();
    let src = KeydbSource::new(&path);
    assert_eq!(src.host_certs()[0].certificate.len(), 92);

    // A different LENGTH guarantees a different stamp regardless of the
    // filesystem's mtime resolution.
    std::fs::write(&path, hc("11", 100)).unwrap();
    assert_eq!(
        src.host_certs()[0].certificate.len(),
        100,
        "a replaced keydb must be re-read, not served from a stale cache"
    );
    assert_eq!(src.parse_count(), 2, "one parse per distinct file");
}

// Two stale-cache discriminators, tested ONE AT A TIME (each test disables the other via
// `mtime_granularity`). Discriminator 1, the inode: an ATOMIC RENAME must be re-read even
// with identical length and mtime.
#[cfg(unix)]
#[test]
fn a_same_length_same_mtime_rename_is_still_re_read() {
    let dir = scratch("cache-inode");
    let path = dir.join("keydb.cfg");
    let replacement = dir.join("keydb.cfg.new");
    let body = |k: &str| format!("0xaabb = T | U | 1-0x{k}\n");

    std::fs::write(&path, body(&"01".repeat(16))).unwrap();
    pin_mtime(&path);
    let src = KeydbSource::new(&path).with_mtime_granularity(std::time::Duration::ZERO);
    assert_eq!(
        src.get_unit_keys(&ctx(HASH, Vec::new(), None)).unwrap()[0].key,
        [0x01u8; 16]
    );

    // Same length, same mtime, different inode.
    std::fs::write(&replacement, body(&"02".repeat(16))).unwrap();
    pin_mtime(&replacement);
    std::fs::rename(&replacement, &path).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().len(),
        body(&"01".repeat(16)).len() as u64,
        "the two keydbs must be the same size for this test to mean anything"
    );

    assert_eq!(
        src.get_unit_keys(&ctx(HASH, Vec::new(), None)).unwrap()[0].key,
        [0x02u8; 16],
        "a renamed-in keydb of the same size and mtime must not be served from the stale cache"
    );
    assert_eq!(src.parse_count(), 2, "the replacement must be re-parsed");
}

// Discriminator 2, the settle window: a keydb rewritten IN PLACE (same inode/length, mtime
// forced back) must still be re-read while too young to trust.
#[cfg(unix)]
#[test]
fn an_in_place_rewrite_under_an_unsettled_stamp_is_still_re_read() {
    use std::io::Write as _;
    let dir = scratch("cache-settle");
    let path = dir.join("keydb.cfg");
    let body = |k: &str| format!("0xaabb = T | U | 1-0x{k}\n");

    std::fs::write(&path, body(&"01".repeat(16))).unwrap();
    pin_mtime(&path);
    let ino_before = std::fs::metadata(&path)
        .map(|m| std::os::unix::fs::MetadataExt::ino(&m))
        .unwrap();
    let src = KeydbSource::new(&path)
        .with_mtime_granularity(std::time::Duration::from_secs(10 * 365 * 24 * 3600));
    assert_eq!(
        src.get_unit_keys(&ctx(HASH, Vec::new(), None)).unwrap()[0].key,
        [0x01u8; 16]
    );

    // Overwrite the SAME inode in place (no truncate, no rename), same
    // length, then force the mtime back: every field of the old stamp
    // matches.
    let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.write_all(body(&"02".repeat(16)).as_bytes()).unwrap();
    f.sync_all().unwrap();
    drop(f);
    pin_mtime(&path);
    assert_eq!(
        std::fs::metadata(&path)
            .map(|m| std::os::unix::fs::MetadataExt::ino(&m))
            .unwrap(),
        ino_before,
        "the rewrite must reuse the inode for this test to mean anything"
    );

    assert_eq!(
        src.get_unit_keys(&ctx(HASH, Vec::new(), None)).unwrap()[0].key,
        [0x02u8; 16],
        "an in-place rewrite under an indistinguishable stamp must not be served from cache"
    );
}

// A corrupt-but-parseable keydb must keep saying so on EVERY hit, not just the parse that
// produced the summary (a cache hit skips `parse`).
#[cfg(unix)]
#[test]
fn a_corrupt_keydb_warns_on_every_lookup_not_only_on_the_parse() {
    let dir = scratch("cache-warn");
    let path = dir.join("keydb.cfg");
    // Parseable (one good disc row) but damaged: two rows the parser must
    // reject and count.
    std::fs::write(
            &path,
            "0xaabb = T | U | 1-0x00112233445566778899aabbccddeeff\n\
             | PK | 0xnothex\n\
             | DK | DEVICE_KEY 0xZZ | DEVICE_NODE 0x0800 | KEY_UV 0x00000400 | KEY_U_MASK_SHIFT 0x17\n",
        )
        .unwrap();
    pin_mtime(&path);

    let src = KeydbSource::new(&path);
    for _ in 0..3 {
        assert!(
            !src.get_unit_keys(&ctx(HASH, Vec::new(), None))
                .unwrap()
                .is_empty(),
            "the healthy row must still resolve — corruption is not a source failure here"
        );
    }
    assert_eq!(
        src.parse_count(),
        1,
        "the cache must still do its job: one parse for three lookups"
    );
    assert_eq!(
        src.warning_count(),
        3,
        "the corruption summary must be re-emitted on every cache hit, not once per process"
    );
}

// A HEALTHY keydb must stay silent — the re-emission above must not turn into a per-lookup
// log line for every operator with an intact file.
#[cfg(unix)]
#[test]
fn a_healthy_keydb_warns_on_no_lookup() {
    let dir = scratch("cache-quiet");
    let path = dir.join("keydb.cfg");
    std::fs::write(
        &path,
        "0xaabb = T | U | 1-0x00112233445566778899aabbccddeeff\n",
    )
    .unwrap();
    pin_mtime(&path);

    let src = KeydbSource::new(&path);
    for _ in 0..3 {
        let _ = src.get_unit_keys(&ctx(HASH, Vec::new(), None)).unwrap();
    }
    assert_eq!(
        src.warning_count(),
        0,
        "an intact keydb must produce no corruption summary at all"
    );
}

// The cost side of the settle rule, asserted as a decision: a keydb written just now is
// re-read on every lookup until quiet for the granularity.
#[test]
fn a_freshly_written_keydb_is_not_trusted_from_cache() {
    let dir = scratch("cache-fresh");
    let path = dir.join("keydb.cfg");
    std::fs::write(
        &path,
        "0xaabb = T | U | 1-0x00112233445566778899aabbccddeeff\n",
    )
    .unwrap();

    let src = KeydbSource::new(&path);
    assert!(
        !src.get_unit_keys(&ctx(HASH, Vec::new(), None))
            .unwrap()
            .is_empty()
    );
    assert!(
        !src.get_unit_keys(&ctx(HASH, Vec::new(), None))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        src.parse_count(),
        2,
        "a keydb whose mtime is younger than the granularity must be re-read, not trusted"
    );
}

// `save()` replaces the very file this source reads, so it drops the cached parse ITSELF
// rather than trusting the (size, mtime) stamp — the one change the stamp cannot see.
#[cfg(unix)]
#[test]
fn save_invalidates_the_cache_even_when_the_file_stamp_is_unchanged() {
    let dir = scratch("cache-save");
    let path = dir.join("keydb.cfg");
    let k1 = "01".repeat(16);
    let k2 = "02".repeat(16);
    let body = |k: &str| format!("0xaabb = T | U | 1-0x{k}\n");

    std::fs::write(&path, body(&k1)).unwrap();
    pin_mtime(&path);

    let src = KeydbSource::new(&path);
    let first = src.get_unit_keys(&ctx(HASH, Vec::new(), None)).unwrap();
    assert_eq!(first[0].key, [0x01u8; 16]);

    // Same byte length, written THROUGH this source, then stamped back so
    // (size, mtime) is bit-identical to what the cache recorded.
    src.save(body(&k2).as_bytes()).expect("save must succeed");
    pin_mtime(&path);
    assert_eq!(
        std::fs::metadata(&path).unwrap().len(),
        body(&k1).len() as u64,
        "the two keydbs must be the same size for this test to mean anything"
    );

    let second = src.get_unit_keys(&ctx(HASH, Vec::new(), None)).unwrap();
    assert_eq!(
        second[0].key, [0x02u8; 16],
        "a save through this source must invalidate its own cache, not wait for the stamp to change"
    );
}

// A corrupt keydb is a source FAILURE, not "this disc has no key": both used to collapse
// into Ok(Vec::new()) with ZERO tracing. Only a MISSING file is genuinely benign.
#[test]
fn a_corrupt_keydb_is_an_error_not_an_empty_answer() {
    let dir = scratch("corrupt");
    let path = dir.join("keydb.cfg");
    // Invalid UTF-8 (a lone continuation byte) → InvalidData from load.
    std::fs::write(&path, [0x30u8, 0x78, 0xFF, 0xFE, 0x0A]).unwrap();

    let src = KeydbSource::new(&path);
    let err = src
        .get_unit_keys(&ctx(HASH, Vec::new(), None))
        .expect_err("a corrupt keydb must not look like a disc with no key");
    assert_eq!(
        err.code(),
        libfreemkv::error::E_KEYDB_INVALID,
        "an unusable keydb must report itself, not E7022"
    );
    assert_ne!(
        err.code(),
        libfreemkv::error::E_NO_DISC_KEY,
        "a corrupt keydb says NOTHING about whether this disc has a key"
    );
}

/// The contrast case, through the same code: a keydb that simply is not
/// there stays the documented benign miss (`Ok(empty)`), so the fix above
/// cannot have turned "no keydb configured" into a hard failure.
#[test]
fn a_missing_keydb_is_still_a_benign_empty() {
    let src = KeydbSource::new("/nonexistent/path/keydb.cfg");
    assert!(
        src.get_unit_keys(&ctx(HASH, Vec::new(), None))
            .expect("a missing keydb is not an error")
            .is_empty()
    );
}

// ── save / update (moved from libfreemkv::keydb) ──────────────────────────

// Per project convention, tests never touch /tmp (wiped on reboot). Anchor
// scratch under the crate's target/ (gitignored), not /tmp.
fn scratch(tag: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static CTR: AtomicU64 = AtomicU64::new(0);
    let n = CTR.fetch_add(1, Ordering::Relaxed);
    let d = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-scratch")
        .join(format!("keydb-save-{}-{}-{}", std::process::id(), tag, n));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The headline behaviour of the move: `save` writes to the SOURCE'S OWN
/// path, never a hardcoded default. Creates the parent dir, reports the
/// destination, and round-trips the content.
#[test]
fn save_writes_to_the_sources_own_path() {
    let dir = scratch("save-path");
    let target = dir.join("nested").join("mykeys.cfg");
    let src = KeydbSource::new(&target);

    let body = b"0xDEADBEEFDEADBEEFDEADBEEFDEADBEEF = Test\n";
    let result = src.save(body).expect("save must succeed");

    assert_eq!(
        result.path, target,
        "save must write to the source's own path, not a default"
    );
    assert_eq!(result.entries, 1, "one 0x entry");
    assert!(target.exists(), "keydb file must exist at the source path");
    assert!(
        std::fs::read_to_string(&target)
            .unwrap()
            .contains("0xDEADBEEF"),
        "content must round-trip"
    );
}

/// `update` runs the injected fetch, then saves the returned bytes to the
/// source's path — the transport is supplied by the caller, never built
/// here.
#[test]
fn update_uses_injected_fetch_then_saves_to_path() {
    let dir = scratch("update-path");
    let target = dir.join("k.cfg");
    let src = KeydbSource::new(&target);

    let body = b"0xAABBCCDDAABBCCDDAABBCCDDAABBCCDD = Test\n".to_vec();
    let result = src
        .update(|_url| Ok(body.clone()), "http://example.test/keydb.zip")
        .expect("update must succeed with a good fetch");

    assert_eq!(result.path, target, "update must save to the source's path");
    assert_eq!(result.entries, 1);
    assert!(target.exists());
}

/// A failing injected fetch propagates as-is; nothing is written.
#[test]
fn update_propagates_fetch_error_and_writes_nothing() {
    let dir = scratch("update-err");
    let target = dir.join("k.cfg");
    let src = KeydbSource::new(&target);

    let result = src.update(
        |_| {
            Err(Error::KeydbConnect {
                host: "x".to_string(),
            })
        },
        "http://x/",
    );
    assert!(matches!(result, Err(Error::KeydbConnect { .. })));
    assert!(!target.exists(), "a fetch failure must write no keydb");
}

/// `save` rejects bytes with no recognisable keydb entries.
#[test]
fn save_rejects_empty_text() {
    let dir = scratch("save-empty");
    let src = KeydbSource::new(dir.join("k.cfg"));
    let garbage = b"this is not a keydb\njust random text\n";
    assert!(matches!(src.save(garbage), Err(Error::KeydbInvalid)));
}

/// DK/PK/HC rows with the RIGHT prefix but MALFORMED content (bad hex, a
/// short cert) parse to nothing, so `save` must count zero real entries and
/// reject — a prefix-only count let unparseable content persist past the
/// `entries > 0` guard.
#[test]
fn save_rejects_prefixed_but_unparseable_dk_pk_hc_rows() {
    let dir = scratch("save-prefixed-junk");
    let src = KeydbSource::new(dir.join("k.cfg"));
    // Each line has a valid keydb PREFIX but content no parser accepts: PK not
    // 16 bytes of hex, DK's DEVICE_KEY not valid hex, HC cert far shorter than
    // the 92-byte minimum.
    let junk = b"| PK | 0xnothex\n\
                     | DK | DEVICE_KEY 0xZZ | DEVICE_NODE 0x0800 | KEY_UV 0x00000400 | KEY_U_MASK_SHIFT 0x17\n\
                     | HC | HOST_PRIV_KEY 0x00 | HOST_CERT 0x0011\n";
    assert!(
        matches!(src.save(junk), Err(Error::KeydbInvalid)),
        "prefixed-but-unparseable rows must not count as entries"
    );

    // Contrast: the SAME shapes, but well-formed, ARE counted and saved.
    let good = format!(
        "| PK | 0x{}\n| HC | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}\n",
        "11".repeat(16),
        "00".repeat(20),
        "00".repeat(92),
    );
    let ok = src
        .save(good.as_bytes())
        .expect("well-formed rows must save");
    assert_eq!(
        ok.entries, 2,
        "one PK + one HC row are the two real entries"
    );
}

// A keydb.cfg over the size cap or not valid UTF-8 must surface as a
// SOURCE FAILURE (KeydbInvalid), never a silent empty result.
#[test]
fn get_unit_keys_reports_invalid_utf8_keydb_as_a_failure() {
    let dir = scratch("load-failure-invalid");
    let path = dir.join("keydb.cfg");
    std::fs::write(&path, [0xffu8, 0xfe, 0x00, 0x01]).unwrap();
    let src = KeydbSource::new(&path);
    let err = src
        .get_unit_keys(&ctx(HASH, Vec::new(), None))
        .expect_err("non-UTF-8 keydb must be a failure, not an empty miss");
    assert!(matches!(err, Error::KeydbInvalid));
}

/// Any OTHER read failure (not "missing", not "invalid data") — e.g. the
/// configured path is a directory, not a file — is also a source failure,
/// distinct from `KeydbInvalid`.
#[test]
fn get_unit_keys_reports_unreadable_keydb_path_as_a_failure() {
    let dir = scratch("load-failure-unreadable");
    // Point the source AT a directory: `File::open` fails with an io::Error
    // whose kind is neither NotFound nor InvalidData.
    let src = KeydbSource::new(&dir);
    let err = src
        .get_unit_keys(&ctx(HASH, Vec::new(), None))
        .expect_err("an unreadable keydb path must be a failure, not an empty miss");
    assert!(matches!(err, Error::KeydbLoad { .. }));
}

/// `host_certs` (the `Vec`-returning trait method) hits the exact same
/// `load_failure` branches, just via a swallowed log instead of `Err` —
/// prove it returns empty rather than panicking on a corrupt keydb.
#[test]
fn host_certs_swallows_a_corrupt_keydb_into_an_empty_list() {
    let dir = scratch("load-failure-hostcerts");
    let path = dir.join("keydb.cfg");
    std::fs::write(&path, [0xffu8, 0xfe]).unwrap();
    let src = KeydbSource::new(&path);
    assert!(
        src.host_certs().is_empty(),
        "a corrupt keydb must yield no host certs, not panic"
    );
}

/// `save` recognises gzip magic (0x1f 0x8b) and routes to the gz decoder; a
/// truncated gzip is a parse/invalid error, never a plain-text UTF-8 error.
#[test]
fn save_recognises_gzip_magic() {
    let dir = scratch("save-gz");
    let src = KeydbSource::new(dir.join("k.cfg"));
    let bad_gz = [0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03];
    match src.save(&bad_gz).unwrap_err() {
        Error::KeydbParse | Error::KeydbInvalid => {}
        e => panic!("wrong error kind for truncated gzip: {e:?}"),
    }
}

/// `save` recognises ZIP magic (PK\x03\x04) and routes to extract_zip; a
/// truncated zip is a parse/invalid error, never a plain-text UTF-8 error.
#[test]
fn save_recognises_zip_magic() {
    let dir = scratch("save-zip");
    let src = KeydbSource::new(dir.join("k.cfg"));
    let bad_zip = b"PK\x03\x04garbage that is not a real zip";
    match src.save(bad_zip).unwrap_err() {
        Error::KeydbParse | Error::KeydbInvalid => {}
        e => panic!("wrong error for bad zip: {e:?}"),
    }
}

// `extract_zip` on a WELL-FORMED zip with no `*.cfg`/`*.CFG` member must
// return `Error::KeydbInvalid` — never a parse error or a silent pick.
#[test]
fn save_rejects_a_valid_zip_with_no_cfg_member() {
    use std::io::Write as _;
    let mut buf = Vec::new();
    {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
        let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default();
        writer.start_file("readme.txt", opts).unwrap();
        writer.write_all(b"not a keydb").unwrap();
        writer.finish().unwrap();
    }
    assert!(buf.starts_with(b"PK\x03\x04"), "must be a real zip");

    let dir = scratch("save-zip-no-cfg");
    let src = KeydbSource::new(dir.join("k.cfg"));
    assert!(matches!(src.save(&buf), Err(Error::KeydbInvalid)));
}

/// `save` on a WELL-FORMED zip that DOES carry a `*.cfg` member routes
/// through the success arm of `extract_zip` — proven distinct from the
/// "no member found" and "truncated/corrupt zip" cases above.
#[test]
fn save_extracts_the_cfg_member_from_a_valid_zip() {
    use std::io::Write as _;
    let mut buf = Vec::new();
    {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
        let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default();
        writer.start_file("ignored.txt", opts).unwrap();
        writer.write_all(b"not a keydb").unwrap();
        writer.start_file("KEYDB.cfg", opts).unwrap();
        writer
            .write_all(b"0xAABBCCDDAABBCCDDAABBCCDDAABBCCDD = Test\n")
            .unwrap();
        writer.finish().unwrap();
    }
    let dir = scratch("save-zip-with-cfg");
    let src = KeydbSource::new(dir.join("k.cfg"));
    let result = src
        .save(&buf)
        .expect("a zip carrying a .cfg member must extract");
    assert_eq!(result.entries, 1);
}

fn zip_with_member(name: &str, body: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut buf = Vec::new();
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
    let opts = zip::write::SimpleFileOptions::default();
    writer.start_file(name, opts).unwrap();
    writer.write_all(body).unwrap();
    writer.finish().unwrap();
    buf
}

/// An uppercase `.CFG` member extracts too.
#[test]
fn save_extracts_an_uppercase_cfg_extension_member() {
    let buf = zip_with_member("KEYDB.CFG", b"0xAABBCCDDAABBCCDDAABBCCDDAABBCCDD = Test\n");
    let src = KeydbSource::new(scratch("save-zip-upper-cfg").join("k.cfg"));
    assert_eq!(src.save(&buf).expect("KEYDB.CFG must extract").entries, 1);
}

/// A member name that is not UTF-8 and lacks the UTF-8 flag: pins the real
/// behaviour (zip falls back to cp437, so the name decodes and extracts).
#[test]
fn save_extracts_a_cfg_member_with_a_non_utf8_name() {
    let mut buf = zip_with_member("KEYDBX.cfg", b"0xAABBCCDDAABBCCDDAABBCCDDAABBCCDD = Test\n");
    let mut patched = 0;
    for i in 0..buf.len() {
        if buf[i..].starts_with(b"KEYDBX.cfg") {
            buf[i + 5] = 0xE9; // cp437 'Θ', invalid as UTF-8
            patched += 1;
        }
    }
    assert_eq!(patched, 2, "local and central headers");
    let src = KeydbSource::new(scratch("save-zip-non-utf8").join("k.cfg"));
    assert_eq!(src.save(&buf).expect("cp437 name decodes").entries, 1);
}

#[test]
fn atomic_update_never_truncates_or_removes_an_existing_temp_file() {
    let dir = scratch("write-atomic-temp-collision");
    let target = dir.join("keydb.cfg");
    let temporary = dir.join("reserved.tmp");
    std::fs::write(&target, b"original database").unwrap();
    std::fs::write(&temporary, b"unrelated file").unwrap();
    assert!(write_atomic_with_temp(&target, "new database", &temporary).is_err());
    assert_eq!(std::fs::read(&target).unwrap(), b"original database");
    assert_eq!(std::fs::read(&temporary).unwrap(), b"unrelated file");
}

#[cfg(unix)]
#[test]
fn atomic_update_never_follows_or_removes_an_existing_temp_symlink() {
    let dir = scratch("write-atomic-temp-symlink");
    let target = dir.join("keydb.cfg");
    let temporary = dir.join("reserved.tmp");
    let unrelated = dir.join("unrelated");
    std::fs::write(&target, b"original database").unwrap();
    std::fs::write(&unrelated, b"unrelated file").unwrap();
    std::os::unix::fs::symlink(&unrelated, &temporary).unwrap();
    assert!(write_atomic_with_temp(&target, "new database", &temporary).is_err());
    assert_eq!(std::fs::read(&target).unwrap(), b"original database");
    assert_eq!(std::fs::read(&unrelated).unwrap(), b"unrelated file");
    assert!(
        std::fs::symlink_metadata(&temporary)
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[cfg(unix)]
#[test]
fn write_atomic_failure_when_temp_file_cannot_be_created() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("write-atomic-unwritable");
    let target = dir.join("keydb.cfg");
    // Read-only parent: open_temp fails with PermissionDenied (not
    // AlreadyExists), covering its non-retry error branch via write_atomic_named.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    let result = write_atomic(&target, "0xAAAA = x\n");
    // Restore write permission so the scratch dir can be cleaned up by a
    // later test run regardless of outcome here.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(result, Err(Error::KeydbWrite { .. })));
}

/// `write_atomic` when the RENAME step fails (the temp file wrote fine,
/// but the destination is an existing directory, so `rename` refuses)
/// must surface `Error::KeydbWrite` and remove the orphaned temp file.
#[test]
fn write_atomic_failure_when_rename_target_is_a_directory() {
    let dir = scratch("write-atomic-rename-fail");
    // The "keydb path" is itself an existing directory — the temp file
    // writes fine (same parent), but renaming a file onto a directory
    // always fails.
    let target = dir.join("keydb.cfg");
    std::fs::create_dir_all(&target).unwrap();
    let result = write_atomic(&target, "0xAAAA = x\n");
    assert!(matches!(result, Err(Error::KeydbWrite { .. })));
    // No stray temp file left behind.
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty(), "stray temp files: {leftovers:?}");
}

/// `read_capped_to_string` rejects input over the cap (decompression-bomb
/// guard) and accepts exactly at the cap.
#[test]
fn read_capped_to_string_enforces_size_cap() {
    let too_big = vec![b'A'; (MAX_KEYDB_BYTES + 1) as usize];
    assert!(matches!(
        read_capped_to_string(std::io::Cursor::new(too_big)),
        Err(Error::KeydbInvalid)
    ));
    let at_cap = vec![b'A'; MAX_KEYDB_BYTES as usize];
    assert!(read_capped_to_string(std::io::Cursor::new(at_cap)).is_ok());
    // Non-UTF-8 is a parse error, not the size error.
    assert!(matches!(
        read_capped_to_string(std::io::Cursor::new(vec![0xFFu8, 0xFE])),
        Err(Error::KeydbParse)
    ));
}

/// `write_atomic` replaces an existing file in place and leaves no stray
/// temp sibling.
#[test]
fn write_atomic_replaces_existing_and_leaves_no_temp() {
    let dir = scratch("atomic");
    let path = dir.join("freemkv").join("keydb.cfg");

    write_atomic(&path, "0xAAAA = old\n").unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "0xAAAA = old\n");
    write_atomic(&path, "0xBBBB = new\n").unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "0xBBBB = new\n");

    let leftovers: Vec<_> = std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty(), "stray temp files: {leftovers:?}");
}

fn temp_siblings(dir: &std::path::Path) -> Vec<String> {
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".tmp."))
        .collect();
    v.sort();
    v
}

fn age_file(p: &std::path::Path, secs: u64) {
    let f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
    f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(secs))
        .unwrap();
}

/// Candidate names retain every supplied uniqueness component without depending
/// on the shared process counter or wall-clock timing.
#[test]
fn temp_path_includes_pid_nanos_and_counter() {
    let path = Path::new("keydb.cfg");
    assert_eq!(
        temp_path(path, 42, 1234567890123456789, 7),
        Path::new("keydb.tmp.42.1234567890123456789.7")
    );
    assert_eq!(
        temp_path(path, 42, 1234567890123456790, 7),
        Path::new("keydb.tmp.42.1234567890123456790.7")
    );
}

/// A paused writer still owns its open temporary, however old its mtime.
#[test]
fn write_atomic_preserves_aged_active_writer() {
    let dir = scratch("aged-active-writer");
    let path = dir.join("keydb.cfg");
    let temporary = temp_path(&path, std::process::id(), 123456789, 0);
    let first_writer = open_temp(&temporary).unwrap();
    age_file(&temporary, 7200);

    write_atomic(&path, "second writer\n").unwrap();
    assert!(
        temporary.exists(),
        "the active writer's pathname was removed"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "second writer\n");
    write_atomic_finish(&path, "first writer complete\n", &temporary, first_writer).unwrap();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "first writer complete\n"
    );
    assert!(!temporary.exists());
}

/// Old 2-part `keydb.tmp.<pid>.<i>` temps (even fresh, own pid) are left alone
/// and do not block a save; generated names are 3-part so they never collide.
#[test]
fn write_atomic_leaves_old_two_part_temps_and_still_saves() {
    let dir = scratch("noblock");
    let path = dir.join("keydb.cfg");
    for i in 0..20 {
        let stale = dir.join(format!("keydb.tmp.{}.{i}", std::process::id()));
        std::fs::write(&stale, "stale").unwrap();
    }
    write_atomic(&path, "0xBBBB = new\n").unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "0xBBBB = new\n");
    assert_eq!(temp_siblings(&dir).len(), 20, "fresh temps are not removed");
}

/// Collisions skip to the next candidate: 15 taken names still
/// save; 16 taken names fail and leave the target untouched.
#[test]
fn write_atomic_skips_colliding_temp_names_up_to_the_attempt_cap() {
    let dir = scratch("collide-cap");
    let path = dir.join("keydb.cfg");
    std::fs::write(&path, "original\n").unwrap();
    let names: Vec<_> = (0..16u64)
        .map(|n| temp_path(&path, std::process::id(), 42, n))
        .collect();
    for p in &names {
        std::fs::write(p, "squatter").unwrap();
    }
    // All attempts collide: fails, nothing touched.
    let mut i = 0;
    let mut all_taken = || {
        let p = names[i % names.len()].clone();
        i += 1;
        p
    };
    assert!(write_atomic_named(&path, "new\n", &mut all_taken).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "original\n");
    // Free the last candidate: the final attempt succeeds.
    std::fs::remove_file(names.last().unwrap()).unwrap();
    let mut i = 0;
    let mut last_free = || {
        let p = names[i % names.len()].clone();
        i += 1;
        p
    };
    write_atomic_named(&path, "new\n", &mut last_free).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "new\n");
    for p in &names[..names.len() - 1] {
        assert_eq!(std::fs::read_to_string(p).unwrap(), "squatter");
    }
}

/// Numeric names and old mtimes cannot establish ownership of operator files.
#[test]
fn write_atomic_preserves_aged_numeric_operator_files() {
    let dir = scratch("numeric-operator-files");
    let path = dir.join("keydb.cfg");
    let keep = ["keydb.tmp.2025.10", "keydb.tmp.2025.10.26"];
    for name in keep {
        let operator_file = dir.join(name);
        std::fs::write(&operator_file, format!("operator data: {name}\n")).unwrap();
        age_file(&operator_file, 7200);
    }
    write_atomic(&path, "0xBBBB = new\n").unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "0xBBBB = new\n");
    for name in keep {
        assert_eq!(
            std::fs::read(dir.join(name)).ok().as_deref(),
            Some(format!("operator data: {name}\n").as_bytes()),
            "operator file {name} must retain its bytes"
        );
    }
}

/// User files sharing the `keydb.tmp.` prefix survive, however old, including
/// names matching the removed sweep's `tmp.<digits>.<digits>[.<digits>]` shape.
#[test]
fn write_atomic_never_removes_user_files_sharing_the_prefix() {
    let dir = scratch("userfiles");
    let path = dir.join("keydb.cfg");
    let keep = [
        "keydb.tmp.cfg",
        "keydb.tmp.backup-2026",
        "keydb.tmp.1",
        "keydb.tmp.1.",
        "keydb.tmp.1.2.3.4",
        "keydb.tmp.1.x",
        "keydb.tmp",
        "keydb.tmpx.1.2",
        "keydb.tmp.4242.1700000000000000000",
        "keydb.tmp.4242.1700000000000000000.7",
        "keydb.tmp.1.2",
    ];
    for n in keep {
        let p = dir.join(n);
        std::fs::write(&p, "mine").unwrap();
        age_file(&p, 7200);
    }
    write_atomic(&path, "0xBBBB = new\n").unwrap();
    for n in keep {
        assert_eq!(std::fs::read_to_string(dir.join(n)).unwrap(), "mine", "{n}");
    }
}

/// Directory sync uses "." for a bare relative destination.
#[test]
fn temp_dir_of_handles_relative_path_with_empty_parent() {
    assert_eq!(temp_dir_of(Path::new("keydb.cfg")), Path::new("."));
    assert_eq!(
        temp_dir_of(Path::new("parent/keydb.cfg")),
        Path::new("parent")
    );
}

/// A symlink named like a stale generated temp is never followed or removed,
/// even when it points at an old regular file.
#[cfg(unix)]
#[test]
fn write_atomic_leaves_symlink_to_old_regular_file() {
    let dir = scratch("symlink-old-target");
    let target = dir.join("victim");
    std::fs::write(&target, "mine").unwrap();
    age_file(&target, 7200);
    let link = dir.join("keydb.tmp.1.2");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    write_atomic(&dir.join("keydb.cfg"), "0xBBBB = new\n").unwrap();
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "mine");
}

/// A fresh foreign temp (possibly a concurrent writer's) and unrelated names
/// are left alone.
#[test]
fn write_atomic_leaves_fresh_and_unrelated_files() {
    let dir = scratch("fresh");
    let path = dir.join("keydb.cfg");
    let fresh = dir.join("keydb.tmp.9.9.9");
    std::fs::write(&fresh, "inflight").unwrap();
    let other = dir.join("other.tmp.1.1");
    std::fs::write(&other, "x").unwrap();
    age_file(&other, 7200);
    write_atomic(&path, "0xBBBB = new\n").unwrap();
    assert_eq!(std::fs::read_to_string(&fresh).unwrap(), "inflight");
    assert_eq!(std::fs::read_to_string(&other).unwrap(), "x");
}

/// A dangling symlink at a candidate name is skipped, not followed or removed.
#[cfg(unix)]
#[test]
fn write_atomic_skips_dangling_symlink_candidate() {
    let dir = scratch("symlink");
    let path = dir.join("keydb.cfg");
    let link = dir.join("keydb.tmp.1.1.0");
    let victim = dir.join("victim");
    std::os::unix::fs::symlink(&victim, &link).unwrap();
    let good = dir.join("keydb.tmp.1.1.1");
    let mut names = vec![good.clone(), link.clone()];
    write_atomic_named(&path, "0xBBBB = new\n", &mut || names.pop().unwrap()).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "0xBBBB = new\n");
    assert!(!victim.exists(), "symlink target must not be created");
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    write_atomic(&path, "0xCCCC = newer\n").unwrap();
    assert!(std::fs::symlink_metadata(&link).is_ok());
}

/// A name taken between probe and create (AlreadyExists) moves to the next
/// candidate instead of failing the save.
#[test]
fn write_atomic_already_exists_moves_to_next_name() {
    let dir = scratch("race");
    let path = dir.join("keydb.cfg");
    let taken = dir.join("keydb.tmp.1.1.0");
    std::fs::write(&taken, "racer").unwrap();
    let mut names = vec![dir.join("keydb.tmp.1.1.1"), taken.clone()];
    write_atomic_named(&path, "0xBBBB = new\n", &mut || names.pop().unwrap()).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "0xBBBB = new\n");
    assert_eq!(std::fs::read_to_string(&taken).unwrap(), "racer");
}

/// Bounded: all candidates taken fails with KeydbWrite.
#[test]
fn write_atomic_exhausted_candidates_fail() {
    let dir = scratch("exhaust");
    let path = dir.join("keydb.cfg");
    let taken = dir.join("keydb.tmp.1.1.0");
    std::fs::write(&taken, "racer").unwrap();
    assert!(matches!(
        write_atomic_named(&path, "x", &mut || taken.clone()),
        Err(Error::KeydbWrite { .. })
    ));
}

#[cfg(unix)]
#[test]
fn write_atomic_file_mode_is_0600() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("mode");
    let path = dir.join("keydb.cfg");
    write_atomic(&path, "0xBBBB = new\n").unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

/// A failed write (parent path is a file → ENOTDIR on create_dir_all) leaves
/// the prior keydb intact and surfaces KeydbWrite.
#[test]
fn write_atomic_failure_preserves_prior_keydb() {
    let dir = scratch("preserve");
    let good = dir.join("keydb.cfg");
    write_atomic(&good, "0xGOOD = keep\n").unwrap();

    let doomed = good.join("freemkv").join("keydb.cfg");
    assert!(matches!(
        write_atomic(&doomed, "0xBAD = partial\n"),
        Err(Error::KeydbWrite { .. })
    ));
    assert_eq!(std::fs::read_to_string(&good).unwrap(), "0xGOOD = keep\n");
}

/// Load-failure verdicts by IO kind — a keydb that can't be read must NEVER
/// masquerade as "this disc has no key". Permission-denied and corrupt/oversized
/// files surface as distinct loud errors; only a genuinely-absent file is the
/// documented benign case (online-only is a valid mode).
#[test]
fn load_failure_maps_io_kind_to_the_right_verdict() {
    use std::io::{Error as IoErr, ErrorKind};
    let src = KeydbSource::new("/nonexistent/keydb.cfg");

    // Missing file → benign None (no keydb present; not an error on its own).
    assert!(
        src.load_failure(&IoErr::from(ErrorKind::NotFound))
            .is_none(),
        "a missing keydb is the benign online-only case"
    );
    // Permission denied → LOUD KeydbLoad, never a silent no-key.
    assert!(
        matches!(
            src.load_failure(&IoErr::from(ErrorKind::PermissionDenied)),
            Some(Error::KeydbLoad { .. })
        ),
        "no read permission must surface as KeydbLoad, not 'no key'"
    );
    // Over the size cap / non-UTF8 → LOUD KeydbInvalid (corrupt/truncated).
    assert!(
        matches!(
            src.load_failure(&IoErr::from(ErrorKind::InvalidData)),
            Some(Error::KeydbInvalid)
        ),
        "an unusable keydb must surface as KeydbInvalid"
    );
}

// A keyless match whose derivation failed reports its reason; a match that did
// yield keys reports none (unless the reason is NoVid).
#[test]
fn miss_path_names_the_reason_only_when_keyless_or_no_vid() {
    let mut e = blank_entry(HASH);
    let db = db_with(e.clone(), Vec::new());
    let c = ctx(HASH, vec![[0x44u8; 16]], Some(Vid([0x66u8; 16])));
    let r = KeydbSource::resolve_from(&db, &c);
    assert!(r.keys.is_empty());
    assert_eq!(r.miss_path, vec![KeyNode::NoDerivableKey]);

    e.unit_keys = vec![(1, [0x55u8; 16])];
    let db = db_with(e, Vec::new());
    let r = KeydbSource::resolve_from(&db, &c);
    assert_eq!(r.keys.len(), 1);
    assert!(r.miss_path.is_empty(), "partial keys + non-NoVid reason");
}

#[test]
fn resolve_unit_keys_reads_the_file_and_reports_the_match() {
    let dir = scratch("resolve-uk");
    let path = dir.join("keydb.cfg");
    std::fs::write(&path, format!("0xaabb = T | U | 1-0x{}\n", "01".repeat(16))).unwrap();
    let src = KeydbSource::new(&path);
    let r = KeySource::resolve_unit_keys(&src, &ctx(HASH, Vec::new(), None)).unwrap();
    assert_eq!(r.keys.len(), 1);
    assert_eq!(r.keys[0].key, [0x01u8; 16]);
    assert!(r.matched);
    assert_eq!(r.store_entries, Some(1));
    assert!(r.matched_entry.is_some());
}

#[test]
fn save_drops_the_parsed_cache() {
    let dir = scratch("save-invalidate");
    let path = dir.join("keydb.cfg");
    let body = format!("0xaabb = T | U | 1-0x{}\n", "01".repeat(16));
    std::fs::write(&path, &body).unwrap();
    let src = KeydbSource::new(&path);
    src.get_unit_keys(&ctx(HASH, Vec::new(), None)).unwrap();
    assert!(src.inner.cache.lock().unwrap().is_some());
    src.save(body.as_bytes()).unwrap();
    assert!(src.inner.cache.lock().unwrap().is_none());
}

// ── KeydbSource::shared / Clone: one parse across handles ───────────────────

// A keydb with one disc row (unit key `k`), aged past the settle window so a
// cached parse is trusted.
fn settled_keydb(tag: &str, k: u8) -> std::path::PathBuf {
    let dir = scratch(tag);
    let path = dir.join("keydb.cfg");
    std::fs::write(
        &path,
        format!("0xaabb = T | U | 1-0x{}\n", format!("{k:02x}").repeat(16)),
    )
    .unwrap();
    age_file(&path, 3600);
    path
}

#[test]
fn two_shared_handles_for_one_path_parse_once() {
    let path = settled_keydb("shared-once", 0x01);
    let a = KeydbSource::shared(&path);
    assert_eq!(
        a.get_unit_keys(&ctx(HASH, Vec::new(), None)).unwrap()[0].key,
        [0x01u8; 16]
    );
    drop(a);
    // A later acquisition, after every earlier handle is gone, reuses the parse.
    let b = KeydbSource::shared(&path);
    assert_eq!(
        b.get_unit_keys(&ctx(HASH, Vec::new(), None)).unwrap()[0].key,
        [0x01u8; 16]
    );
    assert_eq!(b.host_certs().len(), 0);
    assert_eq!(
        b.parse_count(),
        1,
        "the shared source must parse the file once"
    );
    assert!(Arc::ptr_eq(&b.inner, &KeydbSource::shared(&path).inner));
}

#[test]
fn a_clone_shares_the_cache() {
    let path = settled_keydb("clone-shares", 0x01);
    let a = KeydbSource::new(&path);
    let b = a.clone();
    a.get_unit_keys(&ctx(HASH, Vec::new(), None)).unwrap();
    b.get_unit_keys(&ctx(HASH, Vec::new(), None)).unwrap();
    assert_eq!(
        a.parse_count(),
        1,
        "a clone must reuse the original's parse"
    );
    // `new` stays per-instance: a second `new` does not see the first's cache.
    let c = KeydbSource::new(&path);
    c.get_unit_keys(&ctx(HASH, Vec::new(), None)).unwrap();
    assert_eq!(c.parse_count(), 1);
    assert_eq!(a.parse_count(), 1);
}

// A save through a SEPARATE `new()` source (the settings / CLI updater) must be
// seen by the shared source at once, even with the stamp forced back to match.
#[cfg(unix)]
#[test]
fn a_save_through_new_is_seen_by_the_shared_source() {
    let path = settled_keydb("shared-save", 0x01);
    pin_mtime(&path);
    let shared = KeydbSource::shared(&path);
    assert_eq!(
        shared.get_unit_keys(&ctx(HASH, Vec::new(), None)).unwrap()[0].key,
        [0x01u8; 16]
    );
    assert!(shared.inner.cache.lock().unwrap().is_some());

    let body = format!("0xaabb = T | U | 1-0x{}\n", "02".repeat(16));
    KeydbSource::new(&path).save(body.as_bytes()).unwrap();
    assert!(
        shared.inner.cache.lock().unwrap().is_none(),
        "save through another source must drop the shared cache"
    );
    pin_mtime(&path);
    assert_eq!(
        shared.get_unit_keys(&ctx(HASH, Vec::new(), None)).unwrap()[0].key,
        [0x02u8; 16]
    );
    assert_eq!(shared.parse_count(), 2);
}

#[test]
fn shared_sources_for_different_paths_are_independent() {
    let p1 = settled_keydb("shared-indep-1", 0x01);
    let p2 = settled_keydb("shared-indep-2", 0x02);
    let a = KeydbSource::shared(&p1);
    let b = KeydbSource::shared(&p2);
    assert!(!Arc::ptr_eq(&a.inner, &b.inner));
    assert_eq!(
        a.get_unit_keys(&ctx(HASH, Vec::new(), None)).unwrap()[0].key,
        [0x01u8; 16]
    );
    assert_eq!(
        b.get_unit_keys(&ctx(HASH, Vec::new(), None)).unwrap()[0].key,
        [0x02u8; 16]
    );
    assert_eq!(a.parse_count(), 1);
    assert_eq!(b.parse_count(), 1);
    // Saving one path leaves the other's cache alone.
    let body = format!("0xaabb = T | U | 1-0x{}\n", "03".repeat(16));
    KeydbSource::new(&p1).save(body.as_bytes()).unwrap();
    assert!(a.inner.cache.lock().unwrap().is_none());
    assert!(b.inner.cache.lock().unwrap().is_some());
}

// A save through the shared source itself drops its own (and only) cache.
#[test]
fn a_save_through_the_shared_source_drops_its_cache() {
    let path = settled_keydb("shared-self-save", 0x01);
    let shared = KeydbSource::shared(&path);
    shared.get_unit_keys(&ctx(HASH, Vec::new(), None)).unwrap();
    let body = format!("0xaabb = T | U | 1-0x{}\n", "02".repeat(16));
    shared.save(body.as_bytes()).unwrap();
    assert!(shared.inner.cache.lock().unwrap().is_none());
}

// A non-AlreadyExists create error stops at the first candidate name.
#[test]
fn write_atomic_named_does_not_retry_other_errors() {
    let dir = scratch("no-retry");
    let path = dir.join("missing-dir").join("keydb.cfg");
    let mut calls = 0;
    let r = write_atomic_named(&path, "x", &mut || {
        calls += 1;
        dir.join("missing-dir").join(format!("t.{calls}"))
    });
    assert!(matches!(r, Err(Error::KeydbWrite { .. })));
    assert_eq!(calls, 1);
}

// The index reads one row per lookup. An in-place rewrite keeping inode, length and mtime is
// served from cache, so the cached offsets point at other rows; the lookup must notice,
// rebuild ONCE and answer from the new file, not misread a neighbour.
#[cfg(unix)]
#[test]
fn a_row_moved_under_an_unchanged_stamp_is_re_indexed() {
    use std::io::Write as _;
    let dir = scratch("index-moved");
    let path = dir.join("keydb.cfg");
    let row = |h: &str, k: &str| format!("{h} = T | U | 1-0x{}\n", k.repeat(16));
    let a = format!("{}{}", row("0xaabb", "01"), row("0xccdd", "02"));
    let b = format!("{}{}", row("0xccdd", "02"), row("0xaabb", "01"));
    assert_eq!(a.len(), b.len());
    std::fs::write(&path, &a).unwrap();
    pin_mtime(&path);
    let src = KeydbSource::new(&path).with_mtime_granularity(std::time::Duration::ZERO);
    assert_eq!(
        src.get_unit_keys(&ctx(HASH, Vec::new(), None)).unwrap()[0].key,
        [0x01u8; 16]
    );

    let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.write_all(b.as_bytes()).unwrap();
    f.sync_all().unwrap();
    drop(f);
    pin_mtime(&path);

    assert_eq!(
        src.get_unit_keys(&ctx(HASH, Vec::new(), None)).unwrap()[0].key,
        [0x01u8; 16],
        "a moved row must be found at its new offset"
    );
    assert_eq!(src.parse_count(), 2, "the stale index is rebuilt once");
    assert_eq!(
        src.get_unit_keys(&ctx("0xccdd", Vec::new(), None)).unwrap()[0].key,
        [0x02u8; 16]
    );
    assert_eq!(src.parse_count(), 2, "the rebuilt index is cached");
}

// `store_entries` counts distinct disc entries (duplicates once), like `KeyDb::disc_entries`.
#[test]
fn store_entries_counts_distinct_disc_entries() {
    let dir = scratch("index-entries");
    let path = dir.join("keydb.cfg");
    let k = "01".repeat(16);
    std::fs::write(
        &path,
        format!(
            "0xaabb = T | U | 1-0x{k}\n0XAABB = T2 | U | 1-0x{k}\n0x{h} = T3\n0x{h} = T4\n0x{g} = T5\n",
            h = "ab".repeat(20),
            g = "cd".repeat(20)
        ),
    )
    .unwrap();
    let src = KeydbSource::new(&path);
    let r = KeySource::resolve_unit_keys(&src, &ctx("0xffff", Vec::new(), None)).unwrap();
    assert!(!r.matched);
    assert_eq!(r.store_entries, Some(3));
    let r = KeySource::resolve_unit_keys(&src, &ctx("AABB", Vec::new(), None)).unwrap();
    assert!(r.matched, "a bare uppercase hash matches like find_disc");
}

#[cfg(unix)]
fn make_fifo(path: &std::path::Path) {
    let made = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .expect("mkfifo must run");
    assert!(made.success(), "mkfifo failed");
}

// Write `body` into the FIFO once, from another thread: the open waits for a reader.
#[cfg(unix)]
fn feed(path: &std::path::Path, body: &[u8]) {
    let (to, bytes) = (path.to_path_buf(), body.to_vec());
    std::thread::spawn(move || std::fs::write(to, bytes));
}

// A keydb served once through a FIFO, as `<(gunzip -c keydb.cfg.gz)` is.
#[cfg(unix)]
fn fifo_keydb(tag: &str, body: &[u8]) -> std::path::PathBuf {
    let path = scratch(tag).join("keydb.cfg");
    make_fifo(&path);
    feed(&path, body);
    path
}

// A keydb whose one row gives disc HASH the Unit Key `[key; 16]`.
#[cfg(unix)]
fn one_row(key: u8) -> String {
    format!("0xaabb = T | U | 1-0x{}\n", format!("{key:02x}").repeat(16))
}

// Run `f` on its own thread: opening a drained FIFO again would block forever.
#[cfg(unix)]
fn bounded<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(f()));
    rx.recv_timeout(std::time::Duration::from_secs(20))
        .expect("a keydb lookup must not block or panic")
}

#[cfg(unix)]
#[test]
fn a_fifo_keydb_is_read_once_and_answers_every_lookup() {
    let body = format!(
        "| HC | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}\n0xaabb = T | U | 1-0x{}\n",
        "00".repeat(20),
        "00".repeat(92),
        "01".repeat(16)
    );
    let src = KeydbSource::new(fifo_keydb("fifo", body.as_bytes()));
    let (first, again, miss, certs, parses) = bounded(move || {
        let keys = |hash: &str| src.get_unit_keys(&ctx(hash, Vec::new(), None));
        (
            keys(HASH),
            keys(HASH),
            keys("0xccdd"),
            src.host_certs().len() + KeySource::host_certs(&src, None).len(),
            src.parse_count(),
        )
    });
    let want = [UnitKey::new(0, [0x01; 16])];
    assert_eq!(first.expect("a FIFO keydb is readable"), want);
    assert_eq!(again.expect("the answer is kept"), want);
    assert!(miss.expect("a miss is not a failure").is_empty());
    assert_eq!(certs, 2);
    assert_eq!(parses, 1);
}

// The stream is gone after one read, so a later lookup must not take it for an empty keydb.
#[cfg(unix)]
#[test]
fn an_unusable_fifo_keydb_stays_a_failure() {
    let src = KeydbSource::new(fifo_keydb("fifo-bad", &[0xff, b'\n']));
    let (first, again) = bounded(move || {
        let keys = || src.get_unit_keys(&ctx(HASH, Vec::new(), None));
        (keys(), keys())
    });
    assert!(matches!(first, Err(Error::KeydbInvalid)));
    assert!(matches!(again, Err(Error::KeydbInvalid)));
}

// `MockCtx` with a Stop token.
#[cfg(unix)]
struct HaltCtx(MockCtx, libfreemkv::Halt);

#[cfg(unix)]
impl ResolveCtx for HaltCtx {
    fn disc_hash(&self) -> &str {
        self.0.disc_hash()
    }
    fn title(&self) -> Option<&str> {
        self.0.title()
    }
    fn vid(&self) -> Option<Vid> {
        self.0.vid()
    }
    fn mkb(&self) -> Result<&[u8], Error> {
        self.0.mkb()
    }
    fn enc_title_keys(&self) -> Result<&[[u8; 16]], Error> {
        self.0.enc_title_keys()
    }
    fn samples(&self, n: usize) -> Result<Vec<Vec<u8>>, Error> {
        self.0.samples(n)
    }
    fn halt(&self) -> Option<&libfreemkv::Halt> {
        Some(&self.1)
    }
}

// Stop ends a lookup whose pipe has no writer yet. The read itself goes on: it answers the
// lookup that was already waiting and the next one.
#[cfg(unix)]
#[test]
fn a_stop_ends_the_wait_for_a_stream_and_the_read_goes_on() {
    let path = scratch("fifo-stop").join("keydb.cfg");
    make_fifo(&path);
    let src = KeydbSource::new(&path);
    let waiting = {
        let src = src.clone();
        std::thread::spawn(move || src.get_unit_keys(&ctx(HASH, Vec::new(), None)))
    };
    let stopped = {
        let src = src.clone();
        bounded(move || {
            let halt = libfreemkv::Halt::new();
            let stop = halt.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(50));
                stop.cancel();
            });
            src.get_unit_keys(&HaltCtx(ctx(HASH, Vec::new(), None), halt))
        })
    };
    assert!(matches!(stopped, Err(Error::Halted)));

    feed(&path, one_row(0x01).as_bytes());
    let (waited, next, parses) = bounded(move || {
        (
            waiting.join().expect("the waiting lookup must not panic"),
            src.get_unit_keys(&ctx(HASH, Vec::new(), None)),
            src.parse_count(),
        )
    });
    let want = [UnitKey::new(0, [0x01; 16])];
    assert_eq!(waited.expect("the other lookup was not stopped"), want);
    assert_eq!(next.expect("the read went on"), want);
    assert_eq!(parses, 1);
}

// Two readers would split the stream's bytes, so overlapping first lookups share one read.
#[cfg(unix)]
#[test]
fn two_first_lookups_share_one_read_of_a_stream() {
    let path = scratch("fifo-shared-read").join("keydb.cfg");
    make_fifo(&path);
    let src = KeydbSource::new(&path);
    let start = Arc::new(std::sync::Barrier::new(3));
    let lookups: Vec<_> = (0..2)
        .map(|_| {
            let (src, start) = (src.clone(), start.clone());
            std::thread::spawn(move || {
                start.wait();
                src.get_unit_keys(&ctx(HASH, Vec::new(), None))
            })
        })
        .collect();
    start.wait();
    // No read can finish before the writer opens the FIFO. The delay lets both lookups reach
    // the stream first, so a second reader would show; a source with one reader always passes.
    std::thread::sleep(std::time::Duration::from_millis(100));
    feed(&path, one_row(0x01).as_bytes());
    let (answers, parses) = bounded(move || {
        let answers: Vec<_> = lookups
            .into_iter()
            .map(|l| l.join().expect("a lookup must not panic"))
            .collect();
        (answers, src.parse_count())
    });
    for answer in answers {
        assert_eq!(
            answer.expect("both lookups are answered"),
            [UnitKey::new(0, [0x01; 16])]
        );
    }
    assert_eq!(parses, 1);
}

#[cfg(unix)]
#[test]
fn a_recreated_fifo_is_read_afresh() {
    let path = fifo_keydb("fifo-recreated", one_row(0x01).as_bytes());
    let src = KeydbSource::new(&path);
    let lookup = |src: &KeydbSource| {
        let src = src.clone();
        bounded(move || src.get_unit_keys(&ctx(HASH, Vec::new(), None)))
    };
    let first = lookup(&src).expect("the first stream is readable");
    assert_eq!(first, [UnitKey::new(0, [0x01; 16])]);
    // Moved, not deleted, so the new FIFO cannot be given its inode.
    std::fs::rename(&path, path.with_extension("old")).unwrap();
    make_fifo(&path);
    feed(&path, one_row(0x02).as_bytes());
    let second = lookup(&src).expect("the second stream is readable");
    assert_eq!(second, [UnitKey::new(0, [0x02; 16])]);
    assert_eq!(src.parse_count(), 2);
}

#[cfg(unix)]
#[test]
fn a_damaged_fifo_keydb_warns_on_every_lookup() {
    let body = format!("{}0xZZ = T\n", one_row(0x01));
    let src = KeydbSource::new(fifo_keydb("fifo-warn", body.as_bytes()));
    let warnings = bounded(move || {
        [(); 2].map(|()| {
            src.get_unit_keys(&ctx(HASH, Vec::new(), None))
                .expect("the good row still answers");
            src.warning_count()
        })
    });
    assert_eq!(warnings, [1, 2]);
}

// `save` replaces the FIFO with a file, so nothing can use the kept parse again.
#[cfg(unix)]
#[test]
fn a_save_over_a_fifo_drops_what_was_read_from_it() {
    let path = fifo_keydb("fifo-save", one_row(0x01).as_bytes());
    let shared = KeydbSource::shared(&path);
    let src = shared.clone();
    bounded(move || src.get_unit_keys(&ctx(HASH, Vec::new(), None)))
        .expect("the stream is readable");
    KeydbSource::new(&path)
        .save(one_row(0x02).as_bytes())
        .unwrap();
    assert!(shared.inner.stream.lock().unwrap().is_none());
    assert_eq!(
        shared
            .get_unit_keys(&ctx(HASH, Vec::new(), None))
            .expect("the saved file is readable"),
        [UnitKey::new(0, [0x02; 16])]
    );
}

// Collects every event's fields, so a test can read what a log line says.
#[cfg(unix)]
struct Capture(std::sync::Arc<std::sync::Mutex<String>>);

#[cfg(unix)]
struct Fields<'a>(&'a mut String);

#[cfg(unix)]
impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}={value:?} ", field.name()));
    }
}

#[cfg(unix)]
impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut log = self.0.lock().unwrap_or_else(|e| e.into_inner());
        event.record(&mut Fields(&mut log));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

// What a lookup in the unusable keydb at `path` logs.
#[cfg(unix)]
fn load_failure_log(path: std::path::PathBuf) -> String {
    let log = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    // A second live dispatcher keeps tracing from caching another test thread's "no one
    // is listening" for the callsite.
    let _other = tracing::Dispatch::new(Capture(Default::default()));
    let src = KeydbSource::new(path);
    tracing::subscriber::with_default(Capture(log.clone()), || {
        assert!(src.get_unit_keys(&ctx(HASH, Vec::new(), None)).is_err());
    });
    log.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

#[cfg(unix)]
#[test]
fn a_load_failure_logs_its_reason() {
    // A directory is not a keydb.
    let log = load_failure_log(scratch("load-reason"));
    assert!(log.contains("os error"), "no reason in the log: {log}");
}

// The fixed text names both causes (too big, not UTF-8); only the error field says which.
#[cfg(unix)]
#[test]
fn an_invalid_keydb_logs_which_reason_it_was() {
    let path = scratch("load-reason-utf8").join("keydb.cfg");
    std::fs::write(&path, [0xff, b'\n']).unwrap();
    let log = load_failure_log(path);
    assert!(
        log.contains("error=keydb.cfg is not valid UTF-8"),
        "no reason in the log: {log}"
    );
}

#[test]
fn save_counts_a_first_row_behind_a_bom() {
    let src = KeydbSource::new(scratch("save-bom").join("k.cfg"));
    let body = format!("\u{feff}0xaabb = T | U | 1-0x{}\n", "01".repeat(16));
    let saved = src
        .save(body.as_bytes())
        .expect("the parser reads this row, so save must count it");
    assert_eq!(saved.entries, 1);
}

// Unit Keys for disc HASH, derived from a keydb FILE whose only key material is `pool_row`.
fn keys_from_pool_file(tag: &str, pool_row: &str, slot: u8, cv: [u8; 16]) -> Vec<UnitKey> {
    let mk_dv: [u8; 16] = [
        0x05, 0xA7, 0x4C, 0xC9, 0xD0, 0x2E, 0x9F, 0x4B, 0x42, 0xDF, 0x2C, 0x0A, 0xAD, 0x79, 0x58,
        0xF4,
    ];
    let mut mkb = Vec::new();
    mkb.extend_from_slice(&mkb_record(0x10, &[0, 0, 0, 0x20, 0, 0, 0, 0x52]));
    mkb.extend_from_slice(&mkb_record(0x86, &mk_dv));
    mkb.extend_from_slice(&mkb_record(0x04, &[slot, 0x00, 0x00, 0x04, 0x00]));
    mkb.extend_from_slice(&mkb_record(0x05, &cv));

    let path = scratch(tag).join("keydb.cfg");
    std::fs::write(&path, format!("{pool_row}\n{HASH} = T\n")).unwrap();
    let ctx = MockCtx {
        disc_hash: HASH.into(),
        vid: Some(Vid([0x42; 16])),
        mkb,
        enc_title_keys: vec![[0x10; 16], [0x20; 16]],
    };
    KeydbSource::new(&path).get_unit_keys(&ctx).unwrap()
}

// The Media Key both pool fixtures resolve to (as KAT (f)).
fn pool_expected() -> Vec<UnitKey> {
    let mk: [u8; 16] = [
        0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE,
        0xAF,
    ];
    crate::uks_from_vuk(&derive_vuk(&mk, &[0x42; 16]), &[[0x10; 16], [0x20; 16]])
}

#[test]
fn a_keydb_files_processing_key_derives_unit_keys() {
    let cv: [u8; 16] = [
        0x72, 0x23, 0x96, 0x80, 0xB5, 0xC5, 0x2B, 0x9D, 0x63, 0xE9, 0xEC, 0x92, 0xCF, 0xAF, 0xDE,
        0x1B,
    ];
    let row = "| PK | 0x112233445566778899aabbccddeeff00";
    assert_eq!(keys_from_pool_file("file-pk", row, 0, cv), pool_expected());
}

// The device sits one G3 step above the processing key: PK = AESG3(DK, 1).
#[test]
fn a_keydb_files_device_key_derives_unit_keys() {
    let cv: [u8; 16] = [
        0x52, 0x72, 0xE2, 0xEB, 0xE6, 0xB7, 0xBC, 0xD5, 0x2D, 0x4C, 0x90, 0x43, 0xAD, 0x26, 0x2B,
        0x55,
    ];
    let row = format!(
        "| DK | DEVICE_KEY 0x{} | DEVICE_NODE 0x0800 | KEY_UV 0x00000400 | KEY_U_MASK_SHIFT 0x17",
        "22".repeat(16)
    );
    assert_eq!(
        keys_from_pool_file("file-dk", &row, 0x17, cv),
        pool_expected()
    );
}

// The resolver calls `resolve_unit_keys`, which has its own error match.
#[test]
fn resolve_unit_keys_reports_a_keydb_that_cannot_be_used() {
    let dir = scratch("resolve-failures");
    let corrupt = dir.join("keydb.cfg");
    std::fs::write(&corrupt, [0xffu8, 0xfe]).unwrap();
    let code = |p: &std::path::Path| {
        KeydbSource::new(p)
            .resolve_unit_keys(&ctx(HASH, Vec::new(), None))
            .map(|r| r.matched)
            .map_err(|e| e.code())
    };
    assert_eq!(code(&corrupt), Err(libfreemkv::error::E_KEYDB_INVALID));
    assert_eq!(code(&dir), Err(libfreemkv::error::E_KEYDB_LOAD));
    assert_eq!(code(&dir.join("absent.cfg")), Ok(false));
}

#[cfg(unix)]
#[test]
fn resolve_unit_keys_reports_a_stop_as_a_stop() {
    let path = scratch("resolve-stop").join("keydb.cfg");
    make_fifo(&path);
    let src = KeydbSource::new(&path);
    let stopped = bounded(move || {
        let halt = libfreemkv::Halt::new();
        halt.cancel();
        src.resolve_unit_keys(&HaltCtx(ctx(HASH, Vec::new(), None), halt))
            .map(|r| r.matched)
    });
    assert!(matches!(stopped, Err(Error::Halted)));
    // Let the reader thread, still blocked on the pipe, finish.
    feed(&path, one_row(0x01).as_bytes());
}

#[test]
fn save_writes_the_text_of_a_gzipped_keydb() {
    use std::io::Write as _;
    let dir = scratch("save-gz-ok");
    let src = KeydbSource::new(dir.join("k.cfg"));
    let body = "0xDEADBEEFDEADBEEFDEADBEEFDEADBEEF = Test\n";
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(body.as_bytes()).unwrap();
    let saved = src.save(&gz.finish().unwrap()).expect("a gzip keydb saves");
    assert_eq!(saved.entries, 1);
    assert_eq!(std::fs::read_to_string(dir.join("k.cfg")).unwrap(), body);
}

// An HD DVD title-key file with a title key in each of `slots` (1-based).
fn vtkf(slots: &[u32]) -> Vec<u8> {
    let mut d = vec![0u8; 2480];
    d[..12].copy_from_slice(b"DVD_HD_V_TKF");
    for &slot in slots {
        let at = 0x80 + (slot as usize - 1) * 36;
        d[at] = 0x80;
        d[at + 4..at + 20].fill(slot as u8);
    }
    d
}

struct HdCtx(MockCtx, Vec<u8>);
impl ResolveCtx for HdCtx {
    fn disc_hash(&self) -> &str {
        self.0.disc_hash()
    }
    fn title(&self) -> Option<&str> {
        None
    }
    fn vid(&self) -> Option<Vid> {
        None
    }
    fn mkb(&self) -> Result<&[u8], Error> {
        self.0.mkb()
    }
    fn enc_title_keys(&self) -> Result<&[[u8; 16]], Error> {
        self.0.enc_title_keys()
    }
    fn samples(&self, n: usize) -> Result<Vec<Vec<u8>>, Error> {
        self.0.samples(n)
    }
    fn unit_key_ro(&self) -> &[u8] {
        &self.1
    }
}

// An HD DVD keydb row numbers its keys by slot; `UnitKey::idx` is the position among the
// slots that hold a key.
#[test]
fn hd_dvd_stored_keys_are_indexed_by_position_not_slot() {
    let got = |unit_keys: Vec<(u32, [u8; 16])>| {
        let mut e = blank_entry(HASH);
        e.unit_keys = unit_keys;
        let db = db_with(e, Vec::new());
        let ctx = HdCtx(ctx(HASH, Vec::new(), None), vtkf(&[2, 3]));
        KeydbSource::unit_keys_from(&db, &ctx)
            .iter()
            .map(|u| u.idx)
            .collect::<Vec<_>>()
    };
    assert_eq!(got(vec![(2, [0xA; 16]), (3, [0xB; 16])]), [0, 1]);
    // A row numbering a slot the disc does not fill is not numbered by slot.
    assert_eq!(got(vec![(1, [0xA; 16]), (2, [0xB; 16])]), [0, 1]);
}

// A stored VUK that is wrong must not hide the stored Media Key and VID beside it.
#[test]
fn a_stored_vuk_is_backed_by_the_stored_media_key() {
    let (mk, vid) = ([0x77u8; 16], [0x42u8; 16]);
    let wrong = [0x11u8; 16];
    let enc = vec![[0x31u8; 16]];
    let mut e = blank_entry(HASH);
    e.vuk = Some(wrong);
    e.media_key = Some(mk);
    e.vid = Some(vid);
    let db = db_with(e, Vec::new());
    let got: Vec<[u8; 16]> = KeydbSource::unit_keys_from(&db, &ctx(HASH, enc.clone(), None))
        .iter()
        .map(|u| u.key)
        .collect();
    let want = [
        crate::uks_from_vuk(&wrong, &enc)[0].key,
        crate::uks_from_vuk(&derive_vuk(&mk, &vid), &enc)[0].key,
    ];
    assert_eq!(got, want);
}

// The scan's host-certificate read stops like a lookup does, and the read goes on.
#[cfg(unix)]
#[test]
fn a_stop_ends_the_wait_for_host_certs_from_a_stream() {
    let path = scratch("fifo-cert-stop").join("keydb.cfg");
    make_fifo(&path);
    let src = KeydbSource::new(&path);
    let stopped = {
        let src = src.clone();
        bounded(move || {
            let halt = libfreemkv::Halt::new();
            let stop = halt.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(50));
                stop.cancel();
            });
            KeySource::host_certs_with_halt(&src, None, Some(&halt))
        })
    };
    assert!(matches!(stopped, Err(Error::Halted)));

    let body = format!(
        "| HC | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}\n",
        "00".repeat(20),
        "00".repeat(92)
    );
    feed(&path, body.as_bytes());
    let (certs, parses) = bounded(move || {
        let halt = libfreemkv::Halt::new();
        (
            KeySource::host_certs_with_halt(&src, None, Some(&halt)),
            src.parse_count(),
        )
    });
    assert_eq!(certs.expect("not stopped").len(), 1);
    assert_eq!(parses, 1);
}

// An unusable keydb is no certificate, as without a token; only a Stop is an error.
#[test]
fn an_unusable_keydb_gives_no_host_cert_and_no_error() {
    let path = scratch("cert-unusable").join("keydb.cfg");
    std::fs::write(&path, [0xffu8, 0xfe]).unwrap();
    let halt = libfreemkv::Halt::new();
    let certs = KeySource::host_certs_with_halt(&KeydbSource::new(&path), None, Some(&halt));
    assert!(certs.expect("not a Stop").is_empty());
}

// A keydb on a network share that does not answer: a Stop ends the lookup and the host
// certificate read at once, not when the share comes back.
#[cfg(unix)]
#[test]
fn a_stop_ends_the_wait_for_a_file_on_a_dead_share() {
    let src = KeydbSource::new(settled_keydb("dead-share", 0x01));
    let back = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let share = back.clone();
    *src.inner.before_file.lock().unwrap() = Some(Arc::new(move || {
        let t = std::time::Instant::now();
        while !share.load(Ordering::SeqCst) && t.elapsed().as_secs() < 6 {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }));
    let stopped = |ask: &dyn Fn(&libfreemkv::Halt) -> Option<Error>| {
        let halt = libfreemkv::Halt::new();
        let stop = halt.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            stop.cancel();
        });
        let t = std::time::Instant::now();
        let e = ask(&halt);
        assert!(matches!(e, Some(Error::Halted)), "{e:?}");
        assert!(t.elapsed().as_secs() < 3, "{:?}", t.elapsed());
    };
    stopped(&|halt| {
        src.get_unit_keys(&HaltCtx(ctx(HASH, Vec::new(), None), halt.clone()))
            .err()
    });
    stopped(&|halt| src.host_certs_with_halt(None, Some(halt)).err());

    // The share is back: the next lookup, under a live Stop token, answers.
    back.store(true, Ordering::SeqCst);
    let live = HaltCtx(ctx(HASH, Vec::new(), None), libfreemkv::Halt::new());
    assert_eq!(
        src.get_unit_keys(&live).expect("the keydb is readable"),
        [UnitKey::new(0, [0x01; 16])]
    );
}
