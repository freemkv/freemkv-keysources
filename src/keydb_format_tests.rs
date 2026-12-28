use super::*;

// `load` must enforce `MAX_KEYDB_BYTES` through a bounded read, not a stat
// (a prior metadata-based cap was skippable via a FIFO/char device
// reporting len 0). Asserts both edges of the boundary.
#[test]
fn load_enforces_the_size_cap_at_both_edges() {
    let dir = std::env::temp_dir()
        .join("fmkv-keydb-cap")
        .join(format!("{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // Exactly at the cap is accepted. Use a comment line so `parse` is happy
    // and the content is valid UTF-8 of a known length.
    let at = dir.join("at_cap.cfg");
    let body = vec![b'#'; MAX_KEYDB_BYTES as usize];
    std::fs::write(&at, &body).unwrap();
    assert!(
        KeyDb::load(&at).is_ok(),
        "a file exactly at MAX_KEYDB_BYTES must load"
    );

    // One byte over is rejected as InvalidData, not truncated and not OOM.
    let over = dir.join("over_cap.cfg");
    let mut body = vec![b'#'; MAX_KEYDB_BYTES as usize];
    body.push(b'#');
    std::fs::write(&over, &body).unwrap();
    let err = KeyDb::load(&over).expect_err("over-cap file must be rejected");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    std::fs::remove_dir_all(&dir).ok();
}

// `to_keydb_cfg` is the exact inverse of `parse`: parse a known line set,
// serialize, re-parse, and every field survives (keys, host cert, and the
// MKBv/UHD comment metadata).
#[test]
fn to_keydb_cfg_round_trips_through_parse() {
    let h = |b: u8, n: usize| format!("{b:02x}").repeat(n);
    let cert = h(0x99, 92); // AACS 1.0 host cert is 92 bytes
    let src = format!(
        "| HC | HOST_PRIV_KEY 0x{priv20} | HOST_CERT 0x{cert} ; Revoked in MKBv72\n\
             | DK | DEVICE_KEY 0x{k16} | DEVICE_NODE 0x0a00 | KEY_UV 0x00000e23 | KEY_U_MASK_SHIFT 0x0b\n\
             | PK | 0x{pk16}\n\
             0x{hash20} = TestDisc | M | 0x{mk16} | I | 0x{id16} | V | 0x{vuk16} | U | 1-0x{u1} 2-0x{u2} ; MKBv76 VolumeSize: 81309007872 (UHD)\n",
        hash20 = h(0xab, 20),
        priv20 = h(0x88, 20),
        cert = cert,
        k16 = h(0x66, 16),
        pk16 = h(0x77, 16),
        mk16 = h(0x11, 16),
        id16 = h(0x22, 16),
        vuk16 = h(0x33, 16),
        u1 = h(0x44, 16),
        u2 = h(0x55, 16),
    );
    let a = KeyDb::parse(&src);
    let b = KeyDb::parse(&a.to_keydb_cfg());

    // Per-disc entry: every field round-trips.
    assert_eq!(a.disc_entries.len(), 1);
    assert_eq!(b.disc_entries.len(), 1);
    let ea = a.disc_entries.values().next().unwrap();
    let eb = b.disc_entries.values().next().unwrap();
    assert_eq!(ea.disc_hash, eb.disc_hash);
    assert_eq!(ea.title, eb.title, "title");
    assert_eq!(ea.media_key, eb.media_key, "M");
    assert_eq!(ea.vid, eb.vid, "I/vid");
    assert_eq!(ea.vuk, eb.vuk, "V");
    assert_eq!(ea.unit_keys, eb.unit_keys, "U");
    assert_eq!(ea.mkb_version, eb.mkb_version, "MKBv");
    assert_eq!(ea.is_uhd, eb.is_uhd, "UHD");
    // Concrete values (not just self-consistency).
    assert_eq!(ea.vid, Some([0x22u8; 16]));
    assert_eq!(ea.vuk, Some([0x33u8; 16]));
    assert_eq!(ea.unit_keys, vec![(1, [0x44u8; 16]), (2, [0x55u8; 16])]);
    assert_eq!(ea.mkb_version, Some(76));
    assert!(ea.is_uhd);

    // Device key, processing key, host cert all survive byte-for-byte.
    assert_eq!(a.device_keys.len(), b.device_keys.len());
    assert_eq!(a.device_keys[0].key, b.device_keys[0].key);
    assert_eq!(a.device_keys[0].node, b.device_keys[0].node);
    assert_eq!(a.device_keys[0].uv, b.device_keys[0].uv);
    assert_eq!(a.device_keys[0].u_mask_shift, b.device_keys[0].u_mask_shift);
    assert_eq!(a.processing_keys, b.processing_keys);
    assert_eq!(a.host_certs.len(), 1);
    assert_eq!(b.host_certs.len(), 1);
    assert_eq!(
        a.host_certs[0].cert.private_key,
        b.host_certs[0].cert.private_key
    );
    assert_eq!(
        a.host_certs[0].cert.certificate,
        b.host_certs[0].cert.certificate
    );
    assert_eq!(
        a.host_certs[0].revoked_at_mkb,
        b.host_certs[0].revoked_at_mkb
    );
    assert_eq!(b.host_certs[0].revoked_at_mkb, Some(72));
}

// REAL-DATA IDEMPOTENCE: parse → serialize (S1) → parse → serialize (S2); S1 must equal S2
// byte-for-byte. REQUIRES a real keydb (KEYDB_PATH env); `#[ignore]` by default.
#[test]
#[ignore = "needs a real keydb.cfg: KEYDB_PATH=<path> cargo test -- --ignored"]
fn to_keydb_cfg_is_idempotent_on_real_keydb() {
    let path = real_keydb_path();
    let db1 = KeyDb::load(&path).unwrap();
    let s1 = db1.to_keydb_cfg();
    let db2 = KeyDb::parse(&s1);
    let s2 = db2.to_keydb_cfg();
    assert_eq!(s1.len(), s2.len(), "serialized byte length drifted");
    assert!(s1 == s2, "to_keydb_cfg is NOT idempotent (S1 != S2)");
    // No rows lost crossing the round trip.
    assert_eq!(
        db1.disc_entries.len(),
        db2.disc_entries.len(),
        "disc-entry count drift"
    );
    assert_eq!(db1.device_keys.len(), db2.device_keys.len(), "DK drift");
    assert_eq!(
        db1.processing_keys.len(),
        db2.processing_keys.len(),
        "PK drift"
    );
    assert_eq!(db1.host_certs.len(), db2.host_certs.len(), "HC drift");
}

// REAL-SCALE parser health: a genuine published keydb must parse with ZERO
// rejected rows — the assertion the rejection counter exists to make
// possible. `#[ignore]` by default; run with KEYDB_PATH set.
#[test]
#[ignore = "needs a real keydb.cfg: KEYDB_PATH=<path> cargo test -- --ignored"]
fn a_real_keydb_parses_with_no_rejected_rows() {
    let path = real_keydb_path();
    let text = std::fs::read_to_string(&path).expect("keydb must be readable");
    let (db, stats) = KeyDb::parse_counted(&text);
    assert!(
        db.disc_entries.len() > 170_000,
        "expected a full-size keydb, got {} entries",
        db.disc_entries.len()
    );
    assert_eq!(
        stats.rejected(),
        0,
        "a healthy keydb must not lose rows to the parser: {stats:?}"
    );
    assert_eq!(
        stats.disc_duplicate, 0,
        "duplicate disc hashes make one row's keys unreachable: {stats:?}"
    );
}

/// Get KEYDB path from KEYDB_PATH environment variable. Returns None if not set or not found.
fn keydb_path() -> Option<std::path::PathBuf> {
    let path = std::path::PathBuf::from(std::env::var("KEYDB_PATH").ok()?);
    if path.exists() { Some(path) } else { None }
}

// The real keydb for the `#[ignore]`d real-scale tests, or a LOUD failure.
fn real_keydb_path() -> std::path::PathBuf {
    keydb_path().expect(
        "KEYDB_PATH must point at a real keydb.cfg; run: \
             KEYDB_PATH=/path/to/keydb.cfg cargo test --release -- --ignored",
    )
}

#[test]
fn test_parse_disc_entry() {
    // Synthetic placeholders, DISTINCT per field so a field mix-up (M read
    // as V, I as U, …) is caught — no real key material in code.
    let z40 = "00".repeat(20);
    let mk = "11".repeat(16);
    let id = "22".repeat(16);
    let vuk = "33".repeat(16);
    let uk = "44".repeat(16);
    let line = format!(
        "0x{z40} = SAMPLE_FILM (Sample Film) | D | 2024-01-01 | M | 0x{mk} | I | 0x{id} | V | 0x{vuk} | U | 1-0x{uk} ; MKBv77"
    );
    let entry = KeyDb::parse_disc_entry(&line).unwrap();
    assert_eq!(entry.title, "SAMPLE_FILM (Sample Film)"); // faithful, verbatim
    assert_eq!(entry.media_key, Some([0x11u8; 16]), "M field");
    assert_eq!(entry.vid, Some([0x22u8; 16]), "I field");
    assert_eq!(entry.vuk, Some([0x33u8; 16]), "V field");
    assert_eq!(entry.unit_keys, vec![(1u32, [0x44u8; 16])], "U field");
    assert_eq!(entry.mkb_version, Some(77));
}

#[test]
fn disc_entry_strips_a_comment_glued_to_a_trailing_v_field() {
    // A row whose LAST field is V (no U after it) with the `; MKBv…`
    // comment glued onto the hex value; before M/I/V stripped it too,
    // parse_hex16 silently dropped the VUK.
    let z40 = "00".repeat(20);
    let z32 = "00".repeat(16);
    let line =
        format!("0x{z40} = SAMPLE (Sample) | M | 0x{z32} | I | 0x{z32} | V | 0x{z32} ; MKBv64");
    let entry = KeyDb::parse_disc_entry(&line).unwrap();
    assert!(entry.media_key.is_some(), "M key must survive");
    assert!(
        entry.vuk.is_some(),
        "a VUK with a trailing ; comment must not be dropped"
    );
}

// NOTE: key fields below use obvious repeated-byte / zero placeholders.
// NEVER put real — or real-looking — key material in code; these tests
// exercise the parser's field-splitting only.

#[test]
fn test_parse_device_key() {
    let line = "| DK | DEVICE_KEY 0x00000000000000000000000000000000 | DEVICE_NODE 0x0800 | KEY_UV 0x00000400 | KEY_U_MASK_SHIFT 0x17 ; MKBv01-MKBv48";
    let dk = KeyDb::parse_device_key(line).unwrap();
    assert_eq!(dk.node, 0x0800);
    assert_eq!(dk.u_mask_shift, 0x17);
}

#[test]
fn test_orphan_dk_row_loads_into_processing_keys() {
    // `| DK |` row without position fields = an orphan DK; it lands in
    // `processing_keys` and the brute walker handles it.
    let cfg = r#"
| DK | DEVICE_KEY 0x01010101010101010101010101010101 ; orphan, no position fields
| DK | DEVICE_KEY 0x02020202020202020202020202020202 | DEVICE_NODE 0x0800 | KEY_UV 0x00000400 | KEY_U_MASK_SHIFT 0x17 ; positioned MKBv01-MKBv48
| PK | 0x03030303030303030303030303030303 ; legacy PK row still works
"#;
    let db = KeyDb::parse(cfg);
    assert_eq!(
        db.device_keys.len(),
        1,
        "positioned DK row should land in device_keys"
    );
    // Orphan DK + legacy PK row both end up in processing_keys.
    assert_eq!(
        db.processing_keys.len(),
        2,
        "orphan DK row + legacy PK row both belong in processing_keys"
    );
    assert_eq!(db.processing_keys[0][..4], [0x01, 0x01, 0x01, 0x01]);
    assert_eq!(db.processing_keys[1][..4], [0x03, 0x03, 0x03, 0x03]);
}

#[test]
fn test_parse_orphan_dk_rejects_lines_with_position_fields() {
    // The parser must NOT pick up a positioned DK row as an orphan
    // (that would double-count). parse_orphan_dk explicitly checks.
    let positioned = "| DK | DEVICE_KEY 0x02020202020202020202020202020202 | DEVICE_NODE 0x0800 | KEY_UV 0x00000400 | KEY_U_MASK_SHIFT 0x17";
    assert!(
        KeyDb::parse_orphan_dk(positioned).is_none(),
        "positioned DK must not match orphan parser"
    );
    let orphan = "| DK | DEVICE_KEY 0x01010101010101010101010101010101";
    let key = KeyDb::parse_orphan_dk(orphan).expect("orphan should parse");
    assert_eq!(key[..4], [0x01, 0x01, 0x01, 0x01]);
}

#[test]
fn test_parse_host_cert() {
    // 20-byte priv + 92-byte cert, all zeros — placeholders, not a key.
    let line = format!(
        "| HC | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{} ; Revoked",
        "00".repeat(20),
        "00".repeat(92)
    );
    let hc = KeyDb::parse_host_cert(&line).unwrap();
    assert_eq!(hc.cert.private_key, [0u8; 20]);
    assert_eq!(hc.cert.certificate.len(), 92);
}

#[test]
fn test_parse_hex_rejects_non_ascii_without_panic() {
    // A 4-byte UTF-8 scalar has byte-len 4 (passes the even check); the
    // old &str-slice path panicked on the mid-codepoint boundary. The
    // byte-wise parser must instead return None.
    assert!(parse_hex("😀").is_none());
    // Mixed: leading hex then a 2-byte UTF-8 scalar (byte-len even).
    assert!(parse_hex("ABé").is_none());
    // Sanity: well-formed hex still parses.
    assert_eq!(parse_hex("0x00FF"), Some(vec![0x00, 0xFF]));
    // Odd byte length still rejected.
    assert!(parse_hex("ABC").is_none());
}

#[test]
fn test_hc2_before_hc_is_not_dropped() {
    // An HC2 row appearing before any HC row must still land its AACS 2.0
    // credentials on a HostCert rather than being silently discarded.
    let cfg = format!(
        "| HC2 | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}\n",
        "00".repeat(32),
        "00".repeat(132)
    );
    let db = KeyDb::parse(&cfg);
    assert_eq!(
        db.host_certs.len(),
        1,
        "HC2-only row must create a HostCert"
    );
    assert!(db.host_certs[0].cert.private_key_v2.is_some());
    assert!(db.host_certs[0].cert.certificate_v2.is_some());
    assert!(
        db.host_certs[0].cert.certificate.is_empty(),
        "v1 cert stays empty for an HC2-only carrier"
    );
}

#[test]
fn test_hc2_after_hc_augments_existing() {
    let cfg = format!(
        "| HC | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}\n| HC2 | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}\n",
        "00".repeat(20),
        "00".repeat(92),
        "00".repeat(32),
        "00".repeat(132)
    );
    let db = KeyDb::parse(&cfg);
    assert_eq!(db.host_certs.len(), 1, "HC2 augments the preceding HC");
    assert_eq!(db.host_certs[0].cert.certificate.len(), 92);
    assert!(db.host_certs[0].cert.certificate_v2.is_some());
}

#[test]
fn test_parse_host_cert_rejects_short_v1_cert() {
    // A too-short AACS 1.0 cert must be dropped at parse time.
    let line = format!(
        "| HC | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}",
        "00".repeat(20),
        "00".repeat(10)
    );
    assert!(KeyDb::parse_host_cert(&line).is_none());
}

/// REQUIRES a real keydb; `#[ignore]` by default. Run with:
/// `KEYDB_PATH=/path/to/keydb.cfg cargo test --release -- --ignored`.
#[test]
#[ignore = "needs a real keydb.cfg: KEYDB_PATH=<path> cargo test -- --ignored"]
fn test_parse_full_keydb() {
    let path = real_keydb_path();

    let db = KeyDb::load(&path).unwrap();

    assert_eq!(db.device_keys.len(), 4);
    assert_eq!(db.processing_keys.len(), 3);
    assert!(!db.host_certs.is_empty());
    assert!(db.disc_entries.len() > 170000);

    // Look up any disc entry carrying a full key set.
    let entry = db
        .disc_entries
        .values()
        .find(|e| e.vuk.is_some() && e.media_key.is_some() && !e.unit_keys.is_empty())
        .expect("no disc entry with a full key set");
    assert!(entry.media_key.is_some());
    assert!(entry.vuk.is_some());
    assert!(!entry.unit_keys.is_empty());

    eprintln!(
        "Parsed {} disc entries, {} DK, {} PK",
        db.disc_entries.len(),
        db.device_keys.len(),
        db.processing_keys.len()
    );
}

// `load_counted` must read the HANDLE it was given, never re-resolve the path (identity
// stamp + bytes must match).
#[cfg(unix)]
#[test]
fn load_counted_reads_the_handle_not_the_path() {
    let dir = std::env::temp_dir().join(format!(
        "fmk-keysources-load-seam-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("keydb.cfg");
    let other = dir.join("replacement.cfg");
    let row = |k: &str| format!("0xaabb = T | U | 1-0x{k}\n");
    std::fs::write(&path, row(&"01".repeat(16))).unwrap();
    std::fs::write(&other, row(&"02".repeat(16))).unwrap();

    let handle = std::fs::File::open(&path).unwrap();
    // The path now names a DIFFERENT inode; the handle still names the old
    // one, exactly as it would mid-race.
    std::fs::rename(&other, &path).unwrap();

    let (db, _) = KeyDb::load_counted(handle, &path).expect("the open handle is still valid");
    assert_eq!(
        db.disc_entries
            .values()
            .next()
            .expect("one entry")
            .unit_keys[0]
            .1,
        [0x01u8; 16],
        "the parse must come from the handle that was stamped, not from a re-opened path"
    );

    std::fs::remove_dir_all(&dir).ok();
}

// ── Debug redaction: key material must never reach a log or a panic ────

/// The only key bytes in these fixtures are the byte 0x5A repeated; the
/// assertion is that NO run of them survives into the formatted string, in
/// either the hex or the Rust-array rendering a derived `Debug` produces.
fn assert_no_key_bytes(what: &str, rendered: &str) {
    assert!(
        !rendered.contains("90"),
        "{what} Debug leaked a decimal key byte: {rendered}"
    );
    assert!(
        !rendered.contains("5a") && !rendered.contains("5A"),
        "{what} Debug leaked a hex key byte: {rendered}"
    );
    // A derived `Debug` over a byte array renders `[90, 90, ...]`; matched
    // as "`[` immediately followed by a digit" rather than "any `[`",
    // since callers legitimately render a `Vec` of redacting structs.
    let bytes = rendered.as_bytes();
    assert!(
        !rendered
            .match_indices('[')
            .any(|(i, _)| bytes.get(i + 1).is_some_and(u8::is_ascii_digit)),
        "{what} Debug rendered a raw byte array: {rendered}"
    );
}

// `{:?}` on a `DiscEntry` must not print the Media Key, VID, VUK or any
// Unit Key. Catches the mutation that restores `#[derive(Debug)]`.
#[test]
fn disc_entry_debug_is_redacted() {
    let e = DiscEntry {
        disc_hash: Arc::from("0xaabb"),
        title: "T".into(),
        media_key: Some([0x5A; 16]),
        vid: Some([0x5A; 16]),
        vuk: Some([0x5A; 16]),
        unit_keys: vec![(1, [0x5A; 16])],
        mkb_version: Some(76),
        volume_size: Some(1),
        is_uhd: true,
    };
    let rendered = format!("{e:?}");
    assert_no_key_bytes("DiscEntry", &rendered);
    // The non-secret identifying fields are still useful and still printed.
    assert!(rendered.contains("0xaabb"), "{rendered}");
    assert!(rendered.contains("unit_keys_len"), "{rendered}");
}

/// `{:?}` on a whole `KeyDb` must print COUNTS only. The derive dumped every
/// processing key plus all ~181k disc entries' key material — the single
/// worst leak in the crate, since a `KeyDb` is what a key source holds.
#[test]
fn keydb_debug_is_redacted() {
    let mut db = KeyDb::empty();
    db.processing_keys.push([0x5A; 16]);
    db.device_keys.push(DeviceKey {
        key: [0x5A; 16],
        node: 1,
        uv: 2,
        u_mask_shift: 3,
    });
    db.host_certs.push(KeydbHostCert {
        cert: HostCert {
            private_key: [0x5A; 20],
            certificate: vec![0x5A; 92],
            private_key_v2: None,
            certificate_v2: None,
        },
        revoked_at_mkb: None,
    });
    let e = DiscEntry {
        disc_hash: Arc::from("0xaabb"),
        title: "T".into(),
        media_key: Some([0x5A; 16]),
        vid: None,
        vuk: Some([0x5A; 16]),
        unit_keys: vec![(1, [0x5A; 16])],
        mkb_version: None,
        volume_size: None,
        is_uhd: false,
    };
    db.disc_entries.insert(e.disc_hash.clone(), e);

    let rendered = format!("{db:?}");
    assert_no_key_bytes("KeyDb", &rendered);
    assert!(
        rendered.contains("disc_entries_len"),
        "counts, not contents: {rendered}"
    );
    assert!(
        rendered.contains("processing_keys_len"),
        "counts, not contents: {rendered}"
    );
}

// The SIBLING type: `KeyDb`'s hand-written `Debug` protects the whole-db rendering only;
// `{:?}` on one `KeydbHostCert` element walks a different path carrying the AACS host
// PRIVATE key.
#[test]
fn host_cert_debug_is_redacted_including_the_sibling_wrapper() {
    let hc = KeydbHostCert {
        cert: HostCert {
            private_key: [0x5A; 20],
            certificate: vec![0x5A; 92],
            private_key_v2: Some([0x5A; 32]),
            certificate_v2: Some(vec![0x5A; 132]),
        },
        revoked_at_mkb: Some(76),
    };
    assert_no_key_bytes("KeydbHostCert", &format!("{hc:?}"));
    assert_no_key_bytes("Vec<KeydbHostCert>", &format!("{:?}", vec![hc.clone()]));
    assert_no_key_bytes("HostCert", &format!("{:?}", hc.cert));
    // Positive half: the private keys must be present-but-masked, not
    // omitted. A `Debug` that simply dropped the fields would satisfy the
    // negative assertions above while hiding that a key is held at all.
    assert_eq!(
        format!("{hc:?}").matches("<redacted>").count(),
        2,
        "both host private keys (1.0 and 2.0) must render as <redacted>: {hc:?}"
    );
    // The non-secret revocation field is what the wrapper exists for and is
    // still printed — redaction must not become "print nothing useful".
    assert!(
        format!("{hc:?}").contains("76"),
        "the revocation generation is not secret and must survive: {hc:?}"
    );
}

/// The `Vec<DeviceKey>` on the other public `KeyDb` field, for the same
/// reason: `device_keys` is reachable element-wise and each entry holds a
/// 16-byte device key. Also inherited from libfreemkv's redacting impl.
#[test]
fn device_key_debug_is_redacted() {
    let dk = DeviceKey {
        key: [0x5A; 16],
        node: 1,
        uv: 2,
        u_mask_shift: 3,
    };
    assert_no_key_bytes("DeviceKey", &format!("{dk:?}"));
    assert_no_key_bytes("Vec<DeviceKey>", &format!("{:?}", vec![dk]));
}

// ── Parser rejection accounting ── every malformed row must be COUNTED,
// per reason. Catches restoring a bare `if let Some(x) = .. { }` with no
// `else`, which let a byte-shifted download resolve nothing with zero log.
#[test]
fn parse_counts_every_rejected_row_by_reason() {
    let good_pk = format!("| PK | 0x{}", "ab".repeat(16));
    let cfg = format!(
        "{good_pk}\n\
             | DK | DEVICE_KEY 0xZZ | DEVICE_NODE 0x0800 | KEY_UV 0x00000400 | KEY_U_MASK_SHIFT 0x17\n\
             | PK | 0xnothex\n\
             | HC | HOST_PRIV_KEY 0x00 | HOST_CERT 0x00\n\
             | HC2 | HOST_PRIV_KEY 0x00 | HOST_CERT 0x00\n\
             0xdeadbeef and no equals sign here\n"
    );
    let (db, stats) = KeyDb::parse_counted(&cfg);
    assert_eq!(stats.dk_rejected, 1, "the bad DK row must be counted");
    assert_eq!(stats.pk_rejected, 1, "the bad PK row must be counted");
    assert_eq!(stats.hc_rejected, 1, "the short HC row must be counted");
    assert_eq!(stats.hc2_rejected, 1, "the short HC2 row must be counted");
    // A `0x…` row missing " = " is malformed (a hash the user sees but that
    // never resolves); it is COUNTED now, not silently ignored — exactly the
    // "hash in the file but nothing resolves" bug class.
    assert_eq!(
        stats.disc_rejected, 1,
        "a prefixed row missing \" = \" is counted"
    );
    assert_eq!(stats.rejected(), 5, "five rows rejected in total");
    // The one GOOD row still loaded — counting must not change parsing.
    assert_eq!(db.processing_keys, vec![[0xABu8; 16]]);
}

/// A duplicated disc hash silently last-wins through `HashMap::insert`:
/// one of the two rows' keys becomes unreachable. Not necessarily
/// corruption, but never something to discover silently.
#[test]
fn parse_counts_duplicate_disc_hashes() {
    let k1 = "01".repeat(16);
    let k2 = "02".repeat(16);
    let cfg = format!("0xAAAA = T | U | 1-0x{k1}\n0xaaaa = T | U | 1-0x{k2}\n");
    let (db, stats) = KeyDb::parse_counted(&cfg);
    assert_eq!(db.disc_entries.len(), 1, "same hash ⇒ one entry survives");
    assert_eq!(
        stats.disc_duplicate, 1,
        "the overwritten row must be counted, not vanish"
    );
    // Last wins — pinned so the counter documents the ACTUAL behaviour.
    assert_eq!(db.get_uk("0xaaaa"), vec![(1, [0x02u8; 16])]);
}

/// A keydb is a database: EVERY disc row must load, with no count-based cap
/// silently dropping entries. Regression guard for the removed
/// `MAX_DISC_ENTRIES` cap — a disc verifiably in the file must resolve.
#[test]
fn parse_keeps_every_disc_row_no_entry_cap() {
    let k = "01".repeat(16);
    let n = 600_000; // comfortably past the old 500k cap
    let mut cfg = String::with_capacity(n * 16);
    for i in 0..n {
        cfg.push_str(&format!("0x{i:x} = T | U | 1-0x{k}\n"));
    }
    let (db, stats) = KeyDb::parse_counted(&cfg);
    assert_eq!(db.disc_entries.len(), n, "every disc row must be kept");
    assert_eq!(stats.rejected(), 0, "no row dropped");
}

// ── whole-flow robustness: every way a row a user can SEE in the file could
//    silently fail to load. Each is a regression guard for a real gap. ──

/// A minimal, well-formed disc row for `hash` (lowercase hex, no 0x).
fn disc_line(hash: &str) -> String {
    let uk = "01".repeat(16);
    let vuk = "02".repeat(16);
    format!("0x{hash} = TITLE | V | 0x{vuk} | U | 1-0x{uk}")
}

/// A UTF-8 BOM on the first line must not eat the first disc row.
#[test]
fn parse_strips_leading_bom_first_row_survives() {
    let h = "aa".repeat(20);
    let cfg = format!("\u{feff}{}\n", disc_line(&h));
    let (db, stats) = KeyDb::parse_counted(&cfg);
    assert_eq!(db.disc_entries.len(), 1, "BOM must not drop the first row");
    assert!(db.find_disc(&format!("0x{h}")).is_some());
    assert_eq!(stats.rejected(), 0);
}

/// CRLF (`\r\n`) line endings must load — `.lines()` + `trim()` handle the `\r`.
#[test]
fn parse_handles_crlf_line_endings() {
    let h = "bb".repeat(20);
    let cfg = format!("{}\r\n{}\r\n", disc_line(&h), disc_line(&"cc".repeat(20)));
    let (db, _) = KeyDb::parse_counted(&cfg);
    assert_eq!(db.disc_entries.len(), 2);
    assert!(db.find_disc(&format!("0x{h}")).is_some());
}

/// Leading whitespace on a disc row must not drop it (trim covers it).
#[test]
fn parse_tolerates_leading_whitespace() {
    let h = "dd".repeat(20);
    let cfg = format!("   \t{}\n", disc_line(&h));
    let (db, _) = KeyDb::parse_counted(&cfg);
    assert!(db.find_disc(&format!("0x{h}")).is_some());
}

/// An uppercase `0X` prefix AND uppercase hash must load and be findable by
/// any case / prefix form (the lookup normalizes).
#[test]
fn parse_and_lookup_are_case_and_prefix_insensitive() {
    let cfg = "0XABCDEF0123456789ABCDEF0123456789ABCDEF01 = T | V | 0x0202020202020202020202020202020202 | U | 1-0x0101010101010101010101010101010101\n"
            .replace("0202020202020202020202020202020202", &"02".repeat(16))
            .replace("0101010101010101010101010101010101", &"01".repeat(16));
    let (db, _) = KeyDb::parse_counted(&cfg);
    // uppercase-with-0x, lowercase-with-0x, and no-prefix all resolve.
    assert!(
        db.find_disc("0xABCDEF0123456789ABCDEF0123456789ABCDEF01")
            .is_some()
    );
    assert!(
        db.find_disc("0xabcdef0123456789abcdef0123456789abcdef01")
            .is_some()
    );
    assert!(
        db.find_disc("abcdef0123456789abcdef0123456789abcdef01")
            .is_some()
    );
}

/// A `0x…` row missing the `" = "` separator must be COUNTED as rejected,
/// never silently ignored — otherwise a visibly-present disc vanishes.
#[test]
fn parse_counts_a_prefixed_row_missing_the_separator() {
    let h = "ee".repeat(20);
    // no " = " (bare "=") — malformed for the grammar.
    let cfg = format!(
        "0x{h}=TITLE|V|0x{}|U|1-0x{}\n",
        "02".repeat(16),
        "01".repeat(16)
    );
    let (db, stats) = KeyDb::parse_counted(&cfg);
    assert!(
        db.find_disc(&format!("0x{h}")).is_none(),
        "malformed row not loaded"
    );
    assert_eq!(
        stats.disc_rejected, 1,
        "the drop MUST be counted, not silent"
    );
    assert!(
        stats.log() || stats.rejected() > 0,
        "a rejection is diagnosable"
    );
}

/// Duplicate hash: last row wins AND the collision is counted (a keydb with
/// the same hash twice means one row's keys become unreachable).
#[test]
fn parse_counts_duplicate_hash_last_wins() {
    let h = "ff".repeat(20);
    let cfg = format!("{}\n{}\n", disc_line(&h), disc_line(&h));
    let (db, stats) = KeyDb::parse_counted(&cfg);
    assert_eq!(db.disc_entries.len(), 1);
    assert_eq!(stats.disc_duplicate, 1, "the overwrite must be counted");
}

/// A row carrying ONLY terminal unit keys (no V field) still loads and is
/// findable — VUK-less discs must resolve from their stored unit keys.
#[test]
fn parse_keeps_unit_key_only_rows() {
    let h = "12".repeat(20);
    let cfg = format!("0x{h} = TITLE | U | 1-0x{}\n", "01".repeat(16));
    let (db, _) = KeyDb::parse_counted(&cfg);
    let e = db.find_disc(&format!("0x{h}")).expect("row loads");
    assert!(e.vuk.is_none());
    assert_eq!(e.unit_keys.len(), 1, "the stored unit key is kept");
}

/// A disc row rejected by the FIELD parser is counted separately from one
/// dropped by the cap.
#[test]
fn parse_counts_unparseable_disc_row() {
    // Nothing in today's grammar can be a disc row AND fail
    // `parse_disc_entry`, so assert the healthy case is zero, so a future
    // parser change that starts rejecting rows cannot do it silently.
    let k = "01".repeat(16);
    let (_, stats) = KeyDb::parse_counted(&format!("0xAAAA = T | U | 1-0x{k}\n"));
    assert_eq!(stats.rejected(), 0, "a healthy keydb rejects nothing");
    assert_eq!(stats.disc_duplicate, 0);
}

// ── `0X` disc rows / the save() lockstep ── an uppercase row was once
// dropped with no diagnostic. Catches the mutation that removes the `0X`
// arm of `dispatch_line`.
#[test]
fn disc_row_with_uppercase_0x_prefix_is_parsed() {
    let v = "33".repeat(16);
    let db = KeyDb::parse(&format!("0XABCDEF = T | V | 0x{v}\n"));
    assert_eq!(
        db.disc_entries.len(),
        1,
        "an uppercase 0X disc row must parse, like every other hex field"
    );
    // The hash is lowercased on the way in, so lookup is unaffected.
    assert_eq!(db.find_vuk("0xabcdef"), Some([0x33u8; 16]));
    assert!(is_parseable_entry_line("0XAA = T"));
    assert!(is_parseable_entry_line("0xaa = T"));
    // Still not a disc row without the " = " separator.
    assert!(!is_parseable_entry_line("0XAABBCC"));
}

// ── One allocation per disc hash, not two ── map key and entry's own
// `disc_hash` must be the SAME allocation (used to be a clone, ~13 MB of
// duplicate text across the real keydb's 181k entries).
#[test]
fn disc_hash_is_stored_once_not_twice() {
    let v = "33".repeat(16);
    let db = KeyDb::parse(&format!("0xABCDEF = T | V | 0x{v}\n"));
    let (key, entry) = db.disc_entries.iter().next().expect("one entry");
    assert!(
        Arc::ptr_eq(key, &entry.disc_hash),
        "the map key must BE the entry's disc_hash allocation, not a clone"
    );
}

// ══ Hardening additions ══ parse_hex / parse_hex16 / parse_hex20 ══

#[test]
fn parse_hex_strips_lower_and_upper_prefixes() {
    // Both lower- and upper-case prefixes are stripped (trim_start_matches
    // "0x" then "0X"). Without one of those strips a value would be off by
    // a nibble or fail length checks.
    assert_eq!(parse_hex("0xABCD"), Some(vec![0xAB, 0xCD]));
    assert_eq!(parse_hex("0XABCD"), Some(vec![0xAB, 0xCD]));
    assert_eq!(parse_hex("ABCD"), Some(vec![0xAB, 0xCD]));
}

#[test]
fn parse_hex_mixed_case_nibbles() {
    // to_digit(16) accepts both cases.
    assert_eq!(parse_hex("aB"), Some(vec![0xAB]));
    assert_eq!(parse_hex("Ff00"), Some(vec![0xFF, 0x00]));
}

#[test]
fn parse_hex_rejects_non_hex_digit() {
    // 'G' is not a hex digit → None (not silently 0).
    assert!(parse_hex("0xGG").is_none());
    assert!(parse_hex("12ZZ").is_none());
}

#[test]
fn parse_hex_empty_is_empty_vec() {
    // Empty (or bare "0x") → Some(empty): even byte-length 0 passes, and
    // there are no nibbles to reject. parse_hex16/20 then reject on length.
    assert_eq!(parse_hex(""), Some(vec![]));
    assert_eq!(parse_hex("0x"), Some(vec![]));
}

#[test]
fn parse_hex16_enforces_exactly_16_bytes() {
    assert!(parse_hex16(&format!("0x{}", "00".repeat(15))).is_none());
    assert!(parse_hex16(&format!("0x{}", "00".repeat(17))).is_none());
    assert_eq!(
        parse_hex16(&format!("0x{}", "00".repeat(16))),
        Some([0u8; 16])
    );
}

#[test]
fn parse_hex20_enforces_exactly_20_bytes() {
    assert!(parse_hex20(&format!("0x{}", "00".repeat(19))).is_none());
    assert_eq!(
        parse_hex20(&format!("0x{}", "11".repeat(20))),
        Some([0x11u8; 20])
    );
}

// ── Disc entry field parsing ───────────────────────────────────────────

#[test]
fn disc_entry_hash_is_lowercased() {
    // The disc_hash key is lowercased so HashMap lookups are
    // case-insensitive (find_disc lowercases its query too).
    let z32 = "00".repeat(16);
    let line = format!("0xABCDEF = T | M | 0x{z32}");
    let e = KeyDb::parse_disc_entry(&line).unwrap();
    assert_eq!(&*e.disc_hash, "0xabcdef");
}

#[test]
fn disc_entry_title_kept_verbatim_even_with_parens() {
    // Faithful copy: the title is kept VERBATIM, parens and all — NOT reduced
    // to the parenthesised substring (which truncated real multi-paren titles
    // and broke serialize→parse idempotence).
    let line = "0x00 = RAW_NAME (Display Name) | M | 0x".to_string() + &"00".repeat(16);
    let e = KeyDb::parse_disc_entry(&line).unwrap();
    assert_eq!(e.title, "RAW_NAME (Display Name)");
}

#[test]
fn disc_entry_title_without_parens_uses_whole() {
    let line = "0x00 = PlainTitle | M | 0x".to_string() + &"00".repeat(16);
    let e = KeyDb::parse_disc_entry(&line).unwrap();
    assert_eq!(e.title, "PlainTitle");
}

#[test]
fn disc_entry_malformed_parens_falls_back_to_whole_title() {
    // The title is kept verbatim regardless of paren placement — a malformed
    // ')' before '(' is not special-cased; the whole string is the title.
    let line = "0x00 = FILM) (X | M | 0x".to_string() + &"00".repeat(16);
    let e = KeyDb::parse_disc_entry(&line).unwrap();
    assert_eq!(e.title, "FILM) (X");
}

#[test]
fn disc_entry_parses_all_tagged_fields() {
    // M, I, V, U each populate their field. U accepts "n-0xKEY".
    let m = "11".repeat(16);
    let i = "22".repeat(16);
    let v = "33".repeat(16);
    let u = "44".repeat(16);
    let line = format!("0xAA = T | M | 0x{m} | I | 0x{i} | V | 0x{v} | U | 2-0x{u}");
    let e = KeyDb::parse_disc_entry(&line).unwrap();
    assert_eq!(e.media_key, Some([0x11u8; 16]));
    assert_eq!(e.vid, Some([0x22u8; 16]));
    assert_eq!(e.vuk, Some([0x33u8; 16]));
    assert_eq!(e.unit_keys, vec![(2, [0x44u8; 16])]);
}

#[test]
fn disc_entry_multiple_unit_keys_space_separated() {
    // The U field carries space-separated "n-0xKEY" pairs.
    let k1 = "01".repeat(16);
    let k2 = "02".repeat(16);
    let line = format!("0xAA = T | U | 1-0x{k1} 2-0x{k2}");
    let e = KeyDb::parse_disc_entry(&line).unwrap();
    assert_eq!(e.unit_keys, vec![(1, [0x01u8; 16]), (2, [0x02u8; 16])]);
}

#[test]
fn disc_entry_unit_key_strips_trailing_comment() {
    // "U | 1-0xKEY ; comment" — the ';' comment must be stripped before
    // splitting unit keys.
    let k = "05".repeat(16);
    let line = format!("0xAA = T | U | 1-0x{k} ; MKBv77 note");
    let e = KeyDb::parse_disc_entry(&line).unwrap();
    assert_eq!(e.unit_keys, vec![(1, [0x05u8; 16])]);
}

#[test]
fn disc_entry_skips_unparseable_unit_key_pair() {
    // A bad nibble in one unit key drops just that pair (parse_hex16 →
    // None), keeping the valid ones — no panic, no half-garbage key.
    let good = "07".repeat(16);
    let line = format!("0xAA = T | U | 1-0xZZ 2-0x{good}");
    let e = KeyDb::parse_disc_entry(&line).unwrap();
    assert_eq!(e.unit_keys, vec![(2, [0x07u8; 16])]);
}

#[test]
fn disc_entry_field_with_short_hex_is_none_not_panic() {
    // A 30-hex-char (15-byte) M value fails parse_hex16 → media_key None.
    let short = "00".repeat(15);
    let line = format!("0xAA = T | M | 0x{short}");
    let e = KeyDb::parse_disc_entry(&line).unwrap();
    assert!(e.media_key.is_none());
}

// ── find_disc / find_vuk: prefix-agnostic lookup ───────────────────────

#[test]
fn find_disc_matches_with_and_without_0x_and_case() {
    let v = "33".repeat(16);
    let line = format!("0xABCDEF = T | V | 0x{v}");
    let db = KeyDb::parse(&line);
    // Stored key is "0xabcdef". Query in several shapes.
    assert!(db.find_disc("0xABCDEF").is_some());
    assert!(db.find_disc("ABCDEF").is_some()); // no prefix
    assert!(db.find_disc("0xabcdef").is_some());
    assert!(db.find_disc("  0xAbCdEf  ").is_some()); // padded + mixed case
    assert_eq!(db.find_vuk("ABCDEF"), Some([0x33u8; 16]));
    assert!(db.find_disc("0xDEADBE").is_none());
}

// ── Comments / blank lines / unknown lines ─────────────────────────────

#[test]
fn parse_ignores_comments_and_blank_lines() {
    let cfg = "\n; a comment\n# another\n   \n";
    let db = KeyDb::parse(cfg);
    assert!(db.device_keys.is_empty());
    assert!(db.processing_keys.is_empty());
    assert!(db.disc_entries.is_empty());
    assert!(db.host_certs.is_empty());
}

#[test]
fn parse_empty_or_keyless_file_is_lenient_not_error() {
    // parse() never errors; a keyless file is an empty KeyDb (documented
    // contract — load() errors only on read failure, not empty content).
    let db = KeyDb::parse("; nothing here\n");
    assert_eq!(db.disc_entries.len(), 0);
}

#[test]
fn parse_device_key_requires_all_four_fields() {
    // Missing KEY_U_MASK_SHIFT → parse_device_key returns None; it has
    // DEVICE_NODE + KEY_UV so parse_orphan_dk also rejects it (has
    // position fields), so nothing is loaded.
    let line = "| DK | DEVICE_KEY 0x00000000000000000000000000000000 | DEVICE_NODE 0x0800 | KEY_UV 0x00000400";
    assert!(KeyDb::parse_device_key(line).is_none());
    let db = KeyDb::parse(line);
    assert!(db.device_keys.is_empty());
    assert!(db.processing_keys.is_empty());
}

#[test]
fn parse_device_key_accepts_uppercase_0x_prefix() {
    // Regression: a case-sensitive `trim_start_matches("0x")` left an
    // uppercase `0X` prefix unstripped, so `from_str_radix` failed and
    // the WHOLE device key was silently dropped.
    let line = "| DK | DEVICE_KEY 0x000102030405060708090A0B0C0D0E0F \
                    | DEVICE_NODE 0X0001 | KEY_UV 0X00000002 | KEY_U_MASK_SHIFT 0X03";
    let dk = KeyDb::parse_device_key(line).expect("uppercase 0X prefix must parse");
    assert_eq!(dk.node, 1);
    assert_eq!(dk.uv, 2);
    assert_eq!(dk.u_mask_shift, 3);
}

#[test]
fn parse_host_cert_v2_rejects_wrong_priv_len_and_short_cert() {
    // v2 priv must be exactly 32 bytes; cert must be >= 132.
    let bad_priv = format!(
        "| HC2 | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}",
        "00".repeat(31),
        "00".repeat(132)
    );
    assert!(KeyDb::parse_host_cert_v2(&bad_priv).is_none());
    let short_cert = format!(
        "| HC2 | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}",
        "00".repeat(32),
        "00".repeat(131)
    );
    assert!(KeyDb::parse_host_cert_v2(&short_cert).is_none());
}

#[test]
fn parse_processing_key_pk_row() {
    // "| PK | 0x..." → 16-byte processing key. A trailing comment is
    // stripped at ';'.
    let line = format!("| PK | 0x{} ; MKBv64", "AB".repeat(16));
    let pk = KeyDb::parse_processing_key(&line).unwrap();
    assert_eq!(pk, [0xABu8; 16]);
}

/// A `| PK |` row with fewer than 3 `|`-delimited parts (no key field at
/// all) has nothing to parse and must return `None`, not panic on an
/// out-of-range index.
#[test]
fn parse_processing_key_rejects_row_with_too_few_parts() {
    assert!(KeyDb::parse_processing_key("| PK |").is_none());
    assert!(KeyDb::parse_processing_key("just text, no pipes at all").is_none());
}

// ── Disc-entry comment metadata: MKBv / VolumeSize / UHD ────────────────

#[test]
fn disc_entry_comment_uhd_mkb_and_volume_size() {
    // Canonical UHD comment grammar.
    let z = "00".repeat(16);
    let line = format!(
        "0xAA = T | M | 0x{z} | U | 1-0x{z} ; MKBv76/BEE/FindVUK 1.74 - VolumeSize: 81309007872 (UHD)"
    );
    let e = KeyDb::parse_disc_entry(&line).unwrap();
    assert_eq!(e.mkb_version, Some(76));
    assert_eq!(e.volume_size, Some(81_309_007_872));
    assert!(e.is_uhd);
}

#[test]
fn disc_entry_comment_bd_is_not_uhd() {
    // "(BD)" comment ⇒ is_uhd false, VolumeSize still parsed.
    let z = "00".repeat(16);
    let line = format!("0xAA = T | M | 0x{z} ; MKBv68/FindVUK 1.24 - VolumeSize: 37672976384 (BD)");
    let e = KeyDb::parse_disc_entry(&line).unwrap();
    assert!(!e.is_uhd);
    assert_eq!(e.volume_size, Some(37_672_976_384));
    assert_eq!(e.mkb_version, Some(68));
}

#[test]
fn disc_entry_no_comment_all_metadata_none_and_fields_still_parse() {
    // Regression: with NO trailing comment the three new fields default to
    // None/false AND the U/M/I/V fields still parse correctly.
    let m = "11".repeat(16);
    let i = "22".repeat(16);
    let v = "33".repeat(16);
    let u = "44".repeat(16);
    let line = format!("0xAA = T | M | 0x{m} | I | 0x{i} | V | 0x{v} | U | 2-0x{u}");
    let e = KeyDb::parse_disc_entry(&line).unwrap();
    assert_eq!(e.mkb_version, None);
    assert_eq!(e.volume_size, None);
    assert!(!e.is_uhd);
    // Unchanged field parsing.
    assert_eq!(e.media_key, Some([0x11u8; 16]));
    assert_eq!(e.vid, Some([0x22u8; 16]));
    assert_eq!(e.vuk, Some([0x33u8; 16]));
    assert_eq!(e.unit_keys, vec![(2, [0x44u8; 16])]);
}

// ── Host-cert revocation: parse + host_certs(mkb) filter ────────────────

#[test]
#[allow(deprecated)]
fn host_cert_revoked_parses_and_filters_by_mkb() {
    let revoked_line = format!(
        "| HC | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{} ; Revoked in MKBv72",
        "00".repeat(20),
        "11".repeat(92),
    );
    let hc = KeyDb::parse_host_cert(&revoked_line).unwrap();
    assert_eq!(hc.revoked_at_mkb, Some(72));

    let db = KeyDb::parse(&revoked_line);
    assert_eq!(db.host_certs.len(), 1);
    // Revoked in MKBv72 ⇒ unusable at gen >= 72, usable below it.
    assert!(
        db.host_certs(Some(72)).is_empty(),
        "a cert revoked in MKBv72 must be excluded at gen 72"
    );
    assert_eq!(
        db.host_certs(Some(71)).len(),
        1,
        "still usable at gen 71 (below the revocation generation)"
    );
    assert_eq!(
        db.host_certs(None).len(),
        1,
        "unknown disc MKB ⇒ cannot filter ⇒ cert returned"
    );
}

#[test]
#[allow(deprecated)]
fn host_cert_without_revocation_included_for_all_mkb() {
    let line = format!(
        "| HC | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}",
        "00".repeat(20),
        "22".repeat(92),
    );
    let hc = KeyDb::parse_host_cert(&line).unwrap();
    assert_eq!(hc.revoked_at_mkb, None);

    let db = KeyDb::parse(&line);
    assert_eq!(db.host_certs(Some(99)).len(), 1);
    assert_eq!(db.host_certs(Some(1)).len(), 1);
    assert_eq!(db.host_certs(None).len(), 1);
}

#[test]
#[allow(deprecated)]
fn hc2_revocation_propagates_when_hc_has_none() {
    // The HC line carries no annotation; the revocation lives on the HC2
    // line. The combined cert must still be filtered by that generation
    // rather than being treated as never-revoked.
    let cfg = format!(
        "| HC | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}\n| HC2 | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{} ; Revoked in MKBv72\n",
        "00".repeat(20),
        "00".repeat(92),
        "00".repeat(32),
        "00".repeat(132),
    );
    let db = KeyDb::parse(&cfg);
    assert_eq!(db.host_certs.len(), 1, "HC2 augments the preceding HC");
    assert_eq!(db.host_certs[0].revoked_at_mkb, Some(72));
    assert!(
        db.host_certs(Some(72)).is_empty(),
        "combined cert revoked in MKBv72 must be excluded at gen 72"
    );
    assert_eq!(
        db.host_certs(Some(71)).len(),
        1,
        "still usable below gen 72"
    );
}

// ── Standalone accessors: get_vid / get_uk / get_uks ────────────────────

#[test]
fn get_vid_hit_and_miss() {
    let i = "22".repeat(16);
    let line = format!("0xABCDEF = T | I | 0x{i}");
    let db = KeyDb::parse(&line);
    // Hit — prefix-agnostic, same form find_disc accepts.
    assert_eq!(db.get_vid("ABCDEF"), Some([0x22u8; 16]));
    assert_eq!(db.get_vid("0xabcdef"), Some([0x22u8; 16]));
    // Miss.
    assert_eq!(db.get_vid("0xDEADBE"), None);
}

#[test]
fn get_uk_hit_and_miss() {
    let k1 = "01".repeat(16);
    let k2 = "02".repeat(16);
    let line = format!("0xABCDEF = T | U | 1-0x{k1} 2-0x{k2}");
    let db = KeyDb::parse(&line);
    assert_eq!(
        db.get_uk("ABCDEF"),
        vec![(1, [0x01u8; 16]), (2, [0x02u8; 16])]
    );
    // Miss ⇒ empty.
    assert!(db.get_uk("0xDEADBE").is_empty());
}

#[test]
fn get_uks_lists_only_entries_with_unit_keys() {
    let k = "03".repeat(16);
    let v = "33".repeat(16);
    let with_uk = format!("0xAAAA = T | U | 1-0x{k}");
    // An entry with only a VUK (no unit keys) must be excluded.
    let no_uk = format!("0xBBBB = T | V | 0x{v}");
    let db = KeyDb::parse(&format!("{with_uk}\n{no_uk}\n"));
    let uks = db.get_uks();
    assert_eq!(uks.len(), 1, "only the entry with unit keys is listed");
    assert_eq!(uks[0].0, "0xaaaa");
    assert_eq!(uks[0].1, vec![(1, [0x03u8; 16])]);
}

/// `parse_digits_after` must return `None`, not panic or misparse, when
/// the marker is present but no digit immediately follows it (Path 3 of
/// the MKBv/VolumeSize comment grammar: marker-with-no-value).
#[test]
fn parse_digits_after_marker_with_no_trailing_digits_is_none() {
    assert_eq!(parse_digits_after::<u32>("MKBv", "MKBv"), None);
    assert_eq!(parse_digits_after::<u32>("MKBv/BEE", "MKBv"), None);
    assert_eq!(parse_digits_after::<u32>("no marker here", "MKBv"), None);
}

/// `iter_disc_entries` yields every parsed disc, independent of hash
/// lookup — Path 3's full-scan use.
#[test]
fn iter_disc_entries_yields_every_disc() {
    let k = "01".repeat(16);
    let db = KeyDb::parse(&format!(
        "0xAAAA = A | U | 1-0x{k}\n0xBBBB = B | U | 1-0x{k}\n"
    ));
    let mut hashes: Vec<&str> = db.iter_disc_entries().map(|e| &*e.disc_hash).collect();
    hashes.sort();
    assert_eq!(hashes, vec!["0xaaaa", "0xbbbb"]);
}

// `to_keydb_cfg` emits the sibling `| HC2 |` line for AACS 2.0
// credentials, recovered by re-`parse`; also an empty title serializes
// as the literal `Unknown`.
#[test]
fn to_keydb_cfg_emits_hc2_and_unknown_for_empty_title() {
    let h = |b: u8, n: usize| format!("{b:02x}").repeat(n);
    let k = h(0x09, 16);
    let src = format!(
        "| HC | HOST_PRIV_KEY 0x{priv1} | HOST_CERT 0x{cert1}\n\
             | HC2 | HOST_PRIV_KEY 0x{priv2} | HOST_CERT 0x{cert2}\n\
             0xAAAA =  | U | 1-0x{k}\n",
        priv1 = h(0x01, 20),
        cert1 = h(0x02, 92),
        priv2 = h(0x03, 32),
        cert2 = h(0x04, 132),
    );
    let db = KeyDb::parse(&src);
    assert_eq!(db.host_certs.len(), 1);
    assert!(db.host_certs[0].cert.certificate_v2.is_some());
    // Empty title round-trips through "Unknown".
    let entry = db.disc_entries.values().next().unwrap();
    assert_eq!(entry.title, "");

    let out = db.to_keydb_cfg();
    assert!(
        out.contains("| HC2 | HOST_PRIV_KEY"),
        "HC2 must be emitted: {out}"
    );
    assert!(
        out.contains("Unknown"),
        "empty title must serialize as Unknown: {out}"
    );

    // And it round-trips: re-parsing sees the HC2 material again.
    let db2 = KeyDb::parse(&out);
    assert_eq!(db2.host_certs.len(), 1);
    assert!(db2.host_certs[0].cert.certificate_v2.is_some());
    assert_eq!(
        db2.host_certs[0].cert.private_key_v2,
        db.host_certs[0].cert.private_key_v2
    );
}

// `to_keydb_cfg`'s comment clause is written piecewise (MKBv, VolumeSize,
// UHD); exercise each optional sub-field independently, not just
// all-three-true.
#[test]
fn to_keydb_cfg_comment_fields_are_independent() {
    let k = "0a".repeat(16);

    // Only VolumeSize, no MKBv, not UHD.
    let a = KeyDb::parse(&format!("0xAAAA = A | U | 1-0x{k} ; VolumeSize: 12345\n"));
    let out_a = a.to_keydb_cfg();
    assert!(out_a.contains("VolumeSize: 12345"), "{out_a}");
    assert!(!out_a.contains("MKBv"), "{out_a}");
    assert!(!out_a.contains("(UHD)"), "{out_a}");
    let a2 = KeyDb::parse(&out_a);
    let ea2 = a2.disc_entries.values().next().unwrap();
    assert_eq!(ea2.volume_size, Some(12345));
    assert_eq!(ea2.mkb_version, None);
    assert!(!ea2.is_uhd);

    // Only the UHD flag, no MKBv, no VolumeSize.
    let b = KeyDb::parse(&format!("0xBBBB = B | U | 1-0x{k} ; (UHD)\n"));
    let out_b = b.to_keydb_cfg();
    assert!(out_b.contains("(UHD)"), "{out_b}");
    assert!(!out_b.contains("MKBv"), "{out_b}");
    assert!(!out_b.contains("VolumeSize"), "{out_b}");
    let b2 = KeyDb::parse(&out_b);
    let eb2 = b2.disc_entries.values().next().unwrap();
    assert!(eb2.is_uhd);
    assert_eq!(eb2.mkb_version, None);
    assert_eq!(eb2.volume_size, None);
}

// ── HC line: full parse into (priv[20], cert[92], revoked) ──────────────

/// A real-world-shaped `| HC |` line — a 20-byte private key, a 92-byte
/// cert that begins with the AACS host-cert header `02 01 00 5c ff ff 80 00
/// 02 10 …`, and a `; Revoked in MKBv72` note — must parse to exactly those
/// three: 20-byte key, 92-byte cert, and `revoked_at_mkb = Some(72)`.
#[test]
fn hc_line_parses_into_key_cert_and_revocation_generation() {
    // Cert = 4-byte header + 6-byte host id + filler to the 92-byte length.
    // Synthetic bytes only; no real key material.
    let mut cert = vec![0x02u8, 0x01, 0x00, 0x5c, 0xff, 0xff, 0x80, 0x00, 0x02, 0x10];
    cert.resize(92, 0xcc);
    let cert_hex: String = cert.iter().map(|b| format!("{b:02x}")).collect();
    let line = format!(
        "| HC | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{cert_hex} ; Revoked in MKBv72",
        "88".repeat(20),
    );
    let hc = KeyDb::parse_host_cert(&line).expect("a well-formed HC line must parse");
    assert_eq!(hc.cert.private_key, [0x88u8; 20], "20-byte private key");
    assert_eq!(hc.cert.certificate.len(), 92, "AACS 1.0 cert is 92 bytes");
    assert_eq!(
        &hc.cert.certificate[..4],
        &[0x02, 0x01, 0x00, 0x5c],
        "header preserved"
    );
    assert_eq!(
        hc.revoked_at_mkb,
        Some(72),
        "the ; Revoked in MKBvN note captures N"
    );
    // A 1.0 HC line carries no AACS 2.0 credentials.
    assert!(hc.cert.private_key_v2.is_none());
    assert!(hc.cert.certificate_v2.is_none());
}

/// A `| HC |` line with NO `; Revoked …` note is live: `revoked_at_mkb`
/// is `None`, so `host_certs` returns it at every generation.
#[test]
fn hc_line_without_note_is_live() {
    let line = format!(
        "| HC | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}",
        "00".repeat(20),
        "ab".repeat(92),
    );
    let hc = KeyDb::parse_host_cert(&line).unwrap();
    assert_eq!(hc.revoked_at_mkb, None, "no note ⇒ never revoked");
}

// ── host_certs(mkb): the exact per-generation revocation filter ─────────

/// The hardware-critical filter: several certs revoked at DIFFERENT
/// generations plus one live cert. Each cert carries a distinct marker byte
/// so the returned SET is identified exactly, not merely counted. A cert
/// revoked at generation R is usable iff the disc's generation is `< R`.
#[test]
#[allow(deprecated)]
fn host_certs_filters_several_certs_across_mkb_generations() {
    let hc = |marker: u8, note: &str| {
        format!(
            "| HC | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}{}\n",
            "00".repeat(20),
            format!("{marker:02x}").repeat(92),
            note
        )
    };
    let cfg = format!(
        "{}{}{}{}{}",
        hc(0x53, " ; Revoked in MKBv53"),
        hc(0x58, " ; Revoked in MKBv58"),
        hc(0x70, " ; Revoked in MKBv70"),
        hc(0x72, " ; Revoked in MKBv72"),
        hc(0x11, ""), // live: no revocation note
    );
    let db = KeyDb::parse(&cfg);
    assert_eq!(db.host_certs.len(), 5);

    // The first cert byte of each cert host_certs(mkb) hands back, sorted.
    let markers = |mkb: Option<u32>| {
        let mut m: Vec<u8> = db
            .host_certs(mkb)
            .iter()
            .map(|c| c.certificate[0])
            .collect();
        m.sort_unstable();
        m
    };

    // gen 77: every revocation has fired; only the live cert survives.
    assert_eq!(markers(Some(77)), vec![0x11]);
    // gen 50: below every revocation ⇒ all five are usable.
    assert_eq!(markers(Some(50)), vec![0x11, 0x53, 0x58, 0x70, 0x72]);
    // gen 58: revoked-at-53 and revoked-at-58 are out at the boundary
    // (disc_gen < revoked is false); 70, 72 and the live cert remain.
    assert_eq!(markers(Some(58)), vec![0x11, 0x70, 0x72]);
    // gen 70: 70 itself is out at its own generation; only 72 + live remain.
    assert_eq!(markers(Some(70)), vec![0x11, 0x72]);
    // unknown disc MKB ⇒ cannot filter ⇒ every cert is returned.
    assert_eq!(markers(None), vec![0x11, 0x53, 0x58, 0x70, 0x72]);
}

// ── Cert selection by the embedded 6-byte Host ID ──────────────────────

/// The AACS host ID lives INSIDE the 92-byte cert (offset 4, 6 bytes): a
/// cert beginning `02 01 00 5c ff ff 80 00 02 10 …` carries host id
/// `ff ff 80 00 02 10`. The parser keeps the cert bytes verbatim, so a
/// caller can select the cert for a specific host by that embedded id.
#[test]
fn host_cert_selected_by_embedded_6_byte_host_id() {
    let cert_hex = |host_id: [u8; 6]| {
        let mut bytes = vec![0x02u8, 0x01, 0x00, 0x5c]; // 4-byte header
        bytes.extend_from_slice(&host_id); // host id at offset 4
        bytes.resize(92, 0xcc); // pad to the 92-byte AACS 1.0 cert length
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let id_a = [0xff, 0xff, 0x80, 0x00, 0x02, 0x10];
    let id_b = [0xff, 0xff, 0x80, 0x00, 0x02, 0x11];
    let cfg = format!(
        "| HC | HOST_PRIV_KEY 0x{p} | HOST_CERT 0x{a}\n\
             | HC | HOST_PRIV_KEY 0x{p} | HOST_CERT 0x{b}\n",
        p = "00".repeat(20),
        a = cert_hex(id_a),
        b = cert_hex(id_b),
    );
    let db = KeyDb::parse(&cfg);
    assert_eq!(db.host_certs.len(), 2);

    let find = |want: [u8; 6]| {
        db.host_certs
            .iter()
            .find(|hc| hc.cert.certificate.get(4..10) == Some(&want[..]))
    };
    let hit = find(id_b).expect("the cert carrying host id …0211 must be found");
    assert_eq!(&hit.cert.certificate[4..10], &id_b);
    assert_eq!(hit.cert.certificate.len(), 92);
    // A host id no cert carries selects nothing — and the byte-range slice
    // must not panic when it does not match.
    assert!(find([0x00, 0x00, 0x00, 0x00, 0x00, 0x00]).is_none());
}

/// A 1.0-only keydb (only `| HC |` rows, no `| HC2 |`) must leave every
/// cert's AACS 2.0 fields empty — no phantom v2 credentials appear.
#[test]
fn keydb_with_only_hc_rows_yields_no_v2_certs() {
    let cfg = format!(
        "| HC | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}\n\
             | HC | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}\n",
        "00".repeat(20),
        "ab".repeat(92),
        "01".repeat(20),
        "cd".repeat(92),
    );
    let db = KeyDb::parse(&cfg);
    assert_eq!(db.host_certs.len(), 2);
    assert!(
        db.host_certs
            .iter()
            .all(|hc| hc.cert.private_key_v2.is_none()),
        "no HC2 rows ⇒ no v2 private keys"
    );
    assert!(
        db.host_certs
            .iter()
            .all(|hc| hc.cert.certificate_v2.is_none()),
        "no HC2 rows ⇒ no v2 certs"
    );
}

/// The HC2 (AACS 2.0, type 0x11) slot: a full HC + HC2 pair parses into the
/// 1.0 fields AND the v2 fields, with the v2 private key exactly 32 bytes
/// and the v2 cert 132 bytes. Complements the field-ordering HC2 tests by
/// asserting the concrete v2 byte lengths a valid slot must yield.
#[test]
fn hc2_slot_parses_into_v2_key_and_cert_with_correct_lengths() {
    let cfg = format!(
        "| HC | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}\n\
             | HC2 | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}\n",
        "00".repeat(20),
        "00".repeat(92),
        "5b".repeat(32),
        "6c".repeat(132),
    );
    let db = KeyDb::parse(&cfg);
    assert_eq!(db.host_certs.len(), 1, "HC2 augments the preceding HC");
    let c = &db.host_certs[0].cert;
    assert_eq!(c.certificate.len(), 92, "1.0 cert retained");
    assert_eq!(
        c.private_key_v2,
        Some([0x5bu8; 32]),
        "32-byte v2 private key"
    );
    assert_eq!(
        c.certificate_v2.as_ref().map(|v| v.len()),
        Some(132),
        "132-byte v2 cert"
    );
}

// KEYDB-parser integration tests relocated from libfreemkv; exercise the parser end-to-end
// against a real keydb.cfg.

/// REQUIRES a real keydb; `#[ignore]` by default. Run with:
/// `KEYDB_PATH=/path/to/keydb.cfg cargo test --release -- --ignored`.
#[test]
#[ignore = "needs a real keydb.cfg: KEYDB_PATH=<path> cargo test -- --ignored"]
fn test_vuk_derivation() {
    // Pick any UHD entry with a known MK, VID, and VUK from KEYDB.
    // VUK = AES-DEC(MK, VID) XOR VID
    let path = real_keydb_path();

    let db = KeyDb::load(&path).unwrap();

    // Find a disc with both MK, vid, and VUK so we can verify derivation
    let entry = db
        .disc_entries
        .values()
        .find(|e| e.media_key.is_some() && e.vid.is_some() && e.vuk.is_some())
        .expect("No disc with MK + VID + VUK");

    let mk = entry.media_key.unwrap();
    let vid = entry.vid.unwrap();
    let expected_vuk = entry.vuk.unwrap();

    let derived = libfreemkv::aacs::derive::derive_vuk(&mk, &vid);
    assert_eq!(
        derived, expected_vuk,
        "VUK derivation failed for disc: {} (hash {})",
        entry.title, entry.disc_hash
    );
    eprintln!("VUK derivation verified for: {}", entry.title);
}

/// REQUIRES a real keydb AND an encrypted unit dump; `#[ignore]` by default.
/// Run with: `KEYDB_PATH=<keydb.cfg> ENCRYPTED_UNIT_PATH=<unit.bin> \
/// cargo test --release -- --ignored`.
#[test]
#[ignore = "needs KEYDB_PATH + ENCRYPTED_UNIT_PATH: cargo test -- --ignored"]
fn test_decrypt_real_unit() {
    // Try decrypting a real encrypted aligned unit from a UHD sample.
    // This disc is AACS 2.0 (BEE) so unit key alone won't work — bus
    // decryption is needed first — but this verifies the pipeline.
    let unit_path = std::path::PathBuf::from(
        std::env::var("ENCRYPTED_UNIT_PATH")
            .expect("ENCRYPTED_UNIT_PATH must point at an encrypted aligned unit"),
    );
    assert!(
        unit_path.exists(),
        "ENCRYPTED_UNIT_PATH does not exist: {}",
        unit_path.display()
    );

    let original = std::fs::read(&unit_path).unwrap();
    assert_eq!(original.len(), libfreemkv::aacs::content::ALIGNED_UNIT_LEN);
    assert!(
        !libfreemkv::aacs::content::is_clean(&original, libfreemkv::disc::ContentFormat::BdTs),
        "Unit should be encrypted"
    );

    let kp = real_keydb_path();
    let db = KeyDb::load(&kp).unwrap();

    // Candidate entries: any UHD entry that carries unit keys.
    let candidate_entries: Vec<&DiscEntry> = db
        .disc_entries
        .values()
        .filter(|e| !e.unit_keys.is_empty())
        .collect();

    eprintln!("Found {} entries with unit keys", candidate_entries.len());
    // Without candidates nothing below runs and the test would "pass" having
    // exercised nothing — a parser regression that dropped every unit key
    // would look exactly like the expected AACS 2.0 outcome.
    assert!(
        !candidate_entries.is_empty(),
        "the fixture keydb must carry at least one entry with unit keys"
    );

    // Try each entry's unit keys: apply the key, then ask whether it opened
    // the unit (the segregated primitives — decrypt, then structural check).
    let mut attempts = 0usize;
    let mut any_key_changed_the_unit = false;
    for entry in &candidate_entries {
        for (_, key) in &entry.unit_keys {
            let mut unit = original.clone();
            libfreemkv::test_util::decrypt_unit(&mut unit, key);
            attempts += 1;
            any_key_changed_the_unit |= unit != original;
            if libfreemkv::aacs::content::is_clean(&unit, libfreemkv::disc::ContentFormat::BdTs) {
                eprintln!("SUCCESS: Decrypted with entry {}", entry.disc_hash);
                // Count TS sync bytes
                let ts = (0..32).filter(|&i| unit[4 + i * 192] == 0x47).count();
                eprintln!("  TS sync bytes: {}/32", ts);
                return;
            }
        }
    }

    // Reaching here is the EXPECTED outcome for this AACS 2.0 (BEE) sample.
    assert!(attempts > 0, "no unit key was tried at all");
    assert!(
        any_key_changed_the_unit,
        "decrypt_unit left the aligned unit byte-identical for all {attempts} keys — \
             the decrypt primitive is a no-op, not a failed key"
    );
    eprintln!(
        "No unit key worked over {attempts} attempts \
             (expected for AACS 2.0 BEE disc — needs read_data_key)"
    );
}

/// REQUIRES a real keydb; `#[ignore]` by default. Run with:
/// `KEYDB_PATH=/path/to/keydb.cfg cargo test --release -- --ignored`.
#[test]
#[ignore = "needs a real keydb.cfg: KEYDB_PATH=<path> cargo test -- --ignored"]
fn test_resolve_keys_vuk_path() {
    // Test the full resolve chain using VUK path
    let path = real_keydb_path();
    let db = KeyDb::load(&path).unwrap();

    // Find any BD entry with a VUK and unit keys. `expect`, not an early
    // `return`: a `return` here would ship green even if a parser
    // regression stopped populating `vid`/`vuk` entirely.
    let entry = db
        .disc_entries
        .values()
        .find(|e| e.vuk.is_some() && !e.unit_keys.is_empty() && e.vid.is_some())
        .expect("the fixture keydb must carry an entry with VUK + unit keys + VID");
    let vuk = entry.vuk.unwrap();
    let vid = entry.vid.unwrap();
    let hash_hex = format!("0x{}", libfreemkv::hex::strip_hex_prefix(&entry.disc_hash));

    // We need the actual Unit_Key_RO.inf from the disc to compute disc hash.
    // Since we don't have it, we can at least test that the KEYDB lookup
    // works with a known hash.
    let found = db.find_disc(&hash_hex);
    assert!(found.is_some());
    assert_eq!(found.unwrap().vuk, Some(vuk));

    // Verify VUK derivation if we have MK + VID
    if let Some(mk) = entry.media_key {
        let derived = libfreemkv::aacs::derive::derive_vuk(&mk, &vid);
        assert_eq!(derived, vuk, "VUK derivation mismatch");
        eprintln!("VUK derivation verified");
    }
}

/// Fuzz finding: a disc row whose hash field is not `0x` + hex (here
/// `0X =\t  `, which trims to `0x =`) used to load as its own entry. Written
/// back by `to_keydb_cfg` it re-parsed under a different hash, colliding with
/// another row and silently losing a disc entry. Such rows are rejected and
/// counted, never loaded.
#[test]
fn parse_rejects_a_disc_hash_that_is_not_hex() {
    let (db, stats) = KeyDb::parse_counted("0X =\t   =  =\n0x = T\n0xAB CD = T\n0xab = T\n");
    assert_eq!(db.disc_entries.len(), 1, "only the hex hash loads");
    assert!(db.find_disc("0xab").is_some());
    assert_eq!(stats.disc_rejected, 3, "non-hex hashes are counted");
    assert!(!is_parseable_entry_line("0X =\t   =  ="));
}

/// Every disc entry, with its own fields, must survive a `to_keydb_cfg` → `parse` round trip.
#[test]
fn to_keydb_cfg_round_trip_keeps_every_disc_entry() {
    let k = |b: u8| format!("0x{}", format!("{b:02x}").repeat(16));
    let input = format!(
        "0xaa = First | V | {}\n0XBB = Second | M | {} | I | {}\n0xcc = Third | U | 1-{} 2-{}\n",
        k(1),
        k(2),
        k(3),
        k(4),
        k(5)
    );
    let rows = |db: &KeyDb| {
        let mut rows: Vec<_> = db
            .disc_entries
            .values()
            .map(|e| {
                let hash = e.disc_hash.to_string();
                let units = e.unit_keys.clone();
                (hash, e.title.clone(), e.media_key, e.vid, e.vuk, units)
            })
            .collect();
        rows.sort();
        rows
    };
    let db = KeyDb::parse(&input);
    assert_eq!(db.disc_entries.len(), 3);
    assert_eq!(db.get_uk("0xcc"), [(1, [4; 16]), (2, [5; 16])]);
    assert_eq!(rows(&KeyDb::parse(&db.to_keydb_cfg())), rows(&db));
}

#[test]
fn max_keydb_bytes_is_128_mib() {
    assert_eq!(MAX_KEYDB_BYTES, 134_217_728);
}

#[test]
fn is_parseable_entry_line_accepts_both_dk_shapes() {
    let k = "0x01010101010101010101010101010101";
    let positioned = format!(
        "| DK | DEVICE_KEY {k} | DEVICE_NODE 0x0800 | KEY_UV 0x00000400 | KEY_U_MASK_SHIFT 0x17"
    );
    let orphan = format!("| DK | DEVICE_KEY {k}");
    assert!(is_parseable_entry_line(&positioned));
    assert!(is_parseable_entry_line(&orphan));
    assert!(!is_parseable_entry_line("| DK | DEVICE_KEY 0xZZ"));
}

#[test]
fn parse_orphan_dk_rejects_each_position_field_alone() {
    let k = "0x01010101010101010101010101010101";
    for field in [
        "DEVICE_NODE 0x0800",
        "KEY_UV 0x00000400",
        "KEY_U_MASK_SHIFT 0x17",
    ] {
        let line = format!("| DK | DEVICE_KEY {k} | {field}");
        assert!(KeyDb::parse_orphan_dk(&line).is_none(), "{field}");
    }
}

#[test]
fn disc_entry_trailing_tag_without_value_is_ignored() {
    for tag in ["M", "I", "V", "U"] {
        let line = format!("0xab = T | {tag}");
        let e = KeyDb::parse_disc_entry(&line).expect("entry parses");
        assert!(e.media_key.is_none() && e.vid.is_none() && e.vuk.is_none());
        assert!(e.unit_keys.is_empty());
    }
}

#[test]
fn disc_entry_value_is_not_rescanned_as_a_tag() {
    let k = "0x0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";
    for first in ["M", "I", "V", "U"] {
        let line = format!("0xab = T | {first} | V | {k}");
        let e = KeyDb::parse_disc_entry(&line).expect("entry parses");
        assert!(e.vuk.is_none(), "value of {first} must be skipped");
    }
    let line = format!("0xab = T | V | I | {k}");
    let e = KeyDb::parse_disc_entry(&line).unwrap();
    assert!(e.vid.is_none());
    let line = format!("0xab = T | I | M | {k}");
    let e = KeyDb::parse_disc_entry(&line).unwrap();
    assert!(e.media_key.is_none());
}

// ── What an exported keydb keeps ───────────────────────────────────────

fn only_entry(db: &KeyDb) -> &DiscEntry {
    db.disc_entries.values().next().expect("one disc row")
}

#[test]
fn metadata_survives_export_without_unit_keys() {
    let v = "33".repeat(16);
    for row in [
        format!("0xaa = T | V | 0x{v} ; MKBv76 VolumeSize: 81309007872 (UHD)\n"),
        "0xaa = T ; MKBv76 VolumeSize: 81309007872 (UHD)\n".to_string(),
    ] {
        let a = KeyDb::parse(&row);
        let b = KeyDb::parse(&a.to_keydb_cfg());
        let (a, b) = (only_entry(&a), only_entry(&b));
        assert_eq!(b.mkb_version, Some(76), "{row}");
        assert_eq!(b.volume_size, Some(81_309_007_872), "{row}");
        assert!(b.is_uhd, "{row}");
        assert_eq!((a.vuk, &a.title), (b.vuk, &b.title), "{row}");
    }
}

#[test]
fn a_title_holding_a_semicolon_is_kept_when_key_fields_follow() {
    let v = "33".repeat(16);
    let db = KeyDb::parse(&format!("0xaa = Steins;Gate | V | 0x{v} ; MKBv20\n"));
    let e = only_entry(&db);
    assert_eq!(e.title, "Steins;Gate");
    assert_eq!(e.mkb_version, Some(20));
    let again = KeyDb::parse(&db.to_keydb_cfg());
    assert_eq!(only_entry(&again).title, "Steins;Gate");
}

fn hc_row(tag: &str, priv_byte: u8, note: &str) -> String {
    let (priv_len, cert_len) = if tag == "HC2" { (32, 132) } else { (20, 92) };
    format!(
        "| {tag} | HOST_PRIV_KEY 0x{} | HOST_CERT 0x{}{note}\n",
        format!("{priv_byte:02x}").repeat(priv_len),
        "00".repeat(cert_len),
    )
}

// (v1 key byte or 0, v2 key byte or 0, revocation) of every cert, sorted.
fn certs(db: &KeyDb) -> Vec<(u8, u8, Option<u32>)> {
    let mut all: Vec<_> = db
        .host_certs
        .iter()
        .map(|h| {
            let v2 = h.cert.private_key_v2.map_or(0, |k| k[0]);
            (h.cert.private_key[0], v2, h.revoked_at_mkb)
        })
        .collect();
    all.sort_unstable();
    all
}

#[test]
fn an_hc2_only_cert_survives_export_with_its_revocation() {
    let text = hc_row("HC2", 9, " ; Revoked in MKBv82");
    let db = KeyDb::parse(&text);
    let (again, stats) = KeyDb::parse_counted(&db.to_keydb_cfg());
    assert_eq!(certs(&again), [(0, 9, Some(82))]);
    assert_eq!(stats.rejected(), 0, "the export holds no broken row");
}

#[test]
fn a_second_hc2_row_does_not_overwrite_the_first() {
    let text = [
        hc_row("HC", 1, ""),
        hc_row("HC", 2, ""),
        hc_row("HC2", 8, ""),
        hc_row("HC2", 9, ""),
    ]
    .concat();
    let db = KeyDb::parse(&text);
    assert_eq!(certs(&db), [(0, 9, None), (1, 0, None), (2, 8, None)]);
    assert_eq!(certs(&KeyDb::parse(&db.to_keydb_cfg())), certs(&db));
}

#[test]
fn an_hc2_row_after_a_rejected_hc_row_leaves_the_earlier_cert_alone() {
    let text = [
        hc_row("HC", 1, ""),
        "| HC | HOST_PRIV_KEY 0x00 | HOST_CERT 0x00\n".to_string(),
        hc_row("HC2", 9, ""),
    ]
    .concat();
    let db = KeyDb::parse(&text);
    assert_eq!(certs(&db), [(0, 9, None), (1, 0, None)]);
    assert_eq!(certs(&KeyDb::parse(&db.to_keydb_cfg())), certs(&db));
}

#[test]
fn a_malformed_key_value_in_a_disc_row_is_counted() {
    let good = "11".repeat(16);
    for row in [
        "0xaa = T | V | 0x123\n".to_string(),
        "0xaa = T | M | zz\n".to_string(),
        "0xaa = T | I | 0x00\n".to_string(),
        format!("0xaa = T | U | 1-0x{good} 2-0x12\n"),
    ] {
        let (db, stats) = KeyDb::parse_counted(&row);
        assert_eq!(db.disc_entries.len(), 1, "the row still loads: {row}");
        assert!(stats.log(), "{row}");
    }
    let (_, stats) = KeyDb::parse_counted(&format!("0xaa = T | V | 0x{good} ; note\n"));
    assert!(!stats.log());
}
