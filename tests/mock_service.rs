//! The client against the mock key service, which checks each request and the BD+ files.
//!
//! `cargo test --test mock_service --features http-on-loopback`

#[path = "../examples/mock-service/service.rs"]
mod service;

use freemkv_keysources::{OnlineSource, check_keyserver_url_static};
use libfreemkv::aacs::mkb::AacsVersion;
use libfreemkv::keys::{AcquireOptions, KeyRing, KeyScope};
use libfreemkv::test_util::{BdFile, MemSource, aacs_state, encrypted_bd_image, unit_key_ro};
use libfreemkv::{
    ContentFormat, Ctx, Disc, DiscFormat, DiscTitle, Extent, FileSectorSource, KeySource,
    KeySourceFactory, SectorSource,
};
use serde_json::{Value, json};
use service::{Event, Service, Setup, serve};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const UNIT_KEY: [u8; 16] = *b"invented unit ky";
const TOKEN: &str = "t0ken";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(ToString::to_string).collect()
}

/// A name, a size and a SHA-256.
type File = (String, u64, String);

#[derive(Default)]
struct Seen {
    did: Vec<String>,
    broke: Vec<String>,
    files: Vec<File>,
}

struct Mock {
    port: u16,
    seen: Arc<Mutex<Seen>>,
}

impl Mock {
    fn start(setup: Setup) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::<Mutex<Seen>>::default();
        let to = seen.clone();
        let service = Service::new(setup, move |event| {
            let mut seen = to.lock().unwrap();
            match event {
                Event::Did(what) => seen.did.push(what),
                Event::Broke(rule) => seen.broke.push(rule),
                Event::File {
                    name,
                    bytes,
                    sha256,
                } => seen.files.push((name, bytes, sha256)),
            }
        });
        std::thread::spawn(move || serve(&listener, &Arc::new(service)));
        Self { port, seen }
    }

    /// Sends one request with the token, and returns the status and the JSON of the answer.
    fn ask(&self, request: &str, kind: &str, body: &[u8]) -> (u16, Value) {
        let head = match kind {
            "" => String::new(),
            _ => format!("Content-Type: {kind}\r\nContent-Length: {}\r\n", body.len()),
        };
        self.ask_with(
            request,
            &format!("Authorization: Bearer {TOKEN}\r\n{head}"),
            body,
        )
    }

    fn ask_with(&self, request: &str, headers: &str, body: &[u8]) -> (u16, Value) {
        let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port)).unwrap();
        let head = format!("{request} HTTP/1.1\r\n{headers}Connection: close\r\n\r\n");
        socket.write_all(head.as_bytes()).unwrap();
        socket.write_all(body).unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
        let mut answer = String::new();
        socket.read_to_string(&mut answer).unwrap();
        let status = answer.split(' ').nth(1).and_then(|s| s.parse().ok());
        let body = answer.split_once("\r\n\r\n").map_or("", |(_, body)| body);
        let json = serde_json::from_str(body).unwrap_or(Value::Null);
        (status.unwrap_or(0), json)
    }

    /// Opens a disc and returns the path its uploads begin with.
    fn open(&self, hash: &str) -> String {
        let body = json!({ "disc_hash": hash, "type": "unit" }).to_string();
        let (status, answer) = self.ask("POST /v1/disc", JSON, body.as_bytes());
        assert_eq!(status, 200);
        format!("/v1/disc/{}", answer["id"].as_str().unwrap())
    }

    /// The rules that were broken since the last call.
    fn broke(&self) -> Vec<String> {
        std::mem::take(&mut self.seen.lock().unwrap().broke)
    }

    /// Waits until the service said `what`.
    fn until_it_did(&self, what: &str) {
        let start = Instant::now();
        let has = || {
            let seen = self.seen.lock().unwrap();
            assert_eq!(seen.broke, Vec::<String>::new());
            let in_time = start.elapsed() < Duration::from_secs(120);
            assert!(in_time, "not {what}, but {:?}", seen.did);
            seen.did.iter().any(|d| d.contains(what))
        };
        while !has() {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

// ── The client ─────────────────────────────────────────────────────────

// From an image, which is read while it is sent, with a service that has no key; and from a
// disc that cannot be read twice, as a drive, with one that gives the key and needs more.
#[test]
fn more_than_100_mb_of_bdplus_arrive_whole_from_an_image_and_from_a_drive() {
    let file = |path: &str, sectors| BdFile::new(path, sectors, None);
    let files = [
        BdFile::new("BDMV/STREAM/00001.m2ts", 30, Some(UNIT_KEY)),
        file("BDSVM/00000.svm", 3),
        file("BDSVM/00001.svm", 51_201),
        file("BDSVM/00002.svm", 3_000),
        file("BDSVM/BACKUP/00000.svm", 6),
        file("BDSVM/BACKUP/00003.svm", 3),
    ];
    let key_file = unit_key_ro(AacsVersion::V10, &[[0xEE; 16]], &[1]);
    let hash = hex(&Sha1::digest(&key_file));
    let made = encrypted_bd_image(&files, &key_file);
    let want: Vec<File> = (1..4)
        .map(|i| {
            let (start, sectors) = made.files[i];
            let bytes = &made.image[start as usize * 2048..][..sectors as usize * 2048];
            let name = files[i].path.trim_start_matches("BDSVM/").to_string();
            (name, bytes.len() as u64, hex(&Sha256::digest(bytes)))
        })
        .collect();
    assert!(want.iter().map(|f| f.1).sum::<u64>() > 100_000_000);

    let (start_lba, sector_count) = made.files[0];
    let capacity = (made.image.len() / 2048) as u32;
    let title = DiscTitle {
        playlist: "00000.mpls".into(),
        size_bytes: u64::from(sector_count) * 2048,
        extents: vec![Extent {
            start_lba,
            sector_count,
        }],
        ..DiscTitle::empty()
    };
    let disc = Disc {
        volume_id: "MOCK".into(),
        meta_title: None,
        format: DiscFormat::BluRay,
        capacity_sectors: capacity,
        capacity_bytes: u64::from(capacity) * 2048,
        layers: 1,
        layer_map: None,
        titles: vec![title],
        region: libfreemkv::disc::DiscRegion::Free,
        aacs: Some(
            aacs_state()
                .disc_hash(format!("0x{hash}"))
                .volume_id([0x5A; 16])
                .uk_ro(key_file)
                .build(),
        ),
        css: None,
        encrypted: true,
        aacs_error: None,
        css_error: None,
        content_format: ContentFormat::BdTs,
    };

    let path = std::env::temp_dir().join(format!("fmk-mock-{}.iso", std::process::id()));
    std::fs::write(&path, &made.image).unwrap();
    let mut image = FileSectorSource::open(&path).unwrap();
    let mut drive = MemSource::new(made.image);
    assert!(image.reopen().is_some() && drive.reopen().is_none());

    let no_key = Setup {
        need: names(&["key_file", "mkb", "volume_id", "x-later-version"]),
        later: names(&["bdplus"]),
        token: Some(TOKEN.into()),
        ..Setup::default()
    };
    let with_key = Setup {
        need: names(&["key_file"]),
        later: names(&["bdplus", "x-later-version"]),
        missing: names(&["mkb"]),
        token: Some(TOKEN.into()),
        known: json!({ "discs": { hash: { "unit": [{ "key": hex(&UNIT_KEY) }] } } }),
        ..Setup::default()
    };
    let ways: [(&mut dyn SectorSource, Setup, bool); 2] =
        [(&mut image, no_key, false), (&mut drive, with_key, true)];
    for (reader, setup, has_key) in ways {
        let mock = Mock::start(setup);
        let url = format!("http://127.0.0.1:{}", mock.port);
        let sources: KeySourceFactory = Arc::new(move || {
            vec![Box::new(OnlineSource::new(url.clone(), TOKEN)) as Box<dyn KeySource>]
        });
        let got = KeyRing::acquire_for_disc(
            &disc,
            reader,
            KeyScope::WholeDisc,
            &sources,
            AcquireOptions::default(),
            &Ctx::default(),
        );
        assert_eq!(got.is_ok(), has_key, "{:?}", got.err());
        mock.until_it_did("/bdplus: ");
        let seen = mock.seen.lock().unwrap();
        assert_eq!(seen.files, want);
        assert_eq!(seen.did.iter().any(|d| d.contains(": 409")), has_key);
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn the_client_asks_for_the_status_and_the_host_certificate() {
    let cert = include_str!("protocol/host-cert-answer.json");
    let mock = Mock::start(Setup {
        token: Some(TOKEN.into()),
        known: json!({ "host_cert": serde_json::from_str::<Value>(cert).unwrap() }),
        ..Setup::default()
    });
    let url = format!("http://127.0.0.1:{}", mock.port);
    let source = OnlineSource::new(url.as_str(), TOKEN);
    assert!(source.test_connection().is_ok());
    assert_eq!(source.host_certs(Some(70)).len(), 1);
    assert_eq!(mock.broke(), Vec::<String>::new());

    let _ = OnlineSource::new(url, "another").test_connection();
    mock.until_it_did("the token is not accepted");
}

#[test]
fn http_reaches_nothing_but_this_machine() {
    let accepts = |url: &str| check_keyserver_url_static(url).is_ok();
    assert!(accepts("http://127.0.0.1:8787") && accepts("https://keys.example"));
    for url in [
        "http://127.0.0.1",
        "http://127.0.0.1:1@keys.example",
        "http://127.0.0.1.keys.example:80",
        "http://localhost:8787",
        "http://keys.example:80",
    ] {
        assert!(!accepts(url), "{url}");
    }
}

// ── The mock ───────────────────────────────────────────────────────────

const JSON: &str = "application/json";
const BYTES: &str = "application/octet-stream";
const SAMPLES: &[u8] = include_bytes!("protocol/unit-samples.bin");
const KEY_FILE: &[u8] = include_bytes!("protocol/key_file.bin");
/// Made by another program.
const TAR: &[u8] = include_bytes!("protocol/bdplus.tar");

fn strict() -> Mock {
    Mock::start(Setup {
        need: names(&["key_file", "mkb", "volume_id", "bdplus", "x-unknown"]),
        later: names(&["afterwards"]),
        token: Some(TOKEN.into()),
        ..Setup::default()
    })
}

#[test]
fn the_examples_of_the_protocol_break_no_rule() {
    let hash = hex(&Sha1::digest(KEY_FILE));
    let keys: Value = serde_json::from_str(include_str!("protocol/unit-answer.json")).unwrap();
    let mock = Mock::start(Setup {
        need: names(&["key_file", "mkb", "volume_id"]),
        later: names(&["bdplus"]),
        token: Some(TOKEN.into()),
        known: json!({ "discs": { hash: { "unit": keys["keys"] } } }),
        ..Setup::default()
    });
    let request = include_bytes!("protocol/unit-request.json");
    let (status, answer) = mock.ask("POST /v1/disc", JSON, request);
    assert_eq!(status, 200);
    let disc = format!("/v1/disc/{}", answer["id"].as_str().unwrap());
    let mkb = include_bytes!("protocol/mkb.bin").as_slice();
    let volume_id = include_bytes!("protocol/volume_id.bin").as_slice();
    for (name, body) in [
        ("samples", SAMPLES),
        ("key_file", KEY_FILE),
        ("volume_id", volume_id),
    ] {
        let put = format!("PUT {disc}/{name}");
        assert_eq!(mock.ask(&put, BYTES, body).0, 204, "{name}");
    }
    let ask_keys = format!("GET {disc}/keys");
    let missing = json!({ "need": ["mkb"] });
    assert_eq!(mock.ask(&ask_keys, "", b""), (409, missing));
    assert_eq!(mock.ask(&format!("PUT {disc}/mkb"), BYTES, mkb).0, 204);
    assert_eq!(mock.ask(&ask_keys, "", b""), (200, keys));
    assert_eq!(mock.ask(&format!("PUT {disc}/bdplus"), BYTES, TAR).0, 204);
    assert_eq!(mock.broke(), Vec::<String>::new());
    assert_eq!(mock.seen.lock().unwrap().files.len(), 2);
}

#[test]
fn each_broken_rule_is_named_and_gets_a_404() {
    let mock = strict();
    let disc = mock.open(&hex(&Sha1::digest(KEY_FILE)));
    let put = |name: &str| format!("PUT {disc}/{name}");
    let clear = vec![0x47_u8; 8 * 6144];
    let many = [SAMPLES; 9].concat();
    let no_hash = br#"{"disc_hash":"12","type":"unit"}"#;
    let no_type = format!(r#"{{"disc_hash":"{}"}}"#, "a".repeat(40));
    let large = vec![0_u8; (64 << 20) + 1];
    let nobody = format!("PUT /v1/disc/{}/samples", "0".repeat(32));
    let cases: [(&str, &str, &[u8], &str); 20] = [
        ("DELETE /v1/status", "", b"", "no such request"),
        ("GET /v1/keys", "", b"", "no such request"),
        ("GET /v1/status", JSON, b"{}", "has no body"),
        ("POST /v1/disc", "text/plain", b"{}", "Content-Type"),
        ("POST /v1/disc", JSON, b"{", "not JSON"),
        ("POST /v1/disc", JSON, no_hash, "40 hex digits"),
        (
            "POST /v1/disc",
            JSON,
            no_type.as_bytes(),
            "neither unit nor",
        ),
        (&nobody, BYTES, SAMPLES, "no disc has this id"),
        (&put("other"), BYTES, b"", "did not ask for it"),
        (
            &put("afterwards"),
            BYTES,
            b"",
            "after the request for the keys",
        ),
        (&put("samples"), JSON, SAMPLES, "Content-Type"),
        (
            &put("samples"),
            BYTES,
            &SAMPLES[..7 * 6144],
            "8 to 64 pieces",
        ),
        (&put("samples"), BYTES, &SAMPLES[1..], "8 to 64 pieces"),
        (&put("samples"), BYTES, &many, "8 to 64 pieces"),
        (&put("samples"), BYTES, &clear, "piece 1 is not encrypted"),
        (&put("key_file"), BYTES, b"", "may not be missing"),
        (&put("key_file"), BYTES, b"another", "SHA-1"),
        (&put("mkb"), BYTES, &large, "more than 64 MiB"),
        (&put("volume_id"), BYTES, &[0; 15], "no Volume ID"),
        (&put("x-unknown"), BYTES, b"?", "does not list"),
    ];
    for (request, kind, body, rule) in cases {
        assert_eq!(mock.ask(request, kind, body), (404, Value::Null), "{rule}");
        let broke = mock.broke();
        assert!(broke.len() == 1 && broke[0].contains(rule), "{broke:?}");
        assert!(!broke[0].contains(&disc[9..]), "the id is in {broke:?}");
    }

    let keys = format!("GET {disc}/keys");
    let asked: Vec<u16> = (0..3).map(|_| mock.ask(&keys, "", b"").0).collect();
    assert_eq!(asked, [409, 409, 404]);
    assert!(mock.broke()[0].contains("once more"));

    let basic = mock.ask_with("GET /v1/status", "Authorization: Basic eA==\r\n", b"");
    assert_eq!(basic.0, 404);
    assert!(mock.broke()[0].contains("Bearer"));
    let short = format!(
        "Authorization: Bearer {TOKEN}\r\nContent-Type: {BYTES}\r\nContent-Length: 9000\r\n"
    );
    mock.ask_with(&put("mkb"), &short, &[0; 8000]);
    assert!(mock.broke()[0].contains("broke off with 1000 bytes to come"));
}

// Changes bytes of a tar's first header, and its checksum with them.
fn with_header(at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut tar = TAR.to_vec();
    tar[at..at + bytes.len()].copy_from_slice(bytes);
    tar[148..156].fill(b' ');
    let sum: u32 = tar[..512].iter().map(|&b| u32::from(b)).sum();
    tar[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    tar
}

#[test]
fn a_tar_that_is_not_right_is_named() {
    let mock = strict();
    let disc = mock.open(&"a".repeat(40));
    let put = format!("PUT {disc}/bdplus");
    assert_eq!(mock.ask(&put, BYTES, &with_header(0, b"")).0, 204);
    let first = mock.seen.lock().unwrap().files[0].clone();
    let second = mock.seen.lock().unwrap().files[1].0.clone();

    let mut bad_sum = TAR.to_vec();
    bad_sum[0] ^= 1;
    let end = TAR.len() - 1024;
    let more = [TAR, [1; 512].as_slice()].concat();
    let size = format!("{:011o}", first.1 + 1_000_000);
    for (tar, rule) in [
        (bad_sum, "checksum"),
        (with_header(0, b"BACKUP/0.svm\0"), "in a folder"),
        (with_header(345, b"BDSVM\0"), "in a folder"),
        (with_header(0, b"00000.txt\0"), "no *.svm"),
        (with_header(156, b"5"), "not a file"),
        (with_header(0, format!("{second}\0").as_bytes()), "twice"),
        (with_header(124, size.as_bytes()), "ends within"),
        (TAR[..end].to_vec(), "no end"),
        (TAR[..end + 512].to_vec(), "no end"),
        (TAR[..end + 100].to_vec(), "whole block"),
        (vec![0; 1024], "is empty"),
        (more, "after the end"),
    ] {
        assert_eq!(mock.ask(&put, BYTES, &tar).0, 404, "{rule}");
        let broke = mock.broke();
        assert!(broke.len() == 1 && broke[0].contains(rule), "{broke:?}");
    }
}

#[test]
fn an_id_that_is_too_old_is_refused_without_a_reproach() {
    let mock = Mock::start(Setup {
        token: Some(TOKEN.into()),
        id_lifetime: Duration::ZERO,
        ..Setup::default()
    });
    let disc = mock.open(&"a".repeat(40));
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(mock.ask(&format!("GET {disc}/keys"), "", b"").0, 404);
    mock.until_it_did("is too old");
}
