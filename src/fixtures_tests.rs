//! What the tests share: scratch folders, synthetic rows, the fields of the parsed types, which
//! have no `PartialEq`, and the log. NEVER put real, or real-looking, key material in them.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::aacs::types::DeviceKey;
use crate::keydb_format::{DiscEntry, KeydbHostCert};
use crate::source::Progress;

/// Counts the progress it hears of.
#[derive(Default)]
pub(crate) struct Beats {
    count: AtomicU64,
    // Each call under way holds a clone.
    busy: Arc<()>,
}

impl Beats {
    pub(crate) fn get(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }
    pub(crate) fn is_busy(&self) -> bool {
        Arc::strong_count(&self.busy) > 1
    }
}

impl Progress for Beats {
    fn bump(&self) {
        self.count.fetch_add(1, Ordering::Relaxed);
    }
    fn busy(&self) -> Box<dyn std::any::Any> {
        Box::new(self.busy.clone())
    }
}

/// A new, empty folder under the crate's gitignored `target/`, not `/tmp`.
pub(crate) fn scratch(tag: &str) -> PathBuf {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let n = COUNT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-scratch")
        .join(format!("{}-{tag}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `n` times the byte `b`, in hex.
pub(crate) fn hx(b: u8, n: usize) -> String {
    format!("{b:02x}").repeat(n)
}

/// The 16-byte key of `b`s as a keydb holds it.
pub(crate) fn key(b: u8) -> String {
    format!("0x{}", hx(b, 16))
}

/// An `HC` or `HC2` row with a private key of `b`s, and `note` at its end.
pub(crate) fn hc_row(tag: &str, b: u8, note: &str) -> String {
    let (private, cert) = if tag == "HC2" { (32, 132) } else { (20, 92) };
    let (private, cert) = (hx(b, private), hx(b, cert));
    format!("| {tag} | HOST_PRIV_KEY 0x{private} | HOST_CERT 0x{cert}{note}\n")
}

/// One disc row (`0xaa`, title `Film`) in the plain form first, then in others that say the same.
pub(crate) fn one_row_in_many_forms() -> Vec<String> {
    let plain = format!(
        "0xaa = Film | D | 2020-01-01 | M | {} | I | {} | V | {} | U | 1-{} 2-{} ; MKBv76 (UHD)",
        key(0x11),
        key(0x22),
        key(0x33),
        key(0x44),
        key(0x55)
    );
    let halves = |joint: &str| {
        (1..=5).fold(plain.clone(), |row, n| {
            let half = hx(n * 0x11, 8);
            row.replace(&key(n * 0x11), &format!("0x{half}{joint}{half}"))
        })
    };
    let tags = plain
        .replace(" | M | ", " | m | ")
        .replace(" | I | ", " | i | ");
    vec![
        plain.clone(),
        tags.replace(" | V | ", " | v | ")
            .replace(" | U | ", " | u | "),
        plain.replace(" | ", "|").replace(" = ", "="),
        plain.replace(" | ", "\t|\t").replace(" = ", "\t=\t"),
        plain.replace(" | ", "  |  "),
        halves(" "),
        halves(" 0x"),
        plain.replace("1-", "1 - ").replace(" 2-", " 2 - "),
        plain.replace(" 2-", " | 2-"),
        plain.replace(" ;", " | ;"),
        plain.replace(" | ", " | \\\n"),
        plain.replace(" | ", "\\\r\n  | "),
        halves(" \\\n"),
    ]
}

type EntryFields = (
    String,
    String,
    [Option<[u8; 16]>; 3],
    [Vec<(u32, [u8; 16])>; 2],
    Option<u32>,
    Option<u64>,
    bool,
);

pub(crate) fn entry_fields(e: &DiscEntry) -> EntryFields {
    (
        e.disc_hash.to_string(),
        e.title.clone(),
        [e.media_key, e.vid, e.vuk],
        [e.unit_keys.clone(), e.title_keys.clone()],
        e.mkb_version,
        e.volume_size,
        e.is_uhd,
    )
}

type CertFields = (
    [u8; 20],
    Vec<u8>,
    Option<[u8; 32]>,
    Option<Vec<u8>>,
    Option<u32>,
);

pub(crate) fn cert_fields(certs: &[KeydbHostCert]) -> Vec<CertFields> {
    certs
        .iter()
        .map(|c| {
            (
                c.cert.private_key,
                c.cert.certificate.clone(),
                c.cert.private_key_v2,
                c.cert.certificate_v2.clone(),
                c.revoked_at_mkb,
            )
        })
        .collect()
}

pub(crate) fn dk_fields(keys: &[DeviceKey]) -> Vec<([u8; 16], u16, u32, u8)> {
    keys.iter()
        .map(|d| (d.key, d.node, d.uv, d.u_mask_shift))
        .collect()
}

/// What `work` logs on this thread: each event's level and fields.
pub(crate) fn log_of(work: impl FnOnce()) -> String {
    let log = Arc::new(Mutex::new(String::new()));
    // A second live dispatcher keeps tracing from caching another test thread's "no one
    // is listening" for the callsite.
    let _other = tracing::Dispatch::new(LogCapture(Arc::default()));
    tracing::subscriber::with_default(LogCapture(log.clone()), work);
    crate::lock(&log).clone()
}

struct LogCapture(Arc<Mutex<String>>);

struct LogFields<'a>(&'a mut String);

impl tracing::field::Visit for LogFields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}={value:?} ", field.name()));
    }
}

impl tracing::Subscriber for LogCapture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut log = crate::lock(&self.0);
        log.push_str(&format!("\n{} ", event.metadata().level()));
        event.record(&mut LogFields(&mut log));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}
