//! `keydb.cfg` key source (source #1).
//!
//! Parses a local `keydb.cfg`, looks the disc up by hash, and derives the disc's terminal
//! **Unit Keys** by composing the `derive` functions of the crate `aacs`, never
//! re-implementing AES. The path mirrors the OLD candidate order EXACTLY, cheapest-first:
//! per-disc Unit Keys, then VUK, then a Media Key (stored / PK pool / DK pool) via
//! `derive_vuk`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, PoisonError, mpsc};
use std::time::{Duration, SystemTime};

use crate::aacs::derive::{
    decrypt_unit_key, derive_media_key_from_dk, derive_media_key_from_pk, derive_vuk,
};
use crate::aacs::types::{DeviceKey, HostCert, UnitKey, Vid};
use crate::halt::{self, WAIT_SLICE};
use crate::keydb_format::{
    DiscEntry, KeyDb, MAX_KEYDB_BYTES, ParseStats, is_parseable_entry_line, rank_host_certs,
};
use crate::keydb_index::{KeydbIndex, Lookup};
use crate::source::{Halt, KeySource, MatchedEntry, Miss, ResolveCtx, UnitKeyResolution};
use crate::{Error, lock};

/// Result of a KEYDB save/update -- path written, entry count, and byte size.
#[derive(Debug)]
pub struct UpdateResult {
    pub path: PathBuf,
    pub entries: usize,
    pub bytes: usize,
}

// Widest observed granularity of a filesystem's stored mtime (HFS+, many container/network
// filesystems record whole seconds); 2 s leaves rounding room.
const MTIME_GRANULARITY: Duration = Duration::from_secs(2);

// The identity of the keydb file a cache entry was parsed from. `(len, modified)` alone is not
// an identity; `dev`+`ino` plus CacheEntry::is_settled close the gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    /// Filesystem device id. `0` where unavailable.
    dev: u64,
    /// Inode number — the discriminator an atomic rename always changes. `0`
    /// where unavailable.
    ino: u64,
    len: u64,
    modified: Option<SystemTime>,
}

impl FileStamp {
    /// Stamp from a metadata block. Take it from `File::metadata` on an OPEN
    /// handle (an `fstat`), never from a second `std::fs::metadata` on the path:
    /// only the handle guarantees the stamp and the bytes describe one file.
    fn of(meta: &std::fs::Metadata) -> Self {
        // dev/ino are a Unix concept; Windows's rough equivalent is documented
        // unreliable on some filesystems, so the cross-platform fallback is
        // simply "no inode discriminator" (rule 2 alone is correct there).
        #[cfg(unix)]
        let (dev, ino) = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        };
        #[cfg(not(unix))]
        let (dev, ino) = (0u64, 0u64);
        Self {
            dev,
            ino,
            len: meta.len(),
            modified: meta.modified().ok(),
        }
    }
}

/// One cached parse: the file identity it came from, WHEN that identity was
/// observed, and the index built from it. The index keeps the parser's
/// rejection counts: [`KeydbSource::cached_index`] re-emits the summary on
/// every hit, because a cache hit skips the parse and with it the one warning
/// that a corrupt keydb is being served.
struct CacheEntry {
    stamp: FileStamp,
    /// Wall-clock time at which `stamp` was read off the open handle. The whole
    /// point of storing it is [`Self::is_settled`].
    stamped_at: SystemTime,
    index: Arc<KeydbIndex>,
}

impl CacheEntry {
    // Require a settled identity before reusing a cached parse: coarse mtimes can hide
    // in-place edits within one timestamp tick. Missing/future mtimes use the age of
    // the observation; inode identity detects atomic replacement.
    fn is_settled(&self, granularity: Duration) -> bool {
        match self
            .stamp
            .modified
            .and_then(|m| self.stamped_at.duration_since(m).ok())
        {
            // The normal case: a real mtime that was already `granularity` in
            // the past when we stamped it, so any later write bumps the mtime
            // past our stamp and is detected. Trust it.
            Some(age) => age >= granularity,
            // No mtime (mtime-less FS) or a future mtime (clock skew): `duration_since`
            // yields None, so the mtime can't discriminate change — settle via inode
            // identity once this observation has itself aged past the granularity.
            None => SystemTime::now()
                .duration_since(self.stamped_at)
                .is_ok_and(|age| age >= granularity),
        }
    }
}

// (dev, ino, birth time where the filesystem records one) of a stream's path when it was read: one
// recreated there is read afresh, even when it reuses the inode.
type StreamId = (u64, u64, Option<SystemTime>);

// The one read of a keydb at a path that cannot be seeked (pipe, FIFO), made on its own thread
// and shared by every lookup. The stream is gone once read, so the whole parse, or the read's
// failure, is kept for later lookups.
struct StreamRead {
    id: StreamId,
    // `None` while the read is running.
    outcome: Mutex<Option<StreamOutcome>>,
    finished: Condvar,
}

struct StreamOutcome {
    opened: bool,
    db: Result<(Arc<KeyDb>, ParseStats), (std::io::ErrorKind, String)>,
}

impl StreamRead {
    fn start(id: StreamId, path: &Path) -> std::io::Result<Arc<Self>> {
        let read = Arc::new(Self {
            id,
            outcome: Mutex::new(None),
            finished: Condvar::new(),
        });
        let (worker, path) = (read.clone(), path.to_path_buf());
        std::thread::Builder::new()
            .name("keysource-keydb".into())
            .spawn(move || {
                // A lookup without a halt waits for the outcome alone, so a panic must leave one.
                let outcome = std::panic::catch_unwind(|| StreamOutcome::read(&path))
                    .unwrap_or_else(|_| StreamOutcome {
                        opened: true,
                        db: Err((
                            std::io::ErrorKind::Other,
                            "the keydb reader panicked".into(),
                        )),
                    });
                *lock(&worker.outcome) = Some(outcome);
                worker.finished.notify_all();
            })?;
        Ok(read)
    }

    // A failed open consumed nothing, so the next lookup may try again.
    fn is_retryable(&self) -> bool {
        lock(&self.outcome)
            .as_ref()
            .is_some_and(|outcome| !outcome.opened)
    }

    // Wait for the read to end, or for `halt`. A stopped wait leaves the read running.
    fn wait(&self, halt: Option<&Halt>) -> std::io::Result<(Arc<KeyDb>, ParseStats)> {
        let mut outcome = lock(&self.outcome);
        loop {
            if let Some(done) = outcome.as_ref() {
                return done
                    .db
                    .clone()
                    .map_err(|(kind, reason)| std::io::Error::new(kind, reason));
            }
            outcome = match halt {
                Some(halt) if halt::is_set(halt) => return Err(Error::Halted.into()),
                Some(_) => {
                    self.finished
                        .wait_timeout(outcome, WAIT_SLICE)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
                None => self
                    .finished
                    .wait(outcome)
                    .unwrap_or_else(PoisonError::into_inner),
            };
        }
    }
}

impl StreamOutcome {
    fn read(path: &Path) -> Self {
        let file = std::fs::File::open(path);
        Self {
            opened: file.is_ok(),
            db: file
                .and_then(|file| KeyDb::load_counted(file, path))
                .map(|(db, stats)| (Arc::new(db), stats))
                .map_err(|e| (e.kind(), e.to_string())),
        }
    }
}

// What a lookup read: a pipe's whole parse, or the file's index and the disc's row.
enum KeydbRead {
    Stream(Arc<KeyDb>),
    File(Arc<KeydbIndex>, Option<Box<DiscEntry>>),
}

/// A [`KeySource`] backed by a local `keydb.cfg` file.
///
/// For a regular file the cache is an index, not the parsed map: the global rows plus each
/// disc row's 20-byte hash and line offset (~4.3 MB for the public keydb against ~65 MB for a
/// [`crate::KeyDb`]). A lookup parses the one matching line, like [`crate::KeyDb::find_disc`]
/// (a duplicated hash resolves to its last row). The file's identity stamp is re-checked per
/// call; a line that no longer holds its hash rebuilds the index. A pipe or FIFO cannot be
/// seeked, so it is read once and its parsed map kept. Clones share the cache;
/// [`KeydbSource::shared`] shares one source per path.
#[derive(Clone)]
pub struct KeydbSource {
    inner: Arc<Inner>,
}

// The state every clone of one `KeydbSource` shares.
struct Inner {
    path: PathBuf,
    // Mutex, not RwLock: the guarded section is a stamp compare + Arc clone,
    // so there's nothing for concurrent readers to win. Poisoning recovers
    // rather than propagates — a panic elsewhere must not poison every lookup.
    cache: Mutex<Option<CacheEntry>>,
    // Held only to find or start the one read (two readers would split a stream's bytes), never
    // while waiting for it: a lookup must be able to stop.
    stream: Mutex<Option<Arc<StreamRead>>>,
    // Cache MISSES (real reads+parses). The only honest way to assert the
    // cache from a test, since timing is flaky and the parsed value is
    // identical either way.
    parses: AtomicUsize,
    // The `G` of CacheEntry::is_settled, as a field so tests can isolate the two staleness
    // discriminators one at a time (0 vs. a huge duration).
    mtime_granularity: Duration,
    // Corruption summaries emitted (see emit_parse_stats). Same rationale as
    // `parses`: avoids pulling a `tracing` subscriber into dev-dependencies.
    warnings: AtomicUsize,
    // Runs before the file is first touched: a test's stand-in for a share that does not answer.
    #[cfg(test)]
    before_file: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl Inner {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            cache: Mutex::new(None),
            stream: Mutex::new(None),
            parses: AtomicUsize::new(0),
            mtime_granularity: MTIME_GRANULARITY,
            warnings: AtomicUsize::new(0),
            #[cfg(test)]
            before_file: Mutex::new(None),
        }
    }

    fn invalidate(&self) {
        *lock(&self.cache) = None;
        *lock(&self.stream) = None;
    }
}

// The process-wide sources behind `KeydbSource::shared`, keyed by the path as given. Held
// strongly for the process lifetime: a later acquisition, after every earlier handle was
// dropped, must still find the parse.
static SHARED: LazyLock<Mutex<HashMap<PathBuf, Arc<Inner>>>> = LazyLock::new(Default::default);

// The shared source registered for `path`, if any. The registry lock is released on return,
// so callers never hold it while taking a cache lock.
fn shared_inner(path: &Path) -> Option<Arc<Inner>> {
    lock(&SHARED).get(path).cloned()
}

impl KeydbSource {
    /// A keydb source reading the given `keydb.cfg` path, with its OWN cache (clones of it
    /// share that cache; other sources do not). A long-lived process that builds sources
    /// repeatedly for lookups should use [`Self::shared`].
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            inner: Arc::new(Inner::new(path.into())),
        }
    }

    /// The process-wide keydb source for `path`: every call with the same path returns a
    /// clone of ONE source, so its cached keydb survives the caller dropping each handle.
    ///
    /// The registry is keyed by the path exactly as given (no canonicalisation) and holds
    /// each source for the process lifetime. Every lookup of a regular file still re-checks
    /// it, and [`Self::write`] / [`Self::update`] through any source for the path drop the
    /// shared cache; a pipe or FIFO is read once. Use it for lookups (per-acquire key
    /// sources, scan-time host certs); writers can keep using [`Self::new`].
    pub fn shared(path: impl Into<PathBuf>) -> Self {
        let mut registry = lock(&SHARED);
        let inner = registry
            .entry(path.into())
            .or_insert_with_key(|p| Arc::new(Inner::new(p.clone())))
            .clone();
        Self { inner }
    }

    // Log the parser's rejection summary and count the emission — the count
    // is the only way to assert, without a `tracing` dev-dependency, that the
    // corruption warning is NOT swallowed by the cache. See `cached_index`.
    fn emit_parse_stats(&self, stats: &ParseStats) {
        if stats.log() {
            self.inner.warnings.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Corruption summaries emitted so far. Test-only observability, paired with
    /// [`Self::parse_count`]: a corrupt keydb must warn once per LOOKUP, while
    /// still parsing once.
    #[cfg(test)]
    fn warning_count(&self) -> usize {
        self.inner.warnings.load(Ordering::Relaxed)
    }

    /// Test-only: override the settle window (see the field's doc). Only on a fresh,
    /// unshared source: not one from [`Self::shared`], not one already cloned.
    #[cfg(test)]
    fn with_mtime_granularity(mut self, g: Duration) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("with_mtime_granularity needs a fresh, unshared source")
            .mtime_granularity = g;
        self
    }

    // The whole parse of a keydb that cannot be seeked, read on first use; `halt` ends the wait
    // for it with `Halted`. `None` for a regular file, a directory or a path that cannot be
    // examined: the index path handles those.
    fn stream_db(&self, halt: Option<&Halt>) -> std::io::Result<Option<Arc<KeyDb>>> {
        let inner = &*self.inner;
        #[cfg(test)]
        if let Some(wait) = inner.before_file.lock().unwrap().clone() {
            wait();
        }
        // Stat before open: opening a drained FIFO again would block for a writer.
        let Ok(meta) = std::fs::metadata(&inner.path) else {
            return Ok(None);
        };
        if meta.is_file() || meta.is_dir() {
            return Ok(None);
        }
        let stamp = FileStamp::of(&meta);
        let id = (stamp.dev, stamp.ino, meta.created().ok());
        let read = {
            let mut kept = lock(&inner.stream);
            match kept.as_ref() {
                Some(read) if read.id == id && !read.is_retryable() => read.clone(),
                _ => {
                    let read = StreamRead::start(id, &inner.path)?;
                    inner.parses.fetch_add(1, Ordering::Relaxed);
                    *kept = Some(read.clone());
                    read
                }
            }
        };
        let (db, stats) = read.wait(halt)?;
        self.emit_parse_stats(&stats);
        Ok(Some(db))
    }

    // Run `read` with `halt` watching: a file on a share that does not answer blocks every
    // call on it, so the caller leaves the read on its own thread and returns `Halted`.
    fn stoppable<T: Send + 'static>(
        &self,
        halt: Option<&Halt>,
        read: impl FnOnce(&Self, Option<&Halt>) -> std::io::Result<T> + Send + 'static,
    ) -> std::io::Result<T> {
        let Some(halt) = halt else {
            return read(self, None);
        };
        let (tx, rx) = mpsc::channel();
        let (source, stop) = (self.clone(), halt.clone());
        std::thread::Builder::new()
            .name("keysource-keydb".into())
            .spawn(move || tx.send(read(&source, Some(&stop))))?;
        halt::recv(halt, &rx)?
            .unwrap_or_else(|| Err(std::io::Error::other("the keydb reader panicked")))
    }

    // The keydb index, from cache when unchanged (errors mirror KeyDb::load), plus the open
    // handle it describes. ONE OPEN, ONE IDENTITY: the stamp (fstat), the indexed bytes and the
    // row a lookup later reads all come from that one handle.
    fn cached_index(&self) -> std::io::Result<(Arc<KeydbIndex>, std::fs::File)> {
        let inner = &*self.inner;
        let file = std::fs::File::open(&inner.path)?;
        let stamp = FileStamp::of(&file.metadata()?);
        let stamped_at = SystemTime::now();
        // Re-emit the rejection summary on EVERY hit — a hit skips the parse, else a corrupt
        // keydb warns once then serves silently.
        let cached = |cache: &Option<CacheEntry>| {
            let entry = cache.as_ref().filter(|entry| {
                entry.stamp == stamp && entry.is_settled(inner.mtime_granularity)
            })?;
            self.emit_parse_stats(&entry.index.stats);
            Some(entry.index.clone())
        };
        if let Some(index) = cached(&lock(&inner.cache)) {
            return Ok((index, file));
        }
        // Miss: index the ~62 MiB file OUTSIDE the lock so a rebuild can't stall every other
        // worker. A peer may have installed the same settled stamp meanwhile: adopt theirs.
        let index = Arc::new(KeydbIndex::build(&file, &inner.path)?);
        let mut cache = lock(&inner.cache);
        if let Some(index) = cached(&cache) {
            return Ok((index, file));
        }
        self.emit_parse_stats(&index.stats);
        inner.parses.fetch_add(1, Ordering::Relaxed);
        *cache = Some(CacheEntry {
            stamp,
            stamped_at,
            index: index.clone(),
        });
        Ok((index, file))
    }

    // The disc row for `hash` (None on a miss) and the index it was found in. A row that no
    // longer holds the hash means the file changed under a stamp that looked unchanged: drop
    // that index and rebuild ONCE; a second mismatch (the file keeps changing) is a read error.
    fn lookup(&self, hash: &str) -> std::io::Result<(Arc<KeydbIndex>, Option<DiscEntry>)> {
        for _ in 0..2 {
            let (index, file) = self.cached_index()?;
            match index.find(&file, hash)? {
                Lookup::Found(entry) => return Ok((index, Some(entry))),
                Lookup::Missing => return Ok((index, None)),
                Lookup::Stale => self.drop_cached(&index),
            }
        }
        Err(std::io::Error::other(
            "keydb.cfg changed while a disc row was being read",
        ))
    }

    // Drop the cache if it still holds `stale` (a peer may already have replaced it).
    fn drop_cached(&self, stale: &Arc<KeydbIndex>) {
        let mut guard = lock(&self.inner.cache);
        if guard
            .as_ref()
            .is_some_and(|entry| Arc::ptr_eq(&entry.index, stale))
        {
            *guard = None;
        }
    }

    // Resolve `ctx` against the keydb file (see `resolve_entry`).
    fn resolve_indexed(&self, ctx: &dyn ResolveCtx) -> std::io::Result<UnitKeyResolution> {
        let hash = ctx.disc_hash().to_string();
        let read = self.stoppable(ctx.halt(), move |source, halt| {
            Ok(match source.stream_db(halt)? {
                Some(db) => KeydbRead::Stream(db),
                None => {
                    let (index, entry) = source.lookup(&hash)?;
                    KeydbRead::File(index, entry.map(Box::new))
                }
            })
        })?;
        Ok(match read {
            KeydbRead::Stream(db) => Self::resolve_from(&db, ctx),
            KeydbRead::File(index, entry) => Self::resolve_entry(
                entry.as_deref(),
                index.entries(),
                &index.keys.processing_keys,
                &index.keys.device_keys,
                ctx,
            ),
        })
    }

    /// Drop the cached parse or kept stream, and the shared source's for the same path when
    /// that is a different source. Called after this source WRITES the file, so the next
    /// lookup through either re-reads it without depending on mtime resolution.
    fn invalidate_cache(&self) {
        self.inner.invalidate();
        if let Some(shared) = shared_inner(&self.inner.path)
            && !Arc::ptr_eq(&shared, &self.inner)
        {
            shared.invalidate();
        }
    }

    /// Cache misses so far — the number of real file reads + parses. Test-only
    /// observability for the cache (see [`Self::cached_index`]).
    #[cfg(test)]
    fn parse_count(&self) -> usize {
        self.inner.parses.load(Ordering::Relaxed)
    }

    // Turn a load failure into this source's verdict: MISSING is benign (None); everything
    // else is logged with its reason (io errors never carry row text) and surfaced as an
    // error, not silently reported as "no key". A Stop is not a failure of the keydb.
    fn load_failure(&self, e: &std::io::Error) -> Option<Error> {
        let ours = e.get_ref().and_then(|e| e.downcast_ref::<Error>());
        if ours == Some(&Error::Halted) {
            return Some(Error::Halted);
        }
        match e.kind() {
            std::io::ErrorKind::NotFound => None,
            std::io::ErrorKind::InvalidData => {
                tracing::warn!(
                    target: "freemkv::keysource",
                    path = %self.inner.path.display(),
                    error = %e,
                    "keydb.cfg is unusable (over the size cap or not valid UTF-8) — this is a corrupt or truncated keydb, NOT a disc without a key"
                );
                Some(Error::KeydbInvalid)
            }
            kind => {
                tracing::warn!(
                    target: "freemkv::keysource",
                    path = %self.inner.path.display(),
                    io_kind = ?kind,
                    error = %e,
                    "keydb.cfg could not be read — NOT a disc without a key"
                );
                Some(Error::KeydbLoad {
                    path: self.inner.path.display().to_string(),
                })
            }
        }
    }

    /// Validate, decompress (zip / gz / plain) and crash-safely persist raw keydb bytes to
    /// THIS source's own path, which the caller chose (CLI `--keydb`, the service path). The
    /// text must hold at least one recognisable keydb entry and is capped at 128 MiB
    /// (decompression-bomb guard); it is written by sibling temp, fsync, rename and
    /// parent-folder fsync. Existing sibling files are left alone, including old temporaries
    /// that may still belong to another writer.
    pub fn write(&self, bytes: &[u8]) -> Result<UpdateResult, Error> {
        let text = if bytes.starts_with(b"PK\x03\x04") {
            extract_zip(bytes)?
        } else if bytes.starts_with(&[0x1f, 0x8b]) {
            read_capped_to_string(flate2::read::GzDecoder::new(bytes))?
        } else {
            // Plain-text body: route through the same capped reader as the
            // gz/zip branches so an oversized uncompressed upload can't bypass
            // MAX_KEYDB_BYTES.
            read_capped_to_string(std::io::Cursor::new(bytes))?
        };

        // As `KeyDb::parse`, which reads the first row behind a BOM.
        let entries = text
            .strip_prefix('\u{feff}')
            .unwrap_or(&text)
            .lines()
            // Mirror KeyDb::parse by running the same parsers, not a prefix check: a
            // right-prefix row with bad hex / short cert parses to nothing, so a prefix count
            // let junk past `entries > 0`.
            .filter(|l| is_parseable_entry_line(l))
            .count();

        if entries == 0 {
            return Err(Error::KeydbInvalid);
        }

        write_atomic(&self.inner.path, &text)?;
        // The file this source reads was just replaced; drop the parsed copy.
        self.invalidate_cache();

        Ok(UpdateResult {
            path: self.inner.path.clone(),
            entries,
            bytes: text.len(),
        })
    }

    /// Fetch keydb bytes from `url` via the caller-supplied `fetch` transport,
    /// then validate + save them to this source's path.
    ///
    /// The transport is INJECTED: this crate stays transport-agnostic on the
    /// update path so the application supplies its own TLS / SSRF-guarded fetch
    /// (the `freemkv` CLI passes its `keydb_fetch::fetch`). `fetch` returns the
    /// raw response body (plain text, `.zip`, or `.gz`); [`write`](Self::write)
    /// does the verify + atomic write. Its error is the caller's own.
    pub fn update<E: From<Error>>(
        &self,
        fetch: impl Fn(&str) -> Result<Vec<u8>, E>,
        url: &str,
    ) -> Result<UpdateResult, E> {
        let bytes = fetch(url)?;
        Ok(self.write(&bytes)?)
    }

    // `resolve_entry` over a whole parsed `KeyDb` (a streamed keydb, and the unit tests).
    fn resolve_from(db: &KeyDb, ctx: &dyn ResolveCtx) -> UnitKeyResolution {
        Self::resolve_entry(
            db.find_disc(ctx.disc_hash()),
            db.disc_entries.len(),
            &db.processing_keys,
            &db.device_keys,
            ctx,
        )
    }

    // The keys, whether the disc matched, and why none derived. Pure (no I/O): `entry` is the
    // disc's row. Without one the PK/DK pools can still open the disc's MKB, which itself tells a
    // right Media Key from a wrong one.
    fn resolve_entry(
        entry: Option<&DiscEntry>,
        entries_loaded: usize,
        processing_keys: &[[u8; 16]],
        device_keys: &[DeviceKey],
        ctx: &dyn ResolveCtx,
    ) -> UnitKeyResolution {
        let matched = entry.is_some();
        let unlisted = DiscEntry::default();
        let entry = entry.unwrap_or(&unlisted);

        // UNION every source of terminal keys, then dedup — never first-hit, since a stored
        // `unit_keys` list can be PARTIAL while the VUK boils every declared unit.
        let mut keys: Vec<UnitKey> = Vec::new();

        // An HD DVD row numbers its keys by VTKF slot, while `UnitKey::idx` is the position
        // among the filled slots. A row naming an empty slot is not numbered that way.
        let slots: Vec<u32> = crate::aacs::inf::parse_vtkf(ctx.unit_key_ro())
            .map(|f| f.encrypted_keys.iter().map(|k| k.0).collect())
            .unwrap_or_default();
        let position = |num: u32| slots.iter().position(|s| *s == num);
        // Title keys (`T`) are for an HD DVD only.
        let title_keys: &[_] = if slots.is_empty() {
            &[]
        } else {
            &entry.title_keys
        };

        // 1. Terminal Unit Keys stored in the entry — directly usable, no
        //    derivation. BD/UHD: the keydb's CPS numbering (idx = num - 1).
        for stored in [&entry.unit_keys[..], title_keys] {
            let by_slot = stored
                .iter()
                .all(|(num, _)| *num == 0 || position(*num).is_some());
            for (num, key) in stored {
                // A valid CPS unit number is >= 1; num 0 would collide with unit 1
                // at idx 0 (num - 1), so skip it rather than mis-map two units.
                if *num == 0 {
                    continue;
                }
                let idx = match position(*num) {
                    Some(p) if by_slot => p as u32,
                    _ => num - 1,
                };
                keys.push(UnitKey::new(idx, *key));
            }
        }

        // The disc's encrypted title keys (from Unit_Key_RO.inf). Empty when
        // the scan captured none, in which case only the stored list (1)
        // contributes.
        let enc_title_keys = ctx.enc_title_keys();
        let vid = ctx.vid().or_else(|| entry.vid.map(Vid));

        // Why the derivation could not finish. `None` when it did, or when there was nothing to try.
        let mut miss = None;

        if !enc_title_keys.is_empty() {
            let mut boil = |vuk: &[u8; 16]| keys.extend(uks_from_vuk(vuk, enc_title_keys));
            if let Some(vuk) = entry.vuk {
                boil(&vuk);
                // A stored VUK can be wrong and nothing here can tell, so the stored Media
                // Key's follows it (two AES steps). The PK and DK pools' MKB walk does not.
                if let (Some(mk), Some(vid)) = (entry.media_key, vid) {
                    boil(&derive_vuk(&mk, &vid.0));
                }
            } else {
                let mkb = ctx.mkb();
                // The DK pool is the real Subset-Difference MKB walk.
                let mk = entry
                    .media_key
                    .or_else(|| derive_media_key_from_pk(mkb, processing_keys))
                    .or_else(|| derive_media_key_from_dk(mkb, device_keys));
                match (mk, vid) {
                    (Some(mk), Some(vid)) => boil(&derive_vuk(&mk, &vid.0)),
                    // De-conflate the two reasons so the trace can say WHICH.
                    (Some(_), None) => miss = Some(Miss::NoVid),
                    (None, _) => miss = Some(Miss::NoDerivableKey),
                }
            }
        }

        // Unique by key value, first occurrence wins (stored numbering kept).
        let mut seen = std::collections::HashSet::new();
        keys.retain(|u| seen.insert(u.key));

        // Booleans-and-lengths shape of the matched entry, for the app to log —
        // answers "what did the matched entry actually carry?" (issue #46).
        let shape = MatchedEntry {
            has_vuk: entry.vuk.is_some(),
            has_unit_keys: !entry.unit_keys.is_empty(),
            unit_keys_len: entry.unit_keys.len(),
            has_media_key: entry.media_key.is_some(),
            has_keydb_vid: entry.vid.is_some(),
            enc_title_keys_len: enc_title_keys.len(),
            vid_available: vid.is_some(),
        };

        // KU J23: `NoVid` stays beside partial keys (the VID would derive the rest).
        // So does it for a disc without a row; that nothing opens its MKB is no news.
        let miss = miss.filter(|&m| m == Miss::NoVid || matched && keys.is_empty());

        UnitKeyResolution {
            keys,
            matched,
            miss,
            matched_entry: matched.then_some(shape),
            store_entries: Some(entries_loaded),
        }
    }
}

// VUK -> the disc's terminal Unit Keys, by position.
fn uks_from_vuk(vuk: &[u8; 16], enc_title_keys: &[[u8; 16]]) -> Vec<UnitKey> {
    (0..)
        .zip(enc_title_keys)
        .map(|(i, enc)| UnitKey::new(i, decrypt_unit_key(vuk, enc)))
        .collect()
}

/// Read a decompressed stream into a `String` with a hard size ceiling.
/// Returns [`Error::KeydbInvalid`] if the input exceeds the cap, or
/// [`Error::KeydbParse`] if the bytes are not valid UTF-8.
fn read_capped_to_string<R: Read>(reader: R) -> Result<String, Error> {
    let mut buf = Vec::new();
    // Read one byte past the cap so an exactly-at-cap stream is accepted but
    // anything larger is rejected.
    reader
        .take(MAX_KEYDB_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| Error::KeydbParse)?;
    if buf.len() as u64 > MAX_KEYDB_BYTES {
        return Err(Error::KeydbInvalid);
    }
    String::from_utf8(buf).map_err(|_| Error::KeydbParse)
}

/// Extract the first `*.cfg` member of a zip archive as a capped `String`.
fn extract_zip(data: &[u8]) -> Result<String, Error> {
    let cursor = std::io::Cursor::new(data);
    let mut archive = zip::ZipArchive::new(cursor).map_err(|_| Error::KeydbParse)?;

    for i in 0..archive.len() {
        let file = archive.by_index(i).map_err(|_| Error::KeydbParse)?;
        if file
            .name()
            .is_ok_and(|n| n.ends_with(".cfg") || n.ends_with(".CFG"))
        {
            return read_capped_to_string(file);
        }
    }

    Err(Error::KeydbInvalid)
}

fn write_error(path: &Path) -> Error {
    Error::KeydbWrite {
        path: path.display().to_string(),
    }
}

// Logs why the keydb at `path` was not written, and returns its error.
fn write_failed(path: &Path, e: &std::io::Error, what: &str) -> Error {
    tracing::warn!(error = %e, path = %path.display(), "{what}");
    write_error(path)
}

// Write `text` to `path` crash-safely (temp file, fsync, atomic rename) so an interrupted
// update never leaves a half-written keydb.
fn write_atomic(path: &Path, text: &str) -> Result<(), Error> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| write_failed(path, &e, "keydb dir create failed"))?;
    }
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    // Pid alone repeats across restarts (fixed PID 1 in containers) and the
    // counter restarts at 0, so add the wall-clock nanos to make names unique
    // across processes and restarts.
    let nanos = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    write_atomic_named(path, text, &mut || {
        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        temp_path(path, std::process::id(), nanos, n)
    })
}

const TEMP_ATTEMPTS: usize = 16;

fn temp_path(path: &Path, pid: u32, nanos: u128, n: u64) -> PathBuf {
    path.with_extension(format!("tmp.{pid}.{nanos}.{n}"))
}

// Directory holding `path`; a bare relative name has an empty parent => ".".
fn temp_dir_of(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

// Try up to TEMP_ATTEMPTS candidate names; a name that exists (stale file,
// symlink, or a racing writer) just moves us to the next candidate.
fn write_atomic_named(
    path: &Path,
    text: &str,
    next_name: &mut dyn FnMut() -> PathBuf,
) -> Result<(), Error> {
    for _ in 0..TEMP_ATTEMPTS {
        let tmp = next_name();
        match open_temp(&tmp) {
            Ok(f) => return write_atomic_finish(path, text, &tmp, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(write_failed(
                    path,
                    &e,
                    "keydb temp create failed; keydb unchanged",
                ));
            }
        }
    }
    tracing::warn!(path = %path.display(), "keydb temp names exhausted; keydb unchanged");
    Err(write_error(path))
}

// Exclusive creation also rejects stale files and symlinks; a collision never
// grants ownership.
fn open_temp(tmp: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(tmp)
}

/// The longest a save waits for its bytes to reach the disk, a slow network folder included.
const SYNC_LIMIT: Duration = Duration::from_secs(270);

#[cfg(not(target_os = "macos"))]
fn sync(file: &std::fs::File) -> std::io::Result<()> {
    file.sync_all()
}

// `sync_all` is F_FULLFSYNC here, which a network folder can lack: a plain flush then.
#[cfg(target_os = "macos")]
fn sync(file: &std::fs::File) -> std::io::Result<()> {
    use rustix::io::Errno;
    let lacking = [Errno::NOTSUP, Errno::NODEV, Errno::NOTTY];
    match file.sync_all() {
        Err(e) if Errno::from_io_error(&e).is_some_and(|e| lacking.contains(&e)) => {
            Ok(rustix::fs::fsync(file)?)
        }
        synced => synced,
    }
}

// `work` on a thread of its own: a folder that does not answer holds the caller for `limit` only.
fn within(
    limit: Duration,
    work: impl FnOnce() -> std::io::Result<()> + Send + 'static,
) -> std::io::Result<()> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("keysource-sync".into())
        .spawn(move || tx.send(work()))?;
    rx.recv_timeout(limit)
        .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
}

fn write_atomic_finish(
    path: &Path,
    text: &str,
    tmp: &Path,
    mut f: std::fs::File,
) -> Result<(), Error> {
    let written = f
        .write_all(text.as_bytes())
        .and_then(|()| f.try_clone())
        .and_then(|f| within(SYNC_LIMIT, move || sync(&f)));
    drop(f);
    let replaced = match written {
        Ok(()) => {
            std::fs::rename(tmp, path).map_err(|e| (e, "keydb rename failed; keydb unchanged"))
        }
        Err(e) => Err((e, "keydb write/fsync failed; keydb unchanged")),
    };
    replaced.map_err(|(e, what)| {
        let _ = std::fs::remove_file(tmp);
        write_failed(path, &e, what)
    })?;
    // Durably commit the new dirent (ext2, some NFS can lose it after a crash); best-effort,
    // no-op on Windows. `temp_dir_of`, not `parent()`: a bare relative name has parent "".
    let _ = std::fs::File::open(temp_dir_of(path)).and_then(|dir| sync(&dir));
    Ok(())
}

impl KeySource for KeydbSource {
    // Resolve this disc's base per-CPS-unit Unit Keys from the keydb. A MISSING keydb yields no
    // keys (Ok(empty)); an UNUSABLE one is a source failure (Err) — never conflated.
    fn get_unit_keys(&self, ctx: &dyn ResolveCtx) -> Result<Vec<UnitKey>, Error> {
        Ok(self.resolve_unit_keys(ctx)?.keys)
    }

    // De-conflated resolution (issue #46): besides the keys, report whether the
    // disc MATCHED, why nothing derived on a keyless match, and the matched
    // entry's shape to log — so a matched-no-key disc is not a mute "no entry".
    fn resolve_unit_keys(&self, ctx: &dyn ResolveCtx) -> Result<UnitKeyResolution, Error> {
        self.resolve_indexed(ctx)
            .or_else(|e| match self.load_failure(&e) {
                None => Ok(UnitKeyResolution::default()),
                Some(err) => Err(err),
            })
    }

    // Every host cert in the keydb, best first; a Stop ends the wait for the file as `Halted`.
    // A keydb that cannot be used is logged, never invisible, and yields no certificate; only a
    // Stop is an error.
    fn host_certs(&self, halt: Option<&Halt>) -> Result<Vec<HostCert>, Error> {
        let certs = self.stoppable(halt, |source, halt| {
            Ok(match source.stream_db(halt)? {
                Some(db) => rank_host_certs(&db.host_certs),
                None => rank_host_certs(&source.cached_index()?.0.keys.host_certs),
            })
        });
        certs.or_else(|e| match self.load_failure(&e) {
            Some(Error::Halted) => Err(Error::Halted),
            _ => Ok(Vec::new()),
        })
    }

    // Keyed by disc hash, not by samples: asked once per resolve, not per
    // piece (KU §2.3 step 8, N-KU10; KSK1).
    fn answer_depends_on_samples(&self) -> bool {
        false
    }

    fn label(&self) -> &'static str {
        "keydb"
    }
}

#[cfg(test)]
#[path = "keydb_tests.rs"]
mod tests;
