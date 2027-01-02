# Changelog

## [1.9.0] — UNRELEASED

### Added

- **The online key service can supply the host certificate a stock drive needs to give its Volume ID.** `OnlineSource` asks for it with the token and nothing about the disc or drive. The answer is kept in memory only and shared by all drives until 00:00 UTC, so a running program makes one request a day, or two when the first got no answer. Without an answer the scan goes on after 15 seconds at most; a Stop ends the wait at once.
- **The BD+ files of a disc are sent to the key service the user entered, when that service asks for them.** They are the files `*.svm` of the disc's `BDSVM` folder, unchanged, and not those of `BDSVM/BACKUP`. They are sent in the background after the answer, also when the service has no key, and once per disc. From a drive they are read while the keys are looked up, which can take half a minute, and stay in memory until they are sent; from an image or a folder they are read while they are sent. Nothing waits for the upload, and a failure is a debug line in the log. Files that cannot be read whole are not sent. A service that is not asked for keys, as when the local `keydb.cfg` has them, gets nothing.
- The key service protocol is documented in PROTOCOL.md, so that anyone can run a service, with example requests and answers in `tests/protocol` and a mock service in `examples/mock-service`.
- **A disc that is not in your `keydb.cfg` can open all the same.** The processing and device keys in the file are now tried on every disc that the file does not list, as other players do. This needs the Volume ID, which the drive gives. For an image that freemkv made, the program asks for the disc when only the Volume ID is missing. The disc itself tells a right key from a wrong one, so a wrong key never comes out. When none fits, the key service is asked as before.
- **A `keydb.cfg` that works in VLC works here too.** An entry may go over several lines with a `\` at the end of each, have its tags in lower case, have no blanks around `|` and `=`, and have a key in several parts. The title keys of an HD DVD (`T`) are used. A comment may follow any field of a device key. A file with a title that is not UTF-8 is read, where it was refused as a whole; that letter shows as `�`. What was read before is read the same way, and saving a keydb has not changed.
- For programs that use this crate: `KeyFiles` reads `KEYDB.cfg` files, lists of processing keys and host certificate files as one. It gives every host certificate, and `Candidates`: the keys that can be those of a disc, one after the other in the order of libaacs, each worked out only when it is asked for.

### Changed

- **`OnlineSource` speaks version 1 of the key service protocol, and no other.** It tells the service which disc it has, sends what the service then asks for, and nothing else, and asks for the keys. The configured URL is the base address of the service. One that ends in `/decode`, as before, works on without a change; one with a `?` or `#` is refused.
- **A token that the key service does not accept is reported as that (E7029), also when the service answers 404.** A 404 to the request for the keys means that the service has no key for the disc. The test request after a 404 is gone.
- A key service may answer with Unit Keys only. A VUK in the local `keydb.cfg` still works.
- The title of the disc is no longer sent to the key service.
- HTTP 422 from a key service now means that the URL is wrong (E7041).
- Saving a keydb to a folder that does not answer fails after 4.5 minutes, also on a network folder, where it was 60 seconds without progress.
- The log of the key sources says in words why a request failed. The number (E7028 to E7041) is in the message that the program shows.
- For programs that use this crate: the module `source` has the trait `KeySource` with an error of this crate's own, `Error`. libfreemkv's trait is still implemented, and goes before this version is released.

### Removed

- What no program used: `MultiSource` (libfreemkv's `KeyRing` asks a list of sources in order), `keydb_search_paths`, `check_keyserver_url` and `KeyserverUrlFault` (`KeyserverUrlRejection::is_temporary` tells the two apart), the method `KeydbSource::host_certs()` without an argument (the one of the `KeySource` trait stays), the accessors `find_vuk`, `get_vid`, `get_uk`, `get_uks`, `iter_disc_entries`, `host_certs` and `host_certs_ranked` of `KeyDb` (`find_disc` and its public fields have all of it), and the re-exports `MIN_SAMPLE_UNITS` and `DiscInputs`.

## [1.8.15] — 2026-12-30

### Added

- After a 404 to a key request, the connection test is sent once per source, and the log says whether the service accepted the token. The answer stays "no key".

### Fixed

- A Stop ends the wait for host certificates from a keydb on a pipe.
- **A Stop ends the wait for a keydb on a network share that does not answer.** The lookup used to hold the scan or rip until the share came back.

## [1.8.14] — 2026-12-28

### Added

- `OnlineSource::test_connection` sends the key service a small request with the token and no disc data, and says whether the token was accepted. `clean_pasted` removes line breaks and invisible characters from pasted text.
- The log says how far a key-service request got: host found, connected, bytes sent, sent in full, answered; and for a failure its code, its cause and the stage it stopped at, or that nothing was sent and whether the URL or the token was at fault. It gives the length of the URL and the token, never the text. The host lookup says whether the name leads to the internet, the local network or this machine, never the address.

### Changed

- A key-service failure has its own code instead of E7028 for all of them: an unusable URL (E7035) or token (E7036), host not found (E7037), no secure connection (E7038), no answer in time (E7039), an error of the service's own (E7040), an unreadable answer (E7041). E7028 is left for a connection that was refused or cut.
- A request that could not be sent at all is no longer tried again for a minute.

### Fixed

- **A line break or invisible character pasted with the key service's URL or token:** no request was ever sent, and each lookup failed with E7028 as if the service were down. Such characters are now left out.
- An answer with a key that cannot be read (E7041), or a redirect (E7040), is reported as a failure of the service, not as "no key". An unreadable answer is no longer asked for again for a minute.
- The key service's URL may be written with `HTTPS://` in any case.
- With several sources, one that failed is reported even when another knew the disc but had no key for it.
- A wrong VUK in the keydb no longer hides the Media Key in the same row, and an HD DVD row's stored keys are matched to the right Title Keys on a disc with gaps in its key file.
- `to_keydb_cfg` keeps every host certificate, the metadata of a row without unit keys, and a title with a `;` in it. An AACS 2.0 certificate no longer replaces another's when the keydb is read.
- A keydb row with a damaged key value is counted in the warning about rejected lines.

## [1.8.13] — 2026-12-25

### Changed

- Aligned the component version with freemkv 1.8.13.

### Fixed

- A keydb path that cannot be seeked (a pipe, process substitution, `/dev/stdin` or a FIFO) works again: it is read once, later lookups answer from memory, and Stop ends a key lookup that is still waiting for the pipe. Since 1.8.11 a disc that had a row failed with "keydb.cfg could not be read".
- The log line for a keydb that cannot be loaded now includes the reason.
- `save()` counts a first row behind a UTF-8 BOM, so a keydb holding only that row is no longer refused.

## [1.8.12] — 2026-12-18

### Fixed

- The locked cookie is 0.18.3, url 2.5.9 and serde_json 1.0.157, for RUSTSEC-2026-0594, -0592, -0649, -0650 and -0659.

## [1.8.11] — 2026-11-21

### Fixed

- Disc rows whose hash is not `0x` followed by hex digits are rejected.

### Added

- `KeydbSource::shared(path)` returns a clone of one process-wide source per path, so its cached keydb survives a caller that builds a fresh source for every key acquisition. Callers that build a keydb source per lookup should switch from `KeydbSource::new(path)` to `KeydbSource::shared(path)`. Writers (`save`, `update`) can keep using `new`.
- `KeydbSource` is `Clone`. Clones share one cache.
- A `keydb` bench (`cargo bench --bench keydb`) times keydb parsing and lookups over a synthetic 181k-row keydb.

### Changed

- `KeydbSource` caches an index of the keydb instead of the fully parsed map. The index holds the device keys, processing keys, host certs and, for each disc row, its hash and line offset (about 4.3 MB for the 181k-row public keydb, down from about 65 MB). A lookup reads and parses only the matching row. Results are unchanged, including last-row-wins for duplicated hashes and the error for an oversized or non-UTF-8 file.
- `save()` also drops the cache of the shared source for the same path.

## [1.8.10] — 2026-11-17

### Changed

- Aligned the component version and sibling dependency pins with freemkv 1.8.10. No key-source behavior changes.

## [1.8.9] — 2026-11-11

### Changed

- Maintenance: the lockfile pins its sibling crates to their 1.8.8 tags, and CI runs once per commit; no code changes.

## [1.8.8] — 2026-11-01

### Changed

- Carry the 1.8.8 unified release version; no code changes.

## [1.8.7] — 2026-10-31

### Changed

- Carry the 1.8.7 unified release version; no code changes.

## [1.8.6] — 2026-10-29

### Fixed

- Builds with ureq 3.5, whose `NextTimeout` gained per-read and per-write fields; the lockfile now tests 3.5.
- Keydb saves no longer sweep old sibling files by name and age. Operator files and paused writers' open temporaries are preserved; crash-abandoned temporaries may remain. Saves still clean up their own temporary on handled failure.

## [1.8.5] — 2026-10-19

### Fixed

- zip 9, for RUSTSEC-2026-0367, -0368 and -0369.

## [1.8.4] — 2026-10-11

### Fixed

- The locked rustls is 0.23.46, for RUSTSEC-2026-0346, -0347, -0348 and -0349 (TLS secrets in `Debug`, ECH, certificate decompression, key-exchange downgrade).
- An existing temporary file (a symlink or a loosely-permissioned leftover) is no longer followed or reused, so the keydb cannot end up following a symlink or keeping non-0600 permissions. The stale-temporary cleanup introduced here is removed in 1.8.6 (see above).
- The temporary file is flushed with `durable_sync_file` instead of `sync_all`.
- `save()` introduced deletion of sibling files named `<stem>.tmp.<digits>.<digits>[.<digits>]` older than 1 hour. Name and age do not establish ownership; 1.8.6 removes this cleanup.

## [1.8.3] — 2026-10-08

### Changed

- Carry the 1.8.3 unified release version; no independent runtime changes.

## [1.8.2] — 2026-10-08

### Added

- The online source logs its connection-slot wait and DNS time before each request.

## [1.8.1] — 2026-10-07

### Changed

- Unit tests live in `*_tests.rs` side files. No behaviour change.

## [1.8.0] — 2026-10-05

### Fixed

- The online key service ignores `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`: with one set, every key lookup failed (the pinned resolver also answered the proxy's address, so the proxy request went to the key service).

### Changed

- `KeydbSource` hands out host certs best first, with no disc input: certs with no `Revoked in MKBv<N>` note in keydb order, then revoked ones by latest revocation. The inherent `host_certs()` and the `KeySource::host_certs` trait method both return this order; the trait ignores its `mkb` argument.

### Deprecated

- `KeyDb::host_certs(mkb)`: use `KeyDb::host_certs_ranked`.

### Added

- `KeyDb::host_certs_ranked`.
- `check_keyserver_url` with `KeyserverUrlRejection`/`KeyserverUrlFault`: a typed Permanent vs Temporary verdict, so callers need not match `validate_keyserver_url`'s text.
- `test-hooks` feature exposing `set_last_decode_reachability`, to test decode-verdict handling without a network.

## [1.7.7] — 2026-09-26

### Maintenance

- Replace comment-overflow documentation with concise source contracts and README instructions; enforce the shared comment policy in CI.

## [1.7.6] — 2026-09-26

### Changed

- Version aligned to 1.7.6 for the unified release. No functional changes to this crate; the release is driven by the freemkv 1.7.6 Linux desktop shell (GTK4 + libadwaita) and the rip-finished desktop notification (issue #56).

## [1.7.5] — 2026-09-23

### Changed

- Version aligned to 1.7.5 for the unified release. No functional changes to this crate; the release is driven by freemkv-unlock mirroring the freemkv-firmware 0.9.0 ABI (the drive's `Ake` and `Bus` levers retired into a single `Encryption` lever).

## [1.7.4] — 2026-09-21
### Fixed

- keydb lookups now report match state and entry shape, so a "no entry" result tells you whether the disc was truly absent or matched-but-underivable (no usable VID) (#46).
- ureq 3.4.2 with a bounded, rolling-idle reply body, so a slow-but-progressing download is no longer killed by an absolute deadline.

### Maintenance

- CI moved to the central reusable workflows.

## [1.7.3] — 2026-09-19

### Changed

- Unified release with freemkv 1.7.3 (`info --share` disc-structure capture for bug reports + the multi-angle UHD main-title fix in libfreemkv; see the libfreemkv/freemkv 1.7.3 notes). No functional changes to this crate.

## [1.7.2] — UNRELEASED

### Added

- `OnlineSource` now records the reachability outcome of its actual `/decode` POST (an HTTP `Status(code)` for any answer, including 200/404/422/429/5xx, or `Transport` for a connect/timeout/DNS/TLS failure) in a per-thread slot, readable via the new `take_last_decode_reachability()` / `DecodeReachability`. This lets a caller (autorip) classify a no-key result from the REAL decode's outcome instead of firing a second, redundant probe against the POST-only endpoint. No behavioural change to key resolution itself.

## [1.7.1] — UNRELEASED

### Changed

- Version aligned to 1.7.1 for the unified release (freemkv-unlock 1.7.1 LibreDrive unlock fix); no functional changes.

## [1.7.0] — 2026-09-02

### Changed

- Version aligned to 1.7.0 for the unified release. Internal CI/lint hardening only (stable-clippy MSRV split, cargo-deny dependency-audit gate, audience-based comment-guard); no functional changes.

## [1.6.14] — 2026-08-31

### Changed

- Version aligned to 1.6.14 for the unified release.

## [1.6.13] — 2026-08-28

### Changed

- Version aligned to 1.6.13 for the unified release.

## [1.6.12] — 2026-08-27

### Changed

- Version aligned to 1.6.12 for the unified release; no functional changes.

## [1.6.11] — 2026-08-26

### Changed

- Version aligned to 1.6.11 for the unified release. No functional changes to
  this crate; the release was driven by the libfreemkv main-feature selection
  improvements and the autorip mux-quarantine fix (see the libfreemkv and
  autorip 1.6.11 notes).

### Added

- Codecov coverage reporting and badge.
- Substantially expanded unit-test coverage.

## [1.6.10] — 2026-08-23

### Changed

- Version aligned to 1.6.10 for the unified release. No functional changes to
  this crate; the release was driven by libfreemkv (TrueHD/MLP audio now resyncs
  to the next major-sync access unit after a source transport-stream
  discontinuity, instead of splicing post-gap audio mid-stream — fixing
  decoder-choking seams on discs whose stream carries a continuity-counter gap;
  see the libfreemkv 1.6.10 notes).

## [1.6.9] — 2026-08-22

### Changed

- Version aligned to 1.6.9 for the unified release. No functional changes to
  this crate; the release was driven by autorip (automatic per-episode TV
  ripping — each episode named `S{NN}E{MM}`, with TMDB runtime-aligned episode
  numbering across multi-disc seasons — a Manual Rename option, and a unified
  per-disc staging state file — see the autorip 1.6.9 notes).

## [1.6.8] — 2026-08-21

### Changed

- Version aligned to 1.6.8 for the unified release. No functional changes to
  this crate; the release was driven by autorip (webhooks now fire per pipeline
  stage — Rip / Mux / Move — with the Rip hook firing the moment the drive is
  free again, plus a Ripper-tab activity-banner fix so it also shows during
  moves — see the autorip 1.6.8 notes).

## [1.6.7] — 2026-08-21

### Changed

- Version aligned to 1.6.7 for the unified release. No functional changes to
  this crate; the release was driven by autorip (per-webhook event selection,
  a progress bar per moved artifact, and move-queue / webhook-error fixes —
  see the autorip 1.6.7 notes).

## [1.6.6] — 2026-08-20

### Changed

- Version aligned to 1.6.6 for the unified release. No functional changes
  to this crate; the release was driven by autorip (webhooks may now target
  private/LAN addresses — see the autorip 1.6.6 notes).

## [1.6.5] — 2026-08-20

### Fixed

- **A media, disc-ID, or VUK key at the end of a keydb row is no longer
  lost to the comment beside it.** Many `keydb.cfg` rows end with a
  `; MKBv…` note. When that note sat directly after the row's final
  field and that field was the media key (`M`), disc ID (`I`), or VUK
  (`V`) — rather than a unit key (`U`) — the note was read as part of the
  value, the hex parse failed, and the key was silently dropped, so the
  disc reported no key even though the file held one. The note is now
  stripped from those three fields exactly as it already was from the
  unit-key field (a hex value never contains `;`, so the split is safe).
  A disc that stopped resolving for this reason resolves again.

- **A misconfigured key service is no longer quieter than an outage.** A
  mistyped port, an `http://` URL, or a key-service address the SSRF guard
  refuses all mean the same thing: the service was never asked, so nothing is
  known about the disc. They were reported as an empty result — the same value a
  service returns when it genuinely holds no key — so a standing
  misconfiguration surfaced to the operator as "no key for this disc" and never
  self-corrected, while a transient DNS failure was correctly reported as a
  failure. All three are now failures, logged at error level and separated in
  the log text from an outage: one says fix the URL, the other says wait. A
  later key source's real key still wins, so nothing that used to rip stops
  ripping.
- **A replaced `keydb.cfg` can no longer be missed.** The parsed keydb is cached
  behind the file's identity, and that identity was size plus modification time
  — which are byte-identical when a file is replaced within the same second by
  one of the same length, the common shape of a daily refresh on a filesystem
  that records whole seconds. The old, superseded keys were then served for the
  rest of the process's life while every lookup reported success. The identity
  now includes the file's inode, and a cache entry is not trusted until the file
  has been unmodified long enough for its timestamp to be meaningful.
- **A corrupt keydb keeps saying so.** The summary warning that counts rejected
  and duplicated rows is produced while parsing, and the cache skips parsing —
  so a damaged keydb warned once, at whatever moment it was first read, and was
  then served in silence to every later disc. The summary is now re-emitted on
  every lookup that serves that file. An intact keydb stays silent.
- **A keydb's identity and its contents are read through one file handle.** The
  cache used to stat the path and then separately open it, so a replacement
  landing between the two stored one file's identity beside another file's keys.

### Security

- **`{:?}` on a keydb no longer spells out its keys.** `KeyDb` and
  `DiscEntry` derived their `Debug`, so a single `{:?}` in a log line, a
  tracing field, or a panic message wrote out every processing key and
  every disc's media key, disc ID, VUK, and unit keys in full — on the
  published file, all 184,860 discs' worth. Both are public API, so any
  caller could trip it. Both types now format through a redacting `Debug`
  that names each field without its bytes, matching the AACS types this
  parser was split from, and a test fails if the plain derive ever returns.

- **The host certificate's redaction is now pinned by a test.** `{:?}` on a
  keydb host certificate does not print the AACS host private key, and never
  did — but that depended entirely on libfreemkv's own redacting formatter,
  with nothing in this crate to notice if it changed. The whole-database
  formatter's test did not cover it. It does now, along with device keys.

### Changed

- **Breaking (API):** `KeyDb::disc_entries`' key and `DiscEntry::disc_hash` are
  `Arc<str>` rather than `String` (a ~13 MB saving on the published keydb, which
  is now held in memory). Code that requires an owned `String` from either needs
  `.to_string()`. Unreleased in 1.6.4; recorded here because it shipped to git
  consumers without a note.

## [1.6.4] — 2026-08-15

### Changed

- **No functional change.** This crate ships alongside the rest of freemkv at a
  matching version; its behaviour is untouched.

## [1.6.3] — 2026-08-10

### Changed

- **The key service is reached over a newer HTTP client, with the same
  protections.** Before contacting a key service this crate resolves the host,
  rejects any private or link-local address, and then pins the connection to the
  addresses it just checked, so a hostname cannot be re-pointed at an internal
  machine in the moment between the check and the request. That behaviour is
  unchanged; only the client underneath it moved.

### Security

- **The address pinning is now proven by a test rather than assumed.** The checks
  that reject a bad address were well covered, but nothing verified that the
  approved addresses were the ones actually connected to — and every existing
  test still passed with that wiring removed entirely, because none of them
  opened a connection. A connection made to an unreachable name can only
  succeed if the pinned address is honoured, and that is now asserted. No
  defect is being fixed here: the pinning was correct. It simply had no way of
  telling anyone if it stopped being correct.

## [1.6.2] — 2026-08-08

Version sync with the workspace. No functional change in this crate.

## [1.6.1] — 2026-08-07

Version sync with the workspace. No functional change in this crate.

## [1.6.0] — 2026-08-03

### Fixed

- **Key-service failures are no longer indistinguishable from "no key for this
  disc".** `query` returned an empty vector for a 502, a 401, a 429, a
  transport error and an unparseable body alike — the same value a successful
  lookup with no match returns. It now returns a typed error, and the HTTP
  status is classified into the operator action it implies: 401/403 the token,
  429 back off, any other non-2xx the service. A genuine miss is a 200 with no
  key, so every non-2xx is a failure by definition. A DNS failure or timeout
  now counts as unreachable rather than as a bad URL.

Version sync with the workspace (freemkv-engine split release). No source change
in this crate; it remains a pluggable AACS key-source provider consumed by the
`freemkv` CLI and libfreemkv's key resolver.

## [1.5.2] — 2026-07-22

Version sync with the workspace; inherits libfreemkv 1.5.2 (CSS DVD descramble
fix). No source change in this crate.

## [1.4.5] — 2026-07-18

Version sync; inherits libfreemkv 1.4.5. `KeySource` split into `get_unit_keys` +
`get_fmts_indexes`, and a keydb device-key parse bug on an uppercase `0X` hex
prefix was fixed (case-insensitive hex parsing across the toolchain).

## [1.4.4] — 2026-07-17

Version sync; inherits libfreemkv 1.4.4. The online `/decode` request is built from
a `DecodeSampleSet` proven sufficient by type rather than a runtime length check.

## [1.4.3] — 2026-07-17

Version sync; inherits libfreemkv 1.4.3. The online unit-key reply is parsed as a
list (one key for an ordinary disc, the ordered set for a forensic-variant disc),
and `MIN_SAMPLE_UNITS` is re-exported from libfreemkv.

## [1.4.2] — 2026-07-15

Version sync with the workspace; inherits libfreemkv 1.4.2. The keydb test that
feeds real key material into the AACS crypto was adapted to the segregated
`decrypt_unit` + `is_clean` primitives (behaviour unchanged).

## [1.4.1] — 2026-07-14

Version sync with the workspace; inherits libfreemkv 1.4.1.

## [1.4.0] — 2026-07-13

Version sync with the workspace; inherits libfreemkv 1.4.0.

## [1.3.2] — 2026-07-10

### Changed

- Unit keys carry libfreemkv's new `UnitKey.variant_number`; every source
  (keydb, online, VUK-derived) emits `0` — ordinary, non-forensic content —
  via the `UnitKey::new` constructor. No behaviour change. Inherits
  **libfreemkv 1.3.2**.

## [1.3.1] — 2026-07-10

### Licensing

- **Relicensed to the MIT License, from 1.3.1 onwards** (releases up to and
  including 1.3.0 remain under AGPL-3.0).

Version sync with the workspace; inherits libfreemkv 1.3.1.

## [1.3.0] — 2026-07-08

### Added

- **AACS 2.0 host certs round-trip through `keydb.cfg`.** `to_keydb_cfg` now
  emits the sibling `| HC2 |` line — the inverse of the v2 host-cert parser — so
  writing a keydb back out no longer silently drops AACS 2.0 host certs.

### Changed

- **Resolve runs directly on `libfreemkv::aacs` primitives.** After libfreemkv
  dropped its `aacs::boil` veneer, the resolve path now calls
  `derive_media_key_from_{pk,dk}`, `derive_vuk`, and `decrypt_unit_key` from
  `aacs::derive` with the `aacs::types` newtypes. No behaviour change.
- Inherits **libfreemkv 1.3.0**.

### Fixed

- **keydb save-validation matches the parser exactly.** A `0x` line counts as a
  disc entry only when it also contains ` = `, so validating and persisting
  content that parses to zero usable entries (e.g. a stray `0xDEADBEEF` line) can
  no longer succeed.
- **Disc-entry titles round-trip verbatim** (parentheses and all) — the parse
  path now keeps the title exactly as the emit path writes it.

## [1.2.0] — 2026-06-29

### Changed

- **One hex parser across the toolchain.** Online and keydb hex inputs now parse
  through `libfreemkv::hex`, the same parser the library uses — no separate
  decoder with its own length/nibble rules.
- **`DiscInputs` carries the disc's AACS version**, and the tests derive the
  `Unit_Key_RO` stride from `inputs.version` instead of hardcoding it, so an
  AACS-1.0 (V10, 48-byte) and AACS-2.x (V20/V21, 64-byte) disc are each handled
  at their own stride.
- **Online MKB read cap aligned with libfreemkv (64 MiB)**, and an over-cap MKB
  is logged rather than silently truncated.
