//! Online key-service source.

use std::collections::BTreeMap;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

use crate::uks_from_vuk;
use base64::Engine;
use libfreemkv::aacs::types::{HostCert, UnitKey};
use libfreemkv::halt::Liveness;
use libfreemkv::keysource::{DecodeSampleSet, ResolveCtx};
use libfreemkv::{Error, Halt, KeySource};
use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::time::Duration as UreqDuration;
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, DefaultConnector, NextTimeout, Transport,
};

// Upper bound on the MKB forwarded to the key service — kept in lockstep with
// libfreemkv's `read_mkb_content` MAX_BYTES (64 MiB), so a capturable MKB is
// never silently un-forwardable here (headroom, not an expected size).
const MAX_MKB_BYTES: usize = 64 * 1024 * 1024;
/// Connect bound, TLS handshake included (stop-design-v5 T15: "10 s with no answer").
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Stall bound for the key-service send and receive phases (stop-design-v5 T16, D3).
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Server-side upload processing allowance in the first-byte budget, bytes per second (T17, D3).
const FIRST_BYTE_RATE: u64 = 256 * 1024;
/// Queries in flight per key-service host (stop-design-v5 §2.7).
const MAX_QUERY_WORKERS_PER_HOST: usize = 4;
/// How often a waiting caller re-checks its halt (the Stop design's `WAIT_SLICE`).
pub(crate) const WORKER_POLL_SLICE: Duration = Duration::from_millis(20);
/// Minimum encrypted-content samples the online source will send in one key
/// request — re-exported from the base crate
/// ([`libfreemkv::keysource::MIN_SAMPLE_UNITS`]) so this crate and
/// libfreemkv's own FMTS forensic query share ONE value.
///
/// A request carrying fewer samples is refused (empty result, never sent)
/// since the service identifies the key by which submitted unit it decrypts
/// and too few risks a false-positive match. Kept public so gathering
/// callers (the CLI, autorip) sample at least this many.
pub use libfreemkv::keysource::MIN_SAMPLE_UNITS;
/// Hard cap on the key-service response body. A real unit-key reply is a few
/// hundred bytes; bound the read so a malicious/compromised server can't drive
/// the client to OOM with an unbounded body.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Hard cap on a host-certificate reply, which is about 250 bytes.
const MAX_HOST_CERT_BYTES: usize = 4 * 1024;
/// How long a scan waits for the service's host certificate before it goes on without one.
const HOST_CERT_WAIT: Duration = Duration::from_secs(15);

// Addresses no connection can reach (unspecified, multicast, broadcast, Class E); LAN,
// loopback and link-local are valid home-network targets. One rule shared with libfreemkv.
use libfreemkv::mux::is_blocked_ip;

// Why resolve_and_guard rejected a URL, split by the operator action each
// demands: Config is a standing misconfiguration (never self-heals),
// Unreachable is the service down now. Both are Err from query, never Ok(empty).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardFail {
    // Malformed URL, bad scheme, or a host that resolves to an invalid
    // address. Operator configuration; retrying changes nothing.
    Config,
    // Host did not resolve — DNS failure or timeout. Service unreachable;
    // nothing known about this disc's key. Transient.
    Unreachable,
}

// The `(host, port)` a key-service URL names; `Config` when it is not an https URL with a host.
fn split_authority(url: &str) -> Result<(String, u16), (GuardFail, String)> {
    // ONLY https: the POST body carries base64 key material and a replayable
    // bearer token, so cleartext `http://` is refused here in the shared guard —
    // a standing operator fault (`Config`) caught once at config time, not per rip.
    let Some(authority) = url.strip_prefix("https://") else {
        return Err((
            GuardFail::Config,
            "URL scheme must be https:// (cleartext http:// is refused)".into(),
        ));
    };
    let default_port = 443u16;
    let authority = authority.split(['/', '?', '#']).next().unwrap_or(authority);
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if authority.is_empty() {
        return Err((GuardFail::Config, "URL has no host".into()));
    }
    let (host, port): (String, u16) = if let Some(stripped) = authority.strip_prefix('[') {
        match stripped.split_once(']') {
            Some((h, after)) => {
                // The only thing allowed after `]` is an optional `:port`. A non-empty
                // tail that isn't `:port` (e.g. `[::1]extra`) is garbage — reject as
                // `Config` rather than silently drop it and connect on the default port.
                let p = if after.is_empty() {
                    default_port
                } else if let Some(port_str) = after.strip_prefix(':') {
                    port_str
                        .parse::<u16>()
                        .map_err(|_| (GuardFail::Config, "invalid port".to_string()))?
                } else {
                    return Err((GuardFail::Config, "malformed IPv6 authority".into()));
                };
                (h.to_string(), p)
            }
            None => return Err((GuardFail::Config, "malformed IPv6 host".into())),
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        match p.parse::<u16>() {
            Ok(p) => (h.to_string(), p),
            // A malformed port (e.g. `:notaport`) is an operator config typo, not a service
            // outage — reject as `Config`, same as the bracketed-IPv6 branch above.
            Err(_) => return Err((GuardFail::Config, "invalid port".into())),
        }
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() {
        return Err((GuardFail::Config, "URL has no host".into()));
    }
    // The HTTP client's own parser, so a URL that passes here is one it will send to.
    if url.parse::<Uri>().is_err() {
        return Err((
            GuardFail::Config,
            "URL contains a character that is not allowed".into(),
        ));
    }
    Ok((host, port))
}

/// `text` as pasted into a settings field, without what a paste brings along and no URL or
/// token holds: line breaks, control and invisible formatting characters anywhere, and
/// white space at either end.
pub fn clean_pasted(text: &str) -> String {
    let invisible = |c: char| {
        c.is_control()
            || matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}' | '\u{feff}')
    };
    let kept: String = text.chars().filter(|c| !invisible(*c)).collect();
    kept.trim().to_string()
}

// `text` as pasted, with an `https` scheme in any case (RFC 3986 §3.1) written lower case.
fn normalise_url(text: &str) -> String {
    let mut url = clean_pasted(text);
    if url
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        url.replace_range(..8, "https://");
    }
    url
}

// Whether `token` can go into the `Authorization` header: visible ASCII only (RFC 6750 §2.1
// allows less). An empty one is sent as no header at all.
fn token_is_sendable(token: &str) -> bool {
    token.bytes().all(|b| b.is_ascii_graphic())
}

// Host lookups this thread started, for the tests that prove a check made none.
#[cfg(test)]
thread_local! {
    static DNS_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn dns_lookups() -> usize {
    DNS_LOOKUPS.with(std::cell::Cell::get)
}

const MAX_DNS_THREADS_PER_HOST: usize = 4;
static DNS_INFLIGHT: Mutex<BTreeMap<String, usize>> = Mutex::new(BTreeMap::new());

/// One counted DNS lookup thread for a host, released on drop.
struct DnsSlot(String);

impl Drop for DnsSlot {
    fn drop(&mut self) {
        let mut inflight = DNS_INFLIGHT.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = inflight.get_mut(&self.0) {
            *n -= 1;
            if *n == 0 {
                inflight.remove(&self.0);
            }
        }
    }
}

// Resolve `url`'s host, validating every address against the SSRF guard;
// returns pinned socket addrs or a rejection reason + message. SECURITY: the
// message names the address — log only at config time, never in `query`.
fn resolve_and_guard(url: &str) -> Result<Vec<SocketAddr>, (GuardFail, String)> {
    let (host, port) = split_authority(url)?;
    // `to_socket_addrs` is a BLOCKING DNS lookup that can hang for the OS
    // resolver timeout and freeze the calling rip thread, so run it on a
    // spawned thread with a bounded deadline (mirrors autorip/libfreemkv).
    let addrs: Vec<SocketAddr> = {
        use std::sync::mpsc;
        const DNS_TIMEOUT: Duration = Duration::from_secs(10);
        // Resolver threads can hang for the OS timeout and are never joined, leaking
        // a thread+stack per attempt — so cap outstanding ones PER HOST (a global cap
        // lets one dead keyserver starve a healthy different one).
        {
            let mut inflight = DNS_INFLIGHT.lock().unwrap_or_else(|e| e.into_inner());
            let n = inflight.entry(host.clone()).or_insert(0);
            if *n >= MAX_DNS_THREADS_PER_HOST {
                return Err((
                    GuardFail::Unreachable,
                    "too many concurrent DNS resolutions in flight for this host".into(),
                ));
            }
            *n += 1;
        }
        let host = host.clone();
        let slot = DnsSlot(host.clone());
        let (tx, rx) = mpsc::channel();
        #[cfg(test)]
        DNS_LOOKUPS.with(|c| c.set(c.get() + 1));
        let spawned = std::thread::Builder::new()
            .name("keysource-dns".into())
            .spawn(move || {
                // Held until the (possibly long-hung) lookup returns, so the cap counts
                // lookups truly in flight; a thread that never starts drops it at once.
                let _slot = slot;
                let res = (host.as_str(), port)
                    .to_socket_addrs()
                    .map(|it| it.collect::<Vec<SocketAddr>>());
                // Receiver may be gone after the timeout — ignore the send error.
                let _ = tx.send(res);
            });
        if spawned.is_err() {
            return Err((
                GuardFail::Unreachable,
                "could not start the DNS lookup".into(),
            ));
        }
        match rx.recv_timeout(DNS_TIMEOUT) {
            Ok(Ok(addrs)) => addrs,
            Ok(Err(e)) => {
                return Err((
                    GuardFail::Unreachable,
                    format!("could not resolve host: {e}"),
                ));
            }
            Err(_) => return Err((GuardFail::Unreachable, "DNS resolution timed out".into())),
        }
    };
    if addrs.is_empty() {
        return Err((
            GuardFail::Unreachable,
            "host did not resolve to any address".into(),
        ));
    }
    for a in &addrs {
        if is_blocked_ip(a.ip()) {
            return Err((
                GuardFail::Config,
                format!("refusing to connect to invalid address {}", a.ip()),
            ));
        }
    }
    Ok(addrs)
}

/// Validate a key-service base URL before it is handed to [`OnlineSource`].
/// Requires `https` (cleartext `http` is rejected as a `Config` fault — see
/// `resolve_and_guard`), extracts the host, and rejects any host that is — or
/// resolves to — an unspecified / multicast / broadcast / reserved address. Returns `Ok(())`
/// so a caller can gate `OnlineSource`; the error string says why.
///
/// The *config-time* check; [`OnlineSource`] re-guards before each POST, closing the DNS-rebind window.
pub fn validate_keyserver_url(url: &str) -> Result<(), String> {
    check_keyserver_url(url).map_err(|r| r.message)
}

/// Whether a rejected key-service URL can start working without a config change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyserverUrlFault {
    /// Bad scheme, host or port, or an invalid address: retrying changes nothing.
    Permanent,
    /// The host did not resolve (DNS failure, timeout, lookup cap): may succeed later.
    Temporary,
}

/// Why [`check_keyserver_url`] rejected a URL; `message` is [`validate_keyserver_url`]'s text.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyserverUrlRejection {
    pub fault: KeyserverUrlFault,
    pub message: String,
}

impl KeyserverUrlRejection {
    pub fn is_temporary(&self) -> bool {
        self.fault == KeyserverUrlFault::Temporary
    }
}

impl std::fmt::Display for KeyserverUrlRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for KeyserverUrlRejection {}

impl From<(GuardFail, String)> for KeyserverUrlRejection {
    fn from((fail, message): (GuardFail, String)) -> Self {
        let fault = match fail {
            GuardFail::Config => KeyserverUrlFault::Permanent,
            GuardFail::Unreachable => KeyserverUrlFault::Temporary,
        };
        Self { fault, message }
    }
}

/// The key-service URL checks that need no DNS lookup: `https`, a host, a valid port, and
/// no literal invalid address (unspecified, multicast, broadcast, Class E). Every rejection is
/// [`KeyserverUrlFault::Permanent`]. For a factory build, which no Stop can reach: the host
/// lookup (and its guard) runs at the first query, on the source's worker. That query is
/// Stop-aware (`ctx.halt()`, ST-K1b, J10); this static check itself opens no socket.
pub fn check_keyserver_url_static(url: &str) -> Result<(), KeyserverUrlRejection> {
    let (host, _) = split_authority(&normalise_url(url)).map_err(KeyserverUrlRejection::from)?;
    let literal = host.trim_start_matches('[').trim_end_matches(']');
    match literal.parse::<IpAddr>() {
        Ok(ip) if is_blocked_ip(ip) => Err(KeyserverUrlRejection::from((
            GuardFail::Config,
            format!("refusing to connect to invalid address {ip}"),
        ))),
        _ => Ok(()),
    }
}

/// [`validate_keyserver_url`] with a typed verdict: [`KeyserverUrlFault::Temporary`] only when
/// the host lookup failed, so a caller can keep the source and retry at request time.
pub fn check_keyserver_url(url: &str) -> Result<(), KeyserverUrlRejection> {
    resolve_and_guard(&normalise_url(url))
        .map(|_| ())
        .map_err(Into::into)
}

// ureq's `ResolvedSocketAddrs` is a fixed 16-slot array; `push`ing a 17th
// address panics (out of bounds) on a host with many A records. Keep the
// first 16 — each already validated by `resolve_and_guard`.
const MAX_PINNED_ADDRS: usize = 16;

// The pinned-address resolver behind `hardened_agent`. Must be wired via `Agent::with_parts` —
// `new_with_config` silently keeps live DNS and reopens the rebind window.
#[derive(Debug)]
struct PinnedResolver(Vec<SocketAddr>);

impl Resolver for PinnedResolver {
    fn resolve(
        &self,
        _uri: &Uri,
        _config: &Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let mut out = self.empty();
        for addr in self.0.iter().take(MAX_PINNED_ADDRS) {
            out.push(*addr);
        }
        if out.is_empty() {
            // The trait's contract: at least one address, or this error.
            return Err(ureq::Error::HostNotFound);
        }
        Ok(out)
    }
}

// Per spec, stop-design-v5 T17: "**60 s + body / 256 KiB/s (D3)**". `request_bytes` is all
// that was written for the request: the body plus a few hundred header bytes.
fn first_byte_budget(idle: Duration, request_bytes: u64) -> Duration {
    let micros = u128::from(request_bytes) * 1_000_000 / u128::from(FIRST_BYTE_RATE);
    idle.saturating_add(Duration::from_micros(
        u64::try_from(micros).unwrap_or(u64::MAX),
    ))
}

// Per spec, stop-design-v5 §2.7: "a ureq connector chained after `DefaultConnector` that
// re-arms a rolling per-read and per-write idle bound". It owns every bound after connect.
#[derive(Debug)]
struct IdleConnector {
    idle: Duration,
}

impl<In: Transport> Connector<In> for IdleConnector {
    type Out = IdleTransport<In>;

    fn connect(
        &self,
        _details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        if let Some(inner) = &chained {
            let wire = on_wire(|w| w.connected = true);
            tracing::info!(
                target: "freemkv::keysource",
                phase = "keyserver_post",
                tls = inner.is_tls(),
                elapsed_ms = wire.elapsed_ms(),
                "connected to the key service"
            );
        }
        Ok(chained.map(|inner| IdleTransport {
            inner,
            idle: self.idle,
            request_bytes: 0,
            awaiting_reply: false,
        }))
    }
}

/// A transport whose every write and read gets a fresh stall bound (T16), except the wait
/// for a reply's first byte, which gets the upload-scaled budget (T17).
#[derive(Debug)]
struct IdleTransport<In> {
    inner: In,
    idle: Duration,
    /// Bytes written for the request now awaiting its reply.
    request_bytes: u64,
    /// A request was written and no reply byte has arrived yet.
    awaiting_reply: bool,
}

thread_local! {
    // Liveness for the query in flight on THIS thread (§2.7, T29), bumped by
    // IdleTransport on every byte moved. Thread-local: ureq's cached Agent
    // reuses one connector across queries whose ctx.progress() differs.
    static ACTIVE_QUERY_PROGRESS: std::cell::RefCell<Option<Liveness>> =
        const { std::cell::RefCell::new(None) };
}

/// How far the request in flight on this thread got: what tells a refused connection from
/// a cut upload from an answer that never came.
#[derive(Debug, Clone, Copy, Default)]
struct Wire {
    started: Option<std::time::Instant>,
    /// The body's size; the headers sent with it are not counted.
    body_bytes: u64,
    /// A new connection was made, TLS included.
    connected: bool,
    /// Bytes written, headers included.
    sent: u64,
    /// The first byte of the answer arrived. Set above TLS: a handshake is no answer.
    answered: bool,
    /// The connection ended or failed while the answer was read.
    ended: bool,
}

thread_local! {
    static WIRE: std::cell::Cell<Wire> = const {
        std::cell::Cell::new(Wire {
            started: None,
            body_bytes: 0,
            connected: false,
            sent: 0,
            answered: false,
            ended: false,
        })
    };
}

// Changes this thread's `Wire` and returns it as it then is.
fn on_wire(change: impl FnOnce(&mut Wire)) -> Wire {
    WIRE.with(|cell| {
        let mut w = cell.get();
        change(&mut w);
        cell.set(w);
        w
    })
}

/// Upload progress is logged once per this many bytes.
const UPLOAD_LOG_STEP: u64 = 1024 * 1024;

impl Wire {
    fn elapsed_ms(&self) -> u64 {
        self.started.map_or(0, |t| t.elapsed().as_millis() as u64)
    }

    // A pooled connection is used without a new `connect`, so bytes sent prove one too.
    fn was_connected(&self) -> bool {
        self.connected || self.sent > 0
    }

    // Where a failed request stopped, for the log.
    fn stage(&self) -> &'static str {
        match self {
            w if !w.was_connected() => "connecting",
            w if w.answered => "reading the answer",
            w if w.sent < w.body_bytes => "uploading the request",
            _ => "waiting for the answer",
        }
    }

    // The upload's log lines for a write of `amount` bytes, already counted in `sent`.
    fn log_upload(&self, amount: u64) {
        let before = self.sent.saturating_sub(amount);
        if self.body_bytes == 0 || before >= self.body_bytes {
            return;
        }
        if self.sent >= self.body_bytes {
            tracing::info!(
                target: "freemkv::keysource",
                phase = "keyserver_post",
                body_bytes = self.body_bytes,
                elapsed_ms = self.elapsed_ms(),
                "request uploaded; waiting for the key service's answer"
            );
        } else if before / UPLOAD_LOG_STEP != self.sent / UPLOAD_LOG_STEP {
            tracing::debug!(
                target: "freemkv::keysource",
                phase = "keyserver_post",
                sent_bytes = self.sent,
                body_bytes = self.body_bytes,
                elapsed_ms = self.elapsed_ms(),
                "uploading to the key service"
            );
        }
    }
}

// Bump this thread's active query Liveness, if `PostJob::post` set one; a no-op
// off a worker thread (or with no ctx.progress()).
fn bump_active_progress() {
    ACTIVE_QUERY_PROGRESS.with(|p| {
        if let Some(progress) = p.borrow().as_ref() {
            progress.bump();
        }
    });
}

// ureq hands an unconfigured phase `NotHappening`; the tighter of that and `bound` wins.
fn within(timeout: NextTimeout, bound: Duration) -> NextTimeout {
    let bound = UreqDuration::Exact(bound);
    NextTimeout {
        after: if timeout.after < bound {
            timeout.after
        } else {
            bound
        },
        ..timeout
    }
}

impl<In: Transport> Transport for IdleTransport<In> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.inner.buffers()
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        // T16: "60 s with no bytes written"; the first write after a reply starts a request.
        if !self.awaiting_reply {
            self.awaiting_reply = true;
            self.request_bytes = 0;
        }
        self.request_bytes = self.request_bytes.saturating_add(amount as u64);
        let result = self
            .inner
            .transmit_output(amount, within(timeout, self.idle));
        // §2.7, T29: "bumps it on every byte moved."
        if result.is_ok() && amount > 0 {
            bump_active_progress();
            on_wire(|w| w.sent = w.sent.saturating_add(amount as u64)).log_upload(amount as u64);
        }
        result
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        // T17 until the reply's first byte, then T16: "60 s with no bytes read".
        let bound = if self.awaiting_reply {
            first_byte_budget(self.idle, self.request_bytes)
        } else {
            self.idle
        };
        let result = self.inner.await_input(within(timeout, bound));
        if !matches!(result, Ok(true)) {
            on_wire(|w| w.ended = true);
        }
        let progressed = result?;
        if progressed {
            if self.awaiting_reply {
                let wire = on_wire(|w| w.answered = true);
                tracing::info!(
                    target: "freemkv::keysource",
                    phase = "keyserver_post",
                    sent_bytes = wire.sent,
                    elapsed_ms = wire.elapsed_ms(),
                    "the key service started to answer"
                );
            }
            self.awaiting_reply = false;
            // §2.7, T29: "bumps it on every byte moved."
            bump_active_progress();
        }
        Ok(progressed)
    }

    fn is_open(&mut self) -> bool {
        self.inner.is_open()
    }

    fn is_tls(&self) -> bool {
        self.inner.is_tls()
    }
}

/// Build a ureq agent that follows zero redirects (so a public URL can't
/// 30x-redirect to an internal host) and pins DNS resolution to `pinned`
/// (the addresses already validated by [`resolve_and_guard`]).
fn hardened_agent(pinned: Vec<SocketAddr>) -> ureq::Agent {
    hardened_agent_with(pinned, IDLE_TIMEOUT)
}

// `hardened_agent` with a caller-chosen idle bound, so the stall rules are testable at scale.
// Per spec, stop-design-v5 §2.7: "There is **no total cap.**" — no phase total is configured.
fn hardened_agent_with(pinned: Vec<SocketAddr>, idle: Duration) -> ureq::Agent {
    let config = Config::builder()
        .max_redirects(0)
        .timeout_connect(Some(CONNECT_TIMEOUT))
        // Never the env proxy: PinnedResolver would also answer the proxy's lookup with the key
        // service's address, so with HTTP(S)_PROXY/ALL_PROXY set every key lookup failed.
        .proxy(None)
        .build();
    // `with_parts`, never `new_with_config` — see [`PinnedResolver`].
    ureq::Agent::with_parts(
        config,
        DefaultConnector::new().chain(IdleConnector { idle }),
        PinnedResolver(pinned),
    )
}

// Where `addrs` lead, for the log: a filter that answers the service's name with this machine
// or the local network makes every connection fail at once.
fn address_kinds(addrs: &[SocketAddr]) -> String {
    let kind = |ip: IpAddr| match ip.to_canonical() {
        ip if ip.is_loopback() => "this machine",
        ip if ip.is_unspecified() => "unspecified",
        IpAddr::V4(v4) if v4.is_private() || v4.is_link_local() => "local network",
        // RFC 6598 shared space: a carrier's NAT, or a VPN such as Tailscale.
        IpAddr::V4(v4) if v4.octets()[0] == 100 && v4.octets()[1] & 0xc0 == 64 => {
            "carrier NAT or VPN"
        }
        IpAddr::V6(v6) if v6.is_unique_local() || v6.is_unicast_link_local() => "local network",
        _ => "internet",
    };
    let mut kinds: Vec<&str> = addrs.iter().map(|a| kind(a.ip())).collect();
    kinds.sort_unstable();
    kinds.dedup();
    kinds.join(", ")
}

#[cfg(test)]
type TestResolve = Arc<dyn Fn() -> Result<Vec<SocketAddr>, (GuardFail, String)> + Send + Sync>;

// Test seam: replaces the host lookup and the POST target, so a loopback stub can play the service.
#[cfg(test)]
#[derive(Clone)]
struct TestNet {
    resolve: TestResolve,
    post_url: String,
    idle: Duration,
}

// Per spec, stop-design-v5 §2.7: "a worker capped at 4 per host … When the cap is full, the
// caller waits halt-aware for a slot (D4)." A slot is freed only when its worker ends.
static QUERY_INFLIGHT: Mutex<BTreeMap<String, usize>> = Mutex::new(BTreeMap::new());

/// One of a host's [`MAX_QUERY_WORKERS_PER_HOST`] worker slots, released on drop.
struct QuerySlot(String);

impl Drop for QuerySlot {
    fn drop(&mut self) {
        let mut inflight = QUERY_INFLIGHT.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = inflight.get_mut(&self.0) {
            *n -= 1;
            if *n == 0 {
                inflight.remove(&self.0);
            }
        }
    }
}

// A slot for `host`, or `None` while all of them are taken.
fn try_query_slot(host: &str) -> Option<QuerySlot> {
    let mut inflight = QUERY_INFLIGHT.lock().unwrap_or_else(|e| e.into_inner());
    let n = inflight.entry(host.to_owned()).or_insert(0);
    if *n >= MAX_QUERY_WORKERS_PER_HOST {
        return None;
    }
    *n += 1;
    Some(QuerySlot(host.to_owned()))
}

fn acquire_query_slot(host: &str, halt: &Halt) -> Result<QuerySlot, Error> {
    loop {
        if halt.is_cancelled() {
            return Err(Error::Halted);
        }
        if let Some(slot) = try_query_slot(host) {
            return Ok(slot);
        }
        std::thread::sleep(WORKER_POLL_SLICE);
    }
}

// The key a URL's worker slots are counted under. One with no parsable host still gets slots
// (keyed by the URL); its worker then fails the address guard at once.
fn slot_host(url: &str) -> String {
    split_authority(url)
        .map(|(host, _)| host)
        .unwrap_or_else(|_| url.to_owned())
}

// Queries holding a worker slot for `host` right now.
#[cfg(test)]
fn query_slots_in_flight(host: &str) -> usize {
    let inflight = QUERY_INFLIGHT.lock().unwrap_or_else(|e| e.into_inner());
    inflight.get(host).copied().unwrap_or(0)
}

/// What a worker hands back: the source's answer and the reachability of its POST, if any.
type WorkerOutcome = (Result<Vec<UnitKey>, Error>, Option<DecodeReachability>);

// Runs `work` (DNS + POST) on a worker in one of `host`'s slots. Per spec, stop-design-v5
// §2.7: "The caller never blocks inside ureq"; on Stop it returns `Halted` within a slice.
fn run_on_worker(
    host: &str,
    halt: &Halt,
    work: impl FnOnce() -> WorkerOutcome + Send + 'static,
) -> Result<Vec<UnitKey>, Error> {
    let waited = std::time::Instant::now();
    let slot = acquire_query_slot(host, halt)?;
    tracing::info!(target: "freemkv::keysource", phase = "keyserver_slot", waited_ms = waited.elapsed().as_millis() as u64, "key-service connection slot acquired");
    let (tx, rx) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("keysource-online".into())
        .spawn(move || {
            // Held until the worker ends on its own, even after the caller has gone.
            let _slot = slot;
            let _ = tx.send(work());
        });
    if spawned.is_err() {
        tracing::warn!(
            target: "freemkv::keysource",
            phase = "keyserver_post",
            "could not start the key-service worker; the service was not asked"
        );
        return Err(Error::KeyServiceUnavailable);
    }
    loop {
        if halt.is_cancelled() {
            // Per spec, stop-design-v5 §2.7: "On Stop, the call returns `Halted` and records
            // nothing." The worker is abandoned; its answer is dropped with the channel.
            return Err(Error::Halted);
        }
        match rx.recv_timeout(WORKER_POLL_SLICE) {
            Ok((answer, reachability)) => {
                // "Reachability is recorded on the caller's thread, and only when the
                // worker's result arrives" (stop-design-v5 §2.7).
                if let Some(outcome) = reachability {
                    record_decode_reachability(outcome);
                }
                return answer;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                tracing::warn!(
                    target: "freemkv::keysource",
                    phase = "keyserver_post",
                    "the key-service worker ended without an answer"
                );
                return Err(Error::KeyServiceUnavailable);
            }
        }
    }
}

/// The disc's encrypted title keys, read on the caller's thread for the worker's VUK path.
struct TitleKeysCtx(Option<Vec<[u8; 16]>>);

impl ResolveCtx for TitleKeysCtx {
    fn disc_hash(&self) -> &str {
        ""
    }
    fn title(&self) -> Option<&str> {
        None
    }
    fn vid(&self) -> Option<libfreemkv::aacs::types::Vid> {
        None
    }
    fn mkb(&self) -> Result<&[u8], Error> {
        Ok(&[])
    }
    fn enc_title_keys(&self) -> Result<&[[u8; 16]], Error> {
        self.0.as_deref().ok_or(Error::AacsKeyRead)
    }
    fn samples(&self, _n: usize) -> Result<Vec<Vec<u8>>, Error> {
        Ok(Vec::new())
    }
}

type AgentCache = Arc<Mutex<Option<(Vec<SocketAddr>, Arc<ureq::Agent>)>>>;

pub struct OnlineSource {
    base_url: String,
    secret: String,
    /// The last agent built, with the address set (sorted, deduped — an order-insensitive SET
    /// KEY) it was pinned to. Reused only when a fresh resolve + SSRF-guard of the host yields
    /// the identical address set, so the anti-rebinding guarantee is untouched: only the pooled
    /// TLS connection is reused, never a stale, un-reguarded address.
    agent: AgentCache,
    /// KU-K1 (J15): whether the most recent `query` failure was transport-class
    /// (`DecodeReachability::Transport`). Reset on every success.
    last_failure_transport: AtomicBool,
    /// Set once the connection test has followed a 404 to a key request.
    token_checked: Arc<AtomicBool>,
    /// The UTC day, which ends a host-certificate session; the tests move it.
    utc_day: fn() -> u64,
    #[cfg(test)]
    test_net: Option<TestNet>,
}

// The agent pinned to `pinned`: the cached one when the address SET is unchanged, else a fresh
// one. Poisoning is recovered from, so one panic cannot fail every later key request.
fn pinned_agent(
    cache: &Mutex<Option<(Vec<SocketAddr>, Arc<ureq::Agent>)>>,
    pinned: Vec<SocketAddr>,
) -> Arc<ureq::Agent> {
    let key = {
        let mut k = pinned.clone();
        k.sort();
        k.dedup();
        k
    };
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((cached_key, agent)) = guard.as_ref()
        && *cached_key == key
    {
        return agent.clone();
    }
    let agent = Arc::new(hardened_agent(pinned));
    *guard = Some((key, agent.clone()));
    agent
}

impl OnlineSource {
    /// `base_url` and `secret` are taken as [`clean_pasted`] leaves them; an `https` scheme
    /// may be written in any case.
    pub fn new(base_url: impl Into<String>, secret: impl Into<String>) -> Self {
        let (pasted_url, pasted_secret) = (base_url.into(), secret.into());
        let (base_url, secret) = (clean_pasted(&pasted_url), clean_pasted(&pasted_secret));
        if base_url != pasted_url || secret != pasted_secret {
            tracing::info!(
                target: "freemkv::keysource",
                url_bytes_removed = pasted_url.len() - base_url.len(),
                token_bytes_removed = pasted_secret.len() - secret.len(),
                "removed spaces, line breaks or invisible characters pasted with the \
                 key-service URL or token"
            );
        }
        Self {
            base_url: normalise_url(&base_url),
            secret,
            agent: Arc::new(Mutex::new(None)),
            last_failure_transport: AtomicBool::new(false),
            token_checked: Arc::default(),
            utc_day: today_utc,
            #[cfg(test)]
            test_net: None,
        }
    }

    #[cfg(test)]
    fn agent_for(&self, pinned: Vec<SocketAddr>) -> Arc<ureq::Agent> {
        pinned_agent(&self.agent, pinned)
    }

    // The configured service, as a worker needs it.
    fn endpoint(&self) -> Endpoint {
        Endpoint {
            url: self.base_url.clone(),
            secret: self.secret.clone(),
            agents: self.agent.clone(),
            #[cfg(test)]
            test_net: self.test_net.clone(),
        }
    }

    // Refuses a URL or token no request can be made with, before anything is read or sent.
    fn check_config(&self) -> Result<(), Error> {
        // The body carries base64 key material and, when configured, a replayable bearer
        // token: never over plaintext.
        if !self.base_url.starts_with("https://") {
            tracing::error!(
                target: "freemkv::keysource",
                error_code = Error::KeyServiceUrlInvalid.code(),
                "key-service URL is not https:// — refusing to send key material \
                 and credentials in cleartext; the service was NOT asked about this disc \
                 (fix the URL scheme), which is not the same as this disc having no key"
            );
            return Err(Error::KeyServiceUrlInvalid);
        }
        if !token_is_sendable(&self.secret) {
            tracing::error!(
                target: "freemkv::keysource",
                error_code = Error::KeyServiceTokenInvalid.code(),
                token_chars = self.secret.chars().count(),
                bad_chars = self.secret.chars().filter(|c| !c.is_ascii_graphic()).count(),
                "key-service token holds characters no token has (a space or a non-ASCII \
                 character); the service was NOT asked (paste the token again)"
            );
            return Err(Error::KeyServiceTokenInvalid);
        }
        Ok(())
    }

    /// Sends the service a small request with the token and no disc data. `Err` is the
    /// failure a rip would get; the service must know the request to confirm the token.
    pub fn test_connection(&self) -> Result<KeyserverAnswer, Error> {
        tracing::info!(
            target: "freemkv::keysource",
            url_chars = self.base_url.chars().count(),
            has_token = !self.secret.is_empty(),
            token_chars = self.secret.len(),
            "testing the key-service connection"
        );
        self.check_config()?;
        let job = PostJob {
            endpoint: self.endpoint(),
            body: serde_json::json!({ "check": true }),
            title_keys: TitleKeysCtx(None),
            halt: Halt::new(),
            progress: None,
            token_checked: self.token_checked.clone(),
        };
        let answer = job
            .send()
            .and_then(|(sent, elapsed_ms)| interpret_check(sent, elapsed_ms));
        // A test asks about no disc, so it leaves no verdict for the next lookup to read.
        clear_decode_reachability();
        answer
    }

    // The server-resolved Unit Keys for this disc: one round-trip, returning a terminal `UK` or
    // a `VUK` derived locally. `Ok`/`Err` draw the miss-vs-outage distinction; `halt` stops it.
    fn query_with(&self, ctx: &dyn ResolveCtx, halt: &Halt) -> Result<Vec<UnitKey>, Error> {
        // Reset the per-thread decode-reachability slot so it reflects ONLY this
        // query afterwards: `Some(..)` once a POST answers/transport-fails, `None`
        // if we short-circuit before the network. See `take_last_decode_reachability`.
        clear_decode_reachability();
        // No configured service: nothing to resolve.
        if self.base_url.is_empty() {
            return Ok(Vec::new());
        }
        self.check_config()?;
        // A pending Stop returns before any disc material is read or encoded (up to 64 MiB).
        if halt.is_cancelled() {
            return Err(Error::Halted);
        }
        let mkb = ctx.mkb().unwrap_or(&[]);
        // No-URL / bad-URL / over-cap-or-under-sampled draw three different verdicts.
        if mkb.len() > MAX_MKB_BYTES {
            tracing::warn!(
                target: "freemkv::keysource",
                mkb_len = mkb.len(),
                cap = MAX_MKB_BYTES,
                "MKB exceeds the key-service forward cap; skipping the online source for this disc (no key from online)"
            );
            return Ok(Vec::new());
        }
        // Prove the minimum by TYPE: `DecodeSampleSet` only exists with >=
        // MIN_SAMPLE_UNITS units, so the request can't be built under-sized
        // (too few risks the service matching an incidental unit — FMTS).
        let gathered = ctx.samples(64).unwrap_or_default();
        let n = gathered.len();
        let Some(samples) = DecodeSampleSet::new(gathered) else {
            tracing::info!(
                target: "freemkv::keysource",
                samples = n,
                min = MIN_SAMPLE_UNITS,
                "too few content samples for a reliable online key request; skipping the online source"
            );
            return Ok(Vec::new());
        };
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut body = serde_json::json!({
            // Raw Unit_Key_RO.inf, verbatim — the server does its own parse /
            // derivation, so it needs the unparsed blob (not enc_title_keys).
            "inf_b64": b64.encode(ctx.unit_key_ro()),
            "mkb_b64": b64.encode(mkb),
        });
        if let Some(vid) = ctx.vid() {
            body["vid_b64"] = serde_json::Value::String(b64.encode(vid.0));
        }
        // Encrypted-content samples for server-side ciphertext validation (already
        // gathered + minimum-checked above).
        body["units_b64"] = serde_json::Value::Array(
            samples
                .units()
                .iter()
                .map(|u| serde_json::Value::String(b64.encode(u)))
                .collect(),
        );
        // The disc's own title (UDF/ISO volume id), plain text. The key service
        // catalogs it by disc_hash (its disc-titles.json) — independent of keydb.
        if let Some(label) = ctx.title().map(str::trim)
            && !label.is_empty()
        {
            body["title"] = serde_json::Value::String(label.to_string());
        }
        tracing::info!(
            target: "freemkv::keysource",
            phase = "keyserver_request",
            key_file_bytes = ctx.unit_key_ro().len(),
            mkb_bytes = mkb.len(),
            samples = n,
            url_chars = self.base_url.chars().count(),
            has_vid = ctx.vid().is_some(),
            has_token = !self.secret.is_empty(),
            token_chars = self.secret.len(),
            "key-service request prepared"
        );
        // Everything below touches the network, so it runs on a worker; the body and the
        // title keys (for a VUK reply) are read here, on the caller's thread.
        let job = PostJob {
            endpoint: self.endpoint(),
            body,
            title_keys: TitleKeysCtx(ctx.enc_title_keys().ok().map(<[_]>::to_vec)),
            halt: halt.clone(),
            progress: ctx.progress().cloned(),
            token_checked: self.token_checked.clone(),
        };
        run_on_worker(&slot_host(&self.base_url), halt, move || job.run())
    }

    // KU-K1 (J15): classify the query just finished, from a PEEK (never a
    // `take`) at the slot — a caller downstream of `resolve` (freemkv-library's
    // server) still needs to read the same verdict once (`query_with` clears it).
    fn record_last_failure_transport(&self, result: &Result<Vec<UnitKey>, Error>) {
        let transport = result.is_err()
            && LAST_DECODE_REACHABILITY.with(|c| c.get()) == Some(DecodeReachability::Transport);
        self.last_failure_transport
            .store(transport, Ordering::Relaxed);
    }
}

/// Where a request goes and with what token, for a GET and a POST alike.
#[derive(Clone)]
struct Endpoint {
    url: String,
    secret: String,
    agents: AgentCache,
    #[cfg(test)]
    test_net: Option<TestNet>,
}

impl Endpoint {
    // Resolve + SSRF-guard the host just before the request and pin the validated addresses, so
    // a DNS rebind after config time can't redirect it to an internal host. Also the URL to ask.
    fn guarded_agent(&self) -> Result<(Arc<ureq::Agent>, String), GuardFail> {
        #[cfg(test)]
        let guarded = match &self.test_net {
            Some(t) => (t.resolve)(),
            None => resolve_and_guard(&self.url),
        };
        #[cfg(not(test))]
        let guarded = {
            let t0 = Instant::now();
            let g = resolve_and_guard(&self.url);
            // Count and kind only: the addresses themselves are never logged.
            tracing::info!(
                target: "freemkv::keysource",
                phase = "keyserver_dns",
                ok = g.is_ok(),
                addrs = g.as_ref().map(|a| a.len()).unwrap_or(0),
                kinds = %g.as_ref().map(|a| address_kinds(a)).unwrap_or_default(),
                ipv6 = g.as_ref().map_or(0, |a| a.iter().filter(|a| a.is_ipv6()).count()),
                elapsed_ms = t0.elapsed().as_millis() as u64,
                "key-service host lookup finished"
            );
            g
        };
        // The reason's text names the address, so it goes no further.
        let pinned = guarded.map_err(|(fail, _)| fail)?;
        #[cfg(test)]
        if let Some(t) = &self.test_net {
            let agent = Arc::new(hardened_agent_with(pinned, t.idle));
            return Ok((agent, t.post_url.clone()));
        }
        Ok((pinned_agent(&self.agents, pinned), self.url.clone()))
    }

    // `request` with the token, when there is one.
    fn authorised<B>(&self, request: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
        match bearer_header(&self.secret) {
            Some(value) => request.header("Authorization", &value),
            None => request,
        }
    }
}

/// One key-service round-trip, owned so it can run on a worker thread.
struct PostJob {
    endpoint: Endpoint,
    body: serde_json::Value,
    title_keys: TitleKeysCtx,
    /// The caller's Stop, re-checked after the lookup, before anything is sent.
    halt: Halt,
    /// §2.7, T29: bumped on every body byte moved and at answer; held `busy()`
    /// for the call's duration. `None` when the ctx carries no `Liveness`.
    progress: Option<Liveness>,
    /// The source's `token_checked`.
    token_checked: Arc<AtomicBool>,
}

impl PostJob {
    // DNS + address guard + POST + reply, on the worker. The reachability it records lands in
    // this thread's slot and is handed back for the caller to record on its own.
    fn run(self) -> WorkerOutcome {
        // §2.1 bullet 3: "The K1 worker holds busy() while a key-service call is
        // in flight" — held for the worker's whole run, including past a Stop
        // the caller already gave up on (the worker still runs to its own bound).
        let _busy = self.progress.as_ref().map(Liveness::busy);
        ACTIVE_QUERY_PROGRESS.with(|p| *p.borrow_mut() = self.progress.clone());
        let answer = self.post();
        (answer, take_last_decode_reachability())
    }

    fn post(mut self) -> Result<Vec<UnitKey>, Error> {
        let (sent, elapsed_ms) = self.send()?;
        let not_found = matches!(sent, Err(ureq::Error::StatusCode(404)));
        let answer = interpret_reply(sent, &self.title_keys, elapsed_ms);
        if not_found {
            self.check_token_after_404();
        }
        answer
    }

    // A rejected token can get the same 404 as an unknown disc, so the connection test is
    // sent, once per source. It only logs: the miss and its reachability stand.
    fn check_token_after_404(&mut self) {
        if self.halt.is_cancelled() || self.token_checked.swap(true, Ordering::Relaxed) {
            return;
        }
        self.body = serde_json::json!({ "check": true });
        let reachability = LAST_DECODE_REACHABILITY.with(std::cell::Cell::get);
        let checked = self
            .send()
            .and_then(|(sent, elapsed_ms)| interpret_check(sent, elapsed_ms));
        LAST_DECODE_REACHABILITY.with(|c| c.set(reachability));
        match checked {
            Ok(KeyserverAnswer::TokenAccepted) => tracing::info!(
                target: "freemkv::keysource",
                phase = "keyserver_post",
                "the key service accepted the token: it has no key for this disc"
            ),
            Ok(KeyserverAnswer::TokenNotConfirmed(status)) => tracing::warn!(
                target: "freemkv::keysource",
                phase = "keyserver_post",
                http_status = status,
                "the key service did not confirm the token, so a missing, wrong or expired \
                 token may be why it gave no key (or it does not know the connection test)"
            ),
            // A Stop: the caller has its own `Halted`.
            Err(Error::Halted) => {}
            Err(e @ Error::KeyServiceUnauthorized) => tracing::warn!(
                target: "freemkv::keysource",
                phase = "keyserver_post",
                error_code = e.code(),
                has_token = !self.endpoint.secret.is_empty(),
                "the key service rejected the token, so a missing, wrong or expired token is \
                 the likely reason it gave no key; the answer stays \"no key\""
            ),
            Err(e) => tracing::warn!(
                target: "freemkv::keysource",
                phase = "keyserver_post",
                error_code = e.code(),
                "the token could not be tested after the 404; the answer stays \"no key\""
            ),
        }
    }

    // The round-trip and how long it took; `Err` when nothing was sent. The caller has passed
    // `OnlineSource::check_config`.
    fn send(&self) -> Result<(Sent, u64), Error> {
        let (agent, url) = match self.endpoint.guarded_agent() {
            Ok(ready) => ready,
            // Did-not-RESOLVE is the service unreachable, not a bad URL.
            Err(GuardFail::Unreachable) => {
                // Never answered, so a transport-class outcome, like a refused connection.
                record_decode_reachability(DecodeReachability::Transport);
                tracing::warn!(
                    target: "freemkv::keysource",
                    phase = "keyserver_post",
                    error_code = Error::KeyServiceHostNotFound.code(),
                    "key-service host did not resolve (DNS failure or timeout); \
                     the service is unreachable, not out of keys"
                );
                return Err(Error::KeyServiceHostNotFound);
            }
            Err(GuardFail::Config) => {
                // Log THAT the URL was rejected, never WHY (the message names the address).
                // `error!` + `Err`, not `Ok(empty)`
                tracing::error!(
                    target: "freemkv::keysource",
                    phase = "keyserver_post",
                    error_code = Error::KeyServiceUrlInvalid.code(),
                    "key-service URL failed the address guard — the service was NOT asked about this disc; \
                     this is a standing misconfiguration (fix the URL), not a disc without a key"
                );
                return Err(Error::KeyServiceUrlInvalid);
            }
        };
        let req = self.endpoint.authorised(agent.post(&url));
        // A caller stopped during the lookup has gone: never connect or send the key material
        // and token, so a reopen's query is the only one the service ever sees.
        if self.halt.is_cancelled() {
            return Err(Error::Halted);
        }
        // Begin/end around the round-trip, bounded only by the stall bounds of
        // `hardened_agent`. SECURITY: never log `body` — it carries base64 key material.
        let body = self.body.to_string();
        tracing::info!(
            target: "freemkv::keysource",
            phase = "keyserver_post",
            body_bytes = body.len(),
            "begin"
        );
        let post_t0 = std::time::Instant::now();
        on_wire(|w| {
            *w = Wire {
                started: Some(post_t0),
                body_bytes: body.len() as u64,
                ..Wire::default()
            };
        });
        let sent = req
            .header("Content-Type", "application/json")
            .send(body.as_bytes());
        Ok((sent, post_t0.elapsed().as_millis() as u64))
    }
}

/// What the HTTP client made of one request.
type Sent = Result<ureq::http::Response<ureq::Body>, ureq::Error>;

/// What a key service said to [`OnlineSource::test_connection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyserverAnswer {
    /// It accepted the token (HTTP 204).
    TokenAccepted,
    /// It answered with this HTTP status, which says nothing for certain about the token: a
    /// bad token, or a service that does not know the test request.
    TokenNotConfirmed(u16),
}

// The answer to a test request. Only the status counts; a body is not read.
fn interpret_check(sent: Sent, elapsed_ms: u64) -> Result<KeyserverAnswer, Error> {
    let status = match sent {
        Ok(r) => r.status().as_u16(),
        Err(ureq::Error::StatusCode(code)) => code,
        Err(e) => return Err(send_failure(&e, elapsed_ms)),
    };
    // A redirect is not followed: whatever is behind it saw neither request nor token.
    if matches!(status, 300..=399 | 401 | 403 | 429 | 500..=599) {
        return Err(http_failure(status, elapsed_ms));
    }
    let answer = match status {
        204 => KeyserverAnswer::TokenAccepted,
        code => KeyserverAnswer::TokenNotConfirmed(code),
    };
    tracing::info!(
        target: "freemkv::keysource",
        phase = "keyserver_post",
        http_status = status,
        elapsed_ms,
        ?answer,
        "key-service test answered"
    );
    Ok(answer)
}

/// The reachability outcome of a single online `/decode` POST — the raw signal
/// a caller needs to tell a *genuine no-key* (the service answered, e.g. a 200
/// with no entry or a definitive 422/404) from a *transient outage* (it did not
/// — transport failure or a 5xx) WITHOUT firing a second probe. Recorded per
/// thread by [`OnlineSource`] on every decode attempt; read (and cleared) with
/// [`take_last_decode_reachability`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeReachability {
    /// The service answered with this HTTP status — any 2xx/3xx/4xx/5xx,
    /// including a 200 no-key, a 404/422 ("licensed but unresolved"), a 429, or
    /// a 502. The caller maps the code to a verdict.
    Status(u16),
    /// No HTTP answer at all — connection refused, timeout, DNS/TLS failure, so
    /// the request was sent (or attempted) but nothing on the other end replied.
    Transport,
}

thread_local! {
    // The reachability of the most recent decode POST on THIS thread. A
    // thread-local (not a struct field) because resolution runs synchronously on
    // the caller's thread while `OnlineSource` is boxed behind `dyn KeySource`.
    static LAST_DECODE_REACHABILITY: std::cell::Cell<Option<DecodeReachability>> =
        const { std::cell::Cell::new(None) };
}

fn clear_decode_reachability() {
    LAST_DECODE_REACHABILITY.with(|c| c.set(None));
}

fn record_decode_reachability(outcome: DecodeReachability) {
    LAST_DECODE_REACHABILITY.with(|c| c.set(Some(outcome)));
}

/// Take — read and clear — the reachability outcome of the most recent online
/// `/decode` POST made ON THIS THREAD, or `None` if none reached the network (or its
/// answer's head was unreadable) since the last take (the online source was not attempted, or a
/// short-circuit path that never POSTed). Lets a caller classify a no-key result
/// from the REAL decode's HTTP outcome instead of a second, redundant probe.
pub fn take_last_decode_reachability() -> Option<DecodeReachability> {
    LAST_DECODE_REACHABILITY.with(std::cell::Cell::take)
}

/// Set this thread's decode-reachability slot, as a real decode POST would. Test hook (feature
/// `test-hooks`): lets a caller test its [`take_last_decode_reachability`] handling offline.
#[cfg(any(test, feature = "test-hooks"))]
pub fn set_last_decode_reachability(outcome: Option<DecodeReachability>) {
    LAST_DECODE_REACHABILITY.with(|c| c.set(outcome));
}

// Map a key-service HTTP status into the operator action it implies: 401/403 fix
// credentials, 429 back off, 5xx/408/425 wait, any other 3xx/4xx check the URL. None is
// "no key" (the definitive 404/422 misses are handled before this function).
fn classify_http_status(code: u16) -> Error {
    match code {
        401 | 403 => Error::KeyServiceUnauthorized,
        429 => Error::KeyServiceRateLimited,
        408 | 425 | 500..=599 => Error::KeyServiceServerError,
        // A redirect, or a request the other end does not know: a wrong URL, or no key
        // service behind it. Waiting changes nothing.
        _ => Error::KeyServiceBadReply,
    }
}

// Logs an HTTP status that is a failure of the service, and returns its error.
fn http_failure(code: u16, elapsed_ms: u64) -> Error {
    let err = classify_http_status(code);
    tracing::warn!(
        target: "freemkv::keysource",
        phase = "keyserver_post",
        http_status = code,
        error_code = err.code(),
        elapsed_ms,
        "key service returned an HTTP error; no ANSWER from online (not a missing key)"
    );
    err
}

// The error of a request that got no HTTP status, by what failed and how far it got.
fn classify_send_error(e: &ureq::Error, wire: Wire) -> Error {
    use std::io::ErrorKind;
    use ureq::Error as U;
    match e {
        // Refused by the HTTP client before a connection: the token was checked already.
        U::Http(_) | U::BadUri(_) | U::RequireHttpsOnly(_) => Error::KeyServiceUrlInvalid,
        U::HostNotFound => Error::KeyServiceHostNotFound,
        U::Tls(_) | U::Rustls(_) | U::TlsRequired => Error::KeyServiceTls,
        U::Timeout(_) if wire.was_connected() => Error::KeyServiceTimeout,
        // A compressed answer that is damaged, or that ends too early on a connection that
        // did not. One the network cut has the kind of the cut, and is judged by it below.
        U::Decompress(_, io)
            if io.kind() == ErrorKind::InvalidInput
                || (io.kind() == ErrorKind::UnexpectedEof && !wire.ended) =>
        {
            Error::KeyServiceBadReply
        }
        U::Io(io) | U::Decompress(_, io) => match io.kind() {
            // rustls reports a failed handshake (an untrusted certificate) and a later fault
            // of the secure connection through this one kind.
            ErrorKind::InvalidData if wire.answered => Error::KeyServiceBadReply,
            ErrorKind::InvalidData if !wire.was_connected() => Error::KeyServiceTls,
            ErrorKind::TimedOut if wire.was_connected() => Error::KeyServiceTimeout,
            _ => Error::KeyServiceUnavailable,
        },
        U::Protocol(_) | U::LargeResponseHeader(..) => Error::KeyServiceBadReply,
        // ureq's enum is non_exhaustive; what is left all means no connection, or a cut one.
        _ => Error::KeyServiceUnavailable,
    }
}

// What failed, for the log: the error's type names only, never a text that could hold the
// host, its address or a header.
fn failure_label(e: &ureq::Error) -> String {
    let names = |debug: String| -> String {
        debug
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '(')
            .take(80)
            .collect()
    };
    match e {
        ureq::Error::Io(io) => {
            let inner = io.get_ref().map(|i| names(format!("{i:?}")));
            let os = io.raw_os_error().map(|n| format!(" os={n}"));
            format!(
                "Io({:?}) {}{}",
                io.kind(),
                inner.unwrap_or_default(),
                os.unwrap_or_default()
            )
            .trim_end()
            .to_string()
        }
        // Which part of the request the HTTP client refused to send: its own text is not used.
        ureq::Error::Http(http) => {
            let part = if http.is::<ureq::http::header::InvalidHeaderValue>() {
                "token header"
            } else if http.is::<ureq::http::uri::InvalidUri>() {
                "URL"
            } else {
                "request"
            };
            format!("Http(invalid {part})")
        }
        other => names(format!("{other:?}")),
    }
}

// Logs a request that got no usable HTTP status, records it as unreachable unless it was
// never sent or was answered unreadably, and returns its error.
fn send_failure(e: &ureq::Error, elapsed_ms: u64) -> Error {
    let wire = on_wire(|_| ());
    let err = classify_send_error(e, wire);
    let never_sent = matches!(err, Error::KeyServiceUrlInvalid);
    // An unreadable answer is still an answer, so it is not retried as if none came.
    if !never_sent && !matches!(err, Error::KeyServiceBadReply) {
        record_decode_reachability(DecodeReachability::Transport);
    }
    let stage = if never_sent {
        "building the request (nothing was sent)"
    } else {
        wire.stage()
    };
    tracing::warn!(
        target: "freemkv::keysource",
        phase = "keyserver_post",
        error_code = err.code(),
        cause = %failure_label(e),
        stage,
        sent_bytes = wire.sent,
        body_bytes = wire.body_bytes,
        elapsed_ms,
        "key-service request failed; no ANSWER from online (not a missing key)"
    );
    err
}

// Logs and returns the error for a `UK` or `VUK` the client cannot read.
fn unreadable_key() -> Error {
    tracing::warn!(
        target: "freemkv::keysource",
        phase = "keyserver_post",
        error_code = Error::KeyServiceBadReply.code(),
        "key-service reply holds a key that cannot be read; no ANSWER from online"
    );
    Error::KeyServiceBadReply
}

// Turn the raw key-service POST outcome into this source's answer. Split
// out of `query` so the reply -> verdict mapping is testable WITHOUT a
// network. SECURITY: logs status/byte-count/labels only — never `body`.
fn interpret_reply(
    sent: Sent,
    ctx: &dyn ResolveCtx,
    elapsed_ms: u64,
) -> Result<Vec<UnitKey>, Error> {
    let mut resp = match sent {
        Ok(r) => {
            // The service answered — record its status for the reachability slot
            // (a 200/404/422 is "up"; a 5xx is "down"), read by the caller so a
            // no-key needs no second probe.
            let status = r.status().as_u16();
            record_decode_reachability(DecodeReachability::Status(status));
            // §2.7, T29: "bumps it ... at answer" — this IS the answer.
            bump_active_progress();
            // Redirects are not followed, so the service never looked the disc up.
            if (300..400).contains(&status) {
                return Err(http_failure(status, elapsed_ms));
            }
            r
        }
        Err(ureq::Error::StatusCode(code)) => {
            // A 4xx/5xx is still an ANSWER (§2.7, T29): record its status.
            bump_active_progress();
            record_decode_reachability(DecodeReachability::Status(code));
            // A definitive miss is an answer for these samples, not a dead source.
            // In particular, FMTS 422 means this phase is not held: the resolver
            // must still be able to ask the same source about the other phase.
            if matches!(code, 404 | 422) {
                tracing::info!(
                    target: "freemkv::keysource",
                    phase = "keyserver_post",
                    http_status = code,
                    elapsed_ms,
                    "{}",
                    if code == 422 {
                        "key service has no key for these samples"
                    } else {
                        "key service gave no key and no reason (404); some services answer \
                         this way to a missing, wrong or expired token"
                    }
                );
                return Ok(Vec::new());
            }
            // The other statuses demand different operator actions; collapsing them is why a
            // 502 was read as "no key".
            return Err(http_failure(code, elapsed_ms));
        }
        Err(e) => return Err(send_failure(&e, elapsed_ms)),
    };
    tracing::info!(
        target: "freemkv::keysource",
        phase = "keyserver_post",
        http_status = resp.status().as_u16(),
        elapsed_ms,
        "end"
    );
    // Bounded read: cap the body so a hostile server can't OOM the client.
    // Reading MAX_RESPONSE_BYTES+1 lets us detect (and reject) an over-cap body.
    let mut buf = Vec::new();
    let read = resp
        .body_mut()
        .as_reader()
        .take(MAX_RESPONSE_BYTES as u64 + 1)
        .read_to_end(&mut buf);
    if let Err(e) = read {
        // Per spec, stop-design-v5 T16: "no bytes moved" for 60 s → "`Transport` reachability".
        // A reply that stops mid-body never finished answering.
        return Err(send_failure(&ureq::Error::from(e), elapsed_ms));
    }
    if buf.len() > MAX_RESPONSE_BYTES {
        // Length only — never the body, which carries base64 key material. The question
        // went unanswered, so this is a source failure, not a miss.
        tracing::warn!(
            target: "freemkv::keysource",
            phase = "keyserver_post",
            error_code = Error::KeyServiceBadReply.code(),
            cap = MAX_RESPONSE_BYTES,
            "key-service reply was over the size cap; no ANSWER from online"
        );
        return Err(Error::KeyServiceBadReply);
    }
    let json: serde_json::Value = match serde_json::from_slice(&buf) {
        Ok(j) => j,
        Err(_) => {
            // Never log the parse error or payload (a serde message quotes
            // the offending input, i.e. key material). Unparseable is a
            // service bug, not "no key".
            tracing::warn!(
                target: "freemkv::keysource",
                phase = "keyserver_post",
                error_code = Error::KeyServiceBadReply.code(),
                reply_bytes = buf.len(),
                "key-service reply was not valid JSON; no ANSWER from online"
            );
            return Err(Error::KeyServiceBadReply);
        }
    };
    // `UK` or `VUK` is there but unreadable: a lack of keys is then the service's fault, not a
    // miss. `null` counts as not there.
    let mut malformed = false;
    // `UK` is an ARRAY of hex keys: the base Unit Key, or an ordered forensic-index set whose
    // position tags each key (i -> index i+1). A bare string is an older form.
    if let Some(uk) = json.get("UK").filter(|v| !v.is_null()) {
        let mut out = Vec::new();
        if let Some(s) = uk.as_str() {
            match parse_uk(s) {
                Some(k) => out.push(UnitKey::new(0, k)),
                None => malformed = true,
            }
        } else if let Some(arr) = uk.as_array() {
            // A forensic set is only usable COMPLETE (the mux trusts any
            // non-empty result as the whole set). Skipping a bad element
            // would silently omit an index, so reject the whole reply.
            let mut bad = false;
            for (i, v) in arr.iter().enumerate() {
                match v.as_str().and_then(parse_uk) {
                    Some(k) => out.push(UnitKey::new(i as u32, k)),
                    None => {
                        bad = true;
                        break;
                    }
                }
            }
            if bad {
                tracing::warn!(
                    target: "freemkv::keysource",
                    phase = "keyserver_post",
                    keys = arr.len(),
                    "key-service returned a malformed key in the UK set; rejecting the whole reply"
                );
                return Err(Error::KeyServiceBadReply);
            }
        } else {
            malformed = true;
        }
        if !out.is_empty() {
            tracing::info!(
                target: "freemkv::keysource",
                phase = "keyserver_post",
                keys = out.len(),
                "key service returned keys"
            );
            return Ok(out);
        }
    }
    // A VUK is derived to the terminal keys locally, via the disc's
    // encrypted title keys from the context — the library owns the crypto.
    if let Some(value) = json.get("VUK").filter(|v| !v.is_null()) {
        let Some(vuk) = value.as_str().and_then(parse_uk) else {
            return Err(unreadable_key());
        };
        match ctx.enc_title_keys() {
            Ok(enc) => return Ok(uks_from_vuk(&vuk, enc)),
            Err(_) => {
                // The SERVICE answered; the DISC's encrypted title keys are
                // what could not be read — a disc-side reason, not `Err` here.
                tracing::warn!(
                    target: "freemkv::keysource",
                    phase = "keyserver_post",
                    "key-service returned a VUK but the disc's encrypted title keys \
                     are unreadable; cannot derive unit keys"
                );
                return Ok(Vec::new());
            }
        }
    }
    if malformed {
        return Err(unreadable_key());
    }
    // A successful JSON reply with no key is also a definitive miss, like
    // 404/422 above. Keep it distinct from service failures such as a 502.
    tracing::info!(
        target: "freemkv::keysource",
        phase = "keyserver_post",
        "key service has no key for this disc"
    );
    Ok(Vec::new())
}

// Days since 1970-01-01 UTC.
fn today_utc() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 86_400)
}

// The `/hostcert` URL beside a configured `/decode` one, keeping a reverse proxy's prefix.
// `None` for any other path: the token is never sent to a guessed one.
fn host_cert_url(decode_url: &str) -> Option<String> {
    if decode_url.contains(['?', '#']) {
        return None;
    }
    let base = decode_url.strip_suffix("/decode")?;
    // What is left still has a host: in `https://decode` the word is the host itself.
    let (_, authority) = base.split_once("://")?;
    (!authority.is_empty()).then(|| format!("{base}/hostcert"))
}

/// The `/hostcert` URL and the token: what one session's answer belongs to.
type CertKey = (String, String);

/// This process's host-certificate answers, in memory only. Each call costs quota, so every
/// drive and scan shares them.
static HOST_CERTS: Mutex<BTreeMap<CertKey, CertSession>> = Mutex::new(BTreeMap::new());

/// What is known of one service and token on one UTC day.
struct CertSession {
    day: u64,
    /// A request got no answer, so the next one is the last.
    unanswered: bool,
    state: CertState,
}

enum CertState {
    /// The next scan that needs a certificate asks for it.
    Idle,
    InFlight(Arc<CertFlight>),
    /// Settled for the rest of the session: a certificate, or that there is none.
    Settled(Option<HostCert>),
}

/// One request for a certificate, shared by every caller that waits for it.
#[derive(Default)]
struct CertFlight {
    /// Callers waiting now: a request nobody waits for any more is not sent.
    waiting: AtomicUsize,
    outcome: OnceLock<CertOutcome>,
}

/// How a request for a certificate ended.
#[derive(Clone)]
enum CertOutcome {
    /// Nothing was sent, so it does not count as a request.
    NotSent,
    /// No answer, or a fault of the service's own: one more try in this session.
    Unanswered,
    /// The session's answer.
    Settled(Option<HostCert>),
}

/// Counts its caller in [`CertFlight::waiting`] until dropped.
struct CertWaiter<'a>(&'a CertFlight);

impl<'a> CertWaiter<'a> {
    fn on(flight: &'a CertFlight) -> Self {
        flight.waiting.fetch_add(1, Ordering::SeqCst);
        Self(flight)
    }
}

impl Drop for CertWaiter<'_> {
    fn drop(&mut self) {
        self.0.waiting.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The duty to make one request. Dropping it stores the outcome and wakes the waiters, also
/// when its worker never started or panicked.
struct CertRequest {
    key: CertKey,
    flight: Arc<CertFlight>,
    utc_day: fn() -> u64,
    outcome: CertOutcome,
}

impl CertRequest {
    fn run(mut self, endpoint: &Endpoint) {
        self.outcome = fetch_host_cert(endpoint, || self.may_send());
    }

    // Whether anyone still waits. From here on the request counts, even if the worker panics.
    fn may_send(&mut self) -> bool {
        if self.flight.waiting.load(Ordering::SeqCst) == 0 {
            return false;
        }
        self.outcome = CertOutcome::Unanswered;
        true
    }
}

impl Drop for CertRequest {
    fn drop(&mut self) {
        let outcome = std::mem::replace(&mut self.outcome, CertOutcome::NotSent);
        let mut sessions = HOST_CERTS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(session) = sessions.get_mut(&self.key) {
            session.state = match &outcome {
                CertOutcome::NotSent => CertState::Idle,
                CertOutcome::Unanswered if !session.unanswered => CertState::Idle,
                CertOutcome::Unanswered => CertState::Settled(None),
                CertOutcome::Settled(cert) => CertState::Settled(cert.clone()),
            };
            // The day of the answer, not of the question: a 429 just after midnight is
            // about the new day's quota.
            if !matches!(outcome, CertOutcome::NotSent) {
                session.day = (self.utc_day)();
                session.unanswered = matches!(outcome, CertOutcome::Unanswered);
            }
        }
        // After the state, so a waiter that asks again never finds this request.
        let _ = self.flight.outcome.set(outcome);
    }
}

/// What a caller that needs a certificate does next.
enum CertTurn {
    /// The session's answer is known.
    Known(Option<HostCert>),
    /// Wait for this request; with a [`CertRequest`], make it first.
    Wait(Arc<CertFlight>, Option<CertRequest>),
}

fn cert_turn(key: &CertKey, utc_day: fn() -> u64) -> CertTurn {
    let today = utc_day();
    let new_session = || CertSession {
        day: today,
        unanswered: false,
        state: CertState::Idle,
    };
    let mut sessions = HOST_CERTS.lock().unwrap_or_else(|e| e.into_inner());
    let session = sessions.entry(key.clone()).or_insert_with(new_session);
    if session.day != today && !matches!(session.state, CertState::InFlight(_)) {
        *session = new_session();
    }
    match &session.state {
        CertState::Settled(cert) => return CertTurn::Known(cert.clone()),
        CertState::InFlight(flight) => return CertTurn::Wait(flight.clone(), None),
        CertState::Idle => {}
    }
    let flight = Arc::new(CertFlight::default());
    session.state = CertState::InFlight(flight.clone());
    let request = CertRequest {
        key: key.clone(),
        flight: flight.clone(),
        utc_day,
        outcome: CertOutcome::NotSent,
    };
    CertTurn::Wait(flight, Some(request))
}

// Hands `request` to a worker in one of the host's slots. `false` when that was not possible
// before `deadline`; the request is then not made.
fn start_cert_request(
    request: CertRequest,
    endpoint: Endpoint,
    halt: &Halt,
    deadline: Instant,
) -> Result<bool, Error> {
    let host = slot_host(&endpoint.url);
    let slot = loop {
        halt.check()?;
        if let Some(slot) = try_query_slot(&host) {
            break slot;
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(WORKER_POLL_SLICE);
    };
    let spawned = std::thread::Builder::new()
        .name("keysource-cert".into())
        .spawn(move || {
            // Held until the worker ends on its own, even after every caller has gone.
            let _slot = slot;
            request.run(&endpoint);
        });
    Ok(spawned.is_ok())
}

// Asks `endpoint` for a certificate, on the worker. `may_send` is asked once, after the host
// lookup and right before the connection. SECURITY: never log the reply or the token.
fn fetch_host_cert(endpoint: &Endpoint, may_send: impl FnOnce() -> bool) -> CertOutcome {
    let started = Instant::now();
    let Ok((agent, url)) = endpoint.guarded_agent() else {
        tracing::warn!(
            target: "freemkv::keysource",
            phase = "keyserver_hostcert",
            elapsed_ms = started.elapsed().as_millis() as u64,
            "the key service's host has no usable address; no host certificate from online"
        );
        return CertOutcome::Unanswered;
    };
    let request = endpoint.authorised(agent.get(&url));
    if !may_send() {
        return CertOutcome::NotSent;
    }
    on_wire(|w| {
        *w = Wire {
            started: Some(started),
            ..Wire::default()
        };
    });
    interpret_host_cert(request.call(), started)
}

// What the service's answer means for the session.
fn interpret_host_cert(sent: Sent, started: Instant) -> CertOutcome {
    let mut resp = match sent {
        Ok(r) if r.status() == 200 => r,
        Ok(r) => return no_host_cert(r.status().as_u16(), started),
        Err(ureq::Error::StatusCode(code)) => return no_host_cert(code, started),
        Err(e) => return host_cert_failure(&e, started),
    };
    let mut body = Vec::new();
    let read = resp
        .body_mut()
        .as_reader()
        .take(MAX_HOST_CERT_BYTES as u64 + 1)
        .read_to_end(&mut body);
    if let Err(e) = read {
        return host_cert_failure(&ureq::Error::from(e), started);
    }
    let cert = if body.len() <= MAX_HOST_CERT_BYTES {
        parse_host_cert(&body)
    } else {
        None
    };
    let elapsed_ms = started.elapsed().as_millis() as u64;
    if cert.is_some() {
        tracing::info!(
            target: "freemkv::keysource",
            phase = "keyserver_hostcert",
            http_status = 200,
            elapsed_ms,
            "certificate received"
        );
    } else {
        tracing::warn!(
            target: "freemkv::keysource",
            phase = "keyserver_hostcert",
            http_status = 200,
            elapsed_ms,
            "the key service's answer holds no readable host certificate"
        );
    }
    CertOutcome::Settled(cert)
}

// An HTTP status other than 200. Only a fault of the service's own is worth another request
// in this session, and a 503 says not before the next one.
fn no_host_cert(status: u16, started: Instant) -> CertOutcome {
    tracing::info!(
        target: "freemkv::keysource",
        phase = "keyserver_hostcert",
        http_status = status,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "the key service gave no host certificate"
    );
    match status {
        500..=502 | 504..=599 => CertOutcome::Unanswered,
        _ => CertOutcome::Settled(None),
    }
}

// A request without a whole answer. One that came but cannot be read is an answer all the same.
fn host_cert_failure(e: &ureq::Error, started: Instant) -> CertOutcome {
    let err = classify_send_error(e, on_wire(|_| ()));
    tracing::warn!(
        target: "freemkv::keysource",
        phase = "keyserver_hostcert",
        error_code = err.code(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        "the request for a host certificate failed"
    );
    match err {
        Error::KeyServiceBadReply | Error::KeyServiceUrlInvalid => CertOutcome::Settled(None),
        _ => CertOutcome::Unanswered,
    }
}

// The certificate in a reply of the agreed shape; unknown fields are ignored.
fn parse_host_cert(body: &[u8]) -> Option<HostCert> {
    let json: serde_json::Value = serde_json::from_slice(body).ok()?;
    let certificate = hex_field::<92>(&json, "cert")?;
    let private_key = hex_field::<20>(&json, "priv")?;
    // The type byte of an AACS 1.0 host certificate.
    (certificate[0] == 0x02).then(|| HostCert {
        private_key,
        certificate: certificate.to_vec(),
        private_key_v2: None,
        certificate_v2: None,
    })
}

// `N` bytes from exactly `2 * N` hex digits. The length is checked first because the shared
// parser also takes a `0x` prefix and white space.
fn hex_field<const N: usize>(json: &serde_json::Value, name: &str) -> Option<[u8; N]> {
    let hex = json.get(name)?.as_str()?;
    if hex.len() != 2 * N {
        return None;
    }
    libfreemkv::hex::parse_hex_fixed::<N>(hex)
}

impl OnlineSource {
    // Where this source asks for a certificate; `None` when its URL is not a `/decode` one.
    fn host_cert_endpoint(&self) -> Option<Endpoint> {
        let mut endpoint = self.endpoint();
        endpoint.url = host_cert_url(&self.base_url)?;
        #[cfg(test)]
        if let Some(net) = &mut endpoint.test_net {
            net.post_url = host_cert_url(&net.post_url)?;
        }
        Some(endpoint)
    }

    // The session's certificate, asked for if need be, waiting `limit` at most. The worker
    // stores the answer, so a caller that leaves early does not cause a second request.
    fn host_cert_within(&self, halt: &Halt, limit: Duration) -> Result<Option<HostCert>, Error> {
        if self.base_url.is_empty() || self.secret.is_empty() || self.check_config().is_err() {
            return Ok(None);
        }
        let Some(endpoint) = self.host_cert_endpoint() else {
            tracing::info!(
                target: "freemkv::keysource",
                phase = "keyserver_hostcert",
                "the key-service URL does not end in /decode, so the service is not asked for \
                 a host certificate"
            );
            return Ok(None);
        };
        let key = (endpoint.url.clone(), endpoint.secret.clone());
        let deadline = Instant::now() + limit;
        loop {
            halt.check()?;
            let (flight, request) = match cert_turn(&key, self.utc_day) {
                CertTurn::Known(cert) => return Ok(cert),
                CertTurn::Wait(flight, request) => (flight, request),
            };
            let _waiter = CertWaiter::on(&flight);
            let asked_here = request.is_some();
            if let Some(request) = request
                && !start_cert_request(request, endpoint.clone(), halt, deadline)?
            {
                return Ok(None);
            }
            match wait_for_cert(&flight, halt, deadline)? {
                Some(CertOutcome::Settled(cert)) => return Ok(cert),
                // The caller it was made for had gone: this one asks for itself.
                Some(CertOutcome::NotSent) if !asked_here => {}
                _ => return Ok(None),
            }
        }
    }
}

// The flight's outcome, or `None` once `deadline` has passed.
fn wait_for_cert(
    flight: &CertFlight,
    halt: &Halt,
    deadline: Instant,
) -> Result<Option<CertOutcome>, Error> {
    loop {
        halt.check()?;
        if let Some(outcome) = flight.outcome.get() {
            return Ok(Some(outcome.clone()));
        }
        if Instant::now() >= deadline {
            tracing::info!(
                target: "freemkv::keysource",
                phase = "keyserver_hostcert",
                "no host certificate from the key service in time; going on without it"
            );
            return Ok(None);
        }
        std::thread::sleep(WORKER_POLL_SLICE);
    }
}

// ST-K1b (stop-design-v5 §2.7): the KU ctx's own token, or an uncancellable
// stand-in for a caller (autorip, a test) that built its ctx with none.
fn ctx_halt(ctx: &dyn ResolveCtx) -> Halt {
    ctx.halt().cloned().unwrap_or_default()
}

impl KeySource for OnlineSource {
    // Base per-CPS-unit Unit Keys via `query`: `Ok(empty)` means the service answered with no
    // key, `Err` means it could not answer.
    fn get_unit_keys(&self, ctx: &dyn ResolveCtx) -> Result<Vec<UnitKey>, Error> {
        let result = self.query_with(ctx, &ctx_halt(ctx));
        self.record_last_failure_transport(&result);
        result
    }

    // AACS 2.1 forensic index set: same `query` round-trip as
    // `get_unit_keys`, but the mux's samples are a single-phase anchor batch
    // and the service's array position tags each forensic index.
    fn get_fmts_indexes(&self, ctx: &dyn ResolveCtx) -> Result<Vec<UnitKey>, Error> {
        let result = self.query_with(ctx, &ctx_halt(ctx));
        self.record_last_failure_transport(&result);
        result
    }

    fn label(&self) -> &'static str {
        "online"
    }

    fn host_certs(&self, mkb: Option<u32>) -> Vec<HostCert> {
        // With no token there is no Stop to report.
        self.host_certs_with_halt(mkb, None).unwrap_or_default()
    }

    // The service's one certificate, asked for at most once per session. Only a Stop is an
    // error, and a disc's key lookup learns nothing from it: no verdict is recorded.
    fn host_certs_with_halt(
        &self,
        _mkb: Option<u32>,
        halt: Option<&Halt>,
    ) -> Result<Vec<HostCert>, Error> {
        let halt = halt.cloned().unwrap_or_default();
        let cert = self.host_cert_within(&halt, HOST_CERT_WAIT)?;
        Ok(cert.into_iter().collect())
    }

    // KU-K1 (J15): only a transport-class failure (no answer at all) is retried by `resolve`.
    fn last_failure_was_transport(&self) -> bool {
        self.last_failure_transport.load(Ordering::Relaxed)
    }

    // KU J23: the service derives keys from the VID it is sent (`vid_b64`), so a Missing
    // piece might open with the disc's VID in hand.
    fn uses_vid(&self) -> bool {
        true
    }
}

// The `Authorization` header value, or `None` when no secret is configured
// (request goes out unauthenticated). Sent verbatim as an HTTP Bearer
// credential — the token comes from `--key-auth` (CLI) / `keyserver_secret`.
fn bearer_header(secret: &str) -> Option<String> {
    if secret.is_empty() {
        None
    } else {
        Some(format!("Bearer {secret}"))
    }
}

fn parse_uk(hex: &str) -> Option<[u8; 16]> {
    // The one workspace hex parser: byte-based (rejects sign chars / multi-byte),
    // 32 hex digits → [u8; 16], with an optional 0x/0X prefix tolerated.
    libfreemkv::hex::parse_hex_fixed::<16>(hex)
}

#[cfg(test)]
#[path = "online_tests.rs"]
mod tests;
