//! Online key-service source: the client of the key service protocol, version 1 (PROTOCOL.md).

use std::collections::BTreeMap;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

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
/// The most content samples sent in one key request.
const MAX_SAMPLE_UNITS: usize = 64;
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
    // ONLY https: a key request carries key material and a replayable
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
    if url.contains(['?', '#']) {
        return Err((
            GuardFail::Config,
            "the URL must be a base address, without ? or #".into(),
        ));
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

// The base address in `text` as pasted: an `https` scheme in any case (RFC 3986 §3.1) is written
// lower case and trailing slashes go. So does the `/decode` that addresses ended in before 1.9.0.
fn to_base_url(text: &str) -> String {
    let url = clean_pasted(text);
    let (scheme, rest) = match url.get(..8) {
        Some(s) if s.eq_ignore_ascii_case("https://") => ("https://", &url[8..]),
        _ => ("", url.as_str()),
    };
    let rest = rest.trim_end_matches('/');
    let rest = rest.strip_suffix("/decode").unwrap_or(rest);
    format!("{scheme}{}", rest.trim_end_matches('/'))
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
/// The *config-time* check; [`OnlineSource`] re-guards before each request, closing the DNS-rebind window.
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
    let (host, _) = split_authority(&to_base_url(url)).map_err(KeyserverUrlRejection::from)?;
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
    resolve_and_guard(&to_base_url(url))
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
                phase = "keyserver_request",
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
    /// The request's path, for the log.
    path: &'static str,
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
            path: "",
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
                phase = "keyserver_request",
                body_bytes = self.body_bytes,
                elapsed_ms = self.elapsed_ms(),
                "request uploaded; waiting for the key service's answer"
            );
        } else if before / UPLOAD_LOG_STEP != self.sent / UPLOAD_LOG_STEP {
            tracing::debug!(
                target: "freemkv::keysource",
                phase = "keyserver_request",
                sent_bytes = self.sent,
                body_bytes = self.body_bytes,
                elapsed_ms = self.elapsed_ms(),
                "uploading to the key service"
            );
        }
    }
}

// Bump this thread's active query Liveness, if `KeyJob::run` set one; a no-op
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
                    phase = "keyserver_request",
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
        // Every status is an answer, and this file says what it means.
        .http_status_as_error(false)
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

// Test seam: replaces the host lookup and the base URL, so a loopback stub can play the service.
#[cfg(test)]
#[derive(Clone)]
struct TestNet {
    resolve: TestResolve,
    base_url: String,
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

/// What a worker hands back: the source's answer and the reachability of its request, if sent.
type WorkerOutcome = (Result<Vec<UnitKey>, Error>, Option<DecodeReachability>);

// Runs `work` (DNS and request) on a worker in one of `host`'s slots. Per spec, stop-design-v5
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
            phase = "keyserver_request",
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
                set_decode_reachability(reachability);
                return answer;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                tracing::warn!(
                    target: "freemkv::keysource",
                    phase = "keyserver_request",
                    "the key-service worker ended without an answer"
                );
                return Err(Error::KeyServiceUnavailable);
            }
        }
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
    /// Set once `/v1/status` was asked after a 404 to a key request.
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

/// What a key request asks for: its `type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    /// The Unit Keys of the disc.
    Unit,
    /// Those of its AACS 2.1 forensic segments.
    Segment,
}

impl KeyKind {
    fn name(self) -> &'static str {
        match self {
            Self::Unit => "unit",
            Self::Segment => "segment",
        }
    }
}

impl OnlineSource {
    /// `base_url` is the service's base address, to which the protocol's paths are added; one
    /// saved before 1.9.0 may end in `/decode`, which is dropped. Both are taken as
    /// [`clean_pasted`] leaves them; an `https` scheme may be written in any case.
    pub fn new(base_url: impl Into<String>, secret: impl Into<String>) -> Self {
        let (pasted_url, pasted_secret) = (base_url.into(), secret.into());
        let (url, secret) = (clean_pasted(&pasted_url), clean_pasted(&pasted_secret));
        if url != pasted_url || secret != pasted_secret {
            tracing::info!(
                target: "freemkv::keysource",
                url_bytes_removed = pasted_url.len() - url.len(),
                token_bytes_removed = pasted_secret.len() - secret.len(),
                "removed spaces, line breaks or invisible characters pasted with the \
                 key-service URL or token"
            );
        }
        Self {
            base_url: to_base_url(&url),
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
            base_url: self.base_url.clone(),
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

    /// Asks `/v1/status`, with the token and nothing about a disc. `Err` is the failure a rip
    /// would get; [`take_last_decode_reachability`] has the HTTP status.
    pub fn test_connection(&self) -> Result<KeyserverAnswer, Error> {
        tracing::info!(
            target: "freemkv::keysource",
            url_chars = self.base_url.chars().count(),
            has_token = !self.secret.is_empty(),
            token_chars = self.secret.len(),
            "testing the key-service connection"
        );
        set_decode_reachability(None);
        self.check_config()?;
        let (status, answer) = match self.endpoint().request("/v1/status", None, || true) {
            Ok(sent) => (http_status(&sent), interpret_status(sent)),
            Err(e) => (None, Err(e)),
        };
        set_decode_reachability(reachability(status, answer.as_ref().err()));
        answer
    }

    // One key request for this disc. `Ok(empty)`: the service has no key, or was not asked for
    // lack of disc data. `Err`: it gave no answer. `halt` stops it.
    fn query_with(
        &self,
        kind: KeyKind,
        ctx: &dyn ResolveCtx,
        halt: &Halt,
    ) -> Result<Vec<UnitKey>, Error> {
        // So that the slot tells of this query only: `None` when nothing was sent.
        set_decode_reachability(None);
        // No configured service: nothing to resolve.
        if self.base_url.is_empty() {
            return Ok(Vec::new());
        }
        self.check_config()?;
        // A pending Stop returns before any disc material is read or encoded (up to 64 MiB).
        if halt.is_cancelled() {
            return Err(Error::Halted);
        }
        let key_file = ctx.unit_key_ro();
        if key_file.is_empty() {
            tracing::info!(
                target: "freemkv::keysource",
                "the disc's key file was not read, and a key request needs it; skipping the \
                 online source"
            );
            return Ok(Vec::new());
        }
        // Prove the minimum by TYPE: `DecodeSampleSet` only exists with >=
        // MIN_SAMPLE_UNITS units, so the request can't be built under-sized
        // (too few risks the service matching an incidental unit — FMTS).
        let gathered = ctx.samples(MAX_SAMPLE_UNITS).unwrap_or_default();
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
        // libfreemkv reads 64 MiB of an MKB at most, the protocol's limit.
        let mkb = ctx.mkb().unwrap_or(&[]);
        let vid = ctx.vid();
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let mut body = serde_json::json!({
            "type": kind.name(),
            "key_file": b64(key_file),
            "samples": samples.units().iter().map(|u| b64(u)).collect::<Vec<_>>(),
        });
        if !mkb.is_empty() {
            body["mkb"] = b64(mkb).into();
        }
        if let Some(vid) = &vid {
            let hex: String = vid.0.iter().map(|b| format!("{b:02x}")).collect();
            body["volume_id"] = hex.into();
        }
        tracing::info!(
            target: "freemkv::keysource",
            phase = "keyserver_request",
            kind = kind.name(),
            key_file_bytes = key_file.len(),
            mkb_bytes = mkb.len(),
            samples = n,
            url_chars = self.base_url.chars().count(),
            has_vid = vid.is_some(),
            has_token = !self.secret.is_empty(),
            token_chars = self.secret.len(),
            "key-service request prepared"
        );
        // Everything below touches the network, so it runs on a worker.
        let job = KeyJob {
            endpoint: self.endpoint(),
            kind,
            body: body.to_string(),
            halt: halt.clone(),
            progress: ctx.progress().cloned(),
            token_checked: self.token_checked.clone(),
        };
        run_on_worker(&slot_host(&self.base_url), halt, move || job.run())
    }

    // `query_with` under the ctx's own Stop (ST-K1b); a ctx without one cannot be stopped.
    fn query(&self, kind: KeyKind, ctx: &dyn ResolveCtx) -> Result<Vec<UnitKey>, Error> {
        let halt = ctx.halt().cloned().unwrap_or_default();
        let result = self.query_with(kind, ctx, &halt);
        // KU-K1 (J15): a PEEK at the slot, never a `take`: a caller downstream of `resolve` (the
        // server) still reads the same verdict once.
        let transport = result.is_err()
            && LAST_DECODE_REACHABILITY.with(|c| c.get()) == Some(DecodeReachability::Transport);
        self.last_failure_transport
            .store(transport, Ordering::Relaxed);
        result
    }
}

/// Where a request goes and with what token.
#[derive(Clone)]
struct Endpoint {
    base_url: String,
    secret: String,
    agents: AgentCache,
    #[cfg(test)]
    test_net: Option<TestNet>,
}

impl Endpoint {
    // Resolve + SSRF-guard the host just before the request and pin the validated addresses, so
    // a DNS rebind after config time can't redirect it to an internal host. Also the base URL.
    fn guarded_agent(&self) -> Result<(Arc<ureq::Agent>, &str), GuardFail> {
        #[cfg(test)]
        let guarded = match &self.test_net {
            Some(t) => (t.resolve)(),
            None => resolve_and_guard(&self.base_url),
        };
        #[cfg(not(test))]
        let guarded = {
            let t0 = Instant::now();
            let g = resolve_and_guard(&self.base_url);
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
            return Ok((agent, t.base_url.as_str()));
        }
        Ok((pinned_agent(&self.agents, pinned), self.base_url.as_str()))
    }

    // `request` with the token, when there is one.
    fn authorised<B>(&self, request: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
        if self.secret.is_empty() {
            return request;
        }
        request.header("Authorization", format!("Bearer {}", self.secret))
    }

    // One request to `path`: a POST of `body`, or a GET without one. `may_send` is asked once,
    // after the host lookup and right before the connection; when it says no, nothing is sent
    // and this is `Halted`. The caller has passed `OnlineSource::check_config`. SECURITY: never
    // log the body or the token.
    fn request(
        &self,
        path: &'static str,
        body: Option<&str>,
        may_send: impl FnOnce() -> bool,
    ) -> Result<Sent, Error> {
        let (agent, base_url) = match self.guarded_agent() {
            Ok(ready) => ready,
            // Did-not-RESOLVE is the service unreachable, not a bad URL.
            Err(GuardFail::Unreachable) => {
                let err = Error::KeyServiceHostNotFound;
                tracing::warn!(
                    target: "freemkv::keysource",
                    phase = "keyserver_request",
                    path,
                    error_code = err.code(),
                    "the key service's host was not found (DNS failure or timeout), so the \
                     service was not asked"
                );
                return Err(err);
            }
            Err(GuardFail::Config) => {
                // THAT the URL was rejected, never WHY (the message names the address).
                let err = Error::KeyServiceUrlInvalid;
                tracing::error!(
                    target: "freemkv::keysource",
                    phase = "keyserver_request",
                    path,
                    error_code = err.code(),
                    "the key service's URL cannot be used, so the service was not asked (fix \
                     the URL)"
                );
                return Err(err);
            }
        };
        if !may_send() {
            return Err(Error::Halted);
        }
        let url = format!("{base_url}{path}");
        let body_bytes = body.map_or(0, str::len) as u64;
        tracing::info!(
            target: "freemkv::keysource",
            phase = "keyserver_request",
            path,
            body_bytes,
            "begin"
        );
        on_wire(|w| {
            *w = Wire {
                path,
                started: Some(Instant::now()),
                body_bytes,
                ..Wire::default()
            };
        });
        Ok(match body {
            Some(body) => self
                .authorised(agent.post(&url))
                .header("Content-Type", "application/json")
                .send(body.as_bytes()),
            None => self.authorised(agent.get(&url)).call(),
        })
    }

    // Asks whether the address and the token are good.
    fn status(&self, may_send: impl FnOnce() -> bool) -> Result<KeyserverAnswer, Error> {
        interpret_status(self.request("/v1/status", None, may_send)?)
    }
}

/// One key request, owned so it can run on a worker thread.
struct KeyJob {
    endpoint: Endpoint,
    kind: KeyKind,
    body: String,
    /// The caller's Stop, re-checked after the lookup, before anything is sent: a reopen's
    /// query is then the only one the service ever sees.
    halt: Halt,
    /// §2.7, T29: bumped on every body byte moved and at answer; held `busy()`
    /// for the call's duration. `None` when the ctx carries no `Liveness`.
    progress: Option<Liveness>,
    /// The source's `token_checked`.
    token_checked: Arc<AtomicBool>,
}

impl KeyJob {
    fn run(self) -> WorkerOutcome {
        // §2.1 bullet 3: "The K1 worker holds busy() while a key-service call is
        // in flight" — held for the worker's whole run, including past a Stop
        // the caller already gave up on (the worker still runs to its own bound).
        let _busy = self.progress.as_ref().map(Liveness::busy);
        ACTIVE_QUERY_PROGRESS.with(|p| *p.borrow_mut() = self.progress.clone());
        let may_send = || !self.halt.is_cancelled();
        let (status, answer) = match self
            .endpoint
            .request("/v1/keys", Some(&self.body), may_send)
        {
            Ok(sent) => (http_status(&sent), interpret_keys(sent, self.kind)),
            Err(e) => (None, Err(e)),
        };
        if status == Some(404) {
            self.check_token_after_404();
        }
        let reachability = reachability(status, answer.as_ref().err());
        (answer, reachability)
    }

    // A 404 does not say whether the disc or the token is unknown, so the status is asked, once
    // per source. It only logs: the answer stays "no key".
    fn check_token_after_404(&self) {
        if self.token_checked.swap(true, Ordering::Relaxed) {
            return;
        }
        match self.endpoint.status(|| !self.halt.is_cancelled()) {
            Ok(KeyserverAnswer::TokenAccepted) => tracing::info!(
                target: "freemkv::keysource",
                phase = "keyserver_request",
                "the key service accepts the token: it has no key for this disc"
            ),
            Ok(KeyserverAnswer::TokenNotConfirmed(_)) | Err(Error::KeyServiceUnauthorized) => {
                tracing::warn!(
                    target: "freemkv::keysource",
                    phase = "keyserver_request",
                    has_token = !self.endpoint.secret.is_empty(),
                    "the key service did not accept the token: a missing, wrong or expired \
                     token may be why it gave no key"
                );
            }
            // A Stop: the caller has its own `Halted`.
            Err(Error::Halted) => {}
            Err(e) => tracing::warn!(
                target: "freemkv::keysource",
                phase = "keyserver_request",
                error_code = e.code(),
                "the token could not be tested, so it may be why the key service gave no key"
            ),
        }
    }
}

/// What the HTTP client made of one request. Every HTTP status is an `Ok`.
type Sent = Result<ureq::http::Response<ureq::Body>, ureq::Error>;

/// What a key service said to [`OnlineSource::test_connection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyserverAnswer {
    /// The address and the token are good (HTTP 204).
    TokenAccepted,
    /// It said no with this HTTP status (404), which does not tell a wrong token from a wrong
    /// address.
    TokenNotConfirmed(u16),
}

fn interpret_status(sent: Sent) -> Result<KeyserverAnswer, Error> {
    let status = sent.map_err(|e| send_failure(&e))?.status().as_u16();
    let answer = match status {
        204 => KeyserverAnswer::TokenAccepted,
        404 => KeyserverAnswer::TokenNotConfirmed(status),
        _ => return Err(http_failure(status)),
    };
    tracing::info!(
        target: "freemkv::keysource",
        phase = "keyserver_request",
        http_status = status,
        elapsed_ms = on_wire(|_| ()).elapsed_ms(),
        ?answer,
        "key-service test answered"
    );
    Ok(answer)
}

/// How a key request ended: what a caller needs to tell a *genuine no-key* (the service
/// answered) from a *transient outage* (no answer, or a 5xx) WITHOUT a second request. Recorded
/// per thread by [`OnlineSource`] for every key request and connection test; read (and cleared)
/// with [`take_last_decode_reachability`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeReachability {
    /// The service answered with this HTTP status: a 200 with or without keys, a 404 ("no"), or
    /// any other. The caller maps it to a verdict.
    Status(u16),
    /// No whole HTTP answer: connection refused, timeout, DNS or TLS failure.
    Transport,
}

fn http_status(sent: &Sent) -> Option<u16> {
    sent.as_ref().ok().map(|r| r.status().as_u16())
}

fn reachability(status: Option<u16>, failure: Option<&Error>) -> Option<DecodeReachability> {
    match failure {
        // An answer that stops half way is none.
        Some(
            Error::KeyServiceHostNotFound
            | Error::KeyServiceTls
            | Error::KeyServiceTimeout
            | Error::KeyServiceUnavailable,
        ) => Some(DecodeReachability::Transport),
        _ => status.map(DecodeReachability::Status),
    }
}

thread_local! {
    // The reachability of the most recent request on THIS thread. A
    // thread-local (not a struct field) because resolution runs synchronously on
    // the caller's thread while `OnlineSource` is boxed behind `dyn KeySource`.
    static LAST_DECODE_REACHABILITY: std::cell::Cell<Option<DecodeReachability>> =
        const { std::cell::Cell::new(None) };
}

fn set_decode_reachability(outcome: Option<DecodeReachability>) {
    LAST_DECODE_REACHABILITY.with(|c| c.set(outcome));
}

/// Take — read and clear — the reachability of the most recent key request made ON THIS
/// THREAD. `None` if there was none since the last take, nothing was sent, or the head of the
/// answer could not be read.
pub fn take_last_decode_reachability() -> Option<DecodeReachability> {
    LAST_DECODE_REACHABILITY.with(std::cell::Cell::take)
}

/// Set this thread's reachability slot, as a real key request would. Test hook (feature
/// `test-hooks`): lets a caller test its [`take_last_decode_reachability`] handling offline.
#[cfg(any(test, feature = "test-hooks"))]
pub fn set_last_decode_reachability(outcome: Option<DecodeReachability>) {
    set_decode_reachability(outcome);
}

// The operator action an HTTP status implies, as PROTOCOL.md lists them: 401/403 fix the token,
// 429 back off, 408/425/5xx wait, any other check the URL. None is "no key".
fn classify_http_status(code: u16) -> Error {
    match code {
        401 | 403 => Error::KeyServiceUnauthorized,
        429 => Error::KeyServiceRateLimited,
        408 | 425 | 500..=599 => Error::KeyServiceServerError,
        _ => Error::KeyServiceBadReply,
    }
}

// Logs an HTTP status that is a failure of the service, and returns its error.
fn http_failure(code: u16) -> Error {
    let err = classify_http_status(code);
    let wire = on_wire(|_| ());
    tracing::warn!(
        target: "freemkv::keysource",
        phase = "keyserver_request",
        path = wire.path,
        http_status = code,
        error_code = err.code(),
        elapsed_ms = wire.elapsed_ms(),
        "{}",
        match err {
            Error::KeyServiceUnauthorized => "the key service does not accept the token",
            Error::KeyServiceRateLimited => "too many requests to the key service",
            Error::KeyServiceServerError => "the key service has a fault of its own",
            _ => "not an answer of a key service: the URL may be wrong",
        }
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

// Logs a request that got no whole HTTP answer, and returns its error.
fn send_failure(e: &ureq::Error) -> Error {
    let wire = on_wire(|_| ());
    let err = classify_send_error(e, wire);
    let stage = if matches!(err, Error::KeyServiceUrlInvalid) {
        "building the request (nothing was sent)"
    } else {
        wire.stage()
    };
    tracing::warn!(
        target: "freemkv::keysource",
        phase = "keyserver_request",
        path = wire.path,
        error_code = err.code(),
        cause = %failure_label(e),
        stage,
        sent_bytes = wire.sent,
        body_bytes = wire.body_bytes,
        elapsed_ms = wire.elapsed_ms(),
        "the request to the key service failed"
    );
    err
}

// The body of an answer, or `None` when it is longer than `cap`: a hostile server cannot make
// the client run out of memory.
fn read_capped(
    resp: &mut ureq::http::Response<ureq::Body>,
    cap: usize,
) -> Result<Option<Vec<u8>>, Error> {
    let mut body = Vec::new();
    resp.body_mut()
        .as_reader()
        .take(cap as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|e| send_failure(&ureq::Error::from(e)))?;
    Ok((body.len() <= cap).then_some(body))
}

// Turns the answer to a key request into this source's. SECURITY: never log the body, nor an
// error of the JSON parser, which quotes it.
fn interpret_keys(sent: Sent, kind: KeyKind) -> Result<Vec<UnitKey>, Error> {
    let mut resp = sent.map_err(|e| send_failure(&e))?;
    // §2.7, T29: "bumps it ... at answer" — this IS the answer.
    bump_active_progress();
    let keys = match resp.status().as_u16() {
        200 => match read_capped(&mut resp, MAX_RESPONSE_BYTES)? {
            Some(body) => parse_keys(&body, kind),
            None => Err("it is longer than 1 MiB"),
        },
        404 => Ok(Vec::new()),
        status => return Err(http_failure(status)),
    };
    let keys = keys.map_err(|problem| {
        let err = Error::KeyServiceBadReply;
        tracing::warn!(
            target: "freemkv::keysource",
            phase = "keyserver_request",
            error_code = err.code(),
            kind = kind.name(),
            problem,
            "the key service's answer cannot be read, so none of it is used"
        );
        err
    })?;
    tracing::info!(
        target: "freemkv::keysource",
        phase = "keyserver_request",
        http_status = resp.status().as_u16(),
        kind = kind.name(),
        keys = keys.len(),
        elapsed_ms = on_wire(|_| ()).elapsed_ms(),
        "{}",
        if keys.is_empty() {
            "the key service gave no key"
        } else {
            "the key service gave keys"
        }
    );
    Ok(keys)
}

// The keys in an answer, or what is wrong with it. Nothing is skipped: a caller takes the set
// for complete.
fn parse_keys(body: &[u8], kind: KeyKind) -> Result<Vec<UnitKey>, &'static str> {
    let json: serde_json::Value = serde_json::from_slice(body).map_err(|_| "it is not JSON")?;
    let list = json.get("keys").and_then(|k| k.as_array());
    let mut keys = Vec::new();
    for (at, entry) in (0..).zip(list.ok_or("it has no list of keys")?) {
        let idx = match kind {
            KeyKind::Unit => at,
            KeyKind::Segment => entry
                .get("index")
                .and_then(|i| u32::try_from(i.as_u64()?).ok()?.checked_sub(1))
                .ok_or("a segment key has no index from 1 on")?,
        };
        let key = hex_field::<16>(entry, "key").ok_or("a key is not 32 hex digits")?;
        keys.push(UnitKey::new(idx, key));
    }
    keys.sort_by_key(|k| k.idx);
    if (0..).zip(&keys).any(|(at, k)| k.idx != at) {
        return Err("the indexes of the segment keys have a gap or a repeat");
    }
    Ok(keys)
}

// Days since 1970-01-01 UTC.
fn today_utc() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 86_400)
}

/// The base URL and the token: what one session's answer belongs to.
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
    let host = slot_host(&endpoint.base_url);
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

// Asks `endpoint` for a certificate, on the worker, and says what the answer means for the
// session.
fn fetch_host_cert(endpoint: &Endpoint, may_send: impl FnOnce() -> bool) -> CertOutcome {
    let answer = endpoint.request("/v1/host-cert", None, may_send);
    match answer.and_then(interpret_host_cert) {
        Ok(cert) => CertOutcome::Settled(cert),
        Err(Error::Halted) => CertOutcome::NotSent,
        Err(
            Error::KeyServiceHostNotFound
            | Error::KeyServiceTls
            | Error::KeyServiceTimeout
            | Error::KeyServiceUnavailable
            | Error::KeyServiceServerError,
        ) => CertOutcome::Unanswered,
        Err(_) => CertOutcome::Settled(None),
    }
}

// The certificate in the service's answer; `None` when it has none. SECURITY: never log the
// body.
fn interpret_host_cert(sent: Sent) -> Result<Option<HostCert>, Error> {
    let mut resp = sent.map_err(|e| send_failure(&e))?;
    let cert = match resp.status().as_u16() {
        200 => {
            let body = read_capped(&mut resp, MAX_HOST_CERT_BYTES)?;
            let Some(cert) = body.and_then(|b| parse_host_cert(&b)) else {
                let err = Error::KeyServiceBadReply;
                tracing::warn!(
                    target: "freemkv::keysource",
                    phase = "keyserver_hostcert",
                    error_code = err.code(),
                    "the key service's answer holds no readable host certificate"
                );
                return Err(err);
            };
            Some(cert)
        }
        404 => None,
        status => return Err(http_failure(status)),
    };
    tracing::info!(
        target: "freemkv::keysource",
        phase = "keyserver_hostcert",
        http_status = resp.status().as_u16(),
        elapsed_ms = on_wire(|_| ()).elapsed_ms(),
        "{}",
        match &cert {
            Some(_) => "certificate received",
            None => "the key service gave no host certificate",
        }
    );
    Ok(cert)
}

// The certificate in an answer; unknown fields are ignored.
fn parse_host_cert(body: &[u8]) -> Option<HostCert> {
    let json: serde_json::Value = serde_json::from_slice(body).ok()?;
    let certificate = hex_field::<92>(&json, "certificate")?;
    let private_key = hex_field::<20>(&json, "private_key")?;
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
    // The session's certificate, asked for if need be, waiting `limit` at most. The worker
    // stores the answer, so a caller that leaves early does not cause a second request.
    fn host_cert_within(&self, halt: &Halt, limit: Duration) -> Result<Option<HostCert>, Error> {
        if self.base_url.is_empty() || self.secret.is_empty() || self.check_config().is_err() {
            return Ok(None);
        }
        let key = (self.base_url.clone(), self.secret.clone());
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
                && !start_cert_request(request, self.endpoint(), halt, deadline)?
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

impl KeySource for OnlineSource {
    fn get_unit_keys(&self, ctx: &dyn ResolveCtx) -> Result<Vec<UnitKey>, Error> {
        self.query(KeyKind::Unit, ctx)
    }

    fn get_fmts_indexes(&self, ctx: &dyn ResolveCtx) -> Result<Vec<UnitKey>, Error> {
        self.query(KeyKind::Segment, ctx)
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

    // KU J23: the VID is part of the request, so a Missing piece might open with the
    // disc's VID in hand.
    fn uses_vid(&self) -> bool {
        true
    }
}

#[cfg(test)]
#[path = "online_tests.rs"]
mod tests;
