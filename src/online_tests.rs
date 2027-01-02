use super::*;
use std::net::Ipv4Addr;
use std::sync::atomic::AtomicU64;

// ── The address as entered ─────────────────────────────────────────────

// Settings saved before 1.9.0 hold a `/decode` URL: they work on without a change.
#[test]
fn an_address_becomes_the_base_the_paths_are_added_to() {
    for (entered, base) in [
        ("https://k.test", "https://k.test"),
        ("https://k.test/", "https://k.test"),
        ("https://k.test/decode", "https://k.test"),
        ("https://k.test/decode/", "https://k.test"),
        (
            "HTTPS://k.test:8443/my-keys/decode",
            "https://k.test:8443/my-keys",
        ),
        ("https://k.test/my-keys//", "https://k.test/my-keys"),
        ("https://decode/decode", "https://decode"),
        // Not the last part of the path, or no path at all.
        ("https://decode", "https://decode"),
        ("https://k.test/decode/v2", "https://k.test/decode/v2"),
        ("https://k.test/predecode", "https://k.test/predecode"),
        ("", ""),
    ] {
        assert_eq!(OnlineSource::new(entered, "").base_url, base, "{entered}");
    }
}

// A path added behind a query or a fragment would never reach the service.
#[test]
fn an_address_with_a_query_or_a_fragment_is_refused() {
    for url in ["https://8.8.8.8/keys?a=b", "https://8.8.8.8/#/decode"] {
        let refused = check_keyserver_url_static(url).expect_err(url);
        assert!(refused.message.contains("base address"), "{refused}");
        assert_eq!(refused.fault, KeyserverUrlFault::Permanent, "{url}");
    }
}

// Without both a usable URL and a token nothing is looked up or sent, and the answer is "none".
#[test]
fn host_certs_sends_nothing_without_a_usable_url_and_token() {
    for (url, token) in [
        ("", "s3cr3t"),
        ("https://hc-noconfig.test", ""),
        ("http://hc-noconfig.test", "s3cr3t"),
        ("https://hc-noconfig.test", "s3c r3t"),
    ] {
        let lookups = Arc::new(AtomicUsize::new(0));
        let count = lookups.clone();
        let mut src = OnlineSource::new(url, token);
        src.test_net = Some(TestNet {
            resolve: Arc::new(move || {
                count.fetch_add(1, Ordering::SeqCst);
                Err((GuardFail::Unreachable, String::new()))
            }),
            base_url: "http://hc-noconfig.test".into(),
            idle: T_IDLE,
        });
        assert!(KeySource::host_certs(&src, None).is_empty(), "{url}");
        assert!(KeySource::host_certs(&src, Some(68)).is_empty(), "{url}");
        assert_eq!(lookups.load(Ordering::SeqCst), 0, "{url}");
    }
}

// ── resolve_and_guard ──────────────────────────────────────────────────

#[test]
fn resolve_and_guard_allows_lan_literals_and_rejects_invalid_ones() {
    // Numeric literals resolve without DNS. https:// so a rejection is the
    // address guard, not the scheme check (http:// has its own test below).
    let lan = format!("{}.{}.{}.{}:8080", 192, 168, 0, 1);
    for ok in ["127.0.0.1", "169.254.169.254", "[::1]:9000", lan.as_str()] {
        assert!(
            resolve_and_guard(&format!("https://{ok}/keys")).is_ok(),
            "{ok}"
        );
    }
    for bad in [
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "240.0.0.1",
        "[::]",
        "[ff02::1]",
    ] {
        assert!(
            resolve_and_guard(&format!("https://{bad}/keys")).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn resolve_and_guard_rejects_bad_scheme() {
    assert!(resolve_and_guard("ftp://example.com/keys").is_err());
    assert!(resolve_and_guard("file:///etc/passwd").is_err());
    assert!(resolve_and_guard("not a url").is_err());
    assert!(resolve_and_guard("").is_err());
}

// Malformed-authority edges rejected BEFORE touching DNS: empty host,
// unterminated IPv6 literal, and a bare `host:` with an empty host part.
#[test]
fn resolve_and_guard_rejects_malformed_authorities() {
    // Scheme with nothing after it at all.
    assert!(resolve_and_guard("https://").is_err());
    // Scheme immediately followed by a path — empty authority.
    assert!(resolve_and_guard("https:///keys").is_err());
    // Bracketed IPv6 host missing its closing `]`.
    assert!(resolve_and_guard("https://[::1/keys").is_err());
    // `host:port` split with an empty host before the colon.
    assert!(resolve_and_guard("https://:8080/keys").is_err());
}

// A host that genuinely does not resolve (RFC 6761 `.test`) must report
// `GuardFail::Unreachable` ("service is down"), not `Config`.
#[test]
fn resolve_and_guard_reports_unreachable_for_a_host_that_never_resolves() {
    let (kind, msg) = resolve_and_guard("https://this-host-does-not-exist.test/keys")
        .expect_err("a .test host must never resolve — if this passes, treat it as a fixture bug");
    assert_eq!(kind, GuardFail::Unreachable);
    assert!(msg.contains("resolve"), "message should explain: {msg}");
}

// An EMPTY pinned address set must fail the resolve step with
// `HostNotFound` rather than silently falling back to live DNS.
#[test]
fn pinned_resolver_with_no_addresses_fails_the_connection() {
    let result = hardened_agent(Vec::new())
        .post("http://keyserver.test/keys")
        .send("{}");
    assert!(
        result.is_err(),
        "an empty pin must fail the connection, not silently resolve some other way"
    );
}

// KT9 (replaces the 180 s totals test). Per spec, stop-design-v5 §2.7: "There is
// **no total cap.**" Every phase bound is a stall bound owned by the idle connector.
// Guard: do not change without a spec citation proving otherwise.
#[test]
fn agent_timeouts_are_idle_not_totals() {
    let agent = hardened_agent(Vec::new());
    let t = agent.config().timeouts();
    assert_eq!(t.global, None, "no whole-request total");
    assert_eq!(t.per_call, None, "no per-call total");
    assert_eq!(t.send_request, None, "request headers: idle only");
    assert_eq!(t.send_body, None, "request body: idle only");
    assert_eq!(
        t.recv_response, None,
        "first byte: the T17 budget, not a total"
    );
    assert_eq!(t.recv_body, None, "reply body: idle only");
    // T15: "Connect | 10 s with no answer (existing)".
    assert_eq!(t.connect, Some(Duration::from_secs(10)));
    // T16: "**60 s (D3)**. This replaces the 180 s totals".
    assert_eq!(IDLE_TIMEOUT, Duration::from_secs(60));
}

#[test]
fn resolve_and_guard_accepts_public_literal() {
    // Public numeric hosts resolve without DNS — must be accepted.
    let addrs = resolve_and_guard("https://8.8.8.8/keys").expect("public IP must be accepted");
    assert!(!addrs.is_empty());
    assert_eq!(addrs[0].port(), 443);

    let addrs =
        resolve_and_guard("https://1.1.1.1:8080/keys").expect("public IP with port accepted");
    assert!(!addrs.is_empty());
    assert_eq!(addrs[0].port(), 8080);
}

// The pin is actually consulted: pin to a loopback listener, then ask for a `.test` host
// that CANNOT resolve.
#[test]
fn hardened_agent_connects_to_the_pinned_address_not_dns() {
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::sync::mpsc;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind stub listener");
    let pinned = listener.local_addr().expect("stub listener address");
    let (tx, rx) = mpsc::channel();

    let server = std::thread::spawn(move || {
        let (mut sock, _peer) = listener.accept().expect("stub listener accept failed");
        // Signal that a connection ARRIVED before doing anything else: that
        // arrival, on this exact socket, is the fact under test.
        let _ = tx.send(());
        // Drain the request head, then answer with the smallest valid reply.
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match sock.read(&mut byte) {
                Ok(0) | Err(_) => break,
                Ok(_) => head.push(byte[0]),
            }
        }
        let _ =
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
        let _ = sock.flush();
        head
    });

    let sent = hardened_agent(vec![pinned])
        .post("http://keyserver.test/keys")
        .send("{}");

    // 1. The connection reached the pinned socket at all. Checked FIRST so
    //    a mis-wired resolver reports the resolver, not a confusing
    //    downstream symptom.
    rx.recv_timeout(Duration::from_secs(10)).expect(
        "hardened_agent never connected to the pinned address — the custom \
             resolver is not being consulted, so a DNS rebind between the guard \
             and the POST can still redirect the key material",
    );
    // 2. The whole round-trip completed through it. Had the agent fallen
    //    back to live DNS, an unresolvable host is an error, never a 200.
    let resp = sent.expect("the pinned round-trip must complete");
    assert_eq!(resp.status(), 200, "the stub server's reply must come back");
    // 3. The pin redirected the CONNECTION without rewriting the request:
    //    the original host still travels in the Host header.
    let head = server.join().expect("stub server panicked");
    let head = String::from_utf8_lossy(&head);
    assert!(
        head.contains("keyserver.test"),
        "the pinned agent must still address the original host; got: {head}"
    );
}

// ureq 3 defaults to `Proxy::try_from_env()`; PinnedResolver would send the proxy connection to
// the key service's address, failing every lookup. Checked in a child so no test mutates env.
#[test]
fn the_key_service_agent_never_uses_an_environment_proxy() {
    const CHILD: &str = "FMKV_KS_PROXY_CHILD";
    const NAME: &str = "online::tests::the_key_service_agent_never_uses_an_environment_proxy";
    if std::env::var_os(CHILD).is_some() {
        assert!(
            hardened_agent(Vec::new()).config().proxy().is_none(),
            "the pinned agent picked up a proxy from the environment"
        );
        return;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([NAME, "--exact", "--test-threads=1"])
        .env(CHILD, "1")
        .env("ALL_PROXY", "http://proxy.example:3128")
        .env("HTTPS_PROXY", "http://proxy.example:3128")
        .env("HTTP_PROXY", "http://proxy.example:3128")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "child run failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// Stop rule (stall-based only, Stop can interrupt every wait): a factory build has no
// Halt, so its URL check does no DNS. It rejects what is wrong without a lookup and
// leaves the host lookup to the first query, which is Stop-aware (ST-K1b, J10).
#[test]
fn the_static_check_rejects_config_faults_without_a_lookup() {
    for url in [
        "http://8.8.8.8/keys",
        "ftp://example.com/keys",
        "https:///keys",
        "https://8.8.8.8:notaport/keys",
        "https://[::1/keys",
        "https://0.0.0.0/keys",
        "https://224.0.0.1/keys",
        "https://[ff02::1]:8443/keys",
    ] {
        let r = check_keyserver_url_static(url).expect_err(url);
        assert_eq!(r.fault, KeyserverUrlFault::Permanent, "{url}");
    }
    // A host name is not looked up: `.test` (RFC 2606) never resolves, yet it passes here.
    assert_eq!(
        check_keyserver_url_static("https://keys.ku-e1.test/keys"),
        Ok(())
    );
    assert_eq!(check_keyserver_url_static("https://8.8.8.8/keys"), Ok(()));
    let dns_before = dns_lookups();
    let _ = check_keyserver_url_static("https://keys.example.com/keys");
    assert_eq!(dns_lookups(), dns_before, "no DNS lookup");
    // The counter is this thread's own, and it does count a lookup.
    let _ = resolve_and_guard("https://8.8.8.8/keys");
    assert_eq!(dns_lookups(), dns_before + 1);
}

// The typed verdict autorip needs instead of matching message text: a standing fault
// (scheme, host, port, blocked address) is Permanent; only a failed lookup is Temporary.
#[test]
fn check_keyserver_url_types_permanent_rejections() {
    for url in [
        "http://8.8.8.8/keys",
        "ftp://example.com/keys",
        "https:///keys",
        "https://8.8.8.8:notaport/keys",
        "https://[::1/keys",
        "https://0.0.0.0/keys",
        "https://240.0.0.1/latest/meta-data",
    ] {
        let r = check_keyserver_url(url).expect_err(url);
        assert_eq!(r.fault, KeyserverUrlFault::Permanent, "{url}");
        assert!(!r.is_temporary(), "{url}");
        assert_eq!(Err(r.message.clone()), validate_keyserver_url(url), "{url}");
        assert_eq!(r.to_string(), r.message);
    }
    assert_eq!(check_keyserver_url("https://8.8.8.8/keys"), Ok(()));
}

#[test]
fn a_failed_lookup_is_a_temporary_rejection() {
    // Offline: every GuardFail::Unreachable reason resolve_and_guard produces.
    for msg in [
        "DNS resolution timed out",
        "could not resolve host: failed to lookup address information",
        "host did not resolve to any address",
        "too many concurrent DNS resolutions in flight for this host",
    ] {
        let r = KeyserverUrlRejection::from((GuardFail::Unreachable, msg.to_string()));
        assert_eq!(r.fault, KeyserverUrlFault::Temporary, "{msg}");
        assert!(r.is_temporary());
        assert_eq!(r.message, msg);
    }
    let c = KeyserverUrlRejection::from((GuardFail::Config, "URL has no host".into()));
    assert_eq!(c.fault, KeyserverUrlFault::Permanent);
}

// Callers test their verdict mapping with the hook instead of a real DNS lookup.
#[test]
fn the_decode_reachability_hook_plants_what_take_reads() {
    set_last_decode_reachability(Some(DecodeReachability::Status(404)));
    assert_eq!(
        take_last_decode_reachability(),
        Some(DecodeReachability::Status(404))
    );
    assert_eq!(take_last_decode_reachability(), None);
    set_last_decode_reachability(Some(DecodeReachability::Transport));
    set_last_decode_reachability(None);
    assert_eq!(take_last_decode_reachability(), None);
}

// ── validate_keyserver_url ─────────────────────────────────────────────

#[test]
fn validate_keyserver_url_allows_lan_and_rejects_invalid_and_bad_scheme() {
    // A home app: loopback, RFC1918 and link-local key services are valid.
    assert!(validate_keyserver_url("https://127.0.0.1/keys").is_ok());
    assert!(validate_keyserver_url("https://169.254.169.254/keys").is_ok());
    assert!(validate_keyserver_url(&format!("https://{}.{}.{}.{}/k", 10, 0, 0, 5)).is_ok());
    assert!(validate_keyserver_url("https://[::1]:9000/keys").is_ok());
    assert!(validate_keyserver_url("https://0.0.0.0/keys").is_err());
    assert!(validate_keyserver_url("https://[ff02::1]/keys").is_err());
    assert!(validate_keyserver_url("ftp://example.com/keys").is_err());
    assert!(validate_keyserver_url("").is_err());
    // A public literal IP passes (no DNS needed, deterministic).
    assert!(validate_keyserver_url("https://8.8.8.8/keys").is_ok());
}

// Cleartext http:// must be refused at CONFIG time (validate_keyserver_url),
// not per-rip — the body carries key material + a replayable token. A public
// host proves it's the SCHEME being rejected, not the address guard.
#[test]
fn non_https_scheme_is_rejected_at_config_time() {
    // A perfectly reachable public host — only the http:// scheme is wrong.
    assert!(validate_keyserver_url("http://8.8.8.8/keys").is_err());
    assert!(resolve_and_guard("http://8.8.8.8/keys").is_err());
    // The rejection is a standing Config fault, never a transient outage.
    let (kind, _msg) =
        resolve_and_guard("http://8.8.8.8/keys").expect_err("cleartext http:// must be refused");
    assert_eq!(kind, GuardFail::Config);
    // https:// for the same public host is accepted.
    assert!(validate_keyserver_url("https://8.8.8.8/keys").is_ok());
}

// A non-empty, non-`:port` tail after a bracketed IPv6 authority (e.g.
// `[::1]extra`) must be rejected as a Config fault, not silently dropped
// with a fall back to the default port.
#[test]
fn resolve_and_guard_rejects_garbage_after_bracketed_ipv6() {
    // `[::1]junk` — junk after the closing bracket.
    let (kind, _) =
        resolve_and_guard("https://[::1]junk/keys").expect_err("garbage after ] must be rejected");
    assert_eq!(kind, GuardFail::Config);
    // A public v6 literal with a trailing garbage tail is likewise rejected
    // (so the garbage can't slip a request out on the default port).
    assert!(resolve_and_guard("https://[2606:4700:4700::1111]extra/keys").is_err());
    // Sanity: the same public v6 literal WITHOUT the tail is accepted.
    assert!(resolve_and_guard("https://[2606:4700:4700::1111]/keys").is_ok());
    // And an explicit :port after ] still parses.
    let addrs = resolve_and_guard("https://[2606:4700:4700::1111]:8443/keys")
        .expect("bracketed v6 with :port must parse");
    assert_eq!(addrs[0].port(), 8443);
}

// ── What an answer means ───────────────────────────────────────────────

fn reply(status: u16, body: &str) -> ureq::http::Response<ureq::Body> {
    ureq::http::Response::builder()
        .status(status)
        .body(ureq::Body::builder().data(body))
        .expect("stub response")
}

fn answer(kind: KeyKind, status: u16, body: &str) -> Result<Vec<UnitKey>, u16> {
    interpret_keys(Ok(reply(status, body)), kind).map_err(|e| e.code())
}

// A 5xx was once read as "no key", which sent users looking for a key that was not missing.
#[test]
fn a_404_is_a_miss_and_every_other_refusal_a_failure_with_its_own_action() {
    use libfreemkv::error as c;
    for kind in [KeyKind::Unit, KeyKind::Segment] {
        assert_eq!(answer(kind, 404, ""), Ok(Vec::new()));
        for (status, want) in [
            (401, c::E_KEY_SERVICE_UNAUTHORIZED),
            (403, c::E_KEY_SERVICE_UNAUTHORIZED),
            (429, c::E_KEY_SERVICE_RATE_LIMITED),
            (408, c::E_KEY_SERVICE_SERVER_ERROR),
            (425, c::E_KEY_SERVICE_SERVER_ERROR),
            (500, c::E_KEY_SERVICE_SERVER_ERROR),
            (502, c::E_KEY_SERVICE_SERVER_ERROR),
            (599, c::E_KEY_SERVICE_SERVER_ERROR),
            // No key service answers like this, so the URL is wrong. A redirect is not followed.
            (204, c::E_KEY_SERVICE_BAD_REPLY),
            (302, c::E_KEY_SERVICE_BAD_REPLY),
            (400, c::E_KEY_SERVICE_BAD_REPLY),
            (405, c::E_KEY_SERVICE_BAD_REPLY),
            (422, c::E_KEY_SERVICE_BAD_REPLY),
        ] {
            assert_eq!(
                answer(kind, status, r#"{"keys":[]}"#),
                Err(want),
                "{status}"
            );
        }
    }
}

const KEY: &str = "00112233445566778899aabbccddeeff";

#[test]
fn unit_keys_keep_the_order_of_the_answer_and_unknown_fields_are_ignored() {
    let body = format!(
        r#"{{"v":2,"keys":[{{"key":"{KEY}","index":9}},{{"key":"{}","x":[1]}}]}}"#,
        "FF".repeat(16)
    );
    let keys = answer(KeyKind::Unit, 200, &body).expect("two keys");
    assert_eq!(keys.iter().map(|k| k.idx).collect::<Vec<_>>(), [0, 1]);
    assert_eq!(keys[0].key[..3], [0x00, 0x11, 0x22]);
    assert_eq!(keys[1].key, [0xff; 16]);
    assert_eq!(answer(KeyKind::Unit, 200, r#"{"keys":[]}"#), Ok(Vec::new()));
}

// A caller takes the set for complete, so one unreadable key spoils the whole answer.
#[test]
fn an_answer_with_anything_unreadable_is_a_fault_and_gives_no_key() {
    let good = format!(r#"{{"key":"{KEY}"}}"#);
    let with = |entry: &str| format!(r#"{{"keys":[{good},{entry}]}}"#);
    for body in [
        "".to_string(),
        "<html>gateway</html>".to_string(),
        "[]".to_string(),
        "{}".to_string(),
        r#"{"keys":null}"#.to_string(),
        format!(r#"{{"keys":"{KEY}"}}"#),
        // The answers of the protocol before version 1.
        format!(r#"{{"UK":["{KEY}"]}}"#),
        format!(r#"{{"VUK":"{KEY}"}}"#),
        with("{}"),
        with("7"),
        with(&format!(r#""{KEY}""#)),
        with(&format!(r#"{{"key":"0x{KEY}"}}"#)),
        // The right length, with a prefix, a sign or a space in it.
        with(&format!(r#"{{"key":"0x{}"}}"#, &KEY[2..])),
        with(&format!(r#"{{"key":"+{}"}}"#, &KEY[1..])),
        with(&format!(r#"{{"key":" {}"}}"#, &KEY[1..])),
        with(r#"{"key":"0011"}"#),
    ] {
        let got = answer(KeyKind::Unit, 200, &body);
        assert_eq!(
            got,
            Err(libfreemkv::error::E_KEY_SERVICE_BAD_REPLY),
            "{body}"
        );
    }
}

// The mux trusts the set of segment keys to be whole.
#[test]
fn segment_keys_are_placed_by_their_index_and_must_be_complete() {
    let body = |indexes: &[&str]| {
        let keys: Vec<String> = (1..)
            .zip(indexes)
            .map(|(n, i)| {
                format!(
                    r#"{{"index":{i},"key":"{}"}}"#,
                    format!("{n:02x}").repeat(16)
                )
            })
            .collect();
        format!(r#"{{"keys":[{}]}}"#, keys.join(","))
    };
    let keys = answer(KeyKind::Segment, 200, &body(&["2", "1", "3"])).expect("a whole set");
    let got: Vec<_> = keys.iter().map(|k| (k.idx, k.key[0])).collect();
    assert_eq!(got, [(0, 2), (1, 1), (2, 3)]);

    for indexes in [
        &["1", "3"][..],
        &["2"],
        &["1", "1"],
        &["0", "1"],
        &["-1"],
        &["\"1\""],
        &["null"],
        &["4294967297"],
    ] {
        let got = answer(KeyKind::Segment, 200, &body(indexes));
        assert_eq!(
            got,
            Err(libfreemkv::error::E_KEY_SERVICE_BAD_REPLY),
            "{indexes:?}"
        );
    }
    // No index at all.
    let bare = format!(r#"{{"keys":[{{"key":"{KEY}"}}]}}"#);
    assert!(answer(KeyKind::Segment, 200, &bare).is_err());
}

// The body is valid JSON with a key in it, so only its length can be why it is refused.
#[test]
fn an_answer_over_the_size_cap_is_refused_and_one_at_the_cap_is_read() {
    let keys = format!(r#"{{"keys":[{{"key":"{KEY}"}}]}}"#);
    let padded = |len: usize| format!("{keys}{}", " ".repeat(len - keys.len()));
    assert_eq!(
        answer(KeyKind::Unit, 200, &padded(MAX_RESPONSE_BYTES)).map(|k| k.len()),
        Ok(1)
    );
    assert_eq!(
        answer(KeyKind::Unit, 200, &padded(MAX_RESPONSE_BYTES + 1)),
        Err(libfreemkv::error::E_KEY_SERVICE_BAD_REPLY)
    );
}

/// A URL that fails the ADDRESS guard is operator configuration, not the
/// service being down — the two must stay separable, since only one of them
/// is worth retrying.
#[test]
fn address_guard_rejections_are_config_not_unreachable() {
    for url in [
        "http://0.0.0.0/keys",
        "http://240.0.0.1/latest/meta-data/",
        "ftp://example.com/keys",
        "not a url",
        "",
    ] {
        assert_eq!(
            resolve_and_guard(url).expect_err("must be rejected").0,
            GuardFail::Config,
            "{url} is a configuration fault, not an outage"
        );
    }
}

// ── The pre-flight guards in `query` (nothing leaves the process) ──────.

/// A disc whose MKB size and number of samples a test sets.
struct GuardCtx {
    key_file: &'static [u8],
    mkb: Vec<u8>,
    samples: usize,
    halt: Option<Halt>,
    progress: Option<Liveness>,
}
impl Default for GuardCtx {
    fn default() -> Self {
        Self {
            key_file: b"key file",
            mkb: Vec::new(),
            samples: MIN_SAMPLE_UNITS,
            halt: None,
            progress: None,
        }
    }
}
impl ResolveCtx for GuardCtx {
    fn disc_hash(&self) -> &str {
        "0x422EB"
    }
    fn title(&self) -> Option<&str> {
        None
    }
    fn vid(&self) -> Option<libfreemkv::aacs::types::Vid> {
        None
    }
    fn mkb(&self) -> Result<&[u8], Error> {
        Ok(&self.mkb)
    }
    fn enc_title_keys(&self) -> Result<&[[u8; 16]], Error> {
        Ok(&[])
    }
    fn samples(&self, _n: usize) -> Result<Vec<Vec<u8>>, Error> {
        Ok(vec![vec![0u8; 16]; self.samples])
    }
    fn unit_key_ro(&self) -> &[u8] {
        self.key_file
    }
    fn halt(&self) -> Option<&Halt> {
        self.halt.as_ref()
    }
    fn progress(&self) -> Option<&Liveness> {
        self.progress.as_ref()
    }
}

// An `http://` key-service URL must never be POSTed to; the source refuses with `Err`, not
// an empty that reads as "no key".
#[test]
fn cleartext_http_url_is_refused_before_anything_is_sent() {
    let src = OnlineSource::new("http://keyserver.test/keys", "s3cr3t");
    let ctx = GuardCtx {
        mkb: Vec::new(),
        // Enough samples that ONLY the scheme guard can stop the request.
        samples: MIN_SAMPLE_UNITS,
        ..Default::default()
    };
    assert_eq!(
        src.get_unit_keys(&ctx)
            .expect_err("refusing to ask is a source failure, never a miss")
            .code(),
        libfreemkv::error::E_KEY_SERVICE_URL_INVALID,
        "an http:// key-service URL must be refused, not sent — and reported"
    );
}

// The protocol asks for the key file and for 8 samples at least: without them nothing is sent,
// and that is no failure of the service.
#[test]
fn a_disc_without_key_file_or_samples_is_not_asked_about() {
    for ctx in [
        GuardCtx {
            samples: MIN_SAMPLE_UNITS - 1,
            ..Default::default()
        },
        GuardCtx {
            key_file: b"",
            ..Default::default()
        },
    ] {
        let src = source_via("nothing-to-ask.test", T_IDLE, || panic!("asked"));
        assert!(src.get_unit_keys(&ctx).expect("a skip").is_empty());
        assert_eq!(take_last_decode_reachability(), None);
    }
}

// ── A bad port is CONFIG, not an outage ────────────────────────────────

// A typo'd port must be `Config`, not `Unreachable`
#[test]
fn unparseable_port_is_a_config_fault_not_an_outage() {
    for url in [
        "https://example.com:notaport/keys",
        "http://example.com:99999/keys", // out of u16 range
        "https://example.com:/keys",     // empty port
    ] {
        assert_eq!(
            resolve_and_guard(url).expect_err("must be rejected").0,
            GuardFail::Config,
            "{url} is a configuration typo, not a service outage"
        );
    }
    // A WELL-FORMED port is still split off the host and honoured.
    let addrs = resolve_and_guard("https://8.8.8.8:8443/keys").expect("valid port accepted");
    assert_eq!(addrs[0].port(), 8443);
}

// The caller-visible half: a mistyped port must get `Err`, exactly like an outage (only the
// log text differs) — catches the `Ok(Vec::new())` regression from `GuardFail::Config`.
#[test]
fn query_with_a_mistyped_port_reports_a_failure_not_a_miss() {
    let src = OnlineSource::new("https://example.com:notaport/keys", "s3cr3t");
    let ctx = GuardCtx {
        mkb: Vec::new(),
        samples: MIN_SAMPLE_UNITS,
        ..Default::default()
    };
    assert_eq!(
        src.get_unit_keys(&ctx)
            .expect_err("a config fault means the service was never asked — never Ok(empty)")
            .code(),
        libfreemkv::error::E_KEY_SERVICE_URL_INVALID,
    );
}

// A guard-BLOCKED address travels the same `GuardFail::Config` arm and
// must be just as loud — distinct from the mistyped port above because
// it fails AFTER resolution, on the address check.
#[test]
fn query_against_a_guard_blocked_address_reports_a_failure_not_a_miss() {
    // 0.0.0.0 needs no DNS and is unconditionally rejected by is_blocked_ip.
    let src = OnlineSource::new("https://0.0.0.0/keys", "s3cr3t");
    let ctx = GuardCtx {
        mkb: Vec::new(),
        samples: MIN_SAMPLE_UNITS,
        ..Default::default()
    };
    assert_eq!(
        src.get_unit_keys(&ctx)
            .expect_err("a blocked address means the service was never asked")
            .code(),
        libfreemkv::error::E_KEY_SERVICE_URL_INVALID,
    );
}

// A host that does not resolve travels `query`'s OWN `Unreachable` arm
// (distinct from `Config` above) — still `Err`, never a genuine miss.
#[test]
fn query_against_an_unresolvable_host_reports_unreachable_as_a_failure() {
    let src = OnlineSource::new("https://this-host-does-not-exist.test/keys", "s3cr3t");
    let ctx = GuardCtx {
        mkb: Vec::new(),
        samples: MIN_SAMPLE_UNITS,
        ..Default::default()
    };
    assert_eq!(
        src.get_unit_keys(&ctx)
            .expect_err("an unresolvable host means the service was never asked")
            .code(),
        libfreemkv::error::E_KEY_SERVICE_HOST_NOT_FOUND,
    );
}

// ── One agent per address set, not one per query ────────────────────── A round-robin
// keyserver reorders the SAME addresses; still the same set, so it must reuse the agent.
#[test]
fn a_reordered_but_identical_address_set_reuses_the_agent() {
    let src = OnlineSource::new("https://keyserver.test/keys", "");
    let forward: Vec<SocketAddr> = vec![
        "8.8.8.8:443".parse().unwrap(),
        "8.8.4.4:443".parse().unwrap(),
    ];
    let reversed: Vec<SocketAddr> = forward.iter().rev().copied().collect();
    assert_ne!(forward, reversed, "the two orders must really differ");

    let first = src.agent_for(forward);
    let again = src.agent_for(reversed);
    assert!(
        Arc::ptr_eq(&first, &again),
        "a reordered but identical address SET must reuse the pinned agent"
    );

    // Same cardinality, one address swapped: a genuinely different set, so
    // never the same agent.
    let changed: Vec<SocketAddr> = vec![
        "8.8.8.8:443".parse().unwrap(),
        "1.1.1.1:443".parse().unwrap(),
    ];
    assert!(
        !Arc::ptr_eq(&first, &src.agent_for(changed)),
        "a different address set must never reuse an agent pinned elsewhere"
    );
}

// An FMTS disc calls `query` twice per rip; the agent is reused only while the freshly
// guarded address set is IDENTICAL.
#[test]
fn the_agent_is_reused_per_address_set_only() {
    let src = OnlineSource::new("https://keyserver.test/keys", "");
    let a: Vec<SocketAddr> = vec!["8.8.8.8:443".parse().unwrap()];
    let b: Vec<SocketAddr> = vec!["1.1.1.1:443".parse().unwrap()];

    let first = src.agent_for(a.clone());
    let second = src.agent_for(a.clone());
    assert!(
        Arc::ptr_eq(&first, &second),
        "the same pinned address set must reuse the agent (and its pooled TLS connection)"
    );

    let other = src.agent_for(b);
    assert!(
        !Arc::ptr_eq(&first, &other),
        "a DIFFERENT address set must never reuse an agent pinned elsewhere"
    );
    // And the address set is re-pinned, so going back re-builds.
    let back = src.agent_for(a);
    assert!(!Arc::ptr_eq(&first, &back));
}

// ── ST-K1a: stall-only key-service timeouts, mid-flight Stop (stop-design-v5 §2.7, §5.3)

/// Scaled T16 idle bound for the loopback tests (60 s in production).
const T_IDLE: Duration = Duration::from_secs(1);
/// Idle bound for a Stop test against a silent stub: well past the Stop, so only the Stop
/// can end the query, and short enough for the abandoned worker to drain within the test.
const T_STOP_IDLE: Duration = Duration::from_secs(2);
/// How long a stub holds a stalled connection; far past every bound under test.
const STUB_HOLD: Duration = Duration::from_secs(20);

fn source_via(
    host: &str,
    idle: Duration,
    resolve: impl Fn() -> Result<Vec<SocketAddr>, (GuardFail, String)> + Send + Sync + 'static,
) -> OnlineSource {
    let mut src = OnlineSource::new(format!("https://{host}/my-keys/decode"), "s3cr3t");
    src.test_net = Some(TestNet {
        resolve: Arc::new(resolve),
        base_url: format!("http://{host}/my-keys"),
        idle,
    });
    src
}

fn ctx_with_mkb(len: usize) -> GuardCtx {
    GuardCtx {
        mkb: vec![0x5a; len],
        samples: MIN_SAMPLE_UNITS,
        ..Default::default()
    }
}

/// What the loopback stub does with its one connection.
#[derive(Clone, Copy)]
enum Stub {
    /// Read the whole request, then answer with this status and [`NO_KEYS`].
    Answer(u16),
    /// Read the whole request, then never answer.
    NeverAnswer,
    /// Read the request head only, then stop reading.
    StallUpload,
    /// Answer 200 with a 100-byte body, send 5 bytes of it, then stall.
    StallBody,
    /// Answer 200, then [`NO_KEYS`], then `n` spaces, one per `gap`.
    TrickleBody { n: usize, gap: Duration },
    /// Read the body `chunk` bytes per `gap`, then answer 200 with [`NO_KEYS`].
    SlowReader { chunk: usize, gap: Duration },
}

// Reads one request head and returns it as sent.
fn read_head_text(sock: &mut std::net::TcpStream) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match sock.read(&mut byte) {
            Ok(0) | Err(_) => return String::new(),
            Ok(_) => head.push(byte[0]),
        }
    }
    String::from_utf8_lossy(&head).into_owned()
}

// Every value a request head gives the header `name`.
fn header_values<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
    head.lines()
        .filter_map(|l| l.split_once(':'))
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
        .collect()
}

fn body_len(head: &str) -> usize {
    header_values(head, "content-length")
        .first()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

fn read_head(sock: &mut std::net::TcpStream) -> usize {
    body_len(&read_head_text(sock))
}

fn read_body(sock: &mut std::net::TcpStream, mut left: usize, chunk: usize, gap: Duration) {
    let mut buf = vec![0u8; chunk.max(1)];
    while left > 0 {
        let want = left.min(buf.len());
        match sock.read(&mut buf[..want]) {
            Ok(0) | Err(_) => return,
            Ok(n) => left -= n,
        }
        if !gap.is_zero() {
            std::thread::sleep(gap);
        }
    }
}

/// A one-connection HTTP/1.1 stub on loopback, playing the key service.
fn stub_server(kind: Stub) -> SocketAddr {
    use std::io::Write as _;
    let listener =
        std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind stub listener");
    let addr = listener.local_addr().expect("stub address");
    std::thread::spawn(move || {
        let Ok((mut sock, _)) = listener.accept() else {
            return;
        };
        let len = read_head(&mut sock);
        let ok = |code: u16, body_len: usize| {
            format!("HTTP/1.1 {code} X\r\nContent-Length: {body_len}\r\nConnection: close\r\n\r\n")
        };
        match kind {
            Stub::Answer(code) => {
                read_body(&mut sock, len, 64 * 1024, Duration::ZERO);
                let _ = sock.write_all(format!("{}{NO_KEYS}", ok(code, NO_KEYS.len())).as_bytes());
            }
            Stub::NeverAnswer => {
                read_body(&mut sock, len, 64 * 1024, Duration::ZERO);
                std::thread::sleep(STUB_HOLD);
            }
            Stub::StallUpload => std::thread::sleep(STUB_HOLD),
            Stub::StallBody => {
                read_body(&mut sock, len, 64 * 1024, Duration::ZERO);
                let _ = sock.write_all(format!("{}{{\"keys\"", ok(200, 100)).as_bytes());
                std::thread::sleep(STUB_HOLD);
            }
            Stub::TrickleBody { n, gap } => {
                read_body(&mut sock, len, 64 * 1024, Duration::ZERO);
                let head = ok(200, NO_KEYS.len() + n);
                let _ = sock.write_all(format!("{head}{NO_KEYS}").as_bytes());
                for _ in 0..n {
                    std::thread::sleep(gap);
                    if sock.write_all(b" ").is_err() {
                        return;
                    }
                }
            }
            Stub::SlowReader { chunk, gap } => {
                read_body(&mut sock, len, chunk, gap);
                let _ = sock.write_all(format!("{}{NO_KEYS}", ok(200, NO_KEYS.len())).as_bytes());
            }
        }
        let _ = sock.flush();
    });
    addr
}

/// Polls `cond` every 10 ms until it holds or `within` passes.
fn eventually(within: Duration, cond: impl Fn() -> bool) -> bool {
    let t0 = std::time::Instant::now();
    while t0.elapsed() < within {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    cond()
}

/// Runs `query_with` on this thread and cancels `halt` after `after`; returns the
/// result and how long after the cancel it came back.
fn query_cancelled_after(
    src: &OnlineSource,
    ctx: &GuardCtx,
    after: Duration,
) -> (Result<Vec<UnitKey>, Error>, Duration) {
    let halt = Halt::new();
    let canceller = {
        let halt = halt.clone();
        std::thread::spawn(move || {
            std::thread::sleep(after);
            halt.cancel();
            std::time::Instant::now()
        })
    };
    let out = src.query_with(KeyKind::Unit, ctx, &halt);
    let returned = std::time::Instant::now();
    let cancelled = canceller.join().expect("canceller");
    (out, returned.saturating_duration_since(cancelled))
}

// KT1. Per spec, stop-design-v5 §2.7: "On Stop, the call returns `Halted` and
// records nothing." A hung host lookup must not hold the caller.
#[test]
fn query_halted_during_dns() {
    let host = "kt1.test";
    let src = source_via(host, T_IDLE, || {
        std::thread::sleep(Duration::from_secs(3));
        Err((GuardFail::Unreachable, "DNS resolution timed out".into()))
    });
    let (out, after_cancel) =
        query_cancelled_after(&src, &ctx_with_mkb(0), Duration::from_millis(100));
    assert_eq!(
        out.expect_err("a Stop is never an answer").code(),
        libfreemkv::error::E_HALTED
    );
    assert!(
        after_cancel <= Duration::from_secs(1),
        "Halted took {after_cancel:?}"
    );
    assert_eq!(
        take_last_decode_reachability(),
        None,
        "a Stop records nothing"
    );
    assert!(
        eventually(Duration::from_secs(8), || query_slots_in_flight(host) == 0),
        "the abandoned worker frees its slot when its lookup returns"
    );
}

// KT2. Per spec, stop-design-v5 §2.7: "The worker is abandoned. It ends on its own
// at the next T15–T17 bound, and its slot is freed then."
#[test]
fn query_halted_during_post() {
    let host = "kt2.test";
    let addr = stub_server(Stub::NeverAnswer);
    let src = source_via(host, T_STOP_IDLE, move || Ok(vec![addr]));
    let (out, after_cancel) =
        query_cancelled_after(&src, &ctx_with_mkb(0), Duration::from_millis(150));
    assert_eq!(
        out.expect_err("a Stop is never an answer").code(),
        libfreemkv::error::E_HALTED
    );
    assert!(
        after_cancel <= Duration::from_secs(1),
        "Halted took {after_cancel:?}"
    );
    assert_eq!(
        take_last_decode_reachability(),
        None,
        "a Stop records nothing"
    );
    assert!(
        eventually(Duration::from_secs(10), || query_slots_in_flight(host) == 0),
        "the worker ends at its own first-byte bound and frees its slot"
    );
}

// KT3. Per spec, stop-design-v5 §2.7 (D4): "When the cap is full, the caller waits
// halt-aware for a slot." The cap is "4 per host".
#[test]
fn slot_cap_waits_halt_aware() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let host = "kt3.test";
    let entered = Arc::new(AtomicUsize::new(0));
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let gate = Arc::new(Mutex::new(gate));
    let src = Arc::new({
        let entered = entered.clone();
        source_via(host, T_IDLE, move || {
            entered.fetch_add(1, Ordering::SeqCst);
            let _ = gate.lock().unwrap().recv_timeout(Duration::from_secs(10));
            Err((GuardFail::Unreachable, "released".into()))
        })
    });
    let spawn_query = |halt: Halt| {
        let src = src.clone();
        std::thread::spawn(move || src.query_with(KeyKind::Unit, &ctx_with_mkb(0), &halt))
    };
    let first_four: Vec<_> = (0..4).map(|_| spawn_query(Halt::new())).collect();
    assert!(eventually(Duration::from_secs(2), || entered
        .load(Ordering::SeqCst)
        == 4));

    let fifth = spawn_query(Halt::new());
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        entered.load(Ordering::SeqCst),
        4,
        "the 5th query must wait for a slot"
    );
    assert_eq!(query_slots_in_flight(host), MAX_QUERY_WORKERS_PER_HOST);

    // A cancel while waiting for a slot returns Halted and starts nothing.
    let waiting = Halt::new();
    let sixth = spawn_query(waiting.clone());
    std::thread::sleep(Duration::from_millis(100));
    waiting.cancel();
    let sixth = sixth.join().expect("sixth query");
    assert_eq!(
        sixth.expect_err("cancelled while waiting").code(),
        libfreemkv::error::E_HALTED
    );

    // One slot frees, so exactly the waiting 5th proceeds.
    release.send(()).unwrap();
    assert!(eventually(Duration::from_secs(2), || entered
        .load(Ordering::SeqCst)
        == 5));
    for _ in 0..4 {
        release.send(()).unwrap();
    }
    for q in first_four.into_iter().chain([fifth]) {
        assert_eq!(
            q.join().expect("query").expect_err("unreachable").code(),
            libfreemkv::error::E_KEY_SERVICE_HOST_NOT_FOUND
        );
    }
    assert_eq!(
        entered.load(Ordering::SeqCst),
        5,
        "the cancelled 6th never started"
    );
}

// KT4 (T16 a). Per spec, stop-design-v5 §2.7: "Receive headers and body | **60 s with
// no bytes read** | every read that returns bytes". A slow reply that keeps moving lives.
#[test]
fn slow_trickle_response_not_timed_out() {
    let n = 8;
    let gap = T_IDLE / 2;
    assert!(gap * n as u32 > 3 * T_IDLE, "total must exceed 3 × idle");
    let addr = stub_server(Stub::TrickleBody { n, gap });
    let src = source_via("kt4.test", T_IDLE, move || Ok(vec![addr]));
    let out = src.query_with(KeyKind::Unit, &ctx_with_mkb(0), &Halt::new());
    assert_eq!(out.expect("a moving reply is never timed out"), Vec::new());
}

// KT5 (T16 b). Per spec, stop-design-v5 T16: "no bytes moved" for 60 s → "`Transport`
// reachability". A reply that stops mid-body fails at idle, as a transport failure.
#[test]
fn stalled_response_body_times_out_on_idle() {
    let addr = stub_server(Stub::StallBody);
    let src = source_via("kt5.test", T_IDLE, move || Ok(vec![addr]));
    let t0 = std::time::Instant::now();
    let out = src.query_with(KeyKind::Unit, &ctx_with_mkb(0), &Halt::new());
    let took = t0.elapsed();
    assert_eq!(
        out.expect_err("a stalled reply is no answer").code(),
        libfreemkv::error::E_KEY_SERVICE_TIMEOUT
    );
    assert!(
        took <= T_IDLE + Duration::from_secs(1),
        "stall cut after {took:?}"
    );
    assert_eq!(
        take_last_decode_reachability(),
        Some(DecodeReachability::Transport)
    );
}

// KT6 (T16 a, send side). Per spec, stop-design-v5 §2.7: "Send request and body |
// **60 s with no bytes written** | every write that moves bytes".
#[test]
fn slow_upload_not_timed_out() {
    let gap = T_IDLE / 2;
    let chunk = 1024 * 1024;
    let mkb = 8 * 1024 * 1024;
    let addr = stub_server(Stub::SlowReader { chunk, gap });
    let src = source_via("kt6.test", T_IDLE, move || Ok(vec![addr]));
    let t0 = std::time::Instant::now();
    let out = src.query_with(KeyKind::Unit, &ctx_with_mkb(mkb), &Halt::new());
    assert!(
        t0.elapsed() > 3 * T_IDLE,
        "the upload must outlast 3 × idle to prove anything"
    );
    assert_eq!(out.expect("a moving upload is never timed out"), Vec::new());
}

// KT7a. Per spec, stop-design-v5 T17: "**60 s + body / 256 KiB/s (D3)**" — the one
// phase with no byte signal while the server processes the upload.
#[test]
fn await_first_byte_budget_scales_with_body() {
    let idle = Duration::from_secs(60);
    assert_eq!(FIRST_BYTE_RATE, 256 * 1024);
    assert_eq!(first_byte_budget(idle, 0), idle);
    assert_eq!(first_byte_budget(idle, 256 * 1024), Duration::from_secs(61));
    assert_eq!(
        first_byte_budget(idle, 128 * 1024),
        Duration::from_millis(60_500)
    );
    // The largest forwardable MKB (64 MiB) buys 256 s of server processing.
    assert_eq!(
        first_byte_budget(idle, 64 * 1024 * 1024),
        Duration::from_secs(316)
    );
    // The largest request saturates instead of overflowing, and never undercuts idle.
    let huge = first_byte_budget(idle, u64::MAX);
    assert!(huge >= idle && huge > first_byte_budget(idle, 64 * 1024 * 1024));
}

// KT7b. Per spec, stop-design-v5 T17: a server that never answers after the body fails
// at "60 s + body / 256 KiB/s" as `Transport` — not at the bare idle bound.
#[test]
fn await_first_byte_budget_expires_without_first_byte() {
    let mkb = 96 * 1024;
    // A lower bound on the bytes written: the base64 MKB alone.
    let floor = first_byte_budget(T_IDLE, (mkb as u64).div_ceil(3) * 4);
    assert!(
        floor >= T_IDLE + Duration::from_millis(400),
        "the body must matter"
    );
    let addr = stub_server(Stub::NeverAnswer);
    let src = source_via("kt7.test", T_IDLE, move || Ok(vec![addr]));
    let t0 = std::time::Instant::now();
    let out = src.query_with(KeyKind::Unit, &ctx_with_mkb(mkb), &Halt::new());
    let took = t0.elapsed();
    assert_eq!(
        out.expect_err("no first byte is no answer").code(),
        libfreemkv::error::E_KEY_SERVICE_TIMEOUT
    );
    assert!(
        took >= floor,
        "fired at {took:?}, before the {floor:?} first-byte budget"
    );
    assert!(
        took <= floor + Duration::from_secs(1),
        "fired late: {took:?}"
    );
    assert_eq!(
        take_last_decode_reachability(),
        Some(DecodeReachability::Transport)
    );
}

// KT8. Per spec, stop-design-v5 §2.7: "Reachability is recorded on the caller's thread,
// and only when the worker's result arrives." RFC 9110 §15.6 (SS-20): "The 5xx (Server
// Error) class of status code indicates that the server is aware that it has erred".
#[test]
fn reachability_recorded_on_caller_thread_only_on_result() {
    for (host, code) in [("kt8a.test", 200u16), ("kt8b.test", 503)] {
        let addr = stub_server(Stub::Answer(code));
        let src = source_via(host, T_IDLE, move || Ok(vec![addr]));
        let _ = src.query_with(KeyKind::Unit, &ctx_with_mkb(0), &Halt::new());
        assert_eq!(
            take_last_decode_reachability(),
            Some(DecodeReachability::Status(code)),
            "an answer ({code}) is recorded on the calling thread"
        );
    }
    // A Stop records nothing, then or later: the late worker result reaches no caller.
    let host = "kt8c.test";
    let addr = stub_server(Stub::NeverAnswer);
    let src = source_via(host, T_STOP_IDLE, move || Ok(vec![addr]));
    let (out, _) = query_cancelled_after(&src, &ctx_with_mkb(0), Duration::from_millis(100));
    assert_eq!(
        out.expect_err("stopped").code(),
        libfreemkv::error::E_HALTED
    );
    assert!(eventually(
        Duration::from_secs(10),
        || query_slots_in_flight(host) == 0
    ));
    assert_eq!(
        take_last_decode_reachability(),
        None,
        "a stopped query records nothing"
    );
}

// KT10. Per spec, stop-design-v5 §2.7: "a Stop … lands within one slice even while DNS,
// connect, upload or download is in progress." Each stall is cancelled at its stage.
#[test]
fn stop_mid_flight_returns_within_a_slice() {
    let idle = Duration::from_secs(2);
    for (host, stub, mkb) in [
        ("kt10a.test", Stub::NeverAnswer, 0),
        ("kt10b.test", Stub::StallUpload, 8 * 1024 * 1024),
        ("kt10c.test", Stub::StallBody, 0),
    ] {
        let addr = stub_server(stub);
        let src = source_via(host, idle, move || Ok(vec![addr]));
        let (out, after_cancel) =
            query_cancelled_after(&src, &ctx_with_mkb(mkb), Duration::from_millis(300));
        assert_eq!(
            out.expect_err(host).code(),
            libfreemkv::error::E_HALTED,
            "{host}"
        );
        assert!(
            after_cancel <= Duration::from_secs(1),
            "{host}: Halted took {after_cancel:?}"
        );
        assert_eq!(
            take_last_decode_reachability(),
            None,
            "{host}: a Stop records nothing"
        );
        // The abandoned worker ends at its own T16/T17 bound, which frees its slot.
        let bound = first_byte_budget(idle, (mkb as u64).div_ceil(3) * 4 + 4096);
        assert!(
            eventually(bound + Duration::from_secs(2), || query_slots_in_flight(
                host
            ) == 0),
            "{host}: the worker's slot was never freed"
        );
    }
}

// G12. Per spec, RFC 9110 §15.4 (SS-20): "The 3xx (Redirection) class of status code
// indicates that further action needs to be taken by the user agent". Never followed.
// Guard: do not change without a spec citation proving otherwise.
#[test]
fn the_agent_keeps_zero_redirects_and_no_proxy_after_the_timeout_change() {
    for agent in [
        hardened_agent(Vec::new()),
        hardened_agent_with(Vec::new(), T_IDLE),
    ] {
        assert_eq!(agent.config().max_redirects(), 0);
        assert!(agent.config().proxy().is_none());
    }
}

// G13. Per stop-design-v5 §5.9 G13: "the byte caps are unchanged: keysources
// `MAX_RESPONSE_BYTES`". Guard: do not change without a spec citation proving otherwise.
#[test]
fn the_reply_byte_cap_is_unchanged() {
    assert_eq!(MAX_RESPONSE_BYTES, 1024 * 1024);
}

// Per keys-upfront-design §2.1 invariant 4 ("No lookups after K exists") and the user
// rule "never call the key service twice": a Stop during the host lookup must send
// nothing, so a reopen's query is the only one the service ever sees.
#[test]
fn a_stop_during_the_lookup_never_reaches_the_service() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let host = "kt1b.test";
    let listener =
        std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind stub listener");
    let addr = listener.local_addr().expect("stub address");
    listener.set_nonblocking(true).expect("nonblocking stub");
    let connections = Arc::new(AtomicUsize::new(0));
    {
        let connections = connections.clone();
        std::thread::spawn(move || {
            let t0 = std::time::Instant::now();
            while t0.elapsed() < Duration::from_secs(5) {
                if listener.accept().is_ok() {
                    connections.fetch_add(1, Ordering::SeqCst);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });
    }
    let src = source_via(host, T_IDLE, move || {
        std::thread::sleep(Duration::from_millis(500));
        Ok(vec![addr])
    });
    let (out, _) = query_cancelled_after(&src, &ctx_with_mkb(0), Duration::from_millis(100));
    assert_eq!(
        out.expect_err("stopped").code(),
        libfreemkv::error::E_HALTED
    );
    assert!(eventually(
        Duration::from_secs(3),
        || query_slots_in_flight(host) == 0
    ));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        connections.load(Ordering::SeqCst),
        0,
        "a stopped query must send nothing"
    );
}

// A Stop that is already pending costs nothing: no samples gathered, no MKB encoded.
#[test]
fn a_pending_stop_returns_before_the_body_is_built() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct CountingCtx(AtomicUsize);
    impl ResolveCtx for CountingCtx {
        fn disc_hash(&self) -> &str {
            "0x422EB"
        }
        fn title(&self) -> Option<&str> {
            None
        }
        fn vid(&self) -> Option<libfreemkv::aacs::types::Vid> {
            None
        }
        fn mkb(&self) -> Result<&[u8], Error> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(&[])
        }
        fn enc_title_keys(&self) -> Result<&[[u8; 16]], Error> {
            Ok(&[])
        }
        fn samples(&self, _n: usize) -> Result<Vec<Vec<u8>>, Error> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(vec![vec![0u8; 16]; MIN_SAMPLE_UNITS])
        }
        fn unit_key_ro(&self) -> &[u8] {
            self.0.fetch_add(1, Ordering::SeqCst);
            b"key file"
        }
    }
    let src = source_via("kt1c.test", T_IDLE, || Ok(Vec::new()));
    let halt = Halt::new();
    halt.cancel();
    let ctx = CountingCtx(AtomicUsize::new(0));
    let out = src.query_with(KeyKind::Unit, &ctx, &halt);
    assert_eq!(
        out.expect_err("stopped").code(),
        libfreemkv::error::E_HALTED
    );
    assert_eq!(
        ctx.0.load(Ordering::SeqCst),
        0,
        "no disc material read after a Stop"
    );
    assert_eq!(take_last_decode_reachability(), None);
}

// ── KU-K1: `last_failure_was_transport` (J13, J15) ──────────────────────

// KU J23: the VID is part of the request, so a Missing piece might open with the disc's VID in
// hand (E7034).
#[test]
fn online_source_uses_the_vid() {
    assert!(OnlineSource::new("https://keyserver.test/keys", "s3cr3t").uses_vid());
}

#[test]
fn last_failure_was_transport_is_false_before_any_query() {
    let src = OnlineSource::new("https://keyserver.test/keys", "s3cr3t");
    assert!(!src.last_failure_was_transport());
}

// Per J15/J13: a DNS failure never answers, so it is transport-class and gets retried.
#[test]
fn last_failure_was_transport_true_after_dns_failure() {
    let src = source_via("kuk1a.test", T_IDLE, || {
        Err((GuardFail::Unreachable, "did not resolve".into()))
    });
    assert!(src.get_unit_keys(&ctx_with_mkb(0)).is_err());
    assert!(
        src.last_failure_was_transport(),
        "a DNS failure is transport-class"
    );
}

// A refused connection never answers either — transport-class (J13's "connect").
#[test]
fn last_failure_was_transport_true_after_connect_refused() {
    let refused: SocketAddr = ([127, 0, 0, 1], 1).into();
    let src = source_via("kuk1b.test", T_IDLE, move || Ok(vec![refused]));
    assert!(src.get_unit_keys(&ctx_with_mkb(0)).is_err());
    assert!(
        src.last_failure_was_transport(),
        "a refused connection is transport-class"
    );
}

// Stop-design-v5 T16: "no bytes moved" for the idle bound is a transport-class timeout.
#[test]
fn last_failure_was_transport_true_after_idle_timeout() {
    let addr = stub_server(Stub::NeverAnswer);
    let src = source_via("kuk1c.test", T_IDLE, move || Ok(vec![addr]));
    assert!(src.get_unit_keys(&ctx_with_mkb(0)).is_err());
    assert!(
        src.last_failure_was_transport(),
        "an idle stall is transport-class"
    );
}

// J15: a 5xx (or any decode reply) IS an answer, so it must never look transport-class —
// that would re-ask a source the service already answered ("never call it twice").
#[test]
fn last_failure_was_transport_false_after_5xx() {
    let addr = stub_server(Stub::Answer(503));
    let src = source_via("kuk1d.test", T_IDLE, move || Ok(vec![addr]));
    assert!(src.get_unit_keys(&ctx_with_mkb(0)).is_err());
    assert!(
        !src.last_failure_was_transport(),
        "the service answered (5xx) — never re-asked"
    );
}

// J15: "reset it on success" — a later answer must clear a prior transport verdict.
#[test]
fn last_failure_was_transport_resets_on_success() {
    let ok_addr = stub_server(Stub::Answer(200));
    let refused: SocketAddr = ([127, 0, 0, 1], 1).into();
    let target = Arc::new(Mutex::new(refused));
    let for_resolve = target.clone();
    let src = source_via("kuk1e.test", T_IDLE, move || {
        Ok(vec![*for_resolve.lock().unwrap()])
    });
    assert!(src.get_unit_keys(&ctx_with_mkb(0)).is_err());
    assert!(src.last_failure_was_transport());
    *target.lock().unwrap() = ok_addr;
    assert!(src.get_unit_keys(&ctx_with_mkb(0)).is_ok());
    assert!(
        !src.last_failure_was_transport(),
        "a success must reset the flag"
    );
}

// Regression: freemkv-library's server takes the reachability slot itself
// after `resolve`, to classify a no-key without a second probe.
// `last_failure_was_transport` must PEEK it, not TAKE it (never ask twice).
#[test]
fn recording_last_failure_does_not_erase_the_reachability_slot() {
    let addr = stub_server(Stub::Answer(404));
    let src = source_via("kuk1f.test", T_IDLE, move || Ok(vec![addr]));
    assert!(src.get_unit_keys(&ctx_with_mkb(0)).unwrap().is_empty());
    assert_eq!(
        take_last_decode_reachability(),
        Some(DecodeReachability::Status(404)),
        "get_unit_keys must leave the slot for a later caller (e.g. the server) to read"
    );

    let addr = stub_server(Stub::Answer(404));
    let src = source_via("kuk1g.test", T_IDLE, move || Ok(vec![addr]));
    assert!(src.get_fmts_indexes(&ctx_with_mkb(0)).unwrap().is_empty());
    assert_eq!(
        take_last_decode_reachability(),
        Some(DecodeReachability::Status(404)),
        "get_fmts_indexes must leave the slot too"
    );
}

// The base and forensic paths share `query_with`, so the flag must update
// through `get_fmts_indexes` exactly as it does through `get_unit_keys`.
#[test]
fn last_failure_was_transport_true_through_get_fmts_indexes() {
    let addr = stub_server(Stub::NeverAnswer);
    let src = source_via("kuk1h.test", T_IDLE, move || Ok(vec![addr]));
    assert!(src.get_fmts_indexes(&ctx_with_mkb(0)).is_err());
    assert!(
        src.last_failure_was_transport(),
        "get_fmts_indexes must classify the failure too"
    );
}

// Stop-design-v5 T16: a reply that stalls mid-BODY (not just before the
// first byte) is still "no bytes moved" past idle — transport-class.
#[test]
fn last_failure_was_transport_true_after_mid_body_stall() {
    let addr = stub_server(Stub::StallBody);
    let src = source_via("kuk1i.test", T_IDLE, move || Ok(vec![addr]));
    assert!(src.get_unit_keys(&ctx_with_mkb(0)).is_err());
    assert!(
        src.last_failure_was_transport(),
        "a mid-body stall is transport-class"
    );
}

// J15: a definite answer after a transport failure must clear the flag — the
// NEXT verdict always wins, so a stale `true` never survives past one query.
#[test]
fn last_failure_was_transport_resets_from_true_on_5xx() {
    let refused: SocketAddr = ([127, 0, 0, 1], 1).into();
    let answering = stub_server(Stub::Answer(503));
    let target = Arc::new(Mutex::new(refused));
    let for_resolve = target.clone();
    let src = source_via("kuk1j.test", T_IDLE, move || {
        Ok(vec![*for_resolve.lock().unwrap()])
    });
    assert!(src.get_unit_keys(&ctx_with_mkb(0)).is_err());
    assert!(src.last_failure_was_transport());
    *target.lock().unwrap() = answering;
    assert!(src.get_unit_keys(&ctx_with_mkb(0)).is_err());
    assert!(
        !src.last_failure_was_transport(),
        "a 5xx answer must clear a prior transport verdict"
    );
}
// ── ST-K1b: `ctx.halt()` / `ctx.progress()` wired to KU's ctx (stop-design-v5 §2.7) ──

// `get_unit_keys` must wait on `ctx.halt()`, not a fresh `Halt::new()` — a Stop
// reaching only the KU ctx must still land within one slice.
#[test]
fn stop_during_stalled_post_returns_halted_via_ctx_halt() {
    let addr = stub_server(Stub::NeverAnswer);
    let src = source_via("stk1b1.test", T_IDLE, move || Ok(vec![addr]));
    let halt = Halt::new();
    let ctx = GuardCtx {
        key_file: b"key file",
        mkb: Vec::new(),
        samples: MIN_SAMPLE_UNITS,
        halt: Some(halt.clone()),
        progress: None,
    };
    let canceller = {
        let halt = halt.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            halt.cancel();
        })
    };
    let out = src.get_unit_keys(&ctx);
    canceller.join().expect("canceller");
    assert_eq!(
        out.expect_err("a ctx.halt() Stop is never an answer")
            .code(),
        libfreemkv::error::E_HALTED
    );
}

// T29: `ctx.progress()` must bump on body bytes moved, WHILE the call is
// still running — not only once, after it ends.
#[test]
fn progress_bumps_during_a_slow_body() {
    let n = 6;
    let gap = T_IDLE / 2;
    let addr = stub_server(Stub::TrickleBody { n, gap });
    let src = Arc::new(source_via("stk1b2.test", T_IDLE, move || Ok(vec![addr])));
    let progress = Liveness::new();
    let ctx = GuardCtx {
        key_file: b"key file",
        mkb: Vec::new(),
        samples: MIN_SAMPLE_UNITS,
        halt: None,
        progress: Some(progress.clone()),
    };
    let handle = {
        let src = src.clone();
        std::thread::spawn(move || src.get_unit_keys(&ctx))
    };
    // The head has arrived by now, so what was counted includes the upload and the answer:
    // any further bump comes from reading the body.
    std::thread::sleep(gap + gap / 2);
    let mid_flight = progress.get();
    let out = handle.join().expect("query thread");
    assert!(mid_flight > 0, "progress must bump before the trickle ends");
    assert_eq!(
        out.expect("a trickled answer without keys is a genuine miss"),
        Vec::new()
    );
    assert!(
        progress.get() > mid_flight,
        "reading the body must bump progress, stayed at {mid_flight}"
    );
}

// §2.1 bullet 3: "The K1 worker holds `busy()` while a key-service call is in
// flight." An `idle_only` `StallTimer` on the same `Liveness` must never see
// `Expired` while the call runs, even though a `NeverAnswer` stub sends nothing.
#[test]
fn busy_is_held_during_the_call() {
    let addr = stub_server(Stub::NeverAnswer);
    let src = Arc::new(source_via("stk1b3.test", T_IDLE, move || Ok(vec![addr])));
    let progress = Liveness::new();
    let ctx = GuardCtx {
        key_file: b"key file",
        mkb: Vec::new(),
        samples: MIN_SAMPLE_UNITS,
        halt: None,
        progress: Some(progress.clone()),
    };
    let mut timer = libfreemkv::halt::StallTimer::idle_only(T_IDLE / 4, &progress);
    let handle = {
        let src = src.clone();
        std::thread::spawn(move || src.get_unit_keys(&ctx))
    };
    // The upload's own bumps are consumed by the first poll; after it only `busy()` can
    // hold the timer off.
    assert!(eventually(T_IDLE, || progress.get() > 0));
    std::thread::sleep(T_IDLE / 10);
    let _ = timer.poll(&progress);
    std::thread::sleep(T_IDLE / 2);
    let stall = timer.poll(&progress);
    let _ = handle.join();
    assert!(
        !matches!(stall, libfreemkv::halt::Stall::Expired),
        "busy() must hold off the idle timer while the call is in flight: got {stall:?}"
    );
}

// ── Mutation-hardening ─────────────────────────────────────────────────

#[derive(Debug)]
struct FakeInner {
    buffers: ureq::unversioned::transport::LazyBuffers,
    write_ok: bool,
    open: bool,
    tls: bool,
}
impl FakeInner {
    fn new(write_ok: bool, open: bool, tls: bool) -> Self {
        Self {
            buffers: ureq::unversioned::transport::LazyBuffers::new(16, 16),
            write_ok,
            open,
            tls,
        }
    }
}
impl Transport for FakeInner {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }
    fn transmit_output(&mut self, _amount: usize, _t: NextTimeout) -> Result<(), ureq::Error> {
        if self.write_ok {
            Ok(())
        } else {
            Err(ureq::Error::Io(std::io::ErrorKind::BrokenPipe.into()))
        }
    }
    fn await_input(&mut self, _t: NextTimeout) -> Result<bool, ureq::Error> {
        Ok(true)
    }
    fn is_open(&mut self) -> bool {
        self.open
    }
    fn is_tls(&self) -> bool {
        self.tls
    }
}

fn idle_over(inner: FakeInner) -> IdleTransport<FakeInner> {
    IdleTransport {
        inner,
        idle: T_IDLE,
        request_bytes: 0,
        awaiting_reply: false,
    }
}

#[test]
fn idle_transport_forwards_is_open_and_is_tls() {
    let mut t = idle_over(FakeInner::new(true, true, true));
    assert!(t.is_open());
    assert!(t.is_tls());
    let mut t = idle_over(FakeInner::new(true, false, false));
    assert!(!t.is_open());
    assert!(!t.is_tls());
}

#[test]
fn idle_transport_bumps_progress_only_for_successful_nonempty_writes() {
    let progress = Liveness::new();
    ACTIVE_QUERY_PROGRESS.with(|p| *p.borrow_mut() = Some(progress.clone()));
    let mut ok = idle_over(FakeInner::new(true, true, false));
    let mut bad = idle_over(FakeInner::new(false, true, false));

    let before = progress.get();
    ok.transmit_output(0, NextTimeout::default()).unwrap();
    assert_eq!(progress.get(), before, "a zero-byte write moves nothing");

    assert!(bad.transmit_output(5, NextTimeout::default()).is_err());
    assert_eq!(progress.get(), before, "a failed write moves nothing");

    ok.transmit_output(5, NextTimeout::default()).unwrap();
    assert!(progress.get() > before, "a real write bumps");
    ACTIVE_QUERY_PROGRESS.with(|p| *p.borrow_mut() = None);
}

#[test]
fn within_takes_the_tighter_of_timeout_and_bound() {
    let t = |after| NextTimeout {
        after,
        ..NextTimeout::default()
    };
    let bound = Duration::from_secs(5);
    assert_eq!(
        within(t(UreqDuration::from_secs(1)), bound).after,
        UreqDuration::from_secs(1)
    );
    assert_eq!(
        within(t(UreqDuration::from_secs(9)), bound).after,
        UreqDuration::from_secs(5)
    );
    assert_eq!(
        within(t(UreqDuration::NotHappening), bound).after,
        UreqDuration::from_secs(5)
    );
}

#[test]
fn query_slot_is_released_only_when_the_last_one_drops() {
    let host = "slot-release.test";
    let halt = Halt::new();
    let a = acquire_query_slot(host, &halt).unwrap();
    let b = acquire_query_slot(host, &halt).unwrap();
    assert_eq!(query_slots_in_flight(host), 2);
    drop(a);
    assert_eq!(query_slots_in_flight(host), 1);
    drop(b);
    assert_eq!(query_slots_in_flight(host), 0);
    assert!(!QUERY_INFLIGHT.lock().unwrap().contains_key(host));
}

#[test]
fn query_with_clears_the_previous_reachability() {
    set_last_decode_reachability(Some(DecodeReachability::Transport));
    let src = OnlineSource::new("", "");
    assert!(
        src.query_with(KeyKind::Unit, &GuardCtx::default(), &Halt::new())
            .unwrap()
            .is_empty()
    );
    assert_eq!(take_last_decode_reachability(), None);
}

// ── Pasted settings, the connection test, and one code per failure ─────

// A line break pasted with the token or the URL used to fail every request before it was
// sent, and was reported as an outage (E7028).
#[test]
fn a_pasted_line_break_or_space_does_not_stop_the_request() {
    let addr = stub_server(Stub::Answer(200));
    let mut src = OnlineSource::new(
        "\u{feff} https://paste.test/keys\r\n",
        " s3c\nr3t\u{200b}\n",
    );
    assert_eq!(src.base_url, "https://paste.test/keys");
    assert_eq!(src.secret, "s3cr3t");
    src.test_net = Some(TestNet {
        resolve: Arc::new(move || Ok(vec![addr])),
        base_url: "http://paste.test/keys".into(),
        idle: T_IDLE,
    });
    assert_eq!(src.get_unit_keys(&ctx_with_mkb(0)).unwrap(), Vec::new());
    assert!(check_keyserver_url_static(" https://8.8.8.8/keys\n").is_ok());
}

// Neither is a transport failure: nothing was sent, so `resolve` must not retry for a minute.
#[test]
fn a_url_or_token_that_cannot_be_sent_has_its_own_code_and_no_request() {
    use libfreemkv::error as c;
    for (url, token, want) in [
        (
            "https://keyserver.test/a b",
            "tok",
            c::E_KEY_SERVICE_URL_INVALID,
        ),
        (
            "https://keyserver.test/k",
            "to ken",
            c::E_KEY_SERVICE_TOKEN_INVALID,
        ),
        (
            "https://keyserver.test/k",
            "tok\u{2026}",
            c::E_KEY_SERVICE_TOKEN_INVALID,
        ),
    ] {
        let src = OnlineSource::new(url, token);
        let err = src
            .get_unit_keys(&ctx_with_mkb(0))
            .expect_err("never asked");
        assert_eq!(err.code(), want, "{url} {token}");
        assert!(!src.last_failure_was_transport(), "{url} {token}");
        assert_eq!(take_last_decode_reachability(), None, "{url} {token}");
        assert_eq!(src.test_connection().unwrap_err().code(), want);
    }
}

// Each way a request can end without an HTTP status has its own code.
#[test]
fn a_failed_request_is_told_apart_by_what_failed() {
    use libfreemkv::error as c;
    use std::io::{Error as Io, ErrorKind as K};
    let connected = Wire {
        connected: true,
        ..Wire::default()
    };
    let sent = Wire {
        sent: 99,
        ..connected
    };
    let answered = Wire {
        answered: true,
        ..sent
    };
    let io = |kind| ureq::Error::Io(Io::from(kind));
    let gzip = |kind| ureq::Error::Decompress("gzip", Io::from(kind));
    for (e, wire, want) in [
        (
            io(K::ConnectionRefused),
            Wire::default(),
            c::E_KEY_SERVICE_UNAVAILABLE,
        ),
        (
            io(K::ConnectionReset),
            connected,
            c::E_KEY_SERVICE_UNAVAILABLE,
        ),
        (io(K::InvalidData), Wire::default(), c::E_KEY_SERVICE_TLS),
        (ureq::Error::Tls("x"), Wire::default(), c::E_KEY_SERVICE_TLS),
        // A TLS fault after the request went out: something was sent, so never E7038.
        (io(K::InvalidData), answered, c::E_KEY_SERVICE_BAD_REPLY),
        (io(K::InvalidData), sent, c::E_KEY_SERVICE_UNAVAILABLE),
        // A compressed reply: damaged, or cut off or stalled on the way.
        (gzip(K::InvalidInput), answered, c::E_KEY_SERVICE_BAD_REPLY),
        (
            gzip(K::ConnectionReset),
            answered,
            c::E_KEY_SERVICE_UNAVAILABLE,
        ),
        (gzip(K::TimedOut), answered, c::E_KEY_SERVICE_TIMEOUT),
        (
            ureq::Error::HostNotFound,
            Wire::default(),
            c::E_KEY_SERVICE_HOST_NOT_FOUND,
        ),
        (io(K::TimedOut), connected, c::E_KEY_SERVICE_TIMEOUT),
        (
            io(K::TimedOut),
            Wire::default(),
            c::E_KEY_SERVICE_UNAVAILABLE,
        ),
        (
            ureq::Error::BadUri("x".into()),
            Wire::default(),
            c::E_KEY_SERVICE_URL_INVALID,
        ),
    ] {
        assert_eq!(classify_send_error(&e, wire).code(), want, "{e:?}");
    }
}

// The log names the kind of failure, never a text that could hold the host or the token.
#[test]
fn the_logged_cause_holds_no_host_or_text() {
    let secret = std::io::Error::other("key.example refused s3cr3t");
    assert_eq!(failure_label(&ureq::Error::Io(secret)), "Io(Other)");
    let uri = ureq::Error::BadUri("https://key.example".into());
    assert_eq!(failure_label(&uri), "BadUri(");
}

// A request the HTTP client refused to build says which part was at fault: a line break in
// the token looked the same in the log as a service that was down.
#[test]
fn the_logged_cause_names_the_part_that_could_not_be_sent() {
    let agent = hardened_agent(Vec::new());
    let token = agent
        .post("https://key.example/")
        .header("Authorization", "Bearer s3cr3t\n")
        .send_empty()
        .unwrap_err();
    assert_eq!(failure_label(&token), "Http(invalid token header)");
    let url = agent
        .post("https://key.example/a b")
        .send_empty()
        .unwrap_err();
    assert_eq!(failure_label(&url), "Http(invalid URL)");
}

#[test]
fn a_failure_names_how_far_the_request_got() {
    let at = |connected, sent, answered| Wire {
        body_bytes: 10,
        connected,
        sent,
        answered,
        ..Wire::default()
    };
    assert_eq!(at(false, 0, false).stage(), "connecting");
    assert_eq!(at(true, 4, false).stage(), "uploading the request");
    assert_eq!(at(true, 99, false).stage(), "waiting for the answer");
    assert_eq!(at(true, 99, true).stage(), "reading the answer");
}

#[test]
fn the_connection_test_reports_what_the_service_said() {
    use libfreemkv::error as c;
    for (status, want) in [
        (204, Ok(KeyserverAnswer::TokenAccepted)),
        (404, Ok(KeyserverAnswer::TokenNotConfirmed(404))),
        // A web site of some other kind.
        (200, Err(c::E_KEY_SERVICE_BAD_REPLY)),
        (302, Err(c::E_KEY_SERVICE_BAD_REPLY)),
        (401, Err(c::E_KEY_SERVICE_UNAUTHORIZED)),
        (429, Err(c::E_KEY_SERVICE_RATE_LIMITED)),
        (503, Err(c::E_KEY_SERVICE_SERVER_ERROR)),
    ] {
        let got = interpret_status(Ok(reply(status, ""))).map_err(|e| e.code());
        assert_eq!(got, want, "HTTP {status}");
    }

    let refused: SocketAddr = ([127, 0, 0, 1], 1).into();
    let src = source_via("check2.test", T_IDLE, move || Ok(vec![refused]));
    assert_eq!(
        src.test_connection().unwrap_err().code(),
        c::E_KEY_SERVICE_UNAVAILABLE
    );
    assert_eq!(
        take_last_decode_reachability(),
        Some(DecodeReachability::Transport)
    );
}

// ── Unreadable answers, the scheme's spelling ──────────────────────────

// An answer the client cannot read is still an answer: it is not retried for 60 s.
#[test]
fn an_unreadable_answer_is_not_a_transport_failure() {
    let mut head = b"HTTP/1.1 200 X\r\nX-Long: ".to_vec();
    head.resize(200_000, b'x');
    let addr = raw_reply_stub(head);
    let src = source_via("long-head.test", T_IDLE, move || Ok(vec![addr]));
    let err = src.get_unit_keys(&ctx_with_mkb(0)).expect_err("unreadable");
    assert_eq!(err.code(), libfreemkv::error::E_KEY_SERVICE_BAD_REPLY);
    assert_eq!(take_last_decode_reachability(), None);
    assert!(!src.last_failure_was_transport());
}

// RFC 3986 §3.1: a scheme's case does not matter. Cleartext http stays refused in any case.
#[test]
fn the_https_scheme_is_accepted_in_any_case() {
    for url in ["HTTPS://8.8.8.8/keys", "Https://8.8.8.8/keys"] {
        assert_eq!(check_keyserver_url_static(url), Ok(()), "{url}");
        assert_eq!(check_keyserver_url(url), Ok(()), "{url}");

        let addr = stub_server(Stub::Answer(200));
        let mut src = OnlineSource::new(url, "tok");
        src.test_net = Some(TestNet {
            resolve: Arc::new(move || Ok(vec![addr])),
            base_url: "http://case.test/keys".into(),
            idle: T_IDLE,
        });
        assert_eq!(
            src.get_unit_keys(&ctx_with_mkb(0)).map_err(|e| e.code()),
            Ok(Vec::new()),
            "{url}"
        );
    }
    for url in ["http://8.8.8.8/keys", "HTTP://8.8.8.8/keys"] {
        assert!(check_keyserver_url_static(url).is_err(), "{url}");
    }
}

// ── The example requests and answers of `tests/protocol` ───────────────

/// An example for those who write a service. The client is tested with the same file.
macro_rules! example {
    ($name:literal) => {
        include_str!(concat!("../tests/protocol/", $name))
    };
}

/// The disc an example request is about.
struct ExampleDisc {
    key_file: Vec<u8>,
    mkb: Vec<u8>,
    vid: Option<[u8; 16]>,
    samples: Vec<Vec<u8>>,
}

impl ExampleDisc {
    fn of(request: &serde_json::Value) -> Self {
        let bytes = |v: &serde_json::Value| {
            let text = v.as_str().expect("Base64 text");
            let b64 = base64::engine::general_purpose::STANDARD;
            b64.decode(text).expect("standard Base64")
        };
        Self {
            key_file: bytes(&request["key_file"]),
            mkb: request.get("mkb").map(bytes).unwrap_or_default(),
            vid: hex_field(request, "volume_id"),
            samples: request["samples"]
                .as_array()
                .expect("samples")
                .iter()
                .map(bytes)
                .collect(),
        }
    }
}

impl ResolveCtx for ExampleDisc {
    fn disc_hash(&self) -> &str {
        ""
    }
    fn title(&self) -> Option<&str> {
        Some("EXAMPLE_DISC")
    }
    fn vid(&self) -> Option<libfreemkv::aacs::types::Vid> {
        self.vid.map(libfreemkv::aacs::types::Vid)
    }
    fn mkb(&self) -> Result<&[u8], Error> {
        Ok(&self.mkb)
    }
    fn enc_title_keys(&self) -> Result<&[[u8; 16]], Error> {
        Ok(&[])
    }
    fn samples(&self, n: usize) -> Result<Vec<Vec<u8>>, Error> {
        Ok(self.samples.iter().take(n).cloned().collect())
    }
    fn unit_key_ro(&self) -> &[u8] {
        &self.key_file
    }
}

// The client sends each example request, understands its answer, and the first key of that
// answer opens every sample. So the files are right, and a service can be tested with them.
#[test]
fn the_client_sends_the_example_requests_and_reads_the_example_answers() {
    for (kind, host, request, answer) in [
        (
            KeyKind::Unit,
            "example-unit.test",
            example!("unit-request.json"),
            example!("unit-answer.json"),
        ),
        (
            KeyKind::Segment,
            "example-segment.test",
            example!("segment-request.json"),
            example!("segment-answer.json"),
        ),
    ] {
        let want: serde_json::Value = serde_json::from_str(request).expect("JSON");
        let disc = ExampleDisc::of(&want);
        assert_eq!(disc.samples.len(), MIN_SAMPLE_UNITS);

        let (addr, seen) = scripted_service(vec![(200, answer)]);
        let src = source_via(host, T_IDLE, move || Ok(vec![addr]));
        let keys = match kind {
            KeyKind::Unit => src.get_unit_keys(&disc),
            KeyKind::Segment => src.get_fmts_indexes(&disc),
        }
        .expect("keys");

        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(
            seen[0]
                .head
                .starts_with("POST /my-keys/v1/keys HTTP/1.1\r\n"),
            "{}",
            seen[0].head
        );
        let sent: serde_json::Value = serde_json::from_str(&seen[0].body).expect("JSON");
        assert!(sent == want, "the {} request differs", kind.name());

        assert_eq!(keys.iter().map(|k| k.idx).collect::<Vec<_>>(), [0, 1]);
        for sample in &disc.samples {
            let opened = |key: &[u8; 16]| {
                let mut unit = sample.clone();
                libfreemkv::test_util::decrypt_unit(&mut unit, key);
                unit.chunks(192).all(|packet| packet[4] == 0x47)
            };
            assert_eq!(sample.len(), 6144);
            assert!(opened(&keys[0].key) && !opened(&keys[1].key));
        }
    }
}

#[test]
fn the_client_reads_the_example_host_certificate() {
    let sent = Ok(reply(200, example!("host-cert-answer.json")));
    let cert = interpret_host_cert(sent).expect("an answer");
    assert_eq!(cert.expect("a certificate").certificate[..4], [2, 0, 0, 92]);
}

// At most 64 samples go out, and what was not read is left out of the request.
#[test]
fn a_request_has_64_samples_at_most_and_no_field_for_what_is_missing() {
    let (addr, seen) = scripted_service(vec![(200, NO_KEYS)]);
    let src = source_via("fields.test", T_IDLE, move || Ok(vec![addr]));
    let disc = ExampleDisc {
        key_file: b"key file".to_vec(),
        mkb: Vec::new(),
        vid: None,
        samples: vec![vec![0xc0; 16]; 70],
    };
    assert!(src.get_unit_keys(&disc).unwrap().is_empty());
    let sent: serde_json::Value = serde_json::from_str(&seen.lock().unwrap()[0].body).unwrap();
    let mut fields: Vec<_> = sent.as_object().unwrap().keys().collect();
    fields.sort();
    assert_eq!(fields, ["key_file", "samples", "type"]);
    assert_eq!(sent["samples"].as_array().unwrap().len(), 64);
}

// A lookup thread that never starts drops its closure, which must free the host's slot.
#[test]
fn a_lookup_that_never_runs_frees_its_slot() {
    let host = "dns-slot.test".to_string();
    DNS_INFLIGHT.lock().unwrap().insert(host.clone(), 1);
    let slot = DnsSlot(host.clone());
    let never_run = move || {
        let _slot = slot;
    };
    drop(never_run);
    assert!(!DNS_INFLIGHT.lock().unwrap().contains_key(&host));
}

#[test]
fn the_logged_address_kinds_tell_a_local_filter_from_the_internet() {
    let kinds = |ips: &[&str]| {
        let addrs: Vec<SocketAddr> = ips
            .iter()
            .map(|ip| SocketAddr::new(ip.parse().unwrap(), 443))
            .collect();
        address_kinds(&addrs)
    };
    assert_eq!(kinds(&["127.0.0.1", "::1"]), "this machine");
    assert_eq!(kinds(&["::ffff:127.0.0.1"]), "this machine");
    assert_eq!(kinds(&["0.0.0.0"]), "unspecified");
    assert_eq!(
        kinds(&["169.254.1.2", "fe80::1", "fd00::1"]),
        "local network"
    );
    // The private IPv4 ranges and the addresses just outside them, built from their octets.
    for (ip, kind) in [
        ([10, 0, 0, 5], "local network"),
        ([172, 16, 0, 1], "local network"),
        ([172, 31, 255, 1], "local network"),
        ([172, 32, 0, 1], "internet"),
        ([192, 168, 0, 1], "local network"),
        ([192, 167, 0, 1], "internet"),
    ] {
        assert_eq!(kinds(&[&IpAddr::from(ip).to_string()]), kind, "{ip:?}");
    }
    assert_eq!(kinds(&["100.64.0.1"]), "carrier NAT or VPN");
    assert_eq!(kinds(&["100.128.0.1", "2606:4700::1"]), "internet");
    assert_eq!(kinds(&["1.1.1.1", "fd00::1"]), "internet, local network");
    assert_eq!(kinds(&[]), "");
}

// ── A 404 to a key request: the status says whether the token is good ──

/// One request as a stub received it.
struct Request {
    head: String,
    body: String,
}

/// An answer of a service that has no key, as a 200.
const NO_KEYS: &str = r#"{"keys":[]}"#;

/// A key service answering one request per connection with the next of `answers` (status 0:
/// never answers). It keeps each request; once the list is used up it refuses connections.
fn scripted_service(answers: Vec<(u16, &'static str)>) -> (SocketAddr, Arc<Mutex<Vec<Request>>>) {
    use std::io::Write as _;
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let addr = listener.local_addr().expect("address");
    let seen: Arc<Mutex<Vec<Request>>> = Arc::default();
    let requests = seen.clone();
    std::thread::spawn(move || {
        for (status, answer) in answers {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            let head = read_head_text(&mut sock);
            let mut body = vec![0u8; body_len(&head)];
            let _ = sock.read_exact(&mut body);
            requests.lock().unwrap().push(Request {
                head,
                body: String::from_utf8_lossy(&body).into_owned(),
            });
            if status == 0 {
                std::thread::sleep(STUB_HOLD);
                return;
            }
            let _ = sock.write_all(
                format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                    answer.len()
                )
                .as_bytes(),
            );
            let _ = sock.flush();
        }
    });
    (addr, seen)
}

/// [`scripted_service`] with no body in any answer.
fn bare_service(statuses: &[u16]) -> (SocketAddr, Arc<Mutex<Vec<Request>>>) {
    scripted_service(statuses.iter().map(|&s| (s, "")).collect())
}

/// The method and path of a request.
fn asked(r: &Request) -> &str {
    r.head.split(" HTTP/").next().unwrap_or_default()
}

#[test]
fn the_status_is_asked_once_per_source_and_only_after_a_404() {
    let (addr, seen) = scripted_service(vec![(200, NO_KEYS), (404, ""), (204, ""), (404, "")]);
    let src = source_via("tok404a.test", T_IDLE, move || Ok(vec![addr]));
    for status in [200, 404, 404] {
        assert!(src.get_unit_keys(&ctx_with_mkb(0)).unwrap().is_empty());
        assert_eq!(
            take_last_decode_reachability(),
            Some(DecodeReachability::Status(status))
        );
    }
    let seen = seen.lock().unwrap();
    let key_request = "POST /my-keys/v1/keys";
    assert_eq!(
        seen.iter().map(asked).collect::<Vec<_>>(),
        [
            key_request,
            key_request,
            "GET /my-keys/v1/status",
            key_request
        ]
    );
}

// Whatever becomes of it, the answer stays the "no" the service gave.
#[test]
fn a_status_that_does_not_confirm_the_token_keeps_the_miss() {
    for (host, statuses) in [
        ("tok404b.test", &[404, 404][..]),
        ("tok404c.test", &[404, 401]),
        ("tok404d.test", &[404, 503]),
        // No second connection: the status request fails to connect.
        ("tok404e.test", &[404]),
    ] {
        let (addr, seen) = bare_service(statuses);
        let resolves = Arc::new(AtomicUsize::new(0));
        let count = resolves.clone();
        let src = source_via(host, T_IDLE, move || {
            count.fetch_add(1, Ordering::SeqCst);
            Ok(vec![addr])
        });
        let keys = src.get_unit_keys(&ctx_with_mkb(0));
        assert!(keys.expect("still a miss").is_empty(), "{host}");
        assert_eq!(resolves.load(Ordering::SeqCst), 2, "{host}: it was asked");
        assert_eq!(seen.lock().unwrap().len(), statuses.len(), "{host}");
        assert!(!src.last_failure_was_transport(), "{host}");
        assert_eq!(
            take_last_decode_reachability(),
            Some(DecodeReachability::Status(404)),
            "{host}"
        );
    }
}

#[test]
fn a_stop_during_the_connection_test_is_a_stop() {
    let (addr, seen) = bare_service(&[404, 0]);
    let src = source_via("tok404s.test", T_STOP_IDLE, move || Ok(vec![addr]));
    let halt = Halt::new();
    let canceller = {
        let (halt, seen) = (halt.clone(), seen.clone());
        std::thread::spawn(move || {
            eventually(Duration::from_secs(1), || seen.lock().unwrap().len() == 2);
            halt.cancel();
        })
    };
    let out = src.query_with(KeyKind::Unit, &ctx_with_mkb(0), &halt);
    canceller.join().expect("canceller");
    assert_eq!(
        out.expect_err("stopped, not a miss").code(),
        libfreemkv::error::E_HALTED
    );
}

// ── The headers as sent, and what the log says of a rejected token ─────

#[test]
fn every_request_carries_the_token_and_only_a_key_request_a_body() {
    let (addr, seen) = bare_service(&[404, 204, 204]);
    let src = source_via("headers.test", T_IDLE, move || Ok(vec![addr]));
    assert!(src.get_unit_keys(&ctx_with_mkb(0)).unwrap().is_empty());
    assert_eq!(
        src.test_connection().unwrap(),
        KeyserverAnswer::TokenAccepted
    );
    assert_eq!(
        take_last_decode_reachability(),
        Some(DecodeReachability::Status(204))
    );
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    for r in seen.iter() {
        let sent = |name| header_values(&r.head, name);
        assert_eq!(sent("authorization"), ["Bearer s3cr3t"], "{}", r.head);
        if asked(r).starts_with("POST") {
            assert_eq!(sent("content-type"), ["application/json"]);
        } else {
            assert!(r.body.is_empty() && sent("content-type").is_empty());
        }
    }
}

#[test]
fn without_a_token_no_authorization_header_is_sent() {
    let (addr, seen) = scripted_service(vec![(200, NO_KEYS)]);
    let mut src = source_via("no-token.test", T_IDLE, move || Ok(vec![addr]));
    src.secret = String::new();
    assert!(src.get_unit_keys(&ctx_with_mkb(0)).unwrap().is_empty());
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(header_values(&seen[0].head, "authorization").is_empty());
}

// Collects every event's fields, so a test can read what a log line says.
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
        let mut log = self.0.lock().unwrap_or_else(|e| e.into_inner());
        event.record(&mut LogFields(&mut log));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

// What a key request answered with `statuses` logs. It runs here, not on a worker: the
// subscriber is this thread's.
fn key_request_log(host: &str, statuses: &[u16]) -> String {
    let (addr, _seen) = bare_service(statuses);
    let src = source_via(host, T_IDLE, move || Ok(vec![addr]));
    let job = KeyJob {
        endpoint: src.endpoint(),
        kind: KeyKind::Unit,
        body: "{}".into(),
        halt: Halt::new(),
        progress: None,
        token_checked: src.token_checked.clone(),
    };
    let log = Arc::new(Mutex::new(String::new()));
    // A second live dispatcher keeps tracing from caching another test thread's "no one
    // is listening" for the callsite.
    let _other = tracing::Dispatch::new(LogCapture(Arc::default()));
    let (answer, reachability) =
        tracing::subscriber::with_default(LogCapture(log.clone()), || job.run());
    assert!(answer.expect("still a miss").is_empty(), "{host}");
    assert_eq!(reachability, Some(DecodeReachability::Status(404)));
    log.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

// A 404 alone sent users to look for a missing key when it was the token.
#[test]
fn the_log_says_whether_the_token_may_be_why_there_is_no_key() {
    for (host, statuses, want) in [
        ("toklog204.test", [404, 204], "accepts the token"),
        ("toklog404.test", [404, 404], "did not accept the token"),
        ("toklog401.test", [404, 401], "did not accept the token"),
        ("toklog503.test", [404, 503], "could not be tested"),
    ] {
        let log = key_request_log(host, &statuses);
        assert!(log.contains(want), "{host}: {log}");
        assert!(!log.contains("s3cr3t"), "{host}: the token is in the log");
    }
}

// ── Compressed answers and faults of the secure connection ─────────────

/// Reads one whole request, sends `reply` as it is and closes the connection.
fn raw_reply_stub(reply: Vec<u8>) -> SocketAddr {
    use std::io::Write as _;
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let addr = listener.local_addr().expect("address");
    std::thread::spawn(move || {
        let Ok((mut sock, _)) = listener.accept() else {
            return;
        };
        let len = read_head(&mut sock);
        read_body(&mut sock, len, 64 * 1024, Duration::ZERO);
        let _ = sock.write_all(&reply);
        let _ = sock.flush();
    });
    addr
}

// A damaged compressed body is an answer that cannot be read (E7041): only one that the
// network cut off is a failed connection, which is asked again.
#[test]
fn a_damaged_compressed_answer_is_told_apart_from_a_cut_one() {
    use libfreemkv::error as c;
    use std::io::Write as _;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(br#"{"keys":[{"key":"00112233445566778899aabbccddeeff"}]}"#)
        .unwrap();
    let whole = gz.finish().unwrap();
    let n = whole.len();
    // The checksum is in the last eight bytes.
    let mut damaged = whole.clone();
    damaged[n - 8] ^= 0xff;
    let short = whole[..n - 10].to_vec();
    let half = whole[..n / 2].to_vec();
    let not_gzip = b"<html>gateway</html>".to_vec();
    for (host, sent, promised, want, transport) in [
        ("gz-whole.test", whole, n, Ok(1), false),
        (
            "gz-damaged.test",
            damaged,
            n,
            Err(c::E_KEY_SERVICE_BAD_REPLY),
            false,
        ),
        // The reply is complete; what it holds is not.
        (
            "gz-short.test",
            short,
            n - 10,
            Err(c::E_KEY_SERVICE_BAD_REPLY),
            false,
        ),
        (
            "gz-not.test",
            not_gzip,
            20,
            Err(c::E_KEY_SERVICE_BAD_REPLY),
            false,
        ),
        (
            "gz-cut.test",
            half,
            n,
            Err(c::E_KEY_SERVICE_UNAVAILABLE),
            true,
        ),
    ] {
        let mut reply = format!(
            "HTTP/1.1 200 X\r\nContent-Encoding: gzip\r\nContent-Length: {promised}\r\n\
             Connection: close\r\n\r\n"
        )
        .into_bytes();
        reply.extend_from_slice(&sent);
        let addr = raw_reply_stub(reply);
        let src = source_via(host, T_IDLE, move || Ok(vec![addr]));
        let got = src.get_unit_keys(&ctx_with_mkb(0));
        assert_eq!(got.map(|k| k.len()).map_err(|e| e.code()), want, "{host}");
        assert_eq!(src.last_failure_was_transport(), transport, "{host}");
    }
}

// The bytes of a failed TLS handshake are no answer: nothing was sent, so this stays E7038.
#[test]
fn a_failed_tls_handshake_is_no_answer() {
    use std::io::Write as _;
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let addr = listener.local_addr().expect("address");
    std::thread::spawn(move || {
        let Ok((mut sock, _)) = listener.accept() else {
            return;
        };
        let mut buf = [0u8; 4096];
        let _ = sock.read(&mut buf);
        let _ = sock.write_all(b"HTTP/1.1 400 this is not TLS\r\n\r\n");
        // Until the client hangs up, so that no reset overtakes the reply.
        while matches!(sock.read(&mut buf), Ok(n) if n > 0) {}
    });
    let mut src = source_via("not-tls.test", T_IDLE, move || Ok(vec![addr]));
    if let Some(net) = src.test_net.as_mut() {
        net.base_url = "https://not-tls.test".into();
    }
    let err = src
        .get_unit_keys(&ctx_with_mkb(0))
        .expect_err("no TLS on the other end");
    assert_eq!(err.code(), libfreemkv::error::E_KEY_SERVICE_TLS);
}

// Bidi isolates and the Arabic letter mark come along from web pages and chats and show
// nothing: one left in the token or URL failed every lookup with E7036 or E7035.
#[test]
fn pasted_bidi_marks_are_removed() {
    for mark in ['\u{61c}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}'] {
        let wrapped = |text: &str| format!("{mark}{text}{mark}");
        assert_eq!(clean_pasted(&wrapped("s3cr3t")), "s3cr3t", "{mark:?}");
        let src = OnlineSource::new(wrapped("https://8.8.8.8/keys"), wrapped("s3cr3t"));
        assert!(src.check_config().is_ok(), "{mark:?}");
    }
}

// ── GET /v1/host-cert ──────────────────────────────────────────────────────

/// Long enough that only the test's own action ends a wait for a slow stub.
const T_CERT_IDLE: Duration = Duration::from_secs(15);

// A synthetic certificate and key as the service writes them.
fn cert_hex() -> String {
    format!("02{}", "c7".repeat(91))
}

fn priv_hex() -> String {
    "5e".repeat(20)
}

fn cert_json(cert: &str, private: &str) -> String {
    format!(r#"{{"certificate":"{cert}","private_key":"{private}"}}"#)
}

fn good_reply() -> (u16, String) {
    (200, cert_json(&cert_hex(), &priv_hex()))
}

fn bare(status: u16) -> (u16, String) {
    (status, String::new())
}

/// A service that answers each request `after` its arrival with the next of `replies`, then
/// with the last one again; status 0 never answers. Also the request heads it has seen.
fn cert_service(
    after: Duration,
    replies: Vec<(u16, String)>,
) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    use std::io::Write as _;
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let addr = listener.local_addr().expect("address");
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let heads = seen.clone();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for n in 0.. {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            let head = read_head_text(&mut sock);
            heads.lock().unwrap().push(head);
            let (status, body) = &replies[n.min(replies.len() - 1)];
            if *status == 0 {
                held.push(sock);
                continue;
            }
            std::thread::sleep(after);
            let location = if (300..400).contains(status) {
                format!("Location: http://{addr}/elsewhere\r\n")
            } else {
                String::new()
            };
            let _ = sock.write_all(
                format!(
                    "HTTP/1.1 {status} X\r\n{location}Content-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
            let _ = sock.flush();
        }
    });
    (addr, seen)
}

// A source of `source_via`, on a day that does not change. The store is shared by
// the whole process, so each test has its own hosts.
fn cert_source(
    host: &str,
    idle: Duration,
    resolve: impl Fn() -> Result<Vec<SocketAddr>, (GuardFail, String)> + Send + Sync + 'static,
) -> OnlineSource {
    let mut src = source_via(host, idle, resolve);
    src.utc_day = || 20_000;
    src
}

// What one scan gets from `src`.
fn scan_cert(src: &OnlineSource) -> Option<HostCert> {
    let mut certs = src
        .host_certs_with_halt(None, Some(&Halt::new()))
        .expect("never fatal");
    assert!(certs.len() <= 1);
    certs.pop()
}

fn cert_key(src: &OnlineSource) -> CertKey {
    (src.base_url.clone(), src.secret.clone())
}

// Callers waiting for the request in flight for `src`.
fn cert_waiters(src: &OnlineSource) -> usize {
    let sessions = HOST_CERTS.lock().unwrap_or_else(|e| e.into_inner());
    match sessions.get(&cert_key(src)).map(|s| &s.state) {
        Some(CertState::InFlight(flight)) => flight.waiting.load(Ordering::SeqCst),
        _ => 0,
    }
}

#[test]
fn a_host_cert_is_fetched_once_and_served_to_every_scan() {
    let (addr, seen) = cert_service(Duration::ZERO, vec![good_reply()]);
    let src = cert_source("hc-ok.test", T_IDLE, move || Ok(vec![addr]));
    for _ in 0..3 {
        let cert = scan_cert(&src).expect("a certificate");
        assert_eq!(cert.certificate.len(), 92);
        assert_eq!(cert.certificate[..2], [0x02, 0xc7]);
        assert_eq!(cert.private_key, [0x5e; 20]);
        assert!(cert.private_key_v2.is_none() && cert.certificate_v2.is_none());
    }
    // Another source for the same service and token, as a second drive has.
    let other = cert_source("hc-ok.test", T_IDLE, move || Ok(vec![addr]));
    assert_eq!(KeySource::host_certs(&other, Some(68)).len(), 1);

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "one request for all of them");
    let head = &seen[0];
    assert!(
        head.starts_with("GET /my-keys/v1/host-cert HTTP/1.1\r\n"),
        "{head}"
    );
    assert_eq!(header_values(head, "authorization"), ["Bearer s3cr3t"]);
    for name in ["content-length", "transfer-encoding", "content-type"] {
        assert!(header_values(head, name).is_empty(), "{name}: no body");
    }
}

// These settle the session: no second request before the next UTC day, and a redirect is
// never followed with the token.
#[test]
fn a_refusal_is_not_asked_again_before_the_next_utc_day() {
    static DAY: AtomicU64 = AtomicU64::new(1);
    for status in [204u16, 302, 307, 400, 401, 403, 404, 429] {
        DAY.store(1, Ordering::SeqCst);
        let (addr, seen) = cert_service(Duration::ZERO, vec![bare(status), good_reply()]);
        let host = format!("hc-final-{status}.test");
        let mut src = cert_source(&host, T_IDLE, move || Ok(vec![addr]));
        src.utc_day = || DAY.load(Ordering::SeqCst);
        for _ in 0..3 {
            assert!(scan_cert(&src).is_none(), "HTTP {status}");
        }
        assert_eq!(seen.lock().unwrap().len(), 1, "HTTP {status}");
        DAY.store(2, Ordering::SeqCst);
        assert!(scan_cert(&src).is_some(), "HTTP {status}: a new day");
        assert_eq!(seen.lock().unwrap().len(), 2, "HTTP {status}");
    }
}

#[test]
fn a_certificate_is_asked_for_again_on_a_new_utc_day() {
    static DAY: AtomicU64 = AtomicU64::new(1);
    let (addr, seen) = cert_service(Duration::ZERO, vec![good_reply()]);
    let mut src = cert_source("hc-day.test", T_IDLE, move || Ok(vec![addr]));
    src.utc_day = || DAY.load(Ordering::SeqCst);
    for (day, requests) in [(1, 1), (1, 1), (2, 2), (2, 2)] {
        DAY.store(day, Ordering::SeqCst);
        assert!(scan_cert(&src).is_some());
        assert_eq!(seen.lock().unwrap().len(), requests, "day {day}");
    }
}

#[test]
fn a_new_token_asks_again() {
    let (addr, seen) = cert_service(Duration::ZERO, vec![bare(404), good_reply()]);
    let src = cert_source("hc-token.test", T_IDLE, move || Ok(vec![addr]));
    assert!(scan_cert(&src).is_none());
    let mut renewed = cert_source("hc-token.test", T_IDLE, move || Ok(vec![addr]));
    renewed.secret = "n3w".into();
    assert!(scan_cert(&renewed).is_some());
    assert!(scan_cert(&src).is_none(), "the old token's answer stands");
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(header_values(&seen[1], "authorization"), ["Bearer n3w"]);
}

// A fault of the service's own, or silence: the next scan asks once more, then no scan does.
#[test]
fn no_answer_allows_one_more_request_by_the_next_scan() {
    for status in [0u16, 408, 425, 500, 502, 503] {
        let (addr, seen) = cert_service(Duration::ZERO, vec![bare(status)]);
        let host = format!("hc-retry-{status}.test");
        let src = cert_source(&host, T_IDLE, move || Ok(vec![addr]));
        for requests in [1, 2, 2, 2] {
            assert!(scan_cert(&src).is_none(), "{status}");
            assert_eq!(seen.lock().unwrap().len(), requests, "{status}");
        }
    }
    let (addr, seen) = cert_service(Duration::ZERO, vec![bare(500), good_reply()]);
    let src = cert_source("hc-recovers.test", T_IDLE, move || Ok(vec![addr]));
    assert!(scan_cert(&src).is_none());
    for _ in 0..2 {
        assert!(scan_cert(&src).is_some());
    }
    assert_eq!(seen.lock().unwrap().len(), 2);
}

// The same for a connection that is refused, an answer cut off half way and a failed lookup.
#[test]
fn a_connection_that_fails_allows_one_more_request() {
    let refused: SocketAddr = ([127, 0, 0, 1], 1).into();
    let cut = raw_reply_stub(
        b"HTTP/1.1 200 X\r\nContent-Length: 250\r\n\r\n{\"certificate\":\"02".to_vec(),
    );
    for (host, addrs) in [
        ("hc-refused.test", Some(vec![refused])),
        ("hc-cut.test", Some(vec![cut])),
        ("hc-nodns.test", None),
    ] {
        let lookups = Arc::new(AtomicUsize::new(0));
        let count = lookups.clone();
        let src = cert_source(host, T_IDLE, move || {
            count.fetch_add(1, Ordering::SeqCst);
            addrs.clone().ok_or((GuardFail::Unreachable, String::new()))
        });
        for tries in [1, 2, 2, 2] {
            assert!(scan_cert(&src).is_none(), "{host}");
            assert_eq!(lookups.load(Ordering::SeqCst), tries, "{host}");
        }
    }
}

#[test]
fn a_reply_of_any_other_shape_is_no_certificate() {
    let (cert, private) = (cert_hex(), priv_hex());
    let settled = |body: &str| match interpret_host_cert(Ok(reply(200, body))) {
        Ok(cert) => Some(cert.expect("a 200 has one")),
        Err(e) => {
            assert_eq!(e.code(), libfreemkv::error::E_KEY_SERVICE_BAD_REPLY);
            None
        }
    };
    for (what, body) in [
        ("short certificate", cert_json(&cert[..182], &private)),
        (
            "long certificate",
            cert_json(&format!("{cert}00"), &private),
        ),
        ("short key", cert_json(&cert, &private[..38])),
        ("long key", cert_json(&cert, &format!("{private}00"))),
        (
            "type byte",
            cert_json(&format!("11{}", &cert[2..]), &private),
        ),
        (
            "bad hex",
            cert_json(&format!("{}zz", &cert[..182]), &private),
        ),
        (
            "bad key hex",
            cert_json(&cert, &format!("{}zz", &private[..38])),
        ),
        ("0x prefix", cert_json(&format!("0x{cert}"), &private)),
        (
            "0x in the length",
            cert_json(&format!("0x{}", &cert[..182]), &private),
        ),
        ("no key", format!(r#"{{"certificate":"{cert}"}}"#)),
        (
            "no certificate",
            format!(r#"{{"private_key":"{private}"}}"#),
        ),
        (
            "null",
            format!(r#"{{"certificate":null,"private_key":"{private}"}}"#),
        ),
        ("an array", format!(r#"["{cert}","{private}"]"#)),
        ("not JSON", "<html>gateway</html>".to_string()),
        ("cut JSON", cert_json(&cert, &private).replace('}', "")),
        ("empty", String::new()),
    ] {
        assert!(settled(&body).is_none(), "{what}");
    }
    let extra =
        format!(r#"{{"v":2,"certificate":"{cert}","private_key":"{private}","x":{{"y":[1]}}}}"#);
    assert!(settled(&extra).is_some(), "unknown fields are ignored");

    // At the size cap it still counts; one byte more does not.
    let good = cert_json(&cert, &private);
    let padded = |len: usize| format!("{good}{}", " ".repeat(len - good.len()));
    assert!(settled(&padded(MAX_HOST_CERT_BYTES)).is_some());
    assert!(settled(&padded(MAX_HOST_CERT_BYTES + 1)).is_none());
}

#[test]
fn an_unreadable_reply_is_not_asked_for_again() {
    let bad = (200, cert_json(&cert_hex(), "5e"));
    let (addr, seen) = cert_service(Duration::ZERO, vec![bad, good_reply()]);
    let src = cert_source("hc-bad.test", T_IDLE, move || Ok(vec![addr]));
    for _ in 0..2 {
        assert!(scan_cert(&src).is_none());
    }
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn two_scans_at_once_make_one_request() {
    let (addr, seen) = cert_service(Duration::from_millis(300), vec![good_reply()]);
    let scans: Vec<_> = (0..4)
        .map(|_| {
            let src = cert_source("hc-pair.test", T_CERT_IDLE, move || Ok(vec![addr]));
            std::thread::spawn(move || scan_cert(&src).is_some())
        })
        .collect();
    for scan in scans {
        assert!(scan.join().expect("scan"), "each gets the certificate");
    }
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn a_pending_stop_asks_for_no_host_cert() {
    let (addr, seen) = cert_service(Duration::ZERO, vec![good_reply()]);
    let src = cert_source("hc-stopped.test", T_IDLE, move || Ok(vec![addr]));
    let halt = Halt::new();
    halt.cancel();
    assert!(matches!(
        src.host_certs_with_halt(None, Some(&halt)),
        Err(Error::Halted)
    ));
    assert_eq!(seen.lock().unwrap().len(), 0);
    assert!(scan_cert(&src).is_some(), "a Stop is not an answer");
}

// The request is out when the Stop comes: the caller leaves at once, and the answer it paid
// for is there for the next scan.
#[test]
fn a_stop_while_waiting_keeps_the_late_answer() {
    let (addr, seen) = cert_service(Duration::from_secs(1), vec![good_reply()]);
    let src = cert_source("hc-late.test", T_CERT_IDLE, move || Ok(vec![addr]));
    let halt = Halt::new();
    let canceller = {
        let (halt, seen) = (halt.clone(), seen.clone());
        std::thread::spawn(move || {
            let sent = eventually(Duration::from_secs(10), || seen.lock().unwrap().len() == 1);
            halt.cancel();
            sent
        })
    };
    let out = src.host_certs_with_halt(None, Some(&halt));
    assert!(matches!(out, Err(Error::Halted)));
    assert!(canceller.join().expect("canceller"), "the request was sent");
    assert!(scan_cert(&src).is_some());
    assert_eq!(seen.lock().unwrap().len(), 1, "no second request");
}

#[test]
fn a_caller_at_its_time_limit_goes_on_and_the_answer_is_kept() {
    let (addr, seen) = cert_service(Duration::from_secs(2), vec![good_reply()]);
    let src = cert_source("hc-limit.test", T_CERT_IDLE, move || Ok(vec![addr]));
    let early = src.host_cert_within(&Halt::new(), Duration::from_millis(500));
    assert!(matches!(early, Ok(None)), "no certificate, and no error");
    assert!(scan_cert(&src).is_some());
    assert_eq!(seen.lock().unwrap().len(), 1, "no second request");
}

// A lookup held open by the returned sender, and how many were started.
fn held_lookup(addr: SocketAddr, host: &str) -> (Arc<OnlineSource>, mpsc::Sender<()>) {
    let (release, gate) = mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    let src = cert_source(host, T_CERT_IDLE, move || {
        let _ = gate.lock().unwrap().recv_timeout(Duration::from_secs(10));
        Ok(vec![addr])
    });
    (Arc::new(src), release)
}

fn spawn_scan(
    src: &Arc<OnlineSource>,
    halt: &Halt,
) -> std::thread::JoinHandle<Result<Option<HostCert>, Error>> {
    let (src, halt) = (src.clone(), halt.clone());
    std::thread::spawn(move || src.host_cert_within(&halt, HOST_CERT_WAIT))
}

#[test]
fn a_stop_during_the_lookup_sends_no_host_cert_request() {
    let (addr, seen) = cert_service(Duration::ZERO, vec![good_reply()]);
    let (src, release) = held_lookup(addr, "hc-lookup.test");
    let halt = Halt::new();
    let scan = spawn_scan(&src, &halt);
    assert!(eventually(Duration::from_secs(10), || cert_waiters(&src) == 1));
    halt.cancel();
    assert!(matches!(scan.join().expect("scan"), Err(Error::Halted)));
    release.send(()).unwrap();
    assert!(eventually(Duration::from_secs(10), || {
        query_slots_in_flight("hc-lookup.test") == 0
    }));
    assert_eq!(seen.lock().unwrap().len(), 0, "nobody waited for it");

    // It did not count: the next scan asks.
    release.send(()).unwrap();
    assert!(scan_cert(&src).is_some());
    assert_eq!(seen.lock().unwrap().len(), 1);
}

// Each caller waits under its own Stop: the one that started the request leaves, the other
// still gets the answer.
#[test]
fn a_stop_of_one_scan_does_not_stop_the_other() {
    let (addr, seen) = cert_service(Duration::ZERO, vec![good_reply()]);
    let (src, release) = held_lookup(addr, "hc-two-stops.test");
    let (first_halt, second_halt) = (Halt::new(), Halt::new());
    let first = spawn_scan(&src, &first_halt);
    assert!(eventually(Duration::from_secs(10), || cert_waiters(&src) == 1));
    let second = spawn_scan(&src, &second_halt);
    assert!(eventually(Duration::from_secs(10), || cert_waiters(&src) == 2));
    first_halt.cancel();
    assert!(matches!(first.join().expect("first"), Err(Error::Halted)));
    release.send(()).unwrap();
    let cert = second.join().expect("second").expect("never fatal");
    assert!(cert.is_some());
    assert_eq!(seen.lock().unwrap().len(), 1);
}

// A request whose worker never ran: a caller that waited for it asks for itself.
#[test]
fn a_request_that_was_never_made_passes_to_a_waiter() {
    let (addr, seen) = cert_service(Duration::ZERO, vec![good_reply()]);
    let src = cert_source("hc-never-ran.test", T_IDLE, move || Ok(vec![addr]));
    let src = Arc::new(src);
    let CertTurn::Wait(_, Some(request)) = cert_turn(&cert_key(&src), src.utc_day) else {
        panic!("the first caller makes the request");
    };
    let waiter = spawn_scan(&src, &Halt::new());
    assert!(eventually(Duration::from_secs(10), || cert_waiters(&src) == 1));
    drop(request);
    let cert = waiter.join().expect("waiter").expect("never fatal");
    assert!(cert.is_some());
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn a_worker_that_panics_leaves_nobody_waiting() {
    let host = "hc-panic.test";
    let (addr, seen) = cert_service(Duration::ZERO, vec![good_reply()]);
    let lookups = AtomicUsize::new(0);
    let src = cert_source(host, T_IDLE, move || {
        assert!(lookups.fetch_add(1, Ordering::SeqCst) > 0, "first lookup");
        Ok(vec![addr])
    });
    let t0 = Instant::now();
    assert!(scan_cert(&src).is_none());
    assert!(t0.elapsed() < HOST_CERT_WAIT, "not held to the limit");
    assert!(scan_cert(&src).is_some(), "the next scan asks again");
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert!(eventually(Duration::from_secs(5), || {
        query_slots_in_flight(host) == 0
    }));
}

// After the request was sent, a panic counts as one without an answer: two at most.
#[test]
fn a_panic_after_sending_counts_as_a_request() {
    let src = cert_source("hc-panic-sent.test", T_IDLE, || Ok(Vec::new()));
    let key = cert_key(&src);
    for _ in 0..2 {
        let CertTurn::Wait(flight, Some(mut request)) = cert_turn(&key, src.utc_day) else {
            panic!("this caller makes the request");
        };
        let _waiter = CertWaiter::on(&flight);
        assert!(request.may_send());
        // What unwinding does.
        drop(request);
        assert!(matches!(
            flight.outcome.get(),
            Some(CertOutcome::Unanswered)
        ));
    }
    assert!(matches!(
        cert_turn(&key, src.utc_day),
        CertTurn::Known(None)
    ));
}

#[test]
fn with_every_worker_slot_taken_the_scan_goes_on_without_a_request() {
    let host = "hc-slots.test";
    let (addr, seen) = cert_service(Duration::ZERO, vec![good_reply()]);
    let src = cert_source(host, T_IDLE, move || Ok(vec![addr]));
    let slots: Vec<_> = (0..MAX_QUERY_WORKERS_PER_HOST)
        .map(|_| try_query_slot(host).expect("a free slot"))
        .collect();
    assert!(try_query_slot(host).is_none());
    let out = src.host_cert_within(&Halt::new(), Duration::from_millis(100));
    assert!(matches!(out, Ok(None)));
    assert_eq!(seen.lock().unwrap().len(), 0);
    drop(slots);
    assert!(scan_cert(&src).is_some());
}

// This request says nothing about a disc's key, so the last lookup's verdict stays as it was.
#[test]
fn a_host_cert_request_leaves_the_decode_verdict_alone() {
    for (host, reply) in [
        ("hc-verdict-ok.test", good_reply()),
        ("hc-verdict-500.test", bare(500)),
        ("hc-verdict-none.test", bare(0)),
    ] {
        let (addr, _seen) = cert_service(Duration::ZERO, vec![reply]);
        let src = cert_source(host, T_IDLE, move || Ok(vec![addr]));
        for transport in [true, false] {
            let verdict = Some(DecodeReachability::Status(404));
            set_last_decode_reachability(verdict);
            src.last_failure_transport
                .store(transport, Ordering::Relaxed);
            let _ = scan_cert(&src);
            assert_eq!(take_last_decode_reachability(), verdict, "{host}");
            assert_eq!(src.last_failure_was_transport(), transport, "{host}");
        }
    }
}

// The worker's part runs on this thread, where the subscriber is.
#[test]
fn the_log_holds_no_certificate_key_or_token() {
    let (cert, private) = (cert_hex(), priv_hex());
    let replies = vec![
        good_reply(),
        (200, cert_json(&format!("{cert}00"), &private)),
        (200, format!("{cert} {private}")),
        (404, cert_json(&cert, &private)),
        (500, cert_json(&cert, &private)),
        good_reply(),
    ];
    let requests = replies.len();
    let (addr, seen) = cert_service(Duration::ZERO, replies);
    let src = cert_source("hc-log.test", T_IDLE, move || Ok(vec![addr]));
    let endpoint = src.endpoint();
    let refused: SocketAddr = ([127, 0, 0, 1], 1).into();
    let down = cert_source("hc-log-down.test", T_IDLE, move || Ok(vec![refused]));
    let down = down.endpoint();
    let log = Arc::new(Mutex::new(String::new()));
    // As in `key_request_log`: a second live dispatcher keeps the callsites enabled.
    let _other = tracing::Dispatch::new(LogCapture(Arc::default()));
    tracing::subscriber::with_default(LogCapture(log.clone()), || {
        for _ in 1..requests {
            fetch_host_cert(&endpoint, || true);
        }
        fetch_host_cert(&down, || true);
        // The caller's own lines, with the certificate coming back through the store.
        assert!(scan_cert(&src).is_some());
    });
    assert_eq!(seen.lock().unwrap().len(), requests);
    let log = log.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert!(log.contains("certificate received"), "nothing was captured");
    assert!(log.contains("http_status=404"));
    // As text, as hex, and as the numbers a debug-printed array shows.
    for secret in ["c7c7", "5e5e", "s3cr3t", "199, 199", "94, 94"] {
        assert!(!log.contains(secret), "the log holds secret material");
    }
}
