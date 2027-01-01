use super::*;
use libfreemkv::aacs::types::HostCert;

// A minimal KeySource that only supplies host certs — the sole MultiSource
// behaviour under test. It never resolves a unit key.
struct CertOnly {
    certs: Vec<HostCert>,
}
impl KeySource for CertOnly {
    fn get_unit_keys(&self, _ctx: &dyn ResolveCtx) -> Result<Vec<UnitKey>, libfreemkv::Error> {
        Ok(Vec::new())
    }
    fn host_certs(&self, _mkb: Option<u32>) -> Vec<HostCert> {
        self.certs.clone()
    }
}

// A host cert tagged with a distinct marker byte so a returned set can be
// identified exactly. Synthetic bytes only; no real key material.
fn cert(marker: u8) -> HostCert {
    HostCert {
        private_key: [marker; 20],
        certificate: vec![marker; 92],
        private_key_v2: None,
        certificate_v2: None,
    }
}

fn boxed(certs: Vec<HostCert>) -> Box<dyn KeySource> {
    Box::new(CertOnly { certs }) as Box<dyn KeySource>
}

/// `MultiSource::host_certs` must UNION every inner source's certs. Without
/// this a composed source hides an inner source's cert from the OEM
/// cert-auth route — the gap the union closes.
#[test]
fn multi_source_host_certs_unions_every_inner_source() {
    let multi = MultiSource::new(vec![
        boxed(vec![cert(0x01)]),
        boxed(vec![cert(0x02), cert(0x03)]),
    ]);
    let mut markers: Vec<u8> = multi
        .host_certs(Some(50))
        .iter()
        .map(|c| c.certificate[0])
        .collect();
    markers.sort_unstable();
    assert_eq!(
        markers,
        vec![0x01, 0x02, 0x03],
        "certs from every inner source must be unioned"
    );
}

/// With no inner source holding a cert, the union is empty (not an error).
#[test]
fn multi_source_host_certs_empty_when_no_source_has_one() {
    let multi = MultiSource::new(vec![boxed(vec![]), boxed(vec![])]);
    assert!(multi.host_certs(None).is_empty());
}

// A source whose `answer_depends_on_samples` is fixed to the given value —
// the only behaviour KSK2 exercises.
struct FixedDependency(bool);
impl KeySource for FixedDependency {
    fn get_unit_keys(&self, _ctx: &dyn ResolveCtx) -> Result<Vec<UnitKey>, libfreemkv::Error> {
        Ok(Vec::new())
    }
    fn answer_depends_on_samples(&self) -> bool {
        self.0
    }
}

// KSK2: `MultiSource::answer_depends_on_samples` is `any(inner)`, so nesting
// a sample-dependent online source under a sample-independent keydb still
// gets the per-piece ask (`resolve` must not treat the pair as keydb-only).
#[test]
fn multi_source_answer_depends_on_samples_is_any_inner() {
    let all_independent = MultiSource::new(vec![
        Box::new(FixedDependency(false)) as Box<dyn KeySource>,
        Box::new(FixedDependency(false)) as Box<dyn KeySource>,
    ]);
    assert!(!all_independent.answer_depends_on_samples());

    let keydb_then_online = MultiSource::new(vec![
        Box::new(FixedDependency(false)) as Box<dyn KeySource>,
        Box::new(FixedDependency(true)) as Box<dyn KeySource>,
    ]);
    assert!(keydb_then_online.answer_depends_on_samples());
}

// A source whose `uses_vid` is fixed to the given value.
struct FixedVid(bool);
impl KeySource for FixedVid {
    fn get_unit_keys(&self, _ctx: &dyn ResolveCtx) -> Result<Vec<UnitKey>, libfreemkv::Error> {
        Ok(Vec::new())
    }
    fn uses_vid(&self) -> bool {
        self.0
    }
}

// KU J23: like `answer_depends_on_samples`, a composed source uses the VID if any
// inner one does, so a nested online source still makes a Missing piece VID-derivable.
#[test]
fn multi_source_uses_vid_is_any_inner() {
    let neither = MultiSource::new(vec![
        Box::new(FixedVid(false)) as Box<dyn KeySource>,
        Box::new(FixedVid(false)) as Box<dyn KeySource>,
    ]);
    assert!(!neither.uses_vid());
    let keydb_then_online = MultiSource::new(vec![
        Box::new(FixedVid(false)) as Box<dyn KeySource>,
        Box::new(FixedVid(true)) as Box<dyn KeySource>,
    ]);
    assert!(keydb_then_online.uses_vid());
}

// A source whose `last_failure_was_transport` is fixed to the given value.
struct FixedTransport(bool);
impl KeySource for FixedTransport {
    fn get_unit_keys(&self, _ctx: &dyn ResolveCtx) -> Result<Vec<UnitKey>, libfreemkv::Error> {
        Ok(Vec::new())
    }
    fn last_failure_was_transport(&self) -> bool {
        self.0
    }
}

// For consistency with `answer_depends_on_samples` (KU3-6): a composed
// source's last-failure verdict is `any(inner)` too, so `resolve` retries
// the composition whenever ANY inner source's last failure was transport.
#[test]
fn multi_source_last_failure_was_transport_is_any_inner() {
    let none_transport = MultiSource::new(vec![
        Box::new(FixedTransport(false)) as Box<dyn KeySource>,
        Box::new(FixedTransport(false)) as Box<dyn KeySource>,
    ]);
    assert!(!none_transport.last_failure_was_transport());

    let one_transport = MultiSource::new(vec![
        Box::new(FixedTransport(false)) as Box<dyn KeySource>,
        Box::new(FixedTransport(true)) as Box<dyn KeySource>,
    ]);
    assert!(one_transport.last_failure_was_transport());
}

/// The `mkb` generation must reach each inner source so its OWN revocation
/// filter can act; a source that drops everything at a given generation is
/// honoured by the union.
#[test]
fn multi_source_host_certs_passes_mkb_through_to_inner_sources() {
    struct GenAware;
    impl KeySource for GenAware {
        fn get_unit_keys(&self, _c: &dyn ResolveCtx) -> Result<Vec<UnitKey>, libfreemkv::Error> {
            Ok(Vec::new())
        }
        fn host_certs(&self, mkb: Option<u32>) -> Vec<HostCert> {
            match mkb {
                // Modelled on a cert revoked in MKBv72.
                Some(g) if g >= 72 => Vec::new(),
                _ => vec![cert(0xaa)],
            }
        }
    }
    let multi = MultiSource::new(vec![Box::new(GenAware) as Box<dyn KeySource>]);
    assert_eq!(multi.host_certs(Some(50)).len(), 1, "usable below gen 72");
    assert!(
        multi.host_certs(Some(72)).is_empty(),
        "the gen must reach the inner source's filter"
    );
}

// Scripted resolve_unit_keys results.
#[derive(Clone, Copy)]
enum Script {
    Keys,
    Matched(u8),
    Miss,
    Fail,
}
struct Scripted(Script);
impl KeySource for Scripted {
    fn get_unit_keys(&self, _ctx: &dyn ResolveCtx) -> Result<Vec<UnitKey>, libfreemkv::Error> {
        Ok(Vec::new())
    }
    fn resolve_unit_keys(
        &self,
        _ctx: &dyn ResolveCtx,
    ) -> Result<libfreemkv::keysource::UnitKeyResolution, libfreemkv::Error> {
        use libfreemkv::keysource::UnitKeyResolution;
        match self.0 {
            Script::Keys => Ok(UnitKeyResolution {
                keys: vec![UnitKey::new(0, [7u8; 16])],
                matched: true,
                ..Default::default()
            }),
            Script::Matched(n) => Ok(UnitKeyResolution {
                matched: true,
                store_entries: Some(n as usize),
                ..Default::default()
            }),
            Script::Miss => Ok(UnitKeyResolution::default()),
            Script::Fail => Err(libfreemkv::Error::KeydbInvalid),
        }
    }
}

struct NoCtx;
impl ResolveCtx for NoCtx {
    fn disc_hash(&self) -> &str {
        "0x00"
    }
    fn vid(&self) -> Option<libfreemkv::aacs::types::Vid> {
        None
    }
    fn title(&self) -> Option<&str> {
        None
    }
    fn mkb(&self) -> Result<&[u8], libfreemkv::Error> {
        Ok(&[])
    }
    fn enc_title_keys(&self) -> Result<&[[u8; 16]], libfreemkv::Error> {
        Ok(&[])
    }
    fn samples(&self, _n: usize) -> Result<Vec<Vec<u8>>, libfreemkv::Error> {
        Ok(Vec::new())
    }
}

fn multi_of(s: &[Script]) -> MultiSource {
    MultiSource::new(
        s.iter()
            .map(|x| Box::new(Scripted(*x)) as Box<dyn KeySource>)
            .collect(),
    )
}

#[test]
fn multi_resolve_returns_first_source_with_keys() {
    let r = multi_of(&[Script::Keys]).resolve_unit_keys(&NoCtx).unwrap();
    assert_eq!(r.keys.len(), 1);
    // A keyless match before it must not win over later keys.
    let r = multi_of(&[Script::Matched(1), Script::Keys])
        .resolve_unit_keys(&NoCtx)
        .unwrap();
    assert_eq!(r.keys.len(), 1);
}

#[test]
fn multi_resolve_first_matched_miss_survives() {
    let r = multi_of(&[Script::Miss, Script::Matched(1), Script::Matched(2)])
        .resolve_unit_keys(&NoCtx)
        .unwrap();
    assert!(r.matched && r.keys.is_empty());
    assert_eq!(r.store_entries, Some(1));
}

#[test]
fn multi_resolve_failure_beats_a_miss_matched_or_not() {
    assert!(
        multi_of(&[Script::Fail, Script::Miss])
            .resolve_unit_keys(&NoCtx)
            .is_err()
    );
    // The same contract as `get_unit_keys`: the composition does not know there is no key.
    assert!(
        multi_of(&[Script::Fail, Script::Matched(3)])
            .resolve_unit_keys(&NoCtx)
            .is_err()
    );
    assert!(
        multi_of(&[Script::Matched(3), Script::Fail])
            .resolve_unit_keys(&NoCtx)
            .is_err()
    );
    let r = multi_of(&[Script::Miss, Script::Miss])
        .resolve_unit_keys(&NoCtx)
        .unwrap();
    assert!(!r.matched && r.keys.is_empty() && r.store_entries.is_none());
}

// A source whose certificate read was stopped.
struct StoppedCerts;
impl KeySource for StoppedCerts {
    fn get_unit_keys(&self, _ctx: &dyn ResolveCtx) -> Result<Vec<UnitKey>, libfreemkv::Error> {
        Ok(Vec::new())
    }
    fn host_certs_with_halt(
        &self,
        _mkb: Option<u32>,
        halt: Option<&libfreemkv::Halt>,
    ) -> Result<Vec<HostCert>, libfreemkv::Error> {
        assert!(halt.is_some(), "the composition forwards the token");
        Err(libfreemkv::Error::Halted)
    }
}

#[test]
fn multi_source_forwards_the_stop_to_every_host_cert_source() {
    let halt = libfreemkv::Halt::new();
    let union = MultiSource::new(vec![boxed(vec![cert(0x01)]), boxed(vec![cert(0x02)])]);
    let certs = union.host_certs_with_halt(None, Some(&halt)).unwrap();
    assert_eq!(certs.len(), 2);

    let stopped = MultiSource::new(vec![boxed(vec![cert(0x01)]), Box::new(StoppedCerts)]);
    assert!(matches!(
        stopped.host_certs_with_halt(None, Some(&halt)),
        Err(libfreemkv::Error::Halted)
    ));
}

// A source whose certificate read failed for a reason other than a Stop.
struct FailingCerts;
impl KeySource for FailingCerts {
    fn get_unit_keys(&self, _ctx: &dyn ResolveCtx) -> Result<Vec<UnitKey>, libfreemkv::Error> {
        Ok(Vec::new())
    }
    fn host_certs_with_halt(
        &self,
        _mkb: Option<u32>,
        _halt: Option<&libfreemkv::Halt>,
    ) -> Result<Vec<HostCert>, libfreemkv::Error> {
        Err(libfreemkv::Error::KeydbInvalid)
    }
}

// One failing source used to hide the certificates of all the others.
#[test]
fn multi_source_skips_a_host_cert_source_that_fails() {
    let union = MultiSource::new(vec![
        boxed(vec![cert(0x01)]),
        Box::new(FailingCerts),
        boxed(vec![cert(0x02)]),
    ]);
    let markers: Vec<u8> = union
        .host_certs_with_halt(None, None)
        .unwrap()
        .iter()
        .map(|c| c.certificate[0])
        .collect();
    assert_eq!(markers, [0x01, 0x02]);

    // A Stop after a failure still ends it.
    let stopped = MultiSource::new(vec![Box::new(FailingCerts), Box::new(StoppedCerts)]);
    assert!(matches!(
        stopped.host_certs_with_halt(None, Some(&libfreemkv::Halt::new())),
        Err(libfreemkv::Error::Halted)
    ));
}
