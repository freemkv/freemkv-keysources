use super::*;
use libfreemkv::error as codes;
use std::sync::atomic::Ordering;

#[test]
fn every_error_has_the_code_it_had() {
    let path = || "keydb.cfg".to_string();
    for (error, code) in [
        (Error::Halted, codes::E_HALTED),
        (Error::DiscRead { reason: path() }, codes::E_DISC_READ),
        (Error::KeydbLoad { path: path() }, codes::E_KEYDB_LOAD),
        (Error::KeydbWrite { path: path() }, codes::E_KEYDB_WRITE),
        (Error::KeydbParse, codes::E_KEYDB_PARSE),
        (Error::KeydbInvalid, codes::E_KEYDB_INVALID),
        (
            Error::KeyServiceUrlInvalid,
            codes::E_KEY_SERVICE_URL_INVALID,
        ),
        (
            Error::KeyServiceTokenInvalid,
            codes::E_KEY_SERVICE_TOKEN_INVALID,
        ),
        (
            Error::KeyServiceHostNotFound,
            codes::E_KEY_SERVICE_HOST_NOT_FOUND,
        ),
        (Error::KeyServiceTls, codes::E_KEY_SERVICE_TLS),
        (Error::KeyServiceTimeout, codes::E_KEY_SERVICE_TIMEOUT),
        (
            Error::KeyServiceUnavailable,
            codes::E_KEY_SERVICE_UNAVAILABLE,
        ),
        (
            Error::KeyServiceUnauthorized,
            codes::E_KEY_SERVICE_UNAUTHORIZED,
        ),
        (
            Error::KeyServiceRateLimited,
            codes::E_KEY_SERVICE_RATE_LIMITED,
        ),
        (
            Error::KeyServiceServerError,
            codes::E_KEY_SERVICE_SERVER_ERROR,
        ),
        (Error::KeyServiceBadReply, codes::E_KEY_SERVICE_BAD_REPLY),
    ] {
        assert_eq!(
            libfreemkv::Error::from(error.clone()).code(),
            code,
            "{error}"
        );
    }
}

/// A disc of libfreemkv, with an operation that can be stopped and watched.
struct Disc(libfreemkv::Halt, Liveness, fn() -> libfreemkv::Error);

impl old::ResolveCtx for Disc {
    fn disc_hash(&self) -> &str {
        "0xaabb"
    }
    fn vid(&self) -> Option<Vid> {
        Some(Vid([1; 16]))
    }
    fn mkb(&self) -> libfreemkv::Result<&[u8]> {
        Ok(&[2])
    }
    fn enc_title_keys(&self) -> libfreemkv::Result<&[[u8; 16]]> {
        Ok(&[[3; 16]])
    }
    fn samples(&self, n: usize) -> libfreemkv::Result<Vec<Vec<u8>>> {
        Ok(vec![vec![4]; n])
    }
    fn unit_key_ro(&self) -> &[u8] {
        &[5]
    }
    fn bdplus_files(&self) -> libfreemkv::Result<Vec<old::DiscFile>> {
        Err((self.2)())
    }
    fn halt(&self) -> Option<&libfreemkv::Halt> {
        Some(&self.0)
    }
    fn progress(&self) -> Option<&Liveness> {
        Some(&self.1)
    }
}

#[test]
fn a_source_sees_the_disc_of_libfreemkv_its_stop_and_its_progress() {
    let halted = Disc(Default::default(), Liveness::new(), || {
        libfreemkv::Error::Halted
    });
    let disc = Ctx(&halted);
    assert_eq!(disc.disc_hash(), "0xaabb");
    assert!(disc.vid() == Some(Vid([1; 16])) && disc.mkb() == [2]);
    assert!(disc.enc_title_keys() == [[3; 16]] && disc.unit_key_ro() == [5]);
    assert_eq!(disc.samples(2), [[4], [4]]);
    assert_eq!(disc.bdplus_files().err(), Some(Error::Halted));
    let unread = Disc(Default::default(), Liveness::new(), || {
        libfreemkv::Error::unread(7u32)
    });
    let read = Ctx(&unread).bdplus_files().err();
    assert!(matches!(read, Some(Error::DiscRead { reason }) if reason.contains("E6000")));

    let flag = disc.halt().expect("a flag");
    assert!(!flag.load(Ordering::Acquire));
    halted.0.cancel();
    assert!(flag.load(Ordering::Acquire));

    let progress = disc.progress().expect("progress");
    progress.bump();
    assert_eq!(halted.1.get(), 1);
    let busy = progress.busy();
    assert!(halted.1.is_busy());
    drop(busy);
    assert!(!halted.1.is_busy());
}

#[test]
fn a_miss_keeps_its_reason_and_what_the_entry_has() {
    let entry = crate::source::MatchedEntry {
        has_media_key: true,
        enc_title_keys_len: 3,
        ..Default::default()
    };
    let new = |miss| crate::source::UnitKeyResolution {
        matched: true,
        miss,
        matched_entry: Some(entry),
        store_entries: Some(9),
        ..Default::default()
    };
    for (miss, path) in [
        (None, vec![]),
        (Some(Miss::NoVid), vec![KeyNode::NoVid]),
        (Some(Miss::NoDerivableKey), vec![KeyNode::NoDerivableKey]),
    ] {
        let got = resolution(new(miss));
        assert!(got.matched && got.store_entries == Some(9));
        assert_eq!(got.miss_path, path);
        let entry = got.matched_entry.expect("an entry");
        assert!(entry.has_media_key && !entry.has_vuk);
        assert_eq!(entry.enc_title_keys_len, 3);
    }
}
