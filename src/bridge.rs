//! The key sources under libfreemkv's own trait and error, for programs that have not changed to
//! [`crate::source`] yet. It goes when they have.

use std::any::Any;
use std::sync::Arc;

use libfreemkv::aacs::trace::{KeyNode, MatchedEntry};
use libfreemkv::halt::Liveness;
use libfreemkv::keysource as old;

use crate::aacs::types::{HostCert, UnitKey, Vid};
use crate::source::{DiscFile, Halt, KeySource, Miss, Progress, ResolveCtx};
use crate::{Error, KeydbSource, KeyserverAnswer, OnlineSource, UpdateResult};

impl From<Error> for libfreemkv::Error {
    fn from(e: Error) -> Self {
        use libfreemkv::Error as Old;
        match e {
            Error::Halted => Old::Halted,
            Error::DiscRead { .. } => Old::unread(0u32),
            Error::KeydbLoad { path } => Old::KeydbLoad { path },
            Error::KeydbWrite { path } => Old::KeydbWrite { path },
            Error::KeydbParse => Old::KeydbParse,
            Error::KeydbInvalid => Old::KeydbInvalid,
            Error::KeyServiceUrlInvalid => Old::KeyServiceUrlInvalid,
            Error::KeyServiceTokenInvalid => Old::KeyServiceTokenInvalid,
            Error::KeyServiceHostNotFound => Old::KeyServiceHostNotFound,
            Error::KeyServiceTls => Old::KeyServiceTls,
            Error::KeyServiceTimeout => Old::KeyServiceTimeout,
            Error::KeyServiceUnavailable => Old::KeyServiceUnavailable,
            Error::KeyServiceUnauthorized => Old::KeyServiceUnauthorized,
            Error::KeyServiceRateLimited => Old::KeyServiceRateLimited,
            Error::KeyServiceServerError => Old::KeyServiceServerError,
            Error::KeyServiceBadReply => Old::KeyServiceBadReply,
        }
    }
}

impl Progress for Liveness {
    fn bump(&self) {
        Liveness::bump(self);
    }
    fn busy(&self) -> Box<dyn Any> {
        Box::new(Liveness::busy(self))
    }
}

struct Ctx<'a>(&'a dyn old::ResolveCtx);

impl ResolveCtx for Ctx<'_> {
    fn disc_hash(&self) -> &str {
        self.0.disc_hash()
    }
    fn vid(&self) -> Option<Vid> {
        self.0.vid()
    }
    fn mkb(&self) -> &[u8] {
        self.0.mkb().unwrap_or_default()
    }
    fn enc_title_keys(&self) -> &[[u8; 16]] {
        self.0.enc_title_keys().unwrap_or_default()
    }
    fn samples(&self, n: usize) -> Vec<Vec<u8>> {
        self.0.samples(n).unwrap_or_default()
    }
    fn unit_key_ro(&self) -> &[u8] {
        self.0.unit_key_ro()
    }
    fn bdplus_files(&self) -> Result<Vec<DiscFile>, Error> {
        let files = self.0.bdplus_files().map_err(|e| match e {
            libfreemkv::Error::Halted => Error::Halted,
            e => Error::DiscRead {
                reason: e.to_string(),
            },
        })?;
        let file = |f: old::DiscFile| DiscFile {
            name: f.name,
            bytes: f.bytes,
            data: f.data,
        };
        Ok(files.into_iter().map(file).collect())
    }
    fn halt(&self) -> Option<&Halt> {
        self.0.halt().map(libfreemkv::Halt::as_arc)
    }
    fn progress(&self) -> Option<Arc<dyn Progress>> {
        let progress = self.0.progress()?.clone();
        Some(Arc::new(progress))
    }
}

fn resolution(new: crate::source::UnitKeyResolution) -> old::UnitKeyResolution {
    let node = |miss| match miss {
        Miss::NoVid => KeyNode::NoVid,
        Miss::NoDerivableKey => KeyNode::NoDerivableKey,
    };
    old::UnitKeyResolution {
        keys: new.keys,
        matched: new.matched,
        miss_path: new.miss.map(node).into_iter().collect(),
        matched_entry: new.matched_entry.map(|e| MatchedEntry {
            has_vuk: e.has_vuk,
            has_unit_keys: e.has_unit_keys,
            unit_keys_len: e.unit_keys_len,
            has_media_key: e.has_media_key,
            has_keydb_vid: e.has_keydb_vid,
            enc_title_keys_len: e.enc_title_keys_len,
            vid_available: e.vid_available,
        }),
        store_entries: new.store_entries,
    }
}

macro_rules! old_trait {
    ($source:ty) => {
        impl libfreemkv::KeySource for $source {
            fn get_unit_keys(&self, ctx: &dyn old::ResolveCtx) -> libfreemkv::Result<Vec<UnitKey>> {
                Ok(KeySource::get_unit_keys(self, &Ctx(ctx))?)
            }
            fn resolve_unit_keys(
                &self,
                ctx: &dyn old::ResolveCtx,
            ) -> libfreemkv::Result<old::UnitKeyResolution> {
                Ok(resolution(KeySource::resolve_unit_keys(self, &Ctx(ctx))?))
            }
            fn get_fmts_indexes(
                &self,
                ctx: &dyn old::ResolveCtx,
            ) -> libfreemkv::Result<Vec<UnitKey>> {
                Ok(KeySource::get_fmts_indexes(self, &Ctx(ctx))?)
            }
            fn host_certs(&self, _mkb: Option<u32>) -> Vec<HostCert> {
                // Without a flag there is no Stop to report.
                KeySource::host_certs(self, None).unwrap_or_default()
            }
            fn host_certs_with_halt(
                &self,
                _mkb: Option<u32>,
                halt: Option<&libfreemkv::Halt>,
            ) -> libfreemkv::Result<Vec<HostCert>> {
                let halt = halt.map(libfreemkv::Halt::as_arc);
                Ok(KeySource::host_certs(self, halt)?)
            }
            fn label(&self) -> &'static str {
                KeySource::label(self)
            }
            fn answer_depends_on_samples(&self) -> bool {
                KeySource::answer_depends_on_samples(self)
            }
            fn last_failure_was_transport(&self) -> bool {
                KeySource::last_failure_was_transport(self)
            }
            fn uses_vid(&self) -> bool {
                KeySource::uses_vid(self)
            }
        }
    };
}
old_trait!(KeydbSource);
old_trait!(OnlineSource);

impl KeydbSource {
    /// [`write`](Self::write) with libfreemkv's error.
    pub fn save(&self, bytes: &[u8]) -> libfreemkv::Result<UpdateResult> {
        Ok(self.write(bytes)?)
    }
}

impl OnlineSource {
    /// [`check_service`](Self::check_service) with libfreemkv's error.
    pub fn test_connection(&self) -> libfreemkv::Result<KeyserverAnswer> {
        Ok(self.check_service()?)
    }
}

#[cfg(test)]
#[path = "bridge_tests.rs"]
mod tests;
