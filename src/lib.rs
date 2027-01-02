//! Pluggable AACS key sources for libfreemkv.
//!
//! libfreemkv owns the AACS crypto; this crate provides [`KeySource`] impls that look a disc up
//! and drive the boil-down primitives to terminal Unit Keys: [`KeydbSource`] (local
//! `keydb.cfg`) and [`OnlineSource`] (remote key service). Applications choose and order
//! sources and hand them to libfreemkv's `keys::KeyRing`, which acquires the keys.

mod keydb;
/// The `keydb.cfg` parser (`KeyDb`, `DiscEntry`, …). Public: parsing the keydb
/// is not secret — freemkv uses it, and so do tools that build a disc registry
/// from it (e.g. a per-disc Volume-ID index).
pub mod keydb_format;
mod keydb_index;
mod online;
mod paths;
#[cfg(test)]
#[path = "fixtures_tests.rs"]
mod test_fixtures;

pub use keydb::{KeydbSource, UpdateResult};
pub use keydb_format::{DiscEntry, KeyDb};
#[cfg(feature = "test-hooks")]
pub use online::set_last_decode_reachability;
pub use online::{
    DecodeReachability, KeyserverAnswer, KeyserverUrlRejection, OnlineSource, agent_config,
    check_keyserver_url_static, clean_pasted, take_last_decode_reachability,
    validate_keyserver_url,
};
pub use paths::{default_keydb_path, existing_keydb_path};

// The source-side types, so that an app needs only this crate for them.
pub use libfreemkv::KeySource;
pub use libfreemkv::aacs::types::UnitKey;
pub use libfreemkv::keysource::ResolveCtx;

use std::sync::{Mutex, MutexGuard, PoisonError};

// The value under `mutex`, also after a panic elsewhere: one must not fail every later lookup.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// `N` bytes from exactly `2 * N` hex digits. The length is checked first because the shared
// parser also takes a `0x` prefix and white space.
fn exact_hex<const N: usize>(digits: &str) -> Option<[u8; N]> {
    if digits.len() != 2 * N {
        return None;
    }
    libfreemkv::hex::parse_hex_fixed(digits)
}
