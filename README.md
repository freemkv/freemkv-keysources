[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![CI](https://github.com/freemkv/freemkv-keysources/actions/workflows/ci.yml/badge.svg)](https://github.com/freemkv/freemkv-keysources/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/freemkv/freemkv-keysources/branch/qa/graph/badge.svg)](https://codecov.io/gh/freemkv/freemkv-keysources)

# freemkv-keysources

Pluggable AACS key sources for
[libfreemkv](https://github.com/freemkv/libfreemkv). Each source looks a disc up
and hands libfreemkv its terminal Unit Keys via `get_unit_keys`. The library
does all key derivation.

- `KeydbSource` reads a local `keydb.cfg`. It can also save and update the file
  from a downloaded `.zip` or `.gz`. `KeydbSource::shared(path)` gives every
  caller in a process one cached index of the file.
- `OnlineSource` asks a remote key service over HTTPS for the keys of a disc, and for
  the host certificate that some drives need. Any service that follows
  [PROTOCOL.md](PROTOCOL.md) will do; `tests/protocol` has examples to test one with, and
  [openapi.json](openapi.json) describes the requests for tools that read OpenAPI.
  It sends the service the disc hash (the SHA-1 of the disc's key file), and then only what the
  service asks for: encrypted samples of the content, the key file, the MKB, the Volume ID, and
  the BD+ files `BDSVM/*.svm`. The BD+ files go out in the background after the answer, also
  when the service has no key. When an earlier source has the keys, the service is not asked and
  gets nothing.
- `MultiSource` tries several sources in order.
- `keydb_format` exposes the `keydb.cfg` parser (`KeyDb`, `DiscEntry`).

It is not published on crates.io. Depend on it by git tag, like the other
freemkv crates. Requires Rust 1.88 or later (`rust-version` in `Cargo.toml`).
The optional features `test-hooks` and `http-on-loopback` are for tests only.

If you write a key service, `cargo run --example mock-service` starts one that follows
PROTOCOL.md, checks every request and says what a client sends.

## Development

Build the API docs with `cargo doc --no-deps --open` for source construction,
keydb paths and online-query contracts. Run `cargo test --tests` for the
parsing, caching and request-guard tests. Tests use synthetic keys and local
fixtures. Never commit real key material or credentials.

## License

MIT. See [LICENSE](LICENSE).
