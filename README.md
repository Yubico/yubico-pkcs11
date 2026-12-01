# yubico-pkcs11

This is a work in progress and is currently not supported as an official Yubico software.

A unified Rust workspace implementing PKCS#11 modules for both **YubiHSM 2** and **YubiKey PIV**.

## Structure

```
crates/
├── pkcs11-sys/     Raw PKCS#11 FFI bindings generated from OASIS 3.1 headers
├── common/     Shared PKCS#11 types, session state, attribute helpers
├── yubihsm-pkcs11/   YubiHSM 2 PKCS#11 module (uses yubihsmrs)
└── ykcs11/            YubiKey PIV PKCS#11 module (uses yubikit)
```

## Building

Rust 1.88 or newer is required. Linux CI builds and tests the workspace on both
the minimum supported Rust version and stable.

```bash
# Build everything (both modules + common library)
cargo build --locked

# Build only the YubiKey PIV module
cargo build --locked -p ykcs11

# Build only the YubiHSM module
cargo build --locked -p yubihsm-pkcs11

```

This produces:
- `target/debug/libyubihsm_pkcs11.{so/dylib/dll}` (+ `.a`) — YubiHSM module
- `target/debug/libykcs11.{so/dylib/dll}` (+ `.a`) — YubiKey PIV module

On Windows: `.dll` + `.lib`; on macOS: `.dylib` + `.a`.

## Development checks

The workspace tracks `Cargo.lock`; builds and checks use `--locked` so dependency
changes are explicit. Use `cargo update` when intentionally updating dependencies
and include the resulting lockfile changes.

Install Rust's `rustfmt` and `clippy` components, `pre-commit`, and
`cargo-deny` (CI uses version `0.20.2`), then enable the hooks:

```bash
rustup component add rustfmt clippy
pre-commit install
pre-commit run --all-files
```

The same hooks run on pull requests: formatting, workspace Clippy, and dependency
advisory/license/source checks. Existing Clippy warnings are non-fatal.
`deny.toml` records accepted existing advisory risks; other advisories fail.

Clippy needs the workspace's native build dependencies: libclang for bindgen,
PC/SC development libraries (and libudev on Linux), and libyubihsm. Configure
`YUBIHSM_LIB_DIR` as described below if libyubihsm is not discoverable through
pkg-config.

Hooks do not enable hardware tests. Those require a dedicated disposable YubiKey
and explicit `YUBIKEY_SERIAL=<serial>`  and they permanently erase that device's PIV keys and
certificates. If the variable is unset, or no connected YubiKey has that
serial, the hardware tests are skipped rather than run against whichever
device happens to be present. `resources/ykcs11/tests/opensc_ykcs11.sh` (the
standalone `pkcs11-tool`/OpenSC integration script) and the manual ctypes
scripts (`ml_kem_roundtrip.py`,
`ml_dsa_external_mu_test.py`) follow the same convention: each requires
`YUBIKEY_SERIAL` and skips itself the same way.

## Versioning

Each module has its own version in its `Cargo.toml`:

## Dependencies

- **yubihsm-pkcs11** depends on [`yubihsmrs`](https://github.com/Yubico/yubihsmrs)
- **ykcs11** depends on [`yubikit`](https://github.com/Yubico/yubikey-manager/tree/6.0.0-beta.0) with the `hardware` feature

`ykcs11` is otherwise self-contained (`yubikit` is pure Rust). `yubihsm-pkcs11`
is not: `yubihsmrs` is a binding to the native `libyubihsm` C library, so the
built module has a *runtime* shared-library dependency on it, separate from
however it was located at build time:

```bash
# Build time: point libyubihsm-sys at a libyubihsm build/install (skips
# pkg-config). See yubihsmrs/libyubihsm-sys/build.rs for the alternative:
# a system-wide install discoverable via pkg-config, with no env vars needed.
export YUBIHSM_LIB_DIR=/path/to/yubihsm-shell/build/lib
cargo build -p yubihsm-pkcs11

# Run time: the dynamic loader doesn't read YUBIHSM_LIB_DIR so it needs to be pointed to
# the same directory explicitly, or install libyubihsm system-wide and run
# ldconfig instead.
export LD_LIBRARY_PATH=/path/to/yubihsm-shell/build/lib
```

## Usage

For example with `pkcs11-tool`:

```bash
# YubiHSM
export YUBIHSM_PKCS11_CONF=/path/to/yubihsm_pkcs11.conf
pkcs11-tool --module path/to/libyubihsm_pkcs11.so -L

# YubiKey PIV
pkcs11-tool --module path/to/libykcs11.so -L
```

## License

In general the project is covered by the Apache 2.0 license.  The
header files `crates/ykcs11-sys/include/pkcs11*.h` have additional copyright and licensing
information, please see them for more information.

....

    Copyright 2026 Yubico AB

    Licensed under the Apache License, Version 2.0 (the "License");
    you may not use this file except in compliance with the License.
    You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

    Unless required by applicable law or agreed to in writing, software
    distributed under the License is distributed on an "AS IS" BASIS,
    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
    See the License for the specific language governing permissions and
    limitations under the License.
....