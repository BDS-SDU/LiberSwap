# Third-Party Notices

Portions of the Rust implementation under
`liberswap/protocol/rust_crate/src/utilities/` are derived from the
multi-party ECDSA project by KZen Networks:

- Project: [KZen Networks multi-party ECDSA](https://github.com/ZenGo-X/multi-party-ecdsa)
- Copyright: 2018 KZen Networks
- License: [GNU General Public License, version 3 or later](LICENSE)

The `mta`, `zk_pdl`, and `zk_pdl_with_slack` module entry points carry
the upstream notices.

Those source files retain their original copyright and license notices.
Other Rust dependencies are declared in
`liberswap/protocol/rust_crate/Cargo.toml` and resolved through Cargo.

The native VTD sources under `liberswap/vtd/native/` require GMP and OpenSSL
at build time. Their upstream licenses apply to those external libraries.
