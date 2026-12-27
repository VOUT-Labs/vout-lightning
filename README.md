# VOUT Lightning

Rust libraries for Bitcoin, RGB and Runes channels using a patched Lightning Development Kit.

- `vout-lightning` provides channel signing, funding, chain sync and recovery.
- `vout-rgb` integrates the RGB runtime, asset allocation and proof transport.
- `vout-domain` defines shared identifiers, amounts and network types.
- `vout-runes` decodes runestones and checks transfers against expected allocations.

The default `runes` feature of `vout-lightning` includes `PhoneNode` and Runes channels.
Runes transfer rules and tests are adapted from
[ord](https://github.com/ordinals/ord/tree/b7ccfcf6e1b4f47cb578cb43997c37a4f9f16414) (CC0-1.0).

Enable `real-rgb` for the RGB runtime. Call `vout_rgb::configure_rgb_endpoints`
once before opening a public-network wallet. Supply separate network routes
and the expected proof host for each network. A missing proof URL disables
that network's proof transport.

## Build and test

```sh
cargo build --locked --workspace --all-features
cargo test --locked --workspace --all-features
```
