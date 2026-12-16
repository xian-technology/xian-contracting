# Hax extraction support

The pinned libcrux graph still uses core-models 0.0.7 and Hax 0.3.7
for formal extraction. This is the same patch as the
[node build](https://github.com/xian-technology/xian-abci/tree/8b9d27dbb9ed3d835b880269430fb0361491a63f/malachite-node/patches/hax-lib-macros).
The upstream hax-lib-macros 0.3.7 archive has SHA-256
`28da835a5f153e9f3d0cc1f42ee605a1cfa9093c93348193793d60a1b0908b51`.
Retain its sources, README and Apache license. The local manifest
disables publishing and selects proc-macro-error3 3.1.1 with syn2-error.
The only source edits are the diagnostics import and calls in
`src/implementation.rs` and the change notice.

Check both MatRiCT and VM roots with `cargo tree --locked --target all`.
The VM declares the extraction dependency directly so maturin includes
it in the source archive. Normal native and browser builds do not enable
`cfg(hax)`. Once upstream resolves without proc-macro-error2, remove
both patches and the direct extraction dependency. Rebuild both locks,
audit them with `cargo audit --deny warnings`, run
`scripts/validate-matrict.sh` and verify the VM source archive builds
with its included lockfile.
