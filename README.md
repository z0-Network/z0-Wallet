# z0 Wallet

The desktop wallet for z0. It keeps your keys on your computer, talks to your own `z0d` node or
a public node, and sends, receives and stakes Z0.

## Downloads

Builds for Windows and Linux are on the releases page. Check the `SHA256SUMS` inside the
archive.

## Requirements

Rust 1.94.1 or newer, git and a C toolchain. Linux builds need the X11 or Wayland development
libraries. The wallet core comes from the [z0](https://github.com/z0-Network/z0) repository at
the tag named in `Cargo.toml`. Cargo fetches it.

## Build and run

```
git clone https://github.com/z0-Network/z0-Wallet
cd z0-Wallet
cargo run --release --locked
```

Point the wallet at a node in Settings: your own `z0d` (RPC address and its `rpc-token`) or a
public node.

Release archives: `packaging/desktop/build.sh linux`, `windows` or `macos`. They land in `dist/`.

## License

MIT, see [LICENSE](LICENSE). Fonts and other bundled files keep their own licenses, see
`packaging/desktop/THIRD-PARTY.txt`.

The interface is built with [Slint](https://slint.dev), used under the Slint Royalty-free
Desktop, Mobile, and Web Applications License 2.0
([LicenseRef-Slint-Royalty-free-2.0](https://github.com/slint-ui/slint/blob/master/LICENSES/LicenseRef-Slint-Royalty-free-2.0.md)).

[![Made with Slint](https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-whitebg.png)](https://slint.dev)

https://z0.network
https://discord.gg/3CmJRzxSU4
