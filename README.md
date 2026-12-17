# z0 Wallet

The desktop wallet for z0. It keeps your keys on your computer, talks to your own `z0d` node or
a public node, and sends, receives and stakes Z0.

Written in Rust with a [Slint](https://slint.dev) interface: one native codebase for Windows,
Linux and macOS, with no web runtime inside.

## Downloads

The releases page has the wallet for Windows, Linux and macOS. On Windows unpack the zip and
start `z0 Wallet.exe`, on Linux unpack the tarball and start `bin/z0-wallet-gui`, on macOS unpack
the zip and move `z0 Wallet.app` to Applications. Then create a wallet or restore one from its
24 words. Check the archive against `SHA256SUMS`.

The macOS app is a universal build (Apple silicon and Intel) without an Apple developer ID. On
first start open it with right-click, Open, or run `xattr -dr com.apple.quarantine "/Applications/z0 Wallet.app"`.

The interface follows the system language. Settings offers English and 14 other languages; the
24 recovery words are always English.

## Updates

About checks GitHub Releases when the wallet starts and every six hours; automatic checks can be
turned off there. An offered update is downloaded over HTTPS, verified against the release's
`SHA256SUMS`, unpacked, and installed after you choose **Restart & update**. The wallet stops its
built-in node and reopens as the new version without changing wallet files. Packaged Windows,
Linux and macOS releases can update themselves; development builds cannot.

The wallet works right away through the public nodes. It also runs its own node, `z0d`, which
ships in the archive: the node syncs in the background and the wallet switches to it once it has
caught up. Closing the window keeps the wallet in the tray, so the node stays in sync.

Linux servers: the `z0` release archive has `z0d` and the command line wallet `z0-wallet`.

## Connect

Settings lists the node in use. Point it at your own `z0d` with its RPC address and the
`rpc-token` from its data directory, or at a public node such as `https://node1.z0.network`.

## Build

The wallet core and the built-in node come from the [z0](https://github.com/z0-Network/z0)
repository, which opens with mainnet. From then on:

```
git clone https://github.com/z0-Network/z0-Wallet
cd z0-Wallet
cargo run --release --locked
```

Rust 1.94.1 or newer, git and a C toolchain. Linux builds need the X11 or Wayland development
libraries. Release archives: `packaging/desktop/build.sh linux`, `windows` or `macos`, into
`dist/`.

## License

MIT, see [LICENSE](LICENSE). Fonts and other bundled files keep their own licenses, see
`packaging/desktop/THIRD-PARTY.txt`.

The interface is built with [Slint](https://slint.dev), used under the Slint Royalty-free
Desktop, Mobile, and Web Applications License 2.0
([LicenseRef-Slint-Royalty-free-2.0](https://github.com/slint-ui/slint/blob/master/LICENSES/LicenseRef-Slint-Royalty-free-2.0.md)).

<a href="https://slint.dev"><img src="https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-whitebg.png" alt="Made with Slint" width="140"></a>

https://z0.network
https://discord.gg/3CmJRzxSU4
