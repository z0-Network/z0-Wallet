//! The built-in node against a local dev chain: the wallet starts z0d, uses the public node
//! while it syncs, switches to it once it has caught up, and stops it on shutdown.
//!
//! Needs a running reference chain (see the devnet kit), so it is ignored by default:
//!
//!   Z0_TEST_Z0D=<z0d> Z0_TEST_NETWORK=<dir with network.json> Z0_TEST_PEER=<host:port>
//!   Z0_TEST_PUBLIC=<public RPC URL> Z0_TEST_PUBLIC_PID=<its pid> Z0_TEST_NET_NAME=<network name>
//!   cargo test -p z0-wallet-gui --test builtin_node -- --ignored

use std::path::PathBuf;
use std::time::{Duration, Instant};

use z0_wallet::KdfParams;
use z0_wallet_gui::model::{NodeStatus, SyncStatus};
use z0_wallet_gui::platform::node::{BuiltinNode, BuiltinSetup};
use z0_wallet_gui::secret::Secret;
use z0_wallet_gui::settings::Settings;
use z0_wallet_gui::worker::{Command, Core, Event};

const RPC_PORT: u16 = 29954;

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

fn port_open() -> bool {
    std::net::TcpStream::connect_timeout(&([127, 0, 0, 1], RPC_PORT).into(), Duration::from_secs(1)).is_ok()
}

#[test]
#[ignore]
fn starts_syncs_switches_and_stops() {
    let (Some(z0d), Some(network), Some(peer), Some(public)) = (env("Z0_TEST_Z0D"), env("Z0_TEST_NETWORK"), env("Z0_TEST_PEER"), env("Z0_TEST_PUBLIC")) else {
        eprintln!("skipped: set Z0_TEST_Z0D, Z0_TEST_NETWORK, Z0_TEST_PEER and Z0_TEST_PUBLIC");
        return;
    };
    let d = std::env::temp_dir().join(format!("z0-gui-builtin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let node = BuiltinNode::new(BuiltinSetup {
        exe: Some(PathBuf::from(z0d)),
        bundle: Some(PathBuf::from(network)),
        data: d.join("node"),
        network: "dev",
        peers: vec![peer],
        rpc_port: RPC_PORT,
        p2p_port: RPC_PORT + 1,
    });
    let mut s = Settings::default();
    s.node.public_urls = vec![public];
    assert!(s.node.builtin);
    let mut c = Core::new(s, None, Box::new(node), KdfParams::insecure_for_tests(), Duration::from_secs(1)).with_network(&env("Z0_TEST_NET_NAME").unwrap_or_else(|| "z0-dev".into())).with_idle_lock(None);
    let t0 = Instant::now();
    c.start(t0);
    let ev = c.handle(Command::Create { path: d.join("w.json"), pass: Secret::new("a good passphrase"), backup: None }, t0);
    assert!(ev.iter().any(|e| matches!(e, Event::Done { result: Ok(_), .. })), "{ev:?}");

    let mut texts = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(180);
    while !c.local_node().ready && Instant::now() < deadline {
        c.handle(Command::SyncNow, Instant::now());
        for e in c.tick(Instant::now()) {
            match e {
                Event::Local(n) if !n.text.is_empty() => texts.push(n.text),
                Event::Sync(SyncStatus::Failed(m)) => panic!("a sync failure shown while the node syncs: {m}"),
                Event::Node(NodeStatus::Offline(m) | NodeStatus::Problem(m)) => panic!("a node error shown while the node syncs: {m}"),
                _ => {}
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    eprintln!("built-in node progress: {texts:?}");
    assert!(c.local_node().ready, "the built-in node caught up");
    assert!(port_open());

    // With the public node gone the wallet still syncs: it reads from its own node now.
    if let Some(pid) = env("Z0_TEST_PUBLIC_PID") {
        let _ = std::process::Command::new("kill").arg(&pid).status();
        std::thread::sleep(Duration::from_secs(1));
    }
    c.handle(Command::SyncNow, Instant::now());
    let ev = c.tick(Instant::now());
    assert!(ev.iter().any(|e| matches!(e, Event::Sync(SyncStatus::Synced { .. }))), "{ev:?}");

    // Quitting stops z0d.
    c.handle(Command::Shutdown, Instant::now());
    assert!(!port_open(), "z0d stopped");
    assert!(std::fs::read_to_string(d.join("node").join("z0d.log")).unwrap().contains("stopped by RPC"));
    let _ = std::fs::remove_dir_all(&d);
}
