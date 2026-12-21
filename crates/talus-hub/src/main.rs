//! `talus-hub`: run a hub, or switch hub sync on and off for a database.
//!
//! ```text
//! talus-hub serve  --dir DIR [--listen ADDR] [--no-node-field]
//! talus-hub enable DIR --hub tcp://HOST:PORT [--node NAME] [--max-backlog BYTES]
//! talus-hub disable DIR
//! ```
//!
//! Tokens come from the environment, never the command line (other users
//! can read a process's arguments): `serve` accepts the comma-separated
//! `TALUS_HUB_TOKENS`, and `enable` reads `TALUS_HUB_TOKEN`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use talus_hub::{Hub, HubOptions};

const USAGE: &str = "usage:
  talus-hub serve  --dir DIR [--listen ADDR] [--no-node-field]     (tokens in TALUS_HUB_TOKENS)
  talus-hub enable DIR --hub tcp://HOST:PORT [--node NAME] [--max-backlog BYTES]  (token in TALUS_HUB_TOKEN)
  talus-hub disable DIR";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("talus-hub: {e}");
            ExitCode::FAILURE
        }
    }
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}

fn run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    match args.first().map(String::as_str) {
        Some("serve") => {
            let dir = PathBuf::from(flag(args, "--dir").ok_or(USAGE)?);
            let listen = flag(args, "--listen").unwrap_or("0.0.0.0:7070");
            let tokens: Vec<String> = std::env::var("TALUS_HUB_TOKENS")
                .unwrap_or_default()
                .split(',')
                .map(|t| t.trim().to_owned())
                .filter(|t| !t.is_empty())
                .collect();
            if tokens.is_empty() {
                return Err("set TALUS_HUB_TOKENS to the tokens nodes may use".into());
            }
            let mut opts = HubOptions::new(tokens);
            if args.iter().any(|a| a == "--no-node-field") {
                opts.node_field = None;
            }
            let db = Arc::new(talus::Talus::open(&dir)?);
            let hub = Arc::new(Hub::open(talus::RealEnv::new(), db, &dir, opts)?);
            let listener = std::net::TcpListener::bind(listen)?;
            eprintln!("talus-hub: storing in {}, listening on {}", dir.display(), listener.local_addr()?);
            hub.serve(listener)?;
            Ok(())
        }
        Some("enable") => {
            let dir = PathBuf::from(args.get(1).filter(|a| !a.starts_with("--")).ok_or(USAGE)?);
            let hub = flag(args, "--hub").ok_or(USAGE)?;
            let token = std::env::var("TALUS_HUB_TOKEN").map_err(|_| "set TALUS_HUB_TOKEN")?;
            let mut cfg = talus::sync::SyncConfig::new(hub, token);
            cfg.node = flag(args, "--node").map(str::to_owned);
            if let Some(b) = flag(args, "--max-backlog") {
                cfg.max_backlog = b.parse().map_err(|_| "--max-backlog takes a number of bytes")?;
            }
            talus::sync::enable(&dir, &cfg)?;
            eprintln!("talus-hub: {} syncs to {hub} from its next open", dir.display());
            Ok(())
        }
        Some("disable") => {
            let dir = PathBuf::from(args.get(1).ok_or(USAGE)?);
            if talus::sync::disable(&dir)? {
                eprintln!("talus-hub: sync off for {} from its next open", dir.display());
            } else {
                eprintln!("talus-hub: sync was not on for {}", dir.display());
            }
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}
