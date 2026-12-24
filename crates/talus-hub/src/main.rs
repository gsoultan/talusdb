//! `talus-hub`: run a hub, or switch hub sync on and off for a database.
//!
//! ```text
//! talus-hub serve  --dir DIR [--listen ADDR] [--tls-cert FILE --tls-key FILE] [--no-node-field]
//! talus-hub enable DIR --hub tls://HOST:PORT [--ca FILE] [--node NAME] [--max-backlog BYTES]
//! talus-hub disable DIR
//! ```
//!
//! Tokens come from the environment, never the command line (other users
//! can read a process's arguments): `serve` accepts the comma-separated
//! `TALUS_HUB_TOKENS`, and `enable` reads `TALUS_HUB_TOKEN`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use talus::ship::{parse_hub_addr, tls::server_config};
use talus_hub::{Hub, HubOptions};

const USAGE: &str = "usage:
  talus-hub serve  --dir DIR [--listen ADDR] [--tls-cert FILE --tls-key FILE] [--no-node-field]
                   (tokens in TALUS_HUB_TOKENS)
  talus-hub enable DIR --hub tls://HOST:PORT [--ca FILE] [--node NAME] [--max-backlog BYTES]
                   (token in TALUS_HUB_TOKEN)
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
            let tls = match (flag(args, "--tls-cert"), flag(args, "--tls-key")) {
                (Some(c), Some(k)) => Some(server_config(c.as_ref(), k.as_ref())?),
                (None, None) if args.iter().any(|a| a.starts_with("--tls-")) => return Err(USAGE.into()),
                (None, None) => None,
                _ => return Err("give --tls-cert and --tls-key together".into()),
            };
            let mut opts = HubOptions::new(tokens);
            if args.iter().any(|a| a == "--no-node-field") {
                opts.node_field = None;
            }
            let db = Arc::new(talus::Talus::open(&dir)?);
            let hub = Arc::new(Hub::open(talus::RealEnv::new(), db, &dir, opts)?);
            let listener = std::net::TcpListener::bind(listen)?;
            let addr = listener.local_addr()?;
            let scheme = if tls.is_some() { "tls" } else { "tcp" };
            eprintln!("talus-hub: storing in {}, listening on {scheme}://{addr}", dir.display());
            match tls {
                Some(t) => hub.serve_tls(listener, t)?,
                None => {
                    if !addr.ip().is_loopback() {
                        eprintln!("talus-hub: warning: not encrypted; use --tls-cert and --tls-key");
                    }
                    hub.serve(listener)?;
                }
            }
            Ok(())
        }
        Some("enable") => {
            let dir = PathBuf::from(args.get(1).filter(|a| !a.starts_with("--")).ok_or(USAGE)?);
            let hub = flag(args, "--hub").ok_or(USAGE)?;
            let token = std::env::var("TALUS_HUB_TOKEN").map_err(|_| "set TALUS_HUB_TOKEN")?;
            let mut cfg = talus::sync::SyncConfig::new(hub, token);
            if args.iter().any(|a| a == "--ca") {
                // The database may be opened from another working directory.
                let ca = std::path::absolute(flag(args, "--ca").ok_or(USAGE)?)?;
                talus::ship::tls::client_config(Some(&ca))?;
                cfg.ca = Some(ca);
            }
            cfg.node = flag(args, "--node").map(str::to_owned);
            if let Some(b) = flag(args, "--max-backlog") {
                cfg.max_backlog = b.parse().map_err(|_| "--max-backlog takes a number of bytes")?;
            }
            talus::sync::enable(&dir, &cfg)?;
            eprintln!("talus-hub: {} syncs to {hub} from its next open", dir.display());
            if !parse_hub_addr(hub)?.tls {
                eprintln!(
                    "talus-hub: warning: the token and all data go unencrypted; use tls:// if the hub has it"
                );
            }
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
