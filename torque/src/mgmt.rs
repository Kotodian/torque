//! Management socket for runtime rule control.
//!
//! The daemon listens on a Unix domain socket (default `/var/run/torque.sock`).
//! Management clients connect, send a single JSON request (newline-terminated),
//! and receive a single JSON response.
//!
//! The `ctl` subcommand provides an interactive REPL for managing rules.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use aya::Ebpf;
use log::{info, warn};
use rust_i18n::t;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

use crate::config;
use crate::loader;

pub const DEFAULT_SOCK: &str = "/var/run/torque.sock";

// ── Protocol types ───────────────────────────────────────────────────

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type")]
pub enum Request {
    #[serde(rename = "list")]
    List,
    #[serde(rename = "add")]
    Add { rule: String },
    #[serde(rename = "delete")]
    Delete { rule: String },
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type")]
pub enum Response {
    #[serde(rename = "ok")]
    Ok { action: String, count: usize },
    #[serde(rename = "error")]
    Error { message: String },
    #[serde(rename = "rules")]
    Rules { rules: Vec<RuleInfo> },
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RuleInfo {
    pub bind_addr: String,
    pub bind_port: u16,
    pub target_addr: String,
    pub target_port: u16,
    pub protocol: String,
    pub packets: u64,
    pub bytes: u64,
}

// ── Display formatting ───────────────────────────────────────────────

/// Format rules as an ASCII table for terminal display.
pub fn format_rules_table(rules: &[RuleInfo]) -> String {
    if rules.is_empty() {
        return t!("no_active_rules").to_string();
    }
    let mut out = String::new();
    out.push_str(&format!(
        "{:<16} {:<6} {:<6} {:<16} {:<6} {:>10} {:>12}\n",
        "BIND ADDR", "PORT", "PROTO", "TARGET ADDR", "PORT", "PACKETS", "BYTES"
    ));
    for r in rules {
        out.push_str(&format!(
            "{:<16} {:<6} {:<6} {:<16} {:<6} {:>10} {:>12}\n",
            r.bind_addr,
            r.bind_port,
            r.protocol.to_uppercase(),
            r.target_addr,
            r.target_port,
            r.packets,
            r.bytes
        ));
    }
    out.truncate(out.trim_end().len());
    out
}

// ── Interactive command parsing ──────────────────────────────────────

#[derive(Debug, PartialEq)]
pub enum CtlCommand {
    Show,
    Add(String),
    Delete(String),
    Help,
    Quit,
}

/// Parse a single line of interactive input into a command.
pub fn parse_command(input: &str) -> Option<CtlCommand> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (cmd, rest) = match trimmed.split_once(char::is_whitespace) {
        Some((c, r)) => (c, r.trim()),
        None => (trimmed, ""),
    };
    match cmd {
        "show" | "list" | "ls" => Some(CtlCommand::Show),
        "add" if !rest.is_empty() => Some(CtlCommand::Add(rest.to_string())),
        "del" | "delete" | "rm" if !rest.is_empty() => {
            Some(CtlCommand::Delete(rest.to_string()))
        }
        "add" | "del" | "delete" | "rm" => None,
        "help" | "?" => Some(CtlCommand::Help),
        "quit" | "exit" => Some(CtlCommand::Quit),
        _ => None,
    }
}

// ── Server (runs inside the daemon) ──────────────────────────────────

/// Start the management socket server. Runs until cancelled.
pub async fn serve(sock_path: &str, ebpf: Arc<Mutex<Ebpf>>) -> Result<()> {
    let _ = std::fs::remove_file(sock_path);

    let listener = UnixListener::bind(sock_path)
        .with_context(|| format!("failed to bind management socket: {}", sock_path))?;

    info!("Management socket listening on {}", sock_path);

    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let ebpf = ebpf.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_client(stream, ebpf).await {
                        warn!("management client error: {}", e);
                    }
                });
            }
            Err(e) => {
                warn!("management socket accept error: {}", e);
            }
        }
    }
}

async fn handle_client(stream: UnixStream, ebpf: Arc<Mutex<Ebpf>>) -> Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let mut line = String::new();
    reader.read_line(&mut line).await?;

    let request: Request =
        serde_json::from_str(line.trim()).context("invalid request JSON")?;

    let response = process_request(request, &ebpf);
    let mut json = serde_json::to_string(&response)?;
    json.push('\n');
    writer.write_all(json.as_bytes()).await?;

    Ok(())
}

fn process_request(request: Request, ebpf: &Arc<Mutex<Ebpf>>) -> Response {
    match request {
        Request::List => {
            let ebpf = ebpf.lock().unwrap();
            match loader::list_rules(&ebpf) {
                Ok(rules) => Response::Rules { rules },
                Err(e) => Response::Error {
                    message: format!("{:#}", e),
                },
            }
        }
        Request::Add { rule } => match parse_and_run(&rule, ebpf, false) {
            Ok(n) => Response::Ok {
                action: "added".to_string(),
                count: n,
            },
            Err(e) => Response::Error {
                message: format!("{:#}", e),
            },
        },
        Request::Delete { rule } => match parse_and_run(&rule, ebpf, true) {
            Ok(n) => Response::Ok {
                action: "deleted".to_string(),
                count: n,
            },
            Err(e) => Response::Error {
                message: format!("{:#}", e),
            },
        },
    }
}

fn parse_and_run(rule_str: &str, ebpf: &Arc<Mutex<Ebpf>>, delete: bool) -> Result<usize> {
    let rc = config::parse_cli_rule(rule_str)?;
    let parsed = rc.parse()?;
    let mut ebpf = ebpf.lock().unwrap();
    if delete {
        loader::delete_rule(&mut ebpf, &parsed)
    } else {
        loader::add_rule(&mut ebpf, &parsed)
    }
}

// ── Client (management commands) ─────────────────────────────────────

/// Send a request to a running torque instance and return the response.
pub async fn send_request(sock_path: &str, request: &Request) -> Result<Response> {
    let stream = UnixStream::connect(sock_path).await.with_context(|| {
        format!(
            "failed to connect to {}. Is the daemon running?",
            sock_path
        )
    })?;

    let (reader, mut writer) = stream.into_split();

    let mut json = serde_json::to_string(request)?;
    json.push('\n');
    writer.write_all(json.as_bytes()).await?;
    writer.shutdown().await?;

    let mut reader = BufReader::new(reader);
    let mut line = String::new();
    reader.read_line(&mut line).await?;

    let response: Response =
        serde_json::from_str(line.trim()).context("invalid response from daemon")?;

    Ok(response)
}

/// Format an Ok response into a localized message.
fn format_ok(action: &str, count: usize) -> String {
    match action {
        "added" => t!("added_rules", count = count).to_string(),
        "deleted" => t!("deleted_rules", count = count).to_string(),
        _ => format!("{} {} rule(s)", action, count),
    }
}

/// Handle a single response for one-shot commands (show/add/del).
pub fn print_response(response: &Response) {
    match response {
        Response::Rules { rules } => print!("{}", format_rules_table(rules)),
        Response::Ok { action, count } => println!("{}", format_ok(action, *count)),
        Response::Error { message } => {
            eprintln!("{}", t!("error_prefix", message = message));
            std::process::exit(1);
        }
    }
}

/// Run the interactive management REPL.
pub async fn run_interactive(sock_path: &str) -> Result<()> {
    println!("{}", t!("shell_welcome"));

    let stdin = io::stdin();
    loop {
        print!("torque> ");
        io::stdout().flush()?;

        let mut line = String::new();
        if stdin.read_line(&mut line)? == 0 {
            println!();
            break;
        }

        let cmd = match parse_command(&line) {
            Some(cmd) => cmd,
            None => {
                if !line.trim().is_empty() {
                    println!("{}", t!("unknown_command"));
                }
                continue;
            }
        };

        match cmd {
            CtlCommand::Quit => break,
            CtlCommand::Help => {
                println!("{}", t!("help_title"));
                println!("{}", t!("help_show"));
                println!("{}", t!("help_add"));
                println!("{}", t!("help_del"));
                println!("{}", t!("help_help"));
                println!("{}", t!("help_quit"));
                println!();
                println!("{}", t!("help_format"));
                println!("{}", t!("help_example"));
            }
            CtlCommand::Show => match send_request(sock_path, &Request::List).await {
                Ok(Response::Rules { rules }) => println!("{}", format_rules_table(&rules)),
                Ok(Response::Error { message }) => {
                    println!("{}", t!("error_prefix", message = message))
                }
                Err(e) => println!("{}", t!("error_prefix", message = format!("{:#}", e))),
                _ => {}
            },
            CtlCommand::Add(rule) => {
                match send_request(sock_path, &Request::Add { rule }).await {
                    Ok(Response::Ok { action, count }) => println!("{}", format_ok(&action, count)),
                    Ok(Response::Error { message }) => {
                        println!("{}", t!("error_prefix", message = message))
                    }
                    Err(e) => println!("{}", t!("error_prefix", message = format!("{:#}", e))),
                    _ => {}
                }
            }
            CtlCommand::Delete(rule) => {
                match send_request(sock_path, &Request::Delete { rule }).await {
                    Ok(Response::Ok { action, count }) => println!("{}", format_ok(&action, count)),
                    Ok(Response::Error { message }) => {
                        println!("{}", t!("error_prefix", message = message))
                    }
                    Err(e) => println!("{}", t!("error_prefix", message = format!("{:#}", e))),
                    _ => {}
                }
            }
        }
    }

    Ok(())
}

// ── Unit Tests ───────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── Protocol serialization ─────────────────────────

    #[test]
    fn request_list_serde() {
        let req = Request::List;
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"type\":\"list\""));
        let parsed: Request = serde_json::from_str(&json).unwrap();
        assert!(matches!(parsed, Request::List));
    }

    #[test]
    fn request_add_serde() {
        let req = Request::Add {
            rule: "8080:10.0.0.2:80/tcp".to_string(),
        };
        let json = serde_json::to_string(&req).unwrap();
        let parsed: Request = serde_json::from_str(&json).unwrap();
        match parsed {
            Request::Add { rule } => assert_eq!(rule, "8080:10.0.0.2:80/tcp"),
            _ => panic!("expected Add variant"),
        }
    }

    #[test]
    fn request_delete_serde() {
        let req = Request::Delete {
            rule: "53:10.0.0.3:53/both".to_string(),
        };
        let json = serde_json::to_string(&req).unwrap();
        let parsed: Request = serde_json::from_str(&json).unwrap();
        match parsed {
            Request::Delete { rule } => assert_eq!(rule, "53:10.0.0.3:53/both"),
            _ => panic!("expected Delete variant"),
        }
    }

    #[test]
    fn response_ok_serde() {
        let resp = Response::Ok {
            action: "added".to_string(),
            count: 2,
        };
        let json = serde_json::to_string(&resp).unwrap();
        let parsed: Response = serde_json::from_str(&json).unwrap();
        match parsed {
            Response::Ok { action, count } => {
                assert_eq!(action, "added");
                assert_eq!(count, 2);
            }
            _ => panic!("expected Ok variant"),
        }
    }

    #[test]
    fn response_error_serde() {
        let resp = Response::Error {
            message: "bad rule format".to_string(),
        };
        let json = serde_json::to_string(&resp).unwrap();
        let parsed: Response = serde_json::from_str(&json).unwrap();
        match parsed {
            Response::Error { message } => assert_eq!(message, "bad rule format"),
            _ => panic!("expected Error variant"),
        }
    }

    #[test]
    fn response_rules_serde() {
        let resp = Response::Rules {
            rules: vec![RuleInfo {
                bind_addr: "*".to_string(),
                bind_port: 8080,
                target_addr: "10.0.0.2".to_string(),
                target_port: 80,
                protocol: "tcp".to_string(),
                packets: 100,
                bytes: 5000,
            }],
        };
        let json = serde_json::to_string(&resp).unwrap();
        let parsed: Response = serde_json::from_str(&json).unwrap();
        match parsed {
            Response::Rules { rules } => {
                assert_eq!(rules.len(), 1);
                assert_eq!(rules[0].bind_port, 8080);
                assert_eq!(rules[0].protocol, "tcp");
                assert_eq!(rules[0].packets, 100);
            }
            _ => panic!("expected Rules variant"),
        }
    }

    #[test]
    fn response_rules_empty_serde() {
        let resp = Response::Rules { rules: vec![] };
        let json = serde_json::to_string(&resp).unwrap();
        let parsed: Response = serde_json::from_str(&json).unwrap();
        match parsed {
            Response::Rules { rules } => assert!(rules.is_empty()),
            _ => panic!("expected Rules variant"),
        }
    }

    // ── Table formatting ───────────────────────────────

    #[test]
    fn format_empty_rules() {
        assert_eq!(format_rules_table(&[]), "No active rules.");
    }

    #[test]
    fn format_single_rule() {
        let rules = vec![RuleInfo {
            bind_addr: "*".to_string(),
            bind_port: 8080,
            target_addr: "10.0.0.2".to_string(),
            target_port: 80,
            protocol: "tcp".to_string(),
            packets: 100,
            bytes: 5000,
        }];
        let table = format_rules_table(&rules);
        assert!(table.contains("BIND ADDR"));
        assert!(table.contains("*"));
        assert!(table.contains("8080"));
        assert!(table.contains("TCP"));
        assert!(table.contains("10.0.0.2"));
        assert!(table.contains("80"));
        assert!(table.contains("100"));
        assert!(table.contains("5000"));
    }

    #[test]
    fn format_multiple_rules() {
        let rules = vec![
            RuleInfo {
                bind_addr: "*".to_string(),
                bind_port: 8080,
                target_addr: "10.0.0.2".to_string(),
                target_port: 80,
                protocol: "tcp".to_string(),
                packets: 0,
                bytes: 0,
            },
            RuleInfo {
                bind_addr: "192.168.1.1".to_string(),
                bind_port: 53,
                target_addr: "10.0.0.3".to_string(),
                target_port: 53,
                protocol: "udp".to_string(),
                packets: 42,
                bytes: 1234,
            },
        ];
        let table = format_rules_table(&rules);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 3); // header + 2 rules
        assert!(lines[0].contains("BIND ADDR"));
        assert!(lines[1].contains("8080"));
        assert!(lines[2].contains("192.168.1.1"));
        assert!(lines[2].contains("UDP"));
    }

    #[test]
    fn format_protocol_uppercased() {
        let rules = vec![RuleInfo {
            bind_addr: "*".to_string(),
            bind_port: 53,
            target_addr: "10.0.0.3".to_string(),
            target_port: 53,
            protocol: "udp".to_string(),
            packets: 0,
            bytes: 0,
        }];
        let table = format_rules_table(&rules);
        assert!(table.contains("UDP"));
        assert!(!table.contains(" udp "));
    }

    // ── Command parsing ────────────────────────────────

    #[test]
    fn parse_show_variants() {
        assert_eq!(parse_command("show"), Some(CtlCommand::Show));
        assert_eq!(parse_command("list"), Some(CtlCommand::Show));
        assert_eq!(parse_command("ls"), Some(CtlCommand::Show));
        assert_eq!(parse_command("  show  "), Some(CtlCommand::Show));
    }

    #[test]
    fn parse_add_rule() {
        assert_eq!(
            parse_command("add 8080:10.0.0.2:80/tcp"),
            Some(CtlCommand::Add("8080:10.0.0.2:80/tcp".to_string()))
        );
    }

    #[test]
    fn parse_add_extra_whitespace() {
        assert_eq!(
            parse_command("  add   8080:10.0.0.2:80/tcp  "),
            Some(CtlCommand::Add("8080:10.0.0.2:80/tcp".to_string()))
        );
    }

    #[test]
    fn parse_add_missing_arg() {
        assert_eq!(parse_command("add"), None);
        assert_eq!(parse_command("add   "), None);
    }

    #[test]
    fn parse_delete_variants() {
        let expected = Some(CtlCommand::Delete("8080:10.0.0.2:80/tcp".to_string()));
        assert_eq!(parse_command("del 8080:10.0.0.2:80/tcp"), expected);
        assert_eq!(parse_command("delete 8080:10.0.0.2:80/tcp"), expected);
        assert_eq!(parse_command("rm 8080:10.0.0.2:80/tcp"), expected);
    }

    #[test]
    fn parse_delete_missing_arg() {
        assert_eq!(parse_command("del"), None);
        assert_eq!(parse_command("delete"), None);
        assert_eq!(parse_command("rm"), None);
    }

    #[test]
    fn parse_help_variants() {
        assert_eq!(parse_command("help"), Some(CtlCommand::Help));
        assert_eq!(parse_command("?"), Some(CtlCommand::Help));
    }

    #[test]
    fn parse_quit_variants() {
        assert_eq!(parse_command("quit"), Some(CtlCommand::Quit));
        assert_eq!(parse_command("exit"), Some(CtlCommand::Quit));
    }

    #[test]
    fn parse_empty_and_whitespace() {
        assert_eq!(parse_command(""), None);
        assert_eq!(parse_command("   "), None);
        assert_eq!(parse_command("\n"), None);
    }

    #[test]
    fn parse_unknown_command() {
        assert_eq!(parse_command("foobar"), None);
        assert_eq!(parse_command("remove 8080:10.0.0.2:80/tcp"), None);
    }
}
