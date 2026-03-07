//! # Torque — eBPF-Based High-Performance Port Forwarder
//!
//! ## Subcommands
//!
//! - `torque run`  — Start the daemon (load eBPF, attach XDP/TC, serve mgmt socket)
//! - `torque show` — List active forwarding rules on a running instance
//! - `torque add`  — Add a forwarding rule to a running instance
//! - `torque del`  — Delete a forwarding rule from a running instance
//! - `torque ctl`  — Interactive management shell

mod config;
mod loader;
mod mgmt;
mod stats;

rust_i18n::i18n!("locales");

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use log::info;
use tokio::signal;
use tokio::time::{self, Duration};

/// eBPF-based high-performance port forwarder.
#[derive(Parser)]
#[command(name = "torque", about = "eBPF-based high-performance port forwarder")]
struct Cli {
    /// Language for user-facing messages (en, zh-CN, ja).
    /// Falls back to LANG environment variable.
    #[arg(long, global = true)]
    lang: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the torque daemon
    Run(RunArgs),

    /// List active forwarding rules
    Show(SockArgs),

    /// Add a forwarding rule to a running instance
    Add {
        /// Rule: "bind_port:target_addr:target_port/protocol"
        rule: String,
        #[command(flatten)]
        sock: SockArgs,
    },

    /// Delete a forwarding rule from a running instance
    Del {
        /// Rule: "bind_port:target_addr:target_port/protocol"
        rule: String,
        #[command(flatten)]
        sock: SockArgs,
    },

    /// Interactive management shell
    Ctl(SockArgs),
}

#[derive(Args, Debug)]
struct RunArgs {
    /// Network interface to attach to (e.g., "eth0").
    #[arg(short, long)]
    iface: String,

    /// Path to TOML config file containing forwarding rules.
    #[arg(short, long)]
    config: Option<String>,

    /// Forwarding rule: "bind_port:target_addr:target_port/proto".
    /// Can be specified multiple times.
    #[arg(short, long)]
    rule: Vec<String>,

    /// Print per-rule statistics every N seconds (0 to disable).
    #[arg(long, default_value = "0")]
    stats_interval: u64,

    /// Force SKB (generic) mode for XDP attachment.
    #[arg(long)]
    skb_mode: bool,

    /// Use legacy XDP_TX mode (for veth testing).
    #[arg(long)]
    xdp_mode: bool,

    /// Second interface for TC BPF redirect mode.
    #[arg(long)]
    redirect_iface: Option<String>,

    /// Path to the management Unix socket.
    #[arg(long, default_value = mgmt::DEFAULT_SOCK)]
    sock: String,
}

#[derive(Args, Debug, Clone)]
struct SockArgs {
    /// Path to the management Unix socket.
    #[arg(long, default_value = mgmt::DEFAULT_SOCK)]
    sock: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();
    let cli = Cli::parse();

    // Resolve locale: --lang flag > saved preference > LANG env > prompt on first run
    let locale = resolve_locale(cli.lang)?;
    rust_i18n::set_locale(&locale);

    match cli.command {
        Commands::Run(args) => cmd_run(args).await,
        Commands::Show(args) => {
            let resp = mgmt::send_request(&args.sock, &mgmt::Request::List).await?;
            mgmt::print_response(&resp);
            Ok(())
        }
        Commands::Add { rule, sock } => {
            let resp =
                mgmt::send_request(&sock.sock, &mgmt::Request::Add { rule }).await?;
            mgmt::print_response(&resp);
            Ok(())
        }
        Commands::Del { rule, sock } => {
            let resp =
                mgmt::send_request(&sock.sock, &mgmt::Request::Delete { rule }).await?;
            mgmt::print_response(&resp);
            Ok(())
        }
        Commands::Ctl(args) => mgmt::run_interactive(&args.sock).await,
    }
}

fn lang_config_path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("/etc"))
        .join("torque")
        .join("lang")
}

fn resolve_locale(cli_lang: Option<String>) -> Result<String> {
    // 1. --lang flag takes highest priority
    if let Some(lang) = cli_lang {
        return Ok(lang);
    }

    // 2. Saved preference
    let path = lang_config_path();
    if let Ok(saved) = std::fs::read_to_string(&path) {
        let saved = saved.trim().to_string();
        if !saved.is_empty() {
            return Ok(saved);
        }
    }

    // 3. Non-interactive (piped stdin / daemon) — fall back to LANG env or "en"
    if !atty::is(atty::Stream::Stdin) {
        return Ok(locale_from_env());
    }

    // 4. First run — ask the user
    let lang = prompt_language()?;

    // Save the choice
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).ok();
    }
    std::fs::write(&path, &lang).ok();

    Ok(lang)
}

fn locale_from_env() -> String {
    std::env::var("LANG")
        .unwrap_or_default()
        .split('.')
        .next()
        .unwrap_or("en")
        .to_string()
}

fn prompt_language() -> Result<String> {
    println!("Select language / 选择语言 / 言語を選択：");
    println!("  1) English");
    println!("  2) 中文");
    println!("  3) 日本語");
    print!("[1/2/3]: ");
    io::stdout().flush()?;

    let mut input = String::new();
    io::stdin().read_line(&mut input)?;

    let lang = match input.trim() {
        "2" => "zh-CN",
        "3" => "ja",
        _ => "en",
    };

    Ok(lang.to_string())
}

async fn cmd_run(args: RunArgs) -> Result<()> {
    // Raise RLIMIT_MEMLOCK for BPF map allocation (kernels < 5.11).
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    unsafe {
        libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim);
    }

    // Collect rules from config file and CLI
    let mut rules = Vec::new();

    if let Some(config_path) = &args.config {
        let cfg = config::load_config(config_path)?;
        for rc in &cfg.rules {
            rules.push(rc.parse()?);
        }
    }

    for rule_str in &args.rule {
        let rc = config::parse_cli_rule(rule_str)?;
        rules.push(rc.parse()?);
    }

    if rules.is_empty() {
        anyhow::bail!("no forwarding rules specified. Use --config or --rule");
    }

    info!("Loading eBPF program...");
    let mut ebpf = loader::load_ebpf()?;

    info!("Populating forwarding rules...");
    loader::populate_rules(&mut ebpf, &rules)?;

    if let Some(ref redirect_iface) = args.redirect_iface {
        info!(
            "Attaching TC classifier to {} and {} (redirect mode)...",
            args.iface, redirect_iface
        );
        loader::attach_tc(&mut ebpf, &args.iface)?;
        loader::attach_tc_second(&mut ebpf, redirect_iface)?;
        loader::populate_peer_map(&mut ebpf, &args.iface, redirect_iface)?;
        info!(
            "Redirect mode (TC BPF): {} <-> {}",
            args.iface, redirect_iface
        );
    } else if args.xdp_mode {
        info!("Attaching XDP to {} (legacy mode)...", args.iface);
        loader::attach_xdp(&mut ebpf, &args.iface, args.skb_mode)?;
    } else {
        info!("Attaching TC to {} (single-interface mode)...", args.iface);
        loader::attach_tc_single(&mut ebpf, &args.iface)?;
    }

    // Wrap in Arc<Mutex> for sharing between main loop and mgmt server
    let ebpf = Arc::new(Mutex::new(ebpf));

    // Start management socket server
    let sock_path = args.sock.clone();
    let mgmt_ebpf = ebpf.clone();
    tokio::spawn(async move {
        if let Err(e) = mgmt::serve(&sock_path, mgmt_ebpf).await {
            log::error!("management server error: {:#}", e);
        }
    });

    info!("Torque is running. Press Ctrl+C to stop.");

    // Main event loop
    if args.stats_interval > 0 {
        let mut interval = time::interval(Duration::from_secs(args.stats_interval));
        loop {
            tokio::select! {
                _ = signal::ctrl_c() => {
                    info!("Shutting down...");
                    break;
                }
                _ = interval.tick() => {
                    let ebpf = ebpf.lock().unwrap();
                    if let Err(e) = stats::print_stats(&ebpf) {
                        log::warn!("stats error: {}", e);
                    }
                }
            }
        }
    } else {
        signal::ctrl_c()
            .await
            .context("failed to listen for Ctrl+C")?;
        info!("Shutting down...");
    }

    // Clean up socket
    let _ = std::fs::remove_file(&args.sock);

    Ok(())
}
