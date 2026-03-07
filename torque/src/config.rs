//! Configuration parsing for Torque forwarding rules.
//!
//! Supports two input formats:
//! - **TOML config file** with `[[rules]]` entries (via `--config`)
//! - **CLI rule strings** in compact format (via `--rule`)
//!
//! # TOML Format
//!
//! ```toml
//! [[rules]]
//! bind_port = 8080
//! target_addr = "10.0.0.2"
//! target_port = 80
//! protocol = "tcp"          # "tcp", "udp", or "both"
//! # bind_addr = "0.0.0.0"  # optional, defaults to wildcard
//! ```
//!
//! # CLI Format
//!
//! ```text
//! bind_port:target_addr:target_port/protocol
//! bind_addr:bind_port:target_addr:target_port/protocol
//! ```
//!
//! Examples:
//! - `8080:10.0.0.2:80/tcp`
//! - `192.168.1.1:8080:10.0.0.2:80/udp`
//! - `53:10.0.0.3:53/both`

use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use std::net::Ipv4Addr;
use torque_common::ForwardKey;

/// Top-level TOML configuration.
#[derive(Debug, Deserialize)]
pub struct Config {
    /// List of forwarding rules.
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
}

/// A single forwarding rule as read from TOML or CLI.
#[derive(Debug, Deserialize)]
pub struct RuleConfig {
    /// Bind address to match (optional, defaults to wildcard `0.0.0.0`).
    pub bind_addr: Option<String>,
    /// Destination port to match on incoming packets.
    pub bind_port: u16,
    /// Target address to forward packets to.
    pub target_addr: String,
    /// Target port to forward packets to.
    pub target_port: u16,
    /// Protocol: "tcp", "udp", or "both". Defaults to "tcp".
    #[serde(default = "default_protocol")]
    pub protocol: String,
}

fn default_protocol() -> String {
    "tcp".to_string()
}

/// A fully validated and parsed forwarding rule ready for BPF map insertion.
pub struct ParsedRule {
    /// Bind address in network byte order (0 = wildcard).
    pub bind_addr: u32,
    /// Bind port in host byte order.
    pub bind_port: u16,
    /// Target address in network byte order.
    pub target_addr: u32,
    /// Target port in host byte order.
    pub target_port: u16,
    /// Protocol numbers to install rules for (6=TCP, 17=UDP).
    pub protocols: Vec<u8>,
}

impl RuleConfig {
    /// Validate and convert this rule config into a [`ParsedRule`].
    pub fn parse(&self) -> Result<ParsedRule> {
        let bind_addr = match &self.bind_addr {
            Some(addr) => addr
                .parse::<Ipv4Addr>()
                .context("invalid bind_addr")?
                .into(),
            None => 0u32, // wildcard
        };
        let bind_addr = u32::from(Ipv4Addr::from(bind_addr)).to_be();

        let target_addr: Ipv4Addr = self.target_addr.parse().context("invalid target_addr")?;
        let target_addr = u32::from(target_addr).to_be();

        let protocols = match self.protocol.as_str() {
            "tcp" => vec![6u8],
            "udp" => vec![17u8],
            "both" => vec![6u8, 17u8],
            other => return Err(anyhow!("unknown protocol: {}", other)),
        };

        Ok(ParsedRule {
            bind_addr,
            bind_port: self.bind_port,
            target_addr,
            target_port: self.target_port,
            protocols,
        })
    }
}

/// Parse a CLI rule string into a [`RuleConfig`].
///
/// Accepted formats:
/// - `bind_port:target_addr:target_port[/protocol]`
/// - `bind_addr:bind_port:target_addr:target_port[/protocol]`
///
/// Protocol defaults to "tcp" if omitted.
pub fn parse_cli_rule(s: &str) -> Result<RuleConfig> {
    let (addr_port_part, protocol) = if let Some(idx) = s.rfind('/') {
        (&s[..idx], &s[idx + 1..])
    } else {
        (s, "tcp")
    };

    let parts: Vec<&str> = addr_port_part.split(':').collect();
    match parts.len() {
        3 => {
            let bind_port: u16 = parts[0].parse().context("invalid bind_port")?;
            let target_addr = parts[1].to_string();
            let target_port: u16 = parts[2].parse().context("invalid target_port")?;
            Ok(RuleConfig {
                bind_addr: None,
                bind_port,
                target_addr,
                target_port,
                protocol: protocol.to_string(),
            })
        }
        4 => {
            let bind_addr = Some(parts[0].to_string());
            let bind_port: u16 = parts[1].parse().context("invalid bind_port")?;
            let target_addr = parts[2].to_string();
            let target_port: u16 = parts[3].parse().context("invalid target_port")?;
            Ok(RuleConfig {
                bind_addr,
                bind_port,
                target_addr,
                target_port,
                protocol: protocol.to_string(),
            })
        }
        _ => Err(anyhow!(
            "invalid rule format, expected bind_port:target_addr:target_port/proto \
             or bind_addr:bind_port:target_addr:target_port/proto"
        )),
    }
}

/// Load and parse a TOML config file.
pub fn load_config(path: &str) -> Result<Config> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read config file: {}", path))?;
    toml::from_str(&content).context("failed to parse config file")
}

/// Build a [`ForwardKey`] from a parsed rule for a specific protocol.
pub fn make_forward_key(rule: &ParsedRule, protocol: u8) -> ForwardKey {
    ForwardKey {
        bind_addr: rule.bind_addr,
        bind_port: rule.bind_port,
        protocol,
        _pad: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    // ── parse_cli_rule ──────────────────────────────────────────────

    #[test]
    fn parse_cli_rule_three_parts_tcp() {
        let r = parse_cli_rule("8080:10.0.0.2:80/tcp").unwrap();
        assert!(r.bind_addr.is_none());
        assert_eq!(r.bind_port, 8080);
        assert_eq!(r.target_addr, "10.0.0.2");
        assert_eq!(r.target_port, 80);
        assert_eq!(r.protocol, "tcp");
    }

    #[test]
    fn parse_cli_rule_four_parts_udp() {
        let r = parse_cli_rule("192.168.1.1:53:10.0.0.3:53/udp").unwrap();
        assert_eq!(r.bind_addr.as_deref(), Some("192.168.1.1"));
        assert_eq!(r.bind_port, 53);
        assert_eq!(r.target_addr, "10.0.0.3");
        assert_eq!(r.target_port, 53);
        assert_eq!(r.protocol, "udp");
    }

    #[test]
    fn parse_cli_rule_default_protocol() {
        let r = parse_cli_rule("443:10.0.0.5:8443").unwrap();
        assert_eq!(r.protocol, "tcp");
    }

    #[test]
    fn parse_cli_rule_both_protocol() {
        let r = parse_cli_rule("53:10.0.0.3:53/both").unwrap();
        assert_eq!(r.protocol, "both");
    }

    #[test]
    fn parse_cli_rule_err_too_few_parts() {
        assert!(parse_cli_rule("8080:10.0.0.2").is_err());
    }

    #[test]
    fn parse_cli_rule_err_too_many_parts() {
        assert!(parse_cli_rule("1:2:3:4:5/tcp").is_err());
    }

    #[test]
    fn parse_cli_rule_err_non_numeric_port() {
        assert!(parse_cli_rule("abc:10.0.0.2:80/tcp").is_err());
    }

    // ── RuleConfig::parse ───────────────────────────────────────────

    #[test]
    fn rule_parse_wildcard_bind_addr() {
        let r = RuleConfig {
            bind_addr: None,
            bind_port: 80,
            target_addr: "10.0.0.1".into(),
            target_port: 8080,
            protocol: "tcp".into(),
        };
        let p = r.parse().unwrap();
        assert_eq!(p.bind_addr, 0);
    }

    #[test]
    fn rule_parse_specific_bind_addr() {
        let r = RuleConfig {
            bind_addr: Some("192.168.1.1".into()),
            bind_port: 80,
            target_addr: "10.0.0.1".into(),
            target_port: 8080,
            protocol: "tcp".into(),
        };
        let p = r.parse().unwrap();
        let expected = u32::from(Ipv4Addr::new(192, 168, 1, 1)).to_be();
        assert_eq!(p.bind_addr, expected);
    }

    #[test]
    fn rule_parse_target_addr_network_order() {
        let r = RuleConfig {
            bind_addr: None,
            bind_port: 80,
            target_addr: "10.0.0.2".into(),
            target_port: 8080,
            protocol: "tcp".into(),
        };
        let p = r.parse().unwrap();
        let expected = u32::from(Ipv4Addr::new(10, 0, 0, 2)).to_be();
        assert_eq!(p.target_addr, expected);
    }

    #[test]
    fn rule_parse_protocol_tcp() {
        let r = RuleConfig {
            bind_addr: None,
            bind_port: 80,
            target_addr: "10.0.0.1".into(),
            target_port: 80,
            protocol: "tcp".into(),
        };
        assert_eq!(r.parse().unwrap().protocols, vec![6u8]);
    }

    #[test]
    fn rule_parse_protocol_udp() {
        let r = RuleConfig {
            bind_addr: None,
            bind_port: 53,
            target_addr: "10.0.0.1".into(),
            target_port: 53,
            protocol: "udp".into(),
        };
        assert_eq!(r.parse().unwrap().protocols, vec![17u8]);
    }

    #[test]
    fn rule_parse_protocol_both() {
        let r = RuleConfig {
            bind_addr: None,
            bind_port: 53,
            target_addr: "10.0.0.1".into(),
            target_port: 53,
            protocol: "both".into(),
        };
        assert_eq!(r.parse().unwrap().protocols, vec![6u8, 17u8]);
    }

    #[test]
    fn rule_parse_err_invalid_bind_addr() {
        let r = RuleConfig {
            bind_addr: Some("not-an-ip".into()),
            bind_port: 80,
            target_addr: "10.0.0.1".into(),
            target_port: 80,
            protocol: "tcp".into(),
        };
        assert!(r.parse().is_err());
    }

    #[test]
    fn rule_parse_err_invalid_target_addr() {
        let r = RuleConfig {
            bind_addr: None,
            bind_port: 80,
            target_addr: "not-an-ip".into(),
            target_port: 80,
            protocol: "tcp".into(),
        };
        assert!(r.parse().is_err());
    }

    #[test]
    fn rule_parse_err_unknown_protocol() {
        let r = RuleConfig {
            bind_addr: None,
            bind_port: 80,
            target_addr: "10.0.0.1".into(),
            target_port: 80,
            protocol: "sctp".into(),
        };
        assert!(r.parse().is_err());
    }

    // ── make_forward_key ────────────────────────────────────────────

    #[test]
    fn make_forward_key_specific_addr() {
        let parsed = ParsedRule {
            bind_addr: u32::from(Ipv4Addr::new(192, 168, 1, 1)).to_be(),
            bind_port: 80,
            target_addr: 0,
            target_port: 0,
            protocols: vec![6],
        };
        let key = make_forward_key(&parsed, 6);
        assert_eq!(key.bind_addr, parsed.bind_addr);
        assert_eq!(key.bind_port, 80);
        assert_eq!(key.protocol, 6);
        assert_eq!(key._pad, 0);
    }

    #[test]
    fn make_forward_key_wildcard() {
        let parsed = ParsedRule {
            bind_addr: 0,
            bind_port: 53,
            target_addr: 0,
            target_port: 0,
            protocols: vec![17],
        };
        let key = make_forward_key(&parsed, 17);
        assert_eq!(key.bind_addr, 0);
    }

    // ── load_config ─────────────────────────────────────────────────

    fn write_temp_config(name: &str, content: &str) -> String {
        let path = std::env::temp_dir().join(format!("torque_test_{}", name));
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(content.as_bytes()).unwrap();
        path.to_str().unwrap().to_string()
    }

    #[test]
    fn load_config_valid_two_rules() {
        let toml = r#"
[[rules]]
bind_port = 8080
target_addr = "10.0.0.2"
target_port = 80
protocol = "tcp"

[[rules]]
bind_port = 53
target_addr = "10.0.0.3"
target_port = 53
protocol = "udp"
"#;
        let path = write_temp_config("two_rules", toml);
        let cfg = load_config(&path).unwrap();
        assert_eq!(cfg.rules.len(), 2);
        assert_eq!(cfg.rules[0].bind_port, 8080);
        assert_eq!(cfg.rules[1].protocol, "udp");
    }

    #[test]
    fn load_config_default_protocol() {
        let toml = r#"
[[rules]]
bind_port = 443
target_addr = "10.0.0.5"
target_port = 8443
"#;
        let path = write_temp_config("default_proto", toml);
        let cfg = load_config(&path).unwrap();
        assert_eq!(cfg.rules[0].protocol, "tcp");
    }

    #[test]
    fn load_config_empty() {
        let path = write_temp_config("empty", "");
        let cfg = load_config(&path).unwrap();
        assert!(cfg.rules.is_empty());
    }

    #[test]
    fn load_config_optional_bind_addr() {
        let toml = r#"
[[rules]]
bind_addr = "192.168.1.1"
bind_port = 80
target_addr = "10.0.0.1"
target_port = 8080
protocol = "tcp"
"#;
        let path = write_temp_config("bind_addr", toml);
        let cfg = load_config(&path).unwrap();
        assert_eq!(cfg.rules[0].bind_addr.as_deref(), Some("192.168.1.1"));
    }

    #[test]
    fn load_config_err_missing_file() {
        assert!(load_config("/tmp/torque_test_nonexistent_file.toml").is_err());
    }

    #[test]
    fn load_config_err_malformed_toml() {
        let path = write_temp_config("malformed", "[[rules]\nbind_port = not_a_number\n");
        assert!(load_config(&path).is_err());
    }

    // ── end-to-end pipeline ─────────────────────────────────────────

    #[test]
    fn end_to_end_cli_to_forward_key() {
        let rule_cfg = parse_cli_rule("8080:10.0.0.2:80/tcp").unwrap();
        let parsed = rule_cfg.parse().unwrap();
        let key = make_forward_key(&parsed, 6);

        assert_eq!(key.bind_addr, 0); // wildcard (no bind_addr in CLI)
        assert_eq!(key.bind_port, 8080);
        assert_eq!(key.protocol, 6);

        let expected_target = u32::from(Ipv4Addr::new(10, 0, 0, 2)).to_be();
        assert_eq!(parsed.target_addr, expected_target);
        assert_eq!(parsed.target_port, 80);
    }
}
