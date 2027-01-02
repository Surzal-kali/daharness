//! Configuration knobs mirroring `utils/packetcraft.py`'s env block
//! (lines 60-105): `PCAP_DIR`, `PCAP_MAX_PACKETS_PER_FILE` (100_000),
//! `PCAP_MAX_FILE_MB` (512), `PACKET_CRAFT` (interface, default `eth0`).
//!
//! Same contract as scratch's `PcapConfig`: malformed env values warn to
//! stderr and fall back to the default; explicit-path constructors make tests
//! immune to the host environment. NOTE (env hazard, carried from scratch):
//! the deb lane hijacks `WORKSPACE_ROOT` to the system profile — tests MUST
//! use `PcapConfig::with_dir(tempdir)`.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct PcapConfig {
    pub dir: PathBuf,
    /// `PCAP_MAX_PACKETS_PER_FILE` — refuses to save past this.
    pub max_packets_per_file: usize,
    /// `PCAP_MAX_FILE_MB` — load_pcap size guard.
    pub max_file_mb: usize,
    /// `PACKET_CRAFT` — default interface for sniff_to_pcap.
    ///
    /// File-only lanes never touch this; there is deliberately no warning
    /// when it is unset (a plain analysis load must not print to stderr).
    pub default_interface: String,
}

fn parse_env_usize(name: &str, raw: Option<&str>, default: usize) -> usize {
    match raw {
        Some(raw) => match raw.trim().parse::<usize>() {
            Ok(v) => v,
            Err(_) => {
                eprintln!("warning: malformed env {name}={raw:?}: using default {default}");
                default
            }
        },
        None => default,
    }
}

impl PcapConfig {
    pub fn from_env() -> Self {
        Self::new()
    }

    fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Self {
        let dir = match get("PCAP_DIR").map(|v| v.trim().to_string()) {
            Some(v) if !v.is_empty() => PathBuf::from(v),
            _ => match get("WORKSPACE_ROOT").map(|v| v.trim().to_string()) {
                Some(root) if !root.is_empty() => Path::new(&root).join("pcaps"),
                _ => PathBuf::from("pcaps"),
            },
        };
        let default_interface = get("PACKET_CRAFT")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "eth0".to_string());
        Self {
            dir,
            max_packets_per_file: parse_env_usize(
                "PCAP_MAX_PACKETS_PER_FILE",
                get("PCAP_MAX_PACKETS_PER_FILE").as_deref(),
                100_000,
            ),
            max_file_mb: parse_env_usize(
                "PCAP_MAX_FILE_MB",
                get("PCAP_MAX_FILE_MB").as_deref(),
                512,
            ),
            default_interface,
        }
    }

    pub fn new() -> Self {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Tests: pin every knob, ignore the environment entirely.
    pub fn with_dir<P: Into<PathBuf>>(dir: P) -> Self {
        Self {
            dir: dir.into(),
            max_packets_per_file: 100_000,
            max_file_mb: 512,
            default_interface: "eth0".to_string(),
        }
    }
}

impl Default for PcapConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_dir_defaults_to_plain_eth0() {
        let cfg = PcapConfig::with_dir("/tmp/does-not-matter");
        assert_eq!(cfg.default_interface, "eth0");
    }

    #[test]
    fn from_lookup_trims_and_defaults() {
        let cfg = PcapConfig::from_lookup(|k| match k {
            "PCAP_DIR" => Some("  /var/pcaps  ".to_string()),
            "PACKET_CRAFT" => Some("  wlan0\n".to_string()),
            "PCAP_MAX_PACKETS_PER_FILE" => Some(" 42 ".to_string()),
            "PCAP_MAX_FILE_MB" => Some("not-a-number".to_string()),
            _ => None,
        });
        assert_eq!(cfg.dir, PathBuf::from("/var/pcaps"));
        assert_eq!(cfg.default_interface, "wlan0");
        assert_eq!(cfg.max_packets_per_file, 42);
        assert_eq!(cfg.max_file_mb, 512);

        let ws = PcapConfig::from_lookup(|k| match k {
            "PCAP_DIR" => Some("   ".to_string()),
            "WORKSPACE_ROOT" => Some(" /ws ".to_string()),
            "PACKET_CRAFT" => Some("   ".to_string()),
            _ => None,
        });
        assert_eq!(ws.dir, PathBuf::from("/ws/pcaps"));
        assert_eq!(ws.default_interface, "eth0");
        assert_eq!(ws.max_packets_per_file, 100_000);
        assert_eq!(ws.max_file_mb, 512);
    }

    #[test]
    fn env_usize_parses_and_falls_back() {
        assert_eq!(parse_env_usize("X", Some("128"), 10), 128);
        assert_eq!(parse_env_usize("X", Some("  7 "), 10), 7);
        assert_eq!(parse_env_usize("X", Some("-1"), 10), 10);
        assert_eq!(parse_env_usize("X", Some(""), 10), 10);
        assert_eq!(parse_env_usize("X", None, 10), 10);
    }
}
