use crate::hydra::{Mode as HydraMode, Settings as HydraSettings, DEFAULT_DATAGRAM_SIZE};
use awgtun::amnezia::{Amnezia3Config, U32Range};
use awgtun::serialization::KeyBytes;
use sha3::{Digest, Sha3_256};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IpPrefix {
    network: IpAddr,
    prefix: u8,
}

impl IpPrefix {
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        let (address, prefix) = value
            .split_once('/')
            .ok_or_else(|| "AllowedIP must include a CIDR prefix".to_owned())?;
        let network = IpAddr::from_str(address)
            .map_err(|_| "AllowedIP contains an invalid IP address".to_owned())?;
        let prefix = prefix
            .parse::<u8>()
            .map_err(|_| "AllowedIP contains an invalid prefix".to_owned())?;
        let max_prefix = match network {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return Err("AllowedIP prefix is outside its address family".to_owned());
        }

        Ok(Self { network, prefix })
    }

    pub(crate) fn prefix_len(self) -> u8 {
        self.prefix
    }

    pub(crate) fn contains(self, address: IpAddr) -> bool {
        match (self.network, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix)
                };
                (u32::from(network) & mask) == (u32::from(address) & mask)
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix)
                };
                (u128::from(network) & mask) == (u128::from(address) & mask)
            }
            _ => false,
        }
    }
}

pub(crate) struct PeerConfig {
    pub(crate) public_key: [u8; 32],
    pub(crate) preshared_key: Option<Zeroizing<[u8; 32]>>,
    pub(crate) endpoint: Option<SocketAddr>,
    pub(crate) allowed_ips: Vec<IpPrefix>,
    pub(crate) keepalive: Option<u16>,
    pub(crate) keepalive_range: Option<U32Range>,
}

/// HYDRA settings as the configuration asked for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HydraConfig {
    pub(crate) settings: HydraSettings,
    pub(crate) mode: HydraMode,
}

pub(crate) struct ParsedConfig {
    pub(crate) private_key: [u8; 32],
    pub(crate) listen_port: u16,
    pub(crate) amnezia: Amnezia3Config,
    pub(crate) peers: Vec<PeerConfig>,
    /// HYDRA settings for the multiplexer. `Some` in auto mode even when the
    /// configuration never mentions HYDRA — a peer starts on the plain data
    /// path and is only promoted once it answers in HYDRA — and `None` only for
    /// the explicit `hydra=off`, which keeps the engine on exactly the old path.
    pub(crate) hydra: Option<HydraConfig>,
    /// SHA3-256 of the exact userspace config string this struct was parsed
    /// from. Used as a configuration fingerprint for the active session;
    /// because the input contains key material, only the digest ever leaves
    /// the engine (via session metadata), never the config itself.
    pub(crate) config_sha3_256: [u8; 32],
}

/// Compute the SHA3-256 digest (FIPS 202) of `data` with the RustCrypto
/// `sha3` crate.
pub(crate) fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut output = [0u8; 32];
    output.copy_from_slice(&digest);
    output
}

fn parse_key(value: &str) -> Result<[u8; 32], String> {
    value
        .parse::<KeyBytes>()
        .map(|key| key.0)
        .map_err(|_| "invalid WireGuard key".to_owned())
}

fn is_amnezia_key(key: &str) -> bool {
    matches!(
        key,
        "jc"
            | "jmin"
            | "jmax"
            | "s1"
            | "s2"
            | "s3"
            | "s4"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "i1"
            | "i2"
            | "i3"
            | "i4"
            | "i5"
            | "header_protection_key"
            | "content_padding_addition"
            | "rekey_after_time"
            | "rekey_timeout"
            | "reject_after_time"
            | "keepalive_timeout"
            | "max_handshake_attempts"
            | "random_trailers"
            | "disable_cookies"
            | "mtu"
    )
}

/// Parse the UAPI-format string produced by the Android configuration model.
/// AmneziaWG framing is parsed by awgtun itself; this module only separates
/// interface and peer records and builds the AllowedIPs routing table.
pub(crate) fn parse_userspace_config(input: &str) -> Result<ParsedConfig, String> {
    let mut private_key: Option<Zeroizing<[u8; 32]>> = None;
    let mut listen_port = 0;
    let mut interface_amnezia = Zeroizing::new(String::new());
    let mut peers = Vec::new();
    let mut seen_public_keys = HashSet::new();
    let mut current_peer: Option<PeerConfig> = None;
    // HYDRA defaults to auto: a configuration that never mentions it still
    // gets the multiplexer, but only for peers that prove they speak it.
    let mut hydra_mode: Option<HydraChoice> = None;
    let mut hydra_max_streams: Option<u64> = None;
    let mut hydra_max_data: Option<u64> = None;
    let mut hydra_max_stream_data: Option<u64> = None;
    let mut hydra_datagram_size: Option<usize> = None;

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| "invalid userspace configuration line".to_owned())?;
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();

        if key == "public_key" {
            if let Some(peer) = current_peer.take() {
                peers.push(peer);
            }
            let public_key = parse_key(value)?;
            if !seen_public_keys.insert(public_key) {
                return Err("duplicate peer public key".to_owned());
            }
            current_peer = Some(PeerConfig {
                public_key,
                preshared_key: None,
                endpoint: None,
                allowed_ips: Vec::new(),
                keepalive: None,
                keepalive_range: None,
            });
            continue;
        }

        if let Some(peer) = current_peer.as_mut() {
            match key.as_str() {
                "preshared_key" => {
                    peer.preshared_key = Some(Zeroizing::new(parse_key(value)?));
                }
                "endpoint" => {
                    peer.endpoint = Some(
                        SocketAddr::from_str(value)
                            .map_err(|_| "peer endpoint is not a resolved socket address".to_owned())?,
                    );
                }
                "allowed_ip" => peer.allowed_ips.push(IpPrefix::parse(value)?),
                "replace_allowed_ips" => {
                    let replace = value
                        .parse::<bool>()
                        .map_err(|_| "invalid replace_allowed_ips flag".to_owned())?;
                    if replace {
                        peer.allowed_ips.clear();
                    }
                }
                "persistent_keepalive_interval" => {
                    if let Ok(interval) = value.parse::<u16>() {
                        peer.keepalive = (interval != 0).then_some(interval);
                        peer.keepalive_range = None;
                    } else {
                        peer.keepalive_range = Some(
                            U32Range::parse(value)
                                .map_err(|_| "invalid persistent keepalive interval".to_owned())?,
                        );
                        peer.keepalive = None;
                    }
                }
                "protocol_version" if value == "1" => {}
                _ => return Err("unsupported peer userspace setting".to_owned()),
            }
            continue;
        }

        match key.as_str() {
            "private_key" => private_key = Some(Zeroizing::new(parse_key(value)?)),
            "listen_port" => {
                listen_port = value
                    .parse::<u16>()
                    .map_err(|_| "invalid UDP listen port".to_owned())?;
            }
            "fwmark" => {
                value
                    .parse::<u32>()
                    .map_err(|_| "invalid firewall mark".to_owned())?;
            }
            "replace_peers" => {
                value
                    .parse::<bool>()
                    .map_err(|_| "invalid replace_peers flag".to_owned())?;
            }
            // HYDRA interface keys. They are consumed here and never forwarded
            // to `Amnezia3Config::parse`, and all of them are optional: a
            // configuration written before HYDRA existed gets the default auto
            // mode, which keeps a stock peer on the old data path.
            "hydra" => {
                hydra_mode = Some(parse_hydra_choice(value)?);
            }
            "hydra_max_streams" => {
                hydra_max_streams = Some(parse_hydra_number(&key, value, 1, 4096)?);
            }
            "hydra_max_data" => {
                hydra_max_data = Some(parse_hydra_number(&key, value, 1024, 1 << 30)?);
            }
            "hydra_max_stream_data" => {
                hydra_max_stream_data = Some(parse_hydra_number(&key, value, 1024, 1 << 30)?);
            }
            "hydra_datagram_size" => {
                let size = parse_hydra_number(&key, value, 128, u64::from(u16::MAX))?;
                hydra_datagram_size = Some(usize::try_from(size).unwrap_or(usize::from(u16::MAX)));
            }
            _ if is_amnezia_key(&key) => {
                interface_amnezia.push_str(&key);
                interface_amnezia.push('=');
                interface_amnezia.push_str(value);
                interface_amnezia.push('\n');
            }
            _ => return Err("unsupported interface userspace setting".to_owned()),
        }
    }

    if let Some(peer) = current_peer {
        peers.push(peer);
    }

    let private_key = private_key.ok_or_else(|| "missing interface private key".to_owned())?;
    let amnezia = Amnezia3Config::parse(interface_amnezia.as_str())
        .map_err(|_| "invalid AmneziaWG interface settings".to_owned())?;

    let hydra = match hydra_mode.unwrap_or(HydraChoice::Auto) {
        HydraChoice::Off => {
            if hydra_max_streams.is_some()
                || hydra_max_data.is_some()
                || hydra_max_stream_data.is_some()
                || hydra_datagram_size.is_some()
            {
                // Silently ignoring tuning for a disabled feature is how a
                // tunnel ends up "configured" and not multiplexed.
                return Err("HYDRA tuning keys require hydra to be enabled".to_owned());
            }
            None
        }
        choice => {
            // Default the datagram size to one full-MTU packet plus the
            // envelope and frame headers, so a maximum-size inner packet still
            // fits in a single HYDRA datagram instead of falling back to a
            // plain payload.
            let default_size = usize::try_from(amnezia.mtu)
                .unwrap_or(usize::from(u16::MAX))
                .saturating_add(64)
                .max(DEFAULT_DATAGRAM_SIZE);
            Some(HydraConfig {
                settings: HydraSettings::new(
                    hydra_max_streams.unwrap_or(256),
                    hydra_max_data.unwrap_or(8 << 20),
                    hydra_max_stream_data.unwrap_or(1 << 20),
                    hydra_datagram_size.unwrap_or(default_size),
                ),
                mode: match choice {
                    HydraChoice::Always => HydraMode::Always,
                    _ => HydraMode::Auto,
                },
            })
        }
    };

    Ok(ParsedConfig {
        private_key: *private_key,
        listen_port,
        amnezia,
        peers,
        hydra,
        config_sha3_256: sha3_256(input.as_bytes()),
    })
}

/// What the `hydra` key asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HydraChoice {
    Off,
    Auto,
    Always,
}

/// Parse the `hydra` key.
///
/// `auto` is the default and the only value that is safe with an unknown
/// remote; `on` means the remote is known to speak HYDRA, and `off` disables
/// the multiplexer entirely. The boolean spellings stay accepted because that
/// is how the key was introduced.
fn parse_hydra_choice(value: &str) -> Result<HydraChoice, String> {
    match value.to_ascii_lowercase().as_str() {
        "off" | "false" | "no" | "0" | "disabled" => Ok(HydraChoice::Off),
        "auto" | "adaptive" | "default" => Ok(HydraChoice::Auto),
        "on" | "true" | "yes" | "1" | "always" => Ok(HydraChoice::Always),
        _ => Err("invalid hydra flag".to_owned()),
    }
}

/// Parse one numeric HYDRA setting, rejecting values outside `minimum..=maximum`
/// instead of silently clamping them like the runtime limits do.
fn parse_hydra_number(
    key: &str,
    value: &str,
    minimum: u64,
    maximum: u64,
) -> Result<u64, String> {
    let parsed = value
        .parse::<u64>()
        .map_err(|_| format!("invalid {key} value"))?;
    if parsed < minimum || parsed > maximum {
        return Err(format!("{key} is outside {minimum}..={maximum}"));
    }
    Ok(parsed)
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Route {
    pub(crate) peer_index: usize,
    pub(crate) prefix: IpPrefix,
}

pub(crate) fn select_route(routes: &[Route], destination: IpAddr) -> Option<usize> {
    routes
        .iter()
        .filter(|route| route.prefix.contains(destination))
        .max_by_key(|route| route.prefix.prefix_len())
        .map(|route| route.peer_index)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIVATE_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000001";
    const SECOND_PUBLIC_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000002";

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn sha3_256_matches_published_test_vectors() {
        // FIPS 202 vectors, as documented by the RustCrypto `sha3` crate.
        assert_eq!(
            to_hex(&sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            to_hex(&sha3_256(b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
    }

    #[test]
    fn parsed_config_hash_is_sha3_of_the_exact_input_and_changes_with_it() {
        let config = format!(
            "private_key={PRIVATE_KEY}\nmtu=1280\npublic_key={PRIVATE_KEY}\nallowed_ip=0.0.0.0/0\n"
        );
        let parsed = parse_userspace_config(&config).expect("valid UAPI settings");
        assert_eq!(parsed.config_sha3_256, sha3_256(config.as_bytes()));

        let changed = config.replace("mtu=1280", "mtu=1400");
        let reparsed = parse_userspace_config(&changed).expect("valid UAPI settings");
        assert_ne!(reparsed.config_sha3_256, parsed.config_sha3_256);
    }

    #[test]
    fn parses_interface_and_multiple_peer_blocks() {
        let config = format!(
            "private_key={PRIVATE_KEY}\nmtu=1280\njc=2\nh1=5\nh2=6\nh3=7\nh4=8\nreplace_peers=true\n\
             public_key={PRIVATE_KEY}\nallowed_ip=0.0.0.0/0\nendpoint=192.0.2.1:51820\n\
             public_key={SECOND_PUBLIC_KEY}\nallowed_ip=2001:db8::/32\npersistent_keepalive_interval=25\n"
        );

        let parsed = parse_userspace_config(&config).expect("valid UAPI settings");
        assert_eq!(parsed.listen_port, 0);
        assert_eq!(parsed.amnezia.junk.count, 2);
        assert_eq!(parsed.amnezia.mtu, 1280);
        assert_eq!(parsed.peers.len(), 2);
        assert_eq!(parsed.peers[0].endpoint, Some("192.0.2.1:51820".parse().unwrap()));
        assert_eq!(parsed.peers[0].allowed_ips.len(), 1);
        assert_eq!(parsed.peers[1].keepalive, Some(25));
    }

    #[test]
    fn rejects_duplicate_peer_public_keys() {
        let config = format!(
            "private_key={PRIVATE_KEY}\npublic_key={PRIVATE_KEY}\nallowed_ip=10.0.0.0/8\n\
             public_key={PRIVATE_KEY}\nallowed_ip=10.1.0.0/16\n"
        );
        assert!(parse_userspace_config(&config).is_err());
    }

    #[test]
    fn rejects_invalid_replace_allowed_ips_flags() {
        let config = format!(
            "private_key={PRIVATE_KEY}\npublic_key={PRIVATE_KEY}\nreplace_allowed_ips=maybe\n"
        );
        assert!(parse_userspace_config(&config).is_err());
    }

    #[test]
    fn parses_randomized_keepalive_intervals() {
        let config = format!(
            "private_key={PRIVATE_KEY}\npublic_key={PRIVATE_KEY}\n\
             persistent_keepalive_interval=20-30\n"
        );
        let parsed = parse_userspace_config(&config).expect("valid keepalive range");
        assert!(parsed.peers[0].keepalive.is_none());
        assert!(parsed.peers[0].keepalive_range.is_some());
    }

    #[test]
    fn routes_to_the_longest_matching_prefix_and_keeps_families_separate() {
        let routes = [
            Route {
                peer_index: 0,
                prefix: IpPrefix::parse("0.0.0.0/0").unwrap(),
            },
            Route {
                peer_index: 1,
                prefix: IpPrefix::parse("10.0.0.0/8").unwrap(),
            },
            Route {
                peer_index: 2,
                prefix: IpPrefix::parse("10.20.0.0/16").unwrap(),
            },
            Route {
                peer_index: 3,
                prefix: IpPrefix::parse("2001:db8::/32").unwrap(),
            },
        ];

        assert_eq!(select_route(&routes, "10.20.1.2".parse().unwrap()), Some(2));
        assert_eq!(select_route(&routes, "10.30.1.2".parse().unwrap()), Some(1));
        assert_eq!(select_route(&routes, "8.8.8.8".parse().unwrap()), Some(0));
        assert_eq!(select_route(&routes, "2001:db8::1".parse().unwrap()), Some(3));
        assert_eq!(select_route(&routes, "2001:4860::1".parse().unwrap()), None);
    }

    #[test]
    fn rejects_invalid_prefixes_and_unresolved_endpoints() {
        assert!(IpPrefix::parse("10.0.0.1/33").is_err());
        assert!(IpPrefix::parse("2001:db8::/129").is_err());

        let config = format!(
            "private_key={PRIVATE_KEY}\npublic_key={PRIVATE_KEY}\nendpoint=vpn.example:51820\n"
        );
        assert!(parse_userspace_config(&config).is_err());
    }

    #[test]
    fn a_configuration_without_hydra_keys_gets_auto_mode() {
        // Every configuration written before HYDRA existed lands here. It gets
        // the multiplexer in auto mode: the peer starts on the plain data path
        // and is only promoted once it proves it speaks HYDRA, so the bytes on
        // the wire are unchanged for a stock server.
        let config = format!(
            "private_key={PRIVATE_KEY}\nlisten_port=51820\nmtu=1280\njc=2\nh1=5\nh2=6\n\
             public_key={SECOND_PUBLIC_KEY}\nallowed_ip=0.0.0.0/0\n\
             persistent_keepalive_interval=25\n"
        );
        let parsed = parse_userspace_config(&config).expect("valid UAPI settings");
        let hydra = parsed.hydra.expect("auto mode is the default");
        assert_eq!(hydra.mode, HydraMode::Auto);
        assert_eq!(hydra.settings.max_streams, 256);
        assert_eq!(hydra.settings.max_data, 8 << 20);
        assert_eq!(parsed.amnezia.mtu, 1280);
        assert_eq!(parsed.peers.len(), 1);
    }

    #[test]
    fn hydra_off_disables_the_multiplexer_and_rejects_tuning() {
        let off = format!(
            "private_key={PRIVATE_KEY}\nhydra=off\n\
             public_key={SECOND_PUBLIC_KEY}\nallowed_ip=0.0.0.0/0\n"
        );
        let parsed = parse_userspace_config(&off).expect("valid UAPI settings");
        assert!(parsed.hydra.is_none());

        // The boolean spellings of the original key keep working.
        for value in ["false", "no", "0", "disabled"] {
            let config = format!(
                "private_key={PRIVATE_KEY}\nhydra={value}\n\
                 public_key={SECOND_PUBLIC_KEY}\nallowed_ip=0.0.0.0/0\n"
            );
            assert!(
                parse_userspace_config(&config)
                    .expect("valid UAPI settings")
                    .hydra
                    .is_none(),
                "hydra={value} must disable the multiplexer"
            );
        }

        let off_with_tuning = format!(
            "private_key={PRIVATE_KEY}\nhydra=off\nhydra_max_streams=64\n\
             public_key={SECOND_PUBLIC_KEY}\nallowed_ip=0.0.0.0/0\n"
        );
        assert!(parse_userspace_config(&off_with_tuning).is_err());
    }

    #[test]
    fn hydra_keys_enable_the_multiplexer_and_are_not_forwarded_to_amneziawg() {
        let config = format!(
            "private_key={PRIVATE_KEY}\nmtu=1420\nhydra=on\nhydra_max_streams=512\n\
             hydra_max_data=4194304\nhydra_max_stream_data=262144\nhydra_datagram_size=1400\n\
             public_key={SECOND_PUBLIC_KEY}\nallowed_ip=0.0.0.0/0\n"
        );
        let parsed = parse_userspace_config(&config).expect("valid HYDRA settings");
        let hydra = parsed.hydra.expect("hydra is enabled");
        assert_eq!(hydra.mode, HydraMode::Always);
        assert_eq!(hydra.settings.max_streams, 512);
        assert_eq!(hydra.settings.max_data, 4_194_304);
        assert_eq!(hydra.settings.max_stream_data, 262_144);
        assert_eq!(hydra.settings.datagram_size, 1400);
        // The AmneziaWG parser never sees the HYDRA keys.
        assert_eq!(parsed.amnezia.mtu, 1420);
    }

    #[test]
    fn hydra_defaults_follow_the_tunnel_mtu() {
        let config = format!(
            "private_key={PRIVATE_KEY}\nmtu=1420\nhydra=on\n\
             public_key={SECOND_PUBLIC_KEY}\nallowed_ip=0.0.0.0/0\n"
        );
        let hydra = parse_userspace_config(&config)
            .expect("valid HYDRA settings")
            .hydra
            .expect("hydra is enabled")
            .settings;
        assert_eq!(hydra.datagram_size, 1420 + 64);
        assert_eq!(hydra.max_streams, 256);

        // The AWG default MTU (1420 as well) still yields a usable size.
        let config = format!(
            "private_key={PRIVATE_KEY}\nhydra=on\n\
             public_key={SECOND_PUBLIC_KEY}\nallowed_ip=0.0.0.0/0\n"
        );
        let hydra = parse_userspace_config(&config)
            .expect("valid HYDRA settings")
            .hydra
            .expect("hydra is enabled")
            .settings;
        assert!(hydra.datagram_size >= DEFAULT_DATAGRAM_SIZE);
    }

    #[test]
    fn hydra_tuning_alone_is_accepted_and_out_of_range_values_are_rejected() {
        // Tuning without a `hydra` key keeps the default auto mode.
        let tuning_only = format!(
            "private_key={PRIVATE_KEY}\nhydra_max_streams=64\n\
             public_key={SECOND_PUBLIC_KEY}\nallowed_ip=0.0.0.0/0\n"
        );
        let hydra = parse_userspace_config(&tuning_only)
            .expect("tuning is valid in auto mode")
            .hydra
            .expect("auto mode is the default");
        assert_eq!(hydra.mode, HydraMode::Auto);
        assert_eq!(hydra.settings.max_streams, 64);

        for (key, value) in [
            ("hydra=maybe", "hydra=maybe"),
            ("hydra_max_streams", "hydra_max_streams=0"),
            ("hydra_max_streams", "hydra_max_streams=100000"),
            ("hydra_max_data", "hydra_max_data=12"),
            ("hydra_datagram_size", "hydra_datagram_size=100"),
            ("hydra_datagram_size", "hydra_datagram_size=70000"),
            ("hydra_max_stream_data", "hydra_max_stream_data=abc"),
        ] {
            let config = format!(
                "private_key={PRIVATE_KEY}\nhydra=on\n{value}\n\
                 public_key={SECOND_PUBLIC_KEY}\nallowed_ip=0.0.0.0/0\n"
            );
            assert!(
                parse_userspace_config(&config).is_err(),
                "{key} with an invalid value must be rejected"
            );
        }
    }

    #[test]
    fn unknown_interface_keys_are_still_rejected() {
        let config = format!(
            "private_key={PRIVATE_KEY}\nhydra_streams=8\n\
             public_key={SECOND_PUBLIC_KEY}\nallowed_ip=0.0.0.0/0\n"
        );
        assert!(
            parse_userspace_config(&config).is_err(),
            "a near-miss of a HYDRA key must not be accepted silently"
        );
    }
}
