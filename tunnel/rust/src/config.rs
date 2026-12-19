use awgtun::amnezia::{Amnezia3Config, U32Range};
use awgtun::serialization::KeyBytes;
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

pub(crate) struct ParsedConfig {
    pub(crate) private_key: [u8; 32],
    pub(crate) listen_port: u16,
    pub(crate) port_rotation: Option<PortRotation>,
    pub(crate) amnezia: Amnezia3Config,
    pub(crate) peers: Vec<PeerConfig>,
}

/// Client-side local-port rotation ("port hopping"). The engine keeps a
/// small pool of pre-bound UDP sockets and periodically switches the socket
/// it sends from, so every hop changes the source port of the outer
/// 5-tuple. The server follows the new port through ordinary AmneziaWG
/// endpoint roaming and needs no support for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PortRotation {
    pub(crate) min_secs: u32,
    pub(crate) max_secs: u32,
}

impl PortRotation {
    // Matches the practical guidance for AmneziaWG port rotation: frequent
    // hops re-run the handshake for every rotation, so the default window
    // is "a few minutes", drawn uniformly per hop.
    const DEFAULT_MIN_SECS: u32 = 120;
    const DEFAULT_MAX_SECS: u32 = 300;
    const MIN_INTERVAL_SECS: u32 = 10;

    /// `0` disables rotation, `N` pins the interval, `A-B` randomizes each
    /// hop inside the inclusive range.
    fn parse(value: &str) -> Result<Option<Self>, String> {
        let invalid = || "invalid port rotation interval".to_owned();
        let (min_secs, max_secs) = match value.split_once('-') {
            Some((min, max)) => (
                min.trim().parse::<u32>().map_err(|_| invalid())?,
                max.trim().parse::<u32>().map_err(|_| invalid())?,
            ),
            None => {
                let secs = value.parse::<u32>().map_err(|_| invalid())?;
                (secs, secs)
            }
        };
        if min_secs == 0 && max_secs == 0 {
            return Ok(None);
        }
        if min_secs < Self::MIN_INTERVAL_SECS || max_secs < Self::MIN_INTERVAL_SECS {
            return Err("port rotation interval must be at least 10 seconds".to_owned());
        }
        if max_secs < min_secs {
            return Err("port rotation range is inverted".to_owned());
        }
        Ok(Some(Self {
            min_secs,
            max_secs,
        }))
    }

    fn default_enabled() -> Option<Self> {
        Some(Self {
            min_secs: Self::DEFAULT_MIN_SECS,
            max_secs: Self::DEFAULT_MAX_SECS,
        })
    }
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
    let mut port_rotation = PortRotation::default_enabled();
    let mut interface_amnezia = Zeroizing::new(String::new());
    let mut peers = Vec::new();
    let mut seen_public_keys = HashSet::new();
    let mut current_peer: Option<PeerConfig> = None;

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
            "port_rotation" => {
                port_rotation = PortRotation::parse(value)?;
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

    // A pinned local listen port exists for a reason (NAT pinholes,
    // pre-handshake tricks), and rotation would silently break it — the
    // same rule amneziawg-go applies to its port_rotation setting.
    if listen_port != 0 {
        port_rotation = None;
    }

    let private_key = private_key.ok_or_else(|| "missing interface private key".to_owned())?;
    let amnezia = Amnezia3Config::parse(interface_amnezia.as_str())
        .map_err(|_| "invalid AmneziaWG interface settings".to_owned())?;

    Ok(ParsedConfig {
        private_key: *private_key,
        listen_port,
        port_rotation,
        amnezia,
        peers,
    })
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
    fn parses_port_rotation_intervals() {
        let prefix = format!("private_key={PRIVATE_KEY}\n");
        let suffix = format!("public_key={PRIVATE_KEY}\nallowed_ip=10.0.0.0/8\n");

        // Absent key keeps the default few-minutes window.
        let parsed =
            parse_userspace_config(&format!("{prefix}{suffix}")).expect("default configuration");
        assert_eq!(
            parsed.port_rotation,
            Some(PortRotation {
                min_secs: 120,
                max_secs: 300
            })
        );

        // "0" disables rotation entirely.
        let parsed = parse_userspace_config(&format!("{prefix}port_rotation=0\n{suffix}"))
            .expect("disabled rotation");
        assert_eq!(parsed.port_rotation, None);

        // A scalar pins the interval; a range randomizes each hop.
        let parsed = parse_userspace_config(&format!("{prefix}port_rotation=60\n{suffix}"))
            .expect("fixed rotation");
        assert_eq!(
            parsed.port_rotation,
            Some(PortRotation {
                min_secs: 60,
                max_secs: 60
            })
        );
        let parsed = parse_userspace_config(&format!("{prefix}port_rotation=30-90\n{suffix}"))
            .expect("ranged rotation");
        assert_eq!(
            parsed.port_rotation,
            Some(PortRotation {
                min_secs: 30,
                max_secs: 90
            })
        );

        // Sub-ten-second hops would re-handshake constantly; inverted or
        // malformed values are rejected outright.
        assert!(
            parse_userspace_config(&format!("{prefix}port_rotation=5\n{suffix}")).is_err()
        );
        assert!(
            parse_userspace_config(&format!("{prefix}port_rotation=90-30\n{suffix}")).is_err()
        );
        assert!(
            parse_userspace_config(&format!("{prefix}port_rotation=soon\n{suffix}")).is_err()
        );

        // An explicitly pinned listen port wins over rotation.
        let parsed = parse_userspace_config(&format!(
            "{prefix}listen_port=51820\nport_rotation=60\n{suffix}"
        ))
        .expect("pinned listen port");
        assert_eq!(parsed.port_rotation, None);
    }
}
