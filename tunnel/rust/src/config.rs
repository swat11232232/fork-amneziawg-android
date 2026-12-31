use crate::ml_kem::{self, PeerMlKem};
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
    /// ML-KEM-768 preshared-key establishment for this peer. `None` means the
    /// peer uses plain AmneziaWG, with no post-quantum secret.
    pub(crate) ml_kem: Option<PeerMlKem>,
    pub(crate) endpoint: Option<SocketAddr>,
    pub(crate) allowed_ips: Vec<IpPrefix>,
    pub(crate) keepalive: Option<u16>,
    pub(crate) keepalive_range: Option<U32Range>,
}

pub(crate) struct ParsedConfig {
    pub(crate) private_key: [u8; 32],
    /// This interface's ML-KEM-768 seed, when it acts as the decapsulator for
    /// one or more peers. `None` means no peer on this interface derives its
    /// preshared key from ML-KEM-768.
    pub(crate) ml_kem_seed: Option<Zeroizing<[u8; ml_kem::SEED_SIZE]>>,
    pub(crate) listen_port: u16,
    pub(crate) amnezia: Amnezia3Config,
    pub(crate) peers: Vec<PeerConfig>,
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
    let mut ml_kem_seed: Option<Zeroizing<[u8; ml_kem::SEED_SIZE]>> = None;
    let mut listen_port = 0;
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
                ml_kem: None,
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
                "ml_kem_ciphertext" => {
                    let ciphertext: [u8; ml_kem::CIPHERTEXT_SIZE] =
                        ml_kem::decode_base64_array(value).map_err(|error| error.to_string())?;
                    peer.ml_kem
                        .get_or_insert_with(PeerMlKem::default)
                        .ciphertext = Some(ciphertext);
                }
                "ml_kem_shared_key" => {
                    let shared_key: [u8; ml_kem::SHARED_SECRET_SIZE] =
                        ml_kem::decode_base64_array(value).map_err(|error| error.to_string())?;
                    peer.ml_kem
                        .get_or_insert_with(PeerMlKem::default)
                        .shared_key = Some(shared_key);
                }
                "protocol_version" if value == "1" => {}
                _ => return Err("unsupported peer userspace setting".to_owned()),
            }
            continue;
        }

        match key.as_str() {
            "private_key" => private_key = Some(Zeroizing::new(parse_key(value)?)),
            "ml_kem_seed" => {
                let seed: [u8; ml_kem::SEED_SIZE] =
                    ml_kem::decode_base64_array(value).map_err(|error| error.to_string())?;
                ml_kem_seed = Some(Zeroizing::new(seed));
            }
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
    validate_ml_kem_settings(ml_kem_seed.is_some(), &peers)?;

    Ok(ParsedConfig {
        private_key: *private_key,
        ml_kem_seed,
        listen_port,
        amnezia,
        peers,
        config_sha3_256: sha3_256(input.as_bytes()),
    })
}

/// Reject ML-KEM-768 settings that cannot yield one unambiguous preshared key.
/// The engine applies the same rules when it resolves a peer, but failing here
/// means a bad config never reaches a tunnel.
fn validate_ml_kem_settings(has_seed: bool, peers: &[PeerConfig]) -> Result<(), String> {
    for peer in peers {
        let Some(ml_kem) = peer.ml_kem else {
            continue;
        };
        if peer.preshared_key.is_some() {
            return Err(
                "a peer cannot set both preshared_key and ML-KEM-768 settings".to_owned(),
            );
        }
        if ml_kem.shared_key.is_some() && ml_kem.ciphertext.is_some() {
            return Err(
                "a peer cannot set both ml_kem_shared_key and ml_kem_ciphertext".to_owned(),
            );
        }
        if ml_kem.ciphertext.is_some() && !has_seed {
            return Err("ml_kem_ciphertext requires the interface ml_kem_seed".to_owned());
        }
    }
    Ok(())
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
    fn parses_ml_kem_settings_for_both_psk_roles() {
        let seed = [0x11u8; ml_kem::SEED_SIZE];
        let encapsulation_key = ml_kem::encapsulation_key(&seed).unwrap();
        let (ciphertext, shared_key) = ml_kem::encapsulate(&encapsulation_key).unwrap();

        let decapsulator = format!(
            "private_key={PRIVATE_KEY}\nml_kem_seed={}\npublic_key={PRIVATE_KEY}\nml_kem_ciphertext={}\n",
            ml_kem::encode_base64(&seed),
            ml_kem::encode_base64(&ciphertext),
        );
        let parsed = parse_userspace_config(&decapsulator).expect("valid decapsulator config");
        assert_eq!(parsed.ml_kem_seed.as_ref().map(|seed| **seed), Some(seed));
        assert_eq!(
            parsed.peers[0]
                .ml_kem
                .unwrap()
                .resolve(parsed.ml_kem_seed.as_ref().map(|seed| &**seed))
                .unwrap(),
            Some(shared_key),
        );

        // The encapsulating side already holds the shared secret, so it needs
        // neither the seed nor the ciphertext.
        let encapsulator = format!(
            "private_key={PRIVATE_KEY}\npublic_key={PRIVATE_KEY}\nml_kem_shared_key={}\n",
            ml_kem::encode_base64(&shared_key),
        );
        let parsed = parse_userspace_config(&encapsulator).expect("valid encapsulator config");
        assert!(parsed.ml_kem_seed.is_none());
        assert_eq!(
            parsed.peers[0].ml_kem.unwrap().resolve(None).unwrap(),
            Some(shared_key),
        );
    }

    #[test]
    fn rejects_ml_kem_settings_that_cannot_derive_one_preshared_key() {
        let seed = [0x11u8; ml_kem::SEED_SIZE];
        let encapsulation_key = ml_kem::encapsulation_key(&seed).unwrap();
        let (ciphertext, shared_key) = ml_kem::encapsulate(&encapsulation_key).unwrap();

        // A ciphertext with no interface seed to decapsulate it.
        let orphan = format!(
            "private_key={PRIVATE_KEY}\npublic_key={PRIVATE_KEY}\nml_kem_ciphertext={}\n",
            ml_kem::encode_base64(&ciphertext),
        );
        assert!(parse_userspace_config(&orphan).is_err());

        // Both roles at once.
        let ambiguous = format!(
            "private_key={PRIVATE_KEY}\nml_kem_seed={}\npublic_key={PRIVATE_KEY}\n\
             ml_kem_ciphertext={}\nml_kem_shared_key={}\n",
            ml_kem::encode_base64(&seed),
            ml_kem::encode_base64(&ciphertext),
            ml_kem::encode_base64(&shared_key),
        );
        assert!(parse_userspace_config(&ambiguous).is_err());

        // ML-KEM and an explicit preshared key are two different PSK sources.
        let conflicting = format!(
            "private_key={PRIVATE_KEY}\npublic_key={PRIVATE_KEY}\npreshared_key={PRIVATE_KEY}\n\
             ml_kem_shared_key={}\n",
            ml_kem::encode_base64(&shared_key),
        );
        assert!(parse_userspace_config(&conflicting).is_err());

        // Wrong length and non-base64 values.
        let short = format!(
            "private_key={PRIVATE_KEY}\nml_kem_seed={}\n",
            ml_kem::encode_base64(&seed[..32]),
        );
        assert!(parse_userspace_config(&short).is_err());
        let not_base64 = format!(
            "private_key={PRIVATE_KEY}\npublic_key={PRIVATE_KEY}\nml_kem_shared_key=!!!\n"
        );
        assert!(parse_userspace_config(&not_base64).is_err());
    }
}
