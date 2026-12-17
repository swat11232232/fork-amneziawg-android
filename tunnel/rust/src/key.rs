use awgtun::x25519::{PublicKey, StaticSecret};
use zeroize::Zeroize;

pub(crate) fn generate_private_key() -> Result<[u8; 32], getrandom::Error> {
    let mut private_key = [0; 32];
    getrandom::fill(&mut private_key)?;
    // WireGuard stores the clamped X25519 scalar, rather than raw random bytes.
    private_key[0] &= 248;
    private_key[31] &= 127;
    private_key[31] |= 64;
    Ok(private_key)
}

pub(crate) fn derive_public_key(mut private_key: [u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(private_key);
    private_key.zeroize();
    PublicKey::from(&secret).to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(input: &str) -> [u8; 32] {
        let mut output = [0; 32];
        for (index, byte) in output.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&input[index * 2..index * 2 + 2], 16).unwrap();
        }
        output
    }

    #[test]
    fn derives_curve25519_public_key_using_awgtun_crypto() {
        let private_key = decode_hex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        );
        let expected = decode_hex(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        );
        assert_eq!(derive_public_key(private_key), expected);
    }

    #[test]
    fn generated_private_keys_are_32_bytes_and_derive_nonzero_public_keys() {
        let private_key = generate_private_key().unwrap();
        let public_key = derive_public_key(private_key);
        assert_ne!(private_key, [0; 32]);
        assert_eq!(private_key[0] & 7, 0);
        assert_eq!(private_key[31] & 0x80, 0);
        assert_eq!(private_key[31] & 0x40, 0x40);
        assert_ne!(public_key, [0; 32]);
    }
}
