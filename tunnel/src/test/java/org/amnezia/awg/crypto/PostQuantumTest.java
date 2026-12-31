/*
 * Post-quantum pre-shared key provisioning, tested through the real JNI boundary.
 *
 * The Rust side (`tunnel/rust/src/pq.rs`) owns the NIST ACVP and cross-
 * implementation vectors; what this class checks is that the Java API adds the
 * right sizes, keeps determinism across the FFI, and that both halves of an
 * exchange still agree once the values have crossed into the JVM.
 *
 * These tests run against the host build of `libawg_rust.so` (see
 * `buildRustHostForTests` in `tunnel/build.gradle.kts`).
 */

package org.amnezia.awg.crypto;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.assertThrows;

import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;

import org.junit.Test;

public class PostQuantumTest {
    /**
     * First ML-KEM-768 key generation case of NIST ACVP, vendored in
     * `tunnel/rust/tests/vectors/mlkem768_vectors.json`: seed `d || z`, the first
     * bytes of the encapsulation key it must derive, and a SHA-256 fingerprint of
     * the whole 1184-byte key (fingerprinted rather than inlined to keep the test
     * readable).
     */
    private static final byte[] ACVP_SEED = HexFormat.of().parseHex(
            "e34a701c4c87582f42264ee422d3c684d97611f2523efe0c998af05056d693dc"
                    + "a85768f3486bd32a01bf9a8f21ea938e648eae4e5448c34c3eb88820b159eedd");
    private static final String ACVP_ENCAPSULATION_KEY_PREFIX = "6d14a071f7cc452558d5e71a";
    private static final String ACVP_ENCAPSULATION_KEY_SHA256 =
            "7799c9d8eef172aa78c073514f2f039c240de8c5cb61bca82ba0bc46041ce279";

    private static Key key(final int fill) throws KeyFormatException {
        final byte[] bytes = new byte[32];
        Arrays.fill(bytes, (byte) fill);
        // WireGuard stores the clamped X25519 scalar; mirror that here so the
        // classical half of the hybrid behaves like a real key.
        bytes[0] &= 248;
        bytes[31] = (byte) ((bytes[31] & 127) | 64);
        return Key.fromBytes(bytes);
    }

    private static String sha256(final byte[] data) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    @Test
    public void published_fips_203_sizes_are_exposed() {
        assertEquals(64, PostQuantum.MLKEM768_SEED_BYTES);
        assertEquals(1184, PostQuantum.MLKEM768_ENCAPSULATION_KEY_BYTES);
        assertEquals(1088, PostQuantum.MLKEM768_CIPHERTEXT_BYTES);
        assertEquals(32, PostQuantum.PRESHARED_KEY_BYTES);
    }

    @Test
    public void seed_derives_the_nist_encapsulation_key() throws Exception {
        final PostQuantum.KeyPair keyPair = PostQuantum.keyPairFromSeed(ACVP_SEED);
        final byte[] encapsulationKey = keyPair.getEncapsulationKey();
        assertEquals(PostQuantum.MLKEM768_ENCAPSULATION_KEY_BYTES, encapsulationKey.length);
        assertEquals(ACVP_ENCAPSULATION_KEY_PREFIX,
                HexFormat.of().formatHex(Arrays.copyOf(encapsulationKey, 12)));
        assertEquals(ACVP_ENCAPSULATION_KEY_SHA256, sha256(encapsulationKey));
        assertArrayEquals(ACVP_SEED, keyPair.getSeed());
    }

    @Test
    public void generated_key_pairs_have_the_right_sizes() {
        final PostQuantum.KeyPair keyPair = PostQuantum.generateKeyPair();
        assertEquals(PostQuantum.MLKEM768_SEED_BYTES, keyPair.getSeed().length);
        assertEquals(PostQuantum.MLKEM768_ENCAPSULATION_KEY_BYTES,
                keyPair.getEncapsulationKey().length);
        // Two generated key pairs must not share an encapsulation key.
        assertNotNull(PostQuantum.generateKeyPair().getEncapsulationKey());
        assertNotEquals(Arrays.toString(keyPair.getEncapsulationKey()),
                Arrays.toString(PostQuantum.generateKeyPair().getEncapsulationKey()));
    }

    @Test
    public void key_pair_derivation_is_deterministic_and_immutable() throws Exception {
        final PostQuantum.KeyPair first = PostQuantum.keyPairFromSeed(ACVP_SEED);
        final PostQuantum.KeyPair second = PostQuantum.keyPairFromSeed(ACVP_SEED);
        assertEquals(sha256(first.getEncapsulationKey()), sha256(second.getEncapsulationKey()));
        // Mutating a returned array must not change the stored key.
        final byte[] exported = first.getEncapsulationKey();
        exported[0] ^= 0x5c;
        assertNotEquals((int) exported[0], (int) first.getEncapsulationKey()[0]);
    }

    @Test
    public void provisioning_and_recovery_agree_on_the_preshared_key() throws Exception {
        final Key clientKey = key(0x11);
        final Key serverKey = key(0x22);
        final PostQuantum.KeyPair serverPair = PostQuantum.generateKeyPair();

        final Key serverPublic = new KeyPair(serverKey).getPublicKey();
        final Key clientPublic = new KeyPair(clientKey).getPublicKey();
        final PostQuantum.Provisioning provisioning = PostQuantum.provisionPresharedKey(
                serverPair.getEncapsulationKey(), clientKey, serverPublic, "awg-pq-jvm-test");
        assertEquals(PostQuantum.MLKEM768_CIPHERTEXT_BYTES, provisioning.getCiphertext().length);
        assertEquals(PostQuantum.PRESHARED_KEY_BYTES,
                provisioning.getPresharedKey().getBytes().length);

        // The receiver passes its own private key and the encapsulator's public
        // key: both halves of the hybrid must land on the same 32 bytes.
        final Key recovered = PostQuantum.recoverPresharedKey(
                serverPair, provisioning.getCiphertext(), serverKey, clientPublic,
                "awg-pq-jvm-test");
        assertArrayEquals(provisioning.getPresharedKey().getBytes(), recovered.getBytes());
    }

    @Test
    public void context_and_ciphertext_are_bound_into_the_key() throws Exception {
        final Key clientKey = key(0x33);
        final Key serverKey = key(0x44);
        final PostQuantum.KeyPair serverPair = PostQuantum.generateKeyPair();
        final Key clientPublic = new KeyPair(clientKey).getPublicKey();
        final Key serverPublic = new KeyPair(serverKey).getPublicKey();
        // Note the asymmetry, which CI caught the first time this file ran: the
        // encapsulator passes *its own* private key and the receiver's public key,
        // the receiver the mirror image. Handing `recoverPresharedKey` the peer's
        // private key instead of its public key silently changes the X25519 half.
        final PostQuantum.Provisioning provisioning = PostQuantum.provisionPresharedKey(
                serverPair.getEncapsulationKey(), clientKey, serverPublic, null);
        final Key nullContext = PostQuantum.recoverPresharedKey(
                serverPair, provisioning.getCiphertext(), serverKey, clientPublic, null);
        assertArrayEquals(provisioning.getPresharedKey().getBytes(), nullContext.getBytes());

        final Key otherContext = PostQuantum.recoverPresharedKey(
                serverPair, provisioning.getCiphertext(), serverKey, clientPublic, "other");
        assertNotEquals(provisioning.getPresharedKey(), otherContext);

        final byte[] tampered = provisioning.getCiphertext();
        tampered[0] ^= 0x01;
        final Key tamperedKey = PostQuantum.recoverPresharedKey(
                serverPair, tampered, serverKey, clientPublic, null);
        // ML-KEM's implicit rejection means this is a different key, not an error.
        assertNotEquals(provisioning.getPresharedKey(), tamperedKey);
        assertNotEquals(tamperedKey, otherContext);
    }

    @Test
    public void wrong_sized_arguments_are_rejected_before_the_native_call() throws Exception {
        final Key anyKey = key(0x55);
        assertThrows(IllegalArgumentException.class, () -> PostQuantum.keyPairFromSeed(new byte[32]));
        assertThrows(IllegalArgumentException.class,
                () -> PostQuantum.provisionPresharedKey(new byte[16], anyKey, anyKey, ""));
        final PostQuantum.KeyPair pair = PostQuantum.generateKeyPair();
        assertThrows(IllegalArgumentException.class,
                () -> PostQuantum.recoverPresharedKey(pair, new byte[16], anyKey, anyKey, ""));
    }

    @Test
    public void provisioning_does_not_leak_the_seed_into_toString() {
        final PostQuantum.KeyPair pair = PostQuantum.keyPairFromSeed(ACVP_SEED);
        final String text = pair.toString();
        assertEquals(-1, text.indexOf(HexFormat.of().formatHex(ACVP_SEED)));
        assertEquals(-1, text.indexOf("e34a701c"));
        assertTrue(text.contains("1184"));
    }
}
