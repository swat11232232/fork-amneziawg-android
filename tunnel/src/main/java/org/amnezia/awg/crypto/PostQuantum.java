/*
 * Post-quantum pre-shared key provisioning for the Rust userspace engine. The
 * cryptography lives in `tunnel/rust/src/pq.rs`; this class is the typed door to it.
 */

package org.amnezia.awg.crypto;

import org.amnezia.awg.RustNative;
import org.amnezia.awg.util.NonNullForAll;

import java.util.Arrays;
import java.util.Objects;

import androidx.annotation.Nullable;

/**
 * Derives AmneziaWG pre-shared keys from a hybrid ML-KEM-768 + X25519 exchange.
 * <p>
 * The AmneziaWG/WireGuard handshake itself is implemented by awgtun and cannot be
 * extended from this side, but it does mix a per-peer 32-byte pre-shared key into
 * its key derivation. A key produced here depends on both an ML-KEM-768 shared
 * secret and the classical X25519 secret, so session keys stay confidential against
 * an adversary that records traffic today and breaks Curve25519 later
 * ("harvest now, decrypt later"). Breaking the tunnel requires breaking
 * <em>both</em> components.
 * <p>
 * Nothing about the wire format changes: the result is an ordinary pre-shared key
 * that goes into {@link org.amnezia.awg.config.Peer.Builder#setPreSharedKey}, so
 * any AmneziaWG or WireGuard peer that accepts a {@code PresharedKey} works
 * unchanged. It does <em>not</em> authenticate peers post-quantum; static keys are
 * still Curve25519, so the encapsulation key must be delivered over a channel the
 * receiver already trusts, exactly as a pre-shared key would be.
 * <p>
 * Typical flow, where the device being connected to (the server) publishes its
 * encapsulation key once:
 * <ol>
 *     <li>Server: {@link #generateKeyPair()} — keep {@link KeyPair#getSeed()} secret,
 *         publish {@link KeyPair#getEncapsulationKey()} (1184 bytes).</li>
 *     <li>Client: {@link #provisionPresharedKey} with that key — returns the
 *         1088-byte ciphertext plus the pre-shared key.</li>
 *     <li>The ciphertext is handed to the server (configuration, provisioning API,
 *         or an existing tunnel).</li>
 *     <li>Server: {@link #recoverPresharedKey} — both sides now hold the same key,
 *         and both put it in the peer's {@code PresharedKey}.</li>
 * </ol>
 * <p>
 * The engine verifies the same values with NIST ACVP vectors and a second,
 * independent ML-KEM implementation; see {@code tunnel/rust/tests/vectors/}.
 */
@NonNullForAll
public final class PostQuantum {
    /** Size of an ML-KEM-768 decapsulation key seed: {@code d || z}, secret. */
    public static final int MLKEM768_SEED_BYTES = 64;
    /** Size of an ML-KEM-768 encapsulation key, FIPS 203 Table 3. */
    public static final int MLKEM768_ENCAPSULATION_KEY_BYTES = 1184;
    /** Size of an ML-KEM-768 ciphertext, FIPS 203 Table 3. */
    public static final int MLKEM768_CIPHERTEXT_BYTES = 1088;
    /** Size of a WireGuard/AmneziaWG pre-shared key. */
    public static final int PRESHARED_KEY_BYTES = 32;

    private PostQuantum() { }

    /**
     * An ML-KEM-768 key pair, held as its 64-byte seed so it can be stored,
     * exported and re-imported byte for byte. Instances are immutable, but the
     * seed is key material: keep the object as confidentially as a private key.
     */
    public static final class KeyPair {
        private final byte[] seed;
        private final byte[] encapsulationKey;

        private KeyPair(final byte[] seed, final byte[] encapsulationKey) {
            this.seed = Arrays.copyOf(seed, seed.length);
            this.encapsulationKey = Arrays.copyOf(encapsulationKey, encapsulationKey.length);
        }

        /** The secret 64-byte seed, for storage or export. */
        public byte[] getSeed() {
            return Arrays.copyOf(seed, seed.length);
        }

        /** The public 1184-byte encapsulation key, for publishing to a peer. */
        public byte[] getEncapsulationKey() {
            return Arrays.copyOf(encapsulationKey, encapsulationKey.length);
        }

        @Override
        public String toString() {
            // Never print key material: only the public half has a length here.
            return "PostQuantum.KeyPair{encapsulationKeyBytes=" + encapsulationKey.length + '}';
        }
    }

    /**
     * The outcome of an encapsulation: the ciphertext that has to reach the peer
     * that owns the matching seed, and the pre-shared key both peers derive.
     */
    public static final class Provisioning {
        private final byte[] ciphertext;
        private final Key presharedKey;

        private Provisioning(final byte[] ciphertext, final Key presharedKey) {
            this.ciphertext = Arrays.copyOf(ciphertext, ciphertext.length);
            this.presharedKey = presharedKey;
        }

        /** The 1088-byte ML-KEM-768 ciphertext to deliver to the peer. */
        public byte[] getCiphertext() {
            return Arrays.copyOf(ciphertext, ciphertext.length);
        }

        /** The pre-shared key, ready for {@code Peer.Builder.setPreSharedKey}. */
        public Key getPresharedKey() {
            return presharedKey;
        }

        @Override
        public String toString() {
            return "PostQuantum.Provisioning{ciphertextBytes=" + ciphertext.length + '}';
        }
    }

    /**
     * Generates a fresh ML-KEM-768 key pair from the operating system random source.
     *
     * @return a new key pair
     */
    public static KeyPair generateKeyPair() {
        final byte[] seed = RustNative.pqGenerateSeed();
        try {
            return keyPairFromSeed(seed);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    /**
     * Reconstructs a key pair from a previously generated seed. Deterministic: the
     * same seed always yields the same encapsulation key.
     *
     * @param seed a 64-byte seed, as returned by {@link KeyPair#getSeed()}
     * @return the corresponding key pair
     */
    public static KeyPair keyPairFromSeed(final byte[] seed) {
        requireLength("ML-KEM-768 seed", seed, MLKEM768_SEED_BYTES);
        final byte[] encapsulationKey = RustNative.pqEncapsulationKey(seed);
        if (encapsulationKey == null) {
            throw new IllegalStateException("the engine rejected the ML-KEM-768 seed");
        }
        try {
            requireLength("ML-KEM-768 encapsulation key", encapsulationKey,
                    MLKEM768_ENCAPSULATION_KEY_BYTES);
            return new KeyPair(seed, encapsulationKey);
        } finally {
            Arrays.fill(encapsulationKey, (byte) 0);
        }
    }

    /**
     * Encapsulator half of the exchange: derive a pre-shared key for a peer that
     * published an ML-KEM-768 encapsulation key.
     * <p>
     * Each call draws fresh randomness, so calling it twice yields two different
     * ciphertexts and two different keys. Never reuse a ciphertext, and never
     * reuse one peer's ciphertext with another peer's key.
     *
     * @param peerEncapsulationKey the receiver's 1184-byte encapsulation key
     * @param localPrivateKey      this peer's AmneziaWG private key
     * @param peerPublicKey        the receiver's AmneziaWG public key
     * @param context              a value both peers can reproduce, or {@code null}
     * @return the ciphertext to deliver and the pre-shared key to install
     */
    public static Provisioning provisionPresharedKey(final byte[] peerEncapsulationKey,
                                                     final Key localPrivateKey,
                                                     final Key peerPublicKey,
                                                     @Nullable final String context) {
        requireLength("ML-KEM-768 encapsulation key", peerEncapsulationKey,
                MLKEM768_ENCAPSULATION_KEY_BYTES);
        final byte[] local = localPrivateKey.getBytes();
        final byte[] peer = peerPublicKey.getBytes();
        final byte[] combined = RustNative.pqProvisionPsk(peerEncapsulationKey, local, peer,
                context == null ? "" : context);
        if (combined == null
                || combined.length != MLKEM768_CIPHERTEXT_BYTES + PRESHARED_KEY_BYTES) {
            throw new IllegalStateException("ML-KEM-768 encapsulation failed");
        }
        try {
            final byte[] ciphertext = Arrays.copyOfRange(combined, 0, MLKEM768_CIPHERTEXT_BYTES);
            final byte[] presharedKey =
                    Arrays.copyOfRange(combined, MLKEM768_CIPHERTEXT_BYTES, combined.length);
            return new Provisioning(ciphertext, presharedKeyFromBytes(presharedKey));
        } finally {
            Arrays.fill(combined, (byte) 0);
        }
    }

    /**
     * Decapsulator half of the exchange: recover the pre-shared key that the holder
     * of this key pair's encapsulation key derived.
     * <p>
     * ML-KEM uses implicit rejection, so a tampered or foreign ciphertext does not
     * raise an error here — it produces a different, uniformly random key, and the
     * AmneziaWG handshake then simply fails to establish a session. Treat any
     * failure to connect with a freshly provisioned key as a possible tampering
     * event rather than as a transient error.
     *
     * @param keyPair       this peer's ML-KEM-768 key pair
     * @param ciphertext    the 1088-byte ciphertext produced by the peer
     * @param localPrivateKey this peer's AmneziaWG private key
     * @param peerPublicKey the encapsulator's AmneziaWG public key
     * @param context       the same value passed to
     *                      {@link #provisionPresharedKey}, or {@code null}
     * @return the pre-shared key both peers will use
     */
    public static Key recoverPresharedKey(final KeyPair keyPair,
                                          final byte[] ciphertext,
                                          final Key localPrivateKey,
                                          final Key peerPublicKey,
                                          @Nullable final String context) {
        requireLength("ML-KEM-768 ciphertext", ciphertext, MLKEM768_CIPHERTEXT_BYTES);
        final byte[] seed = keyPair.getSeed();
        final byte[] local = localPrivateKey.getBytes();
        final byte[] peer = peerPublicKey.getBytes();
        try {
            final byte[] presharedKey = RustNative.pqRecoverPsk(seed, ciphertext, local, peer,
                    context == null ? "" : context);
            if (presharedKey == null) {
                throw new IllegalStateException("ML-KEM-768 decapsulation failed");
            }
            try {
                requireLength("pre-shared key", presharedKey, PRESHARED_KEY_BYTES);
                return presharedKeyFromBytes(presharedKey);
            } finally {
                Arrays.fill(presharedKey, (byte) 0);
            }
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    /**
     * Wraps a derived pre-shared key. {@link Key#fromBytes} declares a checked
     * {@link KeyFormatException} for a length the native layer cannot return, so
     * the only way to reach this catch is a broken engine build.
     */
    private static Key presharedKeyFromBytes(final byte[] bytes) {
        try {
            return Key.fromBytes(bytes);
        } catch (final KeyFormatException e) {
            throw new IllegalStateException("the engine returned a non-32-byte pre-shared key", e);
        }
    }

    private static void requireLength(final String what, final byte[] value, final int length) {
        Objects.requireNonNull(value, what + " is required");
        if (value.length != length) {
            throw new IllegalArgumentException(
                    what + " must be exactly " + length + " bytes, got " + value.length);
        }
    }
}
