package org.amnezia.awg;

/** JNI entry points implemented by the Rust userspace tunnel. */
public final class RustNative {
    static {
        System.loadLibrary("awg_rust");
    }

    private RustNative() { }

    public static native byte[] generatePrivateKey();

    public static native byte[] derivePublicKey(byte[] privateKey);

    public static native String awgGetConfig(int handle);

    /** Port of the active session's loopback-only ConnectRPC server, or -1 when stopped. */
    public static native int awgGetSessionRpcPort(int handle);

    public static native int awgGetSocketV4(int handle);

    public static native int awgGetSocketV6(int handle);

    public static native void awgTurnOff(int handle);

    public static native int awgTurnOn(String ifName, int tunFd, String settings);

    public static native boolean awgStart(int handle);

    public static native String awgVersion();

    /**
     * ML-KEM-768 (FIPS 203) key generation: 64 secret bytes, {@code d || z}.
     * Throws {@link SecurityException} when the system random source is unusable.
     */
    public static native byte[] pqGenerateSeed();

    /**
     * The 1184-byte ML-KEM-768 encapsulation key derived from a 64-byte seed.
     * Throws {@link IllegalArgumentException} when the seed has the wrong length.
     */
    public static native byte[] pqEncapsulationKey(byte[] seed);

    /**
     * Hybrid ML-KEM-768 + X25519 encapsulation. Returns the 1088-byte ciphertext
     * followed by the 32-byte pre-shared key; see {@code crypto.PostQuantum}.
     */
    public static native byte[] pqProvisionPsk(byte[] encapsulationKey, byte[] localPrivateKey,
                                               byte[] peerPublicKey, String context);

    /**
     * Hybrid ML-KEM-768 + X25519 decapsulation: the 32-byte pre-shared key.
     */
    public static native byte[] pqRecoverPsk(byte[] seed, byte[] ciphertext,
                                             byte[] localPrivateKey, byte[] peerPublicKey,
                                             String context);
}
