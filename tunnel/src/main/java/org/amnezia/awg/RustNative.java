package org.amnezia.awg;

/** JNI entry points implemented by the Rust userspace tunnel. */
public final class RustNative {
    static {
        System.loadLibrary("awg_rust");
    }

    private RustNative() { }

    public static native byte[] generatePrivateKey();

    public static native byte[] derivePublicKey(byte[] privateKey);

    /**
     * Generates an ML-KEM-768 seed (d || z, 64 random bytes): the private key of
     * the post-quantum preshared-key establishment.
     */
    public static native byte[] generateMlKemSeed();

    /**
     * Derives the ML-KEM-768 encapsulation key (1184 bytes) for an interface seed.
     */
    public static native byte[] deriveMlKemPublicKey(byte[] seed);

    /**
     * Encapsulates to an ML-KEM-768 encapsulation key. Returns
     * {@code ciphertext (1088) || shared secret (32)}.
     */
    public static native byte[] mlKemEncapsulate(byte[] encapsulationKey);

    /**
     * Recovers the ML-KEM-768 shared secret from a ciphertext and an interface seed.
     */
    public static native byte[] mlKemDecapsulate(byte[] seed, byte[] ciphertext);

    public static native String awgGetConfig(int handle);

    /** Port of the active session's loopback-only ConnectRPC server, or -1 when stopped. */
    public static native int awgGetSessionRpcPort(int handle);

    public static native int awgGetSocketV4(int handle);

    public static native int awgGetSocketV6(int handle);

    public static native void awgTurnOff(int handle);

    public static native int awgTurnOn(String ifName, int tunFd, String settings);

    public static native boolean awgStart(int handle);

    public static native String awgVersion();
}
