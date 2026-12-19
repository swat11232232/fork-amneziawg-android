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

    /** Canonical UUIDv4 for the current tunnel session, or null before start. */
    public static native String awgGetSessionId(int handle);

    /** Protobuf session metadata for the current tunnel session. */
    public static native byte[] awgGetSessionMetadata(int handle);

    /** Protobuf metadata prefixed by the fixed AWGF frame header. */
    public static native byte[] awgGetSessionFrame(int handle);

    /** Convert a session JSON document to its canonical Protobuf payload. */
    public static native byte[] awgMetadataFromJson(String json);

    /** Convert a session XML document to its canonical Protobuf payload. */
    public static native byte[] awgMetadataFromXml(String xml);

    /** Decode and validate an AWGF frame, returning its Protobuf payload. */
    public static native byte[] awgDecodeSessionFrame(byte[] frame);

    public static native int awgGetSocketV4(int handle);

    public static native int awgGetSocketV6(int handle);

    /** Number of UDP descriptors in the engine's port-rotation pool. */
    public static native int awgGetSocketFdCount(int handle);

    /**
     * Pool UDP descriptor at {@code index} (IPv4 socket followed by its IPv6 companion), or -1
     * when out of range. Every descriptor must be passed to {@code VpnService.protect} before
     * {@link #awgStart} so port hops never send through an unprotected socket.
     */
    public static native int awgGetSocketFd(int handle, int index);

    public static native void awgTurnOff(int handle);

    public static native int awgTurnOn(String ifName, int tunFd, String settings);

    public static native boolean awgStart(int handle);

    public static native String awgVersion();
}
