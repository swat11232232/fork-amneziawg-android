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

    /**
     * Session metadata for the current tunnel session: the bare protobuf
     * body of the ConnectRPC {@code GetSession} unary response.
     */
    public static native byte[] awgGetSessionMetadata(int handle);

    /**
     * ConnectRPC streaming body for the current tunnel session:
     * envelope-framed protobuf holding one {@code StreamSession} item
     * (including its per-session sequence number).
     */
    public static native byte[] awgGetSessionFrame(int handle);

    /**
     * Convert a session JSON document to its canonical Protobuf payload
     * via the ConnectRPC {@code PutSession} call.
     */
    public static native byte[] awgMetadataFromJson(String json);

    /**
     * Convert a session XML document to its canonical Protobuf payload
     * via the ConnectRPC {@code PutSession} call.
     */
    public static native byte[] awgMetadataFromXml(String xml);

    /**
     * Decode and validate a ConnectRPC streaming body (as returned by
     * {@link #awgGetSessionFrame}), returning its canonical Protobuf
     * metadata payload.
     */
    public static native byte[] awgDecodeSessionFrame(byte[] frame);

    public static native int awgGetSocketV4(int handle);

    public static native int awgGetSocketV6(int handle);

    public static native void awgTurnOff(int handle);

    public static native int awgTurnOn(String ifName, int tunFd, String settings);

    public static native boolean awgStart(int handle);

    public static native String awgVersion();
}
