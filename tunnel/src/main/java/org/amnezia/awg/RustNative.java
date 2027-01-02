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

    /**
     * Report whether the UI considers the tunnel launched ({@code Tunnel.State.UP}).
     * HYDRA in the Rust engine stays bypassed until this is {@code true}.
     *
     * @return false when the handle is unknown (engine already stopped).
     */
    public static native boolean awgSetTunnelLaunched(int handle, boolean launched);

    public static native String awgVersion();
}
