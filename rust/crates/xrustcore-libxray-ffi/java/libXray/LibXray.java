package libXray;

/**
 * XRustCore-backed replacement for the gomobile-generated libXray API.
 *
 * <p>Method names, parameter types and the structured {@code invoke} JSON
 * contract (apiVersion 3) match the Go libXray v26.11.9 + Hray patch surface
 * used by Hray Android.
 */
public abstract class LibXray {
    static {
        System.loadLibrary("xrustcore_libxray");
    }

    private LibXray() {}

    /** Called by gomobile-generated proxies; retained as a no-op. */
    public static void touch() {}

    public static final long LibXrayAPIVersion = 3L;

    /** Executes one libXray JSON request and returns a JSON response. */
    public static native String invoke(String requestJSON);

    /**
     * Probes the Hray Route12 cutoff path with the installed dialer
     * controller and resolver. Returns false for invalid input or timeout.
     */
    public static native boolean probeHrayRoute12(String address, long port, String streamJSON);

    public static native void registerDialerController(DialerController controller);

    public static native void registerListenerController(DialerController controller);

    /**
     * Registers the per-app process resolver. Passing null unregisters it.
     * Below Android API 30 the native /proc fallback is used first.
     */
    public static native void registerProcessFinder(ProcessFinder finder, long sdkVersion);

    /** Restores the resolver active before setDNS. */
    public static native void resetDNS();

    /**
     * Installs a VPN-aware resolver for system/DNS lookups, using server
     * formatted as an IP endpoint (e.g. 8.8.8.8:53 or [2001:4860:4860::8888]:53).
     */
    public static native void setDNS(DialerController controller, String server) throws Exception;
}
