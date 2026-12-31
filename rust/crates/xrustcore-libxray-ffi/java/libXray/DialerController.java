package libXray;

/**
 * Receives file descriptors that must be protected by the Android VPN
 * (VpnService.protect) before they are connected or listened on.
 *
 * <p>Signature-compatible with the gomobile-generated libXray interface.
 */
public interface DialerController {
    boolean protectFd(long p0);
}
