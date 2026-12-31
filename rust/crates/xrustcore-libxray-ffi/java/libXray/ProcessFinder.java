package libXray;

/**
 * Resolves the Android UID owning a local TCP/UDP connection.
 *
 * <p>Signature-compatible with the gomobile-generated libXray interface.
 */
public interface ProcessFinder {
    /**
     * Returns the owning UID, or -1 when unknown.
     *
     * <p>`srcIP`/`destIP` are numeric addresses; ports are 0..65535.
     */
    long findProcessByConnection(String network, String srcIP, long srcPort, String destIP, long destPort);
}
