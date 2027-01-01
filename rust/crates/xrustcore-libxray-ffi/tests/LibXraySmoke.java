import java.io.DataInputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.atomic.AtomicInteger;
import libXray.DialerController;
import libXray.LibXray;

/** Host JVM smoke test for the JNI/JNA boundary (not shipped in the AAR). */
public final class LibXraySmoke {
    public static void main(String[] args) throws Exception {
        if (LibXray.LibXrayAPIVersion != 3L) throw new AssertionError("api version");

        String version = LibXray.invoke("{\"apiVersion\":3,\"method\":\"xrayVersion\"}");
        if (!version.contains("\"success\":true") || !version.contains("\"version\":")) {
            throw new AssertionError("xrayVersion: " + version);
        }
        String bad = LibXray.invoke("{\"apiVersion\":2,\"method\":\"xrayVersion\"}");
        if (!bad.contains("\"success\":false") || !bad.contains("unsupported apiVersion")) {
            throw new AssertionError("bad apiVersion: " + bad);
        }
        String nullRequest = LibXray.invoke(null);
        if (!nullRequest.equals("{\"success\":false,\"data\":null,\"error\":\"unexpected end of JSON input\"}")) {
            throw new AssertionError("null invoke request: " + nullRequest);
        }
        String ports = LibXray.invoke(
                "{\"apiVersion\":3,\"method\":\"getFreePorts\",\"payload\":{\"count\":2,\"excludePorts\":[1]}}");
        if (!ports.contains("\"success\":true") || !ports.contains("\"ports\":")) {
            throw new AssertionError("getFreePorts: " + ports);
        }
        String testConfig = "{\"outbounds\":[{\"protocol\":\"freedom\",\"tag\":\"direct\"}]}";
        String testRequest = "{\"apiVersion\":3,\"method\":\"testXray\",\"payload\":{\"xrayJson\":"
                + JSONObjectQuote(testConfig) + "}}";
        String tested = LibXray.invoke(testRequest);
        if (!tested.contains("\"success\":true") || !tested.contains("\"data\":{}")) {
            throw new AssertionError("testXray: " + tested);
        }

        String runRequest = "{\"apiVersion\":3,\"method\":\"runXray\",\"payload\":{\"xrayJson\":"
                + JSONObjectQuote(testConfig) + "}}";
        String running = LibXray.invoke(runRequest);
        if (!running.contains("\"success\":true")) throw new AssertionError("runXray: " + running);
        String state = LibXray.invoke("{\"apiVersion\":3,\"method\":\"getXrayState\"}");
        if (!state.contains("\"running\":true")) throw new AssertionError("state: " + state);
        String duplicate = LibXray.invoke(runRequest);
        if (!duplicate.contains("\"success\":false") || !duplicate.contains("already running")) {
            throw new AssertionError("duplicate run: " + duplicate);
        }
        String stopped = LibXray.invoke("{\"apiVersion\":3,\"method\":\"stopXray\",\"payload\":{}}");
        if (!stopped.contains("\"success\":true")) throw new AssertionError("stopXray: " + stopped);
        String stoppedState = LibXray.invoke("{\"apiVersion\":3,\"method\":\"getXrayState\"}");
        if (!stoppedState.contains("\"running\":false")) throw new AssertionError("state: " + stoppedState);

        checkSocketCallbacks();

        DialerController controller = fd -> true;
        try {
            LibXray.setDNS(controller, "not-an-endpoint");
            throw new AssertionError("setDNS accepted invalid endpoint");
        } catch (Exception expected) {
            if (!expected.getMessage().contains("invalid DNS server")) throw expected;
        }
        try {
            LibXray.setDNS(null, "127.0.0.1:53");
            throw new AssertionError("setDNS accepted null controller");
        } catch (Exception expected) {
            if (!"dns dialer controller is nil".equals(expected.getMessage())) throw expected;
        }
        LibXray.setDNS(controller, "[::1]:53");
        LibXray.resetDNS();

        String probe = LibXray.invoke("{\"apiVersion\":3,\"method\":\"xrayVersion\"}");
        if (LibXray.probeHrayRoute12("127.0.0.1", 1, "{}")) {
            throw new AssertionError("probeHrayRoute12 accepted missing route12 config");
        }
        System.out.println("LIBXRAY_JNI_SMOKE_OK version=" + probe);
    }

    private static void checkSocketCallbacks() throws Exception {
        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        int proxyPort;
        try (ServerSocket reserve = new ServerSocket(0, 1, loopback)) {
            proxyPort = reserve.getLocalPort();
        }
        AtomicInteger listeners = new AtomicInteger();
        AtomicInteger dials = new AtomicInteger();
        AtomicInteger finds = new AtomicInteger();
        try (ServerSocket origin = new ServerSocket(0, 1, loopback)) {
            int originPort = origin.getLocalPort();
            origin.setSoTimeout(3000);
            LibXray.registerListenerController(fd -> fd >= 0 && listeners.incrementAndGet() > 0);
            LibXray.registerDialerController(fd -> {
                if (dials.incrementAndGet() == 1) throw new IllegalStateException("protect failed");
                return fd >= 0;
            });
            LibXray.registerProcessFinder((network, source, sourcePort, target, targetPort) -> {
                if (!"tcp".equals(network) || !loopback.getHostAddress().equals(source)
                        || sourcePort <= 0 || !source.equals(target) || targetPort != originPort) {
                    return -1L;
                }
                finds.incrementAndGet();
                return 12345L;
            }, 34L);
            String config = "{\"inbounds\":[{\"listen\":\"127.0.0.1\",\"port\":" + proxyPort
                    + ",\"protocol\":\"socks\"}],\"outbounds\":["
                    + "{\"tag\":\"block\",\"protocol\":\"blackhole\"},"
                    + "{\"tag\":\"direct\",\"protocol\":\"freedom\"}],\"routing\":{\"rules\":["
                    + "{\"process\":[\"12345\"],\"outboundTag\":\"direct\"}]}}";
            String running = LibXray.invoke("{\"apiVersion\":3,\"method\":\"runXray\",\"payload\":{\"xrayJson\":"
                    + JSONObjectQuote(config) + "}}");
            if (!running.contains("\"success\":true")) throw new AssertionError(running);
            if (listeners.get() == 0) throw new AssertionError("listener callback was not called");

            try (Socket client = new Socket(loopback, proxyPort)) {
                if (socksConnect(client, originPort) == 0) {
                    throw new AssertionError("a protectFd exception let the dial succeed");
                }
            }
            try (Socket client = new Socket(loopback, proxyPort)) {
                if (socksConnect(client, originPort) != 0) throw new AssertionError("protected dial failed");
                try (Socket accepted = origin.accept()) {
                    accepted.getOutputStream().write(42);
                    if (client.getInputStream().read() != 42) throw new AssertionError("relay failed");
                }
            }
            if (dials.get() != 2 || finds.get() != 2) {
                throw new AssertionError("dials=" + dials.get() + " finds=" + finds.get());
            }
        } finally {
            LibXray.invoke("{\"apiVersion\":3,\"method\":\"stopXray\"}");
            LibXray.registerProcessFinder(null, 0L);
            LibXray.registerDialerController(null);
            LibXray.registerListenerController(null);
        }
    }

    private static int socksConnect(Socket socket, int port) throws Exception {
        socket.setSoTimeout(3000);
        DataInputStream input = new DataInputStream(socket.getInputStream());
        socket.getOutputStream().write(new byte[]{5, 1, 0});
        if (input.readUnsignedShort() != 0x0500) throw new AssertionError("SOCKS negotiation");
        socket.getOutputStream().write(new byte[]{5, 1, 0, 1, 127, 0, 0, 1,
                (byte) (port >> 8), (byte) port});
        byte[] response = new byte[10];
        input.readFully(response);
        if (response[0] != 5 || response[3] != 1) throw new AssertionError("SOCKS response");
        return response[1];
    }

    private static String JSONObjectQuote(String value) {
        StringBuilder out = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '\\') out.append("\\\\");
            else if (c == '"') out.append("\\\"");
            else if (c == '\n') out.append("\\n");
            else out.append(c);
        }
        return out.append('"').toString();
    }
}
