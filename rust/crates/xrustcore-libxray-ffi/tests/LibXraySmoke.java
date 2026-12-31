import java.util.concurrent.atomic.AtomicInteger;
import libXray.DialerController;
import libXray.LibXray;
import libXray.ProcessFinder;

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

        final AtomicInteger protected_fds = new AtomicInteger();
        DialerController controller = fd -> {
            protected_fds.incrementAndGet();
            return true;
        };
        LibXray.registerDialerController(controller);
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

        LibXray.registerProcessFinder(new ProcessFinder() {
            @Override
            public long findProcessByConnection(String network, String srcIP, long srcPort,
                                                String destIP, long destPort) {
                return 12345L;
            }
        }, 34L);
        LibXray.registerProcessFinder(null, 0L);

        try {
            LibXray.setDNS(controller, "not-an-endpoint");
            throw new AssertionError("setDNS accepted invalid endpoint");
        } catch (Exception expected) {
            // Expected for invalid DNS input.
        }
        LibXray.registerDialerController(null);
        LibXray.resetDNS();

        String probe = LibXray.invoke("{\"apiVersion\":3,\"method\":\"xrayVersion\"}");
        if (LibXray.probeHrayRoute12("127.0.0.1", 1, "{}")) {
            throw new AssertionError("probeHrayRoute12 accepted missing route12 config");
        }
        System.out.println("LIBXRAY_JNI_SMOKE_OK protected_fds=" + protected_fds.get()
                + " version=" + probe);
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
