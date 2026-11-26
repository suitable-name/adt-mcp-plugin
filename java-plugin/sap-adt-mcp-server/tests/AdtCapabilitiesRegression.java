package com.sap.adt.mcp.sap;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import com.sap.adt.mcp.testsupport.FakeAdtRestClient;

/**
 * Source-level harness for ADT discovery. Pass the fixture root (tests/fixtures/adt) as the only argument.
 * Covers parsing, lookups, content type selection, fail-closed behaviour and the per-destination cache.
 */
public final class AdtCapabilitiesRegression {

    public static void main(String[] args) throws Exception {
        check(args.length == 1, "Pass tests/fixtures/adt as the only argument.");
        Path root = Path.of(args[0]);

        // Discovery asks once, with the documented path and Accept header.
        FakeAdtRestClient sap = new FakeAdtRestClient("DEVELOPER");
        sap.replay(root, "discovery", "get_discovery_SYNTHETIC");
        AdtCapabilities caps = AdtCapabilities.discover(sap);
        check(sap.requests().size() == 1, "One discovery request.");
        check(sap.last().method().equals("GET") && sap.last().path().equals("/sap/bc/adt/discovery"), "Discovery path.");
        check("application/atomsvc+xml".equals(sap.last().header("accept")), "Discovery Accept header.");

        check(caps.isDiscovered(), "Discovered.");
        check(caps.has("/sap/bc/adt/cts/transportrequests"), "Transport organizer listed.");
        check(caps.has("/sap/bc/adt/cts/transportrequests/"), "Trailing slash ignored.");
        check(caps.has("/SAP/BC/ADT/CTS/TransportRequests?user=X"), "Case and query ignored.");
        check(caps.has("https://host:44300/sap/bc/adt/ddic/domains"), "Host ignored.");
        check(!caps.has("/sap/bc/adt/ddic/lockobjects/sources"), "Unlisted collection is missing.");
        check(!caps.has("/sap/bc/adt/cts"), "No prefix matching.");
        check(!caps.has(null), "Null path.");
        check(caps.acceptedTypes("/sap/bc/adt/ddic/domains")
                .equals(List.of("application/vnd.sap.adt.domains.v1+xml", "application/vnd.sap.adt.domains.v2+xml")),
                "Accepted types in discovery order.");
        check(caps.acceptedTypes("/sap/bc/adt/nothing").isEmpty(), "Unknown collection has no types.");

        // Content type: fallback if listed, same family highest version, unknown family first listed, no entry fallback.
        check(caps.contentTypeFor("/sap/bc/adt/ddic/domains", "application/vnd.sap.adt.domains.v1+xml")
                .equals("application/vnd.sap.adt.domains.v1+xml"), "Listed fallback is kept.");
        check(caps.contentTypeFor("/sap/bc/adt/ddic/dataelements", "application/vnd.sap.adt.dataelements.v1+xml")
                .equals("application/vnd.sap.adt.dataelements.v2+xml"), "Newer version of the same family wins.");
        check(caps.contentTypeFor("/sap/bc/adt/aps/iam/suso", "application/x-fallback")
                .equals("application/vnd.sap.adt.blues.v1+xml"), "Unknown family takes the first listed type.");
        check(caps.contentTypeFor("/sap/bc/adt/missing", "application/x-fallback").equals("application/x-fallback"),
                "Fallback without an entry.");
        check(caps.contentTypeFor("/sap/bc/adt/cts/transports", "application/vnd.sap.adt.CreateCorrectionRequest.v1+xml")
                .equals("application/vnd.sap.adt.CreateCorrectionRequest.v1+xml"), "Second listed fallback.");

        // Fail closed: HTTP errors, wrong answers, bad XML, DTDs, interrupts.
        FakeAdtRestClient denied = new FakeAdtRestClient("DEVELOPER");
        denied.on("GET", "/sap/bc/adt/discovery").reply(403, "forbidden");
        assertNone(AdtCapabilities.discover(denied), "403");
        assertNone(AdtCapabilities.discover(new FakeAdtRestClient("DEVELOPER")), "unrouted (404)");
        assertNone(discoverWith(204, ""), "empty answer");
        assertNone(discoverWith(200, "<html>login</html>"), "not a service document");
        assertNone(discoverWith(200, "<app:service xmlns:app=\"http://www.w3.org/2007/app\"/>"), "no collections");
        assertNone(discoverWith(200, "<app:service xmlns:app=\"http://www.w3.org/2007/app\""), "malformed");
        assertNone(discoverWith(200, "<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]>"
                + "<app:service xmlns:app=\"http://www.w3.org/2007/app\"><app:workspace>"
                + "<app:collection href=\"/sap/bc/adt/x\"/></app:workspace></app:service>"), "DTD refused");
        FakeAdtRestClient io = new FakeAdtRestClient("DEVELOPER");
        io.on("GET", "/sap/bc/adt/discovery").fail(new IOException("connection reset"));
        assertNone(AdtCapabilities.discover(io), "IOException");
        FakeAdtRestClient interrupted = new FakeAdtRestClient("DEVELOPER");
        interrupted.on("GET", "/sap/bc/adt/discovery").fail(new InterruptedException());
        assertNone(AdtCapabilities.discover(interrupted), "interrupt");
        check(Thread.interrupted(), "The interrupt flag is restored.");
        check(!AdtCapabilities.none().has("/sap/bc/adt/oo/classes"), "none() has nothing.");
        check(!AdtCapabilities.none().isDiscovered(), "none() is not discovered.");

        // Relative hrefs and duplicate collections.
        AdtCapabilities relative = AdtCapabilities.of(Map.of("cts/transportrequests", List.of("a/b")));
        check(relative.has("/sap/bc/adt/cts/transportrequests"), "A relative href is placed under /sap/bc/adt.");

        // The cache asks once per destination, keeps successes only and can be invalidated.
        AdtCapabilities.Cache cache = new AdtCapabilities.Cache();
        FakeAdtRestClient counted = new FakeAdtRestClient("DEVELOPER");
        counted.replay(root, "discovery", "get_discovery_SYNTHETIC");
        check(cache.get("S2D/100", counted).has("/sap/bc/adt/ddic/domains"), "Cache miss discovers.");
        cache.get("S2D/100", counted);
        check(counted.requests().size() == 1, "The second call is served from the cache.");
        cache.get("S2D/200", counted);
        check(counted.requests().size() == 2, "Another destination discovers again.");
        cache.invalidate("S2D/100");
        cache.get("S2D/100", counted);
        check(counted.requests().size() == 3, "Invalidation forces a new discovery.");
        AdtCapabilities.Cache failing = new AdtCapabilities.Cache();
        FakeAdtRestClient down = new FakeAdtRestClient("DEVELOPER");
        down.on("GET", "/sap/bc/adt/discovery").reply(500, "x").reply(200, discoveryBody(root));
        check(!failing.get("S2D/100", down).isDiscovered(), "Failure is returned.");
        check(failing.get("S2D/100", down).isDiscovered(), "A failure is not cached; the next call retries.");

        System.out.println("AdtCapabilitiesRegression passed");
    }

    private static String discoveryBody(Path root) throws Exception {
        return FakeAdtRestClient.load(root, "discovery", "get_discovery_SYNTHETIC").responseBody();
    }

    private static AdtCapabilities discoverWith(int status, String body) {
        FakeAdtRestClient sap = new FakeAdtRestClient("DEVELOPER");
        sap.on("GET", "/sap/bc/adt/discovery").reply(status, body);
        return AdtCapabilities.discover(sap);
    }

    private static void assertNone(AdtCapabilities caps, String what) {
        check(!caps.isDiscovered() && !caps.has("/sap/bc/adt/oo/classes"), "Fail closed on " + what + ".");
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
