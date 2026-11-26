package com.sap.adt.mcp.sap;

import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * What one SAP system offers through ADT, read from {@code GET /sap/bc/adt/discovery} (Accept
 * {@code application/atomsvc+xml}): the collection paths and the content types each collection accepts.
 *
 * <p>Discovery fails closed. If the request fails, the answer is not a usable service document or the thread is
 * interrupted, {@link #discover} returns {@link #none()}, for which {@link #has} is always false, so tools that
 * declare {@code requiredCollections()} are not registered. Tools without that declaration (the original 15) never
 * depend on discovery.</p>
 */
public final class AdtCapabilities {

    public static final String DISCOVERY_PATH = "/sap/bc/adt/discovery";
    public static final String DISCOVERY_ACCEPT = "application/atomsvc+xml";
    private static final String ADT_BASE = "/sap/bc/adt/";
    private static final int MAX_BODY_CHARS = 8 * 1024 * 1024;
    private static final Pattern VERSIONED = Pattern.compile("^(.*)\\.v(\\d+)(\\+.*)?$");
    private static final AdtCapabilities NONE = new AdtCapabilities(Map.of());

    private final Map<String, List<String>> collections;

    private AdtCapabilities(Map<String, List<String>> collections) {
        this.collections = collections;
    }

    /** No discovery result: nothing is available. */
    public static AdtCapabilities none() {
        return NONE;
    }

    /** @param collections collection path (any spelling {@link #normalize} accepts) to accepted content types */
    public static AdtCapabilities of(Map<String, List<String>> collections) {
        Map<String, List<String>> copy = new LinkedHashMap<>();
        collections.forEach((path, types) -> copy.put(normalize(path), List.copyOf(types)));
        return copy.isEmpty() ? NONE : new AdtCapabilities(Collections.unmodifiableMap(copy));
    }

    /**
     * Reads the discovery document through the project's session. Never throws: any failure, including a non-200
     * answer, gives {@link #none()}. An interrupt is restored on the thread.
     */
    public static AdtCapabilities discover(AdtRestClient client) {
        try {
            HttpResponse<String> response = client.get(DISCOVERY_PATH, DISCOVERY_ACCEPT);
            String body = response.body();
            if (response.statusCode() != 200 || body == null || body.length() > MAX_BODY_CHARS) return NONE;
            return AdtDiscoveryParser.parse(body);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return NONE;
        } catch (Exception e) {
            return NONE;
        }
    }

    /** Whether discovery listed a usable collection at all. */
    public boolean isDiscovered() {
        return !collections.isEmpty();
    }

    /** Whether the system lists this collection, for example {@code /sap/bc/adt/cts/transportrequests}. */
    public boolean has(String collectionPath) {
        return collectionPath != null && collections.containsKey(normalize(collectionPath));
    }

    /** The content types the collection accepts, in discovery order; empty if unknown. */
    public List<String> acceptedTypes(String collectionPath) {
        if (collectionPath == null) return List.of();
        return collections.getOrDefault(normalize(collectionPath), List.of());
    }

    /**
     * The content type to use for a collection. The fallback wins when discovery lists it (or lists nothing for the
     * collection). Otherwise the highest version of the same type family, e.g. a discovery that only knows
     * {@code ...domains.v2+xml} replaces a fallback of {@code ...domains.v1+xml}; failing that, the first listed type.
     */
    public String contentTypeFor(String collectionPath, String fallback) {
        List<String> accepted = acceptedTypes(collectionPath);
        if (accepted.isEmpty()) return fallback;
        if (fallback != null) {
            for (String type : accepted) if (type.equalsIgnoreCase(fallback)) return fallback;
            String best = null;
            int bestVersion = -1;
            for (String type : accepted) {
                int version = sameFamilyVersion(fallback, type);
                if (version > bestVersion) {
                    best = type;
                    bestVersion = version;
                }
            }
            if (best != null) return best;
        }
        return accepted.get(0);
    }

    private static int sameFamilyVersion(String fallback, String candidate) {
        Matcher wanted = VERSIONED.matcher(fallback);
        Matcher found = VERSIONED.matcher(candidate);
        if (!wanted.matches() || !found.matches() || !wanted.group(1).equalsIgnoreCase(found.group(1))) return -1;
        return Integer.parseInt(found.group(2));
    }

    /** Lower-case path without scheme, host, query, fragment or trailing slash; relative paths are under /sap/bc/adt. */
    static String normalize(String href) {
        String path = href.trim();
        int scheme = path.indexOf("://");
        if (scheme > 0) {
            int slash = path.indexOf('/', scheme + 3);
            path = slash < 0 ? "/" : path.substring(slash);
        }
        int cut = path.length();
        for (char stop : new char[] { '?', '#' }) {
            int index = path.indexOf(stop);
            if (index >= 0) cut = Math.min(cut, index);
        }
        path = path.substring(0, cut);
        if (!path.startsWith("/")) path = ADT_BASE + path;
        while (path.length() > 1 && path.endsWith("/")) path = path.substring(0, path.length() - 1);
        return path.toLowerCase(Locale.ROOT);
    }

    /**
     * Keeps one successful discovery per destination key (project and destination name). A failure is not cached, so
     * the next call asks again, and {@link #invalidate} drops an entry when the project reconnects.
     */
    public static final class Cache {
        private final Map<String, AdtCapabilities> byDestination = new ConcurrentHashMap<>();

        public AdtCapabilities get(String destinationKey, AdtRestClient client) {
            return getOrDiscover(destinationKey, () -> discover(client));
        }

        AdtCapabilities getOrDiscover(String destinationKey, Supplier<AdtCapabilities> discovery) {
            AdtCapabilities cached = byDestination.get(destinationKey);
            if (cached != null) return cached;
            AdtCapabilities found = discovery.get();
            if (found.isDiscovered()) byDestination.put(destinationKey, found);
            return found;
        }

        public void invalidate(String destinationKey) {
            byDestination.remove(destinationKey);
        }

        public List<String> keys() {
            return new ArrayList<>(byDestination.keySet());
        }
    }
}
