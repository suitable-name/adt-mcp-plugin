package com.sap.adt.mcp.testsupport;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

import javax.net.ssl.SSLSession;

import com.sap.adt.mcp.sap.AdtHttpException;
import com.sap.adt.mcp.sap.AdtRestClient;

/**
 * An {@link AdtRestClient} for harnesses: it replays scripted answers or fixture files and records every request
 * (method, path with query, headers, body). Like the real client it throws {@link AdtHttpException} for a non-2xx
 * answer. A request with no matching route is recorded and answered with a 404. Fixture format: see
 * tests/fixtures/adt/README.md.
 */
public final class FakeAdtRestClient extends AdtRestClient {

    /** One recorded request. Header names are kept as sent; {@link #header} compares case-insensitively. */
    public record Request(String method, String path, Map<String, String> headers, String body) {
        public String pathOnly() {
            int query = path.indexOf('?');
            return query < 0 ? path : path.substring(0, query);
        }

        public String header(String name) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                if (entry.getKey().equalsIgnoreCase(name)) return entry.getValue();
            }
            return null;
        }

        /** The one-line form used to compare request logs. */
        public String line() {
            return method + " " + path + " " + new TreeMap<>(headers) + " [" + body + "]";
        }
    }

    /** One fixture pair: the captured request (if any) and its response. */
    public record Fixture(String requestMethod, String requestPath, Map<String, String> requestHeaders,
            String requestBody, int status, Map<String, String> responseHeaders, String responseBody) {}

    private record Answer(int status, String body, Map<String, String> headers, Exception failure) {}

    /** A route answers its scripted replies in order and repeats the last one. */
    public final class Route {
        private final String method;
        private final String path;
        private final List<Answer> answers = new ArrayList<>();
        private int next;

        private Route(String method, String path) {
            this.method = method;
            this.path = path;
        }

        public Route reply(int status, String body) {
            answers.add(new Answer(status, body, Map.of(), null));
            return this;
        }

        public Route reply(int status, String body, Map<String, String> headers) {
            answers.add(new Answer(status, body, headers, null));
            return this;
        }

        public Route reply(Fixture fixture) {
            answers.add(new Answer(fixture.status(), fixture.responseBody(), fixture.responseHeaders(), null));
            return this;
        }

        public Route fail(Exception failure) {
            answers.add(new Answer(0, null, Map.of(), failure));
            return this;
        }

        private boolean matches(String requestMethod, String requestPath) {
            if (!method.equalsIgnoreCase(requestMethod)) return false;
            if (path.endsWith("*")) return requestPath.startsWith(path.substring(0, path.length() - 1));
            return path.equals(requestPath);
        }

        private Answer take() {
            Answer answer = answers.get(Math.min(next, answers.size() - 1));
            next++;
            return answer;
        }
    }

    private final List<Request> requests = new ArrayList<>();
    private final List<Route> routes = new ArrayList<>();
    private final String user;

    public FakeAdtRestClient(String user) {
        this.user = user;
    }

    /** @param path the full path with query, or a prefix ending in {@code *} */
    public Route on(String method, String path) {
        Route route = new Route(method, path);
        routes.add(route);
        return route;
    }

    /** Routes the fixture's recorded method and path to its response. */
    public Route replay(Path root, String area, String operation) throws IOException {
        Fixture fixture = load(root, area, operation);
        if (fixture.requestMethod() == null || fixture.requestPath() == null) {
            throw new IOException("The fixture " + area + "/" + operation + " has no request headers file.");
        }
        return on(fixture.requestMethod(), fixture.requestPath()).reply(fixture);
    }

    public List<Request> requests() {
        return List.copyOf(requests);
    }

    public Request last() {
        return requests.get(requests.size() - 1);
    }

    /** The request lines, for comparing two runs. */
    public List<String> log() {
        List<String> lines = new ArrayList<>();
        requests.forEach(request -> lines.add(request.line()));
        return lines;
    }

    /** Reads {@code <area>/<operation>.request.*} and {@code .response.*} below the fixture root. */
    public static Fixture load(Path root, String area, String operation) throws IOException {
        Path dir = root.resolve(area);
        Path requestHeaders = dir.resolve(operation + ".request.headers");
        Path responseHeaders = dir.resolve(operation + ".response.headers");
        Map<String, String> request = new LinkedHashMap<>();
        Map<String, String> response = new LinkedHashMap<>();
        if (Files.exists(requestHeaders)) readHeaders(requestHeaders, request);
        readHeaders(responseHeaders, response);
        String method = request.remove("Method");
        String path = request.remove("Path");
        int status = response.containsKey("Status") ? Integer.parseInt(response.remove("Status")) : 200;
        return new Fixture(method, path, request, text(dir.resolve(operation + ".request.xml")), status, response,
                text(dir.resolve(operation + ".response.xml")));
    }

    private static String text(Path file) throws IOException {
        return Files.exists(file) ? Files.readString(file, StandardCharsets.UTF_8) : "";
    }

    private static void readHeaders(Path file, Map<String, String> into) throws IOException {
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            if (line.isBlank() || line.startsWith("#")) continue;
            int colon = line.indexOf(':');
            if (colon <= 0) throw new IOException("Bad header line in " + file.getFileName());
            into.put(line.substring(0, colon).trim(), line.substring(colon + 1).trim());
        }
    }

    /** Removes the whitespace between tags, so a recorded body and a generated one compare equal. */
    public static String compact(String xml) {
        return xml.replaceAll(">\\s+<", "><").trim();
    }

    @Override
    public void login() {}

    @Override
    public boolean isLoggedIn() {
        return true;
    }

    @Override
    public String getUsername() {
        return user;
    }

    @Override
    public HttpResponse<String> get(String path, String accept) throws Exception {
        Map<String, String> headers = new LinkedHashMap<>();
        if (accept != null) headers.put("Accept", accept);
        return answer("GET", path, headers, "");
    }

    @Override
    public HttpResponse<String> postWithHeaders(String path, String body, String contentType, String accept,
            Map<String, String> extraHeaders) throws Exception {
        Map<String, String> headers = new LinkedHashMap<>();
        if (contentType != null) headers.put("Content-Type", contentType);
        if (accept != null) headers.put("Accept", accept);
        headers.putAll(extraHeaders);
        return answer("POST", path, headers, body);
    }

    @Override
    public HttpResponse<String> putWithHeaders(String path, String body, String contentType,
            Map<String, String> extraHeaders) throws Exception {
        Map<String, String> headers = new LinkedHashMap<>();
        if (contentType != null) headers.put("Content-Type", contentType);
        headers.putAll(extraHeaders);
        return answer("PUT", path, headers, body);
    }

    @Override
    public HttpResponse<String> delete(String path) throws Exception {
        return answer("DELETE", path, Map.of(), "");
    }

    private HttpResponse<String> answer(String method, String path, Map<String, String> headers, String body)
            throws Exception {
        requests.add(new Request(method, path, Map.copyOf(headers), body));
        for (Route route : routes) {
            if (!route.matches(method, path)) continue;
            Answer answer = route.take();
            if (answer.failure() != null) throw answer.failure();
            if (answer.status() < 200 || answer.status() > 299) {
                String type = answer.headers().entrySet().stream()
                        .filter(e -> e.getKey().equalsIgnoreCase("Content-Type")).map(Map.Entry::getValue)
                        .findFirst().orElse("");
                throw new AdtHttpException(answer.status(), method, path, type, answer.body());
            }
            return new Reply(answer.status(), answer.body(), answer.headers());
        }
        throw new AdtHttpException(404, method, path, "text/plain", "No scripted reply.");
    }

    private record Reply(int statusCode, String body, Map<String, String> responseHeaders)
            implements HttpResponse<String> {
        public HttpRequest request() {
            throw new UnsupportedOperationException();
        }

        public HttpHeaders headers() {
            Map<String, List<String>> map = new LinkedHashMap<>();
            responseHeaders.forEach((name, value) -> map.put(name.toLowerCase(Locale.ROOT), List.of(value)));
            return HttpHeaders.of(map, (name, value) -> true);
        }

        public URI uri() {
            return URI.create("https://unused.invalid");
        }

        public HttpClient.Version version() {
            return HttpClient.Version.HTTP_1_1;
        }

        public Optional<SSLSession> sslSession() {
            return Optional.empty();
        }

        public Optional<HttpResponse<String>> previousResponse() {
            return Optional.empty();
        }
    }
}
