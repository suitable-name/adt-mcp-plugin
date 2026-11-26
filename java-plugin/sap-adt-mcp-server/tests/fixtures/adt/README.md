# ADT fixtures

Request and response pairs for the Java harnesses (`tests/*Regression.java`). `support/FakeAdtRestClient`
(`tests/support`) replays them without SAP or network and records what a tool sends.

## Layout

```
tests/fixtures/adt/<area>/<operation>.request.headers     what the client sent (method, path, headers)
tests/fixtures/adt/<area>/<operation>.request.xml         request body (omit for GET)
tests/fixtures/adt/<area>/<operation>.response.headers    status and response headers
tests/fixtures/adt/<area>/<operation>.response.xml        response body
```

`<area>` is one of `discovery`, `transports`, `ddic`, `messageclass`, `auth`, `refactoring`, `tabu`, `datapreview`,
`errors`. `<operation>` is a verb and an object, for example `create_domain`, `list_transport_requests`.
A synthetic stand-in carries `_SYNTHETIC` at the end of the operation name (`get_domain_SYNTHETIC`). When a real
capture arrives, add it under the name without the suffix, switch the harness over and remove the synthetic one.
The `errors/` fixtures are owned by the error passthrough work and use a flat naming of their own.

## Header files

One `Name: value` per line. Blank lines and lines starting with `#` are ignored.

- `.request.headers`: the pseudo headers `Method:` (GET, POST, PUT, DELETE) and `Path:` (path with query string, as
  sent, for example `/sap/bc/adt/cts/transportrequests?user=NAME&targets=true`), then the real headers that matter
  (`Accept`, `Content-Type`, `X-sap-adt-sessiontype`). Leave out cookies, `Authorization`, `X-CSRF-Token`.
- `.response.headers`: the pseudo header `Status:` (default 200), then the response headers that matter, at least
  `Content-Type`.

## Using them

```java
FakeAdtRestClient sap = new FakeAdtRestClient("DEVELOPER");
sap.replay(fixtureRoot, "ddic", "get_domain_SYNTHETIC");        // route = recorded method + path
sap.on("PUT", "/sap/bc/adt/ddic/domains/zdom_test*").reply(200, "");   // or script by hand
// ... run the tool ...
sap.requests();   // method, path, headers, body of every request
FakeAdtRestClient.compact(sap.last().body()).equals(FakeAdtRestClient.compact(fixture.requestBody()));
```

A non-2xx status makes the fake throw `AdtHttpException` like the real client. An unrouted request is answered with
404. Compare bodies with `compact` (whitespace between tags removed), never byte for byte.

## Rules

- Replace user names, system IDs, hosts, client numbers, e-mail addresses and transport numbers before saving
  (see `docs/adt-capture-guide.md`). Use `DEVELOPER`, `ZZZ`, `ZZZK900001` and `ZDOM_TEST` style names.
- Never commit lock handles, CSRF tokens, cookies or `Authorization` headers.
- Keep bodies as captured otherwise: do not reformat, because the tests check that unknown elements survive.
