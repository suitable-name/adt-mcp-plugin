# Verification and Troubleshooting

Use a development SAP system, two packages with known objects, a disposable writable object, a test desktop profile, and an Eclipse workspace with SAP ADT and the rebuilt plugin. The relay uses the SAP identity of the explicitly selected ADT project. Record the SAP release and ADT object types used when accepting a deployment. A mock Eclipse bridge can check the wire protocol. Only a real SAP system can confirm the project authentication, session lifecycle, package metadata, and write behavior available on that release. The manual checks below are acceptance procedures, not a record of completed live SAP validation.

## Build and Automated Checks

Run from the checkout root in PowerShell 7. The first Cargo command resolves a lockfile for a fresh checkout. Once it exists, use the same lockfile for all acceptance runs.

```powershell
cargo +1.99 check --workspace --all-targets
cargo +1.99 test --locked --workspace --all-targets --all-features && cargo +1.99 clippy --locked --workspace --all-targets --all-features -- -D warnings -D clippy::pedantic -D clippy::nursery
cargo +1.99 build --locked --workspace --bins
```

The workspace tests exercise certificate and token handling, policy intersections, session ownership, and the desktop stdio path. The link parser is checked against the shared `link-vectors.json`. The desktop integration test uses a local pseudo-terminal for the operator (it mints links with **N**), `enroll --link` for desktops, `/claim` with the link's token for Eclipse identities, `issue-link` for the headless server, and loopback TLS with a mock Eclipse bridge. Allow the test process to start child processes and bind loopback ports.

### Eclipse Plugin Build

The Eclipse build uses Maven 3.10.0, Tycho 5.0.4, and JDK 21. The plugin targets Java 17. These PowerShell commands select the Maven and JDK installations directly on the development workstation. Adjust the two installation paths if yours differ. The first run needs access to Maven Central, the Eclipse target repository, and SAP's public 2024-03 p2 repository for ADT dependencies. Install the result into Eclipse with SAP ADT available.

Keep the checked-in `java-plugin/sap-adt-mcp-server/.mvn/maven.config` in local and CI checkouts, including source archives that might otherwise omit hidden directories. It supplies the temporary `-Dmaven.resolver.validation=MILD` workaround for Tycho 5.0.4's nested JAR classifiers. The normal command below reads that reactor configuration. Remove the workaround when upgrading to a released Tycho containing the merged fix. [Tycho issue 6399](https://github.com/eclipse-tycho/tycho/issues/6399), [fix 6400](https://github.com/eclipse-tycho/tycho/pull/6400)

This build setting reduces coordinate validation to checking uninterpolated placeholders. It is scoped to the Eclipse Maven reactor; runtime TLS and relay authorization are unaffected. Use the configured build dependencies and keep the setting out of global Maven configuration. [Maven 3.10.0 release notes](https://maven.apache.org/docs/3.10.0/release-notes.html)

```powershell
$env:JAVA_HOME = Join-Path $env:USERPROFILE '.jdks/jbr-21.0.11'
$maven = Join-Path $env:LOCALAPPDATA 'Programs/apache-maven-3.10.0/bin/mvn.cmd'
$eclipseProject = 'java-plugin/sap-adt-mcp-server'
& $maven --version
& $maven -f "$eclipseProject/pom.xml" clean verify
```

Check the version banner for Maven 3.10.0 and your chosen JDK. A successful reactor build creates the update site in `com.sap.adt.mcp.server.site/target/repository` under the Eclipse project and a ZIP in the adjacent `target` directory. Install the site in the acceptance workspace before running the manual checks. [Eclipse update site guide](eclipse-update-site.md)

Tycho 5.0.4 may report that SAP JCo artifacts cannot be mapped to Maven Central coordinates. These dependencies resolve from SAP's p2 repository; a successful reactor build confirms their availability. This upstream mapping warning is separate from Java compilation warnings. Tycho's mapping configuration is not exposed in this release. [Tycho issue 6145](https://github.com/eclipse-tycho/tycho/issues/6145)

### All Java Harnesses

`java-plugin/sap-adt-mcp-server/tests/run-harnesses.sh` compiles and runs every standalone Java harness, 18 in all, and stops at the first failure. Run it from the repository root in Git Bash or WSL (or on Linux). `JAVA_HOME` must point at a JDK 17 or newer. It needs no Eclipse jars and no network, and it uses the bundled Gson. It ends with "All Java harnesses passed."

```bash
export JAVA_HOME=/path/to/jdk
bash java-plugin/sap-adt-mcp-server/tests/run-harnesses.sh
```

| Harness | Covers |
| --- | --- |
| `PackagePolicyRegression` | Package scopes, object identity, search filtering, lock ownership |
| `LocalPolicyRegression` | This Eclipse's permissions and their intersection with the relay's. Given `tests/policy-vectors.json` it also checks the shared agreement vectors (null, empty and explicit tool lists, default-enabled and default-disabled tools, read-only, package patterns, one or two layers); `policy::tests::layers_agree_with_the_plugin_on_the_shared_vectors` in `src/policy.rs` evaluates the same file, so Java and Rust cannot drift. A tool that is off by default must be listed in every layer |
| `LegacySwitchRegression` | **Allow unencrypted relay calls** |
| `RelayLinkRegression` | Enrollment and pairing links against `link-vectors.json` |
| `RelayEnrollmentRegression` | CA pinning in enrollment |
| `PairingRegression` | The plugin side of pairing |
| `StreamRequestsRegression` | The encrypted-stream MCP session and per-desktop permissions |
| `ErrorPassthroughRegression` | `AdtHttpException`, the ADT error parser, the error result shape and its 4 KiB cap, `outcome` per phase, the three `errors.detail` levels, the separate `errors.detail.unencrypted` key for legacy relay calls, plugin argument errors at each level, the preference rules. Reads the synthetic bodies in `tests/fixtures/adt/errors` |
| `ToolCatalogRegression` | The 15 tools against `resources/tools.json` (version 1 and 2, `defaultEnabled`, `risk`) |
| `TunnelProtocolRegression`, `InnerKeysRegression`, `InnerChannelRegression` | The end-to-end tunnel (see "Java Tunnel Harnesses") |
| `LocalEndpointRegression` | The local endpoint on a real loopback socket: every request check in order (path, method, `Host`, `Origin`, token, `Content-Type`, body size), the rate limit that never blocks a correct token, `local.requireToken` off (no token or a wrong one is served, the limiter is idle, `Host`, `Origin`, `Content-Type` and the size cap still apply, switching at runtime needs no restart), the port-in-use failure, legacy `initialize` for each version, `server/discover`, `-32020` and `-32022`, notifications, cancel, the deadline, a client that disconnects, the busy rule, stalled connections (valid headers, large `Content-Length`, no body, with and without a token) that must not starve the workers, the cap on waiting calls that keeps `ping`, `initialize`, `server/discover` and `tools/list` answerable, the 503 of a full queue, and the era rules (unsupported `MCP-Protocol-Version` header, legacy `_meta` version, a client's response object) |
| `ModeSwitchRegression` | Switching modes stops the other side, the endpoint stops when the project is lost, `local.allowed=false` blocks the start, auto-start, the mode and port settings, the read-only default of the Local endpoint profile, the token, `local.requireToken` (default true, admin lock, unparsable is true) and the command without a header |
| `AdtCapabilitiesRegression` (adt) | ADT discovery parsing, lookups, content type choice, failing closed |
| `ToolRegistryRegression` (adt) | The 15 original tools in their old order, and their names, descriptions and input schemas byte for byte against `tests/fixtures/adt/schemas/tool-schemas-baseline.json` (generated from the starting state; the new object types TTYP, ENQU, MSAG, AUTH, SUSO and NROB resolve only through `AdtUrlResolver.resolveExtendedObjectUrl`); discovery-dependent tools appear only when every required collection is listed |
| `AbstractWriteToolRegression` (adt) | The lock, write, activate, unlock sequence of `SetSourceTool` against the code it replaced: same results, same requests |
| `ObjectXmlRegression` (adt) | Read-modify-write of ADT object XML keeps elements the plugin does not model |

The four harnesses marked (adt) run through `run_adt` in the script: they use `tests/support/FakeAdtRestClient`, which replays the files under `tests/fixtures/adt` (discovery, ddic, errors). Those files carry `SYNTHETIC` in their names because they were built from the documented format. A real capture replaces each one; see [adt-capture-guide.md](adt-capture-guide.md), which also lists what the captures for the transport, DDIC, message class, authorization and change-package tools need. The Java classes of the Eclipse UI (`McpServerView`, the preference page) import Eclipse and SWT and are not compiled by the harnesses; their decisions live in `LocalModeController` and `PermissionsModel`, which are.

### Java Package-Policy Harness

Run this block in the same PowerShell session. The standalone harness uses an in-memory SAP client to exercise scope parsing, object identity, search filtering, rejection of unverified targets, and isolation and clearing of explicit lock ownership. Each run compiles into a fresh temporary directory with the selected JDK and bundled Gson. Successful completion produces exit code zero. This harness does not exercise the live ADT connection adapter or native login dialog.

```powershell
$plugin = Join-Path $eclipseProject 'com.sap.adt.mcp.server.plugin'
$gson = Join-Path $plugin 'gson-2.11.0.jar'
$classes = New-Item -ItemType Directory -Path (Join-Path $env:TEMP "sap-adt-policy-$([guid]::NewGuid())")
& "$env:JAVA_HOME/bin/javac.exe" --release 17 -cp $gson -sourcepath "$plugin/src" -d $classes.FullName "$eclipseProject/tests/PackagePolicyRegression.java"
if ($LASTEXITCODE -ne 0) { throw "Harness compilation failed with exit code $LASTEXITCODE." }
& "$env:JAVA_HOME/bin/java.exe" -ea -cp "$($classes.FullName);$gson" com.sap.adt.mcp.server.PackagePolicyRegression
if ($LASTEXITCODE -ne 0) { throw "The package-policy harness failed with exit code $LASTEXITCODE." }
```

### Java Local-Permissions Harness

Run this block from the checkout root in the same PowerShell session. It exercises the local Eclipse permissions and the plugin's role as the authority with in-memory SAP responses: a local read-only policy blocks a write the relay allows, a tool missing from `relayAllowedTools` is refused even when the relay forwarded it, local package patterns intersect with the relay's scopes, the lock flag makes the store read-only, and `RelayRequests` verifies the shared tool table when it is built. This harness and the package-policy harness read the table from `resources/tools.json` in the source tree (override with `-Dtools.json=<path>`) and need no Eclipse jars.

```powershell
$classes = New-Item -ItemType Directory -Path (Join-Path $env:TEMP "sap-adt-local-policy-$([guid]::NewGuid())")
& "$env:JAVA_HOME/bin/javac.exe" --release 17 -cp $gson -sourcepath "$plugin/src" -d $classes.FullName "$eclipseProject/tests/LocalPolicyRegression.java"
if ($LASTEXITCODE -ne 0) { throw "Harness compilation failed with exit code $LASTEXITCODE." }
& "$env:JAVA_HOME/bin/java.exe" -ea -cp "$($classes.FullName);$gson" com.sap.adt.mcp.server.LocalPolicyRegression "$eclipseProject/tests/policy-vectors.json"
if ($LASTEXITCODE -ne 0) { throw "The local-permissions harness failed with exit code $LASTEXITCODE." }
```

### Java Legacy-Switch Harness

Run this block from the checkout root in the same PowerShell session. It exercises the preference **Allow unencrypted relay calls** (`relay.allowUnencrypted`): with the switch off, a legacy `tools/list` and `tools/call` are refused with `-32002` and the text "This Eclipse accepts only end-to-end encrypted calls. Pair this desktop with Pair Desktop in the MCP view.", the refusal is logged with the layer "this Eclipse's encryption setting", and `relay/hello` and `ping` still answer; with it on, behaviour is unchanged; a change applies to the next call; a locked administrator value wins over the user's value; an unreadable value counts as off. It needs no Eclipse jars.

```powershell
$classes = New-Item -ItemType Directory -Path (Join-Path $env:TEMP "sap-adt-legacy-switch-$([guid]::NewGuid())")
& "$env:JAVA_HOME/bin/javac.exe" --release 17 -cp $gson -sourcepath "$plugin/src" -d $classes.FullName "$eclipseProject/tests/LegacySwitchRegression.java"
if ($LASTEXITCODE -ne 0) { throw "Harness compilation failed with exit code $LASTEXITCODE." }
& "$env:JAVA_HOME/bin/java.exe" -ea -cp "$($classes.FullName);$gson" com.sap.adt.mcp.server.LegacySwitchRegression
if ($LASTEXITCODE -ne 0) { throw "The legacy-switch harness failed with exit code $LASTEXITCODE." }
```

### Java Link Harness

The link parser must agree with the Rust parser, so this harness reads the shared vectors in `link-vectors.json`: every valid vector must parse to exactly the listed fields and round-trip through build and parse, and every invalid vector must fail with exactly the listed error code. Run it in the same PowerShell session.

```powershell
$classes = New-Item -ItemType Directory -Path (Join-Path $env:TEMP "sap-adt-link-$([guid]::NewGuid())")
& "$env:JAVA_HOME/bin/javac.exe" --release 17 -cp $gson -sourcepath "$plugin/src" -d $classes.FullName "$eclipseProject/tests/RelayLinkRegression.java"
if ($LASTEXITCODE -ne 0) { throw "Harness compilation failed with exit code $LASTEXITCODE." }
& "$env:JAVA_HOME/bin/java.exe" -ea -cp "$($classes.FullName);$gson" com.sap.adt.mcp.server.RelayLinkRegression "$eclipseProject/tests/link-vectors.json"
if ($LASTEXITCODE -ne 0) { throw "The link harness failed with exit code $LASTEXITCODE." }
```

### Java Enrollment Harness

This harness checks that the enrollment trust manager accepts a chain only when it contains the CA pinned by the link's token (and the pinned CA issued the leaf), refuses any other chain before a secret could be sent, and maps an eclipse enrollment link to the bridge URL and registration origin. It uses fixed test certificates and needs no network.

```powershell
$classes = New-Item -ItemType Directory -Path (Join-Path $env:TEMP "sap-adt-enroll-$([guid]::NewGuid())")
& "$env:JAVA_HOME/bin/javac.exe" --release 17 -cp $gson -sourcepath "$plugin/src" -d $classes.FullName "$eclipseProject/tests/RelayEnrollmentRegression.java"
if ($LASTEXITCODE -ne 0) { throw "Harness compilation failed with exit code $LASTEXITCODE." }
& "$env:JAVA_HOME/bin/java.exe" -ea -cp "$($classes.FullName);$gson" com.sap.adt.mcp.server.RelayEnrollmentRegression
if ($LASTEXITCODE -ne 0) { throw "The enrollment harness failed with exit code $LASTEXITCODE." }
```

### Java Pairing Harness

Run this block in the same PowerShell session. It exercises the plugin side of pairing with an injected clock and confirmation dialog: a link is single use and expires after 5 minutes, a new link cancels the previous one, a wrong secret is refused (and five wrong secrets burn the link), a refused or unanswered dialog refuses and burns the secret, the token's second half equals the plugin's inner-key fingerprint, labels from the relay are cleaned, and no secret reaches the log. It needs no network and no Eclipse jars.

```powershell
$classes = New-Item -ItemType Directory -Path (Join-Path $env:TEMP "sap-adt-pairing-$([guid]::NewGuid())")
& "$env:JAVA_HOME/bin/javac.exe" --release 17 -cp $gson -sourcepath "$plugin/src" -d $classes.FullName "$eclipseProject/tests/PairingRegression.java"
if ($LASTEXITCODE -ne 0) { throw "Harness compilation failed with exit code $LASTEXITCODE." }
& "$env:JAVA_HOME/bin/java.exe" -ea -cp "$($classes.FullName);$gson" com.sap.adt.mcp.server.PairingRegression
if ($LASTEXITCODE -ne 0) { throw "The pairing harness failed with exit code $LASTEXITCODE." }
```

### Java Stream-Requests Harness

Run this block from the checkout root in the same PowerShell session. It drives the encrypted-stream MCP session with an in-memory SAP client: `initialize`, then `tools/list` and `tools/call` through the execution path the legacy bridge shares, calls before `initialize` refused, a per-desktop restriction (read-only, tool list, package patterns) applying to its own key fingerprint only, the relay's allowed tools and package scopes still applying, and an unpinned peer limited to `pair/claim` with one generic refusal. It reads the tool table like the local-permissions harness (override with `-Dtools.json=<path>`).

```powershell
$classes = New-Item -ItemType Directory -Path (Join-Path $env:TEMP "sap-adt-streams-$([guid]::NewGuid())")
& "$env:JAVA_HOME/bin/javac.exe" --release 17 -cp $gson -sourcepath "$plugin/src" -d $classes.FullName "$eclipseProject/tests/StreamRequestsRegression.java"
if ($LASTEXITCODE -ne 0) { throw "Harness compilation failed with exit code $LASTEXITCODE." }
& "$env:JAVA_HOME/bin/java.exe" -ea -cp "$($classes.FullName);$gson" com.sap.adt.mcp.server.StreamRequestsRegression
if ($LASTEXITCODE -ne 0) { throw "The stream-requests harness failed with exit code $LASTEXITCODE." }
```

### Java Tool-Catalog Harness

Run this block in the same session as the previous one. The harness instantiates all 15 tools, compares each declared class with `resources/tools.json`, checks the package-awareness and component entries, and confirms that `ToolCatalog.verify` rejects a mismatching or unlisted tool. The plugin root is on the class path so the bundled `/resources/tools.json` resolves. The Rust side is covered by the `policy` unit tests in `cargo test`.

```powershell
$tools = Join-Path $plugin 'resources/tools.json'
$classes = New-Item -ItemType Directory -Path (Join-Path $env:TEMP "sap-adt-tools-$([guid]::NewGuid())")
& "$env:JAVA_HOME/bin/javac.exe" --release 17 -cp $gson -sourcepath "$plugin/src" -d $classes.FullName "$eclipseProject/tests/ToolCatalogRegression.java"
if ($LASTEXITCODE -ne 0) { throw "Harness compilation failed with exit code $LASTEXITCODE." }
& "$env:JAVA_HOME/bin/java.exe" -ea -cp "$($classes.FullName);$gson;$plugin" com.sap.adt.mcp.tools.ToolCatalogRegression $tools
if ($LASTEXITCODE -ne 0) { throw "The tool-catalog harness failed with exit code $LASTEXITCODE." }
```

### Java Tunnel Harnesses

Three harnesses cover the end-to-end tunnel in the plugin (package `com.sap.adt.mcp.server.e2e`). `TunnelProtocolRegression` round-trips the golden control frames copied from `src/tunnel_proto.rs` byte for byte and checks the envelope rules, data-frame and message-reader limits and seeded random input. `InnerKeysRegression` checks that the hand-written DER certificate parses with `CertificateFactory`, verifies, and keeps a stable SPKI fingerprint, and that the key storage never silently rotates a damaged identity. `InnerChannelRegression` runs a JDK `SSLEngine` client (TLS 1.3, its own key) against the plugin's inner channel: a pinned key is accepted, an unpinned key and another cipher suite are refused, an open pairing gate admits an unknown key that may then only send `pair/claim`, and through the stream table a changed envelope, a wrong `seq`, an unannounced message and a relay identity change all close the stream, while each response carries the status `ok`, `error` or `denied`. The last harness reads the shared tool table from the source tree, so run all three from the checkout root in the same PowerShell session (override the table with `-Dtools.json=<path>`).

```powershell
foreach ($name in 'TunnelProtocolRegression', 'InnerKeysRegression', 'InnerChannelRegression') {
    $classes = New-Item -ItemType Directory -Path (Join-Path $env:TEMP "sap-adt-$name-$([guid]::NewGuid())")
    & "$env:JAVA_HOME/bin/javac.exe" --release 17 -cp $gson -sourcepath "$plugin/src" -d $classes.FullName "$eclipseProject/tests/$name.java"
    if ($LASTEXITCODE -ne 0) { throw "Harness compilation failed with exit code $LASTEXITCODE." }
    & "$env:JAVA_HOME/bin/java.exe" -ea -cp "$($classes.FullName);$gson" "com.sap.adt.mcp.server.e2e.$name"
    if ($LASTEXITCODE -ne 0) { throw "The $name harness failed with exit code $LASTEXITCODE." }
}
```

### Rust and Java TLS interop

The Rust client's inner TLS (`src/inner_tls.rs` in the shared library, the same code the desktop client runs) connects over loopback TCP to the plugin's real `InnerChannel`, served by `java-plugin/sap-adt-mcp-server/tests/InteropServer.java`. The test checks that the handshake completes with TLS 1.3 and `TLS_AES_256_GCM_SHA384`, that the key the client sees equals the server's `PIN` line, that two length-prefixed JSON-RPC messages (one of about 180 KB) are echoed unchanged, that a client key the server has not pinned is refused, that a pairing-mode server (`any`) accepts an unknown client key, and that a client with a wrong server pin fails with the mismatch flag set.

Prerequisites: `JAVA_HOME` points at a JDK 17 or newer (`javac` and `java`), the plugin directory holds its bundled `gson-*.jar`, and loopback TCP is available. The test compiles the harness and the plugin classes it uses into a temporary directory and kills the Java process when it ends. Without `SAP_ADT_INTEROP=1` it prints a note and passes, so a plain `cargo test` needs no Java.

```powershell
$env:JAVA_HOME = Join-Path $env:USERPROFILE '.jdks/jbr-21.0.11'
$env:SAP_ADT_INTEROP = '1'
cargo test --test interop -- --nocapture
if ($LASTEXITCODE -ne 0) { throw "The interop test failed with exit code $LASTEXITCODE." }
Remove-Item Env:SAP_ADT_INTEROP
```

On Linux run `SAP_ADT_INTEROP=1 JAVA_HOME=/path/to/jdk cargo test --test interop -- --nocapture`.

### Real plugin end-to-end

`tests/e2e_relay.rs` normally runs the relay and the desktop client against a Rust stand-in for the plugin. With `SAP_ADT_INTEROP=1` it also runs the **real Java plugin bridge** (`RelayBridge`, the stream handler and the pairing, started headless by `java-plugin/sap-adt-mcp-server/tests/PluginHost.java` with in-memory keys and a fake SAP client, no Eclipse) against the real relay and the real `sap-adt-mcp-client`:

1. Alice pairs with a link the plugin minted (`allowUnencrypted=false`) and calls `sap_get_source` through `connect`. The fake SAP received the arguments intact, the result arrives, and the relay's whole stderr holds the tool name but neither the argument nor the result marker.
2. Bob never paired, so his `connect` uses the legacy `/mcp` path. His `tools/call` fails with `-32002` ("accepts only end-to-end encrypted calls") and nothing reaches SAP.
3. The plugin restarts with `allowUnencrypted=true` (its keys and pins are in memory, so Alice pairs again). Bob's legacy call now succeeds, which proves the switch and not a broken path.
4. A **rogue relay** that holds the real relay's server certificate (the plugin pins the CA, so it passes the plugin's check) speaks the bridge protocol to a third plugin. It pairs Alice's key, then: a clear-text `tools/call` is refused with `-32002`; a request whose envelope says `sap_get_source` but whose encrypted message calls `sap_set_source` makes the plugin close the stream without a result; a request with a wrong `seq` closes the stream. No SAP call happens.

Prerequisites: `JAVA_HOME` points at a JDK 17 or newer (`javac` and `java`), the plugin directory holds its bundled `gson-*.jar`, and loopback TCP is available. The test compiles `PluginHost.java` and the plugin classes it uses into a temporary directory and kills the Java processes when it ends. Without `SAP_ADT_INTEROP=1` it prints a note and passes.

```powershell
$env:JAVA_HOME = Join-Path $env:USERPROFILE '.jdks/jbr-21.0.11'
$env:SAP_ADT_INTEROP = '1'
cargo test --test e2e_relay -- --nocapture
if ($LASTEXITCODE -ne 0) { throw "The real plugin end-to-end test failed with exit code $LASTEXITCODE." }
Remove-Item Env:SAP_ADT_INTEROP
```

## Acceptance Matrix

| Check | Procedure | Expected Result |
| --- | --- | --- |
| No link, no enrollment | Start `serve` and post a `/claim` with a made-up token, or run `enroll --link` with a link that was never minted. Also request the removed `/request` endpoint. | One generic refusal (403) for the claim and 404 for `/request`. No row appears and nothing is issued. |
| Mint and enroll | Press **N** in Enrollment, choose `desktop`, type a label, copy the link with **C**, and run `enroll --link` on a workstation. Repeat with an `eclipse` link and the Eclipse **Enrollment link** field. | Each link issues exactly one profile for its role and label. The tab and log show "label (role) enrolled from peer". The dialog hides the link on Esc. The operator can identify both certificates in Clients. |
| Link lifetime and reuse | Claim a link twice, let a link run past its 10 minutes, and cancel another with **X** before it is claimed. | The first claim works, and every later attempt gets the generic refusal. The cancelled and expired links issue nothing. |
| Pinned CA | Edit a link so its `e` address points at another TLS server (a different CA), or change a symbol of its token after the first 90 characters. | The client stops with "wrong relay or attacker in the middle" before any secret is sent. The relay still has the link outstanding. |
| Outstanding limit | Mint 16 links without claiming them, then try a 17th in the TUI and with `issue-link`. | Both refuse with the limit message. Cancelling one frees a slot. |
| Unattended headless | Stop the TUI, restart with `--headless` and the same PKI. Reconnect existing clients and mint a fresh link with `issue-link`. | Logs go to stderr, the enrollment port stays open for minted links, and existing clients use the saved policy. |
| Headless `issue-link` | On the relay's machine run `issue-link --pki <dir> --role desktop --label "Anna Laptop"` with stdout and stderr redirected to separate files, then enroll with the printed link. Try `POST /issue` without the secret, with a wrong secret, and with an `Origin` header. | Standard output holds only the link and stderr no link or token. Enrollment succeeds once. Every unauthorized `/issue` call gets 403. `issue.secret` is owner-only. |
| Existing ADT project | Authenticate a development ABAP project through ADT, open **Select ABAP Project**, choose it from the Eclipse selector, and connect the relay. Read a known object through the desktop host. Repeat with a project that needs login. | The existing authenticated connection is usable. ADT presents its normal login dialog only when needed, and tool results match the chosen project. |
| Canceled project selection or login | Cancel the project selector, then repeat and cancel a required native login dialog. | No new relay connection is created and no partially authenticated adapter replaces a usable selection. The view remains usable for a later explicit selection. |
| Project binding | While the relay is connected, open an editor and select a Project Explorer item belonging to another ABAP project. Request an object that distinguishes the systems. | Requests continue to use the explicitly selected project. The operator must disconnect before changing that selection. |
| Project closure or authentication loss | Close the selected project or end its SAP login through ADT. Attempt a tool call, then reopen the project, explicitly select it again, and connect the relay. | The unavailable project cannot serve requests and the plugin clears its selection. **Connect Relay** cannot proceed until the operator reselects a project. Native login appears when needed, and the desktop needs a fresh MCP session. |
| Changed project destination | In a disposable test project, change the destination identity while its relay adapter exists, then attempt another call. Explicitly select the intended project again and reconnect. | The old adapter rejects the changed identity and the selection is cleared. Calls resume only through a new adapter bound to the explicitly selected destination. |
| Relay session retirement | Keep an authenticated ADT editor open. Disconnect the relay, reconnect it, then close and reopen the relay view. Select the project again if needed and reconnect. | Each retired adapter discards its own state. The existing ADT editor remains usable without a relay-induced logout. A new relay connection can use the project again. |
| Read-only | List tools from a new desktop. Send a direct `tools/call` for `sap_set_source` even if the host hides it. | Read operations appear. The relay refuses the write before Eclipse receives it. |
| Live action changes | In Access Rules remove search globally. Request discovery and invoke search again using the existing desktop session. Restore the global rule. | The next listing and call honor the saved change. The desktop cannot override a global denial. |
| Package boundary | Set the global allowlist to a prefix and a desktop rule to one exact package within it. Search across both packages. Read a known object inside and outside the intersection. Try changing the package field or sending your own `relayPackageScopes` in a raw call. | Only verified matching rows and object targets are available. Client-supplied scope does not change the server's decision. |
| Scoped write | On the disposable object grant write access and enable source, lock, unlock, and activate. Try the same edit in the excluded package. Disable activation and try the source tool again. | The permitted object changes. The excluded object stays intact. Disabling activation also suppresses the composite source writer. |
| Broad operations | Keep the package filter and request SQL or a test run. | The relay denies operations that cannot enforce the package boundary, even with the individual action enabled. |
| Private endpoints | Enroll Alice's and Bob's desktops and Eclipse workspaces. In **Access Rules**, assign each desktop its own endpoint. List endpoints and set the local selection on both desktops. Ask each host which endpoint it uses and retrieve a known object from that workspace. | Each desktop lists only its own grant, and each tool call reaches the selected workspace. Supplying the other endpoint's fingerprint fails. Read-only rules still apply. |
| Missing selection and live removal | Start an MCP host with a fresh or unconfigured profile. Configure a valid selection, reconnect, then remove its grant during the session. | Initialization reports setup instructions when configuration is missing. The next call after removal fails, and the endpoint disappears from the desktop CLI listing. |
| Bridge replacement | Disconnect Alice's Eclipse during a request while Bob's workspace is active. Reconnect Alice's Eclipse and try the old session. | Alice must initialize a new session. Bob can continue using his workspace. Check SAP directly for the outcome of any interrupted write. |
| Revocation | Revoke the test desktop, then the test Eclipse certificate. Try to reconnect each. | Subsequent desktop requests or bridge authentication fail. A connected bridge loses access on its next call or heartbeat. |
| Persistence | Restart normally with the same PKI after changing policies and revoking a certificate. | Revocations and saved access controls survive. Pending applications and unused grants do not. |

Collect screenshots of the Enrollment list, Clients, the Access Rules editor, Logs, and the Eclipse registration and connection views, including the ABAP project selector and selected-project status. Inspect the native ADT login dialog visually without recording credentials. Include a small terminal and a normal-size terminal. Redact enrollment tokens, profile contents, fingerprints, request metadata, and company-specific values before sharing. Record which checks ran, which succeeded, the first failure, and the exact toolchain used.

## Live Acceptance: Local Mode and Error Passthrough

Run these on a development system in a Z test package or `$TMP`, with the rebuilt plugin installed and an authenticated ADT project. They are a procedure to run, not a record of completed validation. Record the SAP release and what you saw.

- [ ] **Optional import resolves.** Start Eclipse, open the SAP ADT Relay view, choose **Local** and click **Start Local Endpoint**. The status line shows "Listening on http://127.0.0.1:<port>/mcp". If it shows "Local mode needs a JRE with jdk.httpserver", the Eclipse runtime does not provide `com.sun.net.httpserver` through the optional `Import-Package`; in the OSGi console (`ss`, `bundle com.sap.adt.mcp.server.plugin`) check whether the bundle resolved, and switch back to Relay mode, which must still work. Record the JRE (`java -version`) and result.
- [ ] **View layout.** In Relay mode the view shows Register, Connect Relay and the pairing controls, and no local controls. In Local mode it shows **Start Local Endpoint**, **Copy Claude Code command**, **Show token**, **Copy token**, **New token**, **Local Permissions...** and **Recent calls**, and no relay controls. The token is masked until **Show token**. Check a small and a normal window size.
- [ ] **Claude Code connects.** Click **Copy Claude Code command**, run it in a terminal, start `claude`, run `/mcp`. The server `sap-adt` shows as connected and its tools are listed (read tools only while the Local endpoint profile is still read-only). Ask for a known object with `sap_search_object` and compare with Eclipse. **Recent calls** lists the call with tool, result and duration and no arguments.
- [ ] **Read-only default.** With unsaved Local endpoint permissions, `sap_set_source` is not listed and a direct call is refused. In **Local Permissions...** turn read-only off, restrict to `Z*`, and confirm the next call (without reconnecting) honors it.
- [ ] **Token.** Click **New token**, confirm. The old command now fails with 401 (`/mcp` shows the server as failed). Run the new copied command and it connects again. Check that the token is not in Eclipse's log or the output area.
- [ ] **Token off and on.** In **Preferences → MCP Relay → Local mode** untick **Require a bearer token for the local endpoint** (the warning appears) and apply, with the endpoint running. Without restarting: the status line reads "· no token ·", **Show token**, **Copy token** and **New token** are disabled, and **Copy Claude Code command** copies `claude mcp add --scope user --transport http sap-adt http://127.0.0.1:<port>/mcp` with no `--header`. Run it (`claude mcp remove sap-adt` first) and `/mcp` shows the server connected. A browser `fetch` from a web page to the endpoint still fails (403). Tick the box again: the old header-less registration now fails with 401, and the first copied command with the original token connects again (the token was kept). With `local.requireToken=false` and `permissions.locked=true` in `plugin_customization.ini` plus a restart with `-clean`, the checkbox is read-only and shows the administrator's value.
- [ ] **Port.** Set another port in **Preferences → MCP Relay → Local mode**, restart the endpoint and re-add the server. Start the endpoint in a second Eclipse on the same port: the start must fail with a message that names the port and must not move to another port.
- [ ] **Error text: lock conflict.** Lock a test class in ADT as the same SAP user or as another user, then ask Claude Code to write the source with `sap_set_source`. The result is an error whose text holds the SAP message, the exception type and the T100 key (JSON with `error.source` `sap`, `httpStatus` such as 423, `outcome`). Release the lock in SM12 afterwards.
- [ ] **Error text: missing authorization.** Use a user without the authorization (for example no development authorization for the package, or a read call on an object the user may not see). The result carries SAP's message and status 403 or the T100 key, and a hint about the user's authorizations.
- [ ] **Failed activation.** Write source with a syntax error through `sap_set_source`. The activation messages with line numbers come back as a normal tool result, not as an error, and `outcome` is not claimed as restored (the restore feature is not part of this phase). Check the object in SAP: it holds the new inactive source.
- [ ] **errors.detail levels.** Set `none` in **Preferences → MCP Relay → SAP error detail**: the next failure shows only "The SAP tool failed. Its outcome is unknown. Check SAP before retrying." Set `full` and trigger an error that is not an ADT exception, if you can (an HTTP error page): an `excerpt` appears. Set Default again: Local mode gives `sap`. The separate **Unencrypted relay calls** control (default `none`, with its warning that the relay can read these texts) must not change what Local mode returns, and `errors.detail` must not change what a legacy relay call returns.
- [ ] **Administrator lock.** Put `local.allowed=false` and `permissions.locked=true` in `plugin_customization.ini` and restart Eclipse with `-clean`. The view offers no Local mode and **Allow Local mode** is read-only in the preferences.
- [ ] **Switching modes.** From Local mode with a running endpoint choose **Relay**: the endpoint stops and Claude Code's next call fails. Connect the relay, pair or use a paired desktop and run the same read tool through it. Switch back to Local without restarting Eclipse and start the endpoint again. Closing the ADT project while the endpoint runs stops it and the output area says so.
- [ ] **Relay mode unchanged.** The existing rows of the acceptance matrix above (enrollment, pairing, policy changes, package boundary) still pass.

Phases 4 to 7 add tools whose request and response bodies must be captured first. Follow [adt-capture-guide.md](adt-capture-guide.md) for those captures and the fixture layout.

## Troubleshooting

| Symptom | Where to Look |
| --- | --- |
| `issue-link` fails | Run it on the relay's machine with the PKI directory `serve` was started with, and pass `--relay <host:port>` if the enrollment listener is not on `127.0.0.1:8788`. `issue.secret` is recreated at every `serve` start. |
| Startup fails to bind | Check the configured addresses, port conflicts, and service permissions. The data and enrollment listeners need distinct ports. |
| Link refused | The client prints one generic refusal for a wrong, used, expired or cancelled link. Check **Enrollment** in the TUI for the outstanding link, then mint a new one. |
| Enrollment reports a wrong relay, wrong CA, or hostname | "Wrong relay or attacker in the middle" means the CA the relay presented differs from the link's token: check the link's origin and the `--public-enrollment` address. For a hostname error, verify the enrollment host in the link against the DNS or IP in the server certificate. |
| Identity rejected after restart | Check the service account and PKI directory, leaf expiration, role, and fingerprint in Clients. A desktop identity accesses `/mcp`; an Eclipse identity uses `/bridge`. |
| No tools or fewer tools than expected | Select an available ADT project in the updated Eclipse plugin and connect the relay, then inspect global and desktop policy. A restricted empty list allows nothing. Reconnect a host that caches its discovery results. |
| Scoped lookup returns no result | Compare the object's owning package with both allowlists. Missing or ambiguous SAP ownership metadata prevents a scoped result. Package prefixes match names rather than the SAP package hierarchy. |
| Host reports invalid stdio JSON | Confirm it launches the portable client with `connect --profile`, using absolute paths, directly in its MCP configuration. Enrollment and server startup are separate commands. |
| SAP rejects the request | Check the selected ADT project's connection, login, SAP authorizations, object state, and transport requirements. If the project selection was invalidated, restore the connection through ADT, select the intended project again, and reconnect the relay. Relay policy grants cannot expand the SAP account's rights. |
| Local mode will not start | The message in the output area names the cause: the port is in use (change it in **Preferences → MCP Relay → Local mode**), the JRE lacks `jdk.httpserver`, no ABAP project is selected, or an administrator disabled Local mode (`local.allowed=false`). |
| Claude Code gets 401, 403 or 429 from the local endpoint | 401: wrong or old token, copy the command again (**New token** invalidates the old one). 403: a foreign `Host` or any `Origin` header. 429: more than 20 wrong tokens in a minute; a correct token is still served. 415: the request is not `application/json`. |
| Tool errors show only a fixed text | `errors.detail` is `none`, or the call came over an unencrypted relay path, where `errors.detail.unencrypted` (default `none`) applies. See the [security model](security-model.md#sap-error-detail). |
| Lost reply during a write | Inspect SAP for changed source, activation, and outstanding locks. Reconcile the object before deciding to repeat the request. |

Use the server's **Logs** tab or the service's stderr stream. Keep workstation and SAP diagnostics associated with the same request and time. Never paste a private key, an enrollment token, profile JSON, or a SAP password into a defect report.

## Final Formatting

After the owner completes checks and visual verification, run formatting as the final step.

```powershell
cargo +nightly fmt --all
```
