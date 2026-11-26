package com.sap.adt.mcp.tools;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sap.adt.mcp.server.ErrorOutcome;
import com.sap.adt.mcp.sap.AdtHttpException;
import com.sap.adt.mcp.sap.AdtRestClient;
import com.sap.adt.mcp.sap.AdtXmlParser;
import com.sap.adt.mcp.testsupport.FakeAdtRestClient;

/**
 * Source-level harness for {@link AbstractWriteTool} and the refactored {@link SetSourceTool}. Pass the fixture root
 * (tests/fixtures/adt) as the only argument.
 *
 * <p>{@link OldSetSource} is the verbatim lock/write/activate/unlock code of SetSourceTool before the refactoring.
 * Each scenario runs it and the new tool against identical scripted SAP answers and requires the same result (or
 * the same exception, phase, cause and suppressed failures) and the same request log.</p>
 */
public final class AbstractWriteToolRegression {

    private static final String BASE = "/sap/bc/adt/oo/classes/zcl_x";
    private static final String LOCK = BASE + "?_action=LOCK&accessMode=MODIFY";
    private static final String UNLOCK = BASE + "?_action=UNLOCK&lockHandle=H1";
    private static final String WRITE = BASE + "/source/main?lockHandle=H1";
    private static final String ACTIVATE = "/sap/bc/adt/activation?method=activate&preauditRequested=true";
    private static final String LOCK_BODY = "<asx:abap xmlns:asx=\"http://www.sap.com/abapxml\"><asx:values><DATA>"
            + "<LOCK_HANDLE>H1</LOCK_HANDLE></DATA></asx:values></asx:abap>";
    private static final String CLEAN = "<chkl:messages xmlns:chkl=\"http://www.sap.com/abapxml/checklist\"/>";

    /** Stands for the package scope's own refusal: a checked exception that is neither I/O nor a program failure. */
    private static final class Refusal extends Exception {
        private static final long serialVersionUID = 1L;
    }

    private static Path fixtures;

    public static void main(String[] args) throws Exception {
        check(args.length == 1, "Pass tests/fixtures/adt as the only argument.");
        fixtures = Path.of(args[0]);
        String failedMessages = read("errors/failed_activation_messages_SYNTHETIC.xml");
        String lockConflict = read("errors/lock_conflict_SYNTHETIC.xml");

        JsonObject plain = args("CLAS", "ZCL_X", "CLASS zcl_x DEFINITION.", null);
        JsonObject withTransport = args("clas", "zcl_x", "CLASS zcl_x DEFINITION.", "ZZZK900001");

        // --- equivalence with the code before the refactoring ---
        equivalent("success", plain, s -> {
            happy(s);
            s.on("POST", ACTIVATE).reply(200, CLEAN);
        });
        equivalent("activation 204", plain, s -> {
            happy(s);
            s.on("POST", ACTIVATE).reply(204, "");
        });
        equivalent("activation failed as data", plain, s -> {
            happy(s);
            s.on("POST", ACTIVATE).reply(200, failedMessages);
        });
        equivalent("transport", withTransport, s -> {
            happy(s);
            s.on("PUT", WRITE + "&corrNr=ZZZK900001").reply(200, "");
            s.on("POST", ACTIVATE).reply(200, CLEAN);
        });
        equivalent("lock refused", plain, s -> s.on("POST", LOCK).reply(423, lockConflict,
                java.util.Map.of("Content-Type", "application/xml")));
        equivalent("empty lock handle", plain, s -> s.on("POST", LOCK).reply(200, "<a/>"));
        equivalent("write refused", plain, s -> {
            s.on("POST", LOCK).reply(200, LOCK_BODY);
            s.on("PUT", WRITE).reply(403, "no");
            s.on("POST", UNLOCK).reply(200, "");
        });
        equivalent("write and unlock refused", plain, s -> {
            s.on("POST", LOCK).reply(200, LOCK_BODY);
            s.on("PUT", WRITE).reply(403, "no");
            s.on("POST", UNLOCK).reply(500, "boom");
        });
        equivalent("activation request fails", plain, s -> {
            happy(s);
            s.on("POST", ACTIVATE).reply(500, "boom");
        });
        equivalent("unlock fails after success", plain, s -> {
            s.on("POST", LOCK).reply(200, LOCK_BODY);
            s.on("PUT", WRITE).reply(200, "");
            s.on("POST", ACTIVATE).reply(204, "");
            s.on("POST", UNLOCK).reply(500, "boom");
        });
        equivalent("IO failure on write", plain, s -> {
            s.on("POST", LOCK).reply(200, LOCK_BODY);
            s.on("PUT", WRITE).fail(new IOException("reset"));
            s.on("POST", UNLOCK).reply(200, "");
        });
        equivalent("interrupt during write", plain, s -> {
            s.on("POST", LOCK).reply(200, LOCK_BODY);
            s.on("PUT", WRITE).fail(new InterruptedException());
            s.on("POST", UNLOCK).reply(200, "");
        });
        equivalent("package check fails after the lock", plain, s -> {
            s.on("POST", LOCK).reply(200, LOCK_BODY);
            s.on("POST", UNLOCK).reply(200, "");
        }, () -> {
            throw new Refusal();
        });
        // A request or program failure of the post-lock check is reported before the write (phase LOCK), the lock is
        // released and nothing is written.
        for (Exception failure : List.<Exception>of(new IllegalStateException("broken"),
                new IOException("lookup failed"), new AdtHttpException(500, "GET", "/sap/bc/adt/x", "text/plain", "x"))) {
            FakeAdtRestClient verified = new FakeAdtRestClient("DEVELOPER");
            verified.on("POST", LOCK).reply(200, LOCK_BODY);
            verified.on("POST", UNLOCK).reply(200, "");
            try {
                new SetSourceTool(verified).execute(plain, () -> {
                    throw failure;
                });
                throw new AssertionError("The failed check must stop the write.");
            } catch (ToolPhaseException e) {
                check(e.phase() == ToolPhase.LOCK && e.getCause() == failure, "Phase LOCK for " + failure);
                check(!e.phase().mayHaveChanged(), "Outcome not changed.");
            }
            check(lines(verified).equals(List.of("LOCK", "UNLOCK")), "Lock released, nothing written: " + lines(verified));
        }
        // A refusal (checked exception of the check's own) and an argument error stay unwrapped.
        for (Exception passthrough : List.<Exception>of(new Refusal(), new IllegalArgumentException("bad"))) {
            FakeAdtRestClient refused = new FakeAdtRestClient("DEVELOPER");
            refused.on("POST", LOCK).reply(200, LOCK_BODY);
            refused.on("POST", UNLOCK).reply(200, "");
            try {
                new SetSourceTool(refused).execute(plain, () -> {
                    throw passthrough;
                });
                throw new AssertionError("The refusal must stop the write.");
            } catch (Exception e) {
                check(e == passthrough, "Unwrapped: " + e);
            }
        }
        equivalent("unknown type", args("XXXX", "ZCL_X", "s", null), s -> {});
        equivalent("missing name", args("CLAS", "", "s", null), s -> {});

        // --- schema and metadata are unchanged ---
        SetSourceTool tool = new SetSourceTool(null);
        check(tool.getName().equals("sap_set_source") && tool.toolClass() == ToolClass.WRITE, "Name and class.");
        check(tool.getDescription().equals("Write ABAP source code to existing object. Locks, writes, unlocks, and "
                + "activates automatically."), "Description.");
        JsonObject schema = tool.getInputSchema();
        check(schema.getAsJsonObject("properties").keySet().stream().toList()
                .equals(List.of("objectType", "objectName", "source", "transport")), "Schema properties.");
        check(schema.getAsJsonArray("required").toString().equals("[\"objectType\",\"objectName\",\"source\"]"),
                "Required arguments.");
        check(schema.getAsJsonObject("properties").getAsJsonObject("objectType").getAsJsonArray("enum").toString()
                .equals("[\"CLAS\",\"INTF\",\"PROG\",\"TABL\",\"STRU\",\"DDLS\",\"CDS\",\"DTEL\",\"DOMA\",\"SRVD\","
                        + "\"DDLX\",\"BDEF\"]"), "The type enum is unchanged by the new resolver entries.");
        check(tool.requiredCollections().isEmpty(), "SetSourceTool is always registered.");
        check(tool instanceof AbstractWriteTool, "SetSourceTool is built on AbstractWriteTool.");

        // XML-only types (new in the resolver) are refused before any request.
        for (String type : List.of("TTYP", "MSAG", "AUTH", "SUSO", "NROB")) {
            FakeAdtRestClient sap = new FakeAdtRestClient("DEVELOPER");
            try {
                new SetSourceTool(sap).execute(args(type, "ZX", "s", null));
                throw new AssertionError(type + " has no source/main.");
            } catch (IllegalArgumentException expected) {
                check(sap.requests().isEmpty(), "No request for " + type);
            }
        }

        // --- phases and the post-lock hook on the shared base ---
        List<String> order = new ArrayList<>();
        FakeAdtRestClient hooked = new FakeAdtRestClient("DEVELOPER");
        happy(hooked);
        hooked.on("POST", ACTIVATE).reply(204, "");
        new SetSourceTool(hooked).execute(plain, () -> order.add("check after " + hooked.requests().size() + " request(s)"));
        check(order.equals(List.of("check after 1 request(s)")), "The check runs once, right after the lock: " + order);
        check(lines(hooked).equals(List.of("LOCK", "WRITE", "ACTIVATE", "UNLOCK")), "Order: " + lines(hooked));
        check(hooked.requests().get(0).header("X-sap-adt-sessiontype").equals("stateful"), "Lock is stateful.");
        check(hooked.requests().get(1).header("X-sap-adt-sessiontype").equals("stateful"), "Write is stateful.");
        check(hooked.requests().get(1).header("Content-Type").equals("text/plain; charset=utf-8"), "Write content type.");
        check(hooked.requests().get(3).header("X-sap-adt-sessiontype").equals("stateful"), "Unlock is stateful.");
        check(hooked.requests().get(2).header("X-sap-adt-sessiontype") == null, "Activation is stateless.");

        phaseOf(plain, s -> s.on("POST", LOCK).reply(423, lockConflict), ToolPhase.LOCK);
        phaseOf(plain, s -> {
            s.on("POST", LOCK).reply(200, LOCK_BODY);
            s.on("PUT", WRITE).reply(423, "x");
            s.on("POST", UNLOCK).reply(200, "");
        }, ToolPhase.WRITE);
        phaseOf(plain, s -> {
            happy(s);
            s.on("POST", ACTIVATE).reply(500, "x");
        }, ToolPhase.ACTIVATE);
        phaseOf(plain, s -> {
            s.on("POST", LOCK).reply(200, LOCK_BODY);
            s.on("PUT", WRITE).reply(200, "");
            s.on("POST", ACTIVATE).reply(204, "");
            s.on("POST", UNLOCK).reply(500, "x");
        }, ToolPhase.UNLOCK);

        // Unlock is attempted after every failure and the original failure is kept.
        FakeAdtRestClient failing = new FakeAdtRestClient("DEVELOPER");
        failing.on("POST", LOCK).reply(200, LOCK_BODY);
        failing.on("PUT", WRITE).reply(423, "locked", java.util.Map.of("Content-Type", "text/plain"));
        failing.on("POST", UNLOCK).reply(500, "unlock failed");
        try {
            new SetSourceTool(failing).execute(plain);
            throw new AssertionError("The write failure must be thrown.");
        } catch (ToolPhaseException e) {
            check(e.phase() == ToolPhase.WRITE, "The write phase is kept.");
            check(e.getCause() instanceof AdtHttpException http && http.status() == 423, "Original cause kept.");
            check(e.getSuppressed().length == 1 && e.getSuppressed()[0] instanceof ToolPhaseException
                    || e.getSuppressed().length == 1 && e.getSuppressed()[0] instanceof AdtHttpException,
                    "The unlock failure is attached, not thrown.");
        }
        check(lines(failing).equals(List.of("LOCK", "WRITE", "UNLOCK")), "Unlock attempted: " + lines(failing));

        // The error outcome names stay in step with ErrorOutcome.
        check(AbstractWriteTool.OUTCOME_RESTORED.equals(ErrorOutcome.RESTORED.key()), "restored key.");
        check(AbstractWriteTool.OUTCOME_UNKNOWN.equals(ErrorOutcome.UNKNOWN.key()), "unknown key.");

        restoreHook(failedMessages);
        System.out.println("AbstractWriteToolRegression passed");
    }

    // ------------------------------------------------------------------ restore hook

    private static void restoreHook(String failedMessages) throws Exception {
        // Activation fails, the plan restores: second write of the old source, second activation, outcome restored.
        FakeAdtRestClient sap = new FakeAdtRestClient("DEVELOPER");
        sap.on("POST", LOCK).reply(200, LOCK_BODY);
        sap.on("PUT", WRITE + "&corrNr=ZZZK900001").reply(200, "");
        sap.on("POST", ACTIVATE).reply(200, failedMessages).reply(200, CLEAN);
        sap.on("POST", UNLOCK).reply(200, "");
        TestWriteTool tool = new TestWriteTool(sap, true, true);
        JsonObject result = JsonParser.parseString(tool.run("ZZZK900001")).getAsJsonObject();
        check(result.get("status").getAsString().equals("activation_failed"), "Status: " + result);
        check(!result.get("activated").getAsBoolean(), "Not activated: " + result);
        check(result.get("outcome").getAsString().equals("restored"), "Outcome restored: " + result);
        check(result.getAsJsonArray("messages").size() == 2, "Messages of the failed activation are returned.");
        check(lines(sap).equals(List.of("LOCK", "WRITE", "ACTIVATE", "WRITE", "ACTIVATE", "UNLOCK")),
                "Restore order: " + lines(sap));
        check(sap.requests().get(3).body().equals("OLD"), "The old content is written back.");
        check(sap.requests().get(3).path().endsWith("&corrNr=ZZZK900001"), "The restore carries corrNr.");
        check(tool.events.equals(List.of("before", "write", "restore")), "Hook calls: " + tool.events);

        // The restore itself fails: outcome unknown, still data, still unlocked.
        FakeAdtRestClient broken = new FakeAdtRestClient("DEVELOPER");
        broken.on("POST", LOCK).reply(200, LOCK_BODY);
        broken.on("PUT", WRITE).reply(200, "");
        broken.on("POST", ACTIVATE).reply(200, failedMessages);
        broken.on("POST", UNLOCK).reply(200, "");
        TestWriteTool failingRestore = new TestWriteTool(broken, true, false);
        failingRestore.restoreFails = true;
        result = JsonParser.parseString(failingRestore.run(null)).getAsJsonObject();
        check(result.get("outcome").getAsString().equals("unknown"), "Failed restore is unknown: " + result);
        check(lines(broken).get(lines(broken).size() - 1).equals("UNLOCK"), "Unlock after a failed restore.");

        // The restored object does not activate either: unknown.
        FakeAdtRestClient stillBroken = new FakeAdtRestClient("DEVELOPER");
        stillBroken.on("POST", LOCK).reply(200, LOCK_BODY);
        stillBroken.on("PUT", WRITE).reply(200, "");
        stillBroken.on("POST", ACTIVATE).reply(200, failedMessages);
        stillBroken.on("POST", UNLOCK).reply(200, "");
        result = JsonParser.parseString(new TestWriteTool(stillBroken, true, false).run(null)).getAsJsonObject();
        check(result.get("outcome").getAsString().equals("unknown"), "Second activation fails: " + result);

        // Success: no restore, no outcome. A plan without restore reports no outcome either.
        FakeAdtRestClient ok = new FakeAdtRestClient("DEVELOPER");
        happy(ok);
        ok.on("POST", ACTIVATE).reply(204, "");
        TestWriteTool noRestoreNeeded = new TestWriteTool(ok, true, false);
        result = JsonParser.parseString(noRestoreNeeded.run(null)).getAsJsonObject();
        check(result.get("activated").getAsBoolean() && !result.has("outcome"), "No outcome on success: " + result);
        check(noRestoreNeeded.events.equals(List.of("before", "write")), "Restore is not called on success.");
        FakeAdtRestClient plainFail = new FakeAdtRestClient("DEVELOPER");
        plainFail.on("POST", LOCK).reply(200, LOCK_BODY);
        plainFail.on("PUT", WRITE).reply(200, "");
        plainFail.on("POST", ACTIVATE).reply(200, failedMessages);
        plainFail.on("POST", UNLOCK).reply(200, "");
        result = JsonParser.parseString(new TestWriteTool(plainFail, false, false).run(null)).getAsJsonObject();
        check(!result.has("outcome") && result.get("status").getAsString().equals("activation_failed"),
                "Without restore the result is today's: " + result);

        // beforeWrite fails: nothing was written, LOCK phase, unlocked.
        FakeAdtRestClient early = new FakeAdtRestClient("DEVELOPER");
        early.on("POST", LOCK).reply(200, LOCK_BODY);
        early.on("POST", UNLOCK).reply(200, "");
        TestWriteTool noRead = new TestWriteTool(early, true, true);
        noRead.beforeFails = true;
        try {
            noRead.run(null);
            throw new AssertionError("beforeWrite failure must be thrown.");
        } catch (ToolPhaseException e) {
            check(e.phase() == ToolPhase.LOCK, "Before the write counts as not changed.");
        }
        check(lines(early).equals(List.of("LOCK", "UNLOCK")), "No write after a failed read: " + lines(early));

        // A plan that does not activate returns after the write.
        FakeAdtRestClient noActivation = new FakeAdtRestClient("DEVELOPER");
        happy(noActivation);
        TestWriteTool silent = new TestWriteTool(noActivation, false, false);
        silent.activate = false;
        result = JsonParser.parseString(silent.run(null)).getAsJsonObject();
        check(result.get("status").getAsString().equals("success") && !result.has("activated"), "No activation: " + result);
        check(lines(noActivation).equals(List.of("LOCK", "WRITE", "UNLOCK")), "No activation request.");

        // The restore does not hide an interrupt.
        FakeAdtRestClient interrupted = new FakeAdtRestClient("DEVELOPER");
        interrupted.on("POST", LOCK).reply(200, LOCK_BODY);
        interrupted.on("PUT", WRITE).reply(200, "");
        interrupted.on("POST", ACTIVATE).reply(200, failedMessages);
        interrupted.on("POST", UNLOCK).reply(200, "");
        TestWriteTool stopped = new TestWriteTool(interrupted, true, true);
        stopped.restoreInterrupts = true;
        try {
            stopped.run(null);
            throw new AssertionError("An interrupt during the restore must propagate.");
        } catch (InterruptedException expected) {
            check(lines(interrupted).get(lines(interrupted).size() - 1).equals("UNLOCK"), "Still unlocked.");
        }
    }

    /** A minimal write tool on the base class, writing the text "NEW" and restoring "OLD". */
    private static final class TestWriteTool extends AbstractWriteTool {
        final List<String> events = new ArrayList<>();
        final boolean restores;
        boolean restoreFails;
        boolean beforeFails;
        boolean restoreInterrupts;
        boolean activate = true;

        TestWriteTool(AdtRestClient client, boolean restores, boolean unused) {
            super(client);
            this.restores = restores;
        }

        String run(String transport) throws Exception {
            return lockWriteActivateUnlock(new WritePlan() {
                @Override public String objectUrl() { return BASE; }
                @Override public String objectName() { return "ZCL_X"; }
                @Override public String transport() { return transport; }
                @Override public boolean activate() { return activate; }
                @Override public void beforeWrite(String lockHandle) throws Exception {
                    events.add("before");
                    if (beforeFails) throw new IOException("cannot read the active source");
                }
                @Override public HttpResponse<String> write(String lockHandle) throws Exception {
                    events.add("write");
                    return client.putWithHeaders(lockedPath(BASE + "/source/main", lockHandle, transport), "NEW",
                            "text/plain; charset=utf-8", STATEFUL_HEADERS);
                }
                @Override public boolean restoresOnActivationFailure() { return restores; }
                @Override public void restore(String lockHandle) throws Exception {
                    events.add("restore");
                    if (restoreInterrupts) throw new InterruptedException();
                    if (restoreFails) throw new IOException("restore failed");
                    client.putWithHeaders(lockedPath(BASE + "/source/main", lockHandle, transport), "OLD",
                            "text/plain; charset=utf-8", STATEFUL_HEADERS);
                }
            }, () -> {});
        }

        @Override public String getName() { return "sap_test_write"; }
        @Override public ToolClass toolClass() { return ToolClass.WRITE; }
        @Override public String getDescription() { return "test"; }
        @Override public JsonObject getInputSchema() { return new JsonObject(); }
        @Override public String execute(JsonObject arguments) { throw new UnsupportedOperationException(); }
    }

    // ------------------------------------------------------------------ helpers

    private static void happy(FakeAdtRestClient sap) {
        sap.on("POST", LOCK).reply(200, LOCK_BODY);
        sap.on("PUT", WRITE).reply(200, "");
        sap.on("POST", UNLOCK).reply(200, "");
    }

    private static List<String> lines(FakeAdtRestClient sap) {
        List<String> steps = new ArrayList<>();
        for (FakeAdtRestClient.Request request : sap.requests()) {
            if (request.path().contains("_action=LOCK")) steps.add("LOCK");
            else if (request.path().contains("_action=UNLOCK")) steps.add("UNLOCK");
            else if (request.path().startsWith("/sap/bc/adt/activation")) steps.add("ACTIVATE");
            else steps.add("WRITE");
        }
        return steps;
    }

    private static JsonObject args(String type, String name, String source, String transport) {
        JsonObject args = new JsonObject();
        args.addProperty("objectType", type);
        args.addProperty("objectName", name);
        args.addProperty("source", source);
        if (transport != null) args.addProperty("transport", transport);
        return args;
    }

    private static void phaseOf(JsonObject args, Consumer<FakeAdtRestClient> setup, ToolPhase expected) {
        FakeAdtRestClient sap = new FakeAdtRestClient("DEVELOPER");
        setup.accept(sap);
        try {
            new SetSourceTool(sap).execute(args);
            throw new AssertionError("Expected a failure in " + expected);
        } catch (ToolPhaseException e) {
            check(e.phase() == expected, "Phase " + e.phase() + " instead of " + expected);
        } catch (Exception e) {
            throw new AssertionError("Unexpected " + e);
        }
    }

    private static void equivalent(String label, JsonObject args, Consumer<FakeAdtRestClient> setup) {
        equivalent(label, args, setup, () -> {});
    }

    private static void equivalent(String label, JsonObject args, Consumer<FakeAdtRestClient> setup,
            AbstractWriteTool.LockedObjectCheck check) {
        FakeAdtRestClient before = new FakeAdtRestClient("DEVELOPER");
        FakeAdtRestClient after = new FakeAdtRestClient("DEVELOPER");
        setup.accept(before);
        setup.accept(after);
        String oldResult = describe(() -> new OldSetSource(before).execute(args, check::verify));
        String newResult = describe(() -> new SetSourceTool(after).execute(args, check));
        check(oldResult.equals(newResult), label + ": result differs.\n old: " + oldResult + "\n new: " + newResult);
        check(before.log().equals(after.log()), label + ": requests differ.\n old: " + before.log() + "\n new: "
                + after.log());
        System.out.println("  same as before: " + label + " -> " + newResult.split("\n")[0]);
    }

    private interface Call {
        String run() throws Exception;
    }

    private static String describe(Call call) {
        try {
            return call.run();
        } catch (Exception e) {
            StringBuilder text = new StringBuilder("THROWN " + describeFailure(e));
            for (Throwable suppressed : e.getSuppressed()) text.append("\n suppressed ").append(describeFailure(suppressed));
            return text.toString();
        }
    }

    private static String describeFailure(Throwable e) {
        String text = e.getClass().getName() + ":" + e.getMessage();
        if (e instanceof ToolPhaseException phased) {
            text += " phase=" + phased.phase() + " cause=" + describeFailure(phased.getCause());
        }
        if (e instanceof AdtHttpException http) text += " status=" + http.status() + " body=" + http.body();
        return text;
    }

    private static String read(String relative) throws IOException {
        return Files.readString(fixtures.resolve(relative), StandardCharsets.UTF_8);
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    // ------------------------------------------------------------------ the code before the refactoring

    /** SetSourceTool.execute and its helpers exactly as they were before the refactoring. */
    private static final class OldSetSource extends AbstractMcpTool {
        OldSetSource(AdtRestClient client) { super(client); }
        @Override public ToolClass toolClass() { return ToolClass.WRITE; }
        @Override public String getName() { return "sap_set_source"; }
        @Override public String getDescription() { return ""; }
        @Override public JsonObject getInputSchema() { return new JsonObject(); }
        @Override public String execute(JsonObject arguments) throws Exception { return execute(arguments, () -> {}); }

        interface Check { void verify() throws Exception; }

        String execute(JsonObject arguments, Check afterLock) throws Exception {
            String objectUrl = AdtUrlResolver.resolveObjectUrl(optString(arguments, "objectType"), optString(arguments, "objectName"));
            if (objectUrl == null) throw new IllegalArgumentException("Provide objectType and objectName.");
            String objectSourceUrl = objectUrl + "/source/main";
            String source = arguments.get("source").getAsString();
            String transport = optString(arguments, "transport");

            if (isFunctionModuleUrl(objectSourceUrl)) {
                source = sanitizeFmSource(source);
            }

            return lockWriteUnlock(objectUrl, objectSourceUrl, source, transport,
                    arguments.get("objectName").getAsString().toUpperCase(Locale.ROOT), afterLock);
        }

        private String lockWriteUnlock(String objectUrl, String sourceUrl, String source, String transport, String objectName,
                Check afterLock) throws Exception {
            String lockHandle;
            try {
                String lockPath = objectUrl + "?_action=LOCK&accessMode=MODIFY";
                HttpResponse<String> lockResp = client.postWithHeaders(lockPath, "",
                        "application/*",
                        "application/vnd.sap.as+xml;charset=UTF-8;dataname=com.sap.adt.lock.result;q=0.8, "
                        + "application/vnd.sap.as+xml;charset=UTF-8;dataname=com.sap.adt.lock.result2;q=0.9",
                        STATEFUL_HEADERS);
                lockHandle = AdtXmlParser.extractLockHandle(lockResp.body());
            } catch (Exception e) {
                throw phase(ToolPhase.LOCK, e);
            }

            if (lockHandle == null || lockHandle.isEmpty()) {
                throw new ToolPhaseException(ToolPhase.LOCK, new java.io.IOException("SAP did not return a lock handle."));
            }

            String result = null;
            Exception failure = null;
            try {
                afterLock.verify();
                result = writeAndActivate(objectUrl, sourceUrl, source, transport, objectName, lockHandle);
            } catch (Exception e) {
                failure = e;
            }
            try {
                String unlockPath = objectUrl + "?_action=UNLOCK&lockHandle=" + urlEncode(lockHandle);
                client.postWithHeaders(unlockPath, "", "application/*", "application/*", STATEFUL_HEADERS);
            } catch (Exception e) {
                if (failure == null) {
                    failure = phase(ToolPhase.UNLOCK, e);
                } else {
                    failure.addSuppressed(e);
                }
            }
            if (failure != null) throw failure;
            return result;
        }

        private String writeAndActivate(String objectUrl, String sourceUrl, String source, String transport,
                String objectName, String lockHandle) throws Exception {
            String writePath = sourceUrl + "?lockHandle=" + urlEncode(lockHandle);
            if (transport != null && !transport.isEmpty()) {
                writePath = writePath + "&corrNr=" + urlEncode(transport);
            }
            HttpResponse<String> response;
            try {
                response = client.putWithHeaders(writePath, source, "text/plain; charset=utf-8", STATEFUL_HEADERS);
            } catch (Exception e) {
                throw phase(ToolPhase.WRITE, e);
            }

            JsonObject output = new JsonObject();
            output.addProperty("status", "success");
            output.addProperty("statusCode", response.statusCode());

            String activateXml = "<adtcore:objectReferences xmlns:adtcore=\"http://www.sap.com/adt/core\">"
                    + "<adtcore:objectReference adtcore:uri=\"" + escapeXml(objectUrl)
                    + "\" adtcore:name=\"" + escapeXml(objectName) + "\"/>"
                    + "</adtcore:objectReferences>";
            HttpResponse<String> activation;
            try {
                activation = client.post(
                        "/sap/bc/adt/activation?method=activate&preauditRequested=true", activateXml,
                        "application/xml", "application/xml,application/vnd.sap.adt.inactivectsobjects.v1+xml;q=0.9");
            } catch (Exception e) {
                throw phase(ToolPhase.ACTIVATE, e);
            }
            if (activation.statusCode() == 204) {
                output.addProperty("activated", true);
                return output.toString();
            }
            JsonObject activationResult = AdtXmlParser.parseActivationResult(activation.body());
            boolean activated = activationResult.get("success").getAsBoolean();
            output.addProperty("activated", activated);
            if (!activated) {
                output.addProperty("status", "activation_failed");
                output.addProperty("phase", "activate");
                output.add("messages", activationResult.get("messages"));
            }
            return output.toString();
        }

        private static Exception phase(ToolPhase phase, Exception failure) {
            if (failure instanceof InterruptedException || failure instanceof IllegalArgumentException) return failure;
            return new ToolPhaseException(phase, failure);
        }
    }
}
