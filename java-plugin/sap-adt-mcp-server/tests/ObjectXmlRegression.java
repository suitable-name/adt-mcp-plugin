package com.sap.adt.mcp.tools;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Map;

import com.sap.adt.mcp.testsupport.FakeAdtRestClient;

/**
 * Source-level harness for {@link ObjectXml}. Pass the fixture root (tests/fixtures/adt) as the only argument.
 * The synthetic domain contains an element this plugin does not model; it must survive every change.
 */
public final class ObjectXmlRegression {

    private static final String DOMA = "http://www.sap.com/dictionary/domain";
    private static final String CORE = "http://www.sap.com/adt/core";
    private static final String VENDOR = "urn:example:vendor";
    private static final String ROOT = "/" + ObjectXml.name(DOMA, "domain");
    private static final String CONTENT = ROOT + "/" + ObjectXml.name(DOMA, "content");
    private static final String TYPE_INFO = CONTENT + "/" + ObjectXml.name(DOMA, "typeInformation");
    private static final String FIX_VALUES = CONTENT + "/" + ObjectXml.name(DOMA, "valueInformation") + "/"
            + ObjectXml.name(DOMA, "fixValues");

    public static void main(String[] args) throws Exception {
        check(args.length == 1, "Pass tests/fixtures/adt as the only argument.");
        Path root = Path.of(args[0]);
        FakeAdtRestClient.Fixture fixture = FakeAdtRestClient.load(root, "ddic", "get_domain_SYNTHETIC");

        // Reading.
        FakeAdtRestClient sap = new FakeAdtRestClient("DEVELOPER");
        sap.replay(root, "ddic", "get_domain_SYNTHETIC");
        ObjectXml xml = ObjectXml.read(sap, "/sap/bc/adt/ddic/domains/zdom_test",
                "application/vnd.sap.adt.domains.v2+xml");
        check("application/vnd.sap.adt.domains.v2+xml".equals(sap.last().header("accept")), "Accept header sent.");
        check("ZDOM_TEST".equals(xml.get(ROOT + "/@{" + CORE + "}name")), "Namespaced attribute.");
        check("CHAR".equals(xml.get(TYPE_INFO + "/" + ObjectXml.name(DOMA, "datatype"))), "Nested element text.");
        check("000010".equals(xml.get(TYPE_INFO + "/" + ObjectXml.name(DOMA, "length"))), "Length text.");
        check(xml.get(TYPE_INFO + "/" + ObjectXml.name(DOMA, "nothing")) == null, "Missing element is null.");
        check(xml.get(ROOT + "/@{" + CORE + "}missing") == null, "Missing attribute is null.");
        check(xml.exists(CONTENT) && !xml.exists(CONTENT + "/" + ObjectXml.name(CORE, "typeInformation")),
                "A different namespace is a different element.");
        check(xml.count(FIX_VALUES + "/" + ObjectXml.name(DOMA, "fixValue")) == 2, "Two fixed values.");
        String second = FIX_VALUES + "/" + ObjectXml.name(DOMA, "fixValue") + "[2]/" + ObjectXml.name(DOMA, "low");
        check("B".equals(xml.get(second)), "Index selects the second sibling.");
        check(xml.get(FIX_VALUES + "/" + ObjectXml.name(DOMA, "fixValue") + "[3]/" + ObjectXml.name(DOMA, "low")) == null,
                "Index beyond the siblings finds nothing.");
        check(xml.elements(FIX_VALUES + "/" + ObjectXml.name(DOMA, "fixValue")).size() == 2, "elements().");

        // Changing: length up, a new fixed value, a label. Nothing else moves.
        xml.set(TYPE_INFO + "/" + ObjectXml.name(DOMA, "length"), "000020");
        xml.set(CONTENT + "/" + ObjectXml.name(DOMA, "outputInformation") + "/" + ObjectXml.name(DOMA, "length"), "000020");
        xml.set(ROOT + "/@{" + CORE + "}description", "Changed text & more");
        var added = xml.add(FIX_VALUES, DOMA, "fixValue", null);
        check("doma".equals(added.getPrefix()), "The new element reuses the document's prefix.");
        String last = FIX_VALUES + "/" + ObjectXml.name(DOMA, "fixValue") + "[3]";
        xml.add(last, DOMA, "position", "0003");
        xml.add(last, DOMA, "low", "C");
        xml.add(last, DOMA, "high", null);
        xml.add(last, DOMA, "text", "Gamma <new>");
        xml.set(ROOT + "/@{" + CORE + "}language", "DE");
        xml.set(ROOT + "/@{" + VENDOR + "}added", "yes");

        String out = xml.toXml();
        ObjectXml back = ObjectXml.parse(out);
        check(out.startsWith("<?xml"), "The XML declaration is kept.");
        check(out.contains("encoding=\"UTF-8\""), "UTF-8 declaration.");
        check("000020".equals(back.get(TYPE_INFO + "/" + ObjectXml.name(DOMA, "length"))), "Length changed.");
        check("Changed text & more".equals(back.get(ROOT + "/@{" + CORE + "}description")), "Attribute escaping round trip.");
        check(back.count(FIX_VALUES + "/" + ObjectXml.name(DOMA, "fixValue")) == 3, "Fixed value appended.");
        check("Gamma <new>".equals(back.get(last + "/" + ObjectXml.name(DOMA, "text"))), "Text escaping round trip.");
        check("DE".equals(back.get(ROOT + "/@{" + CORE + "}language")), "Existing attribute changed in place.");
        check("yes".equals(back.get(ROOT + "/@{" + VENDOR + "}added")), "New attribute with a namespace.");
        check(out.contains("adtcore:language=\"DE\""), "An existing attribute keeps its prefix.");
        // Unknown content survives untouched.
        String unknown = ROOT + "/" + ObjectXml.name(VENDOR, "futureExtension");
        check("must survive a round trip".equals(back.get(unknown)), "Unknown element survives.");
        check("keep".equals(back.get(unknown + "/@{" + VENDOR + "}flag")), "Unknown attribute survives.");
        check("Alpha".equals(back.get(FIX_VALUES + "/" + ObjectXml.name(DOMA, "fixValue") + "/"
                + ObjectXml.name(DOMA, "text"))), "Existing values survive.");
        check("$TMP".equals(back.get(ROOT + "/" + ObjectXml.name(CORE, "packageRef") + "/@{" + CORE + "}name")),
                "Package reference survives.");

        // Without changes the document is semantically the same: compare through a second round trip.
        ObjectXml untouched = ObjectXml.parse(fixture.responseBody());
        check(ObjectXml.parse(untouched.toXml()).toXml().equals(untouched.toXml()), "Serialization is stable.");

        // Removing.
        back.remove(last);
        check(back.count(FIX_VALUES + "/" + ObjectXml.name(DOMA, "fixValue")) == 2, "Element removed.");
        back.remove(ROOT + "/@{" + VENDOR + "}added");
        check(!back.exists(ROOT + "/@{" + VENDOR + "}added"), "Attribute removed.");

        // Refusals.
        expect(IllegalStateException.class, () -> ObjectXml.parse(fixture.responseBody()).set(TYPE_INFO, "x"),
                "Text cannot replace child elements.");
        expect(IllegalStateException.class,
                () -> ObjectXml.parse(fixture.responseBody()).set(CONTENT + "/" + ObjectXml.name(DOMA, "gone"), "x"),
                "Missing element cannot be set.");
        expect(IllegalStateException.class, () -> ObjectXml.parse(fixture.responseBody()).remove(ROOT),
                "The root cannot be removed.");
        expect(IllegalStateException.class,
                () -> ObjectXml.parse(fixture.responseBody()).add(CONTENT + "/" + ObjectXml.name(DOMA, "gone"), DOMA, "x", null),
                "Missing parent.");
        expect(IllegalArgumentException.class, () -> ObjectXml.parse(fixture.responseBody()).get("/{unterminated"),
                "Bad path.");
        expect(IllegalArgumentException.class, () -> ObjectXml.parse(fixture.responseBody()).get("/@{" + CORE + "}a/x"),
                "An attribute ends the path.");
        check(!ObjectXml.parse(fixture.responseBody()).exists("/" + ObjectXml.name(CORE, "domain")),
                "Root with another namespace does not match.");
        expect(IOException.class, () -> ObjectXml.parse("<a><b></a>"), "Malformed XML.");
        expect(IOException.class, () -> ObjectXml.parse(""), "Empty document.");
        expect(IOException.class, () -> ObjectXml.parse("<!DOCTYPE a [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><a>&e;</a>"),
                "DTD with an external entity.");
        expect(IOException.class, () -> ObjectXml.parse(
                "<!DOCTYPE a [<!ENTITY x \"x\"><!ENTITY y \"&x;&x;\">]><a>&y;</a>"), "Entity expansion.");

        // Writing: the PUT carries the path the caller built and the serialized document.
        FakeAdtRestClient writer = new FakeAdtRestClient("DEVELOPER");
        writer.on("PUT", "/sap/bc/adt/ddic/domains/zdom_test?lockHandle=H1&corrNr=ZZZK900001").reply(200, "");
        var response = xml.write(writer, "/sap/bc/adt/ddic/domains/zdom_test?lockHandle=H1&corrNr=ZZZK900001",
                "application/vnd.sap.adt.domains.v2+xml", Map.of("X-sap-adt-sessiontype", "stateful"));
        check(response.statusCode() == 200, "PUT answered.");
        FakeAdtRestClient.Request put = writer.last();
        check(put.method().equals("PUT") && put.body().equals(xml.toXml()), "PUT body is the document.");
        check("application/vnd.sap.adt.domains.v2+xml".equals(put.header("content-type")), "Content type.");

        System.out.println("ObjectXmlRegression passed");
    }

    private interface Action {
        void run() throws Exception;
    }

    private static void expect(Class<? extends Exception> type, Action action, String message) throws Exception {
        try {
            action.run();
        } catch (Exception e) {
            if (type.isInstance(e)) return;
            throw new AssertionError(message + " (got " + e + ")");
        }
        throw new AssertionError(message + " (nothing thrown)");
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
