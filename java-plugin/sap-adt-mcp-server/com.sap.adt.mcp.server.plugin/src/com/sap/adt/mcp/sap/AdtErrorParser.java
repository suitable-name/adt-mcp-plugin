package com.sap.adt.mcp.sap;

import java.io.StringReader;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.xml.sax.ErrorHandler;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.SAXParseException;

/**
 * Reads the error body of a failed ADT request. Has no Eclipse imports, so the harnesses can run it.
 *
 * <p>ADT reports errors as {@code exc:exception} (namespace {@value #NS_EXCEPTION}) with the exception type, a
 * message and, for messages from a message class, the T100 key in {@code properties}. Any other body (HTML from
 * the ICM, plain text) only yields a short stripped excerpt. All text is stripped of control characters and has a
 * length limit, because it ends up in front of the model.</p>
 */
public final class AdtErrorParser {
    public static final String NS_EXCEPTION = "http://www.sap.com/abapxml/types/communicationframework";
    /** The characters kept from a body that is not an {@code exc:exception}. */
    public static final int EXCERPT_CHARS = 1_000;
    /** The most characters kept of the message of an {@code exc:exception}. */
    public static final int MESSAGE_CHARS = 2_000;
    private static final int FIELD_CHARS = 200;

    private AdtErrorParser() {
    }

    /** The T100 message key of an ADT error. {@code vars} holds V1 to V4 in order; missing entries are empty. */
    public record T100(String id, String no, List<String> vars) {
    }

    /**
     * What was read from one error body.
     *
     * @param adtException true when the body was an {@code exc:exception}
     * @param namespace {@code namespace/@id} of the exception, or empty
     * @param type {@code type/@id} of the exception, or empty
     * @param message the message text, or empty
     * @param t100 the T100 key, or null when the exception carries none
     * @param longTextUri {@code LONGTEXT_URI}, or empty
     * @param excerpt for a body that is not an {@code exc:exception}: its stripped first characters; otherwise empty
     */
    public record Parsed(boolean adtException, String namespace, String type, String message, T100 t100,
            String longTextUri, String excerpt) {
    }

    /**
     * @param body the response body, may be null
     * @param contentType the response Content-Type, may be null; only used to skip the XML parse for HTML and text
     */
    public static Parsed parse(String body, String contentType) {
        if (body == null || body.isBlank()) return new Parsed(false, "", "", "", null, "", "");
        String type = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        boolean looksXml = body.stripLeading().startsWith("<") && !type.startsWith("text/html");
        if (looksXml) {
            Parsed exception = parseException(body);
            if (exception != null) return exception;
        }
        return new Parsed(false, "", "", "", null, "", excerpt(body));
    }

    private static Parsed parseException(String xml) {
        Element root;
        try {
            root = document(xml).getDocumentElement();
        } catch (Exception notXml) {
            return null;
        }
        if (!NS_EXCEPTION.equals(root.getNamespaceURI()) || !"exception".equals(root.getLocalName())) return null;
        String namespace = "";
        String type = "";
        String message = "";
        String localized = "";
        String longText = "";
        String id = "";
        String no = "";
        String[] vars = { "", "", "", "" };
        for (Node node = root.getFirstChild(); node != null; node = node.getNextSibling()) {
            if (!(node instanceof Element child)) continue;
            switch (name(child)) {
                case "namespace" -> namespace = child.getAttribute("id");
                case "type" -> type = child.getAttribute("id");
                case "message" -> message = child.getTextContent();
                case "localizedMessage" -> localized = child.getTextContent();
                case "properties" -> {
                    for (Node entry = child.getFirstChild(); entry != null; entry = entry.getNextSibling()) {
                        if (!(entry instanceof Element property) || !"entry".equals(name(property))) continue;
                        String value = property.getTextContent();
                        switch (property.getAttribute("key")) {
                            case "T100KEY-ID" -> id = value;
                            case "T100KEY-NO" -> no = value;
                            case "T100KEY-V1" -> vars[0] = value;
                            case "T100KEY-V2" -> vars[1] = value;
                            case "T100KEY-V3" -> vars[2] = value;
                            case "T100KEY-V4" -> vars[3] = value;
                            case "LONGTEXT_URI" -> longText = value;
                            default -> { }
                        }
                    }
                }
                default -> { }
            }
        }
        String text = message.isBlank() ? localized : message;
        T100 t100 = null;
        if (!id.isBlank() || !no.isBlank()) {
            List<String> values = new ArrayList<>();
            for (String var : vars) values.add(sanitize(var, FIELD_CHARS));
            t100 = new T100(sanitize(id, 20), sanitize(no, 10), List.copyOf(values));
        }
        return new Parsed(true, sanitize(namespace, FIELD_CHARS), sanitize(type, FIELD_CHARS),
                capped(text, MESSAGE_CHARS), t100, sanitize(longText, 300), "");
    }

    /** Like {@link #sanitize}, but a text that had to be cut ends with an ellipsis within {@code max}. */
    private static String capped(String text, int max) {
        String whole = sanitize(text, Integer.MAX_VALUE);
        return whole.length() <= max ? whole : sanitize(whole, max - 1) + "\u2026";
    }

    private static String name(Element element) {
        return element.getLocalName() != null ? element.getLocalName() : element.getTagName();
    }

    /** The same hardened settings as {@code AdtXmlParser}: no DTDs and no external entities. */
    private static Document document(String xml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        DocumentBuilder builder = factory.newDocumentBuilder();
        // A parse failure must not print the document position or text anywhere.
        builder.setErrorHandler(new ErrorHandler() {
            @Override public void warning(SAXParseException e) { }
            @Override public void error(SAXParseException e) throws SAXException { throw e; }
            @Override public void fatalError(SAXParseException e) throws SAXException { throw e; }
        });
        return builder.parse(new InputSource(new StringReader(xml)));
    }

    /** Tags removed, entities of the common kind decoded, whitespace collapsed, at most {@link #EXCERPT_CHARS}. */
    public static String excerpt(String body) {
        if (body == null) return "";
        String text = body.replaceAll("(?is)<(script|style)[^>]*>.*?</\\1\\s*>", " ")
                .replaceAll("(?s)<!--.*?-->", " ")
                .replaceAll("(?s)<[^>]*>", " ")
                .replaceAll("(?s)<[^>]*$", " ")
                .replace("&nbsp;", " ").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"")
                .replace("&#39;", "'").replace("&amp;", "&");
        return sanitize(text, EXCERPT_CHARS);
    }

    /**
     * Makes text safe to hand to the model: line breaks and tabs become spaces, other control characters and
     * invisible format characters (such as bidirectional overrides) are removed, runs of spaces collapse, and the
     * result is cut at {@code max} characters without splitting a surrogate pair.
     */
    public static String sanitize(String text, int max) {
        if (text == null || max <= 0) return "";
        StringBuilder out = new StringBuilder(Math.min(text.length(), 4_096));
        boolean space = true;
        for (int i = 0; i < text.length() && out.length() < max; ) {
            int cp = text.codePointAt(i);
            i += Character.charCount(cp);
            int kind = Character.getType(cp);
            boolean blank = Character.isWhitespace(cp) || cp == 0xA0 || kind == Character.SPACE_SEPARATOR
                    || kind == Character.LINE_SEPARATOR || kind == Character.PARAGRAPH_SEPARATOR
                    || cp == '\t' || cp == '\n' || cp == '\r';
            if (blank) {
                if (!space) out.append(' ');
                space = true;
            } else if (kind == Character.CONTROL || kind == Character.FORMAT || kind == Character.UNASSIGNED
                    || kind == Character.SURROGATE || kind == Character.PRIVATE_USE) {
                continue;
            } else {
                if (out.length() + Character.charCount(cp) > max) break;
                out.appendCodePoint(cp);
                space = false;
            }
        }
        int end = out.length();
        while (end > 0 && out.charAt(end - 1) == ' ') end--;
        return out.substring(0, end);
    }
}
