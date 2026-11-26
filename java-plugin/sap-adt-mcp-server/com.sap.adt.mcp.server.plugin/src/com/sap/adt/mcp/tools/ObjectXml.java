package com.sap.adt.mcp.tools;

import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.xml.sax.ErrorHandler;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.SAXParseException;

import com.sap.adt.mcp.sap.AdtRestClient;

/**
 * Read-modify-write of an ADT object document (domain, data element, SUSO, message class, ...). The current
 * document is read, only the named elements and attributes are changed, and the whole document is written back, so
 * elements this plugin does not know survive. Eclipse-free; parsing refuses DTDs and external entities.
 *
 * <p>Paths are namespace-aware and written {@code /{ns}root/{ns}child[2]/@{ns}attribute}. A step is
 * {@code {namespace-uri}local-name}; without braces the name has no namespace. {@code [n]} (1-based) picks among
 * siblings of the same name and defaults to the first. The last step may start with {@code @} to name an
 * attribute. The first step must name the root element. Use {@link #name(String, String)} to build steps.</p>
 */
public final class ObjectXml {

    private final Document document;

    private ObjectXml(Document document) {
        this.document = document;
    }

    /** Builds one path step. */
    public static String name(String namespace, String localName) {
        return "{" + namespace + "}" + localName;
    }

    /** @throws IOException if the text is not well-formed XML or has a DTD */
    public static ObjectXml parse(String xml) throws IOException {
        if (xml == null || xml.isBlank()) throw new IOException("SAP returned an empty object document.");
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);
            DocumentBuilder builder = factory.newDocumentBuilder();
            // The default handler prints "[Fatal Error]" with the document position to stderr; throw instead.
            builder.setErrorHandler(new ErrorHandler() {
                @Override public void warning(SAXParseException e) { }
                @Override public void error(SAXParseException e) throws SAXException { throw e; }
                @Override public void fatalError(SAXParseException e) throws SAXException { throw e; }
            });
            Document document = builder.parse(new InputSource(new StringReader(xml)));
            document.setXmlStandalone(true);
            return new ObjectXml(document);
        } catch (Exception e) {
            throw new IOException("SAP returned an object document that is not valid XML.");
        }
    }

    /** GETs the current document of an object. */
    public static ObjectXml read(AdtRestClient client, String url, String accept) throws Exception {
        HttpResponse<String> response = client.get(url, accept);
        return parse(response.body());
    }

    /** PUTs this document. The caller builds {@code path}, including {@code lockHandle} and {@code corrNr}. */
    public HttpResponse<String> write(AdtRestClient client, String path, String contentType,
            Map<String, String> headers) throws Exception {
        return client.putWithHeaders(path, toXml(), contentType, headers);
    }

    /** The document as text, UTF-8 declaration included, without any added indentation. */
    public String toXml() {
        try {
            TransformerFactory factory = TransformerFactory.newInstance();
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
            Transformer transformer = factory.newTransformer();
            transformer.setOutputProperty(OutputKeys.ENCODING, StandardCharsets.UTF_8.name());
            transformer.setOutputProperty(OutputKeys.INDENT, "no");
            StringWriter out = new StringWriter();
            transformer.transform(new DOMSource(document), new StreamResult(out));
            return out.toString();
        } catch (Exception e) {
            throw new IllegalStateException("Could not serialize the object document.");
        }
    }

    /** Whether the element or attribute exists. */
    public boolean exists(String path) {
        Step[] steps = parsePath(path);
        Step last = steps[steps.length - 1];
        Element owner = last.attribute ? walk(steps, steps.length - 1) : walk(steps, steps.length);
        if (owner == null) return false;
        return !last.attribute || owner.hasAttributeNS(nsOrNull(last.namespace), last.local);
    }

    /** The text of an element or the value of an attribute; null if it does not exist. */
    public String get(String path) {
        Step[] steps = parsePath(path);
        Step last = steps[steps.length - 1];
        if (last.attribute) {
            Element owner = walk(steps, steps.length - 1);
            if (owner == null || !owner.hasAttributeNS(nsOrNull(last.namespace), last.local)) return null;
            return owner.getAttributeNS(nsOrNull(last.namespace), last.local);
        }
        Element element = walk(steps, steps.length);
        return element == null ? null : element.getTextContent();
    }

    /** How many sibling elements match the last step (its index is ignored). */
    public int count(String path) {
        Step[] steps = parsePath(path);
        Step last = steps[steps.length - 1];
        if (last.attribute) throw new IllegalArgumentException("Not an element path.");
        if (steps.length == 1) return matches(document.getDocumentElement(), last) ? 1 : 0;
        Element parent = walk(steps, steps.length - 1);
        return parent == null ? 0 : children(parent, last).size();
    }

    /**
     * Sets an attribute value, or the text of an element that has no child elements.
     *
     * @throws IllegalStateException if the target is missing or is an element with child elements
     */
    public ObjectXml set(String path, String value) {
        Step[] steps = parsePath(path);
        Step last = steps[steps.length - 1];
        if (last.attribute) {
            Element owner = walk(steps, steps.length - 1);
            if (owner == null) throw missing(path);
            String ns = nsOrNull(last.namespace);
            if (owner.hasAttributeNS(ns, last.local)) {
                owner.getAttributeNodeNS(ns, last.local).setValue(value);
            } else {
                // Not declared yet: create it, reusing the document's prefix for the namespace.
                String prefix = ns == null ? null : owner.lookupPrefix(ns);
                owner.setAttributeNS(ns, prefix == null ? last.local : prefix + ":" + last.local, value);
            }
            return this;
        }
        Element element = walk(steps, steps.length);
        if (element == null) throw missing(path);
        for (Node child = element.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (child instanceof Element) throw new IllegalStateException("Element has children: " + path);
        }
        element.setTextContent(value);
        return this;
    }

    /**
     * Appends a child element to an existing element, using the document's prefix for the namespace.
     *
     * @param text the text of the new element, or null for an empty element
     */
    public Element add(String parentPath, String namespace, String localName, String text) {
        Step[] steps = parsePath(parentPath);
        if (steps[steps.length - 1].attribute) throw new IllegalArgumentException("Not an element path.");
        Element parent = walk(steps, steps.length);
        if (parent == null) throw missing(parentPath);
        String ns = nsOrNull(namespace);
        String prefix = ns == null ? null : parent.lookupPrefix(ns);
        Element child = document.createElementNS(ns, prefix == null ? localName : prefix + ":" + localName);
        if (text != null) child.setTextContent(text);
        parent.appendChild(child);
        return child;
    }

    /** Removes an element or attribute. */
    public ObjectXml remove(String path) {
        Step[] steps = parsePath(path);
        Step last = steps[steps.length - 1];
        if (last.attribute) {
            Element owner = walk(steps, steps.length - 1);
            if (owner == null || !owner.hasAttributeNS(nsOrNull(last.namespace), last.local)) throw missing(path);
            owner.removeAttributeNS(nsOrNull(last.namespace), last.local);
            return this;
        }
        Element element = walk(steps, steps.length);
        if (element == null || element == document.getDocumentElement()) throw missing(path);
        element.getParentNode().removeChild(element);
        return this;
    }

    /** The elements matching the last step (its index is ignored), in document order. */
    public List<Element> elements(String path) {
        Step[] steps = parsePath(path);
        Step last = steps[steps.length - 1];
        if (last.attribute) throw new IllegalArgumentException("Not an element path.");
        if (steps.length == 1) {
            return matches(document.getDocumentElement(), last) ? List.of(document.getDocumentElement()) : List.of();
        }
        Element parent = walk(steps, steps.length - 1);
        return parent == null ? List.of() : children(parent, last);
    }

    private static IllegalStateException missing(String path) {
        return new IllegalStateException("Not found in the object document: " + path);
    }

    private static String nsOrNull(String namespace) {
        return namespace == null || namespace.isEmpty() ? null : namespace;
    }

    private Element walk(Step[] steps, int length) {
        Element current = document.getDocumentElement();
        if (length == 0 || !matches(current, steps[0]) || steps[0].index > 1) return null;
        for (int i = 1; i < length; i++) {
            List<Element> candidates = children(current, steps[i]);
            if (steps[i].index > candidates.size()) return null;
            current = candidates.get(steps[i].index - 1);
        }
        return current;
    }

    private static boolean matches(Element element, Step step) {
        String ns = element.getNamespaceURI();
        return step.local.equals(element.getLocalName())
                && (ns == null ? step.namespace.isEmpty() : ns.equals(step.namespace));
    }

    private static List<Element> children(Element parent, Step step) {
        List<Element> found = new ArrayList<>();
        for (Node node = parent.getFirstChild(); node != null; node = node.getNextSibling()) {
            if (node instanceof Element element && matches(element, step)) found.add(element);
        }
        return found;
    }

    private record Step(String namespace, String local, int index, boolean attribute) {}

    private static Step[] parsePath(String path) {
        List<Step> steps = new ArrayList<>();
        int i = 0;
        int n = path.length();
        while (i < n) {
            if (path.charAt(i) == '/') {
                i++;
                continue;
            }
            boolean attribute = path.charAt(i) == '@';
            if (attribute) i++;
            String namespace = "";
            if (i < n && path.charAt(i) == '{') {
                int close = path.indexOf('}', i);
                if (close < 0) throw new IllegalArgumentException("Bad path: " + path);
                namespace = path.substring(i + 1, close);
                i = close + 1;
            }
            int start = i;
            while (i < n && path.charAt(i) != '/' && path.charAt(i) != '[') i++;
            String local = path.substring(start, i);
            int index = 1;
            if (i < n && path.charAt(i) == '[') {
                int close = path.indexOf(']', i);
                if (close < 0) throw new IllegalArgumentException("Bad path: " + path);
                try {
                    index = Integer.parseInt(path.substring(i + 1, close));
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("Bad path: " + path);
                }
                if (index < 1) throw new IllegalArgumentException("Bad path: " + path);
                i = close + 1;
            }
            if (local.isEmpty()) throw new IllegalArgumentException("Bad path: " + path);
            if (attribute && i < n) throw new IllegalArgumentException("An attribute must end the path: " + path);
            steps.add(new Step(namespace, local, index, attribute));
        }
        if (steps.isEmpty() || steps.get(0).attribute) throw new IllegalArgumentException("Bad path: " + path);
        return steps.toArray(new Step[0]);
    }
}
