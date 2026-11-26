package com.sap.adt.mcp.sap;

import java.io.IOException;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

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
 * Parses the ADT discovery document ({@code application/atomsvc+xml}) into {@link AdtCapabilities}. Eclipse-free.
 * Uses the same hardened XML settings as {@link AdtXmlParser} (no DTD, no external entities) and refuses anything
 * that is not an Atom service document with at least one collection.
 */
public final class AdtDiscoveryParser {

    private static final String NS_APP = "http://www.w3.org/2007/app";

    private AdtDiscoveryParser() {}

    /**
     * @param xml the body of {@code GET /sap/bc/adt/discovery}
     * @throws IOException if the document is not a service document or lists no collection
     */
    public static AdtCapabilities parse(String xml) throws IOException {
        if (xml == null || xml.isBlank()) throw new IOException("Empty discovery document.");
        Document document;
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
            document = builder.parse(new InputSource(new StringReader(xml)));
        } catch (Exception e) {
            throw new IOException("The discovery document is not valid XML.");
        }
        Element root = document.getDocumentElement();
        if (!NS_APP.equals(root.getNamespaceURI()) || !"service".equals(root.getLocalName())) {
            throw new IOException("The discovery document is not an Atom service document.");
        }
        Map<String, List<String>> collections = new LinkedHashMap<>();
        collect(root, collections);
        if (collections.isEmpty()) throw new IOException("The discovery document lists no collection.");
        return AdtCapabilities.of(collections);
    }

    private static void collect(Element parent, Map<String, List<String>> collections) {
        for (Node node = parent.getFirstChild(); node != null; node = node.getNextSibling()) {
            if (!(node instanceof Element element)) continue;
            if (NS_APP.equals(element.getNamespaceURI()) && "collection".equals(element.getLocalName())) {
                String href = element.getAttribute("href");
                if (!href.isBlank()) {
                    List<String> accepted = collections.computeIfAbsent(AdtCapabilities.normalize(href),
                            key -> new ArrayList<>());
                    addAccepted(element, accepted);
                }
            } else {
                collect(element, collections);
            }
        }
    }

    private static void addAccepted(Element collection, List<String> accepted) {
        for (Node node = collection.getFirstChild(); node != null; node = node.getNextSibling()) {
            if (node instanceof Element child && NS_APP.equals(child.getNamespaceURI())
                    && "accept".equals(child.getLocalName())) {
                String type = child.getTextContent() == null ? "" : child.getTextContent().trim();
                if (!type.isEmpty() && !accepted.contains(type)) accepted.add(type);
            }
        }
    }
}
