package com.sap.adt.mcp.tools;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Locale;
import java.util.regex.Pattern;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

/**
 * Utility for resolving ABAP object types and names to ADT REST URLs.
 */
public final class AdtUrlResolver {

    private AdtUrlResolver() {}
    private static final Pattern OBJECT_NAME = Pattern.compile("(?:/[A-Za-z0-9_]+/)?[A-Za-z0-9_$=-]+");

    public static boolean validObjectName(String name) {
        return name != null && name.length() <= 128 && OBJECT_NAME.matcher(name).matches();
    }

    private static final Map<String, String> OBJECT_URL_TEMPLATES = new LinkedHashMap<>();
    static {
        OBJECT_URL_TEMPLATES.put("CLAS", "/sap/bc/adt/oo/classes/{name}");
        OBJECT_URL_TEMPLATES.put("CLASS", "/sap/bc/adt/oo/classes/{name}");
        OBJECT_URL_TEMPLATES.put("INTF", "/sap/bc/adt/oo/interfaces/{name}");
        OBJECT_URL_TEMPLATES.put("INTERFACE", "/sap/bc/adt/oo/interfaces/{name}");
        OBJECT_URL_TEMPLATES.put("PROG", "/sap/bc/adt/programs/programs/{name}");
        OBJECT_URL_TEMPLATES.put("PROGRAM", "/sap/bc/adt/programs/programs/{name}");
        OBJECT_URL_TEMPLATES.put("TABL", "/sap/bc/adt/ddic/tables/{name}");
        OBJECT_URL_TEMPLATES.put("TABLE", "/sap/bc/adt/ddic/tables/{name}");
        OBJECT_URL_TEMPLATES.put("STRU", "/sap/bc/adt/ddic/structures/{name}");
        OBJECT_URL_TEMPLATES.put("STRUCTURE", "/sap/bc/adt/ddic/structures/{name}");
        OBJECT_URL_TEMPLATES.put("DDLS", "/sap/bc/adt/ddic/ddl/sources/{name}");
        OBJECT_URL_TEMPLATES.put("CDS", "/sap/bc/adt/ddic/ddl/sources/{name}");
        OBJECT_URL_TEMPLATES.put("DTEL", "/sap/bc/adt/ddic/dataelements/{name}");
        OBJECT_URL_TEMPLATES.put("DATAELEMENT", "/sap/bc/adt/ddic/dataelements/{name}");
        OBJECT_URL_TEMPLATES.put("DOMA", "/sap/bc/adt/ddic/domains/{name}");
        OBJECT_URL_TEMPLATES.put("DOMAIN", "/sap/bc/adt/ddic/domains/{name}");
        OBJECT_URL_TEMPLATES.put("SRVD", "/sap/bc/adt/ddic/srvd/sources/{name}");
        OBJECT_URL_TEMPLATES.put("DDLX", "/sap/bc/adt/ddic/ddlx/sources/{name}");
        OBJECT_URL_TEMPLATES.put("BDEF", "/sap/bc/adt/bopf/bdef/sources/{name}");
    }

    /**
     * Object URLs of the types that only the new DDIC, message class, authorization and number range tools use
     * (confirmed on S2D, SAP_BASIS 757). They are deliberately not in {@link #OBJECT_URL_TEMPLATES}: the existing
     * tools resolve through {@link #resolveObjectUrl}, which must not accept these types, so their input schemas and
     * behaviour stay as they were. TTYP, MSAG, AUTH, SUSO and NROB are XML documents without {@code /source/main}.
     */
    private static final Map<String, String> EXTENDED_URL_TEMPLATES = Map.of(
            "TTYP", "/sap/bc/adt/ddic/tabletypes/{name}",
            "ENQU", "/sap/bc/adt/ddic/lockobjects/sources/{name}",
            "MSAG", "/sap/bc/adt/messageclass/{name}",
            "AUTH", "/sap/bc/adt/aps/iam/auth/{name}",
            "SUSO", "/sap/bc/adt/aps/iam/suso/{name}",
            "NROB", "/sap/bc/adt/numberranges/objects/{name}");

    public static String resolveObjectUrl(String objectType, String objectName) {
        if (objectType == null || objectType.isEmpty()
                || objectName == null || objectName.isEmpty()) {
            return null;
        }
        if (!validObjectName(objectName)) throw new IllegalArgumentException("Invalid SAP object name.");
        String template = OBJECT_URL_TEMPLATES.get(objectType.toUpperCase(Locale.ROOT));
        if (template != null) {
            return template.replace("{name}", objectName.toLowerCase(Locale.ROOT).replace("/", "%2f"));
        }
        return null;
    }

    /**
     * Like {@link #resolveObjectUrl}, and also the types of {@link #EXTENDED_URL_TEMPLATES}. For the new tools only.
     */
    public static String resolveExtendedObjectUrl(String objectType, String objectName) {
        String url = resolveObjectUrl(objectType, objectName);
        if (url != null || objectType == null || objectName == null || objectName.isEmpty()) return url;
        String template = EXTENDED_URL_TEMPLATES.get(objectType.toUpperCase(Locale.ROOT));
        return template == null ? null
                : template.replace("{name}", objectName.toLowerCase(Locale.ROOT).replace("/", "%2f"));
    }

    public static String resolveSourceUrl(String objectType, String objectName) {
        String objectUrl = resolveObjectUrl(objectType, objectName);
        if (objectUrl != null) {
            return objectUrl + "/source/main";
        }
        return null;
    }

    public static JsonArray buildTypeEnumArray() {
        JsonArray arr = new JsonArray();
        arr.add("CLAS"); arr.add("INTF"); arr.add("PROG");
        arr.add("TABL"); arr.add("STRU"); arr.add("DDLS");
        arr.add("CDS");  arr.add("DTEL"); arr.add("DOMA");
        arr.add("SRVD"); arr.add("DDLX"); arr.add("BDEF");
        return arr;
    }

    public static final String TYPE_DESCRIPTION =
            "Object type: CLAS (class), INTF (interface), PROG (program), "
            + "TABL (table), STRU (structure), DDLS/CDS (CDS view), "
            + "DTEL (data element), DOMA (domain), SRVD (service definition), "
            + "DDLX (metadata extension), BDEF (behavior definition)";

    public static JsonObject buildTypeProperty() {
        JsonObject prop = new JsonObject();
        prop.addProperty("type", "string");
        prop.addProperty("description", TYPE_DESCRIPTION);
        prop.add("enum", buildTypeEnumArray());
        return prop;
    }

    public static JsonObject buildNameProperty() {
        JsonObject prop = new JsonObject();
        prop.addProperty("type", "string");
        prop.addProperty("description", "Object name (e.g. 'ZCL_MY_CLASS', 'MARA'). Case-insensitive.");
        return prop;
    }
}
