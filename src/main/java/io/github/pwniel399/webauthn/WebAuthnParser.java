package io.github.pwniel399.webauthn;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Montoya-free parsing of WebAuthn JSON bodies. Produces raw (unredacted) WebAuthnMessage objects. */
final class WebAuthnParser {

    static final ObjectMapper MAPPER = new ObjectMapper();
    static final ObjectMapper PRETTY = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
    static final int MAX_BODY = 2_000_000;

    private WebAuthnParser() {}

    // ---------------------------------------------------------------- detection

    static final String FMT_JSON = "JSON";
    static final String FMT_FORM = "FORM";
    static final String FMT_HTML = "HTML";

    /**
     * Cheap body classification without parsing: JSON, form-urlencoded or HTML that carries
     * WebAuthn fields (for example Microsoft's mysignins registration handoff). Null if neither.
     */
    static String detectFormat(byte[] body) {
        if (body == null || body.length < 10 || body.length > MAX_BODY) return null;
        int i = 0;
        while (i < body.length && i < 64) {
            int c = body[i] & 0xff;
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == 0xEF || c == 0xBB || c == 0xBF) i++;
            else break;
        }
        if (i >= body.length || i >= 64) return null;
        int first = body[i] & 0xff;
        if (first == '{' || first == '[') return FMT_JSON;
        boolean kw = containsCi(body, "clientdatajson") || containsCi(body, "attestationobject") || containsCi(body, "authenticatordata");
        if (!kw) return null;
        if (first == '<') return (containsCi(body, "data-content") || containsCi(body, "<input")) ? FMT_HTML : null;
        if (Character.isLetterOrDigit(first) || first == '_') {
            if (containsCi(body, "clientdatajson=") || containsCi(body, "attestationobject=") || containsCi(body, "authenticatordata=")) return FMT_FORM;
        }
        return null;
    }

    static boolean looksLikeWebAuthn(byte[] body) {
        String f = detectFormat(body);
        if (f == null) return false;
        if (!FMT_JSON.equals(f)) return true;
        String l = new String(body, StandardCharsets.UTF_8).toLowerCase(Locale.ROOT);
        if (l.contains("clientdatajson") || l.contains("authenticatordata") || l.contains("attestationobject")) return true;
        if (l.contains("fidoparams")) return true;
        return l.contains("\"challenge\"")
                && (l.contains("allowcredentials") || l.contains("pubkeycredparams")
                    || l.contains("\"publickey\"") || l.contains("\"rpid\""));
    }

    /** ASCII case-insensitive substring search on raw bytes (needle must be lowercase). */
    static boolean containsCi(byte[] hay, String needle) {
        int n = needle.length();
        outer:
        for (int i = 0; i + n <= hay.length; i++) {
            for (int j = 0; j < n; j++) {
                int c = hay[i + j] & 0xff;
                if (c >= 'A' && c <= 'Z') c += 32;
                if (c != needle.charAt(j)) continue outer;
            }
            return true;
        }
        return false;
    }

    private static final java.util.regex.Pattern DATA_CONTENT =
            java.util.regex.Pattern.compile("data-content\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)')", java.util.regex.Pattern.CASE_INSENSITIVE);
    private static final java.util.regex.Pattern INPUT_TAG =
            java.util.regex.Pattern.compile("<input\\b[^>]*>", java.util.regex.Pattern.CASE_INSENSITIVE);

    private static final class Extracted {
        final JsonNode root;
        final String label;
        Extracted(JsonNode root, String label) { this.root = root; this.label = label; }
    }

    private static Extracted extract(byte[] body) throws Exception {
        String f = detectFormat(body);
        if (f == null) return null;
        if (FMT_JSON.equals(f)) return new Extracted(MAPPER.readTree(body), "JSON");
        String text = new String(body, StandardCharsets.UTF_8);
        if (FMT_FORM.equals(f)) return new Extracted(formToJson(text), "application/x-www-form-urlencoded");
        return htmlToJson(text);
    }

    private static JsonNode formToJson(String text) {
        ObjectNode o = MAPPER.createObjectNode();
        for (String pair : text.trim().split("&")) {
            if (pair.isEmpty()) continue;
            int eq = pair.indexOf('=');
            String k = urlDecode(eq < 0 ? pair : pair.substring(0, eq));
            String v = eq < 0 ? "" : urlDecode(pair.substring(eq + 1));
            if (!k.isEmpty()) o.put(k, v);
        }
        return o;
    }

    private static Extracted htmlToJson(String html) {
        java.util.regex.Matcher dc = DATA_CONTENT.matcher(html);
        while (dc.find()) {
            String v = htmlUnescape(dc.group(1) != null ? dc.group(1) : dc.group(2)).trim();
            if (!v.startsWith("{")) continue;
            String l = v.toLowerCase(Locale.ROOT);
            if (!l.contains("clientdatajson") && !l.contains("attestationobject") && !l.contains("authenticatordata")) continue;
            try {
                JsonNode n = MAPPER.readTree(v);
                if (n != null && n.isObject()) return new Extracted(n, "HTML data-content attribute");
            } catch (Exception ignored) {
                // try next attribute
            }
        }
        ObjectNode o = MAPPER.createObjectNode();
        java.util.regex.Matcher in = INPUT_TAG.matcher(html);
        while (in.find()) {
            String tag = in.group();
            String name = attr(tag, "name");
            String value = attr(tag, "value");
            if (name != null && value != null) o.put(htmlUnescape(name), htmlUnescape(value));
        }
        if (ci(o, "clientDataJSON", "attestationObject", "authenticatorData") != null) return new Extracted(o, "HTML form fields");
        return null;
    }

    private static String attr(String tag, String name) {
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\\b" + name + "\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)')", java.util.regex.Pattern.CASE_INSENSITIVE).matcher(tag);
        if (!m.find()) return null;
        return m.group(1) != null ? m.group(1) : m.group(2);
    }

    private static String urlDecode(String s) {
        try {
            return java.net.URLDecoder.decode(s, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return s;
        }
    }

    static String htmlUnescape(String s) {
        if (s == null) return null;
        return s.replace("&quot;", "\"").replace("&#34;", "\"").replace("&#x22;", "\"")
                .replace("&#39;", "'").replace("&#x27;", "'").replace("&apos;", "'")
                .replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&");
    }

    static String extractJsonBody(String raw) {
        if (raw == null) return "";
        int crlf = raw.indexOf("\r\n\r\n");
        int lf = raw.indexOf("\n\n");
        int split = crlf >= 0 ? crlf : lf;
        String t = raw.trim();
        if (t.startsWith("{") || t.startsWith("[")) return t;
        if (split >= 0) return raw.substring(split).replaceFirst("^(\\r?\\n){2}", "").trim();
        return t;
    }

    // ---------------------------------------------------------------- parsing

    static WebAuthnMessage parse(byte[] body) {
        if (body == null || body.length == 0 || body.length > MAX_BODY) return null;
        try {
            Extracted ex = extract(body);
            if (ex == null) return null;
            JsonNode root = ex.root;
            if (root == null || !root.isContainerNode()) return null;
            WebAuthnMessage m = new WebAuthnMessage();
            m.root = root;
            m.bodyFormat = ex.label;

            Hit sub = find(root, null, 0, "clientDataJSON", "authenticatorData", "attestationObject");
            if (sub != null) {
                parseSubmission(sub, m);
                return m;
            }
            JsonNode opts = findOptions(root, m);
            if (opts != null) {
                parseOptions(opts, m);
                return m;
            }
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    private static final class Hit {
        final JsonNode node;
        final JsonNode parent;
        Hit(JsonNode node, JsonNode parent) { this.node = node; this.parent = parent; }
    }

    private static Hit find(JsonNode node, JsonNode parent, int depth, String... keys) {
        if (node == null || depth > 8) return null;
        if (node.isObject()) {
            if (ci(node, keys) != null) return new Hit(node, parent);
            Iterator<JsonNode> it = node.elements();
            while (it.hasNext()) {
                Hit h = find(it.next(), node, depth + 1, keys);
                if (h != null) return h;
            }
        } else if (node.isArray()) {
            for (JsonNode c : node) {
                Hit h = find(c, node, depth + 1, keys);
                if (h != null) return h;
            }
        }
        return null;
    }

    private static Hit findOptionsLike(JsonNode node, int depth) {
        if (node == null || depth > 8) return null;
        if (node.isObject()) {
            if (ci(node, "challenge") != null
                    && ci(node, "allowCredentials", "allowList", "pubKeyCredParams", "rpId", "rp", "user", "userVerification") != null) {
                return new Hit(node, null);
            }
            Iterator<JsonNode> it = node.elements();
            while (it.hasNext()) {
                Hit h = findOptionsLike(it.next(), depth + 1);
                if (h != null) return h;
            }
        } else if (node.isArray()) {
            for (JsonNode c : node) {
                Hit h = findOptionsLike(c, depth + 1);
                if (h != null) return h;
            }
        }
        return null;
    }

    private static JsonNode findOptions(JsonNode root, WebAuthnMessage m) {
        Hit pk = find(root, null, 0, "publicKey");
        if (pk != null) {
            JsonNode v = ci(pk.node, "publicKey");
            if (v != null && v.isObject() && ci(v, "challenge", "allowCredentials", "pubKeyCredParams", "rpId", "rp") != null) {
                m.optFormat = "W3C PublicKeyCredential options (publicKey)";
                return v;
            }
        }
        Hit fido = find(root, null, 0, "FidoParams");
        if (fido != null) {
            JsonNode v = ci(fido.node, "FidoParams");
            if (v != null && v.isObject()) {
                m.optFormat = "Microsoft FidoParams";
                return v;
            }
        }
        Hit g = findOptionsLike(root, 0);
        if (g != null) {
            m.optFormat = "WebAuthn options (JSON)";
            return g.node;
        }
        return null;
    }

    private static void parseSubmission(Hit hit, WebAuthnMessage m) throws Exception {
        JsonNode n = hit.node;

        JsonNode cd = ci(n, "clientDataJSON");
        if (cd != null) {
            JsonNode client;
            if (cd.isObject()) {
                client = cd;
            } else {
                String b = cd.asText();
                m.clientDataB64Length = b.length();
                client = MAPPER.readTree(decodeB64Url(b));
            }
            m.clientData = client;
            m.clientType = ciText(client, "type");
            m.origin = ciText(client, "origin");
            m.topOrigin = ciText(client, "topOrigin");
            m.crossOrigin = ciText(client, "crossOrigin");
            m.challengeB64 = ciText(client, "challenge");
        }

        String ad = ciText(n, "authenticatorData");
        if (ad != null) applyAuthData(decodeB64Url(ad), m, "authenticatorData field");

        m.attestationObject = ciText(n, "attestationObject");
        if (m.attestationObject != null) {
            try {
                Object o = Cbor.read(new Cbor.Reader(decodeB64Url(m.attestationObject), 0), 0);
                if (o instanceof Map) {
                    Map<?, ?> att = (Map<?, ?>) o;
                    Object fmt = att.get("fmt");
                    if (fmt instanceof String) m.attFmt = (String) fmt;
                    m.attStmtSummary = Cbor.attStmtSummary(att.get("attStmt"));
                    Object inner = att.get("authData");
                    if (inner instanceof byte[] && m.authData == null) {
                        applyAuthData((byte[]) inner, m, "attestationObject.authData");
                    }
                }
            } catch (Exception e) {
                m.decodeNote = "attestationObject could not be decoded: " + e.getMessage();
            }
        }
        m.signature = ciText(n, "signature");
        m.userHandle = ciText(n, "userHandle");
        m.credentialId = ciText(n, "credentialId", "id", "rawId", "keyHandle");
        if (m.credentialId == null && hit.parent != null && hit.parent.isObject()) {
            m.credentialId = ciText(hit.parent, "credentialId", "id", "rawId", "keyHandle");
        }

        // client-reported metadata, set by page script next to the WebAuthn response (client controlled)
        m.clientAaguid = firstText(n, m.root, "aaguid");
        m.clientDeviceType = firstText(n, m.root, "credentialDeviceType");
        m.clientBackedUp = firstText(n, m.root, "credentialBackedUp");
        m.clientTransports = firstText(n, m.root, "transports");
        m.clientAttachment = firstText(n, m.root, "authenticatorAttachment", "authenticator");
        m.attestationParseError = firstText(n, m.root, "attestationParseError");
        String ext = firstText(n, m.root, "clientExtensionResults");
        if (ext != null) {
            String t = ext.trim();
            if (!t.startsWith("{")) {
                try {
                    String d = new String(decodeB64Url(t), StandardCharsets.UTF_8);
                    if (d.trim().startsWith("{")) t = d.trim();
                } catch (Exception ignored) {
                    // keep raw
                }
            }
            m.clientExtResults = t;
        }

        if ("webauthn.get".equalsIgnoreCase(m.clientType)) m.stage = WebAuthnMessage.Stage.AUTHENTICATION_SUBMISSION;
        else if ("webauthn.create".equalsIgnoreCase(m.clientType)) m.stage = WebAuthnMessage.Stage.REGISTRATION_SUBMISSION;
        else if (m.attestationObject != null) m.stage = WebAuthnMessage.Stage.REGISTRATION_SUBMISSION;
        else if (m.signature != null) m.stage = WebAuthnMessage.Stage.AUTHENTICATION_SUBMISSION;
        else m.stage = WebAuthnMessage.Stage.UNKNOWN;
    }

    /** Parses the fixed 37-byte header plus attested credential data and extensions when flagged. */
    static void applyAuthData(byte[] a, WebAuthnMessage m, String source) {
        m.authData = a;
        m.authDataSource = source;
        if (a.length < 37) return;
        m.rpIdHashHex = HexFormat.of().formatHex(Arrays.copyOfRange(a, 0, 32));
        m.flags = a[32] & 0xff;
        m.counter = ((a[33] & 0xffL) << 24) | ((a[34] & 0xffL) << 16) | ((a[35] & 0xffL) << 8) | (a[36] & 0xffL);
        int p = 37;
        try {
            if ((m.flags & 0x40) != 0) {
                if (a.length < p + 18) throw new IllegalArgumentException("AT flag set but attested data truncated");
                m.aaguid = uuid(a, p);
                p += 16;
                int len = ((a[p] & 0xff) << 8) | (a[p + 1] & 0xff);
                p += 2;
                if (p + len > a.length) throw new IllegalArgumentException("credentialId length exceeds authenticatorData");
                m.attestedCredIdLen = len;
                m.attestedCredIdB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(Arrays.copyOfRange(a, p, p + len));
                p += len;
                Cbor.Reader r = new Cbor.Reader(a, p);
                Object key = Cbor.read(r, 0);
                m.coseKeyLen = r.p - p;
                m.coseSummary = Cbor.coseSummary(key);
                p = r.p;
            }
            if ((m.flags & 0x80) != 0 && p < a.length) {
                Cbor.Reader r = new Cbor.Reader(a, p);
                Object ext = Cbor.read(r, 0);
                m.extensionsLen = r.p - p;
                m.extensionsSummary = Cbor.keys(ext);
                p = r.p;
            }
            if (p < a.length) m.decodeNote = (a.length - p) + " unexpected trailing bytes in authenticatorData";
        } catch (Exception e) {
            m.decodeNote = "Attested data / extensions could not be decoded: " + e.getMessage();
        }
    }

    private static String uuid(byte[] a, int p) {
        String h = HexFormat.of().formatHex(Arrays.copyOfRange(a, p, p + 16));
        return h.substring(0, 8) + "-" + h.substring(8, 12) + "-" + h.substring(12, 16) + "-" + h.substring(16, 20) + "-" + h.substring(20);
    }

    private static void parseOptions(JsonNode pub, WebAuthnMessage m) {
        m.optChallenge = ciText(pub, "challenge");
        m.optRpId = ciText(pub, "rpId");
        JsonNode rp = ci(pub, "rp");
        if (rp != null && rp.isObject()) {
            if (m.optRpId == null) m.optRpId = ciText(rp, "id");
            m.optRpName = ciText(rp, "name");
        }
        JsonNode user = ci(pub, "user");
        if (user != null && user.isObject()) {
            m.optUserName = ciText(user, "name");
            m.optUserDisplayName = ciText(user, "displayName");
            m.optUserId = ciText(user, "id");
        }
        m.optUserVerification = ciText(pub, "userVerification");
        JsonNode sel = ci(pub, "authenticatorSelection");
        if (sel != null) {
            m.optAuthenticatorSelection = sel.toString();
            if (m.optUserVerification == null) m.optUserVerification = ciText(sel, "userVerification");
        }
        m.optTimeout = ciText(pub, "timeout");
        m.optAttestation = ciText(pub, "attestation");
        JsonNode ext = ci(pub, "extensions");
        if (ext != null) m.optExtensions = ext.toString();
        JsonNode allow = ci(pub, "allowCredentials", "allowList");
        if (allow != null && allow.isArray()) m.optAllowCount = allow.size();
        JsonNode params = ci(pub, "pubKeyCredParams");
        if (params != null && params.isArray()) m.optAlgs = algs(params);

        boolean reg = params != null || user != null || rp != null || m.optAttestation != null;
        m.stage = reg ? WebAuthnMessage.Stage.REGISTRATION_OPTIONS : WebAuthnMessage.Stage.AUTHENTICATION_OPTIONS;
    }

    private static String algs(JsonNode params) {
        List<String> out = new ArrayList<>();
        for (JsonNode p : params) {
            JsonNode a = ci(p, "alg");
            if (a == null) continue;
            int alg = a.asInt();
            out.add(algName(alg) + " (" + alg + ")");
        }
        return out.isEmpty() ? params.toString() : String.join(", ", out);
    }

    static String algName(int alg) {
        switch (alg) {
            case -7:   return "ES256";
            case -8:   return "EdDSA";
            case -35:  return "ES384";
            case -36:  return "ES512";
            case -37:  return "PS256";
            case -47:  return "ES256K";
            case -257: return "RS256";
            case -258: return "RS384";
            case -259: return "RS512";
            default:   return "alg";
        }
    }

    // ---------------------------------------------------------------- redaction

    /** Secrets, identifiers and personal data. Matched case-insensitively on JSON keys, value nodes only. */
    private static final Set<String> SENSITIVE = new HashSet<>(Arrays.asList(
            // WebAuthn identifiers and proofs
            "challenge", "id", "rawid", "credentialid", "keyhandle", "signature", "userhandle",
            "fidochallenge", "sfidochallenge",
            // session / flow tokens (incl. Microsoft login)
            "flowtoken", "sft", "ppft", "ctx", "sctx", "canary", "apicanary", "continuation",
            "continuationtoken", "originalrequest", "sessionid", "session_state", "sessiontoken", "state",
            "nonce", "code", "token", "access_token", "id_token", "refresh_token", "authorization",
            "password", "passwd", "otc", "hpgrequestid",
            // personal data
            "username", "name", "displayname", "email", "upn", "login", "loginhint", "login_hint",
            "phone", "phonenumber"));

    static JsonNode redact(JsonNode n) {
        if (n == null) return null;
        JsonNode copy = n.deepCopy();
        redactInPlace(copy, null);
        return copy;
    }

    private static void redactInPlace(JsonNode n, String parentKey) {
        if (n.isObject()) {
            ObjectNode o = (ObjectNode) n;
            List<String> names = new ArrayList<>();
            o.fieldNames().forEachRemaining(names::add);
            for (String k : names) {
                JsonNode v = o.get(k);
                if (v == null || v.isNull()) continue;
                String lk = k.toLowerCase(Locale.ROOT);
                if (lk.equals("clientdatajson") && v.isTextual()) {
                    o.put(k, "[hidden] base64url clientDataJSON, " + v.asText().length() + " chars (decoded in Client Data tab)");
                } else if (lk.equals("attestationobject") && v.isTextual()) {
                    o.put(k, "[hidden] base64url attestationObject, " + v.asText().length() + " chars (decoded in Authenticator Data and Credential tabs)");
                } else if ((lk.equals("id") || lk.equals("name")) && "rp".equalsIgnoreCase(parentKey)) {
                    // RP ID and RP name are not sensitive
                } else if (lk.equals("type") || lk.equals("origin") || lk.equals("toporigin") || lk.equals("rpid")) {
                    // descriptive, needed for review
                } else if (SENSITIVE.contains(lk) && v.isValueNode() && !v.isBoolean()) {
                    o.put(k, "[hidden] " + v.asText().length() + " chars");
                } else if ((lk.equals("allowcredentials") || lk.equals("allowlist") || lk.equals("excludecredentials")) && v.isArray()) {
                    ArrayNode arr = (ArrayNode) v;
                    for (int i = 0; i < arr.size(); i++) {
                        JsonNode e = arr.get(i);
                        if (e.isTextual()) arr.set(i, TextNode.valueOf("[hidden] " + e.asText().length() + " chars"));
                        else redactInPlace(e, k);
                    }
                } else {
                    redactInPlace(v, k);
                }
            }
        } else if (n.isArray()) {
            for (JsonNode c : n) redactInPlace(c, parentKey);
        }
    }

    static String pretty(JsonNode n) {
        if (n == null) return null;
        try {
            return PRETTY.writeValueAsString(n).replace("\r\n", "\n");
        } catch (Exception e) {
            return n.toString();
        }
    }

    // ---------------------------------------------------------------- helpers

    private static String firstText(JsonNode a, JsonNode b, String... keys) {
        String v = ciText(a, keys);
        if ((v == null || v.isBlank()) && b != null && b != a) v = ciText(b, keys);
        return v == null || v.isBlank() ? null : v;
    }

    static JsonNode ci(JsonNode obj, String... keys) {
        if (obj == null || !obj.isObject()) return null;
        Iterator<Map.Entry<String, JsonNode>> it = obj.fields();
        while (it.hasNext()) {
            Map.Entry<String, JsonNode> e = it.next();
            JsonNode v = e.getValue();
            if (v == null || v.isNull()) continue;
            for (String k : keys) {
                if (e.getKey().equalsIgnoreCase(k)) return v;
            }
        }
        return null;
    }

    static String ciText(JsonNode obj, String... keys) {
        JsonNode v = ci(obj, keys);
        if (v == null) return null;
        return v.isValueNode() ? v.asText() : v.toString();
    }

    static byte[] decodeB64Url(String value) {
        String n = value.trim().replace('+', '-').replace('/', '_');
        int eq = n.indexOf('=');
        if (eq >= 0) n = n.substring(0, eq);
        return Base64.getUrlDecoder().decode(n);
    }
}
