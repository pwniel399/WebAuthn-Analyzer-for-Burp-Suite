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

    static boolean looksLikeWebAuthn(byte[] body) {
        if (body == null || body.length < 10 || body.length > MAX_BODY) return false;
        String s = new String(body, StandardCharsets.UTF_8).replace("﻿", "").trim();
        if (s.isEmpty() || (s.charAt(0) != '{' && s.charAt(0) != '[')) return false;
        String l = s.toLowerCase(Locale.ROOT);
        if (l.contains("clientdatajson") || l.contains("authenticatordata") || l.contains("attestationobject")) return true;
        if (l.contains("fidoparams")) return true;
        return l.contains("\"challenge\"")
                && (l.contains("allowcredentials") || l.contains("pubkeycredparams")
                    || l.contains("\"publickey\"") || l.contains("\"rpid\""));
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
            JsonNode root = MAPPER.readTree(body);
            if (root == null || !root.isContainerNode()) return null;
            WebAuthnMessage m = new WebAuthnMessage();
            m.root = root;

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
