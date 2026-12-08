package io.github.pwniel399.webauthn;

import com.fasterxml.jackson.databind.JsonNode;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/** Raw, unredacted parse result of one WebAuthn-shaped HTTP message plus its transport metadata. */
final class WebAuthnMessage {

    enum Stage {
        REGISTRATION_OPTIONS,
        REGISTRATION_SUBMISSION,
        AUTHENTICATION_OPTIONS,
        AUTHENTICATION_SUBMISSION,
        UNKNOWN
    }

    Stage stage = Stage.UNKNOWN;

    // transport (filled by Messages)
    String method;
    String path;
    String host;
    Integer statusCode;
    boolean fromResponse;

    // body
    String bodyFormat;
    JsonNode root;
    JsonNode clientData;
    int clientDataB64Length;

    // client data
    String clientType;
    String origin;
    String topOrigin;
    String crossOrigin;
    String challengeB64;

    // authenticator data
    byte[] authData;
    String authDataSource;
    String rpIdHashHex;
    int flags = -1;
    long counter = -1;

    // attested credential data / extensions / attestationObject (CBOR)
    String aaguid;
    Integer attestedCredIdLen;
    String attestedCredIdB64;
    String coseSummary;
    Integer coseKeyLen;
    String extensionsSummary;
    Integer extensionsLen;
    String attFmt;
    String attStmtSummary;
    String decodeNote;

    // credential
    String credentialId;
    String signature;
    String userHandle;
    String attestationObject;

    // client-reported metadata (set by page script, client controlled)
    String clientAaguid;
    String clientDeviceType;
    String clientBackedUp;
    String clientTransports;
    String clientAttachment;
    String clientExtResults;
    String attestationParseError;

    // options (server -> client)
    String optFormat;
    String optChallenge;
    String optRpId;
    String optRpName;
    String optUserName;
    String optUserDisplayName;
    String optUserId;
    String optUserVerification;
    String optTimeout;
    String optAttestation;
    String optAuthenticatorSelection;
    String optExtensions;
    String optAlgs;
    Integer optAllowCount;

    boolean isSubmission() {
        return stage == Stage.AUTHENTICATION_SUBMISSION || stage == Stage.REGISTRATION_SUBMISSION || stage == Stage.UNKNOWN;
    }

    boolean isOptions() {
        return stage == Stage.AUTHENTICATION_OPTIONS || stage == Stage.REGISTRATION_OPTIONS;
    }

    boolean isRegistration() {
        return stage == Stage.REGISTRATION_OPTIONS || stage == Stage.REGISTRATION_SUBMISSION;
    }

    boolean hasAuthData() {
        return authData != null && authData.length >= 37 && flags >= 0;
    }

    String originHost() {
        if (origin == null) return null;
        try {
            return new URI(origin).getHost();
        } catch (Exception e) {
            return null;
        }
    }

    boolean echoedInResponse() {
        return fromResponse && isSubmission();
    }

    String title() {
        if (echoedInResponse()) {
            return stage == Stage.REGISTRATION_SUBMISSION
                    ? "WebAuthn Registration Data in Response (server \u2192 client)"
                    : "WebAuthn Assertion Data in Response (server \u2192 client)";
        }
        switch (stage) {
            case AUTHENTICATION_SUBMISSION: return "WebAuthn Assertion Submission (client → server)";
            case REGISTRATION_SUBMISSION:   return "WebAuthn Registration Submission (client → server)";
            case AUTHENTICATION_OPTIONS:    return "WebAuthn Assertion Options (server → client)";
            case REGISTRATION_OPTIONS:      return "WebAuthn Creation Options (server → client)";
            default:                        return "WebAuthn Payload (stage not classified)";
        }
    }

    /** Full endpoint for tables/export. IDs in the path and the query string are hidden unless show is true. */
    String endpointFull(boolean show) {
        if (path == null) return method;
        String p = show ? path : abstractPath(path) + (path.contains("?") ? "?[query hidden]" : "");
        return (method == null ? "" : method + " ") + p;
    }

    /** Short endpoint label for the diagram. */
    String endpointShort(int maxLen) {
        if (path == null) return null;
        return (method == null ? "" : method + " ") + compactPath(abstractPath(path), maxLen);
    }

    // ---- path helpers ----

    private static final Pattern UUID_RE = Pattern.compile("(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Pattern TOKENISH = Pattern.compile("[A-Za-z0-9_\\-=~%+]+");

    static String stripQuery(String p) {
        if (p == null) return null;
        int q = p.indexOf('?');
        return q >= 0 ? p.substring(0, q) : p;
    }

    static boolean looksLikeId(String seg) {
        if (seg == null || seg.isEmpty()) return false;
        if (UUID_RE.matcher(seg).matches()) return true;
        if (seg.matches("\\d{6,}")) return true;
        if (!TOKENISH.matcher(seg).matches()) return false;
        if (seg.length() >= 32) return true;
        boolean digit = false, letter = false;
        for (int i = 0; i < seg.length(); i++) {
            char c = seg.charAt(i);
            if (Character.isDigit(c)) digit = true;
            if (Character.isLetter(c)) letter = true;
        }
        return seg.length() >= 16 && digit && letter;
    }

    static String abstractPath(String p) {
        String s = stripQuery(p);
        if (s == null || s.isEmpty()) return s;
        String[] parts = s.split("/", -1);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) sb.append('/');
            sb.append(looksLikeId(parts[i]) ? "{id}" : parts[i]);
        }
        return sb.toString();
    }

    static String compactPath(String p, int maxLen) {
        if (p == null || maxLen <= 0 || p.length() <= maxLen) return p;
        List<String> segs = new ArrayList<>();
        for (String x : p.split("/")) if (!x.isEmpty()) segs.add(x);
        if (segs.size() <= 3) return p.substring(0, Math.max(0, maxLen - 3)) + "...";
        String out = "/" + segs.get(0) + "/.../" + String.join("/", segs.subList(segs.size() - 3, segs.size()));
        if (out.length() > maxLen) out = "/.../" + String.join("/", segs.subList(segs.size() - 2, segs.size()));
        return out;
    }
}
