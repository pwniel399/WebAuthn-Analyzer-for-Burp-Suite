package io.github.pwniel399.webauthn;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Builds WebAuthnMessage objects from Montoya types or pasted raw text. */
final class Messages {

    private static final Pattern REQUEST_LINE = Pattern.compile("^([A-Z]+)\\s+(\\S+)\\s+HTTP/");
    private static final Pattern HOST_HEADER = Pattern.compile("(?im)^Host:\\s*(\\S+)");

    private Messages() {}

    static byte[] bytes(ByteArray b) {
        return b == null ? new byte[0] : b.getBytes();
    }

    /**
     * Cheap pre-filter for the Proxy handler and history scans: returns the body only if it starts
     * with a JSON container and looks WebAuthn-shaped, without copying large non-JSON bodies.
     */
    static byte[] jsonBytes(ByteArray b) {
        if (b == null) return null;
        int len = b.length();
        if (len < 10 || len > WebAuthnParser.MAX_BODY) return null;
        int limit = Math.min(len, 64);
        for (int i = 0; i < limit; i++) {
            byte c = b.getByte(i);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == (byte) 0xEF || c == (byte) 0xBB || c == (byte) 0xBF) continue;
            if (c != '{' && c != '[') return null;
            byte[] all = b.getBytes();
            return WebAuthnParser.looksLikeWebAuthn(all) ? all : null;
        }
        return null;
    }

    static WebAuthnMessage fromRequest(HttpRequestResponse rr) {
        if (rr == null || rr.request() == null) return null;
        WebAuthnMessage m = WebAuthnParser.parse(bytes(rr.request().body()));
        if (m == null) return null;
        fillRequest(m, rr.request());
        HttpResponse rs = rr.response();
        if (rs != null) {
            try { m.statusCode = (int) rs.statusCode(); } catch (Exception ignored) {}
        }
        return m;
    }

    static WebAuthnMessage fromResponse(HttpRequestResponse rr) {
        if (rr == null || rr.response() == null) return null;
        WebAuthnMessage m = WebAuthnParser.parse(bytes(rr.response().body()));
        if (m == null) return null;
        m.fromResponse = true;
        try { m.statusCode = (int) rr.response().statusCode(); } catch (Exception ignored) {}
        if (rr.request() != null) fillRequest(m, rr.request());
        return m;
    }

    static void fillRequest(WebAuthnMessage m, HttpRequest rq) {
        try { m.method = rq.method(); } catch (Exception ignored) {}
        try { m.path = rq.path(); } catch (Exception ignored) {}
        try { if (rq.httpService() != null) m.host = rq.httpService().host(); } catch (Exception ignored) {}
        if (m.host == null) {
            try { m.host = rq.headerValue("Host"); } catch (Exception ignored) {}
        }
    }

    /** For the suite tab: pasted raw HTTP request or bare JSON body. */
    static WebAuthnMessage fromRaw(String raw) {
        if (raw == null || raw.trim().isEmpty()) return null;
        String body = WebAuthnParser.extractJsonBody(raw);
        WebAuthnMessage m = WebAuthnParser.parse(body.getBytes(StandardCharsets.UTF_8));
        if (m == null) return null;
        String first = raw.trim().split("\\r?\\n", 2)[0];
        Matcher rl = REQUEST_LINE.matcher(first);
        if (rl.find()) {
            m.method = rl.group(1);
            m.path = rl.group(2);
        }
        Matcher h = HOST_HEADER.matcher(raw);
        if (h.find()) m.host = h.group(1);
        return m;
    }
}
