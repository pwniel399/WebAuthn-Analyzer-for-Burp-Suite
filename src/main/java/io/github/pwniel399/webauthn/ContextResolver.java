package io.github.pwniel399.webauthn;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;

import javax.swing.SwingUtilities;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Correlates a submission with Proxy history, off the EDT:
 *  - finds the earlier response that issued the same challenge (and reads rpId / userVerification from it)
 *  - finds another assertion with the same credential id to compare sign counters
 */
final class ContextResolver {

    private static final int MAX_ENTRIES = 3000;
    private static final int MAX_BODY = 1_500_000;
    private static final int MIN_VARIANT = 16;

    private static final Pattern RPID = Pattern.compile("\"rpId\"\\s*:\\s*\"([^\"]+)\"", Pattern.CASE_INSENSITIVE);
    private static final Pattern RP_OBJ_ID = Pattern.compile("\"rp\"\\s*:\\s*\\{[^{}]*?\"id\"\\s*:\\s*\"([^\"]+)\"", Pattern.CASE_INSENSITIVE);
    private static final Pattern UV = Pattern.compile("\"userVerification\"\\s*:\\s*\"([^\"]+)\"", Pattern.CASE_INSENSITIVE);

    private static final ExecutorService EXEC = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "webauthn-analyzer-context");
        t.setDaemon(true);
        return t;
    });

    private static final Map<String, WebAuthnContext> CACHE = new ConcurrentHashMap<>();

    private ContextResolver() {}

    static void resolveAsync(MontoyaApi api, WebAuthnMessage m, Consumer<WebAuthnContext> callback) {
        if (api == null || m == null || !m.isSubmission() || !Settings.historyLookup()) {
            WebAuthnContext c = WebAuthnContext.disabled();
            SwingUtilities.invokeLater(() -> callback.accept(c));
            return;
        }
        String key = cacheKey(m);
        WebAuthnContext cached = key == null ? null : CACHE.get(key);
        if (cached != null) {
            SwingUtilities.invokeLater(() -> callback.accept(cached));
            return;
        }
        EXEC.submit(() -> {
            WebAuthnContext c;
            try {
                c = resolve(api, m, Settings.highlightProxy());
            } catch (Throwable t) {
                c = new WebAuthnContext();
                c.lookupEnabled = true;
                c.lookupDone = true;
                c.error = t.getClass().getSimpleName() + ": " + t.getMessage();
            }
            if (key != null && c.optionsFound()) {
                if (CACHE.size() > 256) CACHE.clear();
                CACHE.put(key, c);
            }
            WebAuthnContext fc = c;
            SwingUtilities.invokeLater(() -> callback.accept(fc));
        });
    }

    private static String cacheKey(WebAuthnMessage m) {
        if (m.challengeB64 == null) return null;
        return m.challengeB64 + "|" + (m.signature == null ? "" : m.signature);
    }

    /** Fire-and-forget: correlate a submission seen by the Proxy handler and highlight its challenge source. */
    static void markSourceAsync(MontoyaApi api, WebAuthnMessage m) {
        if (api == null || m == null || m.challengeB64 == null) return;
        EXEC.submit(() -> {
            try {
                WebAuthnContext c = resolve(api, m, true);
                String key = cacheKey(m);
                if (key != null && c.optionsFound()) {
                    if (CACHE.size() > 256) CACHE.clear();
                    CACHE.put(key, c);
                }
            } catch (Throwable ignored) {
                // best effort
            }
        });
    }

    static WebAuthnContext resolve(MontoyaApi api, WebAuthnMessage m, boolean mark) {
        WebAuthnContext c = new WebAuthnContext();
        c.lookupEnabled = true;

        List<ProxyHttpRequestResponse> hist = api.proxy().history();
        int n = hist.size();
        int min = Math.max(0, n - MAX_ENTRIES);

        // 1) locate this message in history (by its signature, which is unique per assertion)
        int ownIndex = -1;
        if (m.signature != null && m.signature.length() >= MIN_VARIANT) {
            for (int i = n - 1; i >= min; i--) {
                String rb = requestBody(hist.get(i));
                if (rb != null && rb.contains(m.signature)) {
                    ownIndex = i;
                    break;
                }
            }
        }

        // 2) find the response that issued the challenge (must be earlier than this message if known)
        List<String> variants = challengeVariants(m.challengeB64);
        if (!variants.isEmpty()) {
            int start = ownIndex >= 0 ? ownIndex - 1 : n - 1;
            for (int i = start; i >= min; i--) {
                c.scanned++;
                ProxyHttpRequestResponse e = hist.get(i);
                String body = responseBody(e);
                if (body == null) continue;
                boolean hit = false;
                for (String v : variants) {
                    if (body.contains(v)) {
                        hit = true;
                        break;
                    }
                }
                if (!hit) continue;
                c.optionsRequestLabel = label(e.finalRequest());
                if (mark) {
                    String sub = m.endpointShort(50);
                    try {
                        ProxyMarker.apply(e.annotations(), ProxyMarker.SOURCE,
                                "WebAuthn: challenge source" + (sub != null ? " for " + sub : ""));
                    } catch (Exception ignored) {
                        // annotations not writable
                    }
                }
                try {
                    HttpResponse rs = e.originalResponse();
                    if (rs != null) c.optionsStatus = (int) rs.statusCode();
                } catch (Exception ignored) {}
                WebAuthnMessage opts = WebAuthnParser.parse(body.getBytes(StandardCharsets.UTF_8));
                if (opts != null && opts.isOptions()) {
                    c.optionsRpId = opts.optRpId;
                    c.optionsUserVerification = opts.optUserVerification;
                }
                if (c.optionsRpId == null) c.optionsRpId = first(RPID, body, RP_OBJ_ID);
                if (c.optionsUserVerification == null) c.optionsUserVerification = first(UV, body, null);
                break;
            }
        }

        // 3) another assertion with the same credential id, for counter comparison
        if (m.credentialId != null && m.credentialId.length() >= 8 && m.counter >= 0) {
            for (int i = n - 1; i >= min; i--) {
                if (i == ownIndex) continue;
                if (ownIndex >= 0 && i > ownIndex) continue;
                String rb = requestBody(hist.get(i));
                if (rb == null || !rb.contains(m.credentialId)) continue;
                if (m.signature != null && rb.contains(m.signature)) continue;
                WebAuthnMessage other = WebAuthnParser.parse(rb.getBytes(StandardCharsets.UTF_8));
                if (other == null || !other.hasAuthData() || other.stage != WebAuthnMessage.Stage.AUTHENTICATION_SUBMISSION) continue;
                c.otherCounter = other.counter;
                c.otherCounterLabel = label(hist.get(i).finalRequest());
                c.otherIsEarlier = ownIndex >= 0 ? Boolean.TRUE : null;
                break;
            }
        }

        c.lookupDone = true;
        return c;
    }

    /** Challenge as it might appear in the issuing response: base64url, standard base64, or the decoded string itself. */
    static List<String> challengeVariants(String b64url) {
        List<String> out = new ArrayList<>();
        if (b64url == null || b64url.length() < MIN_VARIANT) return out;
        out.add(b64url);
        String std = b64url.replace('-', '+').replace('_', '/');
        if (!std.equals(b64url)) out.add(std);
        try {
            byte[] raw = WebAuthnParser.decodeB64Url(b64url);
            String s = new String(raw, StandardCharsets.UTF_8);
            if (s.length() >= MIN_VARIANT && isPrintable(s)) out.add(s);
        } catch (Exception ignored) {}
        return out;
    }

    private static boolean isPrintable(String s) {
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch < 0x20 || ch > 0x7e) return false;
            if (ch == '"' || ch == '\\') return false;
        }
        return true;
    }

    private static String first(Pattern p, String body, Pattern fallback) {
        Matcher mt = p.matcher(body);
        if (mt.find()) return mt.group(1);
        if (fallback != null) {
            Matcher f = fallback.matcher(body);
            if (f.find()) return f.group(1);
        }
        return null;
    }

    private static String label(HttpRequest rq) {
        if (rq == null) return "(unknown request)";
        String method = "";
        String path = "";
        try { method = rq.method(); } catch (Exception ignored) {}
        try { path = rq.path(); } catch (Exception ignored) {}
        return method + " " + WebAuthnMessage.compactPath(WebAuthnMessage.abstractPath(path), 60);
    }

    private static String requestBody(ProxyHttpRequestResponse e) {
        try {
            HttpRequest rq = e.finalRequest();
            return rq == null ? null : str(rq.body());
        } catch (Exception ex) {
            return null;
        }
    }

    private static String responseBody(ProxyHttpRequestResponse e) {
        try {
            HttpResponse rs = e.originalResponse();
            return rs == null ? null : str(rs.body());
        } catch (Exception ex) {
            return null;
        }
    }

    private static String str(ByteArray b) {
        if (b == null) return null;
        int len = b.length();
        if (len == 0 || len > MAX_BODY) return null;
        return new String(b.getBytes(), StandardCharsets.UTF_8);
    }
}
