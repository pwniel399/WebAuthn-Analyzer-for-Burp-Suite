package io.github.pwniel399.webauthn;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyRequestHandler;
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;

import java.util.ArrayList;
import java.util.List;

/**
 * Highlights every Proxy history item the extension can decode, plus the response that issued
 * the challenge of a submission (found by correlation). Existing user highlights are never
 * overwritten; notes are appended.
 *
 *   BLUE     options / challenge responses (server -> client)
 *   ORANGE   assertion submissions
 *   MAGENTA  registration submissions
 *   CYAN     challenge source found by correlation (not WebAuthn-shaped itself)
 */
final class ProxyMarker implements ProxyRequestHandler, ProxyResponseHandler {

    static final HighlightColor OPTIONS = HighlightColor.BLUE;
    static final HighlightColor ASSERTION = HighlightColor.ORANGE;
    static final HighlightColor REGISTRATION = HighlightColor.MAGENTA;
    static final HighlightColor SOURCE = HighlightColor.CYAN;
    static final String LEGEND = "Blue: options/challenge responses  ·  Orange: assertion submissions  ·  "
            + "Magenta: registration submissions  ·  Cyan: challenge source found by correlation";

    private static final int MAX_EXISTING = 3000;

    private final MontoyaApi api;

    ProxyMarker(MontoyaApi api) {
        this.api = api;
    }

    // ------------------------------------------------------------------ live traffic

    @Override
    public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest req) {
        if (!Settings.highlightProxy()) return ProxyRequestReceivedAction.continueWith(req);
        try {
            byte[] body = Messages.webauthnBody(req.body());
            if (body == null) return ProxyRequestReceivedAction.continueWith(req);
            WebAuthnMessage m = WebAuthnParser.parse(body);
            if (m == null) return ProxyRequestReceivedAction.continueWith(req);
            Annotations a = req.annotations();
            apply(a, colorFor(m), noteFor(m));
            if (m.isSubmission()) {
                Messages.fillRequest(m, req);
                ContextResolver.markSourceAsync(api, m);
            }
            return ProxyRequestReceivedAction.continueWith(req, a);
        } catch (Exception e) {
            return ProxyRequestReceivedAction.continueWith(req);
        }
    }

    @Override
    public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest req) {
        return ProxyRequestToBeSentAction.continueWith(req);
    }

    @Override
    public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse resp) {
        if (!Settings.highlightProxy()) return ProxyResponseReceivedAction.continueWith(resp);
        try {
            byte[] body = Messages.webauthnBody(resp.body());
            if (body == null) return ProxyResponseReceivedAction.continueWith(resp);
            WebAuthnMessage m = WebAuthnParser.parse(body);
            if (m == null) return ProxyResponseReceivedAction.continueWith(resp);
            m.fromResponse = true;
            Annotations a = resp.annotations();
            apply(a, colorFor(m), noteFor(m));
            return ProxyResponseReceivedAction.continueWith(resp, a);
        } catch (Exception e) {
            return ProxyResponseReceivedAction.continueWith(resp);
        }
    }

    @Override
    public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse resp) {
        return ProxyResponseToBeSentAction.continueWith(resp);
    }

    // ------------------------------------------------------------------ existing history

    /** Marks decodable items in the last MAX_EXISTING history entries. Returns the number of items marked. */
    static int markExisting(MontoyaApi api) {
        List<ProxyHttpRequestResponse> hist = api.proxy().history();
        int n = hist.size();
        int marked = 0;
        List<WebAuthnMessage> submissions = new ArrayList<>();
        for (int i = Math.max(0, n - MAX_EXISTING); i < n; i++) {
            ProxyHttpRequestResponse e = hist.get(i);
            boolean hit = false;
            try {
                HttpRequest rq = e.finalRequest();
                byte[] b = rq == null ? null : Messages.webauthnBody(rq.body());
                WebAuthnMessage m = b == null ? null : WebAuthnParser.parse(b);
                if (m != null) {
                    apply(e.annotations(), colorFor(m), noteFor(m));
                    hit = true;
                    if (m.isSubmission()) {
                        Messages.fillRequest(m, rq);
                        submissions.add(m);
                    }
                }
                HttpResponse rs = e.originalResponse();
                byte[] rb = rs == null ? null : Messages.webauthnBody(rs.body());
                WebAuthnMessage o = rb == null ? null : WebAuthnParser.parse(rb);
                if (o != null) {
                    o.fromResponse = true;
                    apply(e.annotations(), colorFor(o), noteFor(o));
                    hit = true;
                }
            } catch (Exception ignored) {
                // skip entries that cannot be read
            }
            if (hit) marked++;
        }
        for (WebAuthnMessage m : submissions) {
            try {
                if (ContextResolver.resolve(api, m, true).optionsFound()) marked++;
            } catch (Exception ignored) {
                // best effort
            }
        }
        return marked;
    }

    // ------------------------------------------------------------------ helpers

    static void apply(Annotations a, HighlightColor color, String note) {
        if (a == null) return;
        HighlightColor cur = a.highlightColor();
        if (cur == null || cur == HighlightColor.NONE) a.setHighlightColor(color);
        String n = a.notes();
        if (n == null || n.isBlank()) a.setNotes(note);
        else if (!n.contains("WebAuthn")) a.setNotes(n + " | " + note);
    }

    static HighlightColor colorFor(WebAuthnMessage m) {
        switch (m.stage) {
            case AUTHENTICATION_OPTIONS:
            case REGISTRATION_OPTIONS:
                return OPTIONS;
            case REGISTRATION_SUBMISSION:
                return REGISTRATION;
            default:
                return ASSERTION;
        }
    }

    static String noteFor(WebAuthnMessage m) {
        if (m.echoedInResponse()) {
            return m.stage == WebAuthnMessage.Stage.REGISTRATION_SUBMISSION
                    ? "WebAuthn: registration data in response" : "WebAuthn: assertion data in response";
        }
        switch (m.stage) {
            case AUTHENTICATION_OPTIONS:    return "WebAuthn: assertion options";
            case REGISTRATION_OPTIONS:      return "WebAuthn: creation options";
            case REGISTRATION_SUBMISSION:   return "WebAuthn: registration submission";
            case AUTHENTICATION_SUBMISSION: return "WebAuthn: assertion submission";
            default:                        return "WebAuthn: payload";
        }
    }
}
