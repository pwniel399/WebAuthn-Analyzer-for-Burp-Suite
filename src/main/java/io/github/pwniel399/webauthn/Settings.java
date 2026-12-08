package io.github.pwniel399.webauthn;

import javax.swing.SwingUtilities;
import java.lang.ref.WeakReference;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;

/** Global settings shared by the suite tab, every per-message WebAuthn tab and the Proxy marker. */
final class Settings {

    private static volatile String expectedRpId = "";
    private static volatile List<String> allowedOrigins = Collections.emptyList();
    private static volatile boolean showSensitive = false;
    private static volatile boolean historyLookup = true;
    private static volatile boolean highlightProxy = true;
    private static final List<WeakReference<WebAuthnView>> VIEWS = new ArrayList<>();

    private Settings() {}

    static String expectedRpId() { return expectedRpId; }
    static List<String> allowedOrigins() { return allowedOrigins; }
    static boolean showSensitive() { return showSensitive; }
    static boolean historyLookup() { return historyLookup; }
    static boolean highlightProxy() { return highlightProxy; }

    static void setExpectedRpId(String v) {
        String n = v == null ? "" : v.trim().toLowerCase(Locale.ROOT);
        if (!n.equals(expectedRpId)) {
            expectedRpId = n;
            notifyViews(false);
        }
    }

    /** Comma, semicolon or whitespace separated. Entries like https://*.example.com match subdomains. */
    static void setAllowedOrigins(String text) {
        List<String> out = new ArrayList<>();
        if (text != null) {
            for (String s : text.split("[,;\\s]+")) {
                String n = normalizeOrigin(s);
                if (!n.isEmpty() && !out.contains(n)) out.add(n);
            }
        }
        if (!out.equals(allowedOrigins)) {
            allowedOrigins = Collections.unmodifiableList(out);
            notifyViews(false);
        }
    }

    static String allowedOriginsText() {
        return String.join(", ", allowedOrigins);
    }

    static void setShowSensitive(boolean v) {
        if (v != showSensitive) {
            showSensitive = v;
            notifyViews(false);
        }
    }

    static void setHistoryLookup(boolean v) {
        if (v != historyLookup) {
            historyLookup = v;
            notifyViews(true);
        }
    }

    static void setHighlightProxy(boolean v) {
        highlightProxy = v;
    }

    static String normalizeOrigin(String s) {
        if (s == null) return "";
        String n = s.trim().toLowerCase(Locale.ROOT);
        while (n.endsWith("/")) n = n.substring(0, n.length() - 1);
        return n;
    }

    /** Exact match, or wildcard entry scheme://*.domain matching any subdomain of domain. */
    static boolean originAllowed(String origin, List<String> list) {
        String o = normalizeOrigin(origin);
        for (String e : list) {
            if (e.equals(o)) return true;
            int star = e.indexOf("://*.");
            if (star > 0) {
                String scheme = e.substring(0, star + 3);
                String suffix = e.substring(star + 4);
                if (o.startsWith(scheme) && o.substring(scheme.length()).endsWith(suffix)
                        && o.length() > scheme.length() + suffix.length()) {
                    return true;
                }
            }
        }
        return false;
    }

    static synchronized void register(WebAuthnView v) {
        VIEWS.add(new WeakReference<>(v));
    }

    private static void notifyViews(boolean reload) {
        List<WebAuthnView> live = new ArrayList<>();
        synchronized (Settings.class) {
            Iterator<WeakReference<WebAuthnView>> it = VIEWS.iterator();
            while (it.hasNext()) {
                WebAuthnView v = it.next().get();
                if (v == null) it.remove();
                else live.add(v);
            }
        }
        SwingUtilities.invokeLater(() -> {
            for (WebAuthnView v : live) {
                if (reload) v.reload();
                else v.rerender();
            }
        });
    }
}
