package io.github.pwniel399.webauthn;

import javax.swing.UIManager;
import java.awt.Color;

/** Palette shared by all custom-drawn components. Dark/light picked from Burp's LaF background luminance. */
final class Ui {

    private Ui() {}

    static boolean isDark() {
        Color bg = UIManager.getColor("Panel.background");
        if (bg == null) return false;
        double lum = (0.2126 * bg.getRed() + 0.7152 * bg.getGreen() + 0.0722 * bg.getBlue()) / 255.0;
        return lum < 0.5;
    }

    static Color fg(boolean d)        { return d ? new Color(0xE0E0E0) : new Color(0x212121); }
    static Color dim(boolean d)       { return d ? new Color(0xA0A0A0) : new Color(0x616161); }
    static Color muted(boolean d)     { return d ? new Color(0x7A7A7A) : new Color(0xA8A8A8); }
    static Color accent(boolean d)    { return d ? new Color(0x64B5F6) : new Color(0x1565C0); }
    static Color highlight(boolean d) { return d ? new Color(0xFFB74D) : new Color(0xE65100); }
    static Color panelBg(boolean d)   { return d ? new Color(0x3C3F41) : new Color(0xFFFFFF); }
    static Color canvasBg(boolean d)  { return d ? new Color(0x2B2B2B) : new Color(0xFAFAFA); }
    static Color ok(boolean d)        { return d ? new Color(0x81C784) : new Color(0x2E7D32); }
    static Color bad(boolean d)       { return d ? new Color(0xE57373) : new Color(0xC62828); }
    static Color amber(boolean d)     { return d ? new Color(0xFFB74D) : new Color(0xB26A00); }
    static Color info(boolean d)      { return d ? new Color(0x90A4AE) : new Color(0x546E7A); }
    static Color context(boolean d)   { return d ? new Color(0x64B5F6) : new Color(0x1565C0); }

    static Color status(Analysis.Status s, boolean d) {
        switch (s) {
            case OK:               return ok(d);
            case MISMATCH:         return bad(d);
            case HEURISTIC:
            case NOTICE:           return amber(d);
            case REQUIRES_CONTEXT: return context(d);
            case NOT_VERIFIABLE:   return muted(d);
            default:               return info(d);
        }
    }

    static String hex(Color c) {
        return String.format("#%02x%02x%02x", c.getRed(), c.getGreen(), c.getBlue());
    }

    static String esc(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
