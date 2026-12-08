package io.github.pwniel399.webauthn;

import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.geom.RoundRectangle2D;
import java.awt.image.BufferedImage;
import java.util.List;

/** Report-ready PNG of the Overview: header, assessment summary, checks table and flag strip. Light theme. */
final class OverviewImage {

    private static final boolean DARK = false;
    private static final int PAD = 32;
    private static final int ROW = 24;

    private OverviewImage() {}

    static BufferedImage render(WebAuthnMessage m, Analysis.Result r, int width, int scale) {
        int height = height(r);
        BufferedImage img = new BufferedImage(width * scale, height * scale, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        try {
            g.scale(scale, scale);
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g.setColor(Ui.canvasBg(DARK));
            g.fillRect(0, 0, width, height);
            paint(g, m, r, width);
        } finally {
            g.dispose();
        }
        return img;
    }

    private static int height(Analysis.Result r) {
        int h = 130;
        h += 40 + r.summary.size() * ROW + 20;
        h += 40 + (r.checks.size() + 1) * ROW + 20;
        if (!r.flags.isEmpty()) h += 40 + 74 + 20;
        h += 40;
        return h;
    }

    private static Font f(int style, float size) {
        return new Font(Font.DIALOG, style, 12).deriveFont(style, size);
    }

    private static void paint(Graphics2D g, WebAuthnMessage m, Analysis.Result r, int w) {
        int y = PAD + 8;
        g.setColor(Ui.fg(DARK));
        g.setFont(f(Font.BOLD, 20f));
        g.drawString(r.title, PAD, y + 4);
        y += 28;
        g.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        g.setColor(Ui.fg(DARK));
        g.drawString(ellipsize(g, (r.endpoint == null ? "(endpoint unknown)" : r.endpoint)
                + (m.host != null ? "   [" + m.host + "]" : "") + (m.statusCode != null ? "   HTTP " + m.statusCode : ""), w - 2 * PAD), PAD, y);
        y += 20;
        g.setFont(f(Font.PLAIN, 12f));
        g.drawString(ellipsize(g, "Expected RP ID: " + (r.expectedRpId == null ? "not known independently" : r.expectedRpId + " (" + r.expectedRpSource + ")")
                + (r.derivedRpId != null ? "   ·   derived from origin (heuristic): " + r.derivedRpId : "")
                + "   ·   origin allowlist: " + (r.allowlist.isEmpty() ? "not configured" : String.join(", ", r.allowlist)), w - 2 * PAD), PAD, y);
        y += 18;
        g.setFont(f(Font.ITALIC, 11f));
        g.setColor(Ui.dim(DARK));
        g.drawString("Structural decoding only, no cryptographic verification. Sensitive values redacted.", PAD, y);
        y += 26;

        // summary
        y = section(g, "Assessment summary", y, w);
        g.setFont(f(Font.PLAIN, 13f));
        for (Analysis.SummaryItem s : r.summary) {
            StatusIcon.paint(g, PAD + 6, y - 12, 14, s.status, DARK);
            g.setColor(Ui.fg(DARK));
            g.setFont(f(Font.PLAIN, 13f));
            g.drawString(ellipsize(g, s.text, w - 2 * PAD - 32), PAD + 30, y);
            y += ROW;
        }
        y += 20;

        // checks table
        y = section(g, "Checks", y, w);
        int c1 = PAD, c2 = PAD + (int) ((w - 2 * PAD) * 0.36), c3 = PAD + (int) ((w - 2 * PAD) * 0.58);
        g.setColor(new Color(0xECEFF3));
        g.fillRect(PAD, y - 17, w - 2 * PAD, ROW);
        g.setColor(Ui.fg(DARK));
        g.setFont(f(Font.BOLD, 12f));
        g.drawString("Check", c1 + 8, y);
        g.drawString("Status", c2 + 8, y);
        g.drawString("Value", c3 + 8, y);
        y += ROW;
        for (Analysis.Check c : r.checks) {
            g.setColor(new Color(0xE3E6EA));
            g.drawLine(PAD, y - 17, w - PAD, y - 17);
            g.setFont(f(Font.PLAIN, 12f));
            g.setColor(Ui.fg(DARK));
            g.drawString(ellipsize(g, c.label, c2 - c1 - 16), c1 + 8, y);
            StatusIcon.paint(g, c2 + 8, y - 11, 13, c.status, DARK);
            g.setColor(Ui.status(c.status, DARK));
            g.setFont(f(Font.PLAIN, 12f));
            g.drawString(c.status.label, c2 + 28, y);
            g.setColor(Ui.fg(DARK));
            g.drawString(ellipsize(g, c.value, w - PAD - c3 - 16), c3 + 8, y);
            y += ROW;
        }
        y += 20;

        // flags strip
        if (!r.flags.isEmpty()) {
            y = section(g, String.format("authenticatorData flags  0x%02X = %s b", r.flagsByte, Analysis.binary(r.flagsByte)), y, w);
            List<Analysis.FlagBit> flags = r.flags;
            int gap = 8;
            int bw = (w - 2 * PAD - gap * 7) / 8;
            int top = y - 10;
            for (int i = 0; i < flags.size(); i++) {
                Analysis.FlagBit fb = flags.get(i);
                int x = PAD + i * (bw + gap);
                Color border = fb.status == Analysis.Status.MISMATCH ? Ui.bad(DARK)
                        : fb.status == Analysis.Status.NOTICE ? Ui.amber(DARK)
                        : fb.set ? Ui.accent(DARK) : Ui.muted(DARK);
                RoundRectangle2D rect = new RoundRectangle2D.Float(x, top, bw, 64, 10, 10);
                g.setColor(Ui.panelBg(DARK));
                g.fill(rect);
                g.setColor(border);
                g.setStroke(new BasicStroke(fb.set ? 2f : 1f));
                g.draw(rect);
                g.setStroke(new BasicStroke(1f));
                g.setColor(Ui.dim(DARK));
                g.setFont(f(Font.PLAIN, 10.5f));
                g.drawString(String.format("bit %d · 0x%02X", fb.bit, fb.mask), x + 8, top + 16);
                g.setFont(f(Font.BOLD, 15f));
                g.setColor(Ui.fg(DARK));
                g.drawString(fb.code, x + 8, top + 38);
                FontMetrics fm = g.getFontMetrics();
                g.setColor(fb.set ? Ui.accent(DARK) : Ui.dim(DARK));
                g.drawString(fb.set ? "1" : "0", x + 8 + fm.stringWidth(fb.code) + 10, top + 38);
                g.setFont(f(Font.PLAIN, 10.5f));
                g.setColor(Ui.dim(DARK));
                g.drawString(ellipsize(g, fb.name, bw - 16), x + 8, top + 56);
            }
            y = top + 64 + 30;
        }

        g.setFont(f(Font.PLAIN, 10.5f));
        g.setColor(Ui.dim(DARK));
        g.drawString("WebAuthn Analyzer for Burp Suite", PAD, y);
    }

    private static int section(Graphics2D g, String title, int y, int w) {
        g.setColor(Ui.fg(DARK));
        g.setFont(f(Font.BOLD, 14f));
        g.drawString(title, PAD, y);
        g.setColor(Ui.muted(DARK));
        g.drawLine(PAD, y + 8, w - PAD, y + 8);
        return y + 34;
    }

    private static String ellipsize(Graphics2D g, String s, int maxW) {
        if (s == null) return "";
        FontMetrics fm = g.getFontMetrics();
        if (fm.stringWidth(s) <= maxW) return s;
        int len = s.length();
        while (len > 0 && fm.stringWidth(s.substring(0, len)) + fm.stringWidth("...") > maxW) len--;
        return s.substring(0, Math.max(0, len)) + "...";
    }
}
