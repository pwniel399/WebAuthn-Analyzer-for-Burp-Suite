package io.github.pwniel399.webauthn;

import javax.swing.JPanel;
import javax.swing.JViewport;
import javax.swing.Scrollable;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Polygon;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.awt.geom.RoundRectangle2D;
import java.awt.image.BufferedImage;
import java.util.ArrayList;
import java.util.List;

/**
 * Sequence diagram of the WebAuthn flow for the current message.
 *
 * Line styles separate what was actually seen from what is schematic:
 *   thick orange  = this message
 *   solid blue    = observed in HTTP traffic (this message's request/response or correlated Proxy history)
 *   dashed grey   = not observed, schematic
 *   dotted grey   = browser-internal (navigator.credentials, authenticator), never visible in Burp
 */
final class FlowDiagramPanel extends JPanel implements Scrollable {

    private enum Style { CURRENT, OBSERVED, SCHEMATIC, INTERNAL }

    private static final int A = 1, B = 2, S = 3;
    private static final int TITLE_Y = 26;
    private static final int LEGEND_Y = 50;
    private static final int HEAD_TOP = 66;
    private static final int HEAD_H = 54;
    private static final int LINE_TOP = HEAD_TOP + HEAD_H + 6;
    private static final int FIRST_STEP = 38;
    private static final int STEP_GAP = 62;
    private static final int ROW_H = 18;
    private static final int MIN_WIDTH = 960;

    private static final class Step {
        final int from;
        final int to;
        final String label;
        final String altLabel;
        final String data;
        final Style style;

        Step(int from, int to, String label, String altLabel, String data, Style style) {
            this.from = from;
            this.to = to;
            this.label = label;
            this.altLabel = altLabel;
            this.data = data;
            this.style = style;
        }
    }

    private final boolean dark;
    private final int fixedWidth;
    private boolean exportMode;
    private WebAuthnMessage msg;
    private WebAuthnContext ctx;
    private Analysis.Result res;

    FlowDiagramPanel(boolean dark) {
        this(dark, 0);
    }

    FlowDiagramPanel(boolean dark, int fixedWidth) {
        this.dark = dark;
        this.fixedWidth = fixedWidth;
        setOpaque(true);
        setBackground(Ui.canvasBg(dark));
    }

    void setData(WebAuthnMessage m, WebAuthnContext c, Analysis.Result r) {
        this.msg = m;
        this.ctx = c;
        this.res = r;
        revalidate();
        repaint();
    }

    // ------------------------------------------------------------------ sizing / scrolling

    @Override
    public Dimension getPreferredSize() {
        int w = fixedWidth > 0 ? fixedWidth : MIN_WIDTH;
        if (msg == null || res == null) return new Dimension(w, 260);
        return new Dimension(w, layoutHeight());
    }

    @Override public Dimension getPreferredScrollableViewportSize() { return getPreferredSize(); }
    @Override public int getScrollableUnitIncrement(Rectangle r, int o, int d) { return 16; }
    @Override public int getScrollableBlockIncrement(Rectangle r, int o, int d) { return 160; }
    @Override public boolean getScrollableTracksViewportHeight() { return false; }

    @Override
    public boolean getScrollableTracksViewportWidth() {
        Container p = getParent();
        return p instanceof JViewport && p.getWidth() >= MIN_WIDTH;
    }

    private int lineBottom(int nSteps) {
        return LINE_TOP + FIRST_STEP + (nSteps - 1) * STEP_GAP + 34;
    }

    private int layoutHeight() {
        return lineBottom(steps().size()) + 20 + boxesHeight() + 18;
    }

    private List<Analysis.Row> summaryRows() {
        List<Analysis.Row> out = new ArrayList<>();
        for (Analysis.Row r : res.rows) if (r.summary) out.add(r);
        return out;
    }

    private List<Analysis.Check> summaryChecks() {
        List<Analysis.Check> out = new ArrayList<>();
        for (Analysis.Check c : res.checks) if (c.summary) out.add(c);
        return out;
    }

    private int boxesHeight() {
        int rows = Math.max(summaryRows().size(), summaryChecks().size());
        return 44 + rows * ROW_H + 56;
    }

    // ------------------------------------------------------------------ export

    static BufferedImage renderImage(WebAuthnMessage m, WebAuthnContext c, Analysis.Result r, int width, int scale) {
        FlowDiagramPanel p = new FlowDiagramPanel(false, width);
        p.exportMode = true;
        p.setData(m, c, r);
        Dimension d = p.getPreferredSize();
        p.setSize(d);
        BufferedImage img = new BufferedImage(d.width * scale, d.height * scale, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        try {
            g.scale(scale, scale);
            g.setColor(Ui.canvasBg(false));
            g.fillRect(0, 0, d.width, d.height);
            p.paintDiagram(g, d.width);
        } finally {
            g.dispose();
        }
        return img;
    }

    // ------------------------------------------------------------------ painting

    @Override
    protected void paintComponent(Graphics g) {
        super.paintComponent(g);
        Graphics2D g2 = (Graphics2D) g.create();
        try {
            paintDiagram(g2, getWidth());
        } finally {
            g2.dispose();
        }
    }

    private Font font(int style, float size) {
        Font f = getFont();
        if (f == null) f = new Font(Font.DIALOG, Font.PLAIN, 12);
        return f.deriveFont(style, size);
    }

    private void paintDiagram(Graphics2D g2, int w) {
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);

        if (msg == null || res == null) {
            g2.setColor(Ui.dim(dark));
            g2.setFont(font(Font.PLAIN, 13f));
            centered(g2, "No WebAuthn message loaded.", w / 2, 120);
            return;
        }

        g2.setColor(Ui.fg(dark));
        g2.setFont(font(Font.BOLD, 15f));
        centered(g2, res.title, w / 2, TITLE_Y);
        drawLegend(g2, w / 2, LEGEND_Y);

        int x1 = w / 6;
        int x2 = w / 2;
        int x3 = 5 * w / 6;

        drawActor(g2, x1, "Authenticator", "platform, security key, passkey");
        drawActor(g2, x2, "Browser", "WebAuthn API (navigator.credentials)");
        drawActor(g2, x3, "Server", serverSub());

        List<Step> steps = steps();
        int lb = lineBottom(steps.size());

        g2.setColor(Ui.muted(dark));
        g2.setStroke(new BasicStroke(1.2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND, 0, new float[]{5, 5}, 0));
        g2.drawLine(x1, LINE_TOP, x1, lb);
        g2.drawLine(x2, LINE_TOP, x2, lb);
        g2.drawLine(x3, LINE_TOP, x3, lb);

        for (int i = 0; i < steps.size(); i++) {
            Step st = steps.get(i);
            int y = LINE_TOP + FIRST_STEP + i * STEP_GAP;
            drawStep(g2, i + 1, xOf(st.from, x1, x2, x3), xOf(st.to, x1, x2, x3), y, st);
        }

        drawBoxes(g2, 20, lb + 20, w - 40, boxesHeight());
    }

    private String serverSub() {
        if (msg.host != null) return msg.host;
        if (res.expectedRpId != null) return res.expectedRpId;
        return "relying party";
    }

    private static int xOf(int actor, int x1, int x2, int x3) {
        return actor == A ? x1 : actor == B ? x2 : x3;
    }

    // ------------------------------------------------------------------ flow definitions

    private List<Step> steps() {
        List<Step> s = new ArrayList<>();
        if (msg.isOptions()) {
            boolean get = msg.stage == WebAuthnMessage.Stage.AUTHENTICATION_OPTIONS;
            String req = msg.endpointShort(70);
            s.add(new Step(B, S, req == null ? "Request options" : req, msg.endpointShort(36),
                    "request belonging to this response", req == null ? Style.SCHEMATIC : Style.OBSERVED));
            String data = "this message"
                    + (msg.statusCode != null ? "  ·  HTTP " + msg.statusCode : "")
                    + (get ? (msg.optAllowCount != null ? "  ·  allowCredentials=" + msg.optAllowCount : "")
                           : (msg.optRpId != null ? "  ·  rp=" + msg.optRpId : ""));
            s.add(new Step(S, B, get ? "Assertion options (challenge)" : "Creation options (challenge, rp, user)",
                    get ? "Assertion options" : "Creation options", data, Style.CURRENT));
            s.add(new Step(B, A, "navigator.credentials." + (get ? "get" : "create") + "()", null,
                    "browser-internal, not visible in Burp", Style.INTERNAL));
            s.add(new Step(A, B, get ? "Assertion (authenticatorData, signature)" : "Attestation (attestationObject)",
                    get ? "Assertion" : "Attestation", "browser-internal", Style.INTERNAL));
            s.add(new Step(B, S, get ? "Submit assertion" : "Submit registration", null,
                    "later request (schematic)", Style.SCHEMATIC));
            s.add(new Step(S, B, get ? "Authentication result" : "Registration result", null,
                    "schematic", Style.SCHEMATIC));
            return s;
        }

        boolean get = msg.stage != WebAuthnMessage.Stage.REGISTRATION_SUBMISSION;
        boolean pending = ctx == null || !ctx.lookupDone;
        if (ctx != null && ctx.optionsFound()) {
            s.add(new Step(B, S, ctx.optionsRequestLabel, null,
                    "observed earlier in Proxy history", Style.OBSERVED));
            String data = (ctx.optionsStatus != null ? "HTTP " + ctx.optionsStatus + "  ·  " : "")
                    + "challenge value matches this submission"
                    + (ctx.optionsRpId != null ? "  ·  rpId=" + ctx.optionsRpId : "");
            s.add(new Step(S, B, get ? "Response with assertion challenge" : "Response with creation challenge",
                    "Challenge response", data, Style.OBSERVED));
        } else {
            s.add(new Step(B, S, get ? "Request assertion options" : "Request creation options", "Request options",
                    pending ? "correlating with Proxy history..." : "not correlated (schematic)", Style.SCHEMATIC));
            s.add(new Step(S, B, get ? "Assertion options (challenge, allowCredentials)" : "Creation options (challenge, rp, user)",
                    "Options (challenge)", pending ? "correlating with Proxy history..." : "not found in Proxy history (schematic)",
                    Style.SCHEMATIC));
        }
        s.add(new Step(B, A, "navigator.credentials." + (get ? "get" : "create") + "()", null,
                "browser-internal, not visible in Burp", Style.INTERNAL));
        s.add(new Step(A, B, get ? "Assertion (authenticatorData, signature)" : "Attestation (attestationObject)",
                get ? "Assertion" : "Attestation", "browser-internal; contents appear in the next request", Style.INTERNAL));

        String ep = msg.endpointShort(70);
        String label = ep != null ? ep : (get ? "Submit assertion (endpoint unknown)" : "Submit registration (endpoint unknown)");
        if (msg.echoedInResponse()) {
            s.add(new Step(B, S, label, msg.endpointShort(36), "request belonging to this response", Style.OBSERVED));
            s.add(new Step(S, B, "HTTP " + (msg.statusCode == null ? "" : msg.statusCode + " ") + "response returns " + (get ? "assertion" : "registration") + " data",
                    "Response returns data", "this message  ·  decoded from " + (msg.bodyFormat == null ? "body" : msg.bodyFormat), Style.CURRENT));
            return s;
        }
        String data = "this message" + (msg.clientType != null ? "  ·  clientData.type=" + msg.clientType : "")
                + (msg.bodyFormat != null && !"JSON".equals(msg.bodyFormat) ? "  ·  " + msg.bodyFormat : "");
        s.add(new Step(B, S, label, msg.endpointShort(36), data, Style.CURRENT));

        if (msg.statusCode != null) {
            s.add(new Step(S, B, "HTTP " + msg.statusCode + " response", null,
                    "observed; outcome not inferred from the status code", Style.OBSERVED));
        } else {
            s.add(new Step(S, B, get ? "Authentication result" : "Registration result", null,
                    "response not available here (schematic)", Style.SCHEMATIC));
        }
        return s;
    }

    // ------------------------------------------------------------------ drawing helpers

    private Color styleColor(Style st) {
        switch (st) {
            case CURRENT:  return Ui.highlight(dark);
            case OBSERVED: return Ui.accent(dark);
            default:       return Ui.muted(dark);
        }
    }

    private void applyStroke(Graphics2D g2, Style st) {
        switch (st) {
            case CURRENT:
                g2.setStroke(new BasicStroke(2.6f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                break;
            case OBSERVED:
                g2.setStroke(new BasicStroke(1.8f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                break;
            case SCHEMATIC:
                g2.setStroke(new BasicStroke(1.5f, BasicStroke.CAP_BUTT, BasicStroke.JOIN_ROUND, 0, new float[]{7, 5}, 0));
                break;
            default:
                g2.setStroke(new BasicStroke(1.6f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND, 0, new float[]{1.5f, 4}, 0));
        }
    }

    private void drawLegend(Graphics2D g2, int cx, int y) {
        Style[] styles = {Style.CURRENT, Style.OBSERVED, Style.SCHEMATIC, Style.INTERNAL};
        String[] labels = {"this message", "observed in HTTP traffic", "not observed (schematic)", "browser-internal"};
        g2.setFont(font(Font.PLAIN, 11f));
        FontMetrics fm = g2.getFontMetrics();
        int sample = 28, gapIn = 6, gapOut = 20, total = 0;
        for (String l : labels) total += sample + gapIn + fm.stringWidth(l) + gapOut;
        total -= gapOut;
        int x = cx - total / 2;
        for (int i = 0; i < styles.length; i++) {
            g2.setColor(styleColor(styles[i]));
            applyStroke(g2, styles[i]);
            g2.drawLine(x, y - 4, x + sample, y - 4);
            x += sample + gapIn;
            g2.setColor(Ui.dim(dark));
            g2.drawString(labels[i], x, y);
            x += fm.stringWidth(labels[i]) + gapOut;
        }
    }

    private void drawActor(Graphics2D g2, int x, String title, String sub) {
        int boxW = 230;
        RoundRectangle2D rect = new RoundRectangle2D.Float(x - boxW / 2f, HEAD_TOP, boxW, HEAD_H, 14, 14);
        g2.setColor(Ui.panelBg(dark));
        g2.fill(rect);
        g2.setColor(Ui.accent(dark));
        g2.setStroke(new BasicStroke(1.5f));
        g2.draw(rect);
        g2.setColor(Ui.fg(dark));
        g2.setFont(font(Font.BOLD, 13f));
        centered(g2, title, x, HEAD_TOP + 22);
        g2.setFont(font(Font.PLAIN, 10.5f));
        g2.setColor(Ui.dim(dark));
        centered(g2, ellipsize(sub, boxW - 16, g2.getFontMetrics()), x, HEAD_TOP + 40);
    }

    private void drawStep(Graphics2D g2, int num, int fromX, int toX, int y, Step st) {
        Color c = styleColor(st.style);
        int dir = toX > fromX ? 1 : -1;

        // number badge
        int cr = 11;
        int cx = fromX - dir * (cr + 3);
        g2.setColor(c);
        g2.fillOval(cx - cr, y - cr, cr * 2, cr * 2);
        g2.setColor(dark ? new Color(0x1E1E1E) : Color.WHITE);
        g2.setFont(font(Font.BOLD, 10f));
        centered(g2, String.valueOf(num), cx, y + 4);

        // line and head
        g2.setColor(c);
        applyStroke(g2, st.style);
        g2.drawLine(fromX + dir, y, toX - dir * 9, y);
        g2.setStroke(new BasicStroke(1f));
        Polygon head = new Polygon(
                new int[]{toX, toX - dir * 10, toX - dir * 10},
                new int[]{y, y - 5, y + 5}, 3);
        g2.fill(head);

        // labels
        int mid = (fromX + toX) / 2;
        int span = Math.abs(toX - fromX) - 40;
        g2.setFont(font(st.style == Style.CURRENT ? Font.BOLD : Font.PLAIN, 12f));
        g2.setColor(st.style == Style.SCHEMATIC || st.style == Style.INTERNAL ? Ui.dim(dark) : Ui.fg(dark));
        centered(g2, fit(g2, st.label, st.altLabel, span), mid, y - 8);
        if (st.data != null && !st.data.isEmpty()) {
            g2.setFont(font(Font.ITALIC, 10.5f));
            g2.setColor(Ui.dim(dark));
            centered(g2, fit(g2, st.data, null, span), mid, y + 17);
        }
    }

    private void drawBoxes(Graphics2D g2, int x, int y, int w, int h) {
        int gap = 16;
        int colW = (w - gap) / 2;
        drawRowsBox(g2, x, y, colW, h);
        drawChecksBox(g2, x + colW + gap, y, colW, h);
    }

    private void boxFrame(Graphics2D g2, int x, int y, int w, int h, String title) {
        RoundRectangle2D rect = new RoundRectangle2D.Float(x, y, w, h, 10, 10);
        g2.setColor(Ui.panelBg(dark));
        g2.fill(rect);
        g2.setColor(Ui.accent(dark));
        g2.setStroke(new BasicStroke(1.3f));
        g2.draw(rect);
        g2.setColor(Ui.fg(dark));
        g2.setFont(font(Font.BOLD, 12f));
        g2.drawString(title, x + 12, y + 20);
        g2.setColor(Ui.muted(dark));
        g2.setStroke(new BasicStroke(1f));
        g2.drawLine(x + 10, y + 27, x + w - 10, y + 27);
    }

    private void drawRowsBox(Graphics2D g2, int x, int y, int w, int h) {
        boxFrame(g2, x, y, w, h, "Observed values (this message)");
        List<Analysis.Row> rows = summaryRows();
        g2.setFont(font(Font.PLAIN, 11.5f));
        FontMetrics fm = g2.getFontMetrics();
        int keyW = 0;
        for (Analysis.Row r : rows) keyW = Math.max(keyW, fm.stringWidth(r.label + ":"));
        keyW = Math.min(keyW + 12, (int) (w * 0.42));
        int rowY = y + 46;
        for (Analysis.Row r : rows) {
            g2.setColor(Ui.dim(dark));
            g2.drawString(ellipsize(r.label + ":", keyW - 6, fm), x + 12, rowY);
            g2.setColor(Ui.fg(dark));
            int vx = x + 12 + keyW;
            g2.drawString(ellipsize(r.value, x + w - 12 - vx, fm), vx, rowY);
            rowY += ROW_H;
        }
        g2.setFont(font(Font.ITALIC, 10.5f));
        g2.setColor(Ui.dim(dark));
        String foot;
        if (exportMode) foot = "Values redacted. Structural decoding only, no cryptographic verification.";
        else if (res.sensitiveShown) foot = "Sensitive values are SHOWN.";
        else foot = "Sensitive values hidden (toggle in header).";
        g2.drawString(foot, x + 12, y + h - 12);
    }

    private void drawChecksBox(Graphics2D g2, int x, int y, int w, int h) {
        boxFrame(g2, x, y, w, h, "Checks: what this view can and cannot confirm");
        List<Analysis.Check> checks = summaryChecks();
        g2.setFont(font(Font.PLAIN, 11.5f));
        FontMetrics fm = g2.getFontMetrics();
        int keyW = 0;
        for (Analysis.Check c : checks) keyW = Math.max(keyW, fm.stringWidth(c.label + ":"));
        keyW = Math.min(keyW + 12, (int) (w * 0.46));
        int rowY = y + 46;
        for (Analysis.Check c : checks) {
            g2.setColor(Ui.dim(dark));
            g2.setFont(font(Font.PLAIN, 11.5f));
            g2.drawString(ellipsize(c.label + ":", keyW - 6, fm), x + 12, rowY);
            int vx = x + 12 + keyW;
            StatusIcon.paint(g2, vx, rowY - 11, 13, c.status, dark);
            g2.setColor(Ui.fg(dark));
            g2.setFont(font(Font.PLAIN, 11.5f));
            g2.drawString(ellipsize(c.value, x + w - 12 - (vx + 19), fm), vx + 19, rowY);
            rowY += ROW_H;
        }

        // status legend
        int ly = y + h - 34;
        g2.setColor(Ui.muted(dark));
        g2.setStroke(new BasicStroke(1f));
        g2.drawLine(x + 10, ly - 12, x + w - 10, ly - 12);
        Analysis.Status[] order = {
                Analysis.Status.OK, Analysis.Status.MISMATCH, Analysis.Status.HEURISTIC, Analysis.Status.NOTICE,
                Analysis.Status.REQUIRES_CONTEXT, Analysis.Status.NOT_VERIFIABLE, Analysis.Status.INFO};
        g2.setFont(font(Font.PLAIN, 10.5f));
        FontMetrics lfm = g2.getFontMetrics();
        int lx = x + 12;
        for (Analysis.Status s : order) {
            int itemW = 14 + lfm.stringWidth(s.shortLabel) + 14;
            if (lx + itemW > x + w - 10) {
                lx = x + 12;
                ly += 16;
            }
            StatusIcon.paint(g2, lx, ly - 10, 11, s, dark);
            g2.setColor(Ui.dim(dark));
            g2.setFont(font(Font.PLAIN, 10.5f));
            g2.drawString(s.shortLabel, lx + 14, ly);
            lx += itemW;
        }
    }

    // ------------------------------------------------------------------ text helpers

    private static String fit(Graphics2D g2, String label, String alt, int maxW) {
        FontMetrics fm = g2.getFontMetrics();
        if (label == null) return "";
        if (fm.stringWidth(label) <= maxW) return label;
        if (alt != null && fm.stringWidth(alt) <= maxW) return alt;
        return ellipsize(alt != null ? alt : label, maxW, fm);
    }

    private static String ellipsize(String s, int maxW, FontMetrics fm) {
        if (s == null) return "";
        if (maxW <= 0) return "";
        if (fm.stringWidth(s) <= maxW) return s;
        String ell = "...";
        int ew = fm.stringWidth(ell);
        int len = s.length();
        while (len > 0 && fm.stringWidth(s.substring(0, len)) + ew > maxW) len--;
        return s.substring(0, Math.max(0, len)) + ell;
    }

    private static void centered(Graphics2D g2, String text, int cx, int y) {
        if (text == null) return;
        FontMetrics fm = g2.getFontMetrics();
        g2.drawString(text, cx - fm.stringWidth(text) / 2, y);
    }
}
