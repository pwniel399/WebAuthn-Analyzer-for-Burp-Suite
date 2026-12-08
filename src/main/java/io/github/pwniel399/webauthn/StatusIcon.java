package io.github.pwniel399.webauthn;

import javax.swing.Icon;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Component;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Polygon;
import java.awt.RenderingHints;

/** Small vector status glyphs: check, cross, ~, !, ?, i, hollow circle. */
final class StatusIcon implements Icon {

    private final Analysis.Status status;
    private final boolean dark;
    private final int size;

    StatusIcon(Analysis.Status status, boolean dark, int size) {
        this.status = status;
        this.dark = dark;
        this.size = size;
    }

    @Override public int getIconWidth() { return size; }
    @Override public int getIconHeight() { return size; }

    @Override
    public void paintIcon(Component c, Graphics g, int x, int y) {
        Graphics2D g2 = (Graphics2D) g.create();
        try {
            paint(g2, x, y, size, status, dark);
        } finally {
            g2.dispose();
        }
    }

    static void paint(Graphics2D g2, int x, int y, int s, Analysis.Status st, boolean dark) {
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        Color col = Ui.status(st, dark);
        g2.setColor(col);
        g2.setStroke(new BasicStroke(Math.max(1.6f, s / 7f), BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
        switch (st) {
            case OK:
                g2.drawLine(x + 1, y + s / 2, x + s / 3 + 1, y + s - 2);
                g2.drawLine(x + s / 3 + 1, y + s - 2, x + s - 1, y + 2);
                break;
            case MISMATCH:
                g2.drawLine(x + 2, y + 2, x + s - 2, y + s - 2);
                g2.drawLine(x + s - 2, y + 2, x + 2, y + s - 2);
                break;
            case HEURISTIC:
                glyph(g2, x, y, s, "~", col);
                break;
            case NOTICE: {
                Polygon tri = new Polygon(new int[]{x + s / 2, x + s - 1, x + 1}, new int[]{y + 1, y + s - 1, y + s - 1}, 3);
                g2.drawPolygon(tri);
                g2.setFont(new Font(Font.DIALOG, Font.BOLD, Math.max(8, (int) (s * 0.6))));
                FontMetrics fm = g2.getFontMetrics();
                g2.drawString("!", x + (s - fm.stringWidth("!")) / 2, y + s - 2);
                break;
            }
            case REQUIRES_CONTEXT:
                glyph(g2, x, y, s, "?", col);
                break;
            case INFO:
                glyph(g2, x, y, s, "i", col);
                break;
            default:
                g2.drawOval(x + 1, y + 1, s - 2, s - 2);
        }
    }

    private static void glyph(Graphics2D g2, int x, int y, int s, String t, Color col) {
        g2.setColor(col);
        g2.drawOval(x + 1, y + 1, s - 2, s - 2);
        g2.setFont(new Font(Font.DIALOG, Font.BOLD, Math.max(8, (int) (s * 0.62))));
        FontMetrics fm = g2.getFontMetrics();
        int tw = fm.stringWidth(t);
        int th = fm.getAscent() - fm.getDescent();
        g2.drawString(t, x + (s - tw) / 2, y + (s + th) / 2);
    }
}
