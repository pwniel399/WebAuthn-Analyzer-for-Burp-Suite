package io.github.pwniel399.webauthn;

import javax.swing.JTextPane;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;
import java.awt.Color;
import java.awt.Container;
import java.awt.Font;
import java.awt.Insets;

/**
 * Read-only JSON viewer with real token colouring: keys, string values, numbers,
 * true/false/null, punctuation and redacted markers each get their own style.
 */
final class JsonPane extends JTextPane {

    private static final int MAX_STYLED = 400_000;

    private final SimpleAttributeSet base;
    private final SimpleAttributeSet key;
    private final SimpleAttributeSet str;
    private final SimpleAttributeSet num;
    private final SimpleAttributeSet kw;
    private final SimpleAttributeSet punct;
    private final SimpleAttributeSet hidden;

    JsonPane(boolean dark) {
        setEditable(false);
        setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        setBackground(dark ? new Color(0x2B2B2B) : Color.WHITE);
        setForeground(Ui.fg(dark));
        setCaretColor(Ui.fg(dark));
        setMargin(new Insets(8, 10, 8, 10));

        base   = attr(Ui.fg(dark), false, false);
        key    = attr(dark ? new Color(0x7FB8F0) : new Color(0x0B5CAD), true, false);
        str    = attr(dark ? new Color(0xA5D6A7) : new Color(0x0A7D32), false, false);
        num    = attr(dark ? new Color(0xFFCC80) : new Color(0xB35C00), false, false);
        kw     = attr(dark ? new Color(0xCE93D8) : new Color(0x8E24AA), true, false);
        punct  = attr(dark ? new Color(0x9E9E9E) : new Color(0x757575), false, false);
        hidden = attr(dark ? new Color(0x8A8A8A) : new Color(0x9E9E9E), false, true);
    }

    private static SimpleAttributeSet attr(Color c, boolean bold, boolean italic) {
        SimpleAttributeSet a = new SimpleAttributeSet();
        StyleConstants.setForeground(a, c);
        StyleConstants.setBold(a, bold);
        StyleConstants.setItalic(a, italic);
        return a;
    }

    /** No line wrapping: let the scroll pane scroll horizontally when JSON is wide. */
    @Override
    public boolean getScrollableTracksViewportWidth() {
        Container p = getParent();
        return p == null || getUI().getPreferredSize(this).width <= p.getWidth();
    }

    void setJson(String text) {
        String t = text == null ? "" : text.replace("\r\n", "\n");
        setText(t);
        StyledDocument doc = getStyledDocument();
        doc.setCharacterAttributes(0, t.length(), base, true);
        if (t.length() <= MAX_STYLED) highlight(doc, t);
        setCaretPosition(0);
    }

    private void highlight(StyledDocument doc, String t) {
        int n = t.length();
        int i = 0;
        while (i < n) {
            char ch = t.charAt(i);
            if (ch == '"') {
                int j = i + 1;
                while (j < n) {
                    char c = t.charAt(j);
                    if (c == '\\') {
                        j += 2;
                    } else if (c == '"') {
                        j++;
                        break;
                    } else {
                        j++;
                    }
                }
                j = Math.min(j, n);
                int k = j;
                while (k < n && Character.isWhitespace(t.charAt(k))) k++;
                boolean isKey = k < n && t.charAt(k) == ':';
                SimpleAttributeSet a = isKey ? key : (t.startsWith("\"[hidden]", i) ? hidden : str);
                doc.setCharacterAttributes(i, j - i, a, true);
                i = j;
            } else if (ch == '-' || Character.isDigit(ch)) {
                int j = i + 1;
                while (j < n && "0123456789.eE+-".indexOf(t.charAt(j)) >= 0) j++;
                doc.setCharacterAttributes(i, j - i, num, true);
                i = j;
            } else if (t.startsWith("true", i) || t.startsWith("null", i)) {
                doc.setCharacterAttributes(i, 4, kw, true);
                i += 4;
            } else if (t.startsWith("false", i)) {
                doc.setCharacterAttributes(i, 5, kw, true);
                i += 5;
            } else if ("{}[],:".indexOf(ch) >= 0) {
                doc.setCharacterAttributes(i, 1, punct, true);
                i++;
            } else {
                i++;
            }
        }
    }
}
