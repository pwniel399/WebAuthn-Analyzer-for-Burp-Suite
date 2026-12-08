package io.github.pwniel399.webauthn;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextArea;
import javax.swing.border.EmptyBorder;
import javax.swing.border.LineBorder;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.util.List;

/**
 * Eight compact cards, one per authenticatorData flag bit.
 * Built from plain Swing components only: Burp disables HTML rendering in extension labels.
 */
final class FlagsPanel extends JPanel {

    private final boolean dark;
    private final JLabel header = new JLabel(" ");
    private final JPanel grid = new JPanel(new GridLayout(2, 4, 8, 8));

    FlagsPanel(boolean dark) {
        super(new BorderLayout(0, 8));
        this.dark = dark;
        setOpaque(false);
        grid.setOpaque(false);
        header.setFont(header.getFont().deriveFont(Font.BOLD, 13f));
        setBorder(new EmptyBorder(8, 8, 8, 8));
        add(header, BorderLayout.NORTH);
        add(grid, BorderLayout.CENTER);
    }

    void setFlags(List<Analysis.FlagBit> flags, int flagsByte) {
        grid.removeAll();
        if (flags == null || flags.isEmpty() || flagsByte < 0) {
            header.setText("No authenticatorData flags in this message.");
            grid.setVisible(false);
        } else {
            header.setText(String.format("Flags byte 0x%02X = %s b   (bit 7 ... bit 0)", flagsByte, Analysis.binary(flagsByte)));
            for (Analysis.FlagBit f : flags) grid.add(card(f));
            grid.setVisible(true);
        }
        grid.revalidate();
        grid.repaint();
    }

    private JComponent card(Analysis.FlagBit f) {
        Color border;
        if (f.status == Analysis.Status.MISMATCH) border = Ui.bad(dark);
        else if (f.status == Analysis.Status.NOTICE) border = Ui.amber(dark);
        else if (f.set) border = Ui.accent(dark);
        else border = Ui.muted(dark);

        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        p.setBackground(Ui.panelBg(dark));
        p.setBorder(BorderFactory.createCompoundBorder(
                new LineBorder(border, f.set ? 2 : 1, true),
                new EmptyBorder(6, 8, 6, 8)));

        JLabel top = new JLabel(String.format("bit %d  ·  mask 0x%02X", f.bit, f.mask));
        top.setFont(top.getFont().deriveFont(Font.PLAIN, 11f));
        top.setForeground(Ui.dim(dark));

        JPanel codeRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        codeRow.setOpaque(false);
        JLabel code = new JLabel(f.code);
        code.setFont(code.getFont().deriveFont(Font.BOLD, 15f));
        code.setForeground(Ui.fg(dark));
        JLabel value = new JLabel("   " + (f.set ? "1" : "0"));
        value.setFont(value.getFont().deriveFont(Font.BOLD, 15f));
        value.setForeground(f.set ? (f.status == Analysis.Status.MISMATCH ? Ui.bad(dark) : Ui.accent(dark)) : Ui.dim(dark));
        codeRow.add(code);
        codeRow.add(value);

        JLabel name = new JLabel(f.name);
        name.setFont(name.getFont().deriveFont(Font.PLAIN, 12f));
        name.setForeground(Ui.fg(dark));

        JTextArea exp = new JTextArea(f.explanation);
        exp.setLineWrap(true);
        exp.setWrapStyleWord(true);
        exp.setEditable(false);
        exp.setFocusable(false);
        exp.setOpaque(false);
        exp.setRows(3);
        exp.setBorder(new EmptyBorder(4, 0, 0, 0));
        exp.setFont(name.getFont().deriveFont(Font.PLAIN, 11f));
        exp.setForeground(Ui.dim(dark));

        for (JComponent c : new JComponent[]{top, codeRow, name, exp}) {
            c.setAlignmentX(Component.LEFT_ALIGNMENT);
            p.add(c);
        }
        p.setToolTipText(f.status.label);
        return p;
    }
}
