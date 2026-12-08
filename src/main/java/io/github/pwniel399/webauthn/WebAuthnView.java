package io.github.pwniel399.webauthn;

import burp.api.montoya.MontoyaApi;

import javax.imageio.ImageIO;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPopupMenu;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.border.EmptyBorder;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.image.BufferedImage;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.Locale;

/**
 * Shared view used by the suite tab and by every per-message "WebAuthn" editor tab.
 * Holds the raw message, the Proxy history context and the current analysis.
 */
final class WebAuthnView extends JPanel {

    private final MontoyaApi api;
    private final boolean dark;

    private final JLabel titleLabel = new JLabel(" ");
    private final JLabel endpointLabel = new JLabel(" ");
    private final JLabel rpLabel = new JLabel(" ");
    private final JLabel ctxLabel = new JLabel(" ");
    private final JLabel actionStatus = new JLabel(" ");
    private final JCheckBox showSensitive = new JCheckBox("Show sensitive values");

    private final DefaultTableModel rowsModel = model("Field", "Value");
    private final DefaultTableModel checksModel = model("Check", "Status", "Value", "Detail");
    private final DefaultTableModel authModel = model("Field", "Value");
    private final DefaultTableModel credModel = model("Field", "Value");

    private final JPanel summaryList = new JPanel();
    private final FlagsPanel flagsPanel;
    private final FlowDiagramPanel diagram;
    private final JsonPane clientPane;
    private final JsonPane rawPane;
    private final JTabbedPane tabs = new JTabbedPane();

    private WebAuthnMessage msg;
    private WebAuthnContext ctx;
    private Analysis.Result result;
    private int generation;

    WebAuthnView(MontoyaApi api) {
        this.api = api;
        this.dark = Ui.isDark();
        this.flagsPanel = new FlagsPanel(dark);
        this.diagram = new FlowDiagramPanel(dark);
        this.clientPane = new JsonPane(dark);
        this.rawPane = new JsonPane(dark);

        setLayout(new BorderLayout(6, 6));
        setBorder(new EmptyBorder(6, 6, 6, 6));
        add(buildHeader(), BorderLayout.NORTH);

        JTable rowsTable = table(rowsModel, false);
        JTable checksTable = table(checksModel, true);
        JSplitPane tables = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                titled("Checks", new JScrollPane(checksTable)),
                titled("Observed values", new JScrollPane(rowsTable)));
        tables.setResizeWeight(0.55);
        tables.setBorder(BorderFactory.createEmptyBorder());
        summaryList.setLayout(new BoxLayout(summaryList, BoxLayout.Y_AXIS));
        summaryList.setBorder(new EmptyBorder(4, 8, 6, 8));
        JPanel overview = new JPanel(new BorderLayout(0, 6));
        overview.add(titled("Assessment summary", summaryList), BorderLayout.NORTH);
        overview.add(tables, BorderLayout.CENTER);

        JScrollPane diagramScroll = new JScrollPane(diagram);
        diagramScroll.setBorder(BorderFactory.createEmptyBorder());
        diagramScroll.getVerticalScrollBar().setUnitIncrement(16);

        JPanel authTab = new JPanel(new BorderLayout(0, 6));
        authTab.add(flagsPanel, BorderLayout.NORTH);
        authTab.add(new JScrollPane(table(authModel, false)), BorderLayout.CENTER);

        tabs.addTab("Overview", overview);
        tabs.addTab("Flow", diagramScroll);
        tabs.addTab("Client Data JSON", new JScrollPane(clientPane));
        tabs.addTab("Authenticator Data", authTab);
        tabs.addTab("Credential", new JScrollPane(table(credModel, false)));
        tabs.addTab("Raw JSON", new JScrollPane(rawPane));
        add(tabs, BorderLayout.CENTER);

        Settings.register(this);
        load(null);
    }

    // ------------------------------------------------------------------ header

    private JComponent buildHeader() {
        JPanel h = new JPanel();
        h.setLayout(new BoxLayout(h, BoxLayout.Y_AXIS));
        titleLabel.setFont(titleLabel.getFont().deriveFont(Font.BOLD, 16f));
        endpointLabel.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        ctxLabel.setForeground(Ui.dim(dark));
        actionStatus.setForeground(Ui.dim(dark));

        JLabel disclaimer = new JLabel("Structural decoding only. No cryptographic verification is performed.");
        disclaimer.setFont(disclaimer.getFont().deriveFont(Font.ITALIC, 11f));
        disclaimer.setForeground(Ui.dim(dark));

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        showSensitive.setToolTipText("Challenge, credential ID, signature, userHandle, tokens. Applies to all WebAuthn tabs.");
        showSensitive.addActionListener(e -> Settings.setShowSensitive(showSensitive.isSelected()));
        JButton copyMd = new JButton("Copy Markdown");
        copyMd.addActionListener(e -> copyMarkdown());
        JButton export = new JButton("Export \u25BE");
        JPopupMenu menu = new JPopupMenu();
        menu.add(item("Markdown file...", () -> exportText("md")));
        menu.add(item("JSON file...", () -> exportText("json")));
        menu.addSeparator();
        menu.add(item("Flow diagram PNG (redacted)...", () -> exportPng(false)));
        menu.add(item("Overview PNG (redacted)...", () -> exportPng(true)));
        menu.addSeparator();
        menu.add(item("Report bundle to folder (MD, JSON, both PNGs)...", this::exportBundle));
        export.addActionListener(e -> menu.show(export, 0, export.getHeight()));
        controls.add(showSensitive);
        controls.add(Box.createHorizontalStrut(12));
        controls.add(copyMd);
        controls.add(export);
        controls.add(actionStatus);

        for (JComponent c : new JComponent[]{titleLabel, endpointLabel, rpLabel, ctxLabel, disclaimer, controls}) {
            c.setAlignmentX(Component.LEFT_ALIGNMENT);
            h.add(c);
            h.add(Box.createVerticalStrut(2));
        }
        return h;
    }

    // ------------------------------------------------------------------ loading / rendering

    /** Load a new message. Starts Proxy history correlation for submissions. */
    void load(WebAuthnMessage m) {
        generation++;
        msg = m;
        ctx = null;
        actionStatus.setText(" ");
        if (m == null) {
            rerender();
            return;
        }
        if (!m.isSubmission()) {
            ctx = WebAuthnContext.disabled();
            rerender();
            return;
        }
        rerender();
        final int gen = generation;
        ContextResolver.resolveAsync(api, m, c -> {
            if (gen == generation) {
                ctx = c;
                rerender();
            }
        });
    }

    void reload() {
        load(msg);
    }

    void rerender() {
        showSensitive.setSelected(Settings.showSensitive());
        if (msg == null) {
            result = null;
            titleLabel.setText("WebAuthn Analyzer: no message loaded");
            endpointLabel.setText(" ");
            rpLabel.setText(" ");
            ctxLabel.setText("Open a WebAuthn request or response in Proxy / Repeater, or paste one in the suite tab.");
            fillSummary(null);
            fill(rowsModel, null);
            checksModel.setRowCount(0);
            fill(authModel, null);
            fill(credModel, null);
            flagsPanel.setFlags(null, -1);
            diagram.setData(null, null, null);
            clientPane.setJson("");
            rawPane.setJson("");
            return;
        }

        boolean show = Settings.showSensitive();
        result = Analysis.build(msg, ctx, show);

        titleLabel.setText(result.title);
        endpointLabel.setText((result.endpoint == null ? "(endpoint unknown)" : result.endpoint)
                + (msg.host != null ? "   [" + msg.host + "]" : "")
                + (msg.statusCode != null ? "   HTTP " + msg.statusCode : ""));
        rpLabel.setText("RP ID expected: "
                + (result.expectedRpId == null ? "not known independently" : result.expectedRpId + " [" + result.expectedRpSource + "]")
                + (result.derivedRpId != null ? "   ·   derived from origin (heuristic): " + result.derivedRpId : ""));
        ctxLabel.setText(contextText());

        fillSummary(result.summary);
        fill(rowsModel, result.rows);
        checksModel.setRowCount(0);
        for (Analysis.Check c : result.checks) checksModel.addRow(new Object[]{c.label, c.status, c.value, c.detail});
        fill(authModel, result.authRows);
        fill(credModel, result.credRows);
        flagsPanel.setFlags(result.flags, result.flagsByte);
        diagram.setData(msg, ctx, result);
        clientPane.setJson(result.clientDataJson == null ? "// no clientDataJSON in this message" : result.clientDataJson);
        rawPane.setJson(result.rawJson == null ? "" : result.rawJson);
    }

    private String contextText() {
        if (msg.isOptions()) return "Proxy history correlation: not needed for options messages.";
        if (ctx == null) return "Proxy history correlation: running...";
        if (!ctx.lookupEnabled) return "Proxy history correlation: disabled (suite tab setting) or not available here.";
        if (ctx.error != null) return "Proxy history correlation failed: " + ctx.error;
        if (ctx.optionsFound()) {
            return "Options response correlated: " + ctx.optionsRequestLabel
                    + (ctx.optionsRpId != null ? "  ·  rpId=" + ctx.optionsRpId : "  ·  no rpId in that response")
                    + (ctx.optionsUserVerification != null ? "  ·  userVerification=" + ctx.optionsUserVerification : "");
        }
        return "No response with this challenge in the last " + ctx.scanned + " Proxy history entries.";
    }

    // ------------------------------------------------------------------ export

    private boolean ready() {
        if (msg == null || result == null) {
            actionStatus.setText("Nothing to export.");
            return false;
        }
        if (!Settings.showSensitive()) return true;
        int a = JOptionPane.showConfirmDialog(this,
                "Sensitive values (challenge, credential ID, signature, userHandle, tokens) are currently shown\n"
                        + "and will be included in the export. Continue?",
                "Export with sensitive values", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
        return a == JOptionPane.YES_OPTION;
    }

    private void copyMarkdown() {
        if (!ready()) return;
        String md = Exporter.markdown(msg, result, Settings.showSensitive());
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(md), null);
        actionStatus.setText("Markdown copied to clipboard.");
    }

    private void exportText(String ext) {
        if (!ready()) return;
        boolean show = Settings.showSensitive();
        String text = "json".equals(ext) ? Exporter.json(msg, result, show) : Exporter.markdown(msg, result, show);
        File f = chooseFile(ext);
        if (f == null) return;
        try {
            Files.writeString(f.toPath(), text, StandardCharsets.UTF_8);
            actionStatus.setText("Saved " + f.getName());
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Could not save: " + ex.getMessage(), "Export failed", JOptionPane.ERROR_MESSAGE);
        }
    }

    /** Images always use a redacted analysis: they end up in reports and articles. */
    private Analysis.Result redacted() {
        return Analysis.build(msg, ctx, false);
    }

    private BufferedImage image(boolean overview) {
        Analysis.Result r = redacted();
        return overview ? OverviewImage.render(msg, r, 1400, 2) : FlowDiagramPanel.renderImage(msg, ctx, r, 1400, 2);
    }

    private void exportPng(boolean overview) {
        if (msg == null || result == null) {
            actionStatus.setText("Nothing to export.");
            return;
        }
        File f = chooseFile(overview ? "overview.png" : "flow.png");
        if (f == null) return;
        try {
            ImageIO.write(image(overview), "png", f);
            actionStatus.setText("Saved " + f.getName() + " (redacted, light theme, 2x)");
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Could not save: " + ex.getMessage(), "Export failed", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void exportBundle() {
        if (!ready()) return;
        JFileChooser ch = new JFileChooser(System.getProperty("user.home"));
        ch.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        ch.setDialogTitle("Choose a folder for the report bundle");
        if (ch.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        File dir = ch.getSelectedFile();
        String base = baseName();
        boolean show = Settings.showSensitive();
        try {
            Files.writeString(new File(dir, base + ".md").toPath(), Exporter.markdown(msg, result, show), StandardCharsets.UTF_8);
            Files.writeString(new File(dir, base + ".json").toPath(), Exporter.json(msg, result, show), StandardCharsets.UTF_8);
            ImageIO.write(image(false), "png", new File(dir, base + ".flow.png"));
            ImageIO.write(image(true), "png", new File(dir, base + ".overview.png"));
            actionStatus.setText("Saved 4 files to " + dir.getName() + " (PNGs redacted)");
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Could not save: " + ex.getMessage(), "Export failed", JOptionPane.ERROR_MESSAGE);
        }
    }

    private String baseName() {
        String host = msg.host == null ? "unknown" : msg.host.replaceAll("[^A-Za-z0-9.-]", "_");
        return "webauthn-" + msg.stage.name().toLowerCase(Locale.ROOT).replace('_', '-') + "-" + host;
    }

    private static JMenuItem item(String text, Runnable action) {
        JMenuItem i = new JMenuItem(text);
        i.addActionListener(e -> action.run());
        return i;
    }

    private void fillSummary(List<Analysis.SummaryItem> items) {
        summaryList.removeAll();
        if (items == null || items.isEmpty()) {
            JLabel l = new JLabel("No message loaded.");
            l.setForeground(Ui.dim(dark));
            summaryList.add(l);
        } else {
            for (Analysis.SummaryItem s : items) {
                JLabel l = new JLabel(s.text, new StatusIcon(s.status, dark, 14), JLabel.LEFT);
                l.setIconTextGap(10);
                l.setBorder(new EmptyBorder(2, 0, 2, 0));
                l.setToolTipText(s.status.label);
                l.setAlignmentX(Component.LEFT_ALIGNMENT);
                summaryList.add(l);
            }
        }
        summaryList.revalidate();
        summaryList.repaint();
    }

    private File chooseFile(String ext) {
        String name = baseName() + "." + ext;
        String suffix = ext.contains(".") ? ext.substring(ext.lastIndexOf('.') + 1) : ext;
        JFileChooser ch = new JFileChooser();
        ch.setSelectedFile(new File(System.getProperty("user.home"), name));
        if (ch.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return null;
        File f = ch.getSelectedFile();
        if (!f.getName().toLowerCase(Locale.ROOT).endsWith("." + suffix)) f = new File(f.getParentFile(), f.getName() + "." + suffix);
        if (f.exists()) {
            int a = JOptionPane.showConfirmDialog(this, f.getName() + " exists. Overwrite?", "Overwrite", JOptionPane.YES_NO_OPTION);
            if (a != JOptionPane.YES_OPTION) return null;
        }
        return f;
    }

    // ------------------------------------------------------------------ table helpers

    private static DefaultTableModel model(String... cols) {
        return new DefaultTableModel(cols, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
    }

    private static void fill(DefaultTableModel model, List<Analysis.Row> rows) {
        model.setRowCount(0);
        if (rows == null) return;
        for (Analysis.Row r : rows) model.addRow(new Object[]{r.label, r.value});
    }

    private JTable table(DefaultTableModel model, boolean checks) {
        JTable t = new JTable(model) {
            @Override
            public String getToolTipText(java.awt.event.MouseEvent e) {
                int row = rowAtPoint(e.getPoint());
                int col = columnAtPoint(e.getPoint());
                if (row < 0 || col < 0) return null;
                Object v = getValueAt(row, col);
                if (v instanceof Analysis.Status) return ((Analysis.Status) v).label;
                String s = v == null ? null : v.toString();
                return s == null || s.isEmpty() ? null : s;
            }
        };
        t.setRowHeight(22);
        t.setFillsViewportHeight(true);
        t.setAutoCreateRowSorter(false);
        if (checks) {
            t.getColumnModel().getColumn(0).setPreferredWidth(240);
            t.getColumnModel().getColumn(1).setPreferredWidth(190);
            t.getColumnModel().getColumn(2).setPreferredWidth(260);
            t.getColumnModel().getColumn(3).setPreferredWidth(520);
            t.getColumnModel().getColumn(1).setCellRenderer(new DefaultTableCellRenderer() {
                @Override
                public Component getTableCellRendererComponent(JTable table, Object value, boolean sel, boolean focus, int row, int col) {
                    super.getTableCellRendererComponent(table, "", sel, focus, row, col);
                    if (value instanceof Analysis.Status) {
                        Analysis.Status s = (Analysis.Status) value;
                        setIcon(new StatusIcon(s, dark, 13));
                        setText(s.label);
                        if (!sel) setForeground(Ui.status(s, dark));
                    } else {
                        setIcon(null);
                    }
                    setIconTextGap(8);
                    return this;
                }
            });
        } else {
            t.getColumnModel().getColumn(0).setPreferredWidth(260);
            t.getColumnModel().getColumn(1).setPreferredWidth(760);
            t.getColumnModel().getColumn(1).setCellRenderer(new DefaultTableCellRenderer() {
                @Override
                public Component getTableCellRendererComponent(JTable table, Object value, boolean sel, boolean focus, int row, int col) {
                    super.getTableCellRendererComponent(table, value, sel, focus, row, col);
                    setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
                    String s = value == null ? "" : value.toString();
                    if (!sel && s.startsWith("[hidden]")) setForeground(Ui.dim(dark));
                    else if (!sel) setForeground(table.getForeground());
                    return this;
                }
            });
        }
        return t;
    }

    private static JComponent titled(String title, JComponent inner) {
        JPanel p = new JPanel(new BorderLayout());
        p.setBorder(BorderFactory.createTitledBorder(title));
        p.add(inner, BorderLayout.CENTER);
        return p;
    }
}
