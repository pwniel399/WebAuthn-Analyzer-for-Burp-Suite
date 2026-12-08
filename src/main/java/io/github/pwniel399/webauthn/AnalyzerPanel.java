package io.github.pwniel399.webauthn;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.editor.HttpRequestEditor;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.border.EmptyBorder;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Container;
import java.awt.FlowLayout;
import java.awt.Font;

/**
 * Suite tab: Burp HttpRequestEditor on the left for pasted payloads, WebAuthnView on the right.
 * Hosts the global settings: expected RP ID, origin allowlist, correlation and Proxy highlighting.
 */
public class AnalyzerPanel extends JPanel {

    private final MontoyaApi api;
    private final HttpRequestEditor requestEditor;
    private final WebAuthnView view;
    private final JTextField rpIdField = new JTextField(18);
    private final JTextField originsField = new JTextField(34);
    private final JCheckBox historyBox = new JCheckBox("Correlate with Proxy history", Settings.historyLookup());
    private final JCheckBox highlightBox = new JCheckBox("Highlight WebAuthn traffic in Proxy history", Settings.highlightProxy());
    private final JLabel status = new JLabel("Paste a request or JSON body, or right-click a WebAuthn message in Burp: Send to WebAuthn Analyzer.");

    public AnalyzerPanel(MontoyaApi api) {
        this.api = api;
        this.requestEditor = api.userInterface().createHttpRequestEditor();
        this.view = new WebAuthnView(api);
        build();
    }

    private void build() {
        setLayout(new BorderLayout(8, 8));
        setBorder(new EmptyBorder(10, 10, 10, 10));

        JLabel title = new JLabel("WebAuthn / FIDO2 Analyzer");
        title.setFont(title.getFont().deriveFont(Font.BOLD, 18f));

        JPanel row1 = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        row1.add(new JLabel("Expected RP ID (independent source):"));
        rpIdField.setToolTipText("Known from scope or configuration, e.g. login.microsoft.com. Used for the rpIdHash check in every WebAuthn tab.");
        row1.add(rpIdField);
        row1.add(new JLabel("  Allowed origins:"));
        originsField.setToolTipText("Comma separated, e.g. https://login.microsoft.com, https://*.example.com. Checked separately from the RP ID scope.");
        row1.add(originsField);
        JButton apply = new JButton("Apply");
        row1.add(apply);

        JPanel row2 = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        historyBox.setToolTipText("Search Proxy history for the response that issued the challenge (rpId, userVerification) and for earlier assertions (sign counter).");
        highlightBox.setToolTipText("Colour and annotate every decodable WebAuthn message in Proxy history. Existing highlights are kept.");
        JButton markExisting = new JButton("Mark existing history");
        row2.add(historyBox);
        row2.add(highlightBox);
        row2.add(markExisting);

        JLabel legend = new JLabel(ProxyMarker.LEGEND + "  ·  Filter tip: Proxy history filter, show only highlighted items or search notes for \"WebAuthn\"");
        legend.setFont(legend.getFont().deriveFont(Font.PLAIN, 11f));

        JPanel row3 = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        JButton analyze = new JButton("Analyze");
        JButton clear = new JButton("Clear");
        row3.add(analyze);
        row3.add(clear);

        JPanel top = new JPanel();
        top.setLayout(new BoxLayout(top, BoxLayout.Y_AXIS));
        for (JComponent c : new JComponent[]{title, row1, row2, legend, row3}) {
            c.setAlignmentX(Component.LEFT_ALIGNMENT);
            top.add(c);
        }
        legend.setBorder(new EmptyBorder(2, 8, 4, 0));

        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                titled("HTTP request / JSON input", requestEditor.uiComponent()),
                titled("Decoded analysis", view));
        split.setResizeWeight(0.33);

        add(top, BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);
        add(status, BorderLayout.SOUTH);

        Runnable applySettings = () -> {
            Settings.setExpectedRpId(rpIdField.getText());
            Settings.setAllowedOrigins(originsField.getText());
            originsField.setText(Settings.allowedOriginsText());
            status.setText("Settings applied. Expected RP ID: "
                    + (Settings.expectedRpId().isEmpty() ? "(none)" : Settings.expectedRpId())
                    + "  ·  allowed origins: " + (Settings.allowedOrigins().isEmpty() ? "(none)" : Settings.allowedOriginsText()));
        };
        apply.addActionListener(e -> applySettings.run());
        rpIdField.addActionListener(e -> applySettings.run());
        originsField.addActionListener(e -> applySettings.run());
        historyBox.addActionListener(e -> Settings.setHistoryLookup(historyBox.isSelected()));
        highlightBox.addActionListener(e -> Settings.setHighlightProxy(highlightBox.isSelected()));
        markExisting.addActionListener(e -> {
            markExisting.setEnabled(false);
            status.setText("Marking WebAuthn traffic in Proxy history...");
            Thread t = new Thread(() -> {
                String msg;
                try {
                    int n = ProxyMarker.markExisting(api);
                    msg = "Marked " + n + " Proxy history item(s). " + ProxyMarker.LEGEND;
                } catch (Exception ex) {
                    msg = "Marking failed: " + ex.getMessage();
                }
                String fm = msg;
                SwingUtilities.invokeLater(() -> {
                    status.setText(fm);
                    markExisting.setEnabled(true);
                });
            }, "webauthn-analyzer-mark");
            t.setDaemon(true);
            t.start();
        });
        analyze.addActionListener(e -> analyzeInput());
        clear.addActionListener(e -> {
            try {
                requestEditor.setRequest(HttpRequest.httpRequest(""));
            } catch (Exception ignored) {
                // editor keeps its content
            }
            view.load(null);
            status.setText("Cleared.");
        });
    }

    private JComponent titled(String title, Component inner) {
        JPanel wrap = new JPanel(new BorderLayout());
        wrap.setBorder(BorderFactory.createTitledBorder(title));
        wrap.add(inner, BorderLayout.CENTER);
        return wrap;
    }

    /** Called by the context menu: shows the request for context and the decoded message (request or options response). */
    public void loadMessage(HttpRequest request, WebAuthnMessage m) {
        try {
            if (request != null) requestEditor.setRequest(request);
        } catch (Exception ex) {
            api.logging().logToError("WebAuthn Analyzer loadMessage: " + ex.getMessage());
        }
        view.load(m);
        status.setText(m == null ? "Nothing to decode." : "Loaded: " + m.title() + (m.fromResponse ? " (decoded from the response)" : ""));
    }

    /** Kept for compatibility: load a request and analyze it. */
    public void loadRequest(HttpRequest request) {
        try {
            requestEditor.setRequest(request);
            analyzeInput();
        } catch (Exception ex) {
            status.setText("Could not load request: " + ex.getMessage());
        }
    }

    public void focusTab() {
        SwingUtilities.invokeLater(() -> {
            Component c = this;
            Container p = c.getParent();
            while (p != null && !(p instanceof JTabbedPane)) {
                c = p;
                p = p.getParent();
            }
            if (p instanceof JTabbedPane) ((JTabbedPane) p).setSelectedComponent(c);
        });
    }

    private void analyzeInput() {
        String raw;
        try {
            raw = requestEditor.getRequest().toByteArray().toString();
        } catch (Exception ex) {
            status.setText("No input.");
            return;
        }
        if (raw == null || raw.trim().isEmpty()) {
            status.setText("No input.");
            view.load(null);
            return;
        }
        WebAuthnMessage m = Messages.fromRaw(raw);
        if (m == null) {
            view.load(null);
            status.setText("No WebAuthn structure found in input.");
        } else {
            view.load(m);
            status.setText("Analysis complete: " + m.title());
        }
    }
}
