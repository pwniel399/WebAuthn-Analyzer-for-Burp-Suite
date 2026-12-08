package io.github.pwniel399.webauthn;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;

import javax.swing.JMenuItem;
import java.awt.Component;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** "Send to WebAuthn Analyzer", offered only for messages the extension can decode (request or response). */
public class WebAuthnContextMenu implements ContextMenuItemsProvider {

    private final AnalyzerPanel panel;

    public WebAuthnContextMenu(AnalyzerPanel panel) {
        this.panel = panel;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<Component> items = new ArrayList<>();
        HttpRequestResponse rr = pick(event);
        if (rr == null) return items;

        WebAuthnMessage fromRequest = null;
        WebAuthnMessage fromResponse = null;
        try {
            if (rr.request() != null && Messages.webauthnBody(rr.request().body()) != null) fromRequest = Messages.fromRequest(rr);
            if (fromRequest == null && rr.response() != null && Messages.webauthnBody(rr.response().body()) != null) {
                fromResponse = Messages.fromResponse(rr);
            }
        } catch (Exception ignored) {
            return items;
        }
        WebAuthnMessage m = fromRequest != null ? fromRequest : fromResponse;
        if (m == null) return items;

        JMenuItem send = new JMenuItem("Send to WebAuthn Analyzer (" + shortStage(m) + ")");
        send.addActionListener(e -> {
            panel.loadMessage(rr.request(), m);
            panel.focusTab();
        });
        items.add(send);
        return items;
    }

    private static String shortStage(WebAuthnMessage m) {
        switch (m.stage) {
            case AUTHENTICATION_OPTIONS:    return "assertion options";
            case REGISTRATION_OPTIONS:      return "creation options";
            case REGISTRATION_SUBMISSION:   return "registration";
            case AUTHENTICATION_SUBMISSION: return "assertion";
            default:                        return "payload";
        }
    }

    private static HttpRequestResponse pick(ContextMenuEvent event) {
        Optional<MessageEditorHttpRequestResponse> editor = event.messageEditorRequestResponse();
        if (editor.isPresent() && editor.get().requestResponse() != null) return editor.get().requestResponse();
        List<HttpRequestResponse> selected = event.selectedRequestResponses();
        if (selected == null) return null;
        for (HttpRequestResponse rr : selected) {
            if (rr == null) continue;
            if (rr.request() != null && Messages.webauthnBody(rr.request().body()) != null) return rr;
            if (rr.response() != null && Messages.webauthnBody(rr.response().body()) != null) return rr;
        }
        return null;
    }
}
