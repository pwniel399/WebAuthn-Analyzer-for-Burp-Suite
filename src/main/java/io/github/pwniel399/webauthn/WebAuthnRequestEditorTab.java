package io.github.pwniel399.webauthn;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import burp.api.montoya.ui.editor.extension.HttpRequestEditorProvider;

import java.awt.Component;

/** "WebAuthn" tab in every request editor (Proxy, Repeater, Logger, ...). Shown only for WebAuthn-shaped bodies. */
public class WebAuthnRequestEditorTab implements ExtensionProvidedHttpRequestEditor {

    private final WebAuthnView view;
    private HttpRequestResponse current;

    public WebAuthnRequestEditorTab(MontoyaApi api, EditorCreationContext ctx) {
        this.view = new WebAuthnView(api);
    }

    @Override
    public HttpRequest getRequest() {
        return current == null ? null : current.request();
    }

    @Override
    public void setRequestResponse(HttpRequestResponse rr) {
        current = rr;
        view.load(Messages.fromRequest(rr));
    }

    @Override
    public boolean isEnabledFor(HttpRequestResponse rr) {
        if (rr == null || rr.request() == null) return false;
        try {
            return WebAuthnParser.looksLikeWebAuthn(Messages.bytes(rr.request().body()));
        } catch (Exception e) {
            return false;
        }
    }

    @Override public String caption() { return "WebAuthn"; }
    @Override public Component uiComponent() { return view; }
    @Override public Selection selectedData() { return null; }
    @Override public boolean isModified() { return false; }

    public static class Provider implements HttpRequestEditorProvider {
        private final MontoyaApi api;

        public Provider(MontoyaApi api) {
            this.api = api;
        }

        @Override
        public ExtensionProvidedHttpRequestEditor provideHttpRequestEditor(EditorCreationContext ctx) {
            return new WebAuthnRequestEditorTab(api, ctx);
        }
    }
}
