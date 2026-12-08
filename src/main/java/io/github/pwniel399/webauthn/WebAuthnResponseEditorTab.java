package io.github.pwniel399.webauthn;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpResponseEditor;
import burp.api.montoya.ui.editor.extension.HttpResponseEditorProvider;

import java.awt.Component;

/** "WebAuthn" tab in every response editor. Shown for WebAuthn options responses. */
public class WebAuthnResponseEditorTab implements ExtensionProvidedHttpResponseEditor {

    private final WebAuthnView view;
    private HttpRequestResponse current;

    public WebAuthnResponseEditorTab(MontoyaApi api, EditorCreationContext ctx) {
        this.view = new WebAuthnView(api);
    }

    @Override
    public HttpResponse getResponse() {
        return current == null ? null : current.response();
    }

    @Override
    public void setRequestResponse(HttpRequestResponse rr) {
        current = rr;
        view.load(Messages.fromResponse(rr));
    }

    @Override
    public boolean isEnabledFor(HttpRequestResponse rr) {
        if (rr == null || rr.response() == null) return false;
        try {
            return WebAuthnParser.looksLikeWebAuthn(Messages.bytes(rr.response().body()));
        } catch (Exception e) {
            return false;
        }
    }

    @Override public String caption() { return "WebAuthn"; }
    @Override public Component uiComponent() { return view; }
    @Override public Selection selectedData() { return null; }
    @Override public boolean isModified() { return false; }

    public static class Provider implements HttpResponseEditorProvider {
        private final MontoyaApi api;

        public Provider(MontoyaApi api) {
            this.api = api;
        }

        @Override
        public ExtensionProvidedHttpResponseEditor provideHttpResponseEditor(EditorCreationContext ctx) {
            return new WebAuthnResponseEditorTab(api, ctx);
        }
    }
}
