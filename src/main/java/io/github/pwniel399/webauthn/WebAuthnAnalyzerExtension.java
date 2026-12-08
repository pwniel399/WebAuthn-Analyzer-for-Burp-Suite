package io.github.pwniel399.webauthn;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class WebAuthnAnalyzerExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("WebAuthn Analyzer");
        AnalyzerPanel panel = new AnalyzerPanel(api);
        api.userInterface().registerSuiteTab("WebAuthn Analyzer", panel);
        api.userInterface().registerContextMenuItemsProvider(new WebAuthnContextMenu(panel));
        api.userInterface().registerHttpRequestEditorProvider(new WebAuthnRequestEditorTab.Provider(api));
        api.userInterface().registerHttpResponseEditorProvider(new WebAuthnResponseEditorTab.Provider(api));
        ProxyMarker marker = new ProxyMarker(api);
        api.proxy().registerRequestHandler(marker);
        api.proxy().registerResponseHandler(marker);
        api.logging().logToOutput("WebAuthn Analyzer 1.6.0 loaded.");
        api.logging().logToOutput(" - 'WebAuthn' tab appears in request/response editors for decodable messages.");
        api.logging().logToOutput(" - Proxy history highlighting: " + ProxyMarker.LEGEND);
        api.logging().logToOutput(" - Expected RP ID, origin allowlist and correlation are configured in the suite tab.");
        api.logging().logToOutput(" - Sensitive values are hidden by default.");
    }
}
