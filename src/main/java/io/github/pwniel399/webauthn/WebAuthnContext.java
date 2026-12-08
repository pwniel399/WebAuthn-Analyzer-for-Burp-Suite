package io.github.pwniel399.webauthn;

/** What could be correlated from Proxy history for one submission. */
final class WebAuthnContext {
    boolean lookupEnabled;
    boolean lookupDone;
    String error;
    int scanned;

    // options response that issued the same challenge
    String optionsRequestLabel;
    Integer optionsStatus;
    String optionsRpId;
    String optionsUserVerification;

    // another assertion with the same credential id
    Long otherCounter;
    String otherCounterLabel;
    Boolean otherIsEarlier;

    boolean optionsFound() {
        return optionsRequestLabel != null;
    }

    static WebAuthnContext disabled() {
        WebAuthnContext c = new WebAuthnContext();
        c.lookupEnabled = false;
        c.lookupDone = true;
        return c;
    }
}
