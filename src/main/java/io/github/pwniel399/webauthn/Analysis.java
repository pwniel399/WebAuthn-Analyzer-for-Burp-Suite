package io.github.pwniel399.webauthn;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

/**
 * Turns a raw WebAuthnMessage (+ optional Proxy history context) into display rows, checks and
 * an assessment summary. Single source of truth for all tabs, the diagram and the exports.
 *
 * Status model:
 *   OK / MISMATCH     observed in the payload or in correlated Proxy history
 *   HEURISTIC         derived from the same payload, not an independent check
 *   REQUIRES_CONTEXT  needs another request or configuration (allowlist, expected RP ID)
 *   NOT_VERIFIABLE    only the server can decide; never assessed by this extension
 *   NOTICE / INFO     noteworthy or descriptive, never a validity verdict
 */
final class Analysis {

    enum Status {
        OK("Observed: consistent", "consistent"),
        MISMATCH("Observed: mismatch", "mismatch"),
        HEURISTIC("Heuristic", "heuristic"),
        NOTICE("Notice", "notice"),
        INFO("Info", "info"),
        REQUIRES_CONTEXT("Requires context", "requires context"),
        NOT_VERIFIABLE("Not assessed (server-side)", "not assessed (server)");

        final String label;
        final String shortLabel;

        Status(String label, String shortLabel) {
            this.label = label;
            this.shortLabel = shortLabel;
        }
    }

    // check keys, used to build the summary
    static final String K_TYPE = "type", K_RPHASH = "rpHash", K_ALLOW = "allow", K_TOPALLOW = "topAllow",
            K_SCOPE = "scope", K_SCHEME = "scheme", K_CROSS = "cross", K_CHAL_SRC = "chalSrc", K_CHAL_LEN = "chalLen",
            K_UP = "up", K_UV = "uv", K_BEBS = "bebs", K_AT = "at", K_RFU = "rfu", K_REPLAY = "replay", K_SIG = "sig",
            K_ATTSTMT = "attStmt", K_FMT = "fmt", K_CREDID = "credId", K_COUNTER = "counter", K_POLICY = "policy",
            K_DECODE = "decode", K_O_RPID = "oRpId", K_O_UV = "oUv", K_O_ALLOW = "oAllow", K_O_ATT = "oAtt",
            K_O_ALGS = "oAlgs", K_O_SESSION = "oSession", K_C_AAGUID = "cAaguid", K_C_DEVTYPE = "cDevType",
            K_C_BACKUP = "cBackup", K_C_PARSEERR = "cParseErr";

    static final class Row {
        final String label;
        final String value;
        final boolean summary;

        Row(String label, String value, boolean summary) {
            this.label = label;
            this.value = value == null ? "" : value;
            this.summary = summary;
        }
    }

    static final class Check {
        final String key;
        final String label;
        final String value;
        final String detail;
        final Status status;
        final boolean summary;

        Check(String key, String label, String value, String detail, Status status, boolean summary) {
            this.key = key;
            this.label = label;
            this.value = value == null ? "" : value;
            this.detail = detail == null ? "" : detail;
            this.status = status;
            this.summary = summary;
        }
    }

    static final class SummaryItem {
        final Status status;
        final String text;

        SummaryItem(Status status, String text) {
            this.status = status;
            this.text = text;
        }
    }

    static final class FlagBit {
        final int bit;
        final int mask;
        final String code;
        final String name;
        final String explanation;
        final boolean set;
        final Status status;

        FlagBit(int bit, String code, String name, String explanation, boolean set, Status status) {
            this.bit = bit;
            this.mask = 1 << bit;
            this.code = code;
            this.name = name;
            this.explanation = explanation;
            this.set = set;
            this.status = status;
        }
    }

    static final class Result {
        String title;
        String endpoint;
        String expectedRpId;
        String expectedRpSource;
        String derivedRpId;
        List<String> allowlist;
        String clientDataJson;
        String rawJson;
        boolean sensitiveShown;
        int flagsByte = -1;
        final List<SummaryItem> summary = new ArrayList<>();
        final List<Row> rows = new ArrayList<>();
        final List<Row> authRows = new ArrayList<>();
        final List<Row> credRows = new ArrayList<>();
        final List<Check> checks = new ArrayList<>();
        final List<FlagBit> flags = new ArrayList<>();

        Check check(String key) {
            for (Check c : checks) if (c.key.equals(key)) return c;
            return null;
        }
    }

    private Analysis() {}

    static Result build(WebAuthnMessage m, WebAuthnContext ctx, boolean show, String configuredRpId, List<String> allowlist) {
        Result r = new Result();
        r.title = m.title();
        r.sensitiveShown = show;
        r.endpoint = m.endpointFull(show);
        r.derivedRpId = m.originHost();
        r.allowlist = allowlist == null ? new ArrayList<>() : allowlist;
        resolveExpectedRp(m, ctx, configuredRpId, r);
        r.clientDataJson = m.clientData == null ? null : WebAuthnParser.pretty(show ? m.clientData : WebAuthnParser.redact(m.clientData));
        r.rawJson = m.root == null ? null : WebAuthnParser.pretty(show ? m.root : WebAuthnParser.redact(m.root));
        if (m.isOptions()) {
            buildOptions(m, show, r);
            summaryOptions(m, r);
        } else {
            buildSubmission(m, ctx, show, r);
            summarySubmission(m, ctx, r);
        }
        return r;
    }

    static Result build(WebAuthnMessage m, WebAuthnContext ctx, boolean show) {
        return build(m, ctx, show, Settings.expectedRpId(), Settings.allowedOrigins());
    }

    // ------------------------------------------------------------------ expected RP ID

    private static void resolveExpectedRp(WebAuthnMessage m, WebAuthnContext ctx, String configured, Result r) {
        if (configured != null && !configured.isBlank()) {
            r.expectedRpId = configured.trim();
            r.expectedRpSource = "configured in suite tab";
        } else if (m.isOptions() && m.optRpId != null) {
            r.expectedRpId = m.optRpId;
            r.expectedRpSource = "rpId in this options response";
        } else if (ctx != null && ctx.optionsRpId != null) {
            r.expectedRpId = ctx.optionsRpId;
            r.expectedRpSource = "rpId from correlated options response";
        }
    }

    // ------------------------------------------------------------------ submissions

    private static void buildSubmission(WebAuthnMessage m, WebAuthnContext ctx, boolean show, Result r) {
        boolean get = m.stage != WebAuthnMessage.Stage.REGISTRATION_SUBMISSION;

        // observed values
        r.rows.add(new Row("Endpoint", nz(r.endpoint, "(unknown, pasted body)"), true));
        if (m.host != null) r.rows.add(new Row("Host", m.host, false));
        if (m.statusCode != null) r.rows.add(new Row("HTTP status (response)", String.valueOf(m.statusCode), false));
        if (m.bodyFormat != null) r.rows.add(new Row("Body format", m.bodyFormat + (m.echoedInResponse() ? " (in server response)" : ""), m.echoedInResponse() || !"JSON".equals(m.bodyFormat)));
        r.rows.add(new Row("clientData.type", nz(m.clientType, "(not present)"), true));
        r.rows.add(new Row("Origin", nz(m.origin, "(not present)"), true));
        if (m.topOrigin != null) r.rows.add(new Row("topOrigin", m.topOrigin, false));
        if (m.crossOrigin != null) r.rows.add(new Row("crossOrigin", m.crossOrigin, false));
        if (m.challengeB64 != null) r.rows.add(new Row("Challenge", secret(m.challengeB64, show), true));
        r.rows.add(new Row("RP ID (expected)", r.expectedRpId == null
                ? "not known independently"
                : r.expectedRpId + "  [" + r.expectedRpSource + "]", true));
        if (r.derivedRpId != null) r.rows.add(new Row("RP ID derived from origin (heuristic)", r.derivedRpId, false));
        r.rows.add(new Row("Origin allowlist", r.allowlist.isEmpty() ? "not configured" : String.join(", ", r.allowlist), false));
        if (m.hasAuthData()) {
            r.flagsByte = m.flags;
            r.rows.add(new Row("Flags byte", flagsSummary(m.flags), true));
            r.rows.add(new Row("Sign counter", String.valueOf(m.counter), true));
        }
        if (m.signature != null) r.rows.add(new Row("Signature", secret(m.signature, show), true));
        if (m.credentialId != null) r.rows.add(new Row("Credential ID", secret(m.credentialId, show), false));
        if (m.userHandle != null) r.rows.add(new Row("userHandle", secret(m.userHandle, show), false));
        if (m.attestationObject != null) {
            r.rows.add(new Row("attestationObject", m.attestationObject.length() + " chars"
                    + (m.attFmt != null ? ", fmt=" + m.attFmt : ""), true));
        }
        if (m.clientAaguid != null) r.rows.add(new Row("Client-reported aaguid", m.clientAaguid, false));
        if (m.clientDeviceType != null) r.rows.add(new Row("Client-reported credentialDeviceType", m.clientDeviceType, false));
        if (m.clientBackedUp != null) r.rows.add(new Row("Client-reported credentialBackedUp", m.clientBackedUp, false));
        if (m.clientAttachment != null) r.rows.add(new Row("Client-reported authenticator attachment", m.clientAttachment, false));
        if (m.clientTransports != null) r.rows.add(new Row("Client-reported transports", m.clientTransports, false));
        if (m.clientExtResults != null) r.rows.add(new Row("clientExtensionResults", m.clientExtResults, false));
        if (m.attestationParseError != null) r.rows.add(new Row("attestationParseError", m.attestationParseError, true));

        buildAuthRows(m, ctx, show, r);

        // credential tab
        r.credRows.add(new Row("Credential ID (JSON)", m.credentialId == null ? "(not present)" : secret(m.credentialId, show), true));
        if (m.attestedCredIdB64 != null) {
            r.credRows.add(new Row("Credential ID (authenticatorData)", secret(m.attestedCredIdB64, show), true));
        }
        r.credRows.add(new Row("Signature", m.signature == null ? "(not present)" : secret(m.signature, show), true));
        r.credRows.add(new Row("userHandle", m.userHandle == null ? "(not present)" : secret(m.userHandle, show), true));
        if (m.coseSummary != null) r.credRows.add(new Row("Credential public key (COSE)", m.coseSummary, true));
        if (m.attestationObject != null) {
            r.credRows.add(new Row("attestationObject", show ? m.attestationObject : m.attestationObject.length() + " chars (CBOR)", true));
            if (m.attFmt != null) r.credRows.add(new Row("Attestation format (fmt)", m.attFmt, true));
            if (m.attStmtSummary != null) r.credRows.add(new Row("Attestation statement (attStmt)", m.attStmtSummary, true));
        }
        if (m.clientDataB64Length > 0) r.credRows.add(new Row("clientDataJSON (base64url)", m.clientDataB64Length + " chars", false));
        if (m.clientExtResults != null) r.credRows.add(new Row("clientExtensionResults", m.clientExtResults, true));
        if (m.clientTransports != null) r.credRows.add(new Row("Transports (client-reported)", m.clientTransports, true));
        if (m.clientAttachment != null) r.credRows.add(new Row("Attachment (client-reported)", m.clientAttachment, true));

        // ---- checks
        if (m.clientType == null) {
            add(r, K_TYPE, "clientData.type", "(not present)", "clientDataJSON missing or without type.", Status.MISMATCH, true);
        } else {
            String exp = get ? "webauthn.get" : "webauthn.create";
            boolean ok = exp.equalsIgnoreCase(m.clientType);
            add(r, K_TYPE, "clientData.type is " + exp, m.clientType,
                    ok ? "Type matches the operation." : "Unexpected type for this operation.",
                    ok ? Status.OK : Status.MISMATCH, true);
        }

        originAllowlistCheck(m, r);
        if (m.hasAuthData()) rpHashCheck(m, r);
        rpScopeCheck(m, r);
        if ("true".equalsIgnoreCase(m.crossOrigin)) {
            add(r, K_CROSS, "crossOrigin", "true", "Operation ran in a cross-origin iframe. The RP must explicitly allow this.", Status.NOTICE, true);
        }

        if (m.challengeB64 != null) {
            challengeSourceCheck(ctx, r);
            challengeLength(m.challengeB64, r);
        }

        if (m.hasAuthData()) {
            boolean up = (m.flags & 0x01) != 0;
            add(r, K_UP, "UP flag (user presence)", up ? "1" : "0",
                    up ? "Authenticator reports user presence." : (get ? "Assertions without UP should be rejected." : "Registration without UP is only valid for conditional create."),
                    up ? Status.OK : (get ? Status.MISMATCH : Status.NOTICE), true);
            uvCheck(m, ctx, r);
            beBsCheck(m, r);
            if (get && (m.flags & 0x40) != 0) {
                add(r, K_AT, "AT flag on assertion", "1", "Attested credential data is not expected in an assertion.", Status.NOTICE, false);
            }
            if (!get && (m.flags & 0x40) == 0) {
                add(r, K_AT, "AT flag on registration", "0", "Registration authenticatorData should contain attested credential data.", Status.MISMATCH, true);
            }
            if ((m.flags & 0x22) != 0) {
                add(r, K_RFU, "Reserved flag bits", "set", "RFU bits (1, 5) should be 0.", Status.NOTICE, false);
            }
        }

        if (m.attestedCredIdB64 != null && m.credentialId != null) {
            boolean same = stripPad(m.attestedCredIdB64).equals(stripPad(m.credentialId.replace('+', '-').replace('/', '_')));
            add(r, K_CREDID, "Credential ID in authData matches id field", same ? "match" : "NO match",
                    same ? "The credential ID inside authenticatorData equals the id in the JSON."
                         : "The id field differs from the credential ID inside authenticatorData.",
                    same ? Status.OK : Status.MISMATCH, true);
        }
        clientMetadataChecks(m, r);
        if (m.attestationParseError != null) {
            add(r, K_C_PARSEERR, "attestationParseError (client-reported)", m.attestationParseError,
                    "The page script reported an attestation parse error.", Status.NOTICE, true);
        }
        if (!get && m.attFmt != null) {
            add(r, K_FMT, "Attestation format", m.attFmt,
                    "none".equals(m.attFmt) ? "No attestation statement. The authenticator model is not proven."
                            : "Statement must be verified by the server against trust anchors for this format.",
                    Status.INFO, true);
        }
        if (m.decodeNote != null) {
            add(r, K_DECODE, "CBOR decoding", m.decodeNote, "Part of the binary structure could not be decoded.", Status.NOTICE, true);
        }

        add(r, K_REPLAY, "Challenge replay protection (server)", "not assessed",
                "Requires sending the same assertion twice, for example from Repeater. Not visible in a single request.", Status.NOT_VERIFIABLE, true);
        add(r, K_SIG, get ? "Assertion signature verification (server)" : "Registration verification (server)", "not assessed",
                get ? "Requires the credential public key stored by the server." : "Requires server-side checks of challenge, origin and attestation.",
                Status.NOT_VERIFIABLE, true);
        if (!get) {
            add(r, K_ATTSTMT, "Attestation statement verification (server)", "not assessed",
                    "Depends on fmt, the certificate chain and the server's trust anchors.", Status.NOT_VERIFIABLE, false);
        }
        if (m.hasAuthData()) counterCheck(m, ctx, r);
        add(r, K_POLICY, "Policy enforcement (server)", "not assessed",
                "Whether UV or phishing-resistant authentication (for example Conditional Access) is enforced cannot be seen in the payload.",
                Status.NOT_VERIFIABLE, false);
    }

    private static void buildAuthRows(WebAuthnMessage m, WebAuthnContext ctx, boolean show, Result r) {
        boolean get = m.stage != WebAuthnMessage.Stage.REGISTRATION_SUBMISSION;
        if (m.authData == null) {
            r.authRows.add(new Row("authenticatorData", "not present" + (m.attestationObject != null ? " (attestationObject could not be decoded)" : ""), true));
            return;
        }
        r.authRows.add(new Row("Source", m.authDataSource, true));
        if (!m.hasAuthData()) {
            r.authRows.add(new Row("authenticatorData", "too short: " + m.authData.length + " bytes (minimum 37)", true));
            return;
        }
        r.authRows.add(new Row("Byte layout", layout(m), true));
        r.authRows.add(new Row("Header (bytes 0-36, hex)", HexFormat.of().formatHex(java.util.Arrays.copyOfRange(m.authData, 0, 37)), false));
        r.authRows.add(new Row("RP ID hash (bytes 0-31)", m.rpIdHashHex, true));
        r.authRows.add(new Row("Flags (byte 32)", String.format("0x%02X = %s b", m.flags, binary(m.flags)), true));
        r.authRows.add(new Row("Sign counter (bytes 33-36)", String.valueOf(m.counter), true));
        r.authRows.add(new Row("Length", m.authData.length + " bytes", true));
        if (m.aaguid != null) {
            boolean zero = m.aaguid.equals("00000000-0000-0000-0000-000000000000");
            r.authRows.add(new Row("AAGUID", m.aaguid + (zero ? "  (all zero: not provided)" : "  (authenticator model claim, trustworthy only with verified attestation)"), true));
        }
        if (m.attestedCredIdLen != null) r.authRows.add(new Row("Credential ID length", m.attestedCredIdLen + " bytes", true));
        if (m.coseSummary != null) r.authRows.add(new Row("Credential public key (COSE)", m.coseSummary + "  (" + m.coseKeyLen + " bytes)", true));
        if (m.extensionsSummary != null) r.authRows.add(new Row("Extensions", m.extensionsSummary + "  (" + m.extensionsLen + " bytes)", true));
        if (m.decodeNote != null) r.authRows.add(new Row("Decoding note", m.decodeNote, true));

        if (r.expectedRpId != null) {
            r.authRows.add(new Row("Expected RP ID", r.expectedRpId + "  [" + r.expectedRpSource + "]", true));
            String h = sha256Hex(r.expectedRpId);
            r.authRows.add(new Row("SHA-256(expected RP ID)", h + (h.equalsIgnoreCase(m.rpIdHashHex) ? "   = rpIdHash" : "   ≠ rpIdHash"), true));
        } else {
            r.authRows.add(new Row("Expected RP ID", "not known independently (set it in the suite tab or let the options response be correlated)", true));
        }
        for (String cand : candidates(r.derivedRpId)) {
            String h = sha256Hex(cand);
            r.authRows.add(new Row("SHA-256(" + cand + ")  [heuristic, from origin]",
                    h + (h.equalsIgnoreCase(m.rpIdHashHex) ? "   = rpIdHash" : ""), false));
        }
        if (ctx != null && ctx.otherCounter != null) {
            r.authRows.add(new Row("Other assertion, same credential", "counter " + ctx.otherCounter + " in " + ctx.otherCounterLabel
                    + (Boolean.TRUE.equals(ctx.otherIsEarlier) ? " (earlier in Proxy history)" : " (order unknown)"), false));
        }
        buildFlags(m, get, ctx, r);
    }

    private static String layout(WebAuthnMessage m) {
        StringBuilder sb = new StringBuilder("0-31 rpIdHash · 32 flags · 33-36 signCount");
        int p = 37;
        if (m.aaguid != null && m.attestedCredIdLen != null) {
            sb.append(" · 37-52 AAGUID · 53-54 credIdLen · 55-").append(54 + m.attestedCredIdLen).append(" credentialId");
            p = 55 + m.attestedCredIdLen;
            if (m.coseKeyLen != null) {
                sb.append(" · ").append(p).append('-').append(p + m.coseKeyLen - 1).append(" COSE key");
                p += m.coseKeyLen;
            }
        }
        if (m.extensionsLen != null) {
            sb.append(" · ").append(p).append('-').append(p + m.extensionsLen - 1).append(" extensions");
        }
        return sb.toString();
    }

    // ------------------------------------------------------------------ individual checks

    private static void originAllowlistCheck(WebAuthnMessage m, Result r) {
        if (m.origin == null) return;
        String oh = r.derivedRpId;
        boolean localhost = "localhost".equalsIgnoreCase(oh);
        if (!m.origin.toLowerCase(Locale.ROOT).startsWith("https://") && !localhost) {
            add(r, K_SCHEME, "Origin scheme", m.origin, "WebAuthn requires a secure context (https or localhost).", Status.MISMATCH, true);
        }
        if (r.allowlist.isEmpty()) {
            add(r, K_ALLOW, "Origin in configured allowlist", m.origin,
                    "No origin allowlist configured. The origins a server accepts are server configuration; add them in the suite tab if known.",
                    Status.REQUIRES_CONTEXT, true);
        } else {
            boolean ok = Settings.originAllowed(m.origin, r.allowlist);
            add(r, K_ALLOW, "Origin in configured allowlist", m.origin,
                    ok ? "Origin matches an entry of the configured allowlist." : "Origin is not in the configured allowlist: " + String.join(", ", r.allowlist),
                    ok ? Status.OK : Status.MISMATCH, true);
        }
        if (m.topOrigin != null) {
            if (r.allowlist.isEmpty()) {
                add(r, K_TOPALLOW, "topOrigin in configured allowlist", m.topOrigin, "No origin allowlist configured.", Status.REQUIRES_CONTEXT, false);
            } else {
                boolean ok = Settings.originAllowed(m.topOrigin, r.allowlist);
                add(r, K_TOPALLOW, "topOrigin in configured allowlist", m.topOrigin,
                        ok ? "Top-level origin is allowlisted." : "Top-level origin is not in the configured allowlist.",
                        ok ? Status.OK : Status.MISMATCH, true);
            }
        }
    }

    private static void rpScopeCheck(WebAuthnMessage m, Result r) {
        String oh = r.derivedRpId;
        if (oh == null) return;
        String detailBase = "Browsers accept an RP ID equal to the origin host or a registrable suffix of it. This is not the server's origin allowlist.";
        if (r.expectedRpId != null) {
            String rp = r.expectedRpId.toLowerCase(Locale.ROOT);
            String h = oh.toLowerCase(Locale.ROOT);
            boolean ok = h.equals(rp) || h.endsWith("." + rp);
            add(r, K_SCOPE, "Origin host within RP ID scope", oh + " vs " + r.expectedRpId,
                    (ok ? "Origin host is within the scope of the expected RP ID. " : "Origin host is outside the scope of the expected RP ID. ") + detailBase,
                    ok ? Status.OK : Status.MISMATCH, true);
        } else {
            add(r, K_SCOPE, "Origin host within RP ID scope", oh,
                    "Needs an independently known RP ID. " + detailBase, Status.REQUIRES_CONTEXT, false);
        }
    }

    private static void rpHashCheck(WebAuthnMessage m, Result r) {
        String hash = m.rpIdHashHex;
        if (r.expectedRpId != null) {
            boolean ok = sha256Hex(r.expectedRpId).equalsIgnoreCase(hash);
            add(r, K_RPHASH, "rpIdHash matches expected RP ID", (ok ? "match: " : "NO match: ") + r.expectedRpId,
                    "Expected RP ID source: " + r.expectedRpSource + ".", ok ? Status.OK : Status.MISMATCH, true);
            return;
        }
        String hit = null;
        for (String cand : candidates(r.derivedRpId)) {
            if (sha256Hex(cand).equalsIgnoreCase(hash)) {
                hit = cand;
                break;
            }
        }
        if (hit != null) {
            add(r, K_RPHASH, "rpIdHash vs origin host (heuristic)", "consistent with " + hit,
                    "RP ID derived from the origin of the same payload. Not an independent check: configure the expected RP ID or let the options response be correlated.",
                    Status.HEURISTIC, true);
        } else {
            add(r, K_RPHASH, "rpIdHash matches expected RP ID", "expected RP ID unknown",
                    "Hash does not match the origin host or its parent domains. An independently known RP ID is needed.", Status.REQUIRES_CONTEXT, true);
        }
    }

    private static void challengeSourceCheck(WebAuthnContext ctx, Result r) {
        String label = "Challenge traced to earlier response";
        if (ctx == null || !ctx.lookupDone) {
            add(r, K_CHAL_SRC, label, "searching Proxy history...", "Looking for the response that contained this challenge.", Status.REQUIRES_CONTEXT, true);
        } else if (ctx.optionsFound()) {
            add(r, K_CHAL_SRC, label, ctx.optionsRequestLabel + (ctx.optionsStatus != null ? " (HTTP " + ctx.optionsStatus + ")" : ""),
                    "The same challenge value appears in that earlier response in Proxy history. This shows where the challenge came from. "
                            + "Whether the server binds it to the session and accepts it only once is not assessed.",
                    Status.OK, true);
        } else if (!ctx.lookupEnabled) {
            add(r, K_CHAL_SRC, label, "correlation disabled", "Enable Proxy history correlation in the suite tab.", Status.REQUIRES_CONTEXT, true);
        } else {
            add(r, K_CHAL_SRC, label, "not found in last " + ctx.scanned + " entries",
                    "Send the options response through the proxy before the submission, or check the history scope.", Status.REQUIRES_CONTEXT, true);
        }
    }

    private static void challengeLength(String ch, Result r) {
        int len = ch.length();
        int bytes = len * 3 / 4;
        String v = len + " chars (≈" + bytes + " bytes)";
        if (bytes < 16) {
            add(r, K_CHAL_LEN, "Challenge length", v, "Below the 16-byte minimum recommended by WebAuthn.", Status.NOTICE, true);
        } else if (len > 128) {
            add(r, K_CHAL_LEN, "Challenge length", v + ", unusually large",
                    "Likely a server-encoded blob rather than plain random bytes. Not a validity verdict.", Status.NOTICE, true);
        } else {
            add(r, K_CHAL_LEN, "Challenge length", v, "Within the typical range.", Status.INFO, false);
        }
    }

    private static void uvCheck(WebAuthnMessage m, WebAuthnContext ctx, Result r) {
        boolean uv = (m.flags & 0x04) != 0;
        String pol = ctx == null ? null : ctx.optionsUserVerification;
        String v = "UV=" + (uv ? 1 : 0);
        if (pol == null) {
            add(r, K_UV, "UV flag vs requested policy", v + ", requested policy unknown",
                    "The userVerification request comes from the options response. Server enforcement is not assessed.", Status.REQUIRES_CONTEXT, true);
        } else if ("required".equalsIgnoreCase(pol)) {
            add(r, K_UV, "UV flag vs requested policy", v + ", options requested: required",
                    uv ? "UV set as requested. Server enforcement is not assessed." : "Options requested UV but the flag is 0.",
                    uv ? Status.OK : Status.MISMATCH, true);
        } else {
            add(r, K_UV, "UV flag vs requested policy", v + ", options requested: " + pol,
                    "UV was not requested as required. The server must check the UV flag itself if it needs UV.", Status.INFO, true);
        }
    }

    private static void beBsCheck(WebAuthnMessage m, Result r) {
        boolean be = (m.flags & 0x08) != 0;
        boolean bs = (m.flags & 0x10) != 0;
        if (!be && bs) {
            add(r, K_BEBS, "BE / BS", "0 / 1", "Invalid per WebAuthn Level 3: BS=1 requires BE=1.", Status.MISMATCH, true);
        } else if (be && bs) {
            add(r, K_BEBS, "BE / BS", "1 / 1  backup-eligible, backed up",
                    "Multi-device credential that is currently backed up, typical for a synced passkey. Does not identify the provider or device.",
                    Status.INFO, true);
        } else if (be) {
            add(r, K_BEBS, "BE / BS", "1 / 0  backup-eligible, not backed up",
                    "Multi-device capable credential that is not currently backed up.", Status.INFO, true);
        } else {
            add(r, K_BEBS, "BE / BS", "0 / 0  device-bound",
                    "Single-device credential (for example a security key or device-bound passkey). Does not identify the model.", Status.INFO, true);
        }
    }

    private static void counterCheck(WebAuthnMessage m, WebAuthnContext ctx, Result r) {
        long cur = m.counter;
        if (ctx != null && ctx.otherCounter != null) {
            long prev = ctx.otherCounter;
            if (Boolean.TRUE.equals(ctx.otherIsEarlier)) {
                if (cur == 0 && prev == 0) {
                    add(r, K_COUNTER, "Sign counter", "0 (earlier: 0)", "Counter not used by this authenticator (common for synced passkeys).", Status.INFO, true);
                } else if (cur > prev) {
                    add(r, K_COUNTER, "Sign counter", prev + " → " + cur, "Increased versus an earlier assertion with the same credential in Proxy history.", Status.OK, true);
                } else {
                    add(r, K_COUNTER, "Sign counter", prev + " → " + cur,
                            "Did not increase versus an earlier assertion with the same credential. Possible clone or replay indicator; the server decides.",
                            Status.MISMATCH, true);
                }
            } else {
                add(r, K_COUNTER, "Sign counter", cur + " (other seen: " + prev + ")",
                        "Another assertion with the same credential exists in Proxy history, order unknown.", Status.REQUIRES_CONTEXT, true);
            }
        } else if (cur == 0) {
            add(r, K_COUNTER, "Sign counter", "0", "Counter not used (0). Common for synced passkeys, not a finding by itself.", Status.INFO, true);
        } else {
            add(r, K_COUNTER, "Sign counter", String.valueOf(cur),
                    "A monotonic increase needs the last stored value (server) or an earlier assertion in Proxy history.", Status.REQUIRES_CONTEXT, true);
        }
    }

    /** Fields like aaguid / credentialDeviceType / credentialBackedUp are set by page script and therefore client controlled. */
    private static void clientMetadataChecks(WebAuthnMessage m, Result r) {
        String why = " These fields are set by page script and are client controlled; the server should derive them from authenticatorData.";
        if (m.clientAaguid != null && m.aaguid != null) {
            boolean ok = m.clientAaguid.trim().equalsIgnoreCase(m.aaguid);
            add(r, K_C_AAGUID, "Client-reported aaguid vs authenticatorData", ok ? "match" : m.clientAaguid + " vs " + m.aaguid,
                    (ok ? "Matches the AAGUID in the attested credential data." : "Differs from the AAGUID in the attested credential data.") + why,
                    ok ? Status.OK : Status.MISMATCH, true);
        }
        if (m.clientDeviceType != null && m.hasAuthData()) {
            boolean be = (m.flags & 0x08) != 0;
            String t = m.clientDeviceType.trim().toLowerCase(Locale.ROOT);
            Boolean claimMulti = t.contains("multi") ? Boolean.TRUE : t.contains("single") ? Boolean.FALSE : null;
            if (claimMulti != null) {
                boolean ok = claimMulti == be;
                add(r, K_C_DEVTYPE, "Client-reported credentialDeviceType vs BE flag", m.clientDeviceType + " / BE=" + (be ? 1 : 0),
                        (ok ? "Consistent with the BE flag." : "Inconsistent with the BE flag.") + why, ok ? Status.OK : Status.MISMATCH, true);
            }
        }
        if (m.clientBackedUp != null && m.hasAuthData()) {
            boolean bs = (m.flags & 0x10) != 0;
            String t = m.clientBackedUp.trim().toLowerCase(Locale.ROOT);
            if (t.equals("true") || t.equals("false")) {
                boolean ok = t.equals("true") == bs;
                add(r, K_C_BACKUP, "Client-reported credentialBackedUp vs BS flag", m.clientBackedUp + " / BS=" + (bs ? 1 : 0),
                        (ok ? "Consistent with the BS flag." : "Inconsistent with the BS flag.") + why, ok ? Status.OK : Status.MISMATCH, true);
            }
        }
    }

    private static void buildFlags(WebAuthnMessage m, boolean get, WebAuthnContext ctx, Result r) {
        int f = m.flags;
        boolean up = (f & 0x01) != 0, rfu1 = (f & 0x02) != 0, uv = (f & 0x04) != 0, be = (f & 0x08) != 0;
        boolean bs = (f & 0x10) != 0, rfu2 = (f & 0x20) != 0, at = (f & 0x40) != 0, ed = (f & 0x80) != 0;
        String pol = ctx == null ? null : ctx.optionsUserVerification;

        r.flags.add(new FlagBit(0, "UP", "User Present",
                "A user presence test was performed (for example a touch).",
                up, up ? Status.OK : (get ? Status.MISMATCH : Status.NOTICE)));
        r.flags.add(new FlagBit(1, "RFU1", "Reserved",
                "Reserved for future use, expected 0.", rfu1, rfu1 ? Status.NOTICE : Status.INFO));
        r.flags.add(new FlagBit(2, "UV", "User Verified",
                "The authenticator verified the user (PIN, biometric). Whether UV is required is server policy.",
                uv, ("required".equalsIgnoreCase(pol) && !uv) ? Status.MISMATCH : Status.INFO));
        r.flags.add(new FlagBit(3, "BE", "Backup Eligible",
                "Multi-device capable: the credential can be backed up or synced.", be, (!be && bs) ? Status.MISMATCH : Status.INFO));
        r.flags.add(new FlagBit(4, "BS", "Backed Up",
                "The credential is currently backed up. Requires BE=1. Does not identify the provider.", bs, (!be && bs) ? Status.MISMATCH : Status.INFO));
        r.flags.add(new FlagBit(5, "RFU2", "Reserved",
                "Reserved for future use, expected 0.", rfu2, rfu2 ? Status.NOTICE : Status.INFO));
        r.flags.add(new FlagBit(6, "AT", "Attested credential data",
                "Attested credential data included. Expected on registration, not on assertion.", at,
                (get && at) ? Status.NOTICE : (!get && !at) ? Status.MISMATCH : Status.INFO));
        r.flags.add(new FlagBit(7, "ED", "Extension data",
                "Extension outputs are included in authenticatorData.", ed, Status.INFO));
    }

    // ------------------------------------------------------------------ options

    private static void buildOptions(WebAuthnMessage m, boolean show, Result r) {
        boolean get = m.stage == WebAuthnMessage.Stage.AUTHENTICATION_OPTIONS;

        r.rows.add(new Row("Endpoint", nz(r.endpoint, "(unknown)"), true));
        if (m.host != null) r.rows.add(new Row("Host", m.host, false));
        if (m.statusCode != null) r.rows.add(new Row("HTTP status", String.valueOf(m.statusCode), true));
        if (m.optFormat != null) r.rows.add(new Row("Options format", m.optFormat, true));
        r.rows.add(new Row("Challenge", m.optChallenge == null ? "(not in this response)" : secret(m.optChallenge, show), true));
        r.rows.add(new Row("rpId", m.optRpId == null ? "(not specified: browser uses the origin's effective domain)" : m.optRpId, true));
        if (m.optRpName != null) r.rows.add(new Row("rp.name", m.optRpName, false));
        if (m.optUserName != null) r.rows.add(new Row("user.name", secret(m.optUserName, show), true));
        if (m.optUserDisplayName != null) r.rows.add(new Row("user.displayName", secret(m.optUserDisplayName, show), false));
        if (m.optUserId != null) r.rows.add(new Row("user.id", secret(m.optUserId, show), false));
        r.rows.add(new Row("userVerification", nz(m.optUserVerification, "(not specified, defaults to preferred)"), true));
        if (m.optTimeout != null) r.rows.add(new Row("timeout (ms)", m.optTimeout, false));
        if (m.optAllowCount != null) r.rows.add(new Row("allowCredentials", m.optAllowCount + (show ? "" : " (IDs hidden)"), true));
        if (m.optAlgs != null) r.rows.add(new Row("pubKeyCredParams", m.optAlgs, true));
        if (m.optAttestation != null) r.rows.add(new Row("attestation", m.optAttestation, true));
        if (m.optAuthenticatorSelection != null) r.rows.add(new Row("authenticatorSelection", m.optAuthenticatorSelection, false));
        if (m.optExtensions != null) r.rows.add(new Row("extensions", m.optExtensions, false));

        r.authRows.add(new Row("authenticatorData", "Not part of options messages. It appears in the following submission.", true));
        r.credRows.add(new Row("user.id", m.optUserId == null ? "(not present)" : secret(m.optUserId, show), true));
        r.credRows.add(new Row("allowCredentials", m.optAllowCount == null ? "(not present)" : String.valueOf(m.optAllowCount), true));

        if (m.optChallenge != null) {
            challengeLength(m.optChallenge, r);
        } else {
            add(r, K_CHAL_LEN, "Challenge", "not in this response", "The challenge may be delivered elsewhere (for example embedded page config).", Status.INFO, true);
        }
        if (m.optRpId != null) {
            add(r, K_O_RPID, "rpId", m.optRpId, "Becomes the expected RP ID for the following submission.", Status.INFO, true);
        } else {
            add(r, K_O_RPID, "rpId", "not specified", "Browser uses the origin's effective domain.", Status.INFO, true);
        }
        String uv = m.optUserVerification;
        if (uv == null) {
            add(r, K_O_UV, "userVerification requested", "not specified", "Defaults to preferred: the server must check the UV flag itself if it needs UV.", Status.NOTICE, true);
        } else if ("required".equalsIgnoreCase(uv)) {
            add(r, K_O_UV, "userVerification requested", uv, "Requested as required. Enforcement on submission is not assessed.", Status.INFO, true);
        } else {
            add(r, K_O_UV, "userVerification requested", uv, "UV is not requested as required. The server must check the UV flag itself if it needs UV.", Status.NOTICE, true);
        }
        if (get) {
            if (m.optAllowCount != null && m.optAllowCount > 0) {
                add(r, K_O_ALLOW, "allowCredentials", m.optAllowCount + " entries",
                        "Credential IDs for the account are disclosed before authentication (probing surface).", Status.INFO, true);
            } else {
                add(r, K_O_ALLOW, "allowCredentials", "empty or absent", "Discoverable credential (usernameless) flow.", Status.INFO, true);
            }
        } else {
            if (m.optAttestation != null) add(r, K_O_ATT, "attestation", m.optAttestation, "Requested attestation conveyance.", Status.INFO, true);
            if (m.optAlgs != null) add(r, K_O_ALGS, "pubKeyCredParams", m.optAlgs, "Algorithms the RP accepts.", Status.INFO, true);
        }
        add(r, K_REPLAY, "Challenge single-use (server)", "not assessed", "Test by submitting two assertions for the same challenge.", Status.NOT_VERIFIABLE, true);
        add(r, K_O_SESSION, "Challenge bound to session (server)", "not assessed", "Test by using the challenge from one session in another.", Status.NOT_VERIFIABLE, false);
    }

    // ------------------------------------------------------------------ assessment summary

    private static void summarySubmission(WebAuthnMessage m, WebAuthnContext ctx, Result r) {
        if (m.echoedInResponse()) {
            sum(r, Status.INFO, (m.stage == WebAuthnMessage.Stage.REGISTRATION_SUBMISSION ? "WebAuthn registration" : "WebAuthn assertion")
                    + " data returned in the server response (" + nz(m.bodyFormat, "body") + "), "
                    + (m.attFmt != null ? "attestation fmt " + m.attFmt : "clientData.type = " + nz(m.clientType, "?")));
        } else switch (m.stage) {
            case AUTHENTICATION_SUBMISSION:
                sum(r, Status.INFO, "WebAuthn assertion detected (clientData.type = " + nz(m.clientType, "?") + ")");
                break;
            case REGISTRATION_SUBMISSION:
                sum(r, Status.INFO, "WebAuthn registration detected"
                        + (m.clientType != null ? " (clientData.type = " + m.clientType + ")" : "")
                        + (m.attFmt != null ? ", attestation fmt " + m.attFmt : ""));
                break;
            default:
                sum(r, Status.NOTICE, "WebAuthn-shaped payload, operation type not identified");
        }

        Check allow = r.check(K_ALLOW);
        if (allow != null) {
            if (allow.status == Status.OK) sum(r, Status.OK, "Origin matches configured allowlist");
            else if (allow.status == Status.MISMATCH) sum(r, Status.MISMATCH, "Origin " + m.origin + " is not in the configured allowlist");
            else sum(r, Status.REQUIRES_CONTEXT, "Origin not assessed: no allowlist configured");
        }
        Check top = r.check(K_TOPALLOW);
        if (top != null && top.status == Status.MISMATCH) sum(r, Status.MISMATCH, "topOrigin " + m.topOrigin + " is not in the configured allowlist");

        Check rp = r.check(K_RPHASH);
        if (rp != null) {
            switch (rp.status) {
                case OK:        sum(r, Status.OK, "RP ID hash matches expected RP ID " + r.expectedRpId + " (" + r.expectedRpSource + ")"); break;
                case MISMATCH:  sum(r, Status.MISMATCH, "RP ID hash does not match expected RP ID " + r.expectedRpId); break;
                case HEURISTIC: sum(r, Status.HEURISTIC, "RP ID hash only consistent with the origin host (no independent RP ID)"); break;
                default:        sum(r, Status.REQUIRES_CONTEXT, "RP ID hash not assessed: expected RP ID unknown");
            }
        }

        if (m.hasAuthData()) {
            boolean up = (m.flags & 0x01) != 0, uv = (m.flags & 0x04) != 0;
            if (up && uv) sum(r, Status.OK, "User presence and user verification flags set");
            else if (up) sum(r, Status.NOTICE, "User presence flag set, user verification flag not set");
            else sum(r, Status.MISMATCH, "User presence flag not set");
            Check uvc = r.check(K_UV);
            if (uvc != null && uvc.status == Status.MISMATCH) sum(r, Status.MISMATCH, "UV flag missing although the options requested userVerification=required");

            boolean be = (m.flags & 0x08) != 0, bs = (m.flags & 0x10) != 0;
            if (be && bs) sum(r, Status.INFO, "Credential is backup-eligible and backed up (multi-device credential)");
            else if (be) sum(r, Status.INFO, "Credential is backup-eligible, not currently backed up");
            else if (!bs) sum(r, Status.INFO, "Credential is device-bound (not backup-eligible)");
            else sum(r, Status.MISMATCH, "Invalid flag combination BE=0 / BS=1");
        }

        Check cred = r.check(K_CREDID);
        if (cred != null && cred.status == Status.MISMATCH) sum(r, Status.MISMATCH, "Credential ID in authenticatorData differs from the id field");

        List<String> metaOk = new ArrayList<>();
        List<String> metaBad = new ArrayList<>();
        for (String k : new String[]{K_C_AAGUID, K_C_DEVTYPE, K_C_BACKUP}) {
            Check c = r.check(k);
            if (c == null) continue;
            String name = k.equals(K_C_AAGUID) ? "aaguid" : k.equals(K_C_DEVTYPE) ? "credentialDeviceType" : "credentialBackedUp";
            if (c.status == Status.OK) metaOk.add(name);
            else if (c.status == Status.MISMATCH) metaBad.add(name);
        }
        if (!metaBad.isEmpty()) sum(r, Status.MISMATCH, "Client-reported " + String.join(", ", metaBad) + " differs from authenticatorData");
        else if (!metaOk.isEmpty()) sum(r, Status.OK, "Client-reported " + String.join(", ", metaOk) + " matches authenticatorData (fields are client controlled)");

        Check src = r.check(K_CHAL_SRC);
        if (src != null) {
            if (src.status == Status.OK) sum(r, Status.OK, "Challenge traced to earlier response " + ctx.optionsRequestLabel);
            else sum(r, Status.REQUIRES_CONTEXT, "Challenge origin not traced in Proxy history");
        }
        Check len = r.check(K_CHAL_LEN);
        if (len != null && len.status == Status.NOTICE) sum(r, Status.NOTICE, "Challenge length: " + len.value + " (not a validity verdict)");

        Check ctr = r.check(K_COUNTER);
        if (ctr != null && (ctr.status == Status.OK || ctr.status == Status.MISMATCH)) {
            sum(r, ctr.status, ctr.status == Status.OK ? "Sign counter increased (" + ctr.value + ")" : "Sign counter did not increase (" + ctr.value + ")");
        }
        Check dec = r.check(K_DECODE);
        if (dec != null) sum(r, Status.NOTICE, "Binary structure partly not decodable");

        sum(r, Status.NOT_VERIFIABLE, m.stage == WebAuthnMessage.Stage.REGISTRATION_SUBMISSION
                ? "Server-side verification not assessed (challenge, attestation statement, policy)"
                : "Server-side verification not assessed (signature, challenge replay, policy enforcement)");
    }

    private static void summaryOptions(WebAuthnMessage m, Result r) {
        boolean get = m.stage == WebAuthnMessage.Stage.AUTHENTICATION_OPTIONS;
        sum(r, Status.INFO, (get ? "WebAuthn assertion options detected" : "WebAuthn creation options detected")
                + (m.optFormat != null ? " (" + m.optFormat + ")" : ""));
        if (m.optChallenge == null) sum(r, Status.INFO, "No challenge in this response");
        Check len = r.check(K_CHAL_LEN);
        if (len != null && len.status == Status.NOTICE) sum(r, Status.NOTICE, "Challenge length: " + len.value);
        sum(r, Status.INFO, m.optRpId != null ? "rpId set to " + m.optRpId : "rpId not specified (browser uses the origin's effective domain)");
        String uv = m.optUserVerification;
        if ("required".equalsIgnoreCase(uv)) sum(r, Status.INFO, "userVerification requested as required");
        else sum(r, Status.NOTICE, "userVerification " + (uv == null ? "not specified (defaults to preferred)" : "is '" + uv + "'") + ": UV not required by the request");
        if (get) {
            if (m.optAllowCount != null && m.optAllowCount > 0) sum(r, Status.INFO, m.optAllowCount + " credential ID(s) disclosed before authentication");
            else sum(r, Status.INFO, "Empty allowCredentials (discoverable credential flow)");
        } else if (m.optAttestation != null) {
            sum(r, Status.INFO, "Attestation conveyance requested: " + m.optAttestation);
        }
        sum(r, Status.NOT_VERIFIABLE, "Server-side enforcement not assessed (challenge single-use, UV enforcement)");
    }

    // ------------------------------------------------------------------ helpers

    private static void add(Result r, String key, String label, String value, String detail, Status status, boolean summary) {
        r.checks.add(new Check(key, label, value, detail, status, summary));
    }

    private static void sum(Result r, Status s, String text) {
        r.summary.add(new SummaryItem(s, text));
    }

    static String secret(String raw, boolean show) {
        if (raw == null) return null;
        if (show) return raw;
        int len = raw.length();
        return "[hidden] " + len + " chars (≈" + (len * 3 / 4) + " bytes)";
    }

    static String flagsSummary(int f) {
        return String.format("0x%02X  UP=%d UV=%d BE=%d BS=%d AT=%d ED=%d", f,
                f & 1, (f >> 2) & 1, (f >> 3) & 1, (f >> 4) & 1, (f >> 6) & 1, (f >> 7) & 1);
    }

    static String binary(int f) {
        String b = String.format("%8s", Integer.toBinaryString(f & 0xff)).replace(' ', '0');
        return b.substring(0, 4) + " " + b.substring(4);
    }

    static List<String> candidates(String host) {
        List<String> out = new ArrayList<>();
        if (host == null || host.isBlank()) return out;
        String[] labels = host.toLowerCase(Locale.ROOT).split("\\.");
        if (labels.length == 1) {
            out.add(labels[0]);
            return out;
        }
        for (int i = 0; i <= labels.length - 2; i++) {
            StringBuilder sb = new StringBuilder();
            for (int j = i; j < labels.length; j++) {
                if (j > i) sb.append('.');
                sb.append(labels[j]);
            }
            out.add(sb.toString());
        }
        return out;
    }

    static String sha256Hex(String s) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            return "";
        }
    }

    private static String stripPad(String s) {
        int i = s.indexOf('=');
        return i >= 0 ? s.substring(0, i) : s;
    }

    private static String nz(String s, String fallback) {
        return s == null ? fallback : s;
    }
}
