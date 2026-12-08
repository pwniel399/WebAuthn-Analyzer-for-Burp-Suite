# WebAuthn Analyzer for Burp Suite

A Burp Suite extension for decoding and analyzing WebAuthn/FIDO2 authentication traffic. It visualizes clientDataJSON, authenticatorData, RP ID hashes, credential flags and the authentication flow to support security assessments and debugging.

When you test passkey or security key logins, the interesting parts of the traffic are base64url and CBOR blobs nested inside JSON. Decoding them by hand for every request gets old quickly, and it is easy to read more into a payload than it actually proves. This extension decodes everything in place and is explicit about what it can and cannot confirm from the client side.

![Flow view](docs/flow-example.png)

*Example renders use synthetic test data.*

## Features

- **WebAuthn tab** in every request and response editor (Proxy, HTTP history, Repeater, Logger). It only shows up when the body actually contains WebAuthn structures: `clientDataJSON`, `authenticatorData`, `attestationObject`, W3C `publicKey` options or Microsoft `FidoParams`.
- **JSON, form-urlencoded and HTML bodies.** Some providers do not send JSON. Microsoft's security info registration, for example, posts the credential as a form and returns it inside an HTML `data-content` attribute. Both are decoded.
- **Client-reported metadata check.** Fields such as `aaguid`, `credentialDeviceType` or `credentialBackedUp` are set by page script and are therefore client controlled. The extension compares them with what authenticatorData actually says.
- **Proxy history highlighting.** Every message the extension can decode gets a colour and a note, so the whole flow is easy to spot. Your own highlights and notes are kept.
- **Assessment summary** at the top of the Overview, written so it can go straight into a report.
- **Sequence diagram** of the flow. The current message is labelled with the real endpoint (IDs in the path shown as `{id}`). Steps seen in HTTP traffic are solid, schematic steps dashed, browser internal steps dotted.
- **authenticatorData breakdown**: RP ID hash, sign counter, byte layout, one card per flag bit, and for registrations the AAGUID, credential ID length and the COSE public key (for example `EC2, ES256 (-7), P-256`).
- **attestationObject decoding**: `fmt`, a summary of `attStmt` (alg, sig length, number of certificates) and the embedded authenticatorData.
- **Proxy history correlation**: for a submission, the extension looks for the earlier response that issued the same challenge. The `rpId` and `userVerification` found there are used for the checks. Sign counters are compared with earlier assertions for the same credential.
- **Redaction by default**: challenge, credential ID, signature, userHandle, user.id, user names, email addresses and session tokens (`flowToken`, `ctx`, `canary` and similar) are hidden in every view until you turn them on. PNG exports are always redacted.
- **Export**: Markdown (file or clipboard), JSON, flow diagram PNG, overview PNG, or everything at once as a report bundle.

![Overview export](docs/overview-example.png)

## Proxy history colours

| Colour | Meaning |
|---|---|
| Blue | Options / challenge response (server to client) |
| Orange | Assertion submission |
| Magenta | Registration submission |
| Cyan | Response that issued the challenge, found by correlation |

New traffic is marked automatically. For traffic captured before the extension was loaded, use **Mark existing history** in the suite tab. In the Proxy history filter you can then show only highlighted items, or search the notes for `WebAuthn`.

The context menu entry **Send to WebAuthn Analyzer** only appears for messages the extension can decode, including options responses.

## What the checks mean

| State | Meaning |
|---|---|
| Observed: consistent / mismatch | Visible in the payload itself or in correlated Proxy history |
| Heuristic | Derived from the same payload, so it is not an independent check |
| Requires context | Needs another request or configuration (expected RP ID, origin allowlist) |
| Not assessed (server-side) | Only the server can decide (signature, challenge reuse, policy enforcement) |
| Notice / Info | Worth a look, but never a verdict on validity |

Two checks are kept deliberately apart:

- **Origin in configured allowlist** compares `origin` (and `topOrigin`, if present) with the origins you configure in the suite tab. This mirrors what the server should accept.
- **Origin host within RP ID scope** only checks that the origin host equals the expected RP ID or is a subdomain of it. That is a browser rule, not the server's allowlist.

The RP ID hash is only reported as verified when the expected RP ID comes from an independent source: either you enter it in the suite tab, or the extension finds it in the options response in your Proxy history. Comparing it with an RP ID derived from `origin` only shows that two values in the same request agree, so that case is labelled heuristic.

The extension does **not** verify signatures, attestation statements or whether a challenge can be reused. It also cannot tell whether a policy such as Conditional Access actually enforces phishing resistant authentication. For those you still need to test against the server, for example by replaying requests in Repeater.

## Build

Requires JDK 21. The Gradle wrapper is included.

```powershell
.\gradlew.bat clean shadowJar
```

On Linux or macOS use `./gradlew clean shadowJar`.

The jar ends up in `build/libs/webauthn-burp-analyzer-1.6.1.jar`.

## Install

1. In Burp go to Extensions, Installed, Add.
2. Extension type: Java.
3. Select the jar from `build/libs`.

## Settings

All settings live in the **WebAuthn Analyzer** suite tab and apply to every WebAuthn tab:

- **Expected RP ID (independent source)**, for example `login.microsoft.com`
- **Allowed origins**, comma separated, wildcards like `https://*.example.com` match subdomains
- **Correlate with Proxy history** (last 3000 entries, runs in the background)
- **Highlight WebAuthn traffic in Proxy history** and **Mark existing history**
- **Show sensitive values** is the checkbox in the header of each view. Text exports ask for confirmation while it is on.

## Limitations

- Parent domain candidates for the RP ID ignore the public suffix list. They are only used as a heuristic.
- The AAGUID is a claim by the authenticator. It only says something about the model if the attestation is verified.
- BE and BS describe whether a credential can be and currently is backed up. They do not identify the passkey provider or the device.
- A sign counter of 0 is normal for many synced passkeys and is not a finding on its own.
- Detection of vendor specific formats (for example Microsoft `FidoParams`) is based on observed traffic and may need adjustments for other providers.

## Responsible use

Use this extension only against systems you are authorized to test. Captured WebAuthn traffic contains session tokens and identifiers, so treat exports with care even when values are redacted.

## License

MIT, see [LICENSE](LICENSE).
