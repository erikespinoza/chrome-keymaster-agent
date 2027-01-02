# Keymaster Agent — Google Chrome™ Extension

Do you use [Keymaster](https://github.com/Cloud-Foundations/keymaster) for short-lived ssh certificates?
Do you want to use [Chrome](https://www.google.com/chrome/) with [hterm](https://chromewebstore.google.com/detail/secure-shell/iodihamcpbpeioajjeobimgagajmlibd) and short-lived ssh certificates?

This is a Chrome extension that operates as a standalone **SSH Agent**. It integrates with a **Keymaster** server to fetch short-lived SSH user certificates, handles multi-factor authentication (TOTP & U2F / Security Keys), tracks certificate expiration, and serves the standard SSH Agent wire protocol to Chrome's official Secure Shell extension.

---

## ✨ Features

- **Expose Standalone SSH Agent**: Implements the SSH Agent protocol natively in Javascript and exposes it to Chrome Secure Shell via `externally_connectable` port connections.
- **Keymaster Integration**: Supports standard credentials login and conditionally prompts for TOTP (multi-factor authentication) code when requested by the server.
- **Webauth for CLI Integration**: After host permission is granted for the server origin, automatically probes the Keymaster server's capabilities (`HEAD /showAuthToken`). If the server supports browser-based authentication (`AuthTypeWebauthForCLI`), it replaces the password form with a "Launch Browser Login" interface, monitors the browser's cookie jar via `chrome.cookies.onChanged`, handles 2FA elevation before closing the login tab, and provides a Cancel button while waiting.
  > [!IMPORTANT]
  > **Browser Login Limitation**: When utilizing the browser-based login flow (`WebauthForCLI`), you must log in using an authentication backend that permits certificate generation (such as standard username/password with U2F or TOTP). Federated logins (e.g., OAuth2/OIDC/Okta SSO) do not grant the required authentication levels to issue certificates, resulting in a `401 Unauthorized Not enough auth level for getting certs` error.
- **U2F & WebAuthn (Security Keys) Support**: Fully supports hardware keys (e.g. YubiKeys) by fetching the assertion challenge from `/webauthn/AuthBegin/`, invoking the browser's native security key prompt using `navigator.credentials.get()` (including `extensions.appid` and credential `transports`), and submitting the signed assertion to `/webauthn/AuthFinish/`. When triggered from the toolbar popup, factor-1 MFA state hands off seamlessly to a single reused standalone popup window (`?window=1&mfa=1`) without re-entering your password.
- **Hybrid MFA Switch & Cancel**: If the server permits both security keys (U2F) and authenticator codes (TOTP), the popup provides buttons to toggle between verification screens (aborting any active WebAuthn prompt cleanly), retry security key verification on failure, or cancel MFA to unlock server/username inputs.
- **Local Key Generation**: Uses the browser's native **Web Crypto API** to generate secure Ed25519 key pairs locally (private keys never leave the extension).
- **Expiration Countdown & Badge**:
  - Displays a color-coded indicator badge on the extension icon showing the hours left until expiration (e.g., `15h` (green), `4h` (orange), `0h` (red)), turning to `x` when expired.
  - A background `chrome.alarms` timer updates this countdown once per minute even when the popup is closed.
- **Premium Glassmorphism Dashboard**:
  - Features an obsidian dark mode UI with soft glows, pulsing security key prompt animations, and responsive input transitions.
  - Visual circular progress ring and ticking countdown timer reflecting the actual certificate validity window (`validBefore - validAfter`, falling back to 16 hours if unavailable).
- **Session-Scoped CSRF Bypass Rules**: Dynamically registers `declarativeNetRequest` header rules anchored strictly to the configured HTTPS Keymaster server origin and auth/certgen endpoints (`|/api/v0/login|`, `|/api/v0/TOTPAuth|`, `|/certgen/*`, `|/webauthn/*`) to strip `Origin` and `Referer` headers from extension-initiated fetch requests. Rules are active only while signed in or authenticating and are cleared automatically on Disconnect or certificate expiry.
- **Frictionless Renewal**: A **"Renew Certificate"** action that requests a new certificate in 1 second by reusing the active session cookies stored in the browser.

---

## 🚀 Getting Started

### 1. Load the Extension in Chrome
1.  Open Google Chrome and navigate to `chrome://extensions/`.
2.  Toggle **Developer mode** in the top-right corner.
3.  Click the **Load unpacked** button in the top-left corner.
4.  Select the extension directory:
    `chrome-keymaster-agent`
5.  Pin **Keymaster Agent** to your Chrome toolbar.

### 2. Authenticate
1.  Click the extension icon in your toolbar.
2.  Input your Keymaster **Server URL** (e.g., `https://keymaster.example.com`) and **Username**.
3.  On first-time setup for a new server origin, click **Grant Server Access & Continue** to approve host permission in a standalone window; the extension then detects whether the server uses browser login (Webauth) or password authentication.
4.  Complete login via browser login (**Launch Browser Login**) or **Password**, followed by your hardware **Security Key** or **MFA Security Code (TOTP)** when prompted.
5.  Upon successful login, the popup will transition to the dashboard showing a countdown timer, and your extension icon will display the remaining hours (e.g., `15h`).

### 3. Configure Secure Shell (hterm)
To route authentication requests from the **Secure Shell** extension to this agent:
1.  Open the connection profile settings in **Secure Shell**.
2.  Copy your **Keymaster Agent** extension **ID** from `chrome://extensions/` (a 32-character string like `oalgkcnfjnajfhgimadimbjhmpaeohhln`).
3.  Add the following argument to the **SSH Arguments** (or **SSH Relay Server Options**) field:
    ```bash
    --ssh-agent=<EXTENSION_ID>
    ```
4.  Establish your SSH connection. Secure Shell will automatically request identities and sign authentication challenges using this extension.

---

## 🔒 Security Considerations

- **Least-Privilege Host Permissions**: Uses `optional_host_permissions: ["https://*/*"]` instead of `<all_urls>`. Chrome prompts once for host permission on the specific Keymaster server origin you configure.
- **HTTPS-Only Enforcement**: Server URLs must use `https://` without embedded credentials, query parameters, or fragments. Plain `http://` servers are rejected.
- **Private Key Isolation**: Ed25519 private keys are generated on-device, stored as non-extractable `CryptoKey` objects in IndexedDB (not plaintext JWK in `chrome.storage.local`), and never transmitted over the network or exposed via the agent protocol.
- **Certificate Validation**: Issued certificates are validated against the full OpenSSH `PROTOCOL.certkeys` wire format for `ssh-ed25519-cert-v01@openssh.com` (`SSH2_CERT_TYPE_USER = 1`), 32-byte embedded public key matching the local key pair, non-empty `validPrincipals` (rejecting wildcard certs), `BigInt` `validAfter`/`validBefore` bounds (with bounded 60s clock-skew tolerance on `validAfter` only and strict 0s expiration on `validBefore`), non-empty signature key and signature fields, and no trailing bytes or embedded newlines.
- **Webauth Cookie Scoping**: Matching Keymaster's server implementation, the Webauth listener accepts only host-only, `Path: "/"`, `Secure`, `HttpOnly` `auth_cookie` entries matching the configured server hostname and login tab's `cookieStoreId`. Pending Webauth state is stored in `chrome.storage.session` with a `flowId` and `chrome.alarms` timeout to survive MV3 service worker restarts and prevent stale completions.
- **Full Disconnect Cleanup**: Clicking **Disconnect** clears the certificate metadata, deletes the Ed25519 key pair from IndexedDB, removes all host-only `auth_cookie` entries for the Keymaster host (across cookie stores/paths), clears any pending Webauth/MFA session state, and removes the session-scoped `declarativeNetRequest` rules.
- **Zero External UI Requests**: The popup uses local system fonts and makes no third-party requests (e.g., no external Google Fonts).
- **Agent Signing Trust Boundary**: The extension exposes `SSH_AGENTC_REQUEST_IDENTITIES` and `SSH_AGENTC_SIGN_REQUEST` only (no key export or modification) to the allowlisted `externally_connectable` senders in `manifest.json` (`chrome-untrusted://terminal/*` and the 6 official Chrome Secure Shell / Crosh / Terminal extension IDs). Signing requests from those senders are processed seamlessly without per-request prompts.
