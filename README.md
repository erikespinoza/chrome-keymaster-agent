# Keymaster SSH Agent — Google Chrome™ Extension

Do you use [Keymaster](https://github.com/Cloud-Foundations/keymaster) for short-lived ssh certificates?
Do you want to use [Chrome](https://www.google.com/chrome/) with [hterm](https://chromewebstore.google.com/detail/secure-shell/iodihamcpbpeioajjeobimgagajmlibd) and short-lived ssh certificates?

This is a Chrome extension that operates as a standalone **SSH Agent**. It integrates with a **Keymaster** server to fetch short-lived SSH user certificates, handles multi-factor authentication (TOTP & U2F / Security Keys), tracks certificate expiration, and serves the standard SSH Agent wire protocol to Chrome's official Secure Shell extension.

---

## ✨ Features

- **Expose Standalone SSH Agent**: Implements the SSH Agent protocol natively in Javascript and exposes it to Chrome Secure Shell via `externally_connectable` port connections.
- **Keymaster Integration**: Supports standard credentials login and conditionally prompts for TOTP (multi-factor authentication) code when requested by the server.
- **Webauth for CLI Integration**: Automatically probes the Keymaster server's capabilities on URL input. If the server supports browser-based authentication (`AuthTypeWebauthForCLI`), it replaces the password form with a "Launch Browser Login" interface, monitors the browser's cookie jar via `chrome.cookies.onChanged`, and fetches certificates seamlessly as soon as the browser session is authenticated.
  > [!IMPORTANT]
  > **Browser Login Limitation**: When utilizing the browser-based login flow (`WebauthForCLI`), you must log in using an authentication backend that permits certificate generation (such as standard username/password with U2F or TOTP). Federated logins (e.g., OAuth2/OIDC/Okta SSO) do not grant the required authentication levels to issue certificates, resulting in a `401 Unauthorized Not enough auth level for getting certs` error.
- **U2F & WebAuthn (Security Keys) Support**: Fully supports hardware keys (e.g. YubiKeys) by fetching the assertion challenge from `/webauthn/AuthBegin/`, invoking the browser's native security key prompt using `navigator.credentials.get()`, and submitting the signed assertion to `/webauthn/AuthFinish/`.
- **Hybrid MFA Switch**: If the server permits both security keys (U2F) and authenticator codes (TOTP), the popup provides buttons to toggle between the verification screens seamlessly.
- **Local Key Generation**: Uses the browser's native **Web Crypto API** to generate secure Ed25519 key pairs locally (private keys never leave the extension).
- **Expiration Countdown & Badge**:
  - Displays a color-coded indicator badge on the extension icon showing the hours left until expiration (e.g., `15h` (green), `4h` (orange), `0h` (red)), turning to `x` when expired.
  - A background `chrome.alarms` timer updates this countdown once per minute even when the popup is closed.
- **Premium Glassmorphism Dashboard**:
  - Features an obsidian dark mode UI with soft glows, pulsing security key prompt animations, and responsive input transitions.
  - Visual circular progress ring and ticking countdown timer indicating remaining certificate validity (based on a default 16-hour duration).
- **Scoped CSRF Bypass Rules**: Dynamically registers `declarativeNetRequest` header rules scoped strictly to the configured HTTPS Keymaster server origin and auth/certgen endpoints (`/api/v0/login`, `/api/v0/TOTPAuth`, `/certgen/*`, `/webauthn/*`) to strip `Origin` and `Referer` headers from extension-initiated fetch requests. Removed automatically on disconnect.
- **Frictionless Renewal**: A **"Renew Certificate"** action that requests a new certificate in 1 second by reusing the active session cookies stored in the browser.

---

## 🚀 Getting Started

### 1. Load the Extension in Chrome
1.  Open Google Chrome and navigate to `chrome://extensions/`.
2.  Toggle **Developer mode** in the top-right corner.
3.  Click the **Load unpacked** button in the top-left corner.
4.  Select the extension directory:
    `chrome-keymaster-agent`
5.  Pin the **Keymaster SSH Agent** to your Chrome toolbar.

### 2. Authenticate
1.  Click the extension icon in your toolbar.
2.  Input your Keymaster **Server URL** (e.g., `https://keymaster.example.com`) and **Username**.
3.  Input your **Password** and click **Connect & Authenticate**.
4.  If prompted, tap your hardware **Security Key** or click the option to use your **MFA Security Code (TOTP)** from your authenticator app.
5.  Upon successful login, the popup will transition to the dashboard showing a countdown timer, and your extension icon will display the remaining hours (e.g., `15h`).

### 3. Configure Secure Shell (hterm)
To route authentication requests from the **Secure Shell** extension to this agent:
1.  Open the connection profile settings in **Secure Shell**.
2.  Copy your Keymaster SSH Agent's extension **ID** from `chrome://extensions/` (a 32-character string like `oalgkcnfjnajfhgimadimbjhmpaeohhln`).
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
- **Certificate Validation**: Issued certificates are checked for OpenSSH Ed25519 user certificate type (`SSH2_CERT_TYPE_USER = 1`), matching embedded public key, and both `validAfter` and `validBefore` bounds using `BigInt` timestamps.
- **Webauth Cookie Scoping**: The Webauth listener requires `Secure` and `HttpOnly` cookies matching the configured server host or its parent domain (arbitrary subdomains are ignored). Pending Webauth state is stored in `chrome.storage.session` with a `chrome.alarms` timeout to survive MV3 service worker restarts.
- **Full Disconnect Cleanup**: Clicking **Disconnect** clears the certificate metadata, deletes the Ed25519 key pair from IndexedDB, removes the Keymaster `auth_cookie`, and clears the scoped `declarativeNetRequest` rule.
- **Zero External UI Requests**: The popup uses local system fonts and makes no third-party requests (e.g., no external Google Fonts).
- **Agent Signing Trust Boundary**: The extension exposes `SSH_AGENTC_REQUEST_IDENTITIES` and `SSH_AGENTC_SIGN_REQUEST` only (no key export or modification) to the allowlisted `externally_connectable` senders in `manifest.json` (`chrome-untrusted://terminal/*` and the 6 official Chrome Secure Shell / Crosh / Terminal extension IDs). Signing requests from those senders are processed seamlessly without per-request prompts.
