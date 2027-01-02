# Keymaster Agent — Google Chrome™ Extension

Do you use [Keymaster](https://github.com/Cloud-Foundations/keymaster) for short-lived ssh certificates?
Do you want to use [Chrome](https://www.google.com/chrome/) with [hterm](https://chromewebstore.google.com/detail/secure-shell/iodihamcpbpeioajjeobimgagajmlibd) and short-lived ssh certificates?

This is a Chrome extension that operates as a standalone **SSH Agent**. It integrates with a **Keymaster** server via browser-based sign-in to fetch short-lived SSH user certificates, tracks certificate expiration, and serves the standard SSH Agent wire protocol to Chrome's official Secure Shell extension.

---

## ✨ Features

- **Expose Standalone SSH Agent**: Implements the SSH Agent protocol natively in JavaScript and exposes it to Chrome Secure Shell via `externally_connectable` port connections.
- **URL-Only Browser Sign-In**: Ask only for your Keymaster **Server URL** (`https://...`). After host permission is granted, **Sign in with Browser** opens your Keymaster server's `/profile` page in a browser tab so you can complete login and MFA (TOTP, security keys/WebAuthn, etc.) directly with Keymaster.
  > [!IMPORTANT]
  > **Browser Login Requirement**: Authenticate using a Keymaster backend that permits certificate generation (e.g., standard username/password with U2F or TOTP). Federated logins that lack certificate-issuance auth level return `401 Unauthorized Not enough auth level for getting certs`.
- **Automatic Principal Discovery**: Detects the host-only `auth_cookie` JWT via `chrome.cookies.onChanged`, extracts the authenticated username from the `sub` claim (`token_type: "keymaster_auth"`), waits through factor-1 `401`/`403` responses until 2FA elevation completes, closes the login tab on success, and verifies the issued SSH certificate includes that principal.
- **Local Key Generation**: Uses the browser's native **Web Crypto API** to generate secure Ed25519 key pairs locally (private keys never leave the extension).
- **Expiration Countdown & Badge**:
  - Displays a color-coded Material indicator badge on the extension icon with white text showing the hours left until expiration (e.g., `15h` green `#1E8E3E`, `4h` orange `#E37400`, `0h` red `#D93025`), turning to `x` when expired.
  - A background `chrome.alarms` timer updates this countdown once per minute even when the popup is closed.
- **Google Material / Prodaccess-Inspired UI**:
  - Automatically adapts between Light and Dark Chrome Material themes using `prefers-color-scheme` with local system fonts and zero external requests.
  - Utility header bar with live status pill (`Active`, `Expiring soon`, `Expired`, `Waiting for login`, `Signed out`).
  - Compact semantic status banner card with linear progress bar reflecting the actual certificate validity window (`validBefore - validAfter`, falling back to 16 hours if unavailable), structured metadata rows (**Principal**, **Server**, and exact local **Expires** timestamp), and side-by-side **Renew** / **Disconnect** actions.
- **Session-Scoped CSRF Bypass Rule**: Dynamically registers a single `declarativeNetRequest` rule anchored strictly to the configured HTTPS Keymaster server origin and `|/certgen/*` to strip `Origin` and `Referer` headers from extension-initiated certificate requests. The rule is active only while signed in or authenticating and is cleared automatically on Disconnect or certificate expiry.
- **Frictionless Renewal**: Clicking **Renew** discovers the active principal from Chrome's `auth_cookie` JWT and requests a fresh certificate immediately without reopening the login tab.

---

## 🚀 Getting Started

### 1. Load the Extension in Chrome
1. Open Google Chrome and navigate to `chrome://extensions/`.
2. Toggle **Developer mode** in the top-right corner.
3. Click the **Load unpacked** button in the top-left corner.
4. Select the extension directory:
   `chrome-keymaster-agent`
5. Pin **Keymaster Agent** to your Chrome toolbar.

### 2. Sign In
1. Click the extension icon in your toolbar.
2. Enter your Keymaster **Server URL** (e.g., `https://keymaster.example.com`).
3. On first-time setup for a new server origin, click **Grant Server Access & Continue** to approve host permission in a standalone window.
4. Click **Sign in with Browser** and complete login and MFA in the opened Keymaster tab.
5. Once authenticated, the login tab closes automatically, the dashboard displays your **Principal**, **Server**, and **Expires** timestamp, and the extension icon badge shows the remaining hours (e.g., `15h`).

### 3. Configure Secure Shell (hterm)
To route authentication requests from the **Secure Shell** extension to this agent:
1. Open the connection profile settings in **Secure Shell**.
2. Copy your **Keymaster Agent** extension **ID** from `chrome://extensions/` (a 32-character string like `oalgkcnfjnajfhgimadimbjhmpaeohhln`).
3. Add the following argument to the **SSH Arguments** (or **SSH Relay Server Options**) field:
   ```bash
   --ssh-agent=<EXTENSION_ID>
   ```
4. Establish your SSH connection. Secure Shell will automatically request identities and sign authentication challenges using this extension.

---

## 🔒 Security Considerations

- **Least-Privilege Host Permissions**: Uses `optional_host_permissions: ["https://*/*"]` instead of `<all_urls>`. Chrome prompts once for host permission on the specific Keymaster server origin you configure.
- **No Credential Handling in Extension**: The extension never collects or handles user passwords, TOTP codes, or WebAuthn assertions; all authentication and MFA occur directly on your Keymaster server's origin in a browser tab.
- **HTTPS-Only Enforcement**: Server URLs must use `https://` without embedded credentials, query parameters, or fragments. Plain `http://` servers are rejected.
- **Private Key Isolation**: Ed25519 private keys are generated on-device, stored as non-extractable `CryptoKey` objects in IndexedDB (not plaintext JWK in `chrome.storage.local`), and never transmitted over the network or exposed via the agent protocol.
- **Certificate Validation**: Issued certificates are validated against the full OpenSSH `PROTOCOL.certkeys` wire format for `ssh-ed25519-cert-v01@openssh.com` (`SSH2_CERT_TYPE_USER = 1`), 32-byte embedded public key matching the local key pair, non-empty `validPrincipals` containing the authenticated `auth_cookie` `sub` principal (rejecting wildcard certs and principal mismatches), `BigInt` `validAfter`/`validBefore` bounds (with bounded 60s clock-skew tolerance on `validAfter` only and strict 0s expiration on `validBefore`), non-empty signature key and signature fields, and no trailing bytes or embedded newlines.
- **Webauth Cookie Scoping**: Matching Keymaster's server implementation, the session listener accepts only host-only, `Path: "/"`, `Secure`, `HttpOnly` `auth_cookie` JWT entries (`token_type: "keymaster_auth"`) matching the configured server hostname and login tab's `cookieStoreId`. Pending login state is stored in `chrome.storage.session` with a `flowId` and `chrome.alarms` timeout to survive MV3 service worker restarts and prevent stale completions. The extension reads `sub` solely as a routing hint for `/certgen/<sub>`; Keymaster cryptographically verifies `auth_cookie` and enforces `authData.Username == targetUser`.
- **Single-Endpoint DNR Scoping**: `declarativeNetRequest` header stripping (`Origin`/`Referer` removal) applies strictly to `|/certgen/*` for the active Keymaster origin.
- **Full Disconnect Cleanup**: Clicking **Disconnect** clears the principal, certificate metadata, deletes the Ed25519 key pair from IndexedDB, removes all host-only `auth_cookie` entries for the Keymaster host (across cookie stores/paths), clears any pending session state, and removes the `declarativeNetRequest` rule.
- **Zero External UI Requests**: The popup uses local system fonts and makes no third-party requests (e.g., no external Google Fonts).
- **Agent Signing Trust Boundary**: The extension exposes `SSH_AGENTC_REQUEST_IDENTITIES` and `SSH_AGENTC_SIGN_REQUEST` only (no key export or modification) to the allowlisted `externally_connectable` senders in `manifest.json` (`chrome-untrusted://terminal/*` and the 6 official Chrome Secure Shell / Crosh / Terminal extension IDs). Signing requests from those senders are processed seamlessly without per-request prompts.
