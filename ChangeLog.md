# ChangeLog

## 1.0.1

- **Permissions (`manifest.json`, `popup.js`, `background.js`)**:
  - Replaced `host_permissions: ["<all_urls>"]` with `optional_host_permissions: ["https://*/*"]` and added runtime `chrome.permissions.request()` checks in user-gesture handlers.
  - Removed unused `notifications` permission.
- **Transport & URL Validation (`popup.js`, `background.js`)**:
  - Enforced `https://` Keymaster server URLs via `normalizeServerUrl()` and constructed all API URLs using `new URL()`.
  - Encoded `username` with `encodeURIComponent()` and rejected invalid path/control characters.
- **Scoped `declarativeNetRequest` Rule (`background.js`)**:
  - Scoped `Origin`/`Referer` header-removal rule `id: 1` strictly to the configured Keymaster server hostname and origin using `requestDomains` and `urlFilter`.
  - Cleared the rule automatically on logout or invalid configuration.
- **Key Storage (`background.js`)**:
  - Migrated Ed25519 key storage from plaintext extractable JWK in `chrome.storage.local` to non-extractable `CryptoKey` objects persisted in IndexedDB (`keymaster-agent-db`).
  - Added automatic purging of legacy `privateKeyJwk` / `publicKeyJwk` entries.
- **Certificate Validation (`background.js`)**:
  - Upgraded `SSHBuffer.readUint64()` to `BigInt` to prevent precision loss.
  - Verified `ssh-ed25519-cert-v01@openssh.com` format, `SSH2_CERT_TYPE_USER` (`1`), embedded public key match against local key pair, and both `validAfter` and `validBefore` bounds.
- **Webauth Reliability & Cookie Scoping (`background.js`, `popup.js`)**:
  - Tightened `auth_cookie` matching to require `secure: true` and exact host or parent-domain match only (removed arbitrary subdomain matching).
  - Moved pending Webauth state from in-memory variable to `chrome.storage.session` and replaced `setTimeout` with `chrome.alarms`.
  - Added `WEBAUTH_COMPLETE` / `WEBAUTH_ERROR` runtime broadcast messages to update the popup cleanly across service worker restarts.
- **Logout Cleanup (`background.js`)**:
  - Updated `LOGOUT` to remove certificate metadata, delete the stored Ed25519 key pair from IndexedDB, remove `auth_cookie`, clear pending Webauth state, and clear the scoped `declarativeNetRequest` rule.
- **Privacy & Hygiene (`popup.html`, `background.js`, `popup.js`, `README.md`)**:
  - Removed external Google Fonts stylesheet request from `popup.html`.
  - Removed verbose logging of auth responses, cookie domains, and WebAuthn challenges; gated optional diagnostics behind `DEBUG = false`.
  - Added defensive `port.sender` and `sender.id` validation in message/connection listeners.
  - Updated `README.md` to document current security posture and `externally_connectable` trust boundary.

- **Follow-Up Hardening (`background.js`, `popup.js`, `README.md`)**:
  - Generated Ed25519 key pair directly with `extractable: false` (eliminating temporary JWK export in JS heap memory).
  - Tightened `isAllowedExternalSender()` origin check to exact match (`sender.origin === "chrome-untrusted://terminal"`).
  - Scoped `declarativeNetRequest` rules (`id: 1..4`) to specific Keymaster endpoints (`/api/v0/login`, `/api/v0/TOTPAuth`, `/certgen/*`, `/webauthn/*`).
  - Required `httpOnly: true` alongside `secure: true` on `auth_cookie` during Webauth.
  - Added WebAuthn `rpId` domain/parent-domain check against the Keymaster hostname in `doWebAuthn()`.
  - Removed automatic WebAuthn→TOTP fallback on error; keeps the manual **Use Authenticator Code** button visible instead.

- **Branding & Assets (`manifest.json`, `popup.html`, `background.js`, `popup.js`, `popup.css`, `README.md`, `img/`)**:
  - Renamed extension display name, popup title/header, comments, and docs from `Keymaster SSH Agent` to `Keymaster Agent`.
  - Renamed IndexedDB database (`DB_NAME`) from `keymaster-agent-db` to `chrome-keymaster-agent-db` (existing local key pairs will be regenerated on next login).
  - Updated default SSH public key and certificate comment strings from `keymaster-agent` to `chrome-keymaster-agent`.
  - Converted `img/icon16.png`, `img/icon48.png`, and `img/icon128.png` from JPEG-encoded files to true PNG format for Chrome Web Store compatibility.
  - Converted `img/icon512.png` from JPEG-encoded `1024×1024` to true PNG `512×512` (metadata stripped).

- **Bug Fixes & Cleanup (`background.js`, `popup.js`)**:
  - Fixed Webauth closing the login tab after password entry before 2FA/YubiKey completed: `requestCertificate()` now runs before clearing pending state or closing the tab, `401`/`403` responses are ignored while 2FA is in progress, and an in-flight guard prevents concurrent cookie-change races.
  - Added `chrome.tabs.onRemoved` listener to clear pending Webauth state and notify the popup if the user closes the login tab manually.
  - Added trailing `|` end anchors to `declarativeNetRequest` `urlFilter` rules for `/api/v0/login|` and `/api/v0/TOTPAuth|`.
  - Truncated failed HTTP error bodies to 200 characters before surfacing to the popup UI.
  - Removed unused `CONFIGURE_SERVER` message handler in `background.js` and dead `GET_STATUS` call on countdown expiry in `popup.js`.
  - Cleared `passwordInput.value` on successful password-only login transition.
  - Opened permission requests and direct WebAuthn/YubiKey flows in a standalone popup window (`popup.html?window=1`) so the toolbar popup does not auto-close on focus loss.

- **Race Conditions, Security Hardening & UX Fixes (`shared.js`, `manifest.json`, `background.js`, `popup.js`, `popup.html`, `popup.css`, `README.md`)**:
  - Extracted shared helpers (`DEBUG`, `debugLog`, `normalizeServerUrl`, `buildEndpointUrl`, `validateUsername`, `getOriginPattern`, `fetchWithTimeout`) into ES module `shared.js` and enabled `"type": "module"` for the MV3 service worker and popup script.
  - Coalesced concurrent `cookies.onChanged` events synchronously (preventing dropped 2FA cookie updates) and added per-flow `flowId` checks so cancelled, timed-out, or logged-out Webauth flows cannot persist certificates or close tabs.
  - Tightened `auth_cookie` matching and `LOGOUT` removal to strictly host-only, `Path: "/"`, `Secure`, `HttpOnly` cookies matching Keymaster's server implementation (plus `cookieStoreId` matching during Webauth and `partitionKey`-aware cleanup on Disconnect).
  - Serialized `getOrCreateKeyPair()` to prevent concurrent IndexedDB key overwrites and added `onblocked`/`onabort`/`onerror` handlers on IndexedDB operations.
  - Completed OpenSSH `PROTOCOL.certkeys` validation (`critical_options`, `extensions`, `reserved`, non-empty `signature_key`/`signature`, 32-byte Ed25519 key length, newline rejection, `!buf.hasMore()`).
  - Hardened external SSH agent handling with message size bounds (256 KiB), trailing-byte checks, and disconnect-safe `port.postMessage()`.
  - Anchored `declarativeNetRequest` `urlFilter` rules with leading `|` and made rule lifecycle session-scoped (restored only on `onInstalled`/`onStartup` when a valid cert or pending auth exists; cleared on Disconnect/expiry; alarm cadence preserved across wake-ups).
  - Fixed `PROBE_WEBAUTH` to accept `405 Method Not Allowed` (matching Keymaster's `ShowAuthTokenHandler` on `HEAD`) and reject `404`/`5xx`.
  - Added first-time **Grant Server Access & Continue** permission gate before capability probing, **Cancel** button during pending Webauth, **Retry Security Key** button on WebAuthn failure, `AbortController` cancellation, and `extensions.appid` / `transports` preservation.
  - Stored short-lived `pendingMfa` metadata (no password) in `chrome.storage.session` so direct U2F/WebAuthn handoff to `popup.html?window=1` resumes without re-entering credentials.
  - Added request sequencing for capability probes, locked identity inputs during active MFA/U2F/Webauth, preserved `metaUsername` during Renew permission re-grants, fixed `resetFormToLoginState()` swallowing error banners, re-probed server capabilities on Disconnect/Renew failure, cleared passwords on disabled-U2F MFA errors, and updated the countdown ring to use actual `validBefore - validAfter`.
  - Replaced `eyeIcon.innerHTML` toggling with static SVG elements and fixed `.status-msg` initial visibility CSS.

## 1.0.0

- Initial release with Keymaster SSH Agent, password/TOTP/U2F/WebAuthn login, and Webauth for CLI flow.
