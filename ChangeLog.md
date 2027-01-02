# ChangeLog

## 1.1.0

- **Breaking Change — URL-Only Browser Sign-In (`background.js`, `popup.html`, `popup.css`, `popup.js`, `README.md`)**:
  - Deprecated the `username` input and removed in-popup password, TOTP, and WebAuthn/U2F login flows (`LOGIN`, `SUBMIT_MFA`, `FETCH_CERT`, `PROBE_WEBAUTH`, `ENSURE_NET_RULES`, `CANCEL_MFA`, `PENDING_MFA_KEY`).
  - Changed browser sign-in to open Keymaster's unconditionally registered `/profile` page (works even when `WebauthTokenForCliLifetime == 0`) instead of `/showAuthToken?user=<username>`.
  - Added `extractUsernameFromAuthCookie()` and `findAuthCookieUsername()` to discover the authenticated username from Keymaster's host-only `Secure` + `HttpOnly` `auth_cookie` JWT (`token_type: "keymaster_auth"`, `sub` claim) during sign-in and **Renew**.
  - Updated `parseAndValidateCertificate()` to decode OpenSSH `validPrincipals` entries and verify the issued SSH certificate includes the expected authenticated principal.
  - Narrowed `declarativeNetRequest` header-stripping rules from 4 endpoints to 1 (`|/certgen/*`, rule ID `1`) while clearing legacy rule IDs `[1, 2, 3, 4]` and legacy `pendingMfa` session state on upgrade/disconnect.
  - Updated **Disconnect** (`LOGOUT`) to clear stored `username` alongside certificate metadata and keys (preserving `server` URL for quick re-sign-in).
- **Google Material / Prodaccess-Inspired UI Redesign (`popup.html`, `popup.css`, `popup.js`, `README.md`)**:
  - Replaced the dark glassmorphism/neon styling and circular SVG countdown ring with a clean, compact utility layout modeled after Google Material / Chrome WebUI extensions.
  - Added automatic Light & Dark theme support via `color-scheme: light dark` and `@media (prefers-color-scheme: dark)` using local system sans/monospace fonts (zero external requests).
  - Added a utility header bar with a live status pill (`#header-status-pill`) reflecting auth and certificate lifecycle states.
  - Replaced the dashboard ring with a semantic status banner card (`state-valid`, `state-warning`, `state-danger`), linear progress bar (`#countdown-progress-bar`), structured metadata rows (**Principal**, **Server**, and exact local **Expires** timestamp with full locale tooltip), and horizontal **Renew** / **Disconnect** actions.
  - Replaced inline `renewBtn.style.background` flash styling with theme-safe `.btn-success-flash` class and timer cleanup on state transitions.
- **Toolbar Badge Colors (`background.js`)**:
  - Updated `updateBadge()` background colors to the Google Material palette (`#1E8E3E` green for `>= 8h`, `#E37400` orange for `2h–7h`, `#D93025` red for `< 2h` or expired/unauthenticated).
  - Explicitly set white badge text via guarded `chrome.action.setBadgeTextColor({ color: "#FFFFFF" })`.
- **Version Bump (`manifest.json`)**:
  - Bumped extension version from `1.0.2` to `1.1.0`.
- **Post-Review Fixes (`background.js`, `popup.html`, `popup.js`)**:
  - Moved `#status-msg` directly under `<main>` so errors display on both dashboard and sign-in screens; kept transient **Renew** errors on the dashboard while transitioning expired sessions (`requiresReauth: true`) or expired certificates cleanly to sign-in.
  - Stopped `countdownInterval` in `resetFormToLoginState()`, mutually disabled **Renew** and **Disconnect** during in-flight dashboard actions, and reconciled DNR rules on failed `RENEW`.
  - Opened browser login tabs in a non-incognito normal window (`openLoginTabInNormalWindow`) to match the service worker cookie store.
  - Passed stored `username` as `expectedPrincipal` in `loadActiveCertificate()` and removed the unused `getOriginPattern` import in `background.js`.

## 1.0.2

- **Race Conditions & State Lifecycle (`background.js`, `popup.js`)**:
  - Serialized all `declarativeNetRequest` mutations (`clearNetRules`, `registerNetRules`, `reconcileNetRules`) through an in-process promise queue (`netRulesQueue`).
  - Kept `pendingMfa` alive across the entire MFA flow (TOTP and WebAuthn) with explicit `handoffPending` + `?window=1&mfa=1` gating so `BADGE_ALARM` cannot evict DNR rules mid-YubiKey tap and stale `pendingMfa` cannot hijack Permission Grant / Renew standalone windows.
  - Added `sessionEpoch` guard in `chrome.storage.session` so concurrent `LOGOUT` cancels in-flight `getOrCreateKeyPair()` and `requestCertificate()` commits and waits for pending key generation before deleting IndexedDB keys.
  - Replaced single-slot `queuedWebauthCookie` with a boolean `webauthRetryPending` flag that re-checks Chrome's cookie jar for the active Keymaster server so unrelated sites' `auth_cookie` events cannot overwrite a queued 2FA retry.
  - Enforced 2-minute TTL checks on both `pendingWebauth` and `pendingMfa` outside alarm callbacks (`getActivePendingWebauth`, `getActivePendingMfa`) and cleared DNR rules on failed `LOGIN`.
  - Disabled `switchToU2fBtn` and `mfaCancelBtn` while `SUBMIT_MFA` is in flight; tracked `renewFlashTimeout` to prevent stuck green Renew buttons on rapid clicks.
- **Certificate, Protocol & Security Hardening (`background.js`, `popup.js`)**:
  - Added bounded 60s clock-skew tolerance on `validAfter` only (keeping `validBefore` expiration strictly 0s) to handle Keymaster's non-backdated `ValidAfter`.
  - Rejected OpenSSH wildcard user certificates with empty `validPrincipals`.
  - Added explicit `Accept: text/plain` header on `POST /certgen/` and server-side `otpCode` validation in `SUBMIT_MFA`.
  - Added `sender.id === chrome.runtime.id` validation and error clearing on `WEBAUTH_COMPLETE` in `popup.js`.
- **UX & Navigation Fixes (`popup.html`, `popup.js`, `background.js`, `README.md`)**:
  - Added standalone window deduplication/reuse via `standaloneWindowId` in `chrome.storage.session`.
  - Added **Cancel** buttons on TOTP and U2F screens wired to a new `CANCEL_MFA` message handler.
  - Routed Enter-key form submissions on Permission Gate and Webauth screens to their respective actions (and ignored submit on U2F waiting).
  - Returned `"granted" | "handed_off" | "denied"` from `ensureHostPermission()` to avoid flashing permission errors right before toolbar popup handoff.
  - Called `ENSURE_NET_RULES` before `doWebAuthn()` on retries/switches and kept `pendingMfa` alive across wrong-OTP retries.
- **Additional Edge-Case Fixes (`background.js`, `popup.js`)**:
  - Avoided spurious `reconcileNetRules()` calls in `cookies.onChanged` when no `pendingWebauth` existed (only reconciling when an expired `pendingWebauth` is cleared).
  - Serialized `requestCertificate()` commit checks/writes and `LOGOUT` state/key cleanup through `sessionStateQueue`, and ran `reconcileNetRules()` unconditionally in `START_WEBAUTH` error handling.
  - Sent `CANCEL_MFA` on all client-side MFA error exits (disabled U2F-only MFA, post-WebAuthn `FETCH_CERT` failure, and WebAuthn failure without OTP fallback).
  - Tracked `lastCheckedServer` so pressing Enter during the 500ms server-input debounce refreshes capabilities instead of submitting the previous server's UI mode.
  - Wrapped `openStandaloneAuthWindow()` inside `handleGrantPermission()` with `try/catch`.
  - Relaxed `usernameInput.required` while the first-time Permission Gate is shown so pressing Enter in Server URL matches clicking **Grant Server Access & Continue**.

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
