// Keymaster Agent - Background Service Worker

const DEBUG = false;

function debugLog(...args) {
  if (DEBUG) {
    console.log(...args);
  }
}

const SSH2_CERT_TYPE_USER = 1;
const ED25519_CERT_TYPE = "ssh-ed25519-cert-v01@openssh.com";

const ALLOWED_EXTERNAL_IDS = new Set([
  "pnhechapfaindjhompbnflcldabbghjo",
  "okddffdblfhhnmhodogpojmfkjmhinfp",
  "iodihamcpbpeioajjeobimgagajmlibd",
  "algkcnfjnajfhgimadimbjhmpaeohhln",
  "ooiklbnjmhbcgemelgfhaeaocllobloj",
  "hmgggebkhjjkiimkjlknpdgapncghehh"
]);

const DB_NAME = "chrome-keymaster-agent-db";
const DB_VERSION = 1;
const KEY_STORE_NAME = "keys";
const KEY_RECORD_ID = "ed25519";

const PENDING_WEBAUTH_KEY = "pendingWebauth";
const WEBAUTH_TIMEOUT_ALARM = "webauth-timeout";
const BADGE_ALARM = "update-badge";

// --- URL & Input Validation Helpers ---

function normalizeServerUrl(rawServer) {
  if (typeof rawServer !== "string" || !rawServer.trim()) {
    throw new Error("Server URL is required.");
  }
  let parsed;
  try {
    parsed = new URL(rawServer.trim());
  } catch {
    throw new Error("Invalid server URL.");
  }
  if (parsed.protocol !== "https:") {
    throw new Error("Only HTTPS Keymaster server URLs are allowed.");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Server URL must not contain embedded credentials.");
  }
  if (parsed.search || parsed.hash) {
    throw new Error("Server URL must not contain query parameters or fragments.");
  }
  const normalizedPath = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${normalizedPath}`;
}

function buildEndpointUrl(server, pathSuffix, queryParams = null) {
  const normalized = normalizeServerUrl(server);
  const base = `${normalized}/`;
  const cleanSuffix = pathSuffix.replace(/^\/+/, "");
  const url = new URL(cleanSuffix, base);
  if (queryParams) {
    for (const [key, value] of Object.entries(queryParams)) {
      url.searchParams.set(key, value);
    }
  }
  return url.toString();
}

function validateUsername(rawUsername) {
  if (typeof rawUsername !== "string") {
    throw new Error("Username is required.");
  }
  const trimmed = rawUsername.trim();
  if (!trimmed) {
    throw new Error("Username is required.");
  }
  if (/[/\\?#\x00-\x1f\x7f]/.test(trimmed)) {
    throw new Error("Username contains invalid characters.");
  }
  return trimmed;
}

function parseBigIntTimestamp(val) {
  if (val === null || val === undefined || val === "") {
    return null;
  }
  try {
    return BigInt(val);
  } catch {
    return null;
  }
}

function bytesEqual(a, b) {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

// --- SSH Agent Wire Protocol Helper Classes & Functions ---

class SSHBuffer {
  constructor(uint8array) {
    this.array = uint8array;
    this.buffer = new DataView(uint8array.buffer, uint8array.byteOffset, uint8array.byteLength);
    this.offset = 0;
  }

  readUint8() {
    if (this.offset + 1 > this.array.byteLength) {
      throw new Error("SSHBuffer: uint8 out of bounds");
    }
    const val = this.buffer.getUint8(this.offset);
    this.offset += 1;
    return val;
  }

  readUint32() {
    if (this.offset + 4 > this.array.byteLength) {
      throw new Error("SSHBuffer: uint32 out of bounds");
    }
    const val = this.buffer.getUint32(this.offset, false);
    this.offset += 4;
    return val;
  }

  readUint64() {
    if (this.offset + 8 > this.array.byteLength) {
      throw new Error("SSHBuffer: uint64 out of bounds");
    }
    const high = this.buffer.getUint32(this.offset, false);
    const low = this.buffer.getUint32(this.offset + 4, false);
    this.offset += 8;
    return (BigInt(high) << 32n) | BigInt(low);
  }

  readString() {
    const len = this.readUint32();
    if (this.offset + len > this.array.byteLength) {
      throw new Error("SSHBuffer: String length out of bounds: " + len);
    }
    const val = new Uint8Array(this.array.buffer, this.array.byteOffset + this.offset, len);
    this.offset += len;
    return val;
  }

  hasMore() {
    return this.offset < this.array.byteLength;
  }
}

class SSHWriter {
  constructor() {
    this.chunks = [];
    this.size = 0;
  }

  writeUint8(val) {
    const buf = new Uint8Array(1);
    buf[0] = val;
    this.chunks.push(buf);
    this.size += 1;
  }

  writeUint32(val) {
    const buf = new Uint8Array(4);
    const view = new DataView(buf.buffer);
    view.setUint32(0, val, false);
    this.chunks.push(buf);
    this.size += 4;
  }

  writeString(bytes) {
    this.writeUint32(bytes.length);
    this.chunks.push(bytes);
    this.size += bytes.length;
  }

  toUint8Array() {
    const res = new Uint8Array(this.size);
    let offset = 0;
    for (const chunk of this.chunks) {
      res.set(chunk, offset);
      offset += chunk.length;
    }
    return res;
  }
}

function base64ToBytes(base64) {
  const binaryString = atob(base64);
  const len = binaryString.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = binaryString.charCodeAt(i);
  }
  return bytes;
}

// --- IndexedDB Key Storage (Non-Extractable Private Keys) ---

function openKeyDatabase() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(KEY_STORE_NAME)) {
        db.createObjectStore(KEY_STORE_NAME, { keyPath: "id" });
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function getStoredKeyPair() {
  const db = await openKeyDatabase();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(KEY_STORE_NAME, "readonly");
      const store = tx.objectStore(KEY_STORE_NAME);
      const req = store.get(KEY_RECORD_ID);
      req.onsuccess = () => {
        const record = req.result;
        if (record && record.privateKey && record.publicKey) {
          resolve({ privateKey: record.privateKey, publicKey: record.publicKey });
        } else {
          resolve(null);
        }
      };
      req.onerror = () => reject(req.error);
    });
  } finally {
    db.close();
  }
}

async function saveKeyPair(keyPair) {
  const db = await openKeyDatabase();
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction(KEY_STORE_NAME, "readwrite");
      const store = tx.objectStore(KEY_STORE_NAME);
      store.put({
        id: KEY_RECORD_ID,
        privateKey: keyPair.privateKey,
        publicKey: keyPair.publicKey
      });
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

async function deleteStoredKeyPair() {
  const db = await openKeyDatabase();
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction(KEY_STORE_NAME, "readwrite");
      const store = tx.objectStore(KEY_STORE_NAME);
      store.delete(KEY_RECORD_ID);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

async function purgeLegacyJwkKeys() {
  const legacy = await chrome.storage.local.get(["privateKeyJwk", "publicKeyJwk"]);
  if (legacy.privateKeyJwk || legacy.publicKeyJwk) {
    debugLog("Purging legacy extractable JWK keys from chrome.storage.local");
    await chrome.storage.local.remove([
      "privateKeyJwk",
      "publicKeyJwk",
      "certText",
      "validAfter",
      "validBefore",
      "authenticated",
      "lastUpdated"
    ]);
    await updateBadge();
  }
}

async function getOrCreateKeyPair() {
  await purgeLegacyJwkKeys();

  const stored = await getStoredKeyPair();
  if (stored) {
    return stored;
  }

  debugLog("Generating new non-extractable Ed25519 key pair...");
  // Asymmetric generateKey with extractable: false keeps privateKey non-extractable
  // from creation while publicKey remains exportable per the W3C Web Crypto spec.
  const keyPair = await crypto.subtle.generateKey(
    { name: "Ed25519" },
    false,
    ["sign", "verify"]
  );

  // Clear any old certificate matching the old/non-existent keys
  await chrome.storage.local.remove(["certText", "validAfter", "validBefore", "authenticated", "lastUpdated"]);
  await saveKeyPair(keyPair);
  await updateBadge();

  return keyPair;
}

async function getSshPublicKeyString(publicKey, comment = "chrome-keymaster-agent") {
  const rawKey = await crypto.subtle.exportKey("raw", publicKey);
  const keyBytes = new Uint8Array(rawKey);
  const typeBytes = new TextEncoder().encode("ssh-ed25519");

  const writer = new SSHWriter();
  writer.writeString(typeBytes);
  writer.writeString(keyBytes);

  const blob = writer.toUint8Array();
  const base64Blob = btoa(String.fromCharCode(...blob));
  return `ssh-ed25519 ${base64Blob} ${comment}`;
}

async function parseAndValidateCertificate(certText, expectedPublicKey = null) {
  const parts = certText.trim().split(/\s+/);
  if (parts.length < 2) {
    throw new Error("Invalid certificate format returned by server.");
  }
  if (parts[0] !== ED25519_CERT_TYPE) {
    throw new Error(`Unsupported certificate type: ${parts[0]}`);
  }

  const certBytes = base64ToBytes(parts[1]);
  const comment = parts[2] || "chrome-keymaster-agent";
  const buf = new SSHBuffer(certBytes);

  const wireType = new TextDecoder().decode(buf.readString());
  if (wireType !== ED25519_CERT_TYPE) {
    throw new Error(`Certificate wire type mismatch: ${wireType}`);
  }

  buf.readString(); // nonce
  const certPublicKeyBytes = buf.readString(); // Ed25519 public key

  if (expectedPublicKey) {
    const expectedRaw = new Uint8Array(await crypto.subtle.exportKey("raw", expectedPublicKey));
    if (!bytesEqual(certPublicKeyBytes, expectedRaw)) {
      throw new Error("Returned certificate public key does not match the local key pair.");
    }
  }

  buf.readUint64(); // serial number
  const certType = buf.readUint32();
  if (certType !== SSH2_CERT_TYPE_USER) {
    throw new Error(`Invalid certificate type value: ${certType} (expected user certificate).`);
  }

  buf.readString(); // key ID
  buf.readString(); // valid principals
  const validAfter = buf.readUint64();
  const validBefore = buf.readUint64();

  if (validBefore <= validAfter) {
    throw new Error("Certificate validity period is invalid.");
  }

  return { certBytes, comment, validAfter, validBefore };
}

function getCertificateTimeLeftMs(validAfterBigInt, validBeforeBigInt) {
  if (validBeforeBigInt === null) {
    return 0;
  }
  const nowSec = BigInt(Math.floor(Date.now() / 1000));
  if (validAfterBigInt !== null && nowSec < validAfterBigInt) {
    return 0;
  }
  if (nowSec >= validBeforeBigInt) {
    return 0;
  }
  const diffSec = validBeforeBigInt - nowSec;
  const maxSafeSec = BigInt(Number.MAX_SAFE_INTEGER) / 1000n;
  if (diffSec > maxSafeSec) {
    return Number.MAX_SAFE_INTEGER;
  }
  return Number(diffSec * 1000n);
}

// --- SSH Agent Response Builders ---

function buildIdentitiesAnswer(certBytes, commentStr) {
  const writer = new SSHWriter();
  writer.writeUint8(12); // SSH_AGENT_IDENTITIES_ANSWER
  writer.writeUint32(1); // 1 key
  writer.writeString(certBytes);
  writer.writeString(new TextEncoder().encode(commentStr));
  return writer.toUint8Array();
}

function buildEmptyIdentitiesAnswer() {
  const writer = new SSHWriter();
  writer.writeUint8(12); // SSH_AGENT_IDENTITIES_ANSWER
  writer.writeUint32(0); // 0 keys
  return writer.toUint8Array();
}

function buildFailureAnswer() {
  const writer = new SSHWriter();
  writer.writeUint8(5); // SSH_AGENT_FAILURE
  return writer.toUint8Array();
}

function buildSignatureAnswer(signatureBytes) {
  const writer = new SSHWriter();
  writer.writeUint8(14); // SSH_AGENT_SIGN_RESPONSE
  writer.writeString(signatureBytes);
  return writer.toUint8Array();
}

// --- Badge Countdown Updating ---

async function updateBadge() {
  const data = await chrome.storage.local.get(["certText", "validAfter", "validBefore"]);
  const validAfter = parseBigIntTimestamp(data.validAfter);
  const validBefore = parseBigIntTimestamp(data.validBefore);

  if (!data.certText || validBefore === null) {
    chrome.action.setBadgeText({ text: "x" });
    chrome.action.setBadgeBackgroundColor({ color: "#D32F2F" });
    return;
  }

  const timeLeftMs = getCertificateTimeLeftMs(validAfter, validBefore);
  if (timeLeftMs <= 0) {
    chrome.action.setBadgeText({ text: "x" });
    chrome.action.setBadgeBackgroundColor({ color: "#D32F2F" });
  } else {
    const hours = Math.floor(timeLeftMs / (3600 * 1000));
    chrome.action.setBadgeText({ text: hours + "h" });
    if (hours >= 8) {
      chrome.action.setBadgeBackgroundColor({ color: "#10B981" });
    } else if (hours >= 2) {
      chrome.action.setBadgeBackgroundColor({ color: "#F59E0B" });
    } else {
      chrome.action.setBadgeBackgroundColor({ color: "#EF4444" });
    }
  }
}

// --- SSH Agent External Connection Handler ---

async function loadActiveCertificate() {
  const certData = await chrome.storage.local.get(["certText", "validAfter", "validBefore"]);
  if (!certData.certText) {
    return null;
  }

  const validAfter = parseBigIntTimestamp(certData.validAfter);
  const validBefore = parseBigIntTimestamp(certData.validBefore);
  if (validBefore === null || getCertificateTimeLeftMs(validAfter, validBefore) <= 0) {
    return null;
  }

  try {
    const keyPair = await getStoredKeyPair();
    if (!keyPair) {
      return null;
    }
    const parsed = await parseAndValidateCertificate(certData.certText, keyPair.publicKey);
    if (getCertificateTimeLeftMs(parsed.validAfter, parsed.validBefore) <= 0) {
      return null;
    }
    return { ...parsed, keyPair };
  } catch (err) {
    console.error("Stored certificate failed validation:", err.message);
    return null;
  }
}

async function handleAgentRequest(data) {
  const reader = new SSHBuffer(data);
  const type = reader.readUint8();

  if (type === 11) { // SSH_AGENTC_REQUEST_IDENTITIES
    debugLog("SSH Agent: Received identities request");
    const active = await loadActiveCertificate();
    if (!active) {
      return buildEmptyIdentitiesAnswer();
    }
    return buildIdentitiesAnswer(active.certBytes, active.comment);
  }

  if (type === 13) { // SSH_AGENTC_SIGN_REQUEST
    debugLog("SSH Agent: Received sign request");
    const keyBlob = reader.readString();
    const dataToSign = reader.readString();
    reader.readUint32(); // flags (unused for Ed25519)

    const active = await loadActiveCertificate();
    if (!active) {
      return buildFailureAnswer();
    }

    if (!bytesEqual(keyBlob, active.certBytes)) {
      console.warn("Signature request key blob does not match loaded certificate");
      return buildFailureAnswer();
    }

    const signatureBuffer = await crypto.subtle.sign(
      { name: "Ed25519" },
      active.keyPair.privateKey,
      dataToSign
    );

    const signatureBytes = new Uint8Array(signatureBuffer);
    const formatBytes = new TextEncoder().encode("ssh-ed25519");
    const writer = new SSHWriter();
    writer.writeString(formatBytes);
    writer.writeString(signatureBytes);
    return buildSignatureAnswer(writer.toUint8Array());
  }

  console.warn("Unsupported SSH agent command:", type);
  return buildFailureAnswer();
}

function isAllowedExternalSender(sender) {
  if (!sender) {
    return false;
  }
  if (sender.id && ALLOWED_EXTERNAL_IDS.has(sender.id)) {
    return true;
  }
  if (sender.origin === "chrome-untrusted://terminal") {
    return true;
  }
  if (sender.url && sender.url.startsWith("chrome-untrusted://terminal/")) {
    return true;
  }
  return false;
}

chrome.runtime.onConnectExternal.addListener((port) => {
  if (!isAllowedExternalSender(port.sender)) {
    console.warn("Rejected unauthorized external SSH agent connection");
    port.disconnect();
    return;
  }
  debugLog("External Secure Shell client connected:", port.sender?.id || port.sender?.origin);

  port.onMessage.addListener(async (msg) => {
    try {
      if (!msg || !msg.data || msg.type !== "auth-agent@openssh.com") {
        console.warn("Received invalid agent message structure");
        return;
      }

      const responseBytes = await handleAgentRequest(new Uint8Array(msg.data));
      if (responseBytes) {
        port.postMessage({
          type: "auth-agent@openssh.com",
          data: Array.from(responseBytes)
        });
      }
    } catch (err) {
      console.error("Error processing agent request:", err.message);
      port.postMessage({
        type: "auth-agent@openssh.com",
        data: Array.from(buildFailureAnswer())
      });
    }
  });
});

// --- Scoped CSRF Bypass Rules (declarativeNetRequest) ---

const NET_RULE_IDS = [1, 2, 3, 4];

async function clearNetRules() {
  try {
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: NET_RULE_IDS
    });
  } catch (err) {
    console.error("Failed to clear declarativeNetRequest rules:", err.message);
  }
}

async function registerNetRules(serverUrl) {
  if (!serverUrl) {
    await clearNetRules();
    return;
  }

  let normalized;
  let parsed;
  try {
    normalized = normalizeServerUrl(serverUrl);
    parsed = new URL(normalized);
  } catch {
    await clearNetRules();
    return;
  }

  const urlFilters = [
    `${normalized}/api/v0/login|`,
    `${normalized}/api/v0/TOTPAuth|`,
    `${normalized}/certgen/*`,
    `${normalized}/webauthn/*`
  ];

  const rules = urlFilters.map((urlFilter, idx) => ({
    id: NET_RULE_IDS[idx],
    priority: 1,
    action: {
      type: "modifyHeaders",
      requestHeaders: [
        { header: "origin", operation: "remove" },
        { header: "referer", operation: "remove" }
      ]
    },
    condition: {
      initiatorDomains: [chrome.runtime.id],
      requestDomains: [parsed.hostname],
      urlFilter,
      resourceTypes: ["xmlhttprequest"]
    }
  }));

  try {
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: NET_RULE_IDS,
      addRules: rules
    });
    debugLog("Registered path-scoped declarativeNetRequest rules for configured Keymaster host");
  } catch (err) {
    console.error("Failed to register declarativeNetRequest rules:", err.message);
  }
}

async function restoreScopedNetRules() {
  const data = await chrome.storage.local.get(["server"]);
  if (data.server) {
    await registerNetRules(data.server);
  } else {
    await clearNetRules();
  }
}

// --- Keymaster Client Operations ---

async function fetchWithTimeout(resource, options = {}) {
  const { timeout = 10000 } = options;
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeout);

  try {
    const response = await fetch(resource, {
      ...options,
      signal: controller.signal
    });
    clearTimeout(id);
    return response;
  } catch (error) {
    clearTimeout(id);
    throw error;
  }
}

async function requestCertificate(rawServer, rawUsername) {
  const server = normalizeServerUrl(rawServer);
  const username = validateUsername(rawUsername);

  await registerNetRules(server);

  const keyPair = await getOrCreateKeyPair();
  const sshPubKeyString = await getSshPublicKeyString(keyPair.publicKey, `keymaster-${username}`);

  // Keymaster URL: POST /certgen/<username>?type=ssh
  const requestURL = buildEndpointUrl(server, `certgen/${encodeURIComponent(username)}`, { type: "ssh" });

  const formData = new FormData();
  const pubkeyFile = new Blob([sshPubKeyString], { type: "text/plain" });
  formData.append("pubkeyfile", pubkeyFile, "somefilename.pub");
  formData.append("duration", "16h0m0s");

  debugLog("Requesting certificate from configured Keymaster server");
  const response = await fetchWithTimeout(requestURL, {
    method: "POST",
    body: formData,
    credentials: "include"
  });

  if (!response.ok) {
    const rawErrorText = await response.text();
    const errorText = rawErrorText.length > 200 ? `${rawErrorText.slice(0, 200)}…` : rawErrorText;
    const err = new Error(`Certificate request failed: ${response.status} ${response.statusText}. ${errorText}`);
    err.status = response.status;
    throw err;
  }

  const certText = await response.text();
  const parsedCert = await parseAndValidateCertificate(certText, keyPair.publicKey);
  const timeLeftMs = getCertificateTimeLeftMs(parsedCert.validAfter, parsedCert.validBefore);
  if (timeLeftMs <= 0) {
    throw new Error("Received certificate is not currently valid.");
  }

  await chrome.storage.local.set({
    server,
    username,
    certText,
    validAfter: parsedCert.validAfter.toString(),
    validBefore: parsedCert.validBefore.toString(),
    authenticated: true,
    lastUpdated: Date.now()
  });

  await updateBadge();
  return {
    success: true,
    validBefore: parsedCert.validBefore.toString()
  };
}

// --- Webauth Monitoring (MV3 Session Storage + Alarms) ---

async function clearPendingWebauth() {
  await chrome.storage.session.remove([PENDING_WEBAUTH_KEY]);
  await chrome.alarms.clear(WEBAUTH_TIMEOUT_ALARM);
}

function broadcastWebauthEvent(message) {
  chrome.runtime.sendMessage(message).catch(() => {
    // Popup may be closed; state is already persisted in chrome.storage.local.
  });
}

let webauthCertInFlight = false;

chrome.tabs.onRemoved.addListener(async (tabId) => {
  const sessionData = await chrome.storage.session.get([PENDING_WEBAUTH_KEY]);
  const pending = sessionData[PENDING_WEBAUTH_KEY];
  if (pending && pending.tabId === tabId) {
    debugLog("Webauth: Login tab closed by user");
    await clearPendingWebauth();
    broadcastWebauthEvent({
      type: "WEBAUTH_ERROR",
      success: false,
      error: "Authentication tab was closed before completion."
    });
  }
});

chrome.cookies.onChanged.addListener(async (changeInfo) => {
  if (changeInfo.cookie.name !== "auth_cookie" || changeInfo.removed) {
    return;
  }
  if (!changeInfo.cookie.secure || !changeInfo.cookie.httpOnly) {
    return;
  }
  if (webauthCertInFlight) {
    return;
  }

  const sessionData = await chrome.storage.session.get([PENDING_WEBAUTH_KEY]);
  const pending = sessionData[PENDING_WEBAUTH_KEY];
  if (!pending) {
    return;
  }

  try {
    const serverUrl = new URL(pending.server);
    const cookieDomain = changeInfo.cookie.domain.startsWith(".")
      ? changeInfo.cookie.domain.slice(1)
      : changeInfo.cookie.domain;
    const serverHost = serverUrl.hostname.toLowerCase();
    const normalizedCookieDomain = cookieDomain.toLowerCase();

    // Only accept exact host match or parent domain cookie scoping (never arbitrary subdomains).
    const domainMatches =
      serverHost === normalizedCookieDomain ||
      serverHost.endsWith("." + normalizedCookieDomain);

    if (!domainMatches) {
      return;
    }

    debugLog("Webauth: Matching secure HttpOnly auth_cookie detected; attempting certificate request");
    webauthCertInFlight = true;

    // Attempt certificate issuance BEFORE closing the tab or clearing pending state.
    // Keymaster sets auth_cookie after factor 1 (password) and elevates it after 2FA/YubiKey.
    const certResult = await requestCertificate(pending.server, pending.username);

    await clearPendingWebauth();
    if (pending.tabId) {
      chrome.tabs.remove(pending.tabId).catch(() => {});
    }

    broadcastWebauthEvent({
      type: "WEBAUTH_COMPLETE",
      success: true,
      server: pending.server,
      username: pending.username,
      validBefore: certResult.validBefore
    });
  } catch (err) {
    // 401/403 means factor 1 succeeded (cookie set) but 2FA/YubiKey is not finished yet.
    if (err.status === 401 || err.status === 403) {
      debugLog("Webauth: Cookie present but auth level insufficient yet; keeping tab open for 2FA");
      return;
    }
    console.error("Webauth cookie handler error:", err.message);
    await clearPendingWebauth();
    broadcastWebauthEvent({
      type: "WEBAUTH_ERROR",
      success: false,
      error: err.message
    });
  } finally {
    webauthCertInFlight = false;
  }
});

// --- Popup Message Listener ---

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) {
    return false;
  }

  if (request.type === "GET_STATUS") {
    (async () => {
      const data = await chrome.storage.local.get([
        "authenticated",
        "username",
        "server",
        "validAfter",
        "validBefore",
        "certText"
      ]);
      const sessionData = await chrome.storage.session.get([PENDING_WEBAUTH_KEY]);
      const validAfter = parseBigIntTimestamp(data.validAfter);
      const validBefore = parseBigIntTimestamp(data.validBefore);
      const timeLeftMs = getCertificateTimeLeftMs(validAfter, validBefore);

      sendResponse({
        authenticated: !!data.authenticated && timeLeftMs > 0,
        username: data.username || "",
        server: data.server || "",
        validBefore: validBefore !== null ? validBefore.toString() : "0",
        timeLeftMs,
        webauthPending: !!sessionData[PENDING_WEBAUTH_KEY]
      });
    })();
    return true;
  }

  if (request.type === "PROBE_WEBAUTH") {
    (async () => {
      try {
        const server = normalizeServerUrl(request.server);
        const originPattern = `${new URL(server).origin}/*`;
        const hasPerm = await chrome.permissions.contains({ origins: [originPattern] });
        if (!hasPerm) {
          sendResponse({ supported: false, permissionRequired: true });
          return;
        }
        const probeURL = buildEndpointUrl(server, "showAuthToken");
        const response = await fetchWithTimeout(probeURL, { method: "HEAD", credentials: "omit" });
        sendResponse({ supported: response.status !== 404, permissionRequired: false });
      } catch (err) {
        debugLog("Webauth support probe failed:", err.message);
        sendResponse({ supported: false, permissionRequired: false });
      }
    })();
    return true;
  }

  if (request.type === "START_WEBAUTH") {
    (async () => {
      try {
        const server = normalizeServerUrl(request.server);
        const username = validateUsername(request.username);
        await chrome.storage.local.set({ server, username });
        await registerNetRules(server);

        // 1. Check if a valid secure HttpOnly auth_cookie already exists
        const existingCookie = await chrome.cookies.get({ url: server, name: "auth_cookie" });
        if (existingCookie && existingCookie.value && existingCookie.secure && existingCookie.httpOnly) {
          try {
            const certResult = await requestCertificate(server, username);
            sendResponse({ success: true, pending: false, validBefore: certResult.validBefore });
            return;
          } catch {
            // Existing cookie may be expired; proceed to browser login tab.
          }
        }

        // 2. Open the browser web authentication page in a new tab
        const url = buildEndpointUrl(server, "showAuthToken", { user: username });
        const tab = await chrome.tabs.create({ url });

        await chrome.storage.session.set({
          [PENDING_WEBAUTH_KEY]: {
            server,
            username,
            tabId: tab.id,
            startedAt: Date.now()
          }
        });
        await chrome.alarms.create(WEBAUTH_TIMEOUT_ALARM, { delayInMinutes: 2 });

        sendResponse({ success: true, pending: true });
      } catch (err) {
        sendResponse({ success: false, error: err.message });
      }
    })();
    return true;
  }

  if (request.type === "LOGIN") {
    (async () => {
      try {
        const server = normalizeServerUrl(request.server);
        const username = validateUsername(request.username);
        const { password } = request;

        await chrome.storage.local.set({ server, username });
        await registerNetRules(server);

        const loginURL = buildEndpointUrl(server, "api/v0/login");
        const form = new URLSearchParams();
        form.append("username", username);
        form.append("password", password);

        const loginResp = await fetchWithTimeout(loginURL, {
          method: "POST",
          body: form,
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json"
          },
          credentials: "include"
        });

        if (!loginResp.ok) {
          if (loginResp.status === 401) {
            throw new Error("Unauthorized. Please check your username and password.");
          }
          throw new Error(`Login failed with status: ${loginResp.status} ${loginResp.statusText}`);
        }

        const loginData = await loginResp.json();
        const backends = Array.isArray(loginData.auth_backend) ? loginData.auth_backend : [];
        const mfaRequired = backends.some((b) =>
          ["TOTP", "SymantecVIP", "Okta2FA", "U2F", "webauthn"].includes(b)
        );

        if (mfaRequired) {
          sendResponse({ success: true, mfaRequired: true, backends });
        } else {
          const certResult = await requestCertificate(server, username);
          sendResponse({ success: true, mfaRequired: false, validBefore: certResult.validBefore });
        }
      } catch (err) {
        console.error("Login process error:", err.message);
        sendResponse({ success: false, error: err.message });
      }
    })();
    return true;
  }

  if (request.type === "SUBMIT_MFA") {
    (async () => {
      try {
        const data = await chrome.storage.local.get(["server", "username"]);
        const server = normalizeServerUrl(data.server);
        const username = validateUsername(data.username);

        const totpURL = buildEndpointUrl(server, "api/v0/TOTPAuth");
        const form = new URLSearchParams();
        form.append("OTP", request.otpCode);

        const totpResp = await fetchWithTimeout(totpURL, {
          method: "POST",
          body: form,
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json"
          },
          credentials: "include"
        });

        if (!totpResp.ok) {
          throw new Error(`MFA authentication failed: ${totpResp.status} ${totpResp.statusText}`);
        }

        const certResult = await requestCertificate(server, username);
        sendResponse({ success: true, validBefore: certResult.validBefore });
      } catch (err) {
        console.error("MFA process error:", err.message);
        sendResponse({ success: false, error: err.message });
      }
    })();
    return true;
  }

  if (request.type === "LOGOUT") {
    (async () => {
      try {
        const data = await chrome.storage.local.get(["server"]);
        await clearPendingWebauth();
        await chrome.storage.local.remove([
          "certText",
          "validAfter",
          "validBefore",
          "authenticated",
          "lastUpdated"
        ]);
        await deleteStoredKeyPair();

        if (data.server) {
          try {
            const server = normalizeServerUrl(data.server);
            await chrome.cookies.remove({ url: server, name: "auth_cookie" });
          } catch {
            // Ignore cookie removal errors (e.g., permission revoked or invalid URL)
          }
        }

        await clearNetRules();
        await updateBadge();
        sendResponse({ success: true });
      } catch (err) {
        console.error("Logout error:", err.message);
        sendResponse({ success: false, error: err.message });
      }
    })();
    return true;
  }

  if (request.type === "RENEW") {
    (async () => {
      try {
        const data = await chrome.storage.local.get(["server", "username"]);
        if (!data.server || !data.username) {
          throw new Error("No existing configuration found. Please authenticate first.");
        }
        const certResult = await requestCertificate(data.server, data.username);
        sendResponse({ success: true, validBefore: certResult.validBefore });
      } catch (err) {
        console.error("Renewal failed:", err.message);
        sendResponse({ success: false, error: err.message });
      }
    })();
    return true;
  }

  if (request.type === "FETCH_CERT") {
    (async () => {
      try {
        const certResult = await requestCertificate(request.server, request.username);
        sendResponse({ success: true, validBefore: certResult.validBefore });
      } catch (err) {
        console.error("Certificate fetch failed:", err.message);
        sendResponse({ success: false, error: err.message });
      }
    })();
    return true;
  }

  return false;
});

// --- Lifecycle Event Handlers ---

async function initializeWorker() {
  await purgeLegacyJwkKeys();
  await chrome.alarms.create(BADGE_ALARM, { periodInMinutes: 1 });
  await updateBadge();
  await restoreScopedNetRules();
}

chrome.runtime.onInstalled.addListener(() => {
  debugLog("Keymaster Agent Extension Installed");
  initializeWorker().catch((err) => console.error("Init error:", err.message));
});

chrome.runtime.onStartup.addListener(() => {
  debugLog("Keymaster Agent Extension Started");
  initializeWorker().catch((err) => console.error("Startup error:", err.message));
});

// Run initialization on service worker wake-up
initializeWorker().catch((err) => console.error("Worker init error:", err.message));

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === BADGE_ALARM) {
    await updateBadge();
  } else if (alarm.name === WEBAUTH_TIMEOUT_ALARM) {
    const sessionData = await chrome.storage.session.get([PENDING_WEBAUTH_KEY]);
    if (sessionData[PENDING_WEBAUTH_KEY]) {
      await clearPendingWebauth();
      broadcastWebauthEvent({
        type: "WEBAUTH_ERROR",
        success: false,
        error: "Authentication timed out after 2 minutes."
      });
    }
  }
});
