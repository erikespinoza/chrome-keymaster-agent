// Keymaster Agent - Background Service Worker

import {
  debugLog,
  normalizeServerUrl,
  buildEndpointUrl,
  validateUsername,
  fetchWithTimeout
} from "./shared.js";

const SSH2_CERT_TYPE_USER = 1;
const ED25519_CERT_TYPE = "ssh-ed25519-cert-v01@openssh.com";
const MAX_SSH_AGENT_MSG_LEN = 262144; // OpenSSH MAX_AGENT_REPLY_LEN (256 KiB)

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
const WEBAUTH_TTL_MS = 2 * 60 * 1000;
const SESSION_EPOCH_KEY = "sessionEpoch";
const VALID_AFTER_SKEW_TOLERANCE_SEC = 60n;
const WEBAUTH_TIMEOUT_ALARM = "webauth-timeout";
const BADGE_ALARM = "update-badge";

async function getSessionEpoch() {
  const sessionData = await chrome.storage.session.get([SESSION_EPOCH_KEY]);
  return typeof sessionData[SESSION_EPOCH_KEY] === "number" ? sessionData[SESSION_EPOCH_KEY] : 0;
}

async function bumpSessionEpoch() {
  const next = (await getSessionEpoch()) + 1;
  await chrome.storage.session.set({ [SESSION_EPOCH_KEY]: next });
  return next;
}

let sessionStateQueue = Promise.resolve();

function enqueueSessionStateTask(task) {
  const next = sessionStateQueue.then(task, task);
  sessionStateQueue = next.catch(() => {});
  return next;
}

// --- Parsing & Comparison Helpers ---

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
    request.onerror = () => reject(request.error || new Error("Failed to open key database."));
    request.onblocked = () => reject(new Error("Key database open was blocked."));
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
      req.onerror = () => reject(req.error || new Error("Failed to read stored key pair."));
      tx.onerror = () => reject(tx.error || new Error("IndexedDB read transaction failed."));
      tx.onabort = () => reject(tx.error || new Error("IndexedDB read transaction aborted."));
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
      tx.onerror = () => reject(tx.error || new Error("IndexedDB write transaction failed."));
      tx.onabort = () => reject(tx.error || new Error("IndexedDB write transaction aborted."));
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
      tx.onerror = () => reject(tx.error || new Error("IndexedDB delete transaction failed."));
      tx.onabort = () => reject(tx.error || new Error("IndexedDB delete transaction aborted."));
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

let keyPairInitPromise = null;

async function getOrCreateKeyPair() {
  if (keyPairInitPromise) {
    return await keyPairInitPromise;
  }

  keyPairInitPromise = (async () => {
    const startEpoch = await getSessionEpoch();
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

    if ((await getSessionEpoch()) !== startEpoch) {
      throw new Error("Session was disconnected while generating key pair.");
    }

    // Clear any old certificate matching the old/non-existent keys
    await chrome.storage.local.remove(["certText", "validAfter", "validBefore", "authenticated", "lastUpdated"]);
    await saveKeyPair(keyPair);
    await updateBadge();

    return keyPair;
  })();

  try {
    return await keyPairInitPromise;
  } finally {
    keyPairInitPromise = null;
  }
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

async function parseAndValidateCertificate(certText, expectedPublicKey = null, expectedPrincipal = null) {
  if (typeof certText !== "string") {
    throw new Error("Invalid certificate format returned by server.");
  }
  const trimmed = certText.trim();
  if (/[\r\n]/.test(trimmed)) {
    throw new Error("Invalid certificate format: unexpected newline characters.");
  }

  const parts = trimmed.split(/\s+/);
  if (parts.length < 2) {
    throw new Error("Invalid certificate format returned by server.");
  }
  if (parts[0] !== ED25519_CERT_TYPE) {
    throw new Error(`Unsupported certificate type: ${parts[0]}`);
  }

  let certBytes;
  try {
    certBytes = base64ToBytes(parts[1]);
  } catch {
    throw new Error("Invalid certificate base64 encoding.");
  }

  const comment = parts.slice(2).join(" ") || "chrome-keymaster-agent";
  const buf = new SSHBuffer(certBytes);

  const wireType = new TextDecoder().decode(buf.readString());
  if (wireType !== ED25519_CERT_TYPE) {
    throw new Error(`Certificate wire type mismatch: ${wireType}`);
  }

  buf.readString(); // nonce
  const certPublicKeyBytes = buf.readString(); // Ed25519 public key
  if (certPublicKeyBytes.length !== 32) {
    throw new Error(`Invalid Ed25519 public key length in certificate: ${certPublicKeyBytes.length}`);
  }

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
  const validPrincipalsBytes = buf.readString(); // valid principals
  if (validPrincipalsBytes.length === 0) {
    throw new Error("Certificate has no valid principals.");
  }
  const principalsBuf = new SSHBuffer(validPrincipalsBytes);
  const utf8Decoder = new TextDecoder("utf-8", { fatal: true });
  const principals = [];
  while (principalsBuf.hasMore()) {
    const rawPrincipal = principalsBuf.readString();
    if (rawPrincipal.length === 0) {
      throw new Error("Certificate contains an empty principal entry.");
    }
    principals.push(utf8Decoder.decode(rawPrincipal));
  }
  if (principals.length === 0) {
    throw new Error("Certificate has no valid principals.");
  }
  if (expectedPrincipal && !principals.includes(expectedPrincipal)) {
    throw new Error("Returned certificate principal does not match authenticated user.");
  }
  const validAfter = buf.readUint64();
  const validBefore = buf.readUint64();

  if (validBefore <= validAfter) {
    throw new Error("Certificate validity period is invalid.");
  }

  // Validate remaining OpenSSH PROTOCOL.certkeys wire fields
  buf.readString(); // critical options
  buf.readString(); // extensions
  buf.readString(); // reserved
  const signatureKey = buf.readString();
  if (signatureKey.length === 0) {
    throw new Error("Certificate is missing signature key.");
  }
  const signature = buf.readString();
  if (signature.length === 0) {
    throw new Error("Certificate is missing signature.");
  }
  if (buf.hasMore()) {
    throw new Error("Certificate contains unexpected trailing bytes.");
  }

  return { certBytes, comment, principals, validAfter, validBefore };
}

function getCertificateTimeLeftMs(validAfterBigInt, validBeforeBigInt) {
  if (validBeforeBigInt === null) {
    return 0;
  }
  const nowSec = BigInt(Math.floor(Date.now() / 1000));
  if (validAfterBigInt !== null && nowSec + VALID_AFTER_SKEW_TOLERANCE_SEC < validAfterBigInt) {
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
  if (typeof chrome.action.setBadgeTextColor === "function") {
    chrome.action.setBadgeTextColor({ color: "#FFFFFF" });
  }

  const data = await chrome.storage.local.get(["certText", "validAfter", "validBefore"]);
  const validAfter = parseBigIntTimestamp(data.validAfter);
  const validBefore = parseBigIntTimestamp(data.validBefore);

  if (!data.certText || validBefore === null) {
    chrome.action.setBadgeText({ text: "x" });
    chrome.action.setBadgeBackgroundColor({ color: "#D93025" });
    return;
  }

  const timeLeftMs = getCertificateTimeLeftMs(validAfter, validBefore);
  if (timeLeftMs <= 0) {
    chrome.action.setBadgeText({ text: "x" });
    chrome.action.setBadgeBackgroundColor({ color: "#D93025" });
  } else {
    const hours = Math.floor(timeLeftMs / (3600 * 1000));
    chrome.action.setBadgeText({ text: hours + "h" });
    if (hours >= 8) {
      chrome.action.setBadgeBackgroundColor({ color: "#1E8E3E" });
    } else if (hours >= 2) {
      chrome.action.setBadgeBackgroundColor({ color: "#E37400" });
    } else {
      chrome.action.setBadgeBackgroundColor({ color: "#D93025" });
    }
  }
}

// --- SSH Agent External Connection Handler ---

async function loadActiveCertificate() {
  const certData = await chrome.storage.local.get(["certText", "validAfter", "validBefore", "username"]);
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
    const parsed = await parseAndValidateCertificate(
      certData.certText,
      keyPair.publicKey,
      certData.username || null
    );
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
    if (reader.hasMore()) {
      console.warn("SSH Agent: Unexpected trailing bytes in identities request");
      return buildFailureAnswer();
    }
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
    if (reader.hasMore()) {
      console.warn("SSH Agent: Unexpected trailing bytes in sign request");
      return buildFailureAnswer();
    }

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

  let disconnected = false;
  port.onDisconnect.addListener(() => {
    disconnected = true;
  });

  const safePostMessage = (payload) => {
    if (disconnected) {
      return;
    }
    try {
      port.postMessage(payload);
    } catch (err) {
      debugLog("Failed to post SSH agent response (port likely disconnected):", err.message);
    }
  };

  port.onMessage.addListener(async (msg) => {
    try {
      if (
        !msg ||
        msg.type !== "auth-agent@openssh.com" ||
        !Array.isArray(msg.data) ||
        msg.data.length === 0 ||
        msg.data.length > MAX_SSH_AGENT_MSG_LEN
      ) {
        console.warn("Received invalid agent message structure");
        return;
      }

      const responseBytes = await handleAgentRequest(new Uint8Array(msg.data));
      if (responseBytes) {
        safePostMessage({
          type: "auth-agent@openssh.com",
          data: Array.from(responseBytes)
        });
      }
    } catch (err) {
      console.error("Error processing agent request:", err.message);
      safePostMessage({
        type: "auth-agent@openssh.com",
        data: Array.from(buildFailureAnswer())
      });
    }
  });
});

// --- Scoped CSRF Bypass Rules (declarativeNetRequest) ---

const NET_RULE_IDS = [1];
const LEGACY_NET_RULE_IDS = [1, 2, 3, 4];
let netRulesQueue = Promise.resolve();

function enqueueNetRulesTask(task) {
  const next = netRulesQueue.then(task, task);
  netRulesQueue = next.catch(() => {});
  return next;
}

async function _clearNetRules() {
  try {
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const idsToRemove = existing
      .map((rule) => rule.id)
      .filter((id) => LEGACY_NET_RULE_IDS.includes(id));
    if (idsToRemove.length === 0) {
      return;
    }
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: idsToRemove
    });
  } catch (err) {
    console.error("Failed to clear declarativeNetRequest rules:", err.message);
  }
}

async function _registerNetRules(serverUrl) {
  if (!serverUrl) {
    await _clearNetRules();
    return;
  }

  let normalized;
  let parsed;
  try {
    normalized = normalizeServerUrl(serverUrl);
    parsed = new URL(normalized);
  } catch {
    await _clearNetRules();
    return;
  }

  const urlFilters = [`|${normalized}/certgen/*`];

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
      removeRuleIds: LEGACY_NET_RULE_IDS,
      addRules: rules
    });
    debugLog("Registered path-scoped declarativeNetRequest rules for configured Keymaster host");
  } catch (err) {
    console.error("Failed to register declarativeNetRequest rules:", err.message);
  }
}

async function _reconcileNetRules() {
  const [data, pendingWebauth] = await Promise.all([
    chrome.storage.local.get(["server", "authenticated", "certText", "validAfter", "validBefore"]),
    getActivePendingWebauth()
  ]);

  if (pendingWebauth && pendingWebauth.server) {
    await _registerNetRules(pendingWebauth.server);
    return;
  }

  const validAfter = parseBigIntTimestamp(data.validAfter);
  const validBefore = parseBigIntTimestamp(data.validBefore);
  if (
    data.authenticated &&
    data.certText &&
    data.server &&
    getCertificateTimeLeftMs(validAfter, validBefore) > 0
  ) {
    await _registerNetRules(data.server);
    return;
  }

  await _clearNetRules();
}

function clearNetRules() {
  return enqueueNetRulesTask(() => _clearNetRules());
}

function registerNetRules(serverUrl) {
  return enqueueNetRulesTask(() => _registerNetRules(serverUrl));
}

function reconcileNetRules() {
  return enqueueNetRulesTask(() => _reconcileNetRules());
}

// --- Keymaster Client Operations ---

async function requestCertificate(rawServer, rawUsername, options = {}) {
  const { expectedWebauthFlowId = null } = options;
  const startEpoch = await getSessionEpoch();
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
    headers: {
      "Accept": "text/plain"
    },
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
  const parsedCert = await parseAndValidateCertificate(certText, keyPair.publicKey, username);
  const timeLeftMs = getCertificateTimeLeftMs(parsedCert.validAfter, parsedCert.validBefore);
  if (timeLeftMs <= 0) {
    throw new Error("Received certificate is not currently valid.");
  }

  return await enqueueSessionStateTask(async () => {
    if ((await getSessionEpoch()) !== startEpoch) {
      debugLog("Session disconnected before certificate commit; discarding result");
      return { cancelled: true };
    }

    if (expectedWebauthFlowId !== null) {
      const sessionData = await chrome.storage.session.get([PENDING_WEBAUTH_KEY]);
      const activePending = sessionData[PENDING_WEBAUTH_KEY];
      if (!activePending || activePending.flowId !== expectedWebauthFlowId) {
        debugLog("Webauth flow cancelled or replaced before certificate commit; discarding result");
        return { cancelled: true };
      }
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
      server,
      username,
      validAfter: parsedCert.validAfter.toString(),
      validBefore: parsedCert.validBefore.toString()
    };
  });
}

// --- Webauth Cookie Principal Helpers ---

function decodeBase64UrlUtf8(base64url) {
  let base64 = base64url.replace(/-/g, "+").replace(/_/g, "/");
  const remainder = base64.length % 4;
  if (remainder === 1) {
    throw new Error("Invalid base64url length.");
  }
  if (remainder > 0) {
    base64 += "=".repeat(4 - remainder);
  }
  const bytes = base64ToBytes(base64);
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

function extractUsernameFromAuthCookie(cookieValue) {
  if (typeof cookieValue !== "string") {
    return null;
  }
  const parts = cookieValue.split(".");
  if (parts.length !== 3 || !parts[1]) {
    return null;
  }
  try {
    const payload = JSON.parse(decodeBase64UrlUtf8(parts[1]));
    if (!payload || typeof payload !== "object" || payload.token_type !== "keymaster_auth") {
      return null;
    }
    return validateUsername(payload.sub);
  } catch {
    return null;
  }
}

async function findAuthCookieUsername(server, { storeId = null } = {}) {
  const serverHost = new URL(server).hostname.toLowerCase();
  const getAllOpts = { url: server, name: "auth_cookie" };
  if (storeId) {
    getAllOpts.storeId = storeId;
  }
  const cookies = await chrome.cookies.getAll(getAllOpts);
  const matching = cookies.filter((c) => isMatchingHostOnlyAuthCookie(c, serverHost));
  if (matching.length === 0) {
    return { hasMatchingCookie: false, username: null };
  }
  for (const cookie of matching) {
    const username = extractUsernameFromAuthCookie(cookie.value);
    if (username) {
      return { hasMatchingCookie: true, username };
    }
  }
  return { hasMatchingCookie: true, username: null };
}

// --- Webauth Monitoring (MV3 Session Storage + Alarms) ---

function isMatchingHostOnlyAuthCookie(cookie, serverHost) {
  return Boolean(
    cookie &&
    cookie.name === "auth_cookie" &&
    cookie.value &&
    cookie.secure &&
    cookie.httpOnly &&
    cookie.hostOnly &&
    cookie.domain.toLowerCase() === serverHost &&
    cookie.path === "/"
  );
}

async function clearPendingWebauth({ closeTab = false } = {}) {
  const sessionData = await chrome.storage.session.get([PENDING_WEBAUTH_KEY]);
  const pending = sessionData[PENDING_WEBAUTH_KEY];
  await chrome.storage.session.remove([PENDING_WEBAUTH_KEY]);
  await chrome.alarms.clear(WEBAUTH_TIMEOUT_ALARM);
  if (closeTab && pending && pending.tabId) {
    chrome.tabs.remove(pending.tabId).catch(() => {});
  }
}

async function readPendingWebauthState() {
  const sessionData = await chrome.storage.session.get([PENDING_WEBAUTH_KEY]);
  const pending = sessionData[PENDING_WEBAUTH_KEY];
  if (!pending) {
    return { pending: null, expired: false };
  }
  if (typeof pending.startedAt !== "number" || Date.now() - pending.startedAt >= WEBAUTH_TTL_MS) {
    await clearPendingWebauth();
    return { pending: null, expired: true };
  }
  return { pending, expired: false };
}

async function getActivePendingWebauth() {
  const { pending } = await readPendingWebauthState();
  return pending;
}

function broadcastWebauthEvent(message) {
  chrome.runtime.sendMessage(message).catch(() => {
    // Popup may be closed; state is already persisted in chrome.storage.local.
  });
}

let webauthProcessing = false;
let webauthRetryPending = false;

chrome.tabs.onRemoved.addListener(async (tabId) => {
  try {
    const sessionData = await chrome.storage.session.get([PENDING_WEBAUTH_KEY]);
    const pending = sessionData[PENDING_WEBAUTH_KEY];
    if (pending && pending.tabId === tabId) {
      debugLog("Webauth: Login tab closed by user");
      await clearPendingWebauth();
      await reconcileNetRules();
      broadcastWebauthEvent({
        type: "WEBAUTH_ERROR",
        success: false,
        error: "Authentication tab was closed before completion."
      });
    }
  } catch (err) {
    console.error("Webauth tab removal handler error:", err.message);
  }
});

chrome.cookies.onChanged.addListener(async (changeInfo) => {
  const incomingCookie = changeInfo.cookie;
  if (
    !incomingCookie ||
    incomingCookie.name !== "auth_cookie" ||
    changeInfo.removed ||
    !incomingCookie.secure ||
    !incomingCookie.httpOnly ||
    !incomingCookie.hostOnly ||
    incomingCookie.path !== "/"
  ) {
    return;
  }

  // Coalesce concurrent cookie updates synchronously before any await
  if (webauthProcessing) {
    webauthRetryPending = true;
    return;
  }

  webauthProcessing = true;

  try {
    do {
      webauthRetryPending = false;

      const { pending, expired } = await readPendingWebauthState();
      if (!pending) {
        if (expired) {
          await reconcileNetRules();
        }
        webauthRetryPending = false;
        break;
      }

      const { hasMatchingCookie, username } = await findAuthCookieUsername(pending.server, {
        storeId: pending.cookieStoreId
      });
      if (!hasMatchingCookie) {
        continue;
      }

      try {
        if (!username) {
          throw new Error(
            "Unable to determine username from Keymaster auth_cookie. Server must issue standard Keymaster JWT session cookies."
          );
        }

        debugLog("Webauth: Matching host-only secure HttpOnly auth_cookie detected; attempting certificate request");
        // Attempt certificate issuance BEFORE closing the tab or clearing pending state.
        // Keymaster sets auth_cookie after factor 1 (password) and elevates it after 2FA/YubiKey.
        const certResult = await requestCertificate(pending.server, username, {
          expectedWebauthFlowId: pending.flowId
        });

        if (certResult.cancelled) {
          webauthRetryPending = false;
          break;
        }

        await clearPendingWebauth({ closeTab: true });
        broadcastWebauthEvent({
          type: "WEBAUTH_COMPLETE",
          success: true,
          server: pending.server,
          username,
          validAfter: certResult.validAfter,
          validBefore: certResult.validBefore
        });
        webauthRetryPending = false;
        break;
      } catch (err) {
        // 401/403 means factor 1 succeeded (cookie set) but 2FA/YubiKey is not finished yet.
        if (err.status === 401 || err.status === 403) {
          debugLog("Webauth: Cookie present but auth level insufficient yet; keeping tab open for 2FA");
          continue;
        }

        console.error("Webauth cookie handler error:", err.message);
        const latestSession = await chrome.storage.session.get([PENDING_WEBAUTH_KEY]);
        const latestPending = latestSession[PENDING_WEBAUTH_KEY];
        if (latestPending && latestPending.flowId === pending.flowId) {
          await clearPendingWebauth();
          await reconcileNetRules();
          broadcastWebauthEvent({
            type: "WEBAUTH_ERROR",
            success: false,
            error: err.message
          });
        }
        webauthRetryPending = false;
        break;
      }
    } while (webauthRetryPending);
  } catch (err) {
    console.error("Webauth cookie processing error:", err.message);
  } finally {
    webauthProcessing = false;
  }
});

async function openLoginTabInNormalWindow(url) {
  const normalWindows = await chrome.windows.getAll({ windowTypes: ["normal"] });
  const targetWin =
    normalWindows.find((w) => !w.incognito && w.focused) ||
    normalWindows.find((w) => !w.incognito);

  if (targetWin) {
    const tab = await chrome.tabs.create({ url, windowId: targetWin.id });
    await chrome.windows.update(targetWin.id, { focused: true }).catch(() => {});
    return tab;
  }

  const createdWin = await chrome.windows.create({ url, incognito: false, focused: true });
  const tab = createdWin && Array.isArray(createdWin.tabs) ? createdWin.tabs[0] : null;
  if (!tab) {
    throw new Error("Failed to open browser login tab.");
  }
  return tab;
}

// --- Popup Message Listener ---

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) {
    return false;
  }

  if (request.type === "GET_STATUS") {
    (async () => {
      try {
        const data = await chrome.storage.local.get([
          "authenticated",
          "username",
          "server",
          "validAfter",
          "validBefore",
          "certText"
        ]);
        const pendingWebauth = await getActivePendingWebauth();
        const validAfter = parseBigIntTimestamp(data.validAfter);
        const validBefore = parseBigIntTimestamp(data.validBefore);
        const timeLeftMs = getCertificateTimeLeftMs(validAfter, validBefore);

        sendResponse({
          authenticated: !!data.authenticated && timeLeftMs > 0,
          username: data.username || "",
          server: data.server || "",
          validAfter: validAfter !== null ? validAfter.toString() : "0",
          validBefore: validBefore !== null ? validBefore.toString() : "0",
          timeLeftMs,
          webauthPending: Boolean(pendingWebauth)
        });
      } catch (err) {
        console.error("GET_STATUS error:", err.message);
        sendResponse({
          authenticated: false,
          username: "",
          server: "",
          validAfter: "0",
          validBefore: "0",
          timeLeftMs: 0,
          webauthPending: false
        });
      }
    })();
    return true;
  }

  if (request.type === "CANCEL_WEBAUTH") {
    (async () => {
      try {
        await clearPendingWebauth({ closeTab: true });
        await reconcileNetRules();
        sendResponse({ success: true });
      } catch (err) {
        sendResponse({ success: false, error: err.message });
      }
    })();
    return true;
  }

  if (request.type === "START_WEBAUTH") {
    (async () => {
      let flowId = null;
      try {
        const server = normalizeServerUrl(request.server);

        await clearPendingWebauth({ closeTab: true });
        await chrome.storage.local.set({ server });
        await registerNetRules(server);

        // 1. Check if a valid host-only secure HttpOnly JWT auth_cookie already exists
        const { username } = await findAuthCookieUsername(server);
        if (username) {
          try {
            const certResult = await requestCertificate(server, username);
            if (certResult.cancelled) {
              sendResponse({ success: false, error: "Session was disconnected." });
              return;
            }
            sendResponse({
              success: true,
              pending: false,
              server,
              username,
              validAfter: certResult.validAfter,
              validBefore: certResult.validBefore
            });
            return;
          } catch {
            // Existing cookie may be expired or low auth level; proceed to browser login tab.
          }
        }

        // 2. Persist provisional pending state BEFORE opening the browser login tab
        flowId = crypto.randomUUID();
        const provisionalPending = {
          flowId,
          server,
          tabId: null,
          cookieStoreId: null,
          startedAt: Date.now()
        };
        await chrome.storage.session.set({ [PENDING_WEBAUTH_KEY]: provisionalPending });
        await chrome.alarms.create(WEBAUTH_TIMEOUT_ALARM, { delayInMinutes: 2 });

        const url = buildEndpointUrl(server, "profile");
        const tab = await openLoginTabInNormalWindow(url);

        const latestSession = await chrome.storage.session.get([PENDING_WEBAUTH_KEY]);
        const latestPending = latestSession[PENDING_WEBAUTH_KEY];
        if (!latestPending || latestPending.flowId !== flowId) {
          chrome.tabs.remove(tab.id).catch(() => {});
          sendResponse({ success: false, error: "Authentication was cancelled." });
          return;
        }

        await chrome.storage.session.set({
          [PENDING_WEBAUTH_KEY]: {
            ...provisionalPending,
            tabId: tab.id,
            cookieStoreId: tab.cookieStoreId || null
          }
        });

        sendResponse({ success: true, pending: true });
      } catch (err) {
        if (flowId) {
          const latestSession = await chrome.storage.session.get([PENDING_WEBAUTH_KEY]);
          if (latestSession[PENDING_WEBAUTH_KEY]?.flowId === flowId) {
            await clearPendingWebauth();
          }
        }
        await reconcileNetRules();
        sendResponse({ success: false, error: err.message });
      }
    })();
    return true;
  }

  if (request.type === "LOGOUT") {
    (async () => {
      try {
        const data = await chrome.storage.local.get(["server"]);
        await enqueueSessionStateTask(async () => {
          await bumpSessionEpoch();
          await clearPendingWebauth({ closeTab: true });
          await chrome.storage.session.remove(["pendingMfa"]);
          await chrome.storage.local.remove([
            "username",
            "certText",
            "validAfter",
            "validBefore",
            "authenticated",
            "lastUpdated"
          ]);
          if (keyPairInitPromise) {
            try {
              await keyPairInitPromise;
            } catch {
              // In-flight key generation failed or aborted due to session epoch bump.
            }
          }
          await deleteStoredKeyPair();
        });

        if (data.server) {
          try {
            const server = normalizeServerUrl(data.server);
            const serverHost = new URL(server).hostname.toLowerCase();
            const cookies = await chrome.cookies.getAll({ url: server, name: "auth_cookie" });
            for (const c of cookies) {
              if (!c.hostOnly || c.domain.toLowerCase() !== serverHost) {
                continue;
              }
              const removeDetails = {
                url: `https://${c.domain}${c.path}`,
                name: c.name,
                storeId: c.storeId
              };
              if (c.partitionKey) {
                removeDetails.partitionKey = c.partitionKey;
              }
              await chrome.cookies.remove(removeDetails);
            }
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
        const data = await chrome.storage.local.get(["server"]);
        if (!data.server) {
          throw new Error("No existing configuration found. Please sign in first.");
        }
        const server = normalizeServerUrl(data.server);
        const { username } = await findAuthCookieUsername(server);
        if (!username) {
          await reconcileNetRules();
          sendResponse({
            success: false,
            requiresReauth: true,
            error: "Session expired. Please sign in again."
          });
          return;
        }
        const certResult = await requestCertificate(server, username);
        if (certResult.cancelled) {
          sendResponse({ success: false, error: "Session was disconnected." });
          return;
        }
        sendResponse({
          success: true,
          server,
          username,
          validAfter: certResult.validAfter,
          validBefore: certResult.validBefore
        });
      } catch (err) {
        console.error("Renewal failed:", err.message);
        await reconcileNetRules();
        const requiresReauth = err.status === 401 || err.status === 403;
        sendResponse({ success: false, requiresReauth, error: err.message });
      }
    })();
    return true;
  }

  return false;
});

// --- Lifecycle Event Handlers ---

async function ensureBadgeAlarm() {
  const existing = await chrome.alarms.get(BADGE_ALARM);
  if (!existing) {
    await chrome.alarms.create(BADGE_ALARM, { periodInMinutes: 1 });
  }
}

async function initializeWorker() {
  await purgeLegacyJwkKeys();
  await chrome.storage.session.remove(["pendingMfa"]);
  await ensureBadgeAlarm();
  await updateBadge();
  await reconcileNetRules();
}

chrome.runtime.onInstalled.addListener(() => {
  debugLog("Keymaster Agent Extension Installed");
  initializeWorker().catch((err) => console.error("Init error:", err.message));
});

chrome.runtime.onStartup.addListener(() => {
  debugLog("Keymaster Agent Extension Started");
  initializeWorker().catch((err) => console.error("Startup error:", err.message));
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  try {
    if (alarm.name === BADGE_ALARM) {
      await updateBadge();
      await reconcileNetRules();
    } else if (alarm.name === WEBAUTH_TIMEOUT_ALARM) {
      const sessionData = await chrome.storage.session.get([PENDING_WEBAUTH_KEY]);
      if (sessionData[PENDING_WEBAUTH_KEY]) {
        await clearPendingWebauth();
        await reconcileNetRules();
        broadcastWebauthEvent({
          type: "WEBAUTH_ERROR",
          success: false,
          error: "Authentication timed out after 2 minutes."
        });
      }
    }
  } catch (err) {
    console.error("Alarm handler error:", err.message);
  }
});
