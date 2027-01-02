// Keymaster Agent - Popup Logic

import {
  debugLog,
  normalizeServerUrl,
  validateUsername,
  buildEndpointUrl,
  getOriginPattern,
  fetchWithTimeout
} from "./shared.js";

// Screen elements
const loadingScreen = document.getElementById("loading-screen");
const loginScreen = document.getElementById("login-screen");
const dashboardScreen = document.getElementById("dashboard-screen");

// Form elements
const loginForm = document.getElementById("login-form");
const serverInput = document.getElementById("server-input");
const usernameInput = document.getElementById("username-input");
const credentialsContainer = document.getElementById("credentials-container");
const passwordInput = document.getElementById("password-input");
const togglePasswordBtn = document.getElementById("toggle-password-btn");
const eyeIconShow = document.getElementById("eye-icon-show");
const eyeIconHide = document.getElementById("eye-icon-hide");

// Permission gate elements
const permissionContainer = document.getElementById("permission-container");
const grantPermissionBtn = document.getElementById("grant-permission-btn");

// MFA (TOTP) elements
const mfaContainer = document.getElementById("mfa-container");
const otpInput = document.getElementById("otp-input");
const switchToU2fBtn = document.getElementById("switch-to-u2f-btn");
const mfaCancelBtn = document.getElementById("mfa-cancel-btn");

// U2F elements
const u2fContainer = document.getElementById("u2f-container");
const u2fPulseIcon = document.getElementById("u2f-pulse-icon");
const u2fPromptText = document.getElementById("u2f-prompt-text");
const u2fSubText = document.getElementById("u2f-sub-text");
const retryU2fBtn = document.getElementById("retry-u2f-btn");
const switchToTotpBtn = document.getElementById("switch-to-totp-btn");
const u2fCancelBtn = document.getElementById("u2f-cancel-btn");
const u2fToggle = document.getElementById("u2f-toggle");

// Webauth elements
const webauthContainer = document.getElementById("webauth-container");
const webauthLaunchBtn = document.getElementById("webauth-launch-btn");
const webauthWaiting = document.getElementById("webauth-waiting");
const webauthCancelBtn = document.getElementById("webauth-cancel-btn");

// General login controls
const loginBtn = document.getElementById("login-btn");
const loginBtnText = loginBtn.querySelector("span");
const statusMsg = document.getElementById("status-msg");
const statusText = document.getElementById("status-text");

// Dashboard elements
const progressRing = document.getElementById("countdown-progress-ring");
const timeDisplay = document.getElementById("time-display");
const timeLabel = document.getElementById("time-label");
const expiredIcon = document.getElementById("expired-icon");
const metaServer = document.getElementById("meta-server");
const metaUsername = document.getElementById("meta-username");
const renewBtn = document.getElementById("renew-btn");
const logoutBtn = document.getElementById("logout-btn");

const PENDING_MFA_KEY = "pendingMfa";
const PENDING_MFA_TTL_MS = 2 * 60 * 1000;
const STANDALONE_WINDOW_ID_KEY = "standaloneWindowId";
const DEFAULT_DURATION_MS = 16 * 3600 * 1000;

let countdownInterval = null;
let renewFlashTimeout = null;
let currentValidAfter = 0; // Unix timestamp in seconds
let currentValidBefore = 0; // Unix timestamp in seconds
let isMfaState = false;
let isWebauthPending = false;
let u2fAborted = false;
let u2fAbortController = null;
let availableBackends = [];
let isWebauthSupported = false;
let probeTimeout = null;
let capabilityRequestId = 0;
let lastCheckedServer = null;

const urlParams = new URLSearchParams(window.location.search);
const isStandaloneWindow = urlParams.has("window");
const isMfaHandoffParam = urlParams.has("mfa");

// Ring configuration
const RING_CIRCUMFERENCE = 477.5; // 2 * PI * r (76)
progressRing.style.strokeDasharray = `${RING_CIRCUMFERENCE} ${RING_CIRCUMFERENCE}`;

// --- Runtime Messaging Helper ---

function sendRuntimeMessage(payload) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(payload, (response) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
        return;
      }
      resolve(response);
    });
  });
}

// --- Standalone Window & Permission Helpers ---

async function openStandaloneAuthWindow(stateToSave = null, { mfaHandoff = false } = {}) {
  if (stateToSave) {
    await chrome.storage.local.set(stateToSave);
  }
  if (!mfaHandoff) {
    await chrome.storage.session.remove([PENDING_MFA_KEY]);
  }

  const targetUrl = chrome.runtime.getURL(mfaHandoff ? "popup.html?window=1&mfa=1" : "popup.html?window=1");
  const sessionData = await chrome.storage.session.get([STANDALONE_WINDOW_ID_KEY]);
  const existingId = sessionData[STANDALONE_WINDOW_ID_KEY];

  if (typeof existingId === "number") {
    try {
      const existingWin = await chrome.windows.get(existingId, { populate: true });
      const existingTab = existingWin && Array.isArray(existingWin.tabs) ? existingWin.tabs[0] : null;
      if (existingTab && typeof existingTab.id === "number") {
        if (existingTab.url === targetUrl) {
          await chrome.tabs.reload(existingTab.id);
        } else {
          await chrome.tabs.update(existingTab.id, { url: targetUrl });
        }
        await chrome.windows.update(existingId, { focused: true });
        window.close();
        return;
      }
    } catch {
      // Existing standalone window was closed; create a new one below.
    }
  }

  const created = await chrome.windows.create({
    url: targetUrl,
    type: "popup",
    width: 380,
    height: 540
  });
  if (created && typeof created.id === "number") {
    await chrome.storage.session.set({ [STANDALONE_WINDOW_ID_KEY]: created.id });
  }
  window.close();
}

async function ensureHostPermission(server, usernameOverride = null) {
  const originPattern = getOriginPattern(server);
  const alreadyGranted = await chrome.permissions.contains({ origins: [originPattern] });
  if (alreadyGranted) {
    return "granted";
  }
  const username = usernameOverride !== null ? usernameOverride : usernameInput.value.trim();
  if (!isStandaloneWindow) {
    await openStandaloneAuthWindow({ server, username });
    return "handed_off";
  }
  const granted = await chrome.permissions.request({ origins: [originPattern] });
  return granted ? "granted" : "denied";
}

function setIdentityInputsLocked(locked) {
  serverInput.disabled = locked;
  usernameInput.disabled = locked;
}

// --- Base64URL and Buffer Converters ---

function base64UrlToBuffer(base64url) {
  let base64 = base64url.replace(/-/g, "+").replace(/_/g, "/");
  while (base64.length % 4) {
    base64 += "=";
  }
  const binaryString = atob(base64);
  const len = binaryString.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = binaryString.charCodeAt(i);
  }
  return bytes.buffer;
}

function bufferToBase64Url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  const base64 = btoa(binary);
  return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// --- Screen Transitions ---

function showScreen(screen) {
  [loadingScreen, loginScreen, dashboardScreen].forEach((s) => {
    s.classList.remove("active");
  });
  screen.classList.add("active");
}

// --- Status/Error Message Helper ---

function showError(msg) {
  statusText.textContent = msg || "";
  statusMsg.classList.toggle("visible", Boolean(msg));
}

// --- Password Visibility Toggle ---

togglePasswordBtn.addEventListener("click", () => {
  const isPassword = passwordInput.getAttribute("type") === "password";
  passwordInput.setAttribute("type", isPassword ? "text" : "password");
  eyeIconShow.style.display = isPassword ? "none" : "block";
  eyeIconHide.style.display = isPassword ? "block" : "none";
});

// --- Real-time Countdown Timer ---

function startCountdown(validAfterSec, validBeforeSec) {
  if (countdownInterval) clearInterval(countdownInterval);
  currentValidAfter = Number(validAfterSec) || 0;
  currentValidBefore = Number(validBeforeSec) || 0;

  const totalDurationMs =
    currentValidBefore > currentValidAfter && currentValidAfter > 0
      ? (currentValidBefore - currentValidAfter) * 1000
      : DEFAULT_DURATION_MS;

  const updateTimer = () => {
    const now = Date.now();
    const targetTime = currentValidBefore * 1000;
    const timeLeftMs = targetTime - now;

    if (!Number.isFinite(timeLeftMs) || timeLeftMs <= 0) {
      clearInterval(countdownInterval);
      countdownInterval = null;
      progressRing.style.strokeDashoffset = RING_CIRCUMFERENCE;
      expiredIcon.classList.add("active");
      timeLabel.textContent = "Expired";
      return;
    }

    expiredIcon.classList.remove("active");
    timeLabel.textContent = "Time Remaining";

    const totalSeconds = Math.floor(timeLeftMs / 1000);
    const hours = Math.floor(totalSeconds / 3600);
    const minutes = Math.floor((totalSeconds % 3600) / 60);
    const seconds = totalSeconds % 60;

    if (hours > 0) {
      timeDisplay.textContent = `${hours}h ${minutes}m`;
    } else {
      timeDisplay.textContent = `${minutes}m ${seconds}s`;
    }

    const fraction = timeLeftMs / totalDurationMs;
    const clampedFraction = Math.max(0, Math.min(1, fraction));
    const offset = RING_CIRCUMFERENCE * (1 - clampedFraction);
    progressRing.style.strokeDashoffset = offset;
  };

  updateTimer();
  countdownInterval = setInterval(updateTimer, 1000);
}

// --- Webauth Events from Background Worker ---

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (!msg || (sender && sender.id !== chrome.runtime.id)) return;
  if (msg.type === "WEBAUTH_COMPLETE" && msg.success) {
    isWebauthPending = false;
    setIdentityInputsLocked(false);
    webauthLaunchBtn.disabled = false;
    webauthWaiting.style.display = "none";
    showError(null);
    metaServer.textContent = msg.server;
    metaUsername.textContent = msg.username;
    startCountdown(msg.validAfter, msg.validBefore);
    showScreen(dashboardScreen);
  } else if (msg.type === "WEBAUTH_ERROR") {
    isWebauthPending = false;
    setIdentityInputsLocked(false);
    webauthLaunchBtn.disabled = false;
    webauthWaiting.style.display = "none";
    showError(msg.error || "Authentication failed or timed out.");
  }
});

// --- Server Capability Detection ---

async function probeWebauthSupport(server) {
  try {
    const response = await sendRuntimeMessage({ type: "PROBE_WEBAUTH", server });
    return Boolean(response && response.supported);
  } catch (err) {
    debugLog("PROBE_WEBAUTH failed:", err.message);
    return false;
  }
}

async function checkServerCapabilities() {
  if (isMfaState || isWebauthPending) {
    return;
  }

  const reqId = ++capabilityRequestId;
  const rawServer = serverInput.value.trim();
  if (!rawServer) {
    lastCheckedServer = rawServer;
    permissionContainer.style.display = "none";
    webauthContainer.style.display = "none";
    credentialsContainer.style.display = "block";
    usernameInput.required = true;
    passwordInput.required = true;
    loginBtn.style.display = "inline-flex";
    return;
  }

  let server;
  try {
    server = normalizeServerUrl(rawServer);
  } catch {
    lastCheckedServer = rawServer;
    permissionContainer.style.display = "none";
    webauthContainer.style.display = "none";
    credentialsContainer.style.display = "block";
    usernameInput.required = true;
    passwordInput.required = true;
    loginBtn.style.display = "inline-flex";
    return;
  }

  const hasPerm = await chrome.permissions.contains({ origins: [getOriginPattern(server)] });
  if (reqId !== capabilityRequestId || isMfaState || isWebauthPending) {
    return;
  }

  if (!hasPerm) {
    lastCheckedServer = rawServer;
    permissionContainer.style.display = "block";
    webauthContainer.style.display = "none";
    credentialsContainer.style.display = "none";
    usernameInput.required = false;
    passwordInput.required = false;
    loginBtn.style.display = "none";
    return;
  }

  isWebauthSupported = await probeWebauthSupport(server);
  if (reqId !== capabilityRequestId || isMfaState || isWebauthPending) {
    return;
  }

  lastCheckedServer = rawServer;
  permissionContainer.style.display = "none";
  usernameInput.required = true;
  if (isWebauthSupported) {
    webauthContainer.style.display = "block";
    credentialsContainer.style.display = "none";
    passwordInput.required = false;
    loginBtn.style.display = "none";
  } else {
    webauthContainer.style.display = "none";
    credentialsContainer.style.display = "block";
    passwordInput.required = true;
    loginBtn.style.display = "inline-flex";
  }
}

// --- Form State Helpers ---

function abortPendingWebAuthn() {
  if (u2fAbortController) {
    u2fAbortController.abort();
    u2fAbortController = null;
  }
}

function resetFormToLoginState() {
  u2fAborted = true;
  abortPendingWebAuthn();
  u2fAborted = false;

  isMfaState = false;
  isWebauthPending = false;
  setIdentityInputsLocked(false);

  permissionContainer.style.display = "none";
  credentialsContainer.style.display = "block";
  usernameInput.required = true;
  passwordInput.required = true;
  mfaContainer.style.display = "none";
  otpInput.required = false;
  otpInput.value = "";
  switchToU2fBtn.disabled = false;
  mfaCancelBtn.disabled = false;
  u2fContainer.style.display = "none";
  u2fPulseIcon.style.display = "flex";
  u2fPromptText.textContent = "Please tap your hardware security key.";
  u2fSubText.textContent = "Waiting for browser prompt...";
  u2fSubText.style.display = "block";
  retryU2fBtn.style.display = "none";
  u2fCancelBtn.disabled = false;
  webauthContainer.style.display = "none";
  webauthWaiting.style.display = "none";
  webauthLaunchBtn.disabled = false;
  loginBtn.style.display = "inline-flex";
  loginBtnText.textContent = "Connect & Authenticate";
  loginBtn.disabled = false;
  showError(null);
}

function setToMfaState() {
  u2fAborted = true;
  abortPendingWebAuthn();

  isMfaState = true;
  isWebauthPending = false;
  setIdentityInputsLocked(true);

  permissionContainer.style.display = "none";
  credentialsContainer.style.display = "none";
  webauthContainer.style.display = "none";
  passwordInput.required = false;
  passwordInput.value = "";

  mfaContainer.style.display = "block";
  otpInput.required = true;
  otpInput.value = "";

  u2fContainer.style.display = "none";
  retryU2fBtn.style.display = "none";

  loginBtn.style.display = "inline-flex";
  loginBtnText.textContent = "Verify Security Code";
  loginBtn.disabled = false;

  const u2fEnabled = u2fToggle.checked;
  const hasU2f = availableBackends.includes("U2F") || availableBackends.includes("webauthn");
  switchToU2fBtn.style.display = u2fEnabled && hasU2f ? "block" : "none";
  switchToU2fBtn.disabled = false;
  mfaCancelBtn.disabled = false;

  otpInput.focus();
}

function setToU2fState() {
  isMfaState = true;
  isWebauthPending = false;
  u2fAborted = false;
  setIdentityInputsLocked(true);

  permissionContainer.style.display = "none";
  credentialsContainer.style.display = "none";
  webauthContainer.style.display = "none";
  passwordInput.required = false;
  passwordInput.value = "";

  mfaContainer.style.display = "none";
  otpInput.required = false;

  u2fContainer.style.display = "block";
  u2fPulseIcon.style.display = "flex";
  u2fPromptText.textContent = "Please tap your hardware security key.";
  u2fSubText.textContent = "Waiting for browser prompt...";
  u2fSubText.style.display = "block";
  retryU2fBtn.style.display = "none";
  loginBtn.style.display = "none";

  const hasOtp =
    availableBackends.includes("TOTP") ||
    availableBackends.includes("SymantecVIP") ||
    availableBackends.includes("Okta2FA");
  switchToTotpBtn.style.display = hasOtp ? "block" : "none";
}

// --- WebAuthn Flow Implementation ---

async function doWebAuthn(server, signal) {
  const beginURL = buildEndpointUrl(server, "webauthn/AuthBegin/");
  debugLog("Fetching WebAuthn challenge");
  const beginResp = await fetchWithTimeout(beginURL, {
    method: "GET",
    headers: { "Accept": "application/json" },
    credentials: "include"
  });
  if (!beginResp.ok) {
    throw new Error(`Failed to get WebAuthn challenge: ${beginResp.status} ${beginResp.statusText}`);
  }
  const assertionData = await beginResp.json();

  if (u2fAborted || (signal && signal.aborted)) return;

  const originalOptions = assertionData && assertionData.publicKey;
  if (!originalOptions || !originalOptions.challenge) {
    throw new Error("Invalid WebAuthn challenge received from server.");
  }

  if (originalOptions.rpId) {
    const serverHost = new URL(server).hostname.toLowerCase();
    const rpId = String(originalOptions.rpId).toLowerCase();
    if (serverHost !== rpId && !serverHost.endsWith("." + rpId)) {
      throw new Error(`WebAuthn rpId (${originalOptions.rpId}) does not match server host (${serverHost}).`);
    }
  }

  const parsedOptions = {
    challenge: base64UrlToBuffer(originalOptions.challenge),
    rpId: originalOptions.rpId,
    allowCredentials: Array.isArray(originalOptions.allowCredentials)
      ? originalOptions.allowCredentials.map((cred) => {
          const item = {
            type: cred.type,
            id: base64UrlToBuffer(cred.id)
          };
          if (Array.isArray(cred.transports)) {
            item.transports = cred.transports;
          }
          return item;
        })
      : [],
    userVerification: originalOptions.userVerification || "preferred",
    timeout: originalOptions.timeout || 60000
  };

  if (originalOptions.extensions && typeof originalOptions.extensions === "object") {
    parsedOptions.extensions = originalOptions.extensions;
  }

  debugLog("Requesting security key assertion via WebAuthn API");
  const assertion = await navigator.credentials.get({
    publicKey: parsedOptions,
    signal
  });
  if (!assertion) {
    throw new Error("No hardware credentials assertion returned by browser");
  }

  if (u2fAborted || (signal && signal.aborted)) return;

  const finishPayload = {
    id: assertion.id,
    rawId: bufferToBase64Url(assertion.rawId),
    type: "public-key",
    response: {
      authenticatorData: bufferToBase64Url(assertion.response.authenticatorData),
      clientDataJSON: bufferToBase64Url(assertion.response.clientDataJSON),
      signature: bufferToBase64Url(assertion.response.signature),
      userHandle: assertion.response.userHandle ? bufferToBase64Url(assertion.response.userHandle) : ""
    }
  };

  const finishURL = buildEndpointUrl(server, "webauthn/AuthFinish/");
  debugLog("Submitting WebAuthn assertion");
  const finishResp = await fetchWithTimeout(finishURL, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Accept": "application/json"
    },
    body: JSON.stringify(finishPayload),
    credentials: "include"
  });

  if (!finishResp.ok) {
    throw new Error(`WebAuthn authentication failed: ${finishResp.status} ${finishResp.statusText}`);
  }

  return true;
}

async function runWebAuthnFlow() {
  let server;
  let username;
  try {
    server = normalizeServerUrl(serverInput.value);
    username = validateUsername(usernameInput.value);
  } catch (err) {
    showError(err.message);
    return;
  }

  // Toolbar popups auto-close when the native WebAuthn/YubiKey dialog steals focus.
  if (!isStandaloneWindow) {
    try {
      await chrome.storage.session.set({
        [PENDING_MFA_KEY]: {
          server,
          username,
          backends: availableBackends,
          startedAt: Date.now(),
          handoffPending: true
        }
      });
      await openStandaloneAuthWindow({ server, username }, { mfaHandoff: true });
    } catch (err) {
      showError(`Failed to open security key window: ${err.message}`);
    }
    return;
  }

  abortPendingWebAuthn();
  u2fAbortController = new AbortController();
  const { signal } = u2fAbortController;

  setToU2fState();

  try {
    await sendRuntimeMessage({ type: "ENSURE_NET_RULES", server });
    const success = await doWebAuthn(server, signal);
    if (success && !u2fAborted && !signal.aborted) {
      const response = await sendRuntimeMessage({
        type: "FETCH_CERT",
        server,
        username
      });
      if (response && response.success) {
        isMfaState = false;
        setIdentityInputsLocked(false);
        metaServer.textContent = server;
        metaUsername.textContent = username;
        startCountdown(response.validAfter, response.validBefore);
        showScreen(dashboardScreen);
      } else {
        const errMsg = response ? response.error : "Failed to generate certificate after security key validation.";
        await notifyCancelMfa();
        resetFormToLoginState();
        await checkServerCapabilities();
        showError(errMsg);
      }
    }
  } catch (err) {
    if (u2fAborted || (err && err.name === "AbortError")) {
      return;
    }
    const hasOtp =
      availableBackends.includes("TOTP") ||
      availableBackends.includes("SymantecVIP") ||
      availableBackends.includes("Okta2FA");
    if (hasOtp) {
      u2fPulseIcon.style.display = "none";
      u2fPromptText.textContent = "Security key validation did not complete.";
      u2fSubText.style.display = "none";
      retryU2fBtn.style.display = "inline-flex";
      switchToTotpBtn.style.display = "block";
      showError(`Security key validation failed: ${err.message}`);
    } else {
      await notifyCancelMfa();
      resetFormToLoginState();
      await checkServerCapabilities();
      showError(`Security key validation failed: ${err.message}`);
    }
  }
}

// --- Permission Gate Action ---

async function handleGrantPermission() {
  showError(null);
  let server;
  try {
    server = normalizeServerUrl(serverInput.value);
  } catch (err) {
    showError(err.message);
    return;
  }
  const username = usernameInput.value.trim();

  if (!isStandaloneWindow) {
    try {
      await openStandaloneAuthWindow({ server, username });
    } catch (err) {
      showError(`Failed to open permission window: ${err.message}`);
    }
    return;
  }

  try {
    const granted = await chrome.permissions.request({ origins: [getOriginPattern(server)] });
    if (!granted) {
      showError("Host permission is required to connect to this Keymaster server.");
      return;
    }
    await chrome.storage.local.set({ server, username });
    showError(null);
    await checkServerCapabilities();
  } catch (err) {
    showError(`Permission request failed: ${err.message}`);
  }
}

grantPermissionBtn.addEventListener("click", handleGrantPermission);

// --- Form Submissions ---

loginForm.addEventListener("submit", async (e) => {
  e.preventDefault();

  if (!isMfaState && !isWebauthPending && serverInput.value.trim() !== lastCheckedServer) {
    if (probeTimeout) {
      clearTimeout(probeTimeout);
      probeTimeout = null;
    }
    await checkServerCapabilities();
    return;
  }

  if (permissionContainer.style.display !== "none") {
    await handleGrantPermission();
    return;
  }
  if (webauthContainer.style.display !== "none") {
    if (!isWebauthPending && !webauthLaunchBtn.disabled) {
      await handleWebauthLaunch();
    }
    return;
  }
  if (u2fContainer.style.display !== "none") {
    return;
  }

  showError(null);

  let server;
  let username;
  try {
    server = normalizeServerUrl(serverInput.value);
    username = validateUsername(usernameInput.value);
  } catch (err) {
    showError(err.message);
    return;
  }

  if (!isMfaState) {
    let permStatus = "denied";
    try {
      permStatus = await ensureHostPermission(server, username);
    } catch (err) {
      showError(`Permission request failed: ${err.message}`);
      return;
    }
    if (permStatus === "handed_off") {
      return;
    }
    if (permStatus !== "granted") {
      showError("Host permission is required to connect to this Keymaster server.");
      return;
    }

    const password = passwordInput.value;
    await chrome.storage.local.set({ server, username });

    loginBtn.disabled = true;
    loginBtnText.textContent = "Authenticating...";

    try {
      const response = await sendRuntimeMessage({
        type: "LOGIN",
        server,
        username,
        password
      });

      if (response && response.success) {
        if (response.mfaRequired) {
          availableBackends = response.backends || [];
          const u2fEnabled = u2fToggle.checked;
          const hasU2f = availableBackends.includes("U2F") || availableBackends.includes("webauthn");
          const hasOtp =
            availableBackends.includes("TOTP") ||
            availableBackends.includes("SymantecVIP") ||
            availableBackends.includes("Okta2FA");

          if (u2fEnabled && hasU2f) {
            await runWebAuthnFlow();
          } else if (hasOtp) {
            setToMfaState();
          } else {
            await notifyCancelMfa();
            passwordInput.value = "";
            loginBtn.disabled = false;
            loginBtnText.textContent = "Connect & Authenticate";
            showError("Security Keys (U2F) is required by server, but disabled in settings.");
          }
        } else {
          passwordInput.value = "";
          metaServer.textContent = server;
          metaUsername.textContent = username;
          startCountdown(response.validAfter, response.validBefore);
          showScreen(dashboardScreen);
        }
      } else {
        loginBtn.disabled = false;
        loginBtnText.textContent = "Connect & Authenticate";
        showError(response ? response.error : "Connection failed. Please check server URL and credentials.");
      }
    } catch (err) {
      loginBtn.disabled = false;
      loginBtnText.textContent = "Connect & Authenticate";
      showError(err.message || "Connection failed. Please check server URL and credentials.");
    }
  } else {
    const otpCode = otpInput.value.trim();
    if (!otpCode) {
      showError("Please enter the MFA security code.");
      return;
    }

    loginBtn.disabled = true;
    switchToU2fBtn.disabled = true;
    mfaCancelBtn.disabled = true;
    loginBtnText.textContent = "Verifying...";

    try {
      const response = await sendRuntimeMessage({
        type: "SUBMIT_MFA",
        otpCode
      });

      if (response && response.success) {
        isMfaState = false;
        setIdentityInputsLocked(false);
        metaServer.textContent = server;
        metaUsername.textContent = username;
        startCountdown(response.validAfter, response.validBefore);
        showScreen(dashboardScreen);
      } else {
        loginBtn.disabled = false;
        switchToU2fBtn.disabled = false;
        mfaCancelBtn.disabled = false;
        loginBtnText.textContent = "Verify Security Code";
        showError(response ? response.error : "Invalid MFA code. Please try again.");
      }
    } catch (err) {
      loginBtn.disabled = false;
      switchToU2fBtn.disabled = false;
      mfaCancelBtn.disabled = false;
      loginBtnText.textContent = "Verify Security Code";
      showError(err.message || "Invalid MFA code. Please try again.");
    }
  }
});

// --- MFA Switch, Retry & Cancel Controls ---

async function notifyCancelMfa() {
  try {
    await sendRuntimeMessage({ type: "CANCEL_MFA" });
  } catch (err) {
    debugLog("CANCEL_MFA error:", err.message);
  }
}

async function cancelMfaFlow() {
  u2fAborted = true;
  abortPendingWebAuthn();
  await notifyCancelMfa();
  resetFormToLoginState();
  await checkServerCapabilities();
}

switchToU2fBtn.addEventListener("click", async () => {
  showError(null);
  await runWebAuthnFlow();
});

retryU2fBtn.addEventListener("click", async () => {
  showError(null);
  await runWebAuthnFlow();
});

switchToTotpBtn.addEventListener("click", () => {
  showError(null);
  u2fAborted = true;
  abortPendingWebAuthn();
  setToMfaState();
});

mfaCancelBtn.addEventListener("click", cancelMfaFlow);
u2fCancelBtn.addEventListener("click", cancelMfaFlow);

// --- Dashboard actions ---

renewBtn.addEventListener("click", async () => {
  const originalText = renewBtn.querySelector("span").textContent;
  const serverText = metaServer.textContent.trim();
  const usernameText = metaUsername.textContent.trim();

  if (serverText) {
    try {
      const permStatus = await ensureHostPermission(serverText, usernameText);
      if (permStatus === "handed_off") {
        return;
      }
      if (permStatus !== "granted") {
        showError("Host permission is required to renew the certificate.");
        return;
      }
    } catch (err) {
      showError(err.message);
      return;
    }
  }

  renewBtn.disabled = true;
  renewBtn.querySelector("span").textContent = "Renewing...";

  try {
    const response = await sendRuntimeMessage({ type: "RENEW" });
    renewBtn.disabled = false;
    renewBtn.querySelector("span").textContent = originalText;

    if (response && response.success) {
      startCountdown(response.validAfter, response.validBefore);
      if (renewFlashTimeout) clearTimeout(renewFlashTimeout);
      renewBtn.style.background = "var(--success)";
      renewFlashTimeout = setTimeout(() => {
        renewBtn.style.background = "";
        renewFlashTimeout = null;
      }, 1000);
    } else {
      const errMsg = response ? response.error : "Session expired. Please log in again.";
      serverInput.value = serverText;
      usernameInput.value = usernameText;
      resetFormToLoginState();
      await checkServerCapabilities();
      showScreen(loginScreen);
      showError(errMsg);
    }
  } catch (err) {
    renewBtn.disabled = false;
    renewBtn.querySelector("span").textContent = originalText;
    serverInput.value = serverText;
    usernameInput.value = usernameText;
    resetFormToLoginState();
    await checkServerCapabilities();
    showScreen(loginScreen);
    showError(err.message || "Session expired. Please log in again.");
  }
});

logoutBtn.addEventListener("click", async () => {
  logoutBtn.disabled = true;
  try {
    await sendRuntimeMessage({ type: "LOGOUT" });
  } catch (err) {
    debugLog("LOGOUT message error:", err.message);
  } finally {
    logoutBtn.disabled = false;
  }

  if (countdownInterval) {
    clearInterval(countdownInterval);
    countdownInterval = null;
  }

  const data = await chrome.storage.local.get(["server", "username"]);
  serverInput.value = data.server || "";
  usernameInput.value = data.username || "";
  resetFormToLoginState();
  await checkServerCapabilities();
  showScreen(loginScreen);
});

// --- Webauth Actions ---

async function handleWebauthLaunch() {
  showError(null);
  let server;
  let username;
  try {
    server = normalizeServerUrl(serverInput.value);
    username = validateUsername(usernameInput.value);
  } catch (err) {
    showError(err.message);
    return;
  }

  let permStatus = "denied";
  try {
    permStatus = await ensureHostPermission(server, username);
  } catch (err) {
    showError(`Permission request failed: ${err.message}`);
    return;
  }
  if (permStatus === "handed_off") {
    return;
  }
  if (permStatus !== "granted") {
    showError("Host permission is required to connect to this Keymaster server.");
    return;
  }

  await chrome.storage.local.set({ server, username });

  isWebauthPending = true;
  setIdentityInputsLocked(true);
  webauthLaunchBtn.disabled = true;
  webauthWaiting.style.display = "block";

  try {
    const response = await sendRuntimeMessage({
      type: "START_WEBAUTH",
      server,
      username
    });

    if (response && response.success) {
      if (!response.pending && response.validBefore) {
        isWebauthPending = false;
        setIdentityInputsLocked(false);
        webauthLaunchBtn.disabled = false;
        webauthWaiting.style.display = "none";
        metaServer.textContent = server;
        metaUsername.textContent = username;
        startCountdown(response.validAfter, response.validBefore);
        showScreen(dashboardScreen);
      }
      // If pending === true, wait for WEBAUTH_COMPLETE / WEBAUTH_ERROR broadcast.
    } else {
      isWebauthPending = false;
      setIdentityInputsLocked(false);
      webauthLaunchBtn.disabled = false;
      webauthWaiting.style.display = "none";
      showError(response ? response.error : "Authentication failed or timed out.");
    }
  } catch (err) {
    isWebauthPending = false;
    setIdentityInputsLocked(false);
    webauthLaunchBtn.disabled = false;
    webauthWaiting.style.display = "none";
    showError(err.message || "Authentication failed or timed out.");
  }
}

webauthLaunchBtn.addEventListener("click", handleWebauthLaunch);

webauthCancelBtn.addEventListener("click", async () => {
  try {
    await sendRuntimeMessage({ type: "CANCEL_WEBAUTH" });
  } catch (err) {
    debugLog("CANCEL_WEBAUTH error:", err.message);
  }
  isWebauthPending = false;
  setIdentityInputsLocked(false);
  resetFormToLoginState();
  await checkServerCapabilities();
});

// --- Initialize / Get Status ---

async function init() {
  showScreen(loadingScreen);

  // Load U2F toggle state and setup change listener
  const prefData = await chrome.storage.local.get(["u2fEnabled"]);
  u2fToggle.checked = prefData.u2fEnabled !== false;

  u2fToggle.addEventListener("change", () => {
    chrome.storage.local.set({ u2fEnabled: u2fToggle.checked });
  });

  serverInput.addEventListener("blur", () => {
    if (!isMfaState && !isWebauthPending) {
      checkServerCapabilities();
    }
  });
  serverInput.addEventListener("input", () => {
    if (isMfaState || isWebauthPending) {
      return;
    }
    if (probeTimeout) clearTimeout(probeTimeout);
    probeTimeout = setTimeout(checkServerCapabilities, 500);
  });

  let response = null;
  let sessionData = {};
  try {
    [response, sessionData] = await Promise.all([
      sendRuntimeMessage({ type: "GET_STATUS" }),
      chrome.storage.session.get([PENDING_MFA_KEY])
    ]);
  } catch (err) {
    debugLog("Init status fetch failed:", err.message);
  }

  if (response && response.authenticated) {
    metaServer.textContent = response.server;
    metaUsername.textContent = response.username;
    startCountdown(response.validAfter, response.validBefore);
    showScreen(dashboardScreen);
    return;
  }

  const pendingMfa = sessionData[PENDING_MFA_KEY];
  if (
    isStandaloneWindow &&
    isMfaHandoffParam &&
    pendingMfa &&
    pendingMfa.handoffPending === true &&
    pendingMfa.server &&
    pendingMfa.username &&
    typeof pendingMfa.startedAt === "number" &&
    Date.now() - pendingMfa.startedAt < PENDING_MFA_TTL_MS
  ) {
    // Flip handoffPending to false while keeping pendingMfa alive so background
    // DNR reconciliation does not clear rules mid-MFA.
    await chrome.storage.session.set({
      [PENDING_MFA_KEY]: { ...pendingMfa, handoffPending: false }
    });
    serverInput.value = pendingMfa.server;
    usernameInput.value = pendingMfa.username;
    availableBackends = Array.isArray(pendingMfa.backends) ? pendingMfa.backends : [];
    showScreen(loginScreen);
    await runWebAuthnFlow();
    return;
  }

  const populateFields = async (server, username) => {
    serverInput.value = server || "";
    usernameInput.value = username || "";
    resetFormToLoginState();
    if (response && response.webauthPending) {
      isWebauthPending = true;
      setIdentityInputsLocked(true);
      webauthContainer.style.display = "block";
      credentialsContainer.style.display = "none";
      passwordInput.required = false;
      loginBtn.style.display = "none";
      webauthLaunchBtn.disabled = true;
      webauthWaiting.style.display = "block";
    } else {
      await checkServerCapabilities();
    }
    showScreen(loginScreen);
  };

  if (response && (response.server || response.username)) {
    await populateFields(response.server, response.username);
  } else {
    const data = await chrome.storage.local.get(["server", "username"]);
    await populateFields(data.server, data.username);
  }
}

// Start the popup
init();
