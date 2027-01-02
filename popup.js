// Keymaster Agent - Popup Logic

import {
  debugLog,
  normalizeServerUrl,
  getOriginPattern
} from "./shared.js";

// Screen elements
const loadingScreen = document.getElementById("loading-screen");
const loginScreen = document.getElementById("login-screen");
const dashboardScreen = document.getElementById("dashboard-screen");

// Header elements
const headerStatusPill = document.getElementById("header-status-pill");
const headerStatusText = document.getElementById("header-status-text");

// Form elements
const loginForm = document.getElementById("login-form");
const serverInput = document.getElementById("server-input");

// Permission gate elements
const permissionContainer = document.getElementById("permission-container");
const grantPermissionBtn = document.getElementById("grant-permission-btn");

// Browser sign-in elements
const webauthContainer = document.getElementById("webauth-container");
const webauthLaunchBtn = document.getElementById("webauth-launch-btn");
const webauthWaiting = document.getElementById("webauth-waiting");
const webauthCancelBtn = document.getElementById("webauth-cancel-btn");

// Error banner
const statusMsg = document.getElementById("status-msg");
const statusText = document.getElementById("status-text");

// Dashboard elements
const certStatusCard = document.getElementById("cert-status-card");
const certStatusTitle = document.getElementById("cert-status-title");
const progressBar = document.getElementById("countdown-progress-bar");
const timeDisplay = document.getElementById("time-display");
const timeLabel = document.getElementById("time-label");
const metaServer = document.getElementById("meta-server");
const metaUsername = document.getElementById("meta-username");
const metaExpires = document.getElementById("meta-expires");
const renewBtn = document.getElementById("renew-btn");
const logoutBtn = document.getElementById("logout-btn");

const STANDALONE_WINDOW_ID_KEY = "standaloneWindowId";
const DEFAULT_DURATION_MS = 16 * 3600 * 1000;
const RENEW_DEFAULT_LABEL = "Renew";

let countdownInterval = null;
let renewFlashTimeout = null;
let currentValidAfter = 0; // Unix timestamp in seconds
let currentValidBefore = 0; // Unix timestamp in seconds
let isWebauthPending = false;
let permissionTimeout = null;
let permissionCheckId = 0;
let lastCheckedServer = null;

const urlParams = new URLSearchParams(window.location.search);
const isStandaloneWindow = urlParams.has("window");

// --- UI Status & Metadata Helpers ---

function setHeaderStatus(state, label) {
  headerStatusPill.className = `status-pill status-${state}`;
  headerStatusText.textContent = label;
}

function setDashboardMeta(server, username) {
  metaServer.textContent = server;
  metaServer.title = server;
  metaUsername.textContent = username;
  metaUsername.title = username;
}

function formatExpiryTimestamp(unixSec) {
  const numericSec = Number(unixSec);
  if (!Number.isFinite(numericSec) || numericSec <= 0) {
    return { short: "—", full: "" };
  }
  const date = new Date(numericSec * 1000);
  if (Number.isNaN(date.getTime())) {
    return { short: "—", full: "" };
  }
  const short = new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    timeZoneName: "short"
  }).format(date);
  return { short, full: date.toLocaleString() };
}

function clearRenewFlash() {
  if (renewFlashTimeout) {
    clearTimeout(renewFlashTimeout);
    renewFlashTimeout = null;
  }
  renewBtn.classList.remove("btn-success-flash");
  renewBtn.querySelector("span").textContent = RENEW_DEFAULT_LABEL;
}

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

async function openStandaloneAuthWindow(stateToSave = null) {
  if (stateToSave) {
    await chrome.storage.local.set(stateToSave);
  }

  const targetUrl = chrome.runtime.getURL("popup.html?window=1");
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
    height: 420
  });
  if (created && typeof created.id === "number") {
    await chrome.storage.session.set({ [STANDALONE_WINDOW_ID_KEY]: created.id });
  }
  window.close();
}

async function ensureHostPermission(server) {
  const originPattern = getOriginPattern(server);
  const alreadyGranted = await chrome.permissions.contains({ origins: [originPattern] });
  if (alreadyGranted) {
    return "granted";
  }
  if (!isStandaloneWindow) {
    await openStandaloneAuthWindow({ server });
    return "handed_off";
  }
  const granted = await chrome.permissions.request({ origins: [originPattern] });
  return granted ? "granted" : "denied";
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

// --- Real-time Countdown Timer ---

function stopCountdown() {
  if (countdownInterval) {
    clearInterval(countdownInterval);
    countdownInterval = null;
  }
}

function startCountdown(validAfterSec, validBeforeSec) {
  stopCountdown();
  currentValidAfter = Number(validAfterSec) || 0;
  currentValidBefore = Number(validBeforeSec) || 0;

  const formattedExpiry = formatExpiryTimestamp(currentValidBefore);
  metaExpires.textContent = formattedExpiry.short;
  metaExpires.title = formattedExpiry.full;

  const totalDurationMs =
    currentValidBefore > currentValidAfter && currentValidAfter > 0
      ? (currentValidBefore - currentValidAfter) * 1000
      : DEFAULT_DURATION_MS;

  const updateTimer = () => {
    const now = Date.now();
    const targetTime = currentValidBefore * 1000;
    const timeLeftMs = targetTime - now;

    certStatusCard.classList.remove("state-valid", "state-warning", "state-danger");

    if (!Number.isFinite(timeLeftMs) || timeLeftMs <= 0) {
      stopCountdown();
      certStatusCard.classList.add("state-danger");
      certStatusTitle.textContent = "Certificate expired";
      timeDisplay.textContent = "Expired";
      timeLabel.textContent = "Renew or re-authenticate to resume";
      progressBar.style.width = "0%";
      setHeaderStatus("danger", "Expired");
      return;
    }

    const totalSeconds = Math.floor(timeLeftMs / 1000);
    const hours = Math.floor(totalSeconds / 3600);
    const minutes = Math.floor((totalSeconds % 3600) / 60);
    const seconds = totalSeconds % 60;

    if (hours > 0) {
      timeDisplay.textContent = `${hours}h ${minutes}m`;
    } else {
      timeDisplay.textContent = `${minutes}m ${seconds}s`;
    }

    if (hours >= 8) {
      certStatusCard.classList.add("state-valid");
      certStatusTitle.textContent = "Certificate active";
      timeLabel.textContent = "Valid for SSH authentication";
      setHeaderStatus("valid", "Active");
    } else if (hours >= 2) {
      certStatusCard.classList.add("state-warning");
      certStatusTitle.textContent = "Expiring soon";
      timeLabel.textContent = "Renew soon to avoid interruption";
      setHeaderStatus("warning", "Expiring soon");
    } else {
      certStatusCard.classList.add("state-danger");
      certStatusTitle.textContent = "Expiring soon";
      timeLabel.textContent = "Expires in under 2 hours";
      setHeaderStatus("danger", "Expiring soon");
    }

    const fraction = timeLeftMs / totalDurationMs;
    const clampedFraction = Math.max(0, Math.min(1, fraction));
    progressBar.style.width = `${(clampedFraction * 100).toFixed(2)}%`;
  };

  updateTimer();
  countdownInterval = setInterval(updateTimer, 1000);
}

// --- Webauth Events from Background Worker ---

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (!msg || (sender && sender.id !== chrome.runtime.id)) return;
  if (msg.type === "WEBAUTH_COMPLETE" && msg.success) {
    isWebauthPending = false;
    serverInput.disabled = false;
    webauthLaunchBtn.disabled = false;
    webauthWaiting.style.display = "none";
    showError(null);
    setDashboardMeta(msg.server, msg.username);
    startCountdown(msg.validAfter, msg.validBefore);
    showScreen(dashboardScreen);
  } else if (msg.type === "WEBAUTH_ERROR") {
    isWebauthPending = false;
    serverInput.disabled = false;
    webauthLaunchBtn.disabled = false;
    webauthWaiting.style.display = "none";
    setHeaderStatus("neutral", "Signed out");
    showError(msg.error || "Authentication failed or timed out.");
  }
});

// --- Host Permission Check ---

async function checkHostPermission() {
  if (isWebauthPending) {
    return;
  }

  const reqId = ++permissionCheckId;
  const rawServer = serverInput.value.trim();
  if (!rawServer) {
    lastCheckedServer = rawServer;
    permissionContainer.style.display = "none";
    webauthContainer.style.display = "block";
    return;
  }

  let server;
  try {
    server = normalizeServerUrl(rawServer);
  } catch {
    lastCheckedServer = rawServer;
    permissionContainer.style.display = "none";
    webauthContainer.style.display = "block";
    return;
  }

  const hasPerm = await chrome.permissions.contains({ origins: [getOriginPattern(server)] });
  if (reqId !== permissionCheckId || isWebauthPending) {
    return;
  }

  lastCheckedServer = rawServer;
  if (!hasPerm) {
    permissionContainer.style.display = "block";
    webauthContainer.style.display = "none";
  } else {
    permissionContainer.style.display = "none";
    webauthContainer.style.display = "block";
  }
}

// --- Form State Helper ---

function resetFormToLoginState() {
  stopCountdown();
  isWebauthPending = false;
  serverInput.disabled = false;
  permissionContainer.style.display = "none";
  webauthContainer.style.display = "block";
  webauthWaiting.style.display = "none";
  webauthLaunchBtn.disabled = false;
  setHeaderStatus("neutral", "Signed out");
  showError(null);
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

  if (!isStandaloneWindow) {
    try {
      await openStandaloneAuthWindow({ server });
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
    await chrome.storage.local.set({ server });
    showError(null);
    await checkHostPermission();
  } catch (err) {
    showError(`Permission request failed: ${err.message}`);
  }
}

grantPermissionBtn.addEventListener("click", handleGrantPermission);

// --- Form Submit (Enter Key) ---

loginForm.addEventListener("submit", async (e) => {
  e.preventDefault();

  if (!isWebauthPending && serverInput.value.trim() !== lastCheckedServer) {
    if (permissionTimeout) {
      clearTimeout(permissionTimeout);
      permissionTimeout = null;
    }
    await checkHostPermission();
    if (permissionContainer.style.display !== "none") {
      return;
    }
  }

  if (permissionContainer.style.display !== "none") {
    await handleGrantPermission();
    return;
  }

  if (!isWebauthPending && !webauthLaunchBtn.disabled) {
    await handleWebauthLaunch();
  }
});

// --- Dashboard Actions ---

renewBtn.addEventListener("click", async () => {
  const serverText = metaServer.textContent.trim();
  const usernameText = metaUsername.textContent.trim();
  showError(null);

  if (serverText) {
    try {
      const permStatus = await ensureHostPermission(serverText);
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

  clearRenewFlash();
  renewBtn.disabled = true;
  logoutBtn.disabled = true;
  renewBtn.querySelector("span").textContent = "Renewing…";

  try {
    const response = await sendRuntimeMessage({ type: "RENEW" });
    renewBtn.disabled = false;
    logoutBtn.disabled = false;

    if (response && response.success) {
      showError(null);
      setDashboardMeta(response.server || serverText, response.username || usernameText);
      startCountdown(response.validAfter, response.validBefore);
      renewBtn.classList.add("btn-success-flash");
      renewBtn.querySelector("span").textContent = "Renewed";
      renewFlashTimeout = setTimeout(() => {
        clearRenewFlash();
      }, 1200);
    } else {
      clearRenewFlash();
      const errMsg = response ? response.error : "Session expired. Please sign in again.";
      const certExpired =
        !Number.isFinite(currentValidBefore * 1000 - Date.now()) ||
        currentValidBefore * 1000 <= Date.now();
      const shouldReauth = Boolean(response && response.requiresReauth) || certExpired;
      if (shouldReauth) {
        serverInput.value = serverText;
        resetFormToLoginState();
        await checkHostPermission();
        showScreen(loginScreen);
      }
      showError(errMsg);
    }
  } catch (err) {
    clearRenewFlash();
    renewBtn.disabled = false;
    logoutBtn.disabled = false;
    const errMsg = err.message || "Session expired. Please sign in again.";
    const certExpired =
      !Number.isFinite(currentValidBefore * 1000 - Date.now()) ||
      currentValidBefore * 1000 <= Date.now();
    if (certExpired) {
      serverInput.value = serverText;
      resetFormToLoginState();
      await checkHostPermission();
      showScreen(loginScreen);
    }
    showError(errMsg);
  }
});

logoutBtn.addEventListener("click", async () => {
  clearRenewFlash();
  showError(null);
  logoutBtn.disabled = true;
  renewBtn.disabled = true;
  try {
    await sendRuntimeMessage({ type: "LOGOUT" });
  } catch (err) {
    debugLog("LOGOUT message error:", err.message);
  } finally {
    logoutBtn.disabled = false;
    renewBtn.disabled = false;
  }

  stopCountdown();

  const data = await chrome.storage.local.get(["server"]);
  serverInput.value = data.server || "";
  resetFormToLoginState();
  await checkHostPermission();
  showScreen(loginScreen);
});

// --- Browser Sign-In Actions ---

async function handleWebauthLaunch() {
  showError(null);
  let server;
  try {
    server = normalizeServerUrl(serverInput.value);
  } catch (err) {
    showError(err.message);
    return;
  }

  let permStatus = "denied";
  try {
    permStatus = await ensureHostPermission(server);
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

  await chrome.storage.local.set({ server });

  isWebauthPending = true;
  serverInput.disabled = true;
  webauthLaunchBtn.disabled = true;
  webauthWaiting.style.display = "block";
  setHeaderStatus("info", "Waiting for login");

  try {
    const response = await sendRuntimeMessage({
      type: "START_WEBAUTH",
      server
    });

    if (response && response.success) {
      if (!response.pending && response.validBefore) {
        isWebauthPending = false;
        serverInput.disabled = false;
        webauthLaunchBtn.disabled = false;
        webauthWaiting.style.display = "none";
        setDashboardMeta(response.server || server, response.username || "");
        startCountdown(response.validAfter, response.validBefore);
        showScreen(dashboardScreen);
      }
      // If pending === true, wait for WEBAUTH_COMPLETE / WEBAUTH_ERROR broadcast.
    } else {
      isWebauthPending = false;
      serverInput.disabled = false;
      webauthLaunchBtn.disabled = false;
      webauthWaiting.style.display = "none";
      setHeaderStatus("neutral", "Signed out");
      showError(response ? response.error : "Authentication failed or timed out.");
    }
  } catch (err) {
    isWebauthPending = false;
    serverInput.disabled = false;
    webauthLaunchBtn.disabled = false;
    webauthWaiting.style.display = "none";
    setHeaderStatus("neutral", "Signed out");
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
  resetFormToLoginState();
  await checkHostPermission();
});

// --- Initialize / Get Status ---

async function init() {
  showScreen(loadingScreen);
  setHeaderStatus("neutral", "Checking…");

  serverInput.addEventListener("blur", () => {
    if (!isWebauthPending) {
      checkHostPermission();
    }
  });
  serverInput.addEventListener("input", () => {
    if (isWebauthPending) {
      return;
    }
    if (permissionTimeout) clearTimeout(permissionTimeout);
    permissionTimeout = setTimeout(checkHostPermission, 250);
  });

  let response = null;
  try {
    response = await sendRuntimeMessage({ type: "GET_STATUS" });
  } catch (err) {
    debugLog("Init status fetch failed:", err.message);
  }

  if (response && response.authenticated) {
    setDashboardMeta(response.server, response.username);
    startCountdown(response.validAfter, response.validBefore);
    showScreen(dashboardScreen);
    return;
  }

  const populateFields = async (server) => {
    serverInput.value = server || "";
    resetFormToLoginState();
    if (response && response.webauthPending) {
      isWebauthPending = true;
      serverInput.disabled = true;
      permissionContainer.style.display = "none";
      webauthContainer.style.display = "block";
      webauthLaunchBtn.disabled = true;
      webauthWaiting.style.display = "block";
      setHeaderStatus("info", "Waiting for login");
    } else {
      await checkHostPermission();
    }
    showScreen(loginScreen);
  };

  if (response && response.server) {
    await populateFields(response.server);
  } else {
    const data = await chrome.storage.local.get(["server"]);
    await populateFields(data.server);
  }
}

// Start the popup
init();
