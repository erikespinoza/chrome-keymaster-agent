// Keymaster Agent - Popup Logic

const DEBUG = false;

function debugLog(...args) {
  if (DEBUG) {
    console.log(...args);
  }
}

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
const eyeIcon = document.getElementById("eye-icon");

// MFA (TOTP) elements
const mfaContainer = document.getElementById("mfa-container");
const otpInput = document.getElementById("otp-input");
const switchToU2fBtn = document.getElementById("switch-to-u2f-btn");

// U2F elements
const u2fContainer = document.getElementById("u2f-container");
const switchToTotpBtn = document.getElementById("switch-to-totp-btn");
const u2fToggle = document.getElementById("u2f-toggle");

// Webauth elements
const webauthContainer = document.getElementById("webauth-container");
const webauthLaunchBtn = document.getElementById("webauth-launch-btn");
const webauthWaiting = document.getElementById("webauth-waiting");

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

let countdownInterval = null;
let currentValidBefore = 0; // Unix timestamp in seconds
let isMfaState = false;
let u2fAborted = false;
let availableBackends = [];

const isStandaloneWindow = new URLSearchParams(window.location.search).has("window");

function openStandaloneAuthWindow() {
  chrome.windows.create({
    url: chrome.runtime.getURL("popup.html?window=1"),
    type: "popup",
    width: 380,
    height: 540
  });
  window.close();
}

// Ring configuration
const RING_CIRCUMFERENCE = 477.5; // 2 * PI * r (76)
progressRing.style.strokeDasharray = `${RING_CIRCUMFERENCE} ${RING_CIRCUMFERENCE}`;

// --- URL, Permission & Fetch Helpers ---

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

function buildEndpointUrl(server, pathSuffix) {
  const normalized = normalizeServerUrl(server);
  const base = `${normalized}/`;
  const cleanSuffix = pathSuffix.replace(/^\/+/, "");
  return new URL(cleanSuffix, base).toString();
}

function getOriginPattern(server) {
  const normalized = normalizeServerUrl(server);
  return `${new URL(normalized).origin}/*`;
}

async function ensureHostPermission(server) {
  const originPattern = getOriginPattern(server);
  const alreadyGranted = await chrome.permissions.contains({ origins: [originPattern] });
  if (alreadyGranted) {
    return true;
  }
  if (!isStandaloneWindow) {
    chrome.storage.local.set({ server, username: usernameInput.value.trim() });
    openStandaloneAuthWindow();
    return false;
  }
  return await chrome.permissions.request({ origins: [originPattern] });
}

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
  [loadingScreen, loginScreen, dashboardScreen].forEach(s => {
    s.classList.remove("active");
  });
  screen.classList.add("active");
}

// --- Status/Error Message Helper ---

function showError(msg) {
  if (msg) {
    statusText.textContent = msg;
    statusMsg.style.display = "flex";
  } else {
    statusMsg.style.display = "none";
  }
}

// --- Password Visibility Toggle ---

togglePasswordBtn.addEventListener("click", () => {
  const isPassword = passwordInput.getAttribute("type") === "password";
  passwordInput.setAttribute("type", isPassword ? "text" : "password");

  if (isPassword) {
    eyeIcon.innerHTML = `
      <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/>
      <line x1="1" y1="1" x2="23" y2="23"/>
    `;
  } else {
    eyeIcon.innerHTML = `
      <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
      <circle cx="12" cy="12" r="3"/>
    `;
  }
});

// --- Real-time Countdown Timer ---

function startCountdown(validBeforeSec) {
  if (countdownInterval) clearInterval(countdownInterval);
  currentValidBefore = Number(validBeforeSec);

  const updateTimer = () => {
    const now = Date.now();
    const targetTime = currentValidBefore * 1000;
    const timeLeftMs = targetTime - now;

    if (!Number.isFinite(timeLeftMs) || timeLeftMs <= 0) {
      clearInterval(countdownInterval);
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

    const MAX_DURATION_MS = 16 * 3600 * 1000;
    const fraction = timeLeftMs / MAX_DURATION_MS;
    const clampedFraction = Math.max(0, Math.min(1, fraction));
    const offset = RING_CIRCUMFERENCE * (1 - clampedFraction);
    progressRing.style.strokeDashoffset = offset;
  };

  updateTimer();
  countdownInterval = setInterval(updateTimer, 1000);
}

// --- Webauth Events from Background Worker ---

chrome.runtime.onMessage.addListener((msg) => {
  if (msg.type === "WEBAUTH_COMPLETE" && msg.success) {
    webauthLaunchBtn.disabled = false;
    webauthWaiting.style.display = "none";
    metaServer.textContent = msg.server;
    metaUsername.textContent = msg.username;
    startCountdown(msg.validBefore);
    showScreen(dashboardScreen);
  } else if (msg.type === "WEBAUTH_ERROR") {
    webauthLaunchBtn.disabled = false;
    webauthWaiting.style.display = "none";
    showError(msg.error || "Authentication failed or timed out.");
  }
});

// --- Initialize / Get Status ---

let isWebauthSupported = false;
let probeTimeout = null;

function probeWebauthSupport(server) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage({ type: "PROBE_WEBAUTH", server }, (response) => {
      resolve(!!response && response.supported);
    });
  });
}

async function checkServerCapabilities() {
  const rawServer = serverInput.value.trim();
  if (!rawServer) {
    webauthContainer.style.display = "none";
    credentialsContainer.style.display = "block";
    loginBtn.style.display = "inline-flex";
    return;
  }

  let server;
  try {
    server = normalizeServerUrl(rawServer);
  } catch {
    webauthContainer.style.display = "none";
    credentialsContainer.style.display = "block";
    loginBtn.style.display = "inline-flex";
    return;
  }

  // Auto-probing only runs if host permission for this origin is already granted.
  const hasPerm = await chrome.permissions.contains({ origins: [getOriginPattern(server)] });
  if (!hasPerm) {
    webauthContainer.style.display = "none";
    credentialsContainer.style.display = "block";
    loginBtn.style.display = "inline-flex";
    return;
  }

  isWebauthSupported = await probeWebauthSupport(server);

  if (isWebauthSupported) {
    webauthContainer.style.display = "block";
    credentialsContainer.style.display = "none";
    loginBtn.style.display = "none";
  } else {
    webauthContainer.style.display = "none";
    credentialsContainer.style.display = "block";
    loginBtn.style.display = "inline-flex";
  }
}

function init() {
  showScreen(loadingScreen);

  // Load U2F toggle state and setup change listener
  chrome.storage.local.get(["u2fEnabled"]).then((data) => {
    u2fToggle.checked = data.u2fEnabled !== false;
  });

  u2fToggle.addEventListener("change", () => {
    chrome.storage.local.set({ u2fEnabled: u2fToggle.checked });
  });

  serverInput.addEventListener("blur", checkServerCapabilities);
  serverInput.addEventListener("input", () => {
    if (probeTimeout) clearTimeout(probeTimeout);
    probeTimeout = setTimeout(checkServerCapabilities, 500);
  });

  chrome.runtime.sendMessage({ type: "GET_STATUS" }, (response) => {
    if (response && response.authenticated) {
      metaServer.textContent = response.server;
      metaUsername.textContent = response.username;
      startCountdown(response.validBefore);
      showScreen(dashboardScreen);
    } else {
      const populateFields = (server, username) => {
        serverInput.value = server || "";
        usernameInput.value = username || "";
        resetFormToLoginState();
        if (response && response.webauthPending) {
          webauthContainer.style.display = "block";
          credentialsContainer.style.display = "none";
          loginBtn.style.display = "none";
          webauthLaunchBtn.disabled = true;
          webauthWaiting.style.display = "block";
        } else {
          checkServerCapabilities();
        }
        showScreen(loginScreen);
      };

      if (response && (response.server || response.username)) {
        populateFields(response.server, response.username);
      } else {
        chrome.storage.local.get(["server", "username"]).then((data) => {
          populateFields(data.server, data.username);
        });
      }
    }
  });
}

function resetFormToLoginState() {
  isMfaState = false;
  credentialsContainer.style.display = "block";
  passwordInput.required = true;
  mfaContainer.style.display = "none";
  otpInput.required = false;
  otpInput.value = "";
  u2fContainer.style.display = "none";
  loginBtn.style.display = "inline-flex";
  loginBtnText.textContent = "Connect & Authenticate";
  loginBtn.disabled = false;
  showError(null);
  u2fAborted = false;

  webauthWaiting.style.display = "none";
  webauthLaunchBtn.disabled = false;
}

function setToMfaState() {
  isMfaState = true;
  u2fAborted = true;
  credentialsContainer.style.display = "none";
  passwordInput.required = false;
  passwordInput.value = "";

  mfaContainer.style.display = "block";
  otpInput.required = true;
  otpInput.value = "";

  u2fContainer.style.display = "none";

  loginBtn.style.display = "inline-flex";
  loginBtnText.textContent = "Verify Security Code";
  loginBtn.disabled = false;

  const u2fEnabled = u2fToggle.checked;
  const hasU2f = availableBackends.includes("U2F") || availableBackends.includes("webauthn");
  switchToU2fBtn.style.display = u2fEnabled && hasU2f ? "block" : "none";

  otpInput.focus();
}

function setToU2fState() {
  isMfaState = true;
  u2fAborted = false;
  credentialsContainer.style.display = "none";
  passwordInput.required = false;
  passwordInput.value = "";

  mfaContainer.style.display = "none";
  otpInput.required = false;

  u2fContainer.style.display = "block";
  loginBtn.style.display = "none";

  const hasOtp =
    availableBackends.includes("TOTP") ||
    availableBackends.includes("SymantecVIP") ||
    availableBackends.includes("Okta2FA");
  switchToTotpBtn.style.display = hasOtp ? "block" : "none";
}

// --- WebAuthn Flow Implementation ---

async function doWebAuthn(server) {
  const beginURL = buildEndpointUrl(server, "webauthn/AuthBegin/");
  debugLog("Fetching WebAuthn challenge");
  const beginResp = await fetchWithTimeout(beginURL, {
    method: "GET",
    credentials: "include"
  });
  if (!beginResp.ok) {
    throw new Error(`Failed to get WebAuthn challenge: ${beginResp.status} ${beginResp.statusText}`);
  }
  const assertionData = await beginResp.json();

  if (u2fAborted) return;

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
      ? originalOptions.allowCredentials.map((cred) => ({
          type: cred.type,
          id: base64UrlToBuffer(cred.id)
        }))
      : [],
    userVerification: originalOptions.userVerification || "preferred",
    timeout: originalOptions.timeout || 60000
  };

  debugLog("Requesting security key assertion via WebAuthn API");
  const assertion = await navigator.credentials.get({ publicKey: parsedOptions });
  if (!assertion) {
    throw new Error("No hardware credentials assertion returned by browser");
  }

  if (u2fAborted) return;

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
  try {
    server = normalizeServerUrl(serverInput.value);
  } catch (err) {
    showError(err.message);
    return;
  }
  const username = usernameInput.value.trim();

  // Toolbar popups auto-close when the native WebAuthn/YubiKey dialog steals focus.
  if (!isStandaloneWindow) {
    chrome.storage.local.set({ server, username });
    openStandaloneAuthWindow();
    return;
  }

  setToU2fState();

  try {
    const success = await doWebAuthn(server);
    if (success && !u2fAborted) {
      chrome.runtime.sendMessage(
        {
          type: "FETCH_CERT",
          server,
          username
        },
        (response) => {
          if (response && response.success) {
            metaServer.textContent = server;
            metaUsername.textContent = username;
            startCountdown(response.validBefore);
            showScreen(dashboardScreen);
          } else {
            showError(response ? response.error : "Failed to generate certificate after security key validation.");
            resetFormToLoginState();
          }
        }
      );
    }
  } catch (err) {
    if (!u2fAborted) {
      showError(`Security key validation failed: ${err.message}`);
      const hasOtp =
        availableBackends.includes("TOTP") ||
        availableBackends.includes("SymantecVIP") ||
        availableBackends.includes("Okta2FA");
      if (hasOtp) {
        switchToTotpBtn.style.display = "block";
      } else {
        resetFormToLoginState();
      }
    }
  }
}

// --- Form Submissions ---

loginForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  showError(null);

  let server;
  try {
    server = normalizeServerUrl(serverInput.value);
  } catch (err) {
    showError(err.message);
    return;
  }
  const username = usernameInput.value.trim();

  if (!isMfaState) {
    let granted = false;
    try {
      granted = await ensureHostPermission(server);
    } catch (err) {
      showError(`Permission request failed: ${err.message}`);
      return;
    }
    if (!granted) {
      showError("Host permission is required to connect to this Keymaster server.");
      return;
    }

    const password = passwordInput.value;
    chrome.storage.local.set({ server, username });

    loginBtn.disabled = true;
    loginBtnText.textContent = "Authenticating...";

    chrome.runtime.sendMessage(
      {
        type: "LOGIN",
        server,
        username,
        password
      },
      (response) => {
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
              runWebAuthnFlow();
            } else if (hasOtp) {
              setToMfaState();
            } else {
              loginBtn.disabled = false;
              loginBtnText.textContent = "Connect & Authenticate";
              showError("Security Keys (U2F) is required by server, but disabled in settings.");
            }
          } else {
            passwordInput.value = "";
            metaServer.textContent = server;
            metaUsername.textContent = username;
            startCountdown(response.validBefore);
            showScreen(dashboardScreen);
          }
        } else {
          loginBtn.disabled = false;
          loginBtnText.textContent = "Connect & Authenticate";
          showError(response ? response.error : "Connection failed. Please check server URL and credentials.");
        }
      }
    );
  } else {
    const otpCode = otpInput.value.trim();
    if (!otpCode) {
      showError("Please enter the MFA security code.");
      return;
    }

    loginBtn.disabled = true;
    loginBtnText.textContent = "Verifying...";

    chrome.runtime.sendMessage(
      {
        type: "SUBMIT_MFA",
        otpCode
      },
      (response) => {
        if (response && response.success) {
          metaServer.textContent = server;
          metaUsername.textContent = username;
          startCountdown(response.validBefore);
          showScreen(dashboardScreen);
        } else {
          loginBtn.disabled = false;
          loginBtnText.textContent = "Verify Security Code";
          showError(response ? response.error : "Invalid MFA code. Please try again.");
        }
      }
    );
  }
});

// --- MFA Switch Toggles ---

switchToU2fBtn.addEventListener("click", () => {
  showError(null);
  runWebAuthnFlow();
});

switchToTotpBtn.addEventListener("click", () => {
  showError(null);
  setToMfaState();
});

// --- Dashboard actions ---

renewBtn.addEventListener("click", async () => {
  const originalText = renewBtn.querySelector("span").textContent;
  const serverText = metaServer.textContent.trim();
  if (serverText) {
    try {
      const granted = await ensureHostPermission(serverText);
      if (!granted) {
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

  chrome.runtime.sendMessage({ type: "RENEW" }, (response) => {
    renewBtn.disabled = false;
    renewBtn.querySelector("span").textContent = originalText;

    if (response && response.success) {
      startCountdown(response.validBefore);
      const originalBg = renewBtn.style.background;
      renewBtn.style.background = "var(--success)";
      setTimeout(() => {
        renewBtn.style.background = originalBg;
      }, 1000);
    } else {
      showError(response ? response.error : "Session expired. Please log in again.");
      resetFormToLoginState();
      showScreen(loginScreen);
    }
  });
});

logoutBtn.addEventListener("click", () => {
  logoutBtn.disabled = true;
  chrome.runtime.sendMessage({ type: "LOGOUT" }, () => {
    logoutBtn.disabled = false;
    if (countdownInterval) clearInterval(countdownInterval);

    chrome.storage.local.get(["server", "username"]).then((data) => {
      serverInput.value = data.server || "";
      usernameInput.value = data.username || "";
      resetFormToLoginState();
      showScreen(loginScreen);
    });
  });
});

// --- Webauth Actions ---

webauthLaunchBtn.addEventListener("click", async () => {
  showError(null);
  let server;
  try {
    server = normalizeServerUrl(serverInput.value);
  } catch (err) {
    showError(err.message);
    return;
  }
  const username = usernameInput.value.trim();

  if (!username) {
    showError("Please enter your Username first.");
    return;
  }

  let granted = false;
  try {
    granted = await ensureHostPermission(server);
  } catch (err) {
    showError(`Permission request failed: ${err.message}`);
    return;
  }
  if (!granted) {
    showError("Host permission is required to connect to this Keymaster server.");
    return;
  }

  chrome.storage.local.set({ server, username });

  webauthLaunchBtn.disabled = true;
  webauthWaiting.style.display = "block";

  chrome.runtime.sendMessage(
    {
      type: "START_WEBAUTH",
      server,
      username
    },
    (response) => {
      if (response && response.success) {
        if (!response.pending && response.validBefore) {
          webauthLaunchBtn.disabled = false;
          webauthWaiting.style.display = "none";
          metaServer.textContent = server;
          metaUsername.textContent = username;
          startCountdown(response.validBefore);
          showScreen(dashboardScreen);
        }
        // If pending === true, wait for WEBAUTH_COMPLETE / WEBAUTH_ERROR broadcast.
      } else {
        webauthLaunchBtn.disabled = false;
        webauthWaiting.style.display = "none";
        showError(response ? response.error : "Authentication failed or timed out.");
      }
    }
  );
});

// Start the popup
init();
