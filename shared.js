// Keymaster Agent - Shared Helpers (ES Module)

export const DEBUG = false;

export function debugLog(...args) {
  if (DEBUG) {
    console.log(...args);
  }
}

export function normalizeServerUrl(rawServer) {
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

export function buildEndpointUrl(server, pathSuffix, queryParams = null) {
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

export function validateUsername(rawUsername) {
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

export function getOriginPattern(server) {
  const normalized = normalizeServerUrl(server);
  return `${new URL(normalized).origin}/*`;
}

export async function fetchWithTimeout(resource, options = {}) {
  const { timeout = 10000, ...fetchOptions } = options;
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeout);

  try {
    return await fetch(resource, {
      ...fetchOptions,
      signal: controller.signal
    });
  } catch (error) {
    if (error && error.name === "AbortError") {
      throw new Error(`Request timed out after ${Math.round(timeout / 1000)}s.`);
    }
    throw error;
  } finally {
    clearTimeout(id);
  }
}
