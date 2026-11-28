/**
 * SecureCloud - Resilient Centralized API Client
 * Uses session-bound token storage to ensure login page appears on every fresh browser visit.
 */

// The API is always same-origin: in production FastAPI serves the SPA, and in
// development the Vite dev server proxies /api to the backend (vite.config.js).
// Set VITE_API_BASE_URL only when hosting the frontend separately from the API.
const configuredBase = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '');
// Loopback values (e.g. a leftover http://127.0.0.1:8000 in frontend/.env) are ignored:
// they break whenever the app is opened from another origin, and the dev proxy covers them.
const isLoopback = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/i.test(configuredBase);
export const API_BASE_URL = isLoopback ? '' : configuredBase;

export async function apiClient(endpoint, options = {}) {
  const token = sessionStorage.getItem('sc_token') || localStorage.getItem('sc_token');
  const headers = options.headers ? { ...options.headers } : {};

  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  // Set Content-Type to application/json only if body is NOT FormData
  if (!(options.body instanceof FormData) && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }

  const url = endpoint.startsWith('http') ? endpoint : `${API_BASE_URL}${endpoint}`;
  try {
    return await _fetchSingle(url, options, headers, endpoint);
  } catch (err) {
    if (!err.status) {
      err.message = 'Cannot reach the SecureCloud server. Check your connection and try again.';
    }
    throw err;
  }
}

async function _fetchSingle(url, options, headers, originalEndpoint = '') {
  const res = await fetch(url, {
    ...options,
    headers
  });

  const isAuthAction = originalEndpoint.includes('/auth/') && !originalEndpoint.endsWith('/auth/me');
  const isPublicAction = originalEndpoint.includes('/shares/public') || originalEndpoint.includes('/confidential/');

  if (res.status === 401 && !isAuthAction && !isPublicAction) {
    sessionStorage.removeItem('sc_token');
    sessionStorage.removeItem('sc_user');
    localStorage.removeItem('sc_token');
    localStorage.removeItem('sc_user');
    window.dispatchEvent(new CustomEvent('auth:unauthorized'));
    const err = new Error('Your session has expired. Please log in again.');
    err.status = 401;
    throw err;
  }

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const errorMsg = data.detail || data.message || `Request failed with status ${res.status}`;
    const err = new Error(errorMsg);
    err.status = res.status;
    throw err;
  }

  return data;
}
