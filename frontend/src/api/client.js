// The API's address. Builds served next to the API (the Docker image) set
// VITE_API_BASE_URL to "" so requests go to the page's own address.
const DEFAULT_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? 'http://localhost:8000';
const TOKEN_KEY = 'ids_auth_token';

function getBaseUrl() {
  return localStorage.getItem('ids_api_base_url') || DEFAULT_BASE_URL;
}

export function setBaseUrl(url) {
  localStorage.setItem('ids_api_base_url', url);
}

export function getApiBaseUrl() {
  return getBaseUrl();
}

export function getToken() {
  if (__DEMO__) return 'demo'; // visitors are always signed in
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token) {
  localStorage.setItem(TOKEN_KEY, token);
}

export function clearToken() {
  localStorage.removeItem(TOKEN_KEY);
}

/**
 * A readable message for a failed request.
 *
 * FastAPI sends most errors as a string, but validation errors (422) as a
 * list of problems, each naming its field: those become "field: problem".
 */
export function describeError(status, detail) {
  if (typeof detail === 'string' && detail) return detail;
  if (Array.isArray(detail) && detail.length) {
    return detail
      .map((problem) => {
        const field = (problem?.loc || []).filter((part) => part !== 'body').join('.');
        const message = problem?.msg || 'invalid value';
        return field ? `${field}: ${message}` : message;
      })
      .join('; ');
  }
  return `Request failed (${status})`;
}

class ApiError extends Error {
  constructor(message, status, detail) {
    super(message);
    this.status = status;
    this.detail = detail;
  }
}

async function request(path, { method = 'GET', params, body } = {}) {
  if (__DEMO__) {
    const { demoRequest } = await import('../demo');
    try {
      return await demoRequest(method, path, params, body);
    } catch (e) {
      throw new ApiError(e.status ? describeError(e.status, e.detail) : e.message, e.status ?? 0, e.detail);
    }
  }

  const base = getBaseUrl().replace(/\/$/, '');
  // An empty base means the page's own address.
  const url = new URL(`${base}${path}`, window.location.origin);

  if (params) {
    Object.entries(params).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== '') {
        url.searchParams.set(key, value);
      }
    });
  }

  const headers = {};
  if (body) headers['Content-Type'] = 'application/json';
  const token = getToken();
  if (token) headers['Authorization'] = `Bearer ${token}`;

  let res;
  try {
    res = await fetch(url.toString(), {
      method,
      headers: Object.keys(headers).length ? headers : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError(
      `Can't reach the IDS backend at ${base}. Check that the server is running and the API URL is correct.`,
      0,
      null
    );
  }

  if (res.status === 401) {
    const wasLoggedIn = !!token;
    clearToken();
    // Don't fire for the login attempt itself (no token was set yet) -
    // only when a previously-authenticated session gets rejected.
    if (wasLoggedIn) {
      window.dispatchEvent(new CustomEvent('auth:unauthorized'));
    }
  }

  if (res.status === 204) {
    return null;
  }

  const isJson = res.headers.get('content-type')?.includes('application/json');
  const data = isJson ? await res.json().catch(() => null) : await res.text();

  if (!res.ok) {
    const detail = isJson ? data?.detail : data;
    throw new ApiError(describeError(res.status, detail), res.status, detail);
  }

  return data;
}

export const api = {
  get: (path, params) => request(path, { method: 'GET', params }),
  post: (path, body, params) => request(path, { method: 'POST', body, params }),
  put: (path, body) => request(path, { method: 'PUT', body }),
  patch: (path, body) => request(path, { method: 'PATCH', body }),
  delete: (path) => request(path, { method: 'DELETE' }),
};

export { ApiError };
