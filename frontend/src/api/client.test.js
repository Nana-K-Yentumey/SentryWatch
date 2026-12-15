import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api, clearToken, setToken } from './client';

function jsonResponse(status, body) {
  return {
    status,
    ok: status >= 200 && status < 300,
    headers: { get: () => 'application/json' },
    json: async () => body,
    text: async () => JSON.stringify(body),
  };
}

beforeEach(() => {
  const store = new Map();
  vi.stubGlobal('localStorage', {
    getItem: (key) => (store.has(key) ? store.get(key) : null),
    setItem: (key, value) => store.set(key, String(value)),
    removeItem: (key) => store.delete(key),
  });
  vi.stubGlobal('window', {
    location: { origin: 'http://localhost:5173' },
    dispatchEvent: vi.fn(),
  });
  vi.stubGlobal('CustomEvent', class {
    constructor(type) {
      this.type = type;
    }
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('request', () => {
  it('sends the stored token', async () => {
    setToken('abc');
    const fetchMock = vi.fn(async () => jsonResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    await api.get('/api/v1/system/status');

    expect(fetchMock.mock.calls[0][1].headers.Authorization).toBe('Bearer abc');
  });

  it('ends the session when a logged-in request is refused', async () => {
    setToken('expired');
    vi.stubGlobal('fetch', async () => jsonResponse(401, { detail: 'Invalid or expired token' }));

    await expect(api.get('/api/v1/auth/me')).rejects.toMatchObject({ status: 401 });

    expect(localStorage.getItem('ids_auth_token')).toBeNull();
    expect(window.dispatchEvent).toHaveBeenCalledOnce();
  });

  it("doesn't announce a failed login as an ended session", async () => {
    clearToken();
    vi.stubGlobal('fetch', async () => jsonResponse(401, { detail: 'Invalid username or password' }));

    await expect(api.post('/api/v1/auth/login', {})).rejects.toMatchObject({ status: 401 });

    expect(window.dispatchEvent).not.toHaveBeenCalled();
  });

  it('explains an unreachable backend', async () => {
    vi.stubGlobal('fetch', async () => {
      throw new TypeError('Failed to fetch');
    });

    const error = await api.get('/api/v1/system/status').catch((e) => e);

    expect(error.status).toBe(0);
    expect(error.message).toMatch(/Can't reach the IDS backend/);
  });
});
