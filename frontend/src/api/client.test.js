import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api, ApiError, clearToken, describeError, setToken } from './client';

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

describe('describeError', () => {
  it('keeps a plain message', () => {
    expect(describeError(401, 'Invalid username or password')).toBe('Invalid username or password');
  });

  it('names each field of a validation error', () => {
    const detail = [
      { loc: ['body', 'new_password'], msg: 'String should have at least 12 characters' },
      { loc: ['body', 'username'], msg: 'Field required' },
    ];

    expect(describeError(422, detail)).toBe(
      'new_password: String should have at least 12 characters; username: Field required'
    );
  });

  it('falls back to the status for anything else', () => {
    expect(describeError(500, null)).toBe('Request failed (500)');
    expect(describeError(500, [])).toBe('Request failed (500)');
  });
});

describe('request', () => {
  it('sends the stored token', async () => {
    setToken('abc');
    const fetchMock = vi.fn(async () => jsonResponse(200, { ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    await api.get('/api/v1/system/status');

    expect(fetchMock.mock.calls[0][1].headers.Authorization).toBe('Bearer abc');
  });

  it('throws a readable ApiError for a validation error', async () => {
    vi.stubGlobal('fetch', async () =>
      jsonResponse(422, { detail: [{ loc: ['body', 'password'], msg: 'Field required' }] })
    );

    const error = await api.post('/api/v1/auth/register', {}).catch((e) => e);

    expect(error).toBeInstanceOf(ApiError);
    expect(error.status).toBe(422);
    expect(error.message).toBe('password: Field required');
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
