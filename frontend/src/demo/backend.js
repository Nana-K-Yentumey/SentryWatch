/**
 * Answers the dashboard's API calls in the browser, for the demo on GitHub
 * Pages. The data is what the real API returns after replaying the lab
 * recordings (python -m app.cli export-demo). Changes are kept in memory, so
 * reloading the page starts afresh.
 */

const LIVE_ONLY =
  "This demo runs entirely in your browser, so there's no network to watch. Run the Docker demo or a sensor for the real engine.";

export class DemoError extends Error {
  constructor(status, detail) {
    super(typeof detail === 'string' ? detail : `Request failed (${status})`);
    this.status = status;
    this.detail = detail;
  }
}

const notFound = (what) => new DemoError(404, `${what} not found`);

function isIpAddress(text) {
  const parts = text.split('.');
  if (parts.length === 4) {
    return parts.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
  }
  try {
    return text.includes(':') && Boolean(new URL(`http://[${text}]/`));
  } catch {
    return false;
  }
}

function paginate(rows, params, key) {
  const page = Number(params.page) || 1;
  const pageSize = Number(params.page_size) || 50;
  const start = (page - 1) * pageSize;
  return { total: rows.length, page, page_size: pageSize, [key]: rows.slice(start, start + pageSize) };
}

const isSet = (value) => value !== undefined && value !== null && value !== '';

function countBy(rows, keyOf) {
  const counts = new Map();
  for (const row of rows) counts.set(keyOf(row), (counts.get(keyOf(row)) || 0) + 1);
  return [...counts].sort((a, b) => b[1] - a[1]).slice(0, 10);
}

/**
 * @param {object} data Contents of demo-data.json
 * @returns {(method: string, path: string, params?: object, body?: object) => any}
 *   Returns the response body, or throws a DemoError with the API's status and detail
 */
export function createDemoBackend(data) {
  // Copied, so the caller's data is never changed.
  const state = structuredClone(data);
  let blocked = [];

  const findAlert = (id) => {
    const alert = state.alerts.find((a) => a.id === id);
    if (!alert) throw notFound('Alert');
    return alert;
  };
  const findSignature = (id) => {
    const signature = state.signatures.find((s) => s.id === id);
    if (!signature) throw notFound('Signature');
    return signature;
  };
  const checkRule = (rule, id) => {
    if (state.signatures.some((s) => s.name === rule.name && s.id !== id)) {
      throw new DemoError(400, `Signature with name '${rule.name}' already exists`);
    }
    if (rule.pattern) {
      try {
        new RegExp(rule.pattern);
      } catch (e) {
        throw new DemoError(422, [{ loc: ['body', 'pattern'], msg: `Invalid regex pattern: ${e.message}` }]);
      }
    }
  };
  const editable = (signature) => {
    if (signature.kind === 'behaviour') {
      throw new DemoError(
        409,
        'This is a built-in behaviour detector: it can be switched on or off, but not edited or deleted'
      );
    }
    return signature;
  };

  const routes = [
    ['GET', '/auth/me', () => ({ id: 'demo', username: 'demo', is_active: true })],

    ['GET', '/system/status', () => ({
      ...state.status,
      signatures_loaded: state.signatures.filter((s) => s.enabled && s.kind === 'content').length,
    })],
    ['GET', '/system/network', () => state.network],
    ['GET', '/system/config', () => state.config],
    ['POST', '/system/detection/:action', () => { throw new DemoError(503, LIVE_ONLY); }],
    ['POST', '/system/signatures/reload', () => { throw new DemoError(503, LIVE_ONLY); }],

    ['GET', '/evaluation', () => state.evaluation],

    ['GET', '/alerts/', ({ params }) => {
      const rows = state.alerts.filter((a) =>
        ['severity', 'status', 'source_ip', 'dest_ip'].every((f) => !isSet(params[f]) || a[f] === params[f])
      );
      return paginate(rows, params, 'alerts');
    }],
    ['GET', '/alerts/stats', () => {
      const count = (field, value) => state.alerts.filter((a) => a[field] === value).length;
      const today = new Date().toISOString().slice(0, 10);
      return {
        total_alerts: state.alerts.length,
        new_alerts: count('status', 'new'),
        critical_alerts: count('severity', 'critical'),
        high_alerts: count('severity', 'high'),
        medium_alerts: count('severity', 'medium'),
        low_alerts: count('severity', 'low'),
        alerts_today: state.alerts.filter((a) => a.timestamp.startsWith(today)).length,
        top_source_ips: countBy(state.alerts, (a) => a.source_ip).map(([ip, n]) => ({ ip, count: n })),
        top_signatures: countBy(state.alerts, (a) => a.signature_id).map(([id, n]) => ({
          id,
          name: state.alerts.find((a) => a.signature_id === id).signature_name,
          count: n,
        })),
      };
    }],
    ['POST', '/alerts/cleanup', ({ params }) => {
      const days = Number(params.days);
      const cutoff = Date.now() - days * 86_400_000;
      const before = state.alerts.length;
      state.alerts = state.alerts.filter((a) => Date.parse(a.timestamp) >= cutoff);
      return { deleted: before - state.alerts.length, days_threshold: days };
    }],
    ['GET', '/alerts/:id', ({ id }) => findAlert(id)],
    ['PATCH', '/alerts/:id/status', ({ id, body }) => Object.assign(findAlert(id), { status: body.status })],
    ['DELETE', '/alerts/:id', ({ id }) => {
      findAlert(id);
      state.alerts = state.alerts.filter((a) => a.id !== id);
      return null;
    }],

    ['GET', '/signatures/', ({ params }) => {
      const search = (params.search || '').toLowerCase();
      const rows = state.signatures.filter(
        (s) =>
          (!isSet(params.enabled) || String(s.enabled) === String(params.enabled)) &&
          (!isSet(params.severity) || s.severity === params.severity) &&
          (!isSet(params.category) || s.category === params.category) &&
          (!search || `${s.name}\n${s.description || ''}`.toLowerCase().includes(search))
      );
      return paginate(rows, params, 'signatures');
    }],
    ['GET', '/signatures/categories', () => ({
      categories: [...new Set(state.signatures.map((s) => s.category).filter(Boolean))],
    })],
    ['GET', '/signatures/:id', ({ id }) => findSignature(id)],
    ['POST', '/signatures/', ({ body }) => {
      checkRule(body);
      const now = new Date().toISOString();
      const signature = { ...body, id: crypto.randomUUID(), kind: 'content', params: null, created_at: now, updated_at: now };
      state.signatures.push(signature);
      state.signatures.sort((a, b) => a.name.localeCompare(b.name));
      return signature;
    }],
    ['PUT', '/signatures/:id', ({ id, body }) => {
      const signature = editable(findSignature(id));
      checkRule({ ...signature, ...body }, id);
      return Object.assign(signature, body, { updated_at: new Date().toISOString() });
    }],
    ['POST', '/signatures/:id/toggle', ({ id }) => {
      const signature = findSignature(id);
      return Object.assign(signature, { enabled: !signature.enabled });
    }],
    ['DELETE', '/signatures/:id', ({ id }) => {
      editable(findSignature(id));
      state.signatures = state.signatures.filter((s) => s.id !== id);
      // As the API does: a rule's alerts go with it.
      state.alerts = state.alerts.filter((a) => a.signature_id !== id);
      return null;
    }],

    ['GET', '/firewall/blocked', () => ({ total: blocked.length, blocked_ips: blocked })],
    ['POST', '/firewall/block', ({ body }) => {
      const ip = body.ip_address;
      if (!isIpAddress(ip)) {
        throw new DemoError(422, [{ loc: ['body', 'ip_address'], msg: 'Value error, Invalid IP address' }]);
      }
      if (blocked.some((b) => b.ip_address === ip)) throw new DemoError(409, `IP ${ip} is already blocked`);
      const entry = {
        id: crypto.randomUUID(),
        ip_address: ip,
        reason: body.reason || 'Manual block',
        alert_count: 0,
        blocked_at: new Date().toISOString(),
        expires_at: null,
      };
      blocked = [entry, ...blocked];
      return entry;
    }],
    ['DELETE', '/firewall/unblock/:id', ({ id }) => {
      if (!blocked.some((b) => b.ip_address === id)) throw new DemoError(404, `IP ${id} is not in the block list`);
      blocked = blocked.filter((b) => b.ip_address !== id);
      return { ip_address: id, status: 'unblocked', message: `IP ${id} has been unblocked` };
    }],
  ].map(([method, pattern, handler]) => ({
    method,
    pattern: new RegExp(`^/api/v1${pattern.replace(/:\w+/, '([^/]+)')}$`),
    handler,
  }));

  return function request(method, path, params = {}, body = {}) {
    for (const route of routes) {
      const match = route.method === method && path.match(route.pattern);
      if (match) {
        const id = match[1] && decodeURIComponent(match[1]);
        const result = route.handler({ id, params: params || {}, body: body || {} });
        // A copy, as a real response would be: later changes don't reach it.
        return result === null ? null : structuredClone(result);
      }
    }
    throw new DemoError(404, `The demo doesn't support ${method} ${path}`);
  };
}
