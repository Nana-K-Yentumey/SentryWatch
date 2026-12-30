import { beforeEach, describe, expect, it } from 'vitest';
import { createDemoBackend } from './backend';

const alert = (id, fields = {}) => ({
  id,
  signature_id: 'web',
  signature_name: 'XSS Attempt Detection',
  source_ip: '172.28.0.10',
  dest_ip: '172.28.0.20',
  severity: 'high',
  status: 'new',
  timestamp: '2026-12-14T10:00:00Z',
  ...fields,
});

const DATA = {
  status: { detection_running: false, packets_processed: 61007 },
  network: {},
  config: {},
  evaluation: { totals: { current: { detected: 30 } } },
  signatures: [
    { id: 'scan', name: 'Port scan', kind: 'behaviour', category: 'recon', severity: 'medium', enabled: true },
    { id: 'web', name: 'XSS Attempt Detection', kind: 'content', category: 'web', severity: 'high', enabled: true },
  ],
  alerts: [
    alert('a1'),
    alert('a2', { severity: 'critical' }),
    alert('a3', { signature_id: 'scan', signature_name: 'Port scan', source_ip: '172.28.0.30', severity: 'medium' }),
  ],
};

let request;
beforeEach(() => {
  request = createDemoBackend(DATA);
});

const status = (call) => {
  try {
    call();
  } catch (e) {
    return e.status;
  }
  return 'ok';
};

describe('alerts', () => {
  it('filters and pages like the API', () => {
    const high = request('GET', '/api/v1/alerts/', { severity: 'high', status: '', page: 1, page_size: 25 });
    expect(high.alerts.map((a) => a.id)).toEqual(['a1']);

    const second = request('GET', '/api/v1/alerts/', { page: 2, page_size: 2 });
    expect(second).toMatchObject({ total: 3, page: 2, page_size: 2 });
    expect(second.alerts.map((a) => a.id)).toEqual(['a3']);
  });

  it('counts statistics from the current alerts', () => {
    request('PATCH', '/api/v1/alerts/a1/status', undefined, { status: 'resolved' });
    request('DELETE', '/api/v1/alerts/a2');

    const stats = request('GET', '/api/v1/alerts/stats');

    expect(stats).toMatchObject({ total_alerts: 2, new_alerts: 1, critical_alerts: 0, high_alerts: 1 });
    expect(stats.top_source_ips[0]).toEqual({ ip: '172.28.0.10', count: 1 });
  });

  it('answers 404 for an alert that is gone', () => {
    expect(request('DELETE', '/api/v1/alerts/a1')).toBeNull();
    expect(status(() => request('GET', '/api/v1/alerts/a1'))).toBe(404);
  });

  it('cleans up old alerts', () => {
    expect(request('POST', '/api/v1/alerts/cleanup', { days: 365_000 }).deleted).toBe(0);
    expect(request('POST', '/api/v1/alerts/cleanup', { days: -365_000 }).deleted).toBe(3);
  });
});

describe('signatures', () => {
  it('searches and filters', () => {
    const names = (params) => request('GET', '/api/v1/signatures/', params).signatures.map((s) => s.name);

    expect(names({ search: 'xss' })).toEqual(['XSS Attempt Detection']);
    expect(names({ category: 'recon' })).toEqual(['Port scan']);
    request('POST', '/api/v1/signatures/web/toggle');
    expect(names({ enabled: 'false' })).toEqual(['XSS Attempt Detection']);
  });

  it('creates and edits rules, refusing duplicates and bad patterns', () => {
    const created = request('POST', '/api/v1/signatures/', undefined, { name: 'Mine', enabled: true });
    expect(request('PUT', `/api/v1/signatures/${created.id}`, undefined, { severity: 'low' }).severity).toBe('low');

    expect(status(() => request('POST', '/api/v1/signatures/', undefined, { name: 'Mine' }))).toBe(400);
    expect(status(() => request('POST', '/api/v1/signatures/', undefined, { name: 'Bad', pattern: '(' }))).toBe(422);
  });

  it('deletes a rule with its alerts, but not a built-in detector', () => {
    request('DELETE', '/api/v1/signatures/web');

    expect(request('GET', '/api/v1/alerts/').alerts.map((a) => a.id)).toEqual(['a3']);
    expect(status(() => request('DELETE', '/api/v1/signatures/scan'))).toBe(409);
  });
});

describe('firewall', () => {
  it('blocks and unblocks an address', () => {
    request('POST', '/api/v1/firewall/block', undefined, { ip_address: '172.28.0.10' });
    expect(request('GET', '/api/v1/firewall/blocked').total).toBe(1);
    expect(status(() => request('POST', '/api/v1/firewall/block', undefined, { ip_address: '172.28.0.10' }))).toBe(409);

    request('DELETE', '/api/v1/firewall/unblock/172.28.0.10');
    expect(request('GET', '/api/v1/firewall/blocked').total).toBe(0);
  });

  it.each(['999.1.1.1', '1.2.3', 'example.com', '1.2.3.4/24', ''])('refuses %j', (ip) => {
    expect(status(() => request('POST', '/api/v1/firewall/block', undefined, { ip_address: ip }))).toBe(422);
  });

  it('accepts IPv6, encoded in the path', () => {
    request('POST', '/api/v1/firewall/block', undefined, { ip_address: '2001:db8::1' });
    request('DELETE', `/api/v1/firewall/unblock/${encodeURIComponent('2001:db8::1')}`);
    expect(request('GET', '/api/v1/firewall/blocked').total).toBe(0);
  });
});

describe('the demo as a whole', () => {
  it('says why live detection is unavailable', () => {
    expect(() => request('POST', '/api/v1/system/detection/start')).toThrow(/no network to watch/);
  });

  it('starts afresh each time, leaving the loaded data unchanged', () => {
    request('DELETE', '/api/v1/alerts/a1');

    expect(DATA.alerts).toHaveLength(3);
    expect(createDemoBackend(DATA)('GET', '/api/v1/alerts/').total).toBe(3);
  });

  it('returns copies, so later changes do not alter an earlier response', () => {
    const before = request('GET', '/api/v1/alerts/a1');
    request('PATCH', '/api/v1/alerts/a1/status', undefined, { status: 'resolved' });

    expect(before.status).toBe('new');
  });
});
