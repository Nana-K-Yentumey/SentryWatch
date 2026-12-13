export const SEVERITY_META = {
  low: { label: 'Low', color: 'var(--sev-low)', bg: 'var(--sev-low-bg)' },
  medium: { label: 'Medium', color: 'var(--sev-medium)', bg: 'var(--sev-medium-bg)' },
  high: { label: 'High', color: 'var(--sev-high)', bg: 'var(--sev-high-bg)' },
  critical: { label: 'Critical', color: 'var(--sev-critical)', bg: 'var(--sev-critical-bg)' },
};

export const STATUS_META = {
  new: { label: 'New', color: 'var(--status-new)' },
  acknowledged: { label: 'Acknowledged', color: 'var(--status-ack)' },
  resolved: { label: 'Resolved', color: 'var(--status-resolved)' },
  false_positive: { label: 'False positive', color: 'var(--status-false)' },
};

export function formatTimestamp(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatRelativeTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const diffMs = Date.now() - d.getTime();
  const sec = Math.floor(diffMs / 1000);
  if (sec < 5) return 'just now';
  if (sec < 60) return `${sec}s ago`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h ago`;
  const days = Math.floor(hr / 24);
  return `${days}d ago`;
}

export function formatDuration(seconds) {
  if (seconds == null) return '—';
  const s = Math.floor(seconds);
  const days = Math.floor(s / 86400);
  const hrs = Math.floor((s % 86400) / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  if (days > 0) return `${days}d ${hrs}h ${mins}m`;
  if (hrs > 0) return `${hrs}h ${mins}m ${secs}s`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

export function formatNumber(n) {
  if (n == null) return '—';
  return n.toLocaleString();
}

const ATTCK_ID = /T\d{4}(?:\.\d{3})?/g;

/** ATT&CK technique IDs mentioned in a piece of text, e.g. a rule reference. */
export function attackIdsIn(text) {
  return text ? [...new Set(text.match(ATTCK_ID) || [])] : [];
}

/** The MITRE ATT&CK page for a technique ID such as T1110.001. */
export function attackUrl(id) {
  return `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;
}

const THRESHOLD_NOUNS = {
  min_ports: 'ports',
  min_hosts: 'hosts',
  min_connections: 'connections',
};

/**
 * A behaviour detector's thresholds in plain words, e.g.
 * "15+ ports in 10 s, at most 50% connected".
 */
export function describeDetectorParams(params) {
  if (!params) return '';
  const parts = [];
  const countKey = Object.keys(THRESHOLD_NOUNS).find((k) => k in params);
  if (countKey) {
    const window = params.window_seconds != null ? ` in ${params.window_seconds} s` : '';
    parts.push(`${params[countKey]}+ ${THRESHOLD_NOUNS[countKey]}${window}`);
  }
  if (params.max_established_share != null) {
    parts.push(`at most ${Math.round(params.max_established_share * 100)}% connected`);
  }
  if (Array.isArray(params.ports)) {
    parts.push(`ports ${params.ports.join(', ')}`);
  }
  return parts.join(', ');
}

/** "distinct_ports" -> "Distinct ports", "window_s" -> "Window (s)". */
export function humaniseKey(key) {
  const label = key.replace(/_s$/, ' (s)').replace(/_/g, ' ');
  return label.charAt(0).toUpperCase() + label.slice(1);
}

/** Show an evidence value compactly: lists joined, booleans as yes/no. */
export function formatEvidenceValue(value) {
  if (Array.isArray(value)) return value.join(', ');
  if (typeof value === 'boolean') return value ? 'yes' : 'no';
  if (typeof value === 'number' && !Number.isInteger(value)) return String(Math.round(value * 100) / 100);
  if (value !== null && typeof value === 'object') return JSON.stringify(value);
  return value == null ? '—' : String(value);
}
