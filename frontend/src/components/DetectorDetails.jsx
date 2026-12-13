import DetailGrid from './DetailGrid';
import AttackLinks from './AttackLinks';
import SeverityBadge from './SeverityBadge';
import { attackIdsIn, describeDetectorParams, formatEvidenceValue, humaniseKey } from '../api/format';

/**
 * Read-only view of a built-in behaviour detector. Its logic and thresholds
 * are set in code, so the only change allowed here is switching it on or off.
 */
export default function DetectorDetails({ signature, onClose }) {
  const params = signature.params || {};
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {signature.description && <p style={{ margin: 0 }}>{signature.description}</p>}
      <DetailGrid
        rows={[
          ['Fires on', describeDetectorParams(params) || '—'],
          ['Severity', <SeverityBadge key="severity" severity={signature.severity} />],
          ['Category', signature.category],
          ['MITRE ATT&CK', <AttackLinks key="attck" ids={attackIdsIn(signature.reference)} />],
          ['Active', signature.enabled ? 'yes' : 'no'],
        ]}
      />
      <div>
        <div className="cell-muted" style={{ fontSize: 12, marginBottom: 8 }}>Thresholds</div>
        <DetailGrid
          rows={Object.entries(params).map(([key, value]) => [humaniseKey(key), formatEvidenceValue(value)])}
        />
      </div>
      <p className="cell-muted" style={{ margin: 0, fontSize: 12 }}>
        Built-in detector: switch it on or off from the list. Its logic and thresholds are set in
        code and documented in docs/DETECTIONS.md.
      </p>
      <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
        <button className="btn btn--ghost" onClick={onClose}>Close</button>
      </div>
    </div>
  );
}
