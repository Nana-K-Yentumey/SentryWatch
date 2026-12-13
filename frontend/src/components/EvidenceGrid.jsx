import DetailGrid from './DetailGrid';
import { formatEvidenceValue, humaniseKey } from '../api/format';

/** A behaviour detector's evidence as label/value rows. */
export default function EvidenceGrid({ evidence }) {
  const rows = Object.entries(evidence || {}).map(([key, value]) => [
    humaniseKey(key),
    formatEvidenceValue(value),
  ]);
  if (rows.length === 0) return <span className="cell-muted">No evidence recorded.</span>;
  return <DetailGrid rows={rows} />;
}
