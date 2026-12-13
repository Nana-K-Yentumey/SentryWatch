import { attackUrl } from '../api/format';

/** MITRE ATT&CK technique IDs as links to their pages on attack.mitre.org. */
export default function AttackLinks({ ids }) {
  if (!ids || ids.length === 0) return '—';
  return (
    <span style={{ display: 'inline-flex', gap: 8, flexWrap: 'wrap', justifyContent: 'flex-end' }}>
      {ids.map((id) => (
        <a key={id} className="mono" href={attackUrl(id)} target="_blank" rel="noreferrer noopener">
          {id}
        </a>
      ))}
    </span>
  );
}
