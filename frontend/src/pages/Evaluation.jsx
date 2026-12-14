import { useEffect, useState } from 'react';
import Panel from '../components/Panel';
import EmptyState from '../components/EmptyState';
import StatTile from '../components/StatTile';
import FalseAlarmsChart from '../components/FalseAlarmsChart';
import { ENGINE_COLORS } from '../components/engineColors';
import { evaluationApi } from '../api/evaluation';
import { attackUrl, formatTimestamp } from '../api/format';

const ENGINES = ['original', 'current'];

function percent(part, whole) {
  return whole ? `${Math.round((100 * part) / whole)}%` : '—';
}

function EngineHeading({ engine, label, colSpan }) {
  return (
    <th className="num" colSpan={colSpan}>
      <span className="engine-swatch" style={{ background: ENGINE_COLORS[engine] }} aria-hidden="true" />
      {label}
    </th>
  );
}

export default function Evaluation() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    evaluationApi.results().then(setData).catch(setError);
  }, []);

  const header = (
    <div className="page-header">
      <div>
        <h1 className="page-header__title">Evaluation</h1>
        <p className="page-header__subtitle">
          How the original rules and the current engine score on the committed lab recordings
          {data ? `, generated ${formatTimestamp(data.generated)}` : ''}.
        </p>
      </div>
    </div>
  );

  if (error) {
    return (
      <>
        {header}
        <Panel>
          <EmptyState title="No evaluation results" body={error.detail || error.message} />
        </Panel>
      </>
    );
  }
  if (!data) return header;

  const { totals, engines } = data;
  const real = (engine) => totals[engine].alerts - totals[engine].false_positives;

  return (
    <div className="evaluation-page">
      {header}

      <div className="stat-grid">
        <StatTile
          label="Attacks detected"
          value={`${totals.current.detected} / ${totals.current.attacks}`}
          sub={`${engines.original}: ${totals.original.detected} / ${totals.original.attacks}`}
        />
        <StatTile
          label="Alerts that point at a real attack"
          value={percent(real('current'), totals.current.alerts)}
          sub={`${real('current')} of ${totals.current.alerts}; ${engines.original}: ${real('original')} of ${totals.original.alerts} (${percent(real('original'), totals.original.alerts)})`}
        />
        <StatTile
          label="False alarms"
          value={totals.current.false_positives}
          sub={`${engines.original}: ${totals.original.false_positives}`}
        />
      </div>

      <Panel title="Reading these numbers">
        <p className="evaluation-note">
          The original rules alert on every ping and every packet to an SSH or FTP port, so they
          fire throughout the recordings and overlap some attacks by chance. That is why they
          &ldquo;detect&rdquo; a few scans and password-guessing runs the current engine misses,
          while only {percent(real('original'), totals.original.alerts)} of their alerts point at
          a real attack. Each attack counts under the first ATT&amp;CK technique it was recorded
          to demonstrate. Method and full reports: <span className="mono">docs/evaluation/</span>.
        </p>
      </Panel>

      <Panel title="Attacks detected by ATT&CK technique">
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Technique</th>
                <th className="num">Attacks</th>
                {ENGINES.map((e) => <EngineHeading key={e} engine={e} label={engines[e]} />)}
              </tr>
            </thead>
            <tbody>
              {data.by_technique.map((row) => (
                <tr key={row.id}>
                  <td>
                    <a className="mono" href={attackUrl(row.id)} target="_blank" rel="noreferrer noopener">
                      {row.id}
                    </a>{' '}
                    <span className="cell-muted">{row.name}</span>
                  </td>
                  <td className="num mono">{row.attacks}</td>
                  {ENGINES.map((e) => <td key={e} className="num mono">{row[e]}</td>)}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      <Panel title="By recording">
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th rowSpan={2}>Recording</th>
                <th rowSpan={2} className="num">Attacks</th>
                {ENGINES.map((e) => (
                  <EngineHeading key={e} engine={e} label={engines[e]} colSpan={2} />
                ))}
              </tr>
              <tr>
                {ENGINES.flatMap((e) => [
                  <th key={`${e}-detected`} className="num">Detected</th>,
                  <th key={`${e}-false`} className="num">False alarms</th>,
                ])}
              </tr>
            </thead>
            <tbody>
              {data.by_recording.map((row) => (
                <tr key={row.recording}>
                  <td>{row.label}</td>
                  <td className="num mono">{row.attacks}</td>
                  {ENGINES.flatMap((e) => [
                    <td key={`${e}-detected`} className="num mono">{row[e].detected}</td>,
                    <td key={`${e}-false`} className="num mono">{row[e].false_positives}</td>,
                  ])}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      <Panel title="False alarms by rule">
        <FalseAlarmsChart rows={data.false_positives_by_rule} engines={engines} />
      </Panel>
    </div>
  );
}
