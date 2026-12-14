import { useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ENGINE_COLORS } from './engineColors';


const ROW_HEIGHT = 34;

function ChartTooltip({ active, payload, label, engines }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="chart-tooltip">
      <div className="chart-tooltip__title">{label}</div>
      {payload.map((entry) => (
        <div key={entry.dataKey} className="chart-tooltip__row">
          <span className="chart-tooltip__swatch" style={{ background: entry.color }} />
          <span>{engines[entry.dataKey]}</span>
          <span className="mono chart-tooltip__value">{entry.value}</span>
        </div>
      ))}
    </div>
  );
}

/**
 * False-positive alerts per rule, original rules against the current engine,
 * as horizontal bars, busiest rule first, with a table view.
 */
export default function FalseAlarmsChart({ rows, engines }) {
  const [asTable, setAsTable] = useState(false);
  const order = ['original', 'current'];

  return (
    <div>
      <div className="chart-toolbar">
        <button className="btn btn--ghost btn--sm" onClick={() => setAsTable((v) => !v)}>
          {asTable ? 'Show chart' : 'Show as table'}
        </button>
      </div>
      {asTable ? (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Rule</th>
                {order.map((key) => <th key={key} className="num">{engines[key]}</th>)}
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.rule}>
                  <td>{row.rule}</td>
                  {order.map((key) => <td key={key} className="num mono">{row[key]}</td>)}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <ResponsiveContainer width="100%" height={rows.length * ROW_HEIGHT + 60}>
          <BarChart
            data={rows}
            layout="vertical"
            margin={{ top: 4, right: 24, bottom: 4, left: 8 }}
            barGap={2}
            barCategoryGap="22%"
          >
            <CartesianGrid horizontal={false} stroke="var(--border)" />
            <XAxis
              type="number"
              allowDecimals={false}
              tick={{ fill: 'var(--text-tertiary)', fontSize: 11 }}
              axisLine={{ stroke: 'var(--border-bright)' }}
              tickLine={false}
            />
            <YAxis
              type="category"
              dataKey="rule"
              width={200}
              tick={{ fill: 'var(--text-secondary)', fontSize: 12 }}
              axisLine={false}
              tickLine={false}
            />
            <Tooltip
              content={<ChartTooltip engines={engines} />}
              cursor={{ fill: 'rgba(255,255,255,0.04)' }}
            />
            <Legend
              verticalAlign="top"
              align="left"
              height={28}
              iconType="square"
              itemSorter={null}
              formatter={(key) => <span style={{ color: 'var(--text-secondary)' }}>{engines[key]}</span>}
            />
            {order.map((key) => (
              <Bar
                key={key}
                dataKey={key}
                fill={ENGINE_COLORS[key]}
                radius={[0, 4, 4, 0]}
                maxBarSize={12}
                isAnimationActive={false}
              />
            ))}
          </BarChart>
        </ResponsiveContainer>
      )}
    </div>
  );
}
