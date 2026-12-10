import React from 'react';
import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Activity } from 'lucide-react';
import type { ActivityPeriod, ThreatActivityData } from '../../services/dashboardService';

interface ThreatActivityChartProps {
  data: ThreatActivityData | null;
  period: ActivityPeriod;
  onPeriodChange: (period: ActivityPeriod) => void;
  loading: boolean;
}

const PERIOD_OPTIONS: { key: ActivityPeriod; label: string }[] = [
  { key: 'daily', label: 'Daily' },
  { key: 'weekly', label: 'Weekly' },
  { key: 'monthly', label: 'Monthly' },
];

export const ThreatActivityChart: React.FC<ThreatActivityChartProps> = ({
  data,
  period,
  onPeriodChange,
  loading,
}) => {
  const points = data?.points ?? [];
  const hasActivity = (data?.total_in_period ?? 0) > 0;

  return (
    <section className="dash-card rounded-xl border p-5">
      <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
        <div>
          <h2 className="text-base font-semibold tracking-tight">Threat activity</h2>
          <p className="text-xs dash-muted mt-0.5">
            {data
              ? `${data.total_in_period} scans and ${data.threats_in_period} threats detected (${period})`
              : 'Scans and detected threats over time'}
          </p>
        </div>
        <div
          className="inline-flex items-center rounded-lg border p-0.5 dash-subsurface"
          role="tablist"
          aria-label="Threat activity timeframe"
        >
          {PERIOD_OPTIONS.map((opt) => {
            const active = period === opt.key;
            return (
              <button
                key={opt.key}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => onPeriodChange(opt.key)}
                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors ${
                  active
                    ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                    : 'dash-muted hover:text-white border border-transparent'
                }`}
              >
                {opt.label}
              </button>
            );
          })}
        </div>
      </div>

      {loading ? (
        <div className="h-60 w-full animate-pulse rounded-lg bg-white/5" />
      ) : !hasActivity ? (
        <div className="h-60 flex flex-col items-center justify-center rounded-lg border border-dashed dash-border text-center px-4">
          <Activity className="h-7 w-7 dash-muted mb-2 opacity-70" />
          <p className="text-sm font-medium">No scan activity recorded for this {period} window</p>
          <p className="text-xs dash-muted mt-1">
            Run a URL, QR, SMS, or extension scan to populate real-time activity trends.
          </p>
        </div>
      ) : (
        <>
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={points} margin={{ top: 10, right: 12, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.14)" vertical={false} />
                <XAxis
                  dataKey="label"
                  tick={{ fill: '#94a3b8', fontSize: 12 }}
                  axisLine={false}
                  tickLine={false}
                  interval={period === 'monthly' ? 4 : period === 'daily' ? 3 : 0}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: '#94a3b8', fontSize: 12 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#121613',
                    borderColor: '#2a332d',
                    borderRadius: '10px',
                    fontSize: '12px',
                    color: '#f1f5f1',
                  }}
                  labelFormatter={(_, payload) => payload?.[0]?.payload?.full_label || ''}
                />
                <Line
                  type="monotone"
                  dataKey="scans"
                  name="Scans"
                  stroke="#3b82f6"
                  strokeWidth={2.2}
                  dot={{ r: 3, fill: '#3b82f6', strokeWidth: 0 }}
                  activeDot={{ r: 5 }}
                />
                <Line
                  type="monotone"
                  dataKey="threats"
                  name="Threats detected"
                  stroke="#22c55e"
                  strokeWidth={2.2}
                  dot={{ r: 3, fill: '#22c55e', strokeWidth: 0 }}
                  activeDot={{ r: 5 }}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-3 flex items-center justify-center gap-6 text-xs">
            <span className="inline-flex items-center gap-2">
              <span className="h-2.5 w-2.5 rounded-full bg-blue-500" />
              Scans
            </span>
            <span className="inline-flex items-center gap-2">
              <span className="h-2.5 w-2.5 rounded-full bg-emerald-500" />
              Threats detected
            </span>
          </div>
        </>
      )}
    </section>
  );
};
