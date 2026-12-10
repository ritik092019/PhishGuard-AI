import React from 'react';
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts';
import { PieChart as PieChartIcon } from 'lucide-react';
import type { ThreatDistributionData } from '../../services/dashboardService';

interface ThreatDistributionChartProps {
  data: ThreatDistributionData | null;
  loading: boolean;
}

export const ThreatDistributionChart: React.FC<ThreatDistributionChartProps> = ({ data, loading }) => {
  const items = data?.items ?? [];
  const totalThreats = data?.total_threats ?? 0;
  const chartItems = items.filter((item) => item.count > 0);

  return (
    <section className="dash-card rounded-xl border p-5">
      <div className="flex items-center justify-between gap-2 mb-4">
        <div>
          <h2 className="text-base font-semibold tracking-tight">Threat distribution</h2>
          <p className="text-xs dash-muted mt-0.5">Breakdown of detected threats by vector</p>
        </div>
      </div>

      {loading ? (
        <div className="h-44 w-full animate-pulse rounded-lg bg-white/5" />
      ) : totalThreats === 0 ? (
        <div className="h-44 flex flex-col items-center justify-center rounded-lg border border-dashed dash-border text-center px-4">
          <PieChartIcon className="h-7 w-7 dash-muted mb-2 opacity-70" />
          <p className="text-sm font-medium">No threats categorized yet</p>
          <p className="text-xs dash-muted mt-1">
            Distribution across URL, Email, SMS, and QR vectors appears once threats are detected.
          </p>
        </div>
      ) : (
        <div className="flex flex-col sm:flex-row items-center gap-6">
          <div className="relative h-36 w-36 shrink-0">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={chartItems}
                  dataKey="count"
                  nameKey="label"
                  cx="50%"
                  cy="50%"
                  innerRadius={44}
                  outerRadius={64}
                  paddingAngle={2}
                  stroke="none"
                >
                  {chartItems.map((entry) => (
                    <Cell key={entry.key} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#121613',
                    borderColor: '#2a332d',
                    borderRadius: '8px',
                    fontSize: '12px',
                    color: '#f1f5f1',
                  }}
                  formatter={(value: number, name: string) => [`${value} threats`, name]}
                />
              </PieChart>
            </ResponsiveContainer>
            <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-xl font-bold leading-none">{totalThreats}</span>
              <span className="text-[11px] dash-muted mt-1">Threats</span>
            </div>
          </div>

          <ul className="w-full space-y-2.5">
            {items.map((item) => (
              <li key={item.key} className="flex items-center justify-between gap-3 text-sm">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span
                    className="h-2.5 w-2.5 rounded-full shrink-0"
                    style={{ backgroundColor: item.color }}
                  />
                  <span className="truncate">{item.label}</span>
                </div>
                <div className="flex items-center gap-2 shrink-0 tabular-nums">
                  <span className="text-xs dash-muted">({item.count})</span>
                  <span className="font-semibold w-12 text-right">{item.percentage}%</span>
                </div>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
};
