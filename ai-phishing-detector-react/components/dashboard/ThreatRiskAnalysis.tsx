import React from 'react';
import { AlertTriangle, ShieldAlert } from 'lucide-react';
import type { ScanEventRecord } from '../../services/dashboardService';
import { buildReportFromDashboardRecord } from '../../services/pdfReportService';
import { DownloadReportButton } from '../DownloadReportButton';
import { AnimatedProgressBar, AnimatedScoreRing } from '../motion/AnimatedMetrics';
import { formatSourceLabel, getRiskTone } from './formatters';

interface ThreatRiskAnalysisProps {
  record: ScanEventRecord | null;
  loading: boolean;
}

interface RiskMetricRow {
  label: string;
  value: number | null;
  unavailableHint: string;
}

export const ThreatRiskAnalysis: React.FC<ThreatRiskAnalysisProps> = ({ record, loading }) => {
  const score = record?.risk_score ?? null;
  const tone = getRiskTone(score);

  const metrics: RiskMetricRow[] = [
    {
      label: 'Domain reputation risk',
      value: record?.domain_reputation_risk ?? null,
      unavailableHint: 'Unavailable for this scan type',
    },
    {
      label: 'URL structure risk',
      value: record?.url_structure_risk ?? null,
      unavailableHint: 'Unavailable (no URL analyzed)',
    },
    {
      label: 'Brand impersonation risk',
      value: record?.brand_impersonation_risk ?? null,
      unavailableHint: 'Unavailable',
    },
    {
      label: 'ML phishing score',
      value: record?.ml_phishing_score ?? null,
      unavailableHint: 'Unavailable (AI/heuristic scan only)',
    },
  ];

  const indicators = record?.indicators ?? [];

  return (
    <section className="dash-card rounded-xl border p-5 flex flex-col justify-between">
      <div>
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0">
            <span className="text-xs font-medium uppercase tracking-wider dash-muted">
              Threat risk score
            </span>
            {loading ? (
              <div className="mt-2 h-9 w-28 animate-pulse rounded bg-white/10" />
            ) : (
              <div className="mt-1 flex items-baseline gap-1.5">
                <span className="text-3xl font-bold tracking-tight" style={{ color: tone.color }}>
                  {score !== null ? Math.round(score) : 'N/A'}
                </span>
                {score !== null && <span className="text-lg font-semibold dash-muted">/ 100</span>}
              </div>
            )}
            <p className="mt-1 text-sm font-medium" style={{ color: tone.color }}>
              {record ? tone.label : 'No scan selected'}
            </p>
            {record && (
              <p className="mt-1.5 text-xs dash-muted truncate" title={record.target}>
                Inspecting ({formatSourceLabel(record.source)}):{' '}
                <span className="font-mono text-white/90">{record.target}</span>
              </p>
            )}
          </div>

          <AnimatedScoreRing score={score} color={tone.color} size={80} radius={32} />
        </div>

        {loading ? (
          <div className="mt-6 space-y-4">
            {[1, 2, 3, 4].map((i) => (
              <div key={i} className="h-7 animate-pulse rounded bg-white/5" />
            ))}
          </div>
        ) : !record ? (
          <div className="mt-6 rounded-lg border border-dashed dash-border p-5 text-center">
            <ShieldAlert className="mx-auto h-6 w-6 dash-muted mb-2 opacity-70" />
            <p className="text-sm font-medium">No threat analysis available yet</p>
            <p className="text-xs dash-muted mt-1">
              Perform a scan or select a record from Recent Events or Scan History to view its detailed risk breakdown.
            </p>
          </div>
        ) : (
          <div className="mt-6 space-y-4">
            {metrics.map((metric) => {
              const barTone = getRiskTone(metric.value);
              const pct = metric.value !== null ? Math.max(0, Math.min(100, metric.value)) : 0;
              return (
                <div key={metric.label}>
                  <div className="flex items-center justify-between gap-2 text-xs mb-1.5">
                    <span className="font-medium">{metric.label}</span>
                    {metric.value !== null ? (
                      <span className="font-semibold tabular-nums">
                        {Math.round(metric.value)}/100
                      </span>
                    ) : (
                      <span className="dash-muted italic">{metric.unavailableHint}</span>
                    )}
                  </div>
                  {metric.value !== null ? (
                    <AnimatedProgressBar percentage={pct} barClass={barTone.barClass} />
                  ) : (
                    <div className="h-2 w-full overflow-hidden rounded-full bg-white/10" />
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      <div className="mt-6 pt-4 border-t dash-border">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <h3 className="text-sm font-semibold">Detected indicators</h3>
          {record && (
            <DownloadReportButton
              compact
              getReportData={() => buildReportFromDashboardRecord(record)}
            />
          )}
        </div>
        {!record ? (
          <p className="text-xs dash-muted">Select a scan record to inspect risk indicators.</p>
        ) : indicators.length === 0 ? (
          <p className="text-xs dash-muted">
            {record.explanation
              ? record.explanation
              : 'No specific phishing indicators flagged for this scan.'}
          </p>
        ) : (
          <ul className="space-y-2.5">
            {indicators.slice(0, 6).map((indicator, idx) => (
              <li key={`${idx}-${indicator}`} className="flex items-start gap-2.5 text-xs">
                <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400 mt-0.5" />
                <span className="leading-relaxed">{indicator}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
};
