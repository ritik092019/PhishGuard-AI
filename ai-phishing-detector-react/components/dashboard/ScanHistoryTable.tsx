import React, { useState } from 'react';
import { ChevronDown, ChevronUp, Eye, Search, Table2 } from 'lucide-react';
import type { ScanEventRecord } from '../../services/dashboardService';
import { buildReportFromDashboardRecord } from '../../services/pdfReportService';
import type { XAIExplanation } from '../../types';
import { DownloadReportButton } from '../DownloadReportButton';
import { XAIExplanationSection } from '../XAIExplanationSection';
import { formatActionLabel, formatExactTimestamp, formatSourceLabel } from './formatters';

interface ScanHistoryTableProps {
  records: ScanEventRecord[];
  total: number;
  loading: boolean;
  search: string;
  scanType: string;
  verdict: string;
  source: string;
  selectedId: number | null;
  onSearchChange: (val: string) => void;
  onScanTypeChange: (val: string) => void;
  onVerdictChange: (val: string) => void;
  onSourceChange: (val: string) => void;
  onInspect: (record: ScanEventRecord) => void;
}

const VERDICT_BADGE: Record<string, string> = {
  Safe: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
  Suspicious: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  Phishing: 'bg-red-500/15 text-red-400 border-red-500/30',
  Malicious: 'bg-red-500/15 text-red-400 border-red-500/30',
  Unknown: 'bg-slate-600/30 text-slate-300 border-slate-500/40',
  Error: 'bg-slate-700/60 text-slate-300 border-slate-600',
};

export const ScanHistoryTable: React.FC<ScanHistoryTableProps> = ({
  records,
  total,
  loading,
  search,
  scanType,
  verdict,
  source,
  selectedId,
  onSearchChange,
  onScanTypeChange,
  onVerdictChange,
  onSourceChange,
  onInspect,
}) => {
  const [expandedId, setExpandedId] = useState<number | null>(null);

  return (
    <section className="dash-card rounded-xl border p-5">
      <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
        <div>
          <h2 className="text-base font-semibold tracking-tight">Scan history</h2>
          <p className="text-xs dash-muted mt-0.5">
            {total.toLocaleString()} persisted scan record{total === 1 ? '' : 's'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 w-full lg:w-auto">
          <div className="relative flex-1 min-w-[200px] lg:w-64">
            <Search className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 dash-muted" />
            <input
              type="text"
              value={search}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder="Search URL, message, source…"
              aria-label="Search scan history"
              className="w-full rounded-lg border dash-border dash-subsurface pl-8 pr-3 py-1.5 text-xs focus:outline-none focus:border-emerald-400"
            />
          </div>

          <select
            value={scanType}
            onChange={(e) => onScanTypeChange(e.target.value)}
            aria-label="Filter by scan type"
            className="rounded-lg border dash-border dash-subsurface px-2.5 py-1.5 text-xs focus:outline-none focus:border-emerald-400"
          >
            <option value="all">All types</option>
            <option value="url">URL</option>
            <option value="file">File</option>
            <option value="email">Email</option>
            <option value="sms">SMS</option>
            <option value="qr">QR</option>
            <option value="instagram">Instagram</option>
          </select>

          <select
            value={verdict}
            onChange={(e) => onVerdictChange(e.target.value)}
            aria-label="Filter by verdict"
            className="rounded-lg border dash-border dash-subsurface px-2.5 py-1.5 text-xs focus:outline-none focus:border-emerald-400"
          >
            <option value="all">All verdicts</option>
            <option value="Phishing">Phishing</option>
            <option value="Malicious">Malicious</option>
            <option value="Suspicious">Suspicious</option>
            <option value="Unknown">Unknown</option>
            <option value="Safe">Safe</option>
          </select>

          <select
            value={source}
            onChange={(e) => onSourceChange(e.target.value)}
            aria-label="Filter by detection source"
            className="rounded-lg border dash-border dash-subsurface px-2.5 py-1.5 text-xs focus:outline-none focus:border-emerald-400"
          >
            <option value="all">All sources</option>
            <option value="web">Web scanners</option>
            <option value="extension">Browser extension</option>
            <option value="api">FastAPI backend</option>
          </select>
        </div>
      </div>

      {loading ? (
        <div className="space-y-2.5">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-12 animate-pulse rounded-lg bg-white/5" />
          ))}
        </div>
      ) : records.length === 0 ? (
        <div className="rounded-lg border border-dashed dash-border p-8 text-center">
          <Table2 className="mx-auto h-7 w-7 dash-muted mb-2 opacity-70" />
          <p className="text-sm font-medium">No matching scan records</p>
          <p className="text-xs dash-muted mt-1">
            Try clearing your filters or run a scan using the scanners or Chrome extension.
          </p>
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b dash-border dash-muted">
                <th className="py-2.5 pr-3 font-medium">Target</th>
                <th className="py-2.5 px-3 font-medium">Type</th>
                <th className="py-2.5 px-3 font-medium">Source</th>
                <th className="py-2.5 px-3 font-medium">Verdict</th>
                <th className="py-2.5 px-3 font-medium">Risk</th>
                <th className="py-2.5 px-3 font-medium">Action</th>
                <th className="py-2.5 px-3 font-medium">Time</th>
                <th className="py-2.5 pl-3 font-medium text-right">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5">
              {records.map((rec) => {
                const isExpanded = expandedId === rec.id;
                const isSelected = selectedId === rec.id;
                return (
                  <React.Fragment key={rec.id}>
                    <tr
                      className={`transition-colors ${
                        isSelected ? 'bg-emerald-500/10' : 'hover:bg-white/[0.03]'
                      }`}
                    >
                      <td className="py-3 pr-3 max-w-[260px]">
                        <span className="block truncate font-mono" title={rec.target}>
                          {rec.target}
                        </span>
                      </td>
                      <td className="py-3 px-3 uppercase font-medium">{rec.scan_type}</td>
                      <td className="py-3 px-3 dash-muted whitespace-nowrap">
                        {formatSourceLabel(rec.source)}
                      </td>
                      <td className="py-3 px-3">
                        <span
                          className={`inline-flex rounded-md border px-2 py-0.5 font-semibold ${
                            VERDICT_BADGE[rec.verdict] || VERDICT_BADGE.Error
                          }`}
                        >
                          {rec.verdict}
                        </span>
                      </td>
                      <td className="py-3 px-3 tabular-nums font-semibold">
                        {rec.risk_score !== null ? `${Math.round(rec.risk_score)}/100` : 'N/A'}
                      </td>
                      <td className="py-3 px-3 capitalize">{formatActionLabel(rec.action_taken)}</td>
                      <td className="py-3 px-3 dash-muted whitespace-nowrap">
                        {formatExactTimestamp(rec.created_at)}
                      </td>
                      <td className="py-3 pl-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <DownloadReportButton
                            compact
                            getReportData={() => buildReportFromDashboardRecord(rec)}
                          />
                          <button
                            type="button"
                            onClick={() => onInspect(rec)}
                            title="Load into Threat Risk Analysis"
                            className="inline-flex items-center gap-1 rounded-md border dash-border px-2 py-1 text-[11px] font-medium hover:border-emerald-500/50 hover:text-emerald-300 transition-colors"
                          >
                            <Eye className="h-3 w-3" />
                            Analyze
                          </button>
                          <button
                            type="button"
                            onClick={() => setExpandedId(isExpanded ? null : rec.id)}
                            aria-expanded={isExpanded}
                            className="inline-flex items-center rounded-md border dash-border p-1 hover:border-emerald-500/50 transition-colors"
                            title="Toggle investigation details"
                          >
                            {isExpanded ? (
                              <ChevronUp className="h-3.5 w-3.5" />
                            ) : (
                              <ChevronDown className="h-3.5 w-3.5" />
                            )}
                          </button>
                        </div>
                      </td>
                    </tr>
                    {isExpanded && (
                      <tr className="bg-black/20">
                        <td colSpan={8} className="p-4">
                          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                            <div>
                              <h4 className="font-semibold mb-1.5">Investigation summary</h4>
                              <p className="dash-muted leading-relaxed">
                                {rec.explanation || 'No explanation recorded for this scan.'}
                              </p>
                              {rec.indicators.length > 0 && (
                                <div className="mt-3">
                                  <h5 className="font-semibold mb-1">Indicators</h5>
                                  <ul className="list-disc pl-4 space-y-1 dash-muted">
                                    {rec.indicators.map((ind, idx) => (
                                      <li key={idx}>{ind}</li>
                                    ))}
                                  </ul>
                                </div>
                              )}
                            </div>
                            <div>
                              <h4 className="font-semibold mb-1.5">Metadata & extracted features</h4>
                              <div className="rounded-lg border dash-border dash-subsurface p-3 font-mono text-[11px] overflow-x-auto max-h-44">
                                {Object.keys(rec.details || {}).length > 0 ? (
                                  <pre className="m-0 whitespace-pre-wrap">
                                    {JSON.stringify(rec.details, null, 2)}
                                  </pre>
                                ) : (
                                  <span className="dash-muted">No extra metadata recorded.</span>
                                )}
                              </div>
                            </div>
                          </div>
                          {Boolean(rec.details?.xai) && (
                            <div className="mt-3">
                              <XAIExplanationSection xai={rec.details.xai as XAIExplanation} />
                            </div>
                          )}
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
};
