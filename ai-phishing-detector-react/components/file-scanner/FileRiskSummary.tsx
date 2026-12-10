import React, { useState } from 'react';
import { motion } from 'framer-motion';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  FileWarning,
  HelpCircle,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import type { FileScanReport, FileVerdict } from '../../services/fileScannerService';
import { buildReportFromFileScan } from '../../services/pdfReportService';
import { DownloadReportButton } from '../DownloadReportButton';
import { AnimatedScoreRing } from '../motion/AnimatedMetrics';
import { XAIExplanationSection } from '../XAIExplanationSection';
import { formatBytes } from './FileDropzone';

interface FileRiskSummaryProps {
  report: FileScanReport;
}

const VERDICT_CONFIG: Record<
  FileVerdict,
  {
    color: string;
    badgeClass: string;
    label: string;
    Icon: React.ComponentType<{ className?: string }>;
  }
> = {
  Safe: {
    color: '#22c55e',
    badgeClass: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
    label: 'Safe — no static threats detected',
    Icon: CheckCircle2,
  },
  Suspicious: {
    color: '#f59e0b',
    badgeClass: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    label: 'Suspicious — manual review advised',
    Icon: AlertTriangle,
  },
  Malicious: {
    color: '#ef4444',
    badgeClass: 'bg-red-500/15 text-red-400 border-red-500/30',
    label: 'Malicious — high-confidence threat',
    Icon: ShieldAlert,
  },
  Unknown: {
    color: '#94a3b8',
    badgeClass: 'bg-slate-600/30 text-slate-300 border-slate-500/40',
    label: 'Unknown — unrecognized signature',
    Icon: HelpCircle,
  },
};

export const FileRiskSummary: React.FC<FileRiskSummaryProps> = ({ report }) => {
  const [copiedHash, setCopiedHash] = useState(false);
  const cfg = VERDICT_CONFIG[report.verdict];
  const VerdictIcon = cfg.Icon;

  const copyHash = async () => {
    try {
      await navigator.clipboard.writeText(report.sha256);
      setCopiedHash(true);
      window.setTimeout(() => setCopiedHash(false), 1800);
    } catch {
      // Ignore clipboard failure
    }
  };

  return (
    <motion.section
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.3, ease: [0.22, 1, 0.36, 1] }}
      className="dash-card rounded-2xl border p-5 sm:p-6"
    >
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-5">
        <div className="min-w-0 space-y-2">
          <div className="flex flex-wrap items-center gap-2.5">
            <span
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1 text-sm font-semibold ${cfg.badgeClass}`}
            >
              <VerdictIcon className="h-4 w-4" />
              {report.verdict}
            </span>
            <span className="text-xs dash-muted inline-flex items-center gap-1">
              <Trash2 className="h-3.5 w-3.5 text-emerald-400" />
              Temp file deleted after static inspection
            </span>
            <DownloadReportButton getReportData={() => buildReportFromFileScan(report)} />
          </div>

          <h2 className="text-lg font-bold tracking-tight break-all">{report.filename}</h2>
          <p className="text-sm font-medium" style={{ color: cfg.color }}>
            {cfg.label}
          </p>
        </div>

        <div className="flex items-center gap-4 shrink-0">
          <div className="text-right">
            <span className="text-xs uppercase tracking-wider dash-muted block">Risk score</span>
            <span className="text-3xl font-bold tabular-nums" style={{ color: cfg.color }}>
              {report.risk_score}
              <span className="text-base font-semibold dash-muted"> / 100</span>
            </span>
          </div>

          <AnimatedScoreRing score={report.risk_score} color={cfg.color} size={84} radius={34} />
        </div>
      </div>

      <div className="mt-5 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="rounded-xl border dash-border dash-subsurface p-3.5 sm:col-span-2">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs dash-muted">SHA-256 hash</span>
            <button
              type="button"
              onClick={copyHash}
              className="inline-flex items-center gap-1 text-[11px] font-semibold text-emerald-400 hover:underline"
            >
              {copiedHash ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
              {copiedHash ? 'Copied' : 'Copy'}
            </button>
          </div>
          <p className="mt-1 font-mono text-xs break-all leading-relaxed">{report.sha256}</p>
        </div>

        <div className="rounded-xl border dash-border dash-subsurface p-3.5">
          <span className="text-xs dash-muted block">Verified file type</span>
          <p className="mt-1 text-sm font-semibold">{report.file_verification.detected_label}</p>
          <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px]">
            <span className="dash-muted">Ext: {report.declared_extension}</span>
            {report.file_verification.extension_mismatch ? (
              <span className="inline-flex items-center gap-1 text-red-400 font-semibold">
                <FileWarning className="h-3 w-3" />
                Mismatch
              </span>
            ) : report.file_verification.verified ? (
              <span className="text-emerald-400 font-semibold">Verified</span>
            ) : (
              <span className="text-amber-300 font-semibold">Unrecognized</span>
            )}
          </div>
        </div>

        <div className="rounded-xl border dash-border dash-subsurface p-3.5">
          <span className="text-xs dash-muted block">Shannon entropy & size</span>
          <p className="mt-1 text-sm font-semibold tabular-nums">
            {report.entropy.overall_entropy.toFixed(3)} / 8.000
          </p>
          <p className="mt-1 text-[11px] dash-muted">
            {formatBytes(report.file_size_bytes)} ·{' '}
            <span
              className={
                report.entropy.classification === 'high'
                  ? 'text-red-400 font-semibold'
                  : report.entropy.classification === 'elevated'
                  ? 'text-amber-300 font-semibold'
                  : 'text-emerald-400'
              }
            >
              {report.entropy.classification} entropy
            </span>
          </p>
        </div>
      </div>

      <XAIExplanationSection xai={report.xai} />
    </motion.section>
  );
};
