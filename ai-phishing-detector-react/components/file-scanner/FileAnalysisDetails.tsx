import React from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  FileCode2,
  Globe,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { FileScanReport, PeSectionInfo } from '../../services/fileScannerService';
import { AnimatedProgressBar } from '../motion/AnimatedMetrics';

interface FileAnalysisDetailsProps {
  report: FileScanReport;
}

const SEVERITY_BADGE: Record<string, string> = {
  critical: 'bg-red-500/15 text-red-400 border-red-500/30',
  high: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
  medium: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  low: 'bg-blue-500/15 text-blue-300 border-blue-500/30',
};

export const FileAnalysisDetails: React.FC<FileAnalysisDetailsProps> = ({ report }) => {
  const { virustotal, metadata, entropy } = report;
  const peSections = Array.isArray(metadata?.sections) ? (metadata.sections as PeSectionInfo[]) : [];

  return (
    <div className="space-y-5">
      {/* Threats & Indicators */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <section className="dash-card rounded-2xl border p-5">
          <div className="flex items-center justify-between gap-2 mb-4">
            <h3 className="text-base font-semibold flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-red-400" />
              Detected threats (YARA & reputation)
            </h3>
            <span className="text-xs dash-muted">
              {report.yara_enabled ? 'YARA active' : 'YARA unavailable'}
            </span>
          </div>

          {report.detected_threats.length === 0 ? (
            <div className="rounded-xl border border-dashed dash-border p-5 text-center">
              <CheckCircle2 className="mx-auto h-6 w-6 text-emerald-400 mb-1.5" />
              <p className="text-sm font-medium">No YARA malware signatures matched</p>
              <p className="text-xs dash-muted mt-1">
                File and inspected inner streams did not match known threat signatures.
              </p>
            </div>
          ) : (
            <ul className="space-y-3">
              {report.detected_threats.map((threat, idx) => (
                <li
                  key={`${threat.rule}-${idx}`}
                  className="rounded-xl border dash-border dash-subsurface p-3.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-xs font-semibold">{threat.rule}</span>
                    <span
                      className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase ${
                        SEVERITY_BADGE[threat.severity.toLowerCase()] || SEVERITY_BADGE.medium
                      }`}
                    >
                      {threat.severity}
                    </span>
                  </div>
                  <p className="text-xs mt-1.5 leading-relaxed">{threat.description}</p>
                  <p className="text-[11px] dash-muted mt-1">
                    Category: {threat.category} · Location: {threat.location}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="dash-card rounded-2xl border p-5 flex flex-col justify-between gap-5">
          <div>
            <h3 className="text-base font-semibold flex items-center gap-2 mb-4">
              <AlertTriangle className="h-4 w-4 text-amber-400" />
              Suspicious indicators
            </h3>
            {report.suspicious_indicators.length === 0 ? (
              <p className="text-xs dash-muted">No structural or heuristic anomalies flagged.</p>
            ) : (
              <ul className="space-y-2.5">
                {report.suspicious_indicators.map((ind, idx) => (
                  <li key={idx} className="flex items-start gap-2.5 text-xs">
                    <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0 mt-0.5" />
                    <span className="leading-relaxed">{ind}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="pt-4 border-t dash-border">
            <h4 className="text-sm font-semibold flex items-center gap-2 mb-3">
              <ShieldCheck className="h-4 w-4 text-emerald-400" />
              Recommended actions
            </h4>
            <ul className="space-y-2">
              {report.recommended_actions.map((action, idx) => (
                <li key={idx} className="flex items-start gap-2 text-xs dash-muted">
                  <span className="text-emerald-400 font-bold">•</span>
                  <span className="leading-relaxed">{action}</span>
                </li>
              ))}
            </ul>
          </div>
        </section>
      </div>

      {/* VirusTotal Reputation & Entropy / Metadata */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <section className="dash-card rounded-2xl border p-5">
          <div className="flex items-center justify-between gap-2 mb-3">
            <h3 className="text-base font-semibold flex items-center gap-2">
              <Globe className="h-4 w-4 text-blue-400" />
              VirusTotal hash reputation
            </h3>
            {virustotal.permalink && (
              <a
                href={virustotal.permalink}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-400 hover:underline"
              >
                View on VirusTotal
                <ExternalLink className="h-3 w-3" />
              </a>
            )}
          </div>

          <p className="text-xs dash-muted mb-4">{virustotal.message}</p>

          {virustotal.status === 'checked' ? (
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
              <div className="rounded-lg border dash-border dash-subsurface p-3">
                <span className="text-[11px] dash-muted block">Malicious</span>
                <span className="text-lg font-bold text-red-400 tabular-nums">
                  {virustotal.malicious}
                </span>
              </div>
              <div className="rounded-lg border dash-border dash-subsurface p-3">
                <span className="text-[11px] dash-muted block">Suspicious</span>
                <span className="text-lg font-bold text-amber-300 tabular-nums">
                  {virustotal.suspicious}
                </span>
              </div>
              <div className="rounded-lg border dash-border dash-subsurface p-3">
                <span className="text-[11px] dash-muted block">Harmless</span>
                <span className="text-lg font-bold text-emerald-400 tabular-nums">
                  {virustotal.harmless}
                </span>
              </div>
              <div className="rounded-lg border dash-border dash-subsurface p-3">
                <span className="text-[11px] dash-muted block">Undetected</span>
                <span className="text-lg font-bold tabular-nums">{virustotal.undetected}</span>
              </div>
            </div>
          ) : (
            <div className="rounded-xl border border-dashed dash-border p-4 text-xs dash-muted">
              Status: <span className="font-semibold text-white/90">{virustotal.status.replace(/_/g, ' ')}</span>
            </div>
          )}
        </section>

        <section className="dash-card rounded-2xl border p-5">
          <h3 className="text-base font-semibold flex items-center gap-2 mb-3">
            <FileCode2 className="h-4 w-4 text-purple-400" />
            Entropy & extracted metadata
          </h3>

          <div className="grid grid-cols-3 gap-2.5 mb-4">
            <div className="rounded-lg border dash-border dash-subsurface p-2.5">
              <span className="text-[11px] dash-muted block">Overall</span>
              <span className="text-sm font-bold tabular-nums">{entropy.overall_entropy}</span>
            </div>
            <div className="rounded-lg border dash-border dash-subsurface p-2.5">
              <span className="text-[11px] dash-muted block">Max 4KB block</span>
              <span className="text-sm font-bold tabular-nums">{entropy.max_chunk_entropy}</span>
            </div>
            <div className="rounded-lg border dash-border dash-subsurface p-2.5">
              <span className="text-[11px] dash-muted block">High blocks</span>
              <span className="text-sm font-bold tabular-nums">
                {Math.round(entropy.high_entropy_chunk_ratio * 100)}%
              </span>
            </div>
          </div>

          {peSections.length > 0 && (
            <div className="mb-4">
              <h4 className="text-xs font-semibold mb-2">PE sections</h4>
              <div className="space-y-2">
                {peSections.map((sec, idx) => (
                  <div key={`${sec.name}-${idx}`} className="text-xs">
                    <div className="flex justify-between mb-1">
                      <span className="font-mono">{sec.name}</span>
                      <span className="tabular-nums dash-muted">
                        entropy {sec.entropy} · {sec.raw_size} B
                      </span>
                    </div>
                    <AnimatedProgressBar
                      percentage={(sec.entropy / 8) * 100}
                      barClass={
                        sec.entropy >= 7.2
                          ? 'bg-red-500'
                          : sec.entropy >= 6.4
                          ? 'bg-amber-500'
                          : 'bg-emerald-500'
                      }
                    />
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="rounded-xl border dash-border dash-subsurface p-3 font-mono text-[11px] max-h-48 overflow-y-auto">
            {Object.keys(metadata || {}).length > 0 ? (
              <pre className="m-0 whitespace-pre-wrap">{JSON.stringify(metadata, null, 2)}</pre>
            ) : (
              <span className="dash-muted">No format-specific metadata extracted.</span>
            )}
          </div>
        </section>
      </div>
    </div>
  );
};
