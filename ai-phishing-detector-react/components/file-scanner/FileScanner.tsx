import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertCircle, ArrowUpRight, FileSearch } from 'lucide-react';
import {
  type FileScannerCapabilities,
  type FileScanReport,
  fetchFileScannerCapabilities,
  scanUploadedFile,
} from '../../services/fileScannerService';
import { generateXAIWithGemini } from '../../services/xaiService';
import { LaserScanOverlay } from '../motion/LaserScanOverlay';
import { FileAnalysisDetails } from './FileAnalysisDetails';
import { FileDropzone } from './FileDropzone';
import { FileRiskSummary } from './FileRiskSummary';

export default function FileScanner() {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [virustotalConsent, setVirustotalConsent] = useState(false);
  const [capabilities, setCapabilities] = useState<FileScannerCapabilities | null>(null);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<FileScanReport | null>(null);

  useEffect(() => {
    void fetchFileScannerCapabilities().then(setCapabilities);
  }, []);

  const handleScan = async () => {
    if (!selectedFile || scanning) return;
    setScanning(true);
    setError(null);
    try {
      const result = await scanUploadedFile(selectedFile, virustotalConsent);
      setReport(result);

      if (result.xai && result.xai.generated_by !== 'gemini') {
        const evidencePayload = {
          scan_type: 'file',
          filename: result.filename,
          verdict: result.verdict,
          risk_score: result.risk_score,
          sha256: result.sha256,
          file_verification: result.file_verification,
          entropy: result.entropy,
          yara_matches: result.yara_matches,
          virustotal: result.virustotal,
          suspicious_indicators: result.suspicious_indicators,
          recommended_actions: result.recommended_actions,
          ml_prediction:
            'Unavailable — evaluated using static YARA rules, entropy profiling, structural metadata, and optional VirusTotal hash intelligence.',
        };
        void generateXAIWithGemini(evidencePayload, result.xai).then((geminiXai) => {
          setReport((prev) =>
            prev && prev.sha256 === result.sha256 ? { ...prev, xai: geminiXai } : prev,
          );
        });
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to complete static file analysis. Ensure phishguard-backend is running on port 5000.',
      );
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="shell workspace dashboard-page pb-12">
      <header className="dash-card rounded-2xl border px-5 py-4 mb-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <span className="h-10 w-10 rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-emerald-400 flex items-center justify-center shrink-0">
            <FileSearch className="h-5 w-5" />
          </span>
          <div>
            <h1 className="text-lg sm:text-xl font-bold tracking-tight">
              File &amp; Malware Scanner
            </h1>
            <p className="text-xs dash-muted">
              Static YARA signature matching, SHA-256 verification, entropy profiling, and metadata analysis
              {capabilities
                ? ` · ${capabilities.yara_rule_count} YARA rules loaded · ${capabilities.max_file_size_mb} MB limit`
                : ''}
            </p>
          </div>
        </div>

        <Link
          to="/dashboard"
          className="inline-flex items-center gap-1.5 rounded-lg border dash-border dash-subsurface px-3 py-1.5 text-xs font-semibold hover:border-emerald-500/50 transition-colors"
        >
          View in Security Dashboard
          <ArrowUpRight className="h-3.5 w-3.5" />
        </Link>
      </header>

      <div className="space-y-5">
        <FileDropzone
          selectedFile={selectedFile}
          virustotalConsent={virustotalConsent}
          virustotalConfigured={capabilities?.virustotal_configured ?? null}
          scanning={scanning}
          onSelectFile={(file) => {
            setSelectedFile(file);
            if (!file) setReport(null);
          }}
          onConsentChange={setVirustotalConsent}
          onScan={handleScan}
          onValidationError={setError}
        />

        {error && (
          <div
            role="alert"
            className="rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-300 flex items-start gap-3"
          >
            <AlertCircle className="h-5 w-5 shrink-0 mt-0.5 text-red-400" />
            <div>
              <p className="font-semibold">File analysis error</p>
              <p className="text-xs text-red-200/80 mt-0.5">{error}</p>
            </div>
          </div>
        )}

        {scanning && (
          <LaserScanOverlay
            title="Running static malware analysis…"
            subtitle="Computing SHA-256, verifying magic headers, scanning YARA rules, and profiling entropy."
          />
        )}

        {report && !scanning && (
          <>
            <FileRiskSummary report={report} />
            <FileAnalysisDetails report={report} />
          </>
        )}
      </div>
    </div>
  );
}
