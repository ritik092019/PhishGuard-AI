import React, { useState } from 'react';
import { Check, Download } from 'lucide-react';
import {
  type UnifiedPdfReportData,
  generateSecurityPdfReport,
} from '../services/pdfReportService';

interface DownloadReportButtonProps {
  getReportData: () => UnifiedPdfReportData;
  className?: string;
  compact?: boolean;
}

export const DownloadReportButton: React.FC<DownloadReportButtonProps> = ({
  getReportData,
  className = '',
  compact = false,
}) => {
  const [status, setStatus] = useState<'idle' | 'generating' | 'done'>('idle');

  const handleDownload = () => {
    if (status === 'generating') return;
    setStatus('generating');
    try {
      const data = getReportData();
      generateSecurityPdfReport(data);
      setStatus('done');
      window.setTimeout(() => setStatus('idle'), 2200);
    } catch (err) {
      console.error('Failed to generate PDF report:', err);
      setStatus('idle');
    }
  };

  return (
    <button
      type="button"
      onClick={handleDownload}
      disabled={status === 'generating'}
      className={`inline-flex items-center justify-center gap-1.5 rounded-lg border font-semibold transition-all ${
        compact ? 'px-2.5 py-1 text-[11px]' : 'px-3.5 py-2 text-xs'
      } border-emerald-500/40 bg-emerald-500/15 text-emerald-300 hover:bg-emerald-500/25 hover:border-emerald-400 disabled:opacity-60 ${className}`}
    >
      {status === 'done' ? (
        <>
          <Check className={compact ? 'h-3 w-3' : 'h-3.5 w-3.5'} />
          PDF Downloaded
        </>
      ) : (
        <>
          <Download className={compact ? 'h-3 w-3' : 'h-3.5 w-3.5'} />
          {status === 'generating' ? 'Generating PDF…' : 'Download PDF Report'}
        </>
      )}
    </button>
  );
};
