import { useState } from 'react';
import { motion } from 'framer-motion';
import { type AnalysisResult, DetectionStatus } from '../types';
import { buildReportFromAnalysisResult } from '../services/pdfReportService';
import { DownloadReportButton } from './DownloadReportButton';
import { CheckCircleIcon, ExclamationTriangleIcon, NoSymbolIcon, ShieldCheckIcon } from './Icons';
import { XAIExplanationSection } from './XAIExplanationSection';

interface ResultDisplayProps {
  result: AnalysisResult | null;
  scannedValue: string;
  titles?: Partial<Record<DetectionStatus, string>>;
  urlDetails?: URL;
  moduleName?: string;
  scanType?: string;
}

const statusDisplay = {
  [DetectionStatus.SAFE]: { title: 'Safe', tone: 'safe', Icon: CheckCircleIcon },
  [DetectionStatus.SUSPICIOUS]: { title: 'Suspicious', tone: 'caution', Icon: ExclamationTriangleIcon },
  [DetectionStatus.PHISHING]: { title: 'Phishing detected', tone: 'danger', Icon: NoSymbolIcon },
  [DetectionStatus.ERROR]: { title: 'Analysis unavailable', tone: 'error', Icon: ExclamationTriangleIcon },
};

export default function ResultDisplay({
  result,
  scannedValue,
  titles,
  urlDetails,
  moduleName,
  scanType,
}: ResultDisplayProps) {
  const [copyStatus, setCopyStatus] = useState('');

  if (!result || result.classification === DetectionStatus.NONE) {
    return <div className="result-placeholder"><ShieldCheckIcon aria-hidden="true" /> Ready to scan</div>;
  }

  const { Icon, tone, title } = statusDisplay[result.classification];
  const verdict = titles?.[result.classification] || title;
  const canOpen = !urlDetails && result.classification === DetectionStatus.SAFE && /^https?:\/\//i.test(scannedValue);
  const canCopy = urlDetails && result.classification !== DetectionStatus.ERROR;
  const displayValue = urlDetails || scannedValue.length <= 150 ? scannedValue : scannedValue.slice(0, 147) + '…';

  async function copyReport() {
    try {
      await navigator.clipboard.writeText([verdict, scannedValue, result?.explanation].filter(Boolean).join('\n'));
      setCopyStatus('Report copied');
    } catch {
      setCopyStatus('Could not copy. Select the report text to copy it.');
    }
  }

  return (
    <motion.article
      className="scan-result"
      data-tone={tone}
      initial={{ opacity: 0, y: 8, scale: 0.985 }}
      animate={{ opacity: 1, y: 0, scale: 1 }}
      transition={{ duration: 0.28, ease: [0.22, 1, 0.36, 1] }}
    >
      <header className="result-header">
        <motion.span
          className="verdict"
          initial={{ scale: 0.92 }}
          animate={{ scale: 1 }}
          transition={{ duration: 0.25 }}
        >
          <Icon aria-hidden="true" />
          {verdict}
        </motion.span>
        <div className="flex flex-wrap items-center gap-2">
          {result.classification !== DetectionStatus.ERROR && (
            <DownloadReportButton
              compact
              getReportData={() =>
                buildReportFromAnalysisResult({
                  moduleName: moduleName || (urlDetails ? 'URL Scanner' : 'Security Scanner'),
                  scanType: scanType || (urlDetails ? 'url' : 'scan'),
                  source: 'OminiShield Web Scanner',
                  target: scannedValue || '(input)',
                  result,
                  extraEvidence: urlDetails
                    ? [
                        { label: 'Hostname', value: urlDetails.hostname },
                        { label: 'Protocol', value: urlDetails.protocol.slice(0, -1).toUpperCase() },
                      ]
                    : [],
                })
              }
            />
          )}
          {canCopy && <button type="button" className="copy-button" onClick={copyReport}>Copy report</button>}
        </div>
      </header>
      {displayValue && <p className="result-value">{displayValue}</p>}
      {result.xai ? (
        <XAIExplanationSection xai={result.xai} />
      ) : (
        <p className="result-explanation">{result.explanation}</p>
      )}
      {urlDetails && (
        <details className="link-details">
          <summary>Link details</summary>
          <dl>
            <div><dt>Hostname</dt><dd>{urlDetails.hostname}</dd></div>
            <div><dt>Protocol</dt><dd>{urlDetails.protocol.slice(0, -1).toUpperCase()}</dd></div>
          </dl>
        </details>
      )}
      {canOpen && <a className="copy-button result-link" href={scannedValue} target="_blank" rel="noopener noreferrer">Open link ↗</a>}
      {copyStatus && <p className="copy-status" role="status">{copyStatus}</p>}
    </motion.article>
  );
}
