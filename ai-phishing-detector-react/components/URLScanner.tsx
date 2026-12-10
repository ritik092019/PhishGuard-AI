import { type FormEvent, useRef, useState } from 'react';
import { analyzeUrl } from '../services/geminiService';
import { recordScanEvent } from '../services/dashboardService';
import { type AnalysisResult, DetectionStatus } from '../types';
import { InformationCircleIcon, ShieldCheckIcon } from './Icons';
import { LaserScanOverlay } from './motion/LaserScanOverlay';
import ResultDisplay from './ResultDisplay';

const exampleUrl = 'https://example.com/';
const invalidUrlMessage = 'Enter a website address, such as example.com or https://example.com/.';

interface UrlScan {
  url: URL;
  result: AnalysisResult;
}

export default function URLScanner({ embedded = false }: { embedded?: boolean }) {
  const input = useRef<HTMLInputElement>(null);
  const [value, setValue] = useState('');
  const [notice, setNotice] = useState('');
  const [invalid, setInvalid] = useState(false);
  const [pending, setPending] = useState(false);
  const [scan, setScan] = useState<UrlScan | null>(null);
  const [recentScans, setRecentScans] = useState<UrlScan[]>([]);

  function updateValue(next: string) {
    setValue(next);
    setNotice('');
    setInvalid(false);
  }

  async function pasteUrl() {
    try {
      const text = await navigator.clipboard.readText();
      if (text.trim()) updateValue(text.trim());
      else setNotice('Your clipboard is empty.');
    } catch {
      setNotice('Use your keyboard or touch menu to paste the link.');
    }
    input.current?.focus();
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;

    let url: URL;
    try {
      const trimmed = value.trim();
      if (!trimmed || /\s/.test(trimmed)) throw new Error(invalidUrlMessage);
      url = new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(trimmed) ? trimmed : 'https://' + trimmed);
      if (!['http:', 'https:'].includes(url.protocol) || !url.hostname || url.username || url.password) {
        throw new Error(invalidUrlMessage);
      }
    } catch {
      setInvalid(true);
      setNotice(invalidUrlMessage);
      input.current?.focus();
      return;
    }

    setNotice('');
    setInvalid(false);
    setPending(true);
    setScan(null);
    try {
      const result = await analyzeUrl(url.href);
      const completed = { url, result };
      setScan(completed);
      void recordScanEvent({
        scan_type: 'url',
        source: 'web_url_scanner',
        target: url.href,
        verdict: result.classification,
        explanation: result.explanation,
        details: { hostname: url.hostname, protocol: url.protocol, xai: result.xai },
      });
      if (result.classification !== DetectionStatus.ERROR && result.classification !== DetectionStatus.NONE) {
        setRecentScans(previous => [
          completed,
          ...previous.filter(entry => entry.url.href !== url.href),
        ].slice(0, 4));
      }
    } catch {
      setScan({ url, result: { classification: DetectionStatus.ERROR, explanation: 'The scan could not complete. Please try again.' } });
    } finally {
      setPending(false);
    }
  }

  const reportState = pending ? 'loading' : scan?.result.classification === DetectionStatus.ERROR ? 'error' : scan ? 'complete' : 'idle';
  const reportLabels = { loading: 'Analyzing', error: 'Scan failed', complete: 'Complete', idle: 'Awaiting URL' };

  const scanner = (
    <section className="scanner-grid" aria-label="URL scanner and report">
      <form className="scan-panel" onSubmit={submit}>
        <div className="panel-heading">
          <span className="panel-icon"><ShieldCheckIcon aria-hidden="true" /></span>
          <div><h2>URL scanner</h2><p>Check a link for phishing indicators.</p></div>
        </div>
        <label className="field-label" htmlFor="scanner-url">Website URL</label>
        <div className="scan-controls">
          <div className="url-field">
            <span className="url-symbol" aria-hidden="true">↗</span>
            <input
              id="scanner-url" ref={input} type="text" inputMode="url" autoCapitalize="none"
              autoComplete="off" spellCheck={false} placeholder="https://example.com"
              value={value} onChange={event => updateValue(event.target.value)} disabled={pending}
              aria-invalid={invalid || undefined} aria-describedby={notice ? 'scan-notice' : undefined}
            />
            {value && (
              <button type="button" className="clear-url" aria-label="Clear URL" disabled={pending}
                onClick={() => { updateValue(''); input.current?.focus(); }}>
                <span aria-hidden="true">×</span>
              </button>
            )}
            <button type="button" className="paste-button" disabled={pending} onClick={pasteUrl}>Paste</button>
          </div>
          <button type="submit" className="scan-button" disabled={pending}>
            {pending ? 'Scanning…' : 'Scan URL'} <span aria-hidden="true">{pending ? '' : '→'}</span>
          </button>
        </div>
        {notice && <p className={'scan-notice' + (invalid ? ' invalid' : '')} id="scan-notice" role="status">{notice}</p>}
        <div className="scan-shortcuts">
          <button type="button" className="example-button" disabled={pending} onClick={() => { updateValue(exampleUrl); input.current?.focus(); }}>
            Try example <span>example.com</span>
          </button>
          <span className="scan-keyboard"><kbd>Enter</kbd> to scan</span>
        </div>
      </form>

      <section className="report-panel" aria-labelledby="report-heading" aria-busy={pending}>
        <div className="report-heading">
          <h2 id="report-heading">Scan report</h2>
          <span className="report-state" data-state={reportState}><i aria-hidden="true" />{reportLabels[reportState]}</span>
        </div>
        <div aria-live="polite">
          {pending ? (
            <LaserScanOverlay
              compact
              title="Scanning URL indicators…"
              subtitle="Inspecting domain structure, keywords, and AI signals."
            />
          ) : scan ? (
            <ResultDisplay key={scan.url.href} result={scan.result} scannedValue={scan.url.href} urlDetails={scan.url} moduleName="URL Scanner" scanType="url" />
          ) : (
            <div className="report-empty" data-state={reportState}>
              <span className="empty-icon" aria-hidden="true"><InformationCircleIcon /></span>
              <div>
                <strong>No scan yet</strong>
                <p>Scan a link to see its verdict, explanation, and details.</p>
              </div>
            </div>
          )}
        </div>
      </section>
      {recentScans.length > 0 && (
        <section className="recent-scans" aria-labelledby="recent-scans-heading">
          <div className="recent-scans-heading">
            <h3 id="recent-scans-heading">Recent scans</h3>
            <button type="button" className="history-clear" onClick={() => setRecentScans([])} disabled={pending}>Clear history</button>
          </div>
          <ul className="scan-history">
            {recentScans.map(entry => (
              <li key={entry.url.href}>
                <button type="button" disabled={pending} aria-pressed={scan === entry}
                  title={entry.url.href} onClick={() => { setScan(entry); updateValue(entry.url.href); }}>
                  <i aria-hidden="true" data-verdict={entry.result.classification} />
                  <span>{entry.url.host}{entry.url.pathname !== '/' && entry.url.pathname}</span>
                  <small>{entry.result.classification}</small>
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}
    </section>
  );

  if (embedded) return scanner;

  return (
    <div className="shell workspace scanner-page">
      <div className="page-intro">
        <h1>Check a URL</h1>
        <p>Review a link for phishing indicators before opening it.</p>
      </div>
      {scanner}
    </div>
  );
}
