import React, { useRef, useState } from 'react';
import { FileCheck2, FileWarning, Lock, ShieldCheck, UploadCloud, X } from 'lucide-react';
import {
  MAX_CLIENT_FILE_BYTES,
  SUPPORTED_FILE_EXTENSIONS,
} from '../../services/fileScannerService';

interface FileDropzoneProps {
  selectedFile: File | null;
  virustotalConsent: boolean;
  virustotalConfigured: boolean | null;
  scanning: boolean;
  onSelectFile: (file: File | null) => void;
  onConsentChange: (consent: boolean) => void;
  onScan: () => void;
  onValidationError: (message: string | null) => void;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const FileDropzone: React.FC<FileDropzoneProps> = ({
  selectedFile,
  virustotalConsent,
  virustotalConfigured,
  scanning,
  onSelectFile,
  onConsentChange,
  onScan,
  onValidationError,
}) => {
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);

  const validateAndSetFile = (file: File | undefined) => {
    if (!file) return;
    const lowerName = file.name.toLowerCase();
    const dotIdx = lowerName.lastIndexOf('.');
    const ext = dotIdx >= 0 ? lowerName.slice(dotIdx) : '';

    if (!SUPPORTED_FILE_EXTENSIONS.includes(ext)) {
      onValidationError(
        `Unsupported file extension "${ext || 'none'}". Supported types: PDF, EXE/DLL, APK, ZIP, and Office documents.`,
      );
      return;
    }
    if (file.size === 0) {
      onValidationError('Selected file is empty (0 bytes).');
      return;
    }
    if (file.size > MAX_CLIENT_FILE_BYTES) {
      onValidationError('File exceeds the 25 MB secure upload limit.');
      return;
    }

    onValidationError(null);
    onSelectFile(file);
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setDragging(false);
    if (scanning) return;
    validateAndSetFile(e.dataTransfer.files?.[0]);
  };

  return (
    <section className="dash-card rounded-2xl border p-5 sm:p-6">
      <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
        <div>
          <h2 className="text-base font-semibold tracking-tight">Upload file for static inspection</h2>
          <p className="text-xs dash-muted mt-0.5">
            Supports PDF, EXE/DLL, APK, ZIP, and Office documents (DOC/DOCX/XLS/XLSX/PPT/PPTX/macro-enabled) up to 25 MB.
          </p>
        </div>
        <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-400">
          <Lock className="h-3.5 w-3.5" />
          Static analysis only · Never executed
        </span>
      </div>

      <input
        ref={inputRef}
        type="file"
        accept={SUPPORTED_FILE_EXTENSIONS.join(',')}
        className="hidden"
        disabled={scanning}
        onChange={(e) => {
          validateAndSetFile(e.target.files?.[0]);
          if (e.target) e.target.value = '';
        }}
      />

      <div
        role="button"
        tabIndex={0}
        onClick={() => !scanning && inputRef.current?.click()}
        onKeyDown={(e) => {
          if ((e.key === 'Enter' || e.key === ' ') && !scanning) {
            e.preventDefault();
            inputRef.current?.click();
          }
        }}
        onDragEnter={(e) => {
          e.preventDefault();
          e.stopPropagation();
          if (!scanning) setDragging(true);
        }}
        onDragOver={(e) => {
          e.preventDefault();
          e.stopPropagation();
        }}
        onDragLeave={(e) => {
          e.preventDefault();
          e.stopPropagation();
          setDragging(false);
        }}
        onDrop={handleDrop}
        className={`rounded-xl border-2 border-dashed p-8 text-center transition-all cursor-pointer ${
          dragging
            ? 'border-emerald-400 bg-emerald-500/10 scale-[1.01]'
            : 'dash-border dash-subsurface hover:border-emerald-500/60'
        } ${scanning ? 'opacity-60 cursor-wait' : ''}`}
      >
        <UploadCloud className="mx-auto h-9 w-9 text-emerald-400 mb-3" />
        <p className="text-sm font-semibold">
          {dragging ? 'Drop file to analyze' : 'Drag and drop a file here, or click to browse'}
        </p>
        <p className="text-xs dash-muted mt-1">
          Files are hashed and inspected in an isolated temporary directory, then immediately deleted.
        </p>
      </div>

      {selectedFile && (
        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border dash-border dash-subsurface px-4 py-3">
          <div className="flex items-center gap-3 min-w-0">
            <FileCheck2 className="h-5 w-5 text-emerald-400 shrink-0" />
            <div className="min-w-0">
              <p className="text-sm font-semibold truncate" title={selectedFile.name}>
                {selectedFile.name}
              </p>
              <p className="text-xs dash-muted">{formatBytes(selectedFile.size)}</p>
            </div>
          </div>
          {!scanning && (
            <button
              type="button"
              onClick={() => onSelectFile(null)}
              className="inline-flex items-center gap-1 rounded-lg border dash-border px-2.5 py-1 text-xs dash-muted hover:text-white transition-colors"
            >
              <X className="h-3.5 w-3.5" />
              Remove
            </button>
          )}
        </div>
      )}

      <div className="mt-4 rounded-xl border dash-border dash-subsurface p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <label className="flex items-start gap-2.5 text-xs cursor-pointer select-none">
          <input
            type="checkbox"
            checked={virustotalConsent}
            disabled={scanning}
            onChange={(e) => onConsentChange(e.target.checked)}
            className="mt-0.5 h-4 w-4 rounded accent-emerald-400"
          />
          <span>
            <span className="font-semibold block">
              Check SHA-256 hash reputation via VirusTotal (optional)
            </span>
            <span className="dash-muted block mt-0.5">
              With your consent, only the SHA-256 cryptographic hash is queried against VirusTotal—your file is never uploaded.
              {virustotalConfigured === false && (
                <span className="inline-flex items-center gap-1 text-amber-300 ml-1">
                  <FileWarning className="h-3 w-3" /> Backend VIRUSTOTAL_API_KEY not set.
                </span>
              )}
            </span>
          </span>
        </label>

        <button
          type="button"
          disabled={!selectedFile || scanning}
          onClick={onScan}
          className="scan-button shrink-0 min-h-[42px] px-5 inline-flex items-center justify-center gap-2 disabled:opacity-50"
        >
          <ShieldCheck className="h-4 w-4" />
          {scanning ? 'Scanning file…' : 'Analyze File'}
        </button>
      </div>
    </section>
  );
};
