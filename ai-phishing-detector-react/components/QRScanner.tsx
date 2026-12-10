import React, { useState, useRef, useCallback } from 'react';
import { analyzeUrl } from '../services/geminiService';
import { recordScanEvent } from '../services/dashboardService';
import { AnalysisResult, DetectionStatus } from '../types';
import ResultDisplay from './ResultDisplay';
import { QrCodeIcon } from './Icons';
import { LaserScanOverlay } from './motion/LaserScanOverlay';

declare const jsQR: any;

const QRScanner: React.FC = () => {
  const [isLoading, setIsLoading] = useState(false);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [decodedUrl, setDecodedUrl] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);

  const handleAnalysis = useCallback(async (url: string) => {
    if (!url) {
        setResult({
            classification: DetectionStatus.ERROR,
            explanation: "QR code seems to be empty or invalid.",
        });
        setIsLoading(false);
        return;
    }
    const analysisResult = await analyzeUrl(url);
    setResult(analysisResult);
    setIsLoading(false);
    void recordScanEvent({
      scan_type: 'qr',
      source: 'web_qr_scanner',
      target: url,
      verdict: analysisResult.classification,
      explanation: analysisResult.explanation,
      details: { xai: analysisResult.xai },
    });
  }, []);

  const processFile = useCallback((file: File) => {
    if (!file || !file.type.startsWith('image/')) {
        setError("Please upload a valid image file (PNG, JPG, etc.).");
        return;
    }

    setError(null);
    setResult(null);
    setDecodedUrl('');
    setIsLoading(true);

    const reader = new FileReader();
    reader.onload = (e) => {
      const img = new Image();
      img.onload = () => {
        const canvas = canvasRef.current;
        if (canvas) {
          const ctx = canvas.getContext('2d', { willReadFrequently: true });
          if (ctx) {
            if (typeof jsQR === 'undefined') {
                setError("QR code scanning library failed to load. Please check your internet connection and try again.");
                setIsLoading(false);
                return;
            }

            canvas.width = img.width;
            canvas.height = img.height;
            ctx.drawImage(img, 0, 0, img.width, img.height);
            const imageData = ctx.getImageData(0, 0, img.width, img.height);
            const code = jsQR(imageData.data, imageData.width, imageData.height);

            if (code && code.data) {
              setDecodedUrl(code.data);
              handleAnalysis(code.data);
            } else {
              setError("Could not find a QR code in the image. Please try another one.");
              setIsLoading(false);
            }
          }
        }
      };
      img.onerror = () => {
        setError("Failed to load the image file. It might be corrupted or in an unsupported format.");
        setIsLoading(false);
      };
      img.src = e.target?.result as string;
    };
    reader.onerror = () => {
        setError("Failed to read the file.");
        setIsLoading(false);
    };
    reader.readAsDataURL(file);
  }, [handleAnalysis]);
  
  const handleFileChange = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (file) {
      processFile(file);
    }
    // Reset file input value to allow uploading the same file again
    if(event.target) {
        event.target.value = '';
    }
  };

  const handleDragEnter = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (!isLoading) setIsDragging(true);
  };

  const handleDragLeave = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
  };

  const handleDragOver = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
    if (isLoading) return;

    const files = e.dataTransfer.files;
    if (files && files.length > 0) {
      processFile(files[0]);
    }
  };


  return (
    <div className="max-w-3xl mx-auto p-4 md:p-8">
      <div className="text-center mb-8">
        <h1 className="text-4xl font-bold bg-clip-text text-transparent bg-gradient-to-r from-blue-400 to-purple-500 mb-2">
          QR Code Scanner
        </h1>
        <p className="text-gray-400">Upload an image of a QR code to check its destination link.</p>
      </div>
      
      <div className="mb-8">
        <input
          type="file"
          accept="image/*"
          ref={fileInputRef}
          onChange={handleFileChange}
          className="hidden"
          disabled={isLoading}
        />
        <canvas ref={canvasRef} className="hidden"></canvas>
        <div
          onClick={() => !isLoading && fileInputRef.current?.click()}
          onDragEnter={handleDragEnter}
          onDragLeave={handleDragLeave}
          onDragOver={handleDragOver}
          onDrop={handleDrop}
          className={`relative cursor-pointer bg-gray-800 border-2 border-dashed rounded-lg p-12 text-center transition-all duration-300 ${isDragging ? 'border-blue-500 scale-105 bg-gray-700' : 'border-gray-600 hover:border-blue-500'} ${isLoading ? 'opacity-50 cursor-wait' : ''}`}
        >
          {isLoading ? (
             <div className="flex flex-col items-center justify-center">
                <svg className="animate-spin h-8 w-8 text-white mb-4" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
                  <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
                  <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                </svg>
                <span className="font-semibold text-lg">Scanning QR Code...</span>
              </div>
          ) : (
            <div className="flex flex-col items-center justify-center pointer-events-none">
              <QrCodeIcon className="h-10 w-10 text-gray-500 mb-4" />
              <span className="font-semibold text-lg text-white">
                {isDragging ? 'Drop Image Here' : 'Click to Upload or Drag & Drop'}
              </span>
              <span className="text-gray-400">PNG, JPG, GIF</span>
            </div>
          )}
        </div>
      </div>
      
      {error && !isLoading && (
        <div className="p-4 mb-4 text-sm text-red-300 bg-red-900/50 rounded-lg text-center" role="alert">
          {error}
        </div>
      )}

      {isLoading && (
        <div className="mb-6">
          <LaserScanOverlay
            compact
            title="Decoding & scanning QR payload…"
            subtitle="Extracting destination link and analyzing phishing indicators."
          />
        </div>
      )}

      {(decodedUrl || (result && result.classification !== DetectionStatus.NONE)) && (
         <ResultDisplay result={result} scannedValue={decodedUrl} moduleName="QR Code Scanner" scanType="qr" />
      )}
    </div>
  );
};

export default QRScanner;
