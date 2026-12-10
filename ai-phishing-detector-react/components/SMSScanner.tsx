import React, { useState, useCallback } from 'react';
import { analyzeText } from '../services/geminiService';
import { recordScanEvent } from '../services/dashboardService';
import { analyzePhoneNumber } from '../services/geminiService';
import { lookupPhoneNumber } from '../services/phoneLookupService';
import { AnalysisResult, DetectionStatus } from '../types';
import ResultDisplay from './ResultDisplay';
import { LaserScanOverlay } from './motion/LaserScanOverlay';
import { detectAndTranslate } from '../services/translationService';
import { TranslationResult } from '../services/translationService';



const SMSScanner: React.FC = () => {
  const [text, setText] = useState('');
  const [phoneNumber, setPhoneNumber] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [phoneInfo, setPhoneInfo] = useState<any>(null);
  
  const validatePhoneNumber = (num: string) => {
    // Very basic phone number check (modify for stricter validation if needed)
    const phoneRegex = /^(\+?\d{1,4}[\s-]?)?\d{10}$/;
    return phoneRegex.test(num);
  };

  const handleAnalysis = useCallback(async () => {
    if (!text.trim()) {
      setResult({
        classification: DetectionStatus.ERROR,
        explanation: " SMS Text cannot be empty. Please paste the content of an SMS to scan."
      });
      return;
    }
if (!phoneNumber.trim()) {
      setResult({
        classification: DetectionStatus.ERROR,
        explanation: "Please enter a phone number."
      });
      return;
    }


     // ✅ Phone validation here
  if (!/^\d{10}$/.test(phoneNumber)) { // assuming 'phone' is from new input
    setResult({
      classification: DetectionStatus.SUSPICIOUS,
      explanation: "The phone number is not valid (should be 10 digits). Marked as suspicious."
    });
    // Don't return — still analyze SMS
  }

    
    setIsLoading(true);
    setResult(null);
    
  const translation: TranslationResult = await detectAndTranslate(text);

  const analysisResult = await analyzeText(translation.translatedText);
    const phoneData = await lookupPhoneNumber(phoneNumber);

    setResult(analysisResult);
    setPhoneInfo(phoneData);

    setIsLoading(false);
    void recordScanEvent({
      scan_type: 'sms',
      source: 'web_sms_scanner',
      target: text.trim().slice(0, 200),
      verdict: analysisResult.classification,
      explanation: analysisResult.explanation,
      details: {
        sender_number: phoneNumber,
        detected_language: translation.detectedLanguage,
        xai: analysisResult.xai,
      },
    });
  }, [text, phoneNumber]);

  return (
    <div className="max-w-3xl mx-auto p-4 md:p-8">
      <div className="text-center mb-8">
        <h1 className="text-4xl font-bold bg-clip-text text-transparent bg-gradient-to-r from-blue-400 to-purple-500 mb-2">
          SMS Scanner
        </h1>
        <p className="text-gray-400">Paste the full content of a suspicious SMS below and enter the sender’s phone number.</p>
      </div>

      <div className="flex flex-col gap-4 mb-8">
        <input
          value={phoneNumber}
          onChange={(e) => setPhoneNumber(e.target.value)}
          placeholder="Enter phone number..."
          className="bg-gray-800 border border-gray-700 text-white rounded-lg p-3 focus:ring-2 focus:ring-blue-500 focus:outline-none"
          disabled={isLoading}
        />
        
        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="Paste SMS content here..."
          className="flex-grow bg-gray-800 border border-gray-700 text-white rounded-lg p-3 focus:ring-2 focus:ring-blue-500 focus:outline-none min-h-[200px] resize-y"
          disabled={isLoading}
          aria-label="SMS content to analyze"
        />
        
        <button
          onClick={handleAnalysis}
          disabled={isLoading || !text.trim() || !phoneNumber.trim()}
          className="bg-blue-600 text-white font-bold rounded-lg px-6 py-3 hover:bg-blue-700 transition-all disabled:bg-gray-600 disabled:cursor-not-allowed flex items-center justify-center"
        >
          {isLoading ? 'Analyzing...' : 'Analyze SMS'}
        </button>
      </div>
      
      {isLoading && (
        <div className="mb-6">
          <LaserScanOverlay
            compact
            title="Inspecting SMS & sender context…"
            subtitle="Checking urgency cues, suspicious links, and scam patterns."
          />
        </div>
      )}

      <ResultDisplay result={result} scannedValue={text} moduleName="SMS / Message Scanner" scanType="sms" />

      {phoneInfo && !phoneInfo.error && (
        <div className="mt-6 bg-gray-800 p-4 rounded-lg text-white">
          <h2 className="font-bold text-lg mb-2">📞 Phone Number Info</h2>
          <p>Carrier: {phoneInfo.carrier || 'Unknown'}</p>
          <p>Location: {phoneInfo.location || 'Unknown'}</p>
          <p>Line Type: {phoneInfo.line_type || 'Unknown'}</p>
        </div>
      )}
    </div>
  );
};

export default SMSScanner;
