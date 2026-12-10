
import React, { useState, useCallback } from 'react';
import { analyzeText } from '../services/geminiService';
import { AnalysisResult, DetectionStatus } from '../types';
import ResultDisplay from './ResultDisplay';

const TextScanner: React.FC = () => {
  const [text, setText] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [result, setResult] = useState<AnalysisResult | null>(null);

  const handleAnalysis = useCallback(async () => {
    if (!text.trim()) {
      setResult({
        classification: DetectionStatus.ERROR,
        explanation: "Text cannot be empty. Please paste the content of an SMS or email to scan."
      });
      return;
    }
    setIsLoading(true);
    setResult(null);
    const analysisResult = await analyzeText(text);
    setResult(analysisResult);
    setIsLoading(false);
  }, [text]);

  return (
    <div className="max-w-3xl mx-auto p-4 md:p-8">
      <div className="text-center mb-8">
        <h1 className="text-4xl font-bold bg-clip-text text-transparent bg-gradient-to-r from-blue-400 to-purple-500 mb-2">
          SMS & Email Scanner
        </h1>
        <p className="text-gray-400">Paste the full content of a suspicious message below.</p>
      </div>

      <div className="flex flex-col gap-4 mb-8">
        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="Paste SMS or email content here..."
          className="flex-grow bg-gray-800 border border-gray-700 text-white rounded-lg p-3 focus:ring-2 focus:ring-blue-500 focus:outline-none min-h-[200px] resize-y"
          disabled={isLoading}
          aria-label="Text content to analyze"
        />
        <button
          onClick={handleAnalysis}
          disabled={isLoading || !text.trim()}
          className="bg-blue-600 text-white font-bold rounded-lg px-6 py-3 hover:bg-blue-700 transition-all disabled:bg-gray-600 disabled:cursor-not-allowed flex items-center justify-center"
        >
          {isLoading ? (
            <>
              <svg className="animate-spin -ml-1 mr-3 h-5 w-5 text-white" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
                <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
                <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
              </svg>
              Analyzing...
            </>
          ) : (
            'Analyze Text'
          )}
        </button>
      </div>
      
      <ResultDisplay result={result} scannedValue={text} moduleName="SMS & Email Scanner" scanType="text" />
    </div>
  );
};

export default TextScanner;
