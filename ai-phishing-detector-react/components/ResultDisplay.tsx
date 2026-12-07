import React from 'react';
import { AnalysisResult, DetectionStatus } from '../types';
import { CheckCircleIcon, ExclamationTriangleIcon, NoSymbolIcon, SparklesIcon } from './Icons';

interface ResultDisplayProps {
  result: AnalysisResult | null;
  scannedValue: string;
  titles?: {
      [key in DetectionStatus]?: string;
  };
}

const ResultDisplay: React.FC<ResultDisplayProps> = ({ result, scannedValue, titles }) => {
  if (!result || result.classification === DetectionStatus.NONE) {
    return (
      <div className="text-center p-8 bg-gray-800 rounded-xl">
        <SparklesIcon className="mx-auto h-12 w-12 text-gray-500" />
        <p className="mt-4 text-gray-400">Ready to scan. Enter content to begin.</p>
      </div>
    );
  }
  
  const defaultTitles = {
    [DetectionStatus.SAFE]: 'Safe',
    [DetectionStatus.SUSPICIOUS]: 'Suspicious',
    [DetectionStatus.PHISHING]: 'Phishing Detected',
    [DetectionStatus.ERROR]: 'Analysis Error',
    [DetectionStatus.NONE]: '',
  }

  const resultStyles = {
    [DetectionStatus.SAFE]: {
      icon: <CheckCircleIcon className="text-green-400" />,
      bgColor: 'bg-green-500/10',
      borderColor: 'border-green-400/50',
      textColor: 'text-green-300',
      title: titles?.[DetectionStatus.SAFE] || defaultTitles[DetectionStatus.SAFE],
    },
    [DetectionStatus.SUSPICIOUS]: {
      icon: <ExclamationTriangleIcon className="text-yellow-400" />,
      bgColor: 'bg-yellow-500/10',
      borderColor: 'border-yellow-400/50',
      textColor: 'text-yellow-300',
      title: titles?.[DetectionStatus.SUSPICIOUS] || defaultTitles[DetectionStatus.SUSPICIOUS],
    },
    [DetectionStatus.PHISHING]: {
      icon: <NoSymbolIcon className="text-red-400" />,
      bgColor: 'bg-red-500/10',
      borderColor: 'border-red-400/50',
      textColor: 'text-red-300',
      title: titles?.[DetectionStatus.PHISHING] || defaultTitles[DetectionStatus.PHISHING],
    },
    [DetectionStatus.ERROR]: {
      icon: <ExclamationTriangleIcon className="text-gray-400" />,
      bgColor: 'bg-gray-700/20',
      borderColor: 'border-gray-600/50',
      textColor: 'text-gray-300',
      title: titles?.[DetectionStatus.ERROR] || defaultTitles[DetectionStatus.ERROR],
    },
    [DetectionStatus.NONE]: { icon: null, bgColor: '', textColor: '', title: '' },
  };

  const currentStyle = resultStyles[result.classification];
  const displayValue = scannedValue.length > 150 ? `${scannedValue.substring(0, 147)}...` : scannedValue;
  const isUrl = scannedValue && (scannedValue.startsWith('http://') || scannedValue.startsWith('https://'));

  return (
    <div className={`p-6 rounded-xl border ${currentStyle.bgColor} ${currentStyle.borderColor} transition-all duration-300`}>
      <div className="flex flex-col md:flex-row items-center gap-4">
        {currentStyle.icon}
        <div className="text-center md:text-left overflow-hidden">
          <h3 className={`text-2xl font-bold ${currentStyle.textColor}`}>{currentStyle.title}</h3>
          {scannedValue && <p className="text-gray-300 font-mono break-all mt-1">{displayValue}</p>}
        </div>
      </div>
      <p className="mt-4 text-gray-400">{result.explanation}</p>
      {result.classification === DetectionStatus.SAFE && isUrl && (
        <a 
          href={scannedValue} 
          target="_blank" 
          rel="noopener noreferrer" 
          className="mt-4 inline-block bg-blue-600 hover:bg-blue-700 text-white font-bold py-2 px-4 rounded-lg transition-colors"
        >
          Open Link Safely
        </a>
      )}
    </div>
  );
};

export default ResultDisplay;