import React, { useState, useCallback } from 'react';
import { analyzeInstagramProfile } from '../services/geminiService';
import { recordScanEvent } from '../services/dashboardService';
import { AnalysisResult, DetectionStatus } from '../types';
import ResultDisplay from './ResultDisplay';
import { LaserScanOverlay } from './motion/LaserScanOverlay';

const InstagramScanner: React.FC = () => {
  const [username, setUsername] = useState('');
  const [posts, setPosts] = useState('');
  const [followers, setFollowers] = useState('');
  const [following, setFollowing] = useState('');
  const [bio, setBio] = useState('');
  const [isPrivate, setIsPrivate] = useState(false);

  const [isLoading, setIsLoading] = useState(false);
  const [result, setResult] = useState<AnalysisResult | null>(null);

  const handleAnalysis = useCallback(async () => {
    const trimmedUsername = username.trim().replace(/^@/, '');
    if (!trimmedUsername) {
        setResult({
            classification: DetectionStatus.ERROR,
            explanation: "Username cannot be empty. Please enter a valid Instagram username to scan."
        });
        return;
    }
    setIsLoading(true);
    setResult(null);
    const analysisResult = await analyzeInstagramProfile({
        username: trimmedUsername,
        posts,
        followers,
        following,
        bio,
        isPrivate,
    });
    setResult(analysisResult);
    setIsLoading(false);
    void recordScanEvent({
      scan_type: 'instagram',
      source: 'web_instagram_scanner',
      target: `@${trimmedUsername}`,
      verdict: analysisResult.classification,
      explanation: analysisResult.explanation,
      details: { posts, followers, following, isPrivate, xai: analysisResult.xai },
    });
  }, [username, posts, followers, following, bio, isPrivate]);

  const resultTitles = {
    [DetectionStatus.SAFE]: 'Likely Genuine',
    [DetectionStatus.SUSPICIOUS]: 'Suspicious Profile',
    [DetectionStatus.PHISHING]: 'Likely Fake/Bot',
    [DetectionStatus.ERROR]: 'Analysis Error'
  };
  
  const displayUsername = username.trim() ? `@${username.trim().replace(/^@/, '')}` : '';

  return (
    <div className="max-w-3xl mx-auto p-4 md:p-8">
      <div className="text-center mb-8">
        <h1 className="text-4xl font-bold bg-clip-text text-transparent bg-gradient-to-r from-blue-400 to-purple-500 mb-2">
          Instagram Profile Scanner
        </h1>
        <p className="text-gray-400">Enter a username and optional details to check for signs of a fake or bot account.</p>
      </div>

      <div className="space-y-4 mb-8">
        {/* Username Input */}
        <div className="relative">
            <span className="absolute inset-y-0 left-0 flex items-center pl-3 text-gray-500">@</span>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value.replace(/^@/, ''))}
              placeholder="instagram_username"
              className="w-full bg-gray-800 border border-gray-700 text-white rounded-lg p-3 pl-7 focus:ring-2 focus:ring-blue-500 focus:outline-none"
              disabled={isLoading}
            />
        </div>

        {/* Optional Details Section */}
        <div className="bg-gray-800/50 border border-gray-700/50 rounded-lg p-4 space-y-4">
            <h3 className="text-lg font-semibold text-gray-300">Optional Details for Higher Accuracy</h3>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <input type="number" value={posts} onChange={e => setPosts(e.target.value)} placeholder="Posts" className="bg-gray-900 border border-gray-700 text-white rounded-lg p-3 focus:ring-2 focus:ring-blue-500 focus:outline-none" disabled={isLoading} />
                <input type="number" value={followers} onChange={e => setFollowers(e.target.value)} placeholder="Followers" className="bg-gray-900 border border-gray-700 text-white rounded-lg p-3 focus:ring-2 focus:ring-blue-500 focus:outline-none" disabled={isLoading} />
                <input type="number" value={following} onChange={e => setFollowing(e.target.value)} placeholder="Following" className="bg-gray-900 border border-gray-700 text-white rounded-lg p-3 focus:ring-2 focus:ring-blue-500 focus:outline-none" disabled={isLoading} />
            </div>
            <textarea
                value={bio}
                onChange={(e) => setBio(e.target.value)}
                placeholder="Paste profile bio here..."
                className="w-full bg-gray-900 border border-gray-700 text-white rounded-lg p-3 focus:ring-2 focus:ring-blue-500 focus:outline-none min-h-[100px] resize-y"
                disabled={isLoading}
                aria-label="Profile bio"
            />
            <div className="flex items-center justify-between">
                <label htmlFor="is-private" className="text-gray-300 cursor-pointer">Is the account private?</label>
                <button
                    id="is-private"
                    onClick={() => !isLoading && setIsPrivate(!isPrivate)}
                    className={`relative inline-flex items-center h-6 rounded-full w-11 transition-colors disabled:opacity-50 ${isPrivate ? 'bg-blue-600' : 'bg-gray-600'}`}
                    disabled={isLoading}
                    type="button"
                    aria-pressed={isPrivate}
                >
                    <span className={`inline-block w-4 h-4 transform bg-white rounded-full transition-transform ${isPrivate ? 'translate-x-6' : 'translate-x-1'}`} />
                </button>
            </div>
        </div>
        
        <button
          onClick={handleAnalysis}
          disabled={isLoading || !username.trim()}
          className="w-full bg-blue-600 text-white font-bold rounded-lg px-6 py-3 hover:bg-blue-700 transition-all disabled:bg-gray-600 disabled:cursor-not-allowed flex items-center justify-center"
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
            'Analyze Profile'
          )}
        </button>
      </div>

      {isLoading && (
        <div className="mb-6">
          <LaserScanOverlay
            compact
            title="Evaluating profile signals…"
            subtitle="Checking follower ratios, bio patterns, and impersonation cues."
          />
        </div>
      )}

      <ResultDisplay result={result} scannedValue={displayUsername} titles={resultTitles} moduleName="Instagram Profile Scanner" scanType="instagram" />
    </div>
  );
};

export default InstagramScanner;
