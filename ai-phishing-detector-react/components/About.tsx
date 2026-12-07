
import React from 'react';
import { InformationCircleIcon } from './Icons';

const About: React.FC = () => {
  return (
    <div className="max-w-3xl mx-auto p-4 md:p-8">
      <div className="text-center mb-12">
        <h1 className="text-4xl font-bold bg-clip-text text-transparent bg-gradient-to-r from-blue-400 to-purple-500 mb-2">
          About Phishing Detection
        </h1>
        <p className="text-gray-400">Understanding the threat and how we help.</p>
      </div>

      <div className="space-y-8 text-gray-300">
        <div className="bg-gray-800 p-6 rounded-xl">
          <h2 className="text-2xl font-bold text-white mb-3">What is Phishing?</h2>
          <p>
            Phishing is a type of social engineering attack where malicious actors attempt to trick individuals into divulging sensitive information such as usernames, passwords, and credit card details. They do this by disguising themselves as a trustworthy entity in an electronic communication, like an email, text message, or a fake website that looks legitimate.
          </p>
        </div>

        <div className="bg-gray-800 p-6 rounded-xl">
          <h2 className="text-2xl font-bold text-white mb-3">How This App Detects It</h2>
          <p>
            This application uses Google's powerful Gemini AI model to perform real-time analysis of URLs and text content from emails or SMS messages. Instead of just matching keywords, the AI examines structure, context, and other characteristics to identify patterns commonly used in phishing attacks. It provides a classification (Safe, Suspicious, or Phishing) and an explanation to help you make an informed decision before clicking a link or trusting a message.
          </p>
        </div>

        <div className="border border-yellow-400/50 bg-yellow-900/20 p-6 rounded-xl flex items-start gap-4">
          <InformationCircleIcon className="w-8 h-8 text-yellow-400 flex-shrink-0 mt-1" />
          <div>
            <h2 className="text-2xl font-bold text-yellow-300 mb-3">Disclaimer</h2>
            <p className="text-yellow-200">
              This is an AI-assisted tool, and while it is highly effective, no detection method is 100% foolproof. Always exercise caution when clicking links or sharing personal information. Verify requests through official channels and look for signs of phishing yourself. This tool should be used as a helpful guide, not as a guarantee of safety.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};

export default About;
