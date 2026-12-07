import React from 'react';
import { useNavigate, Link } from 'react-router-dom';
import FeatureCard from './FeatureCard';
import { ShieldCheckIcon, QrCodeIcon, EnvelopeIcon, AiAssistantIcon } from './Icons';

const Home: React.FC = () => {
  const navigate = useNavigate();

  return (
    <div className="min-h-screen p-4 md:p-8">
      <div className="text-center pt-16 pb-24">
        <div className="relative inline-block">
            <div className="absolute -inset-1 bg-gradient-to-r from-blue-600 to-purple-600 rounded-full blur-lg opacity-75"></div>
            <h1 className="relative text-5xl md:text-6xl font-extrabold tracking-tight text-white">
              OminiShield
            </h1>
        </div>
        <p className="mt-6 max-w-3xl mx-auto text-lg text-gray-300">
          Your all-in-one solution to detect online threats. Analyze URLs, QR codes, messages, and get expert advice from our AI assistant.
        </p>
        <button
          onClick={() => navigate('/url-scanner')}
          className="mt-8 px-8 py-3 bg-blue-600 text-white font-bold rounded-full hover:bg-blue-700 transition-transform hover:scale-105"
        >
          Start Scanning
        </button>
      </div>

      <div className="max-w-7xl mx-auto grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-8">
        <Link to="/url-scanner" className="block h-full">
          <FeatureCard
            icon={<ShieldCheckIcon className="w-12 h-12" />}
            title="Real-Time URL Detection"
            description="Analyze suspicious URLs instantly to prevent credential theft and malware."
          />
        </Link>
        <Link to="/qr-scanner" className="block h-full">
          <FeatureCard
            icon={<QrCodeIcon className="w-12 h-12" />}
            title="QR Code Protection"
            description="Scan QR codes by uploading an image before they open dangerous links on your device."
          />
        </Link>
        <Link to="/text-scanner" className="block h-full">
          <FeatureCard
            icon={<EnvelopeIcon className="w-12 h-12" />}
            title="SMS & Email Analysis"
            description="Paste suspicious messages to check for red flags and hidden scams."
          />
        </Link>
        <Link to="/chatbot" className="block h-full">
            <FeatureCard
              icon={<AiAssistantIcon className="w-12 h-12" />}
              title="AI Security Assistant"
              description="Ask our AI about online security, identifying scams, and best practices to stay safe."
            />
        </Link>
      </div>

      <footer className="text-center text-gray-500 mt-24 pb-20">
        <p>Phishing Detector v1.1.0</p>
      </footer>
    </div>
  );
};

export default Home;
