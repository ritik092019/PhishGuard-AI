import React from 'react';
import { Link } from 'react-router-dom';
import { CheckCircleIcon } from './Icons';

const ThankYou: React.FC = () => {
  return (
    <div className="max-w-3xl mx-auto p-4 md:p-8 flex items-center justify-center min-h-[calc(100vh-12rem)]">
      <div className="bg-gray-800 p-8 rounded-xl shadow-lg text-center">
        <CheckCircleIcon className="h-16 w-16 text-green-400 mx-auto" />
        <h1 className="text-3xl font-bold text-white mt-6">Thank You!</h1>
        <p className="text-gray-300 mt-2">
          Your message has been sent successfully. We'll get back to you soon.
        </p>
        <Link
          to="/"
          className="mt-8 inline-block bg-blue-600 hover:bg-blue-700 text-white font-bold py-2 px-6 rounded-lg transition-colors"
        >
          Back to Home
        </Link>
      </div>
    </div>
  );
};

export default ThankYou;
