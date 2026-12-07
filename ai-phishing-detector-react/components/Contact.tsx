import React, { useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';

// Declare emailjs as a global variable provided by the script in index.html
declare const emailjs: any;

const Contact: React.FC = () => {
  const formRef = useRef<HTMLFormElement>(null);
  const navigate = useNavigate();
  const [isSending, setIsSending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const sendEmail = (e: React.FormEvent) => {
    e.preventDefault();
    if (!formRef.current) return;

    if (typeof emailjs === 'undefined') {
        setError("Contact service is not available. Please check your internet connection and try again.");
        return;
    }

    setIsSending(true);
    setError(null);

    emailjs
      .sendForm(
        'service_vcmyyqs', // Replace with your EmailJS Service ID
        'template_7edfwgv', // Replace with your EmailJS Template ID
        formRef.current,
        'xrWmMqA3z05EGhZpi' // Replace with your EmailJS Public Key
      )
      .then(
        () => {
          setIsSending(false);
          navigate('/thank-you');
        },
        (err: any) => {
          console.error('Message sending failed', err);
          setError('Failed to send message. Please try again later.');
          setIsSending(false);
        }
      );
  };

  return (
    <div className="max-w-3xl mx-auto p-4 md:p-8">
      <div className="text-center mb-8">
        <h1 className="text-4xl font-bold bg-clip-text text-transparent bg-gradient-to-r from-blue-400 to-purple-500 mb-2">
          Contact Us
        </h1>
        <p className="text-gray-400">
          Have a question or feedback? Fill out the form below.
        </p>
      </div>

      <form ref={formRef} onSubmit={sendEmail} className="space-y-6">
        <input
          type="text"
          name="user_name"
          placeholder="Your Name"
          required
          className="w-full bg-gray-800 border border-gray-700 text-white rounded-lg p-3 focus:ring-2 focus:ring-blue-500 focus:outline-none transition"
          disabled={isSending}
        />
        <input
          type="email"
          name="user_email"
          placeholder="Your Email"
          required
          className="w-full bg-gray-800 border border-gray-700 text-white rounded-lg p-3 focus:ring-2 focus:ring-blue-500 focus:outline-none transition"
          disabled={isSending}
        />
        <textarea
          name="message"
          placeholder="Your Message"
          rows={5}
          required
          className="w-full bg-gray-800 border border-gray-700 text-white rounded-lg p-3 focus:ring-2 focus:ring-blue-500 focus:outline-none resize-y transition"
          disabled={isSending}
        ></textarea>
        
        {error && (
            <div className="p-3 text-sm text-red-300 bg-red-900/50 rounded-lg text-center" role="alert">
                {error}
            </div>
        )}

        <button
          type="submit"
          disabled={isSending}
          className="w-full bg-blue-600 text-white font-bold rounded-lg px-6 py-3 hover:bg-blue-700 transition-all disabled:bg-gray-600 disabled:cursor-not-allowed flex items-center justify-center"
        >
          {isSending ? (
            <>
              <svg className="animate-spin -ml-1 mr-3 h-5 w-5 text-white" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
                <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
                <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
              </svg>
              Sending...
            </>
          ) : (
            'Send Message'
          )}
        </button>
      </form>
    </div>
  );
};

export default Contact;
