import React, { useState, useEffect, useRef, useCallback } from 'react';
import type { Chat } from '@google/genai';
import { gemini } from '../services/geminiClient';
import { GEMINI_MODEL } from '../services/geminiModel';
import { SparklesIcon, PaperAirplaneIcon, UserIcon } from './Icons';
import { ChatMessage } from '../types';

// Declare markdown-it from the global scope (loaded via script in index.html)
declare const markdownit: any;

const Chatbot: React.FC = () => {
    const [chat, setChat] = useState<Chat | null>(null);
    const [history, setHistory] = useState<ChatMessage[]>([]);
    const [userInput, setUserInput] = useState('');
    const [isLoading, setIsLoading] = useState(false);
    const md = useRef(typeof markdownit !== 'undefined' ? markdownit({ html: false, linkify: true, typographer: true }) : null).current;
    const chatContainerRef = useRef<HTMLDivElement>(null);

    useEffect(() => {
        const initChat = () => {
            try {
                const chatSession = gemini.chats.create({
                    model: GEMINI_MODEL,
                    config: {
                        systemInstruction: "You are a friendly and helpful AI assistant for a Phishing Detector website. Your role is to educate users about phishing, explain how to use the website's tools (URL Scanner, QR Scanner, SMS/Email Scanner, Instagram Profile Scanner), and answer general questions about online security. Be concise and easy to understand. Format your responses with markdown for better readability (e.g., using lists, bold text, etc.). Do not give financial advice or ask for personal information.",
                    },
                });
                setChat(chatSession);
                setHistory([
                    {
                        role: 'model',
                        content: "Hello! I'm your AI security assistant. How can I help you learn about phishing or use this website's tools today?"
                    }
                ]);
            } catch (error) {
                console.error("Failed to initialize AI Chat:", error);
                 setHistory([
                    {
                        role: 'model',
                        content: "Sorry, the AI assistant failed to start. Please check your API key configuration and network connection."
                    }
                ]);
            }
        };
        initChat();
    }, []);
    
    useEffect(() => {
        if (chatContainerRef.current) {
            chatContainerRef.current.scrollTop = chatContainerRef.current.scrollHeight;
        }
    }, [history]);

    const handleSendMessage = useCallback(async (e: React.FormEvent) => {
        e.preventDefault();
        if (!userInput.trim() || !chat || isLoading) return;

        const text = userInput;
        setUserInput('');
        setIsLoading(true);

        // Add user message and a placeholder for the model's response in one go
        setHistory(prev => [...prev, { role: 'user', content: text }, { role: 'model', content: '' }]);

        try {
            const stream = await chat.sendMessageStream({ message: text });
            
            let accumulatedResponse = '';
            for await (const chunk of stream) {
                accumulatedResponse += chunk.text;
                // Update the content of the last message (the model's placeholder)
                setHistory(prev => {
                    const newHistory = [...prev];
                    newHistory[newHistory.length - 1].content = accumulatedResponse;
                    return newHistory;
                });
            }

        } catch (error) {
            console.error("Error sending message:", error);
            setHistory(prev => {
                const newHistory = [...prev];
                // Update the placeholder with an error message
                newHistory[newHistory.length - 1].content = "Sorry, I encountered an error. Please try again.";
                return newHistory;
            });
        } finally {
            setIsLoading(false);
        }
    }, [userInput, chat, isLoading]);

    const renderMessageContent = (content: string) => {
        if (md) {
            const renderedHtml = md.render(content);
            // Add prose for typography styling, prose-invert for dark mode, and max-w-none to override width constraints
            return <div className="prose prose-invert prose-sm max-w-none" dangerouslySetInnerHTML={{ __html: renderedHtml }} />;
        }
        return <p>{content}</p>;
    };

    return (
        <div className="flex flex-col h-[calc(100vh-8rem)] max-w-3xl mx-auto">
             <div className="text-center p-4">
                <h1 className="text-3xl font-bold bg-clip-text text-transparent bg-gradient-to-r from-blue-400 to-purple-500">
                  AI Assistant
                </h1>
                <p className="text-gray-400 text-sm">Ask me about phishing, scams, or how to use this app.</p>
            </div>
            <div ref={chatContainerRef} className="flex-grow overflow-y-auto p-4 space-y-6">
                {history.map((msg, index) => (
                    <div key={index} className={`flex items-start gap-3 ${msg.role === 'user' ? 'justify-end' : 'items-end'}`}>
                       {msg.role === 'model' && (
                            <div className="w-8 h-8 rounded-full bg-blue-500/20 flex items-center justify-center flex-shrink-0">
                                <SparklesIcon className="w-5 h-5 text-blue-400" />
                            </div>
                        )}
                        <div className={`max-w-md rounded-xl px-4 py-3 shadow-md ${msg.role === 'user' ? 'bg-blue-600' : 'bg-gray-800'}`}>
                           {msg.content ? renderMessageContent(msg.content) : <span className="breathing-dot"></span>}
                        </div>
                         {msg.role === 'user' && (
                            <div className="w-8 h-8 rounded-full bg-gray-700 flex items-center justify-center flex-shrink-0">
                                <UserIcon className="w-5 h-5 text-gray-300" />
                            </div>
                        )}
                    </div>
                ))}
                 <style>{`
                    .prose a { color: #60a5fa; text-decoration: underline; }
                    .prose a:hover { color: #93c5fd; }
                    .prose code { color: #f9fafb; background-color: rgba(0,0,0,0.2); padding: 0.2em 0.4em; border-radius: 0.25rem; }
                    .prose ul, .prose ol { padding-left: 1.25rem; }
                    .prose-sm { font-size: 0.9rem; }
                    .max-w-none { max-width: none; }

                    .breathing-dot {
                        display: inline-block;
                        width: 8px;
                        height: 8px;
                        background-color: #9ca3af;
                        border-radius: 50%;
                        animation: breathing 1.5s infinite ease-in-out;
                    }
                    @keyframes breathing {
                        0%, 100% { transform: scale(0.5); opacity: 0.5; }
                        50% { transform: scale(1); opacity: 1; }
                    }
                `}</style>
            </div>
            <div className="p-4 bg-gray-900/80 backdrop-blur-sm border-t border-gray-800">
                <form onSubmit={handleSendMessage} className="flex items-center gap-2">
                    <input
                        type="text"
                        value={userInput}
                        onChange={(e) => setUserInput(e.target.value)}
                        placeholder="Type your message..."
                        className="flex-grow bg-gray-800 border border-gray-700 text-white rounded-lg p-3 focus:ring-2 focus:ring-blue-500 focus:outline-none transition"
                        disabled={isLoading}
                    />
                    <button
                        type="submit"
                        disabled={isLoading || !userInput.trim()}
                        className="bg-blue-600 text-white font-bold rounded-lg p-3 hover:bg-blue-700 transition-all disabled:bg-gray-600 disabled:cursor-not-allowed flex items-center justify-center"
                        aria-label="Send message"
                    >
                        <PaperAirplaneIcon />
                    </button>
                </form>
            </div>
        </div>
    );
};

export default Chatbot;
