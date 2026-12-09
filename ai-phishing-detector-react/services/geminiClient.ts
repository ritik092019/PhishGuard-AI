import { GoogleGenAI } from '@google/genai';

export const gemini = new GoogleGenAI({
  apiKey: 'local-proxy',
  httpOptions: { baseUrl: new URL('/api/gemini', window.location.origin).href },
});
