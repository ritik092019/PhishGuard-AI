# Run and deploy your AI Studio app

This contains everything you need to run your app locally.

View your app in AI Studio: https://ai.studio/apps/drive/1u-hQ0ZmPNoeS2R4sRwFkGXwvUbsCYGoN?showPreview=true&showCode=true&showAssistant=true

## Run Locally

**Prerequisites:**  Node.js


1. Install dependencies:
   `npm install`
2. Set `GEMINI_API_KEY` in `.env.local` to your Gemini API key.
3. Run the app:
   `npm run dev`

Vite forwards Gemini requests from the scanners and chatbot in development and preview. A deployment that serves the built files needs a server-side proxy for `/api/gemini`.
