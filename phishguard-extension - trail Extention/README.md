
# PhishGuard AI

## Features:
- Detects phishing URLs in real-time using a Chrome extension.
- Uses a FastAPI backend to analyze URLs.
- Simple rules-based detection (can be replaced with ML model later).

## How to Run:

### Backend:
1. Navigate to backend folder:
```
cd backend
pip install -r requirements.txt
uvicorn main:app --reload
```

### Chrome Extension:
1. Go to `chrome://extensions/` in your browser.
2. Enable Developer Mode.
3. Click "Load Unpacked" and select the `extension` folder.

Now you're ready to test PhishGuard AI!
