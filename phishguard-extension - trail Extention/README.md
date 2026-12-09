
# PhishGuard AI

## Features:
- Detects phishing URLs in real-time using a Chrome extension.
- Uses a FastAPI backend to analyze URLs.
- Simple rules-based detection (can be replaced with ML model later).

## How to Run:

### Backend:
From the `phishguard-extension - trail Extention` folder, run:
```
python -m pip install -r backend/requirements.txt
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

### Chrome Extension:
1. Go to `chrome://extensions/` in your browser.
2. Enable Developer Mode.
3. Click "Load Unpacked" and select the `extension` folder.

Now you're ready to test PhishGuard AI!
