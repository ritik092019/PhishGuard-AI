import { useEffect } from 'react';
import { Route, Routes, useLocation } from 'react-router-dom';
import Home from './components/Home';
import URLScanner from './components/URLScanner';
import QRScanner from './components/QRScanner';
import About from './components/About';
import NavBar from './components/NavBar';
import SMSScanner from './components/SMSScanner';
import Contact from './components/Contact';
import ThankYou from './components/ThankYou';
import InstagramScanner from './components/InstagramScanner';
import Chatbot from './components/Chatbot';

export default function App() {
  const { pathname } = useLocation();
  const isUrlRoute = pathname === '/' || pathname === '/url-scanner';

  useEffect(() => {
    window.scrollTo(0, 0);
  }, [pathname]);

  return (
    <>
      <NavBar />
      <main key={pathname} className={isUrlRoute ? 'page-content' : 'page-content secondary-page'}>
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/url-scanner" element={<URLScanner />} />
          <Route path="/qr-scanner" element={<QRScanner />} />
          <Route path="/text-scanner" element={<SMSScanner />} />
          <Route path="/instagram-scanner" element={<InstagramScanner />} />
          <Route path="/chatbot" element={<Chatbot />} />
          <Route path="/contact" element={<Contact />} />
          <Route path="/about" element={<About />} />
          <Route path="/thank-you" element={<ThankYou />} />
        </Routes>
      </main>
    </>
  );
}
