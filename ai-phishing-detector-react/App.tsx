import { useEffect } from 'react';
import { Route, Routes, useLocation } from 'react-router-dom';
import { AnimatePresence, MotionConfig, motion } from 'framer-motion';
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
import SecurityDashboard from './components/dashboard/SecurityDashboard';
import FileScanner from './components/file-scanner/FileScanner';
import { CyberNetworkBackground } from './components/motion/CyberNetworkBackground';

export default function App() {
  const location = useLocation();
  const { pathname } = location;
  const isUrlRoute = pathname === '/' || pathname === '/url-scanner';

  useEffect(() => {
    window.scrollTo(0, 0);
  }, [pathname]);

  return (
    <MotionConfig reducedMotion="user">
      <CyberNetworkBackground />
      <div className="relative z-10">
        <NavBar />
        <AnimatePresence mode="wait">
          <motion.main
            key={pathname}
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -4 }}
            transition={{ duration: 0.2, ease: [0.22, 1, 0.36, 1] }}
            className={isUrlRoute ? 'page-content' : 'page-content secondary-page'}
          >
            <Routes location={location}>
              <Route path="/" element={<Home />} />
              <Route path="/dashboard" element={<SecurityDashboard />} />
              <Route path="/url-scanner" element={<URLScanner />} />
              <Route path="/file-scanner" element={<FileScanner />} />
              <Route path="/qr-scanner" element={<QRScanner />} />
              <Route path="/text-scanner" element={<SMSScanner />} />
              <Route path="/instagram-scanner" element={<InstagramScanner />} />
              <Route path="/chatbot" element={<Chatbot />} />
              <Route path="/contact" element={<Contact />} />
              <Route path="/about" element={<About />} />
              <Route path="/thank-you" element={<ThankYou />} />
            </Routes>
          </motion.main>
        </AnimatePresence>
      </div>
    </MotionConfig>
  );
}
