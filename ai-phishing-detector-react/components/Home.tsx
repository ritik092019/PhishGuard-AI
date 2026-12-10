import { type AnimationEvent, useRef } from 'react';
import { Link } from 'react-router-dom';
import { motion } from 'framer-motion';
import { EnvelopeIcon, InstagramIcon, MalwareIcon, QrCodeIcon, ShieldCheckIcon } from './Icons';
import URLScanner from './URLScanner';

const tools = [
  { path: '/qr-scanner', title: 'QR code scanner', description: 'Upload a QR image and check where it leads.', Icon: QrCodeIcon },
  { path: '/text-scanner', title: 'Message scanner', description: 'Look for scam indicators in an SMS or email.', Icon: EnvelopeIcon },
  { path: '/instagram-scanner', title: 'Instagram scanner', description: 'Review a profile for signs of impersonation or spam.', Icon: InstagramIcon },
];

export default function Home() {
  const signalRef = useRef<HTMLSpanElement>(null);

  function placeSignal(event: AnimationEvent<HTMLSpanElement>) {
    const signal = signalRef.current;
    const timing = event.currentTarget.getAnimations()[0]?.effect?.getComputedTiming();
    if (!signal || typeof timing?.duration !== 'number') return;

    // Leave room at the end of the rotation for the full one-second reveal.
    const visibleFor = 1000;
    const angleFraction = .08 + Math.random() * (1 - visibleFor / timing.duration - .16);
    const angle = 2 * Math.PI * angleFraction;
    const radius = 24 + Math.random() * 19;
    const timeUntilPass = (angleFraction - (timing.progress ?? 0)) * timing.duration;

    signal.getAnimations().forEach(animation => animation.cancel());
    signal.style.left = `${50 + Math.sin(angle) * radius}%`;
    signal.style.top = `${50 - Math.cos(angle) * radius}%`;
    signal.animate([
      { opacity: 1, transform: 'scale(1.22)' },
      { opacity: 1, transform: 'scale(1)', offset: .2 },
      { opacity: 1, transform: 'scale(1)', offset: .58 },
      { opacity: 0, transform: 'scale(1)' },
    ], { delay: Math.max(0, timeUntilPass), duration: visibleFor });
  }

  return (
    <div className="shell workspace">
      <section className="hero">
        <div className="hero-content">
          <h1>Check a link<br /><span>before you click.</span></h1>
          <p>Scan a URL for phishing indicators and see what informed the verdict.</p>
        </div>
        <div className="hero-art" aria-hidden="true">
          <div className="radar">
            <span className="radar-sweep" onAnimationStart={placeSignal} onAnimationIteration={placeSignal} />
            <span className="radar-scan-line" />
            <span className="radar-signal" ref={signalRef}><MalwareIcon /></span>
            <span className="radar-center shield-pulse-badge"><ShieldCheckIcon /></span>
          </div>
        </div>
      </section>
      <URLScanner embedded />
      <section className="tool-section" aria-labelledby="other-tools">
        <h2 id="other-tools">Explore other tools</h2>
        <motion.div
          className="tool-grid"
          initial="hidden"
          animate="show"
          variants={{
            hidden: {},
            show: { transition: { staggerChildren: 0.07 } },
          }}
        >
          {tools.map(({ path, title, description, Icon }) => (
            <motion.div
              key={path}
              variants={{
                hidden: { opacity: 0, y: 10 },
                show: { opacity: 1, y: 0, transition: { duration: 0.25 } },
              }}
            >
              <Link className="tool-card" to={path}>
                <Icon aria-hidden="true" />
                <span><strong>{title}</strong><small>{description}</small></span>
                <span className="tool-arrow" aria-hidden="true">↗</span>
              </Link>
            </motion.div>
          ))}
        </motion.div>
      </section>
      <footer className="workspace-footer">OminiShield <span>·</span> Phishing detection tools</footer>
    </div>
  );
}
