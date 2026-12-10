import { HomeIcon, ShieldCheckIcon, QrCodeIcon, InformationCircleIcon, EnvelopeIcon, ChatIcon, InstagramIcon, AiAssistantIcon } from './components/Icons';

export const NAV_ITEMS = [
  { path: '/', label: 'Home', icon: HomeIcon },
  { path: '/dashboard', label: 'Security Dashboard', icon: ShieldCheckIcon },
  { path: '/url-scanner', label: 'URL Scan', icon: ShieldCheckIcon },
  { path: '/file-scanner', label: 'File Scan', icon: ShieldCheckIcon },
  { path: '/qr-scanner', label: 'QR Scan', icon: QrCodeIcon },
  { path: '/text-scanner', label: 'SMS/Email', icon: EnvelopeIcon },
  { path: '/instagram-scanner', label: 'IG Scan', icon: InstagramIcon },
  { path: '/chatbot', label: 'AI Assistant', icon: AiAssistantIcon },
  { path: '/contact', label: 'Contact', icon: ChatIcon },
  { path: '/about', label: 'About', icon: InformationCircleIcon },
];