import React from 'react';
import { useLocation, useRoutes } from 'react-router-dom';
import { TransitionGroup, CSSTransition } from 'react-transition-group';
import Home from './components/Home';
import URLScanner from './components/URLScanner';
import QRScanner from './components/QRScanner';
import About from './components/About';
import NavBar from './components/NavBar';
import TextScanner from './components/SMSScanner';
import Contact from './components/Contact';
import ThankYou from './components/ThankYou';
import InstagramScanner from './components/InstagramScanner';
import Chatbot from './components/Chatbot';

// Define routes as a config array for `useRoutes` and add a stable `nodeRef` for each page.
// This is essential for `CSSTransition` to work correctly without `findDOMNode`.
const routesConfig = [
  { path: '/', element: <Home />, nodeRef: React.createRef<HTMLDivElement>() },
  { path: '/url-scanner', element: <URLScanner />, nodeRef: React.createRef<HTMLDivElement>() },
  { path: '/qr-scanner', element: <QRScanner />, nodeRef: React.createRef<HTMLDivElement>() },
  { path: '/text-scanner', element: <TextScanner />, nodeRef: React.createRef<HTMLDivElement>() },
  { path: '/instagram-scanner', element: <InstagramScanner />, nodeRef: React.createRef<HTMLDivElement>() },
  { path: '/chatbot', element: <Chatbot />, nodeRef: React.createRef<HTMLDivElement>() },
  { path: '/contact', element: <Contact />, nodeRef: React.createRef<HTMLDivElement>() },
  { path: '/about', element: <About />, nodeRef: React.createRef<HTMLDivElement>() },
  { path: '/thank-you', element: <ThankYou />, nodeRef: React.createRef<HTMLDivElement>() },
];

const pageStyle = `
.fade-enter {
  opacity: 0;
  transform: scale(0.95);
}
.fade-enter-active {
  opacity: 1;
  transform: scale(1);
  transition: opacity 300ms, transform 300ms;
}
.fade-exit {
  opacity: 1;
  transform: scale(1);
}
.fade-exit-active {
  opacity: 0;
  transform: scale(0.95);
  transition: opacity 300ms, transform 300ms;
}
`;

const App: React.FC = () => {
  const location = useLocation();
  // The `useRoutes` hook returns the element that matches the current location.
  const element = useRoutes(routesConfig, location);

  // Find the current route's config to access its `nodeRef`.
  const currentRoute = routesConfig.find(route => route.path === location.pathname);

  return (
    <>
      <style>{pageStyle}</style>
      <main className="pb-24">
        <TransitionGroup component={null}>
          {/*
            The `key` on `CSSTransition` tells `TransitionGroup` when the page has changed.
            `nodeRef` is passed to avoid deprecated `findDOMNode` and give a direct
            reference to the DOM element for animation.
          */}
          <CSSTransition
            key={location.pathname}
            nodeRef={currentRoute?.nodeRef}
            timeout={300}
            classNames="fade"
            unmountOnExit
          >
            {/*
              This wrapper div gets the `ref` and contains the page content.
              It's the element that `CSSTransition` will apply CSS classes to.
            */}
            <div ref={currentRoute?.nodeRef}>
              {element}
            </div>
          </CSSTransition>
        </TransitionGroup>
      </main>
      <NavBar />
    </>
  );
};

export default App;
