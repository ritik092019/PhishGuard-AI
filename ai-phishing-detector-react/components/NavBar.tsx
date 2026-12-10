import { useLayoutEffect, useState } from 'react';
import { Link, NavLink } from 'react-router-dom';
import { NAV_ITEMS } from '../constants';
import { MoonIcon, ShieldCheckIcon, SparklesIcon, SunIcon } from './Icons';

const themeStorageKey = 'ominishield-theme';

export default function NavBar() {
  const [theme, setTheme] = useState<'light' | 'dark'>(() => {
    try {
      return localStorage.getItem(themeStorageKey) === 'light' ? 'light' : 'dark';
    } catch {
      return 'dark';
    }
  });
  const nextTheme = theme === 'dark' ? 'light' : 'dark';

  useLayoutEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem(themeStorageKey, theme);
    } catch {
      // The current theme still works when storage is unavailable.
    }
  }, [theme]);

  return (
    <header className="topbar">
      <div className="shell topbar-inner">
        <Link className="brand" to="/">
          <span className="brand-icon shield-pulse-badge"><ShieldCheckIcon aria-hidden="true" /></span>
          OminiShield
        </Link>
        <nav aria-label="Main navigation" className="primary-nav">
          {NAV_ITEMS.filter(item => item.path !== '/chatbot').map(item => (
            <NavLink key={item.path} to={item.path} end className="nav-link">
              {item.label}
            </NavLink>
          ))}
        </nav>
        <div className="topbar-actions">
          <NavLink to="/chatbot" className="assistant-link">
            <SparklesIcon aria-hidden="true" />
            AI Assistant
          </NavLink>
          <button type="button" className="theme-toggle" aria-label={`Switch to ${nextTheme} mode`}
            title={`Switch to ${nextTheme} mode`} onClick={() => setTheme(nextTheme)}>
            {theme === 'dark' ? <SunIcon aria-hidden="true" /> : <MoonIcon aria-hidden="true" />}
          </button>
        </div>
      </div>
    </header>
  );
}
