import React from 'react';
import ReactDOM from 'react-dom/client';
import '@fontsource-variable/inter';
import '@fontsource-variable/jetbrains-mono';
import { App } from './App';
import { BRAND } from './brand';
import { ErrorBoundary } from './components/ErrorBoundary';
import './styles/glass.css';

document.title = BRAND.name;
try {
  const saved = localStorage.getItem(`${BRAND.storagePrefix}_theme`);
  document.documentElement.setAttribute('data-theme', saved === 'white' ? 'white' : 'graphite');
} catch {
  document.documentElement.setAttribute('data-theme', 'graphite');
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </React.StrictMode>,
);
