/**
 * @file main.tsx
 * @brief Frontend entry point. The theme is applied before the first render to avoid a colour flash.
 */
import React from 'react';
import ReactDOM from 'react-dom/client';

import App from './App';
import './styles/base.css';
import './styles/layout.css';
import './styles/components.css';
import { applyTheme, loadTheme } from './theme/applyTheme';

applyTheme(loadTheme());

ReactDOM.createRoot(document.getElementById('root') as HTMLElement).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
