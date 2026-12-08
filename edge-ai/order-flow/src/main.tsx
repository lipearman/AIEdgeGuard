import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import './styles.css';
import { applyTheme } from './ui/palette';

applyTheme('dark');
createRoot(document.getElementById('root')!).render(<StrictMode><App /></StrictMode>);
