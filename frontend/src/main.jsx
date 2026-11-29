import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import App from './App.jsx';
import { AppStatusProvider } from './context/AppStatusContext.jsx';
import './styles/global.css';
import './styles/layout.css';
import './styles/components.css';
import './styles/tables.css';
import './styles/forms.css';
import './styles/dashboard.css';

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <BrowserRouter>
      <AppStatusProvider>
        <App />
      </AppStatusProvider>
    </BrowserRouter>
  </React.StrictMode>,
);
