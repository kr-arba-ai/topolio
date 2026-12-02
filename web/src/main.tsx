import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router';
import { EditorPage } from './pages/EditorPage';
import './styles/app.css';

// Routes. Planned additions: /login and /workspaces (workspace picker that
// lists saved topologies). The editor is already addressed by workspace and
// topology so those screens only need to link here.
createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <BrowserRouter>
      <Routes>
        <Route path="/w/:workspace/t/:topology" element={<EditorPage />} />
        <Route path="*" element={<Navigate to="/w/default/t/default" replace />} />
      </Routes>
    </BrowserRouter>
  </StrictMode>,
);
