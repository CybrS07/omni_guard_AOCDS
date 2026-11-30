import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import App from './App.jsx'
import ScanGate from './scan/ScanGate.jsx'
import { Theme } from './theme/theme.jsx'
import './styles.css'
import './components/ui.css'

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <Theme>
      <ScanGate>
        <BrowserRouter>
          <App />
        </BrowserRouter>
      </ScanGate>
    </Theme>
  </StrictMode>,
)
