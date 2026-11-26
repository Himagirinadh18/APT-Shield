import { Navigate, Route, Routes } from 'react-router-dom'
import { auth } from './services/api'
import Layout from './components/Layout'
import Landing from './pages/Landing'
import Auth from './pages/Auth'
import Dashboard from './pages/Dashboard'
import Analysis from './pages/Analysis'
import ApiCalls from './pages/ApiCalls'
import Gnn from './pages/Gnn'
import GraphPage from './pages/GraphPage'
import Apt from './pages/Apt'
import Intel from './pages/Intel'
import Reports from './pages/Reports'

const Guard = ({ children }) => auth.get() ? children : <Navigate to="/login" replace />
export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Landing />} />
      <Route path="/login" element={<Auth mode="login" />} />
      <Route path="/register" element={<Auth mode="register" />} />
      <Route path="/app" element={<Guard><Layout /></Guard>}>
        <Route index element={<Navigate to="dashboard" replace />} />
        <Route path="dashboard" element={<Dashboard />} />
        <Route path="analysis" element={<Analysis />} />
        <Route path="api-calls" element={<ApiCalls />} />
        <Route path="gnn" element={<Gnn />} />
        <Route path="graph" element={<GraphPage />} />
        <Route path="apt" element={<Apt />} />
        <Route path="intel" element={<Intel />} />
        <Route path="reports" element={<Reports />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>)
}
