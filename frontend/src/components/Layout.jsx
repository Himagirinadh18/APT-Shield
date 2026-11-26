import { useState } from 'react'
import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import { api, auth } from '../services/api'

const NAV = [['dashboard', 'Dashboard', '📊'], ['analysis', 'Malware Analysis', '🧪'], ['api-calls', 'API Call Analysis', '🧬'], ['gnn', 'GNN Behavior', '🧠'],
  ['graph', 'Call Graph', '🕸️'], ['apt', 'APT Attribution', '🎯'], ['intel', 'Threat Intelligence', '🛰️'], ['reports', 'Reports', '📄']]

export default function Layout() {
  const [open, setOpen] = useState(false), nav = useNavigate()
  const out = async () => { try { await api.logout() } catch {} auth.clear(); nav('/') }
  return (
    <div className="md:flex min-h-screen">
      <header className="md:hidden flex items-center justify-between p-3 glass !rounded-none">
        <b className="h1">🛡️ APT Shield</b><button className="btn2" onClick={() => setOpen(!open)}>☰</button>
      </header>
      <aside className={(open ? 'block' : 'hidden') + ' md:block w-full md:w-64 shrink-0 p-3 md:sticky md:top-0 md:h-screen'}>
        <div className="glass h-full flex flex-col gap-1">
          <div className="h1 mb-3 hidden md:block">🛡️ APT Shield</div>
          {NAV.map(([p, t, i]) => <NavLink key={p} to={'/app/' + p} onClick={() => setOpen(false)}
            className={({ isActive }) => 'px-3 py-2 rounded-lg transition ' + (isActive ? 'bg-cyan-400/15 text-cyan-200 border border-cyan-400/30' : 'hover:bg-slate-700/40 text-slate-300')}>{i} {t}</NavLink>)}
          <button className="btn2 mt-auto" onClick={out}>Logout</button>
        </div>
      </aside>
      <main className="flex-1 p-3 md:p-6 min-w-0 space-y-4"><Outlet /></main>
    </div>)
}
