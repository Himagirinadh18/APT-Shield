import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../services/api'

export const Badge = ({ v }) => {
  const c = { malicious: 'bg-red-500/20 text-red-300', critical: 'bg-red-500/20 text-red-300', high: 'bg-orange-500/20 text-orange-300', suspicious: 'bg-amber-500/20 text-amber-300',
    medium: 'bg-amber-500/20 text-amber-300', benign: 'bg-emerald-500/20 text-emerald-300', low: 'bg-emerald-500/20 text-emerald-300' }[v] || 'bg-slate-500/20 text-slate-300'
  return <span className={'px-2 py-0.5 rounded-full text-xs font-semibold ' + c}>{v}</span>
}
export const Notice = ({ children, tone = 'amber' }) => <div className={`rounded-xl border px-4 py-3 text-sm ${tone === 'amber' ? 'border-amber-400/40 bg-amber-400/10 text-amber-200' : 'border-cyan-400/40 bg-cyan-400/10 text-cyan-200'}`}>{children}</div>
export const Stat = ({ label, value, color = '#22d3ee' }) => <div className="glass"><div className="text-slate-400 text-sm">{label}</div><div className="text-3xl font-bold" style={{ color }}>{value}</div></div>
export const Risk = ({ score }) => { const c = score >= 70 ? '#ef4444' : score >= 35 ? '#f59e0b' : '#10b981'
  return <div><div className="flex justify-between text-sm"><span>Risk score</span><b style={{ color: c }}>{score}/100</b></div><div className="h-2 rounded bg-slate-700 mt-1"><div className="h-2 rounded" style={{ width: score + '%', background: c, transition: 'width .8s' }} /></div></div> }
export const Err = ({ e }) => e ? <div className="text-red-300 text-sm">⚠ {e}</div> : null

// Shared hook: choose one of the user's analyses and load it.
export function usePicker() {
  const [list, setList] = useState(null), [id, setId] = useState(sessionStorage.getItem('sel') || ''), [data, setData] = useState(null), [err, setErr] = useState('')
  useEffect(() => { api.analyses().then(l => { setList(l); if (!id && l[0]) setId(String(l[0].id)) }).catch(e => setErr(e.message)) }, [])
  useEffect(() => { if (!id) return; sessionStorage.setItem('sel', id); setData(null); api.analysis(id).then(setData).catch(e => setErr(e.message)) }, [id])
  const picker = (
    <div className="flex flex-wrap gap-2 items-center">
      <select className="inp !w-auto min-w-[260px]" value={id} onChange={e => setId(e.target.value)}>
        {(list || []).map(a => <option key={a.id} value={a.id}>#{a.id} · {a.name} · {a.classification}</option>)}
      </select>
      <Err e={err} />
    </div>)
  const empty = list && !list.length ? <div className="glass">No analyses yet. <Link className="text-cyan-300 underline" to="/app/analysis">Upload a sample first →</Link></div> : null
  return { picker, data, empty, list }
}
