import { useState } from 'react'
import { api } from '../services/api'
import Cht from '../charts/Charts'
import { Err, Notice, usePicker } from '../components/UI'

export default function Apt() {
  const { picker, data, empty } = usePicker()
  const [m, setM] = useState(null), [err, setErr] = useState(''), [open, setOpen] = useState(0)
  const rerun = async () => { try { setErr(''); setM((await api.attribute(data.id)).matches) } catch (e) { setErr(e.message) } }
  const matches = m || data?.apt || []
  return (<>
    <h1 className="h1">APT Campaign Attribution</h1>
    <Notice><b>Behavioural similarity ≠ attribution.</b> Scores compare technique overlap (60%) and GNN graph-embedding similarity (40%) against simplified, illustrative profiles. No attacker attribution is confirmed or implied; shared techniques are common across many actors.</Notice>
    <div className="flex gap-2 flex-wrap">{picker}<button className="btn" onClick={rerun} disabled={!data}>Re-run comparison</button></div><Err e={err} />{empty}
    {data && !matches.length && <div className="glass">No behaviour data for this analysis.</div>}
    {!!matches.length && <>
      <div className="glass"><b>Similarity by profile</b><Cht type="bar" height={220} data={{ labels: matches.map(x => x.campaign), datasets: [{ label: 'Technique %', data: matches.map(x => x.technique_score), backgroundColor: '#22d3ee' }, { label: 'Embedding %', data: matches.map(x => x.embedding_score), backgroundColor: '#a78bfa' }] }} /></div>
      {matches.map((x, i) => <div key={x.campaign} className="glass cursor-pointer" onClick={() => setOpen(open === i ? -1 : i)}>
        <div className="flex justify-between items-center"><b>{x.campaign}</b><span className="text-xl font-bold text-cyan-300">{x.similarity}%</span></div>
        <div className="h-2 rounded bg-slate-700 mt-2"><div className="h-2 rounded bg-gradient-to-r from-cyan-400 to-purple-500" style={{ width: x.similarity + '%' }} /></div>
        {open === i && <div className="mt-3 text-sm space-y-2"><p className="text-slate-400">{x.description}</p>
          <div><b>Evidence — shared ATT&CK techniques</b>{x.shared_techniques.map(t => <div key={t.id}>• {t.id} {t.name}: observed via <code className="text-cyan-300">{t.observed_apis.join(', ')}</code></div>)}{!x.shared_techniques.length && <div className="text-slate-400">None.</div>}</div>
          <div className="text-slate-400">Profile techniques not observed: {x.unmatched_profile_techniques.join(', ') || '—'}</div>
          <div className="text-xs text-amber-300">{x.status}</div></div>}
      </div>)}</>}
  </>)
}
