import { useEffect, useState } from 'react'
import { api } from '../services/api'
import { Badge, Err, Notice } from '../components/UI'

export default function Intel() {
  const [d, setD] = useState(null), [q, setQ] = useState(''), [err, setErr] = useState('')
  useEffect(() => { api.intel().then(setD).catch(e => setErr(e.message)) }, [])
  if (err) return <Err e={err} />
  if (!d) return <div className="glass">Loading…</div>
  const m = s => JSON.stringify(s).toLowerCase().includes(q.toLowerCase())
  return (<>
    <h1 className="h1">Threat Intelligence</h1><Notice tone="cyan">{d.source}. Domains use the reserved .invalid TLD and IPs are documentation ranges; hashes are placeholders, not real malware.</Notice>
    <input className="inp" placeholder="Search threats, techniques, IOCs…" value={q} onChange={e => setQ(e.target.value)} />
    <div className="glass overflow-x-auto"><b>Threats</b><table className="w-full text-sm mt-2"><thead><tr><th>Name</th><th>Category</th><th>Severity</th><th>MITRE ATT&CK</th><th>Description</th></tr></thead>
      <tbody>{d.threats.filter(m).map(t => <tr key={t.name}><td><b>{t.name}</b></td><td>{t.category}</td><td><Badge v={t.severity} /></td><td>{t.techniques.join(', ')}</td><td className="text-slate-400">{t.description}</td></tr>)}</tbody></table></div>
    <div className="glass overflow-x-auto"><b>Indicators of compromise</b><table className="w-full text-sm mt-2"><thead><tr><th>Type</th><th>Value</th><th>Threat</th><th>Severity</th></tr></thead>
      <tbody>{d.iocs.filter(m).map((i, k) => <tr key={k}><td>{i.type}</td><td className="font-mono break-all">{i.value}</td><td>{i.threat}</td><td><Badge v={i.severity} /></td></tr>)}</tbody></table></div>
  </>)
}
