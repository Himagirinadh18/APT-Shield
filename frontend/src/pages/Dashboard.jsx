import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../services/api'
import Cht from '../charts/Charts'
import { Badge, Err, Stat } from '../components/UI'

export default function Dashboard() {
  const [d, setD] = useState(null), [err, setErr] = useState('')
  useEffect(() => { api.dashboard().then(setD).catch(e => setErr(e.message)) }, [])
  if (err) return <Err e={err} />
  if (!d) return <div className="glass">Loading…</div>
  return (<>
    <h1 className="h1">Security Dashboard</h1>
    <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
      <Stat label="Analyzed samples" value={d.total} /><Stat label="Malicious" value={d.malicious} color="#f87171" />
      <Stat label="Benign" value={d.benign} color="#34d399" /><Stat label="High-risk threats" value={d.high_risk} color="#fb923c" /></div>
    {!d.total && <div className="glass">No data yet — <Link className="text-cyan-300 underline" to="/app/analysis">analyze a sample</Link> (sample logs are built in).</div>}
    <div className="grid lg:grid-cols-3 gap-4">
      <div className="glass"><b>Detection breakdown</b><Cht type="doughnut" data={{ labels: ['malicious', 'suspicious', 'benign'], datasets: [{ data: [d.malicious, d.suspicious, d.benign], backgroundColor: ['#f87171', '#fbbf24', '#34d399'], borderWidth: 0 }] }} /></div>
      <div className="glass"><b>Risk levels</b><Cht type="bar" data={{ labels: ['low', 'medium', 'high'], datasets: [{ data: ['low', 'medium', 'high'].map(k => d.risk_buckets[k] || 0), backgroundColor: ['#34d399', '#fbbf24', '#f87171'] }] }} options={{ plugins: { legend: { display: false } } }} /></div>
      <div className="glass"><b>Activity (7 days)</b><Cht type="line" data={{ labels: d.timeline.labels, datasets: [{ data: d.timeline.values, borderColor: '#22d3ee', backgroundColor: 'rgba(34,211,238,.15)', fill: true, tension: .35 }] }} options={{ plugins: { legend: { display: false } } }} /></div></div>
    <div className="glass overflow-x-auto"><b>Recent analysis activity</b>
      <table className="w-full text-sm mt-2"><thead><tr><th>ID</th><th>File</th><th>Class</th><th>Risk</th><th>Time</th></tr></thead>
        <tbody>{d.recent.map(r => <tr key={r.id}><td>#{r.id}</td><td>{r.name}</td><td><Badge v={r.classification} /></td><td>{r.risk_score}</td><td>{new Date(r.created_at + 'Z').toLocaleString()}</td></tr>)}</tbody></table></div>
  </>)
}
