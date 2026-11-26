import Cht, { PALETTE } from '../charts/Charts'
import { Badge, usePicker } from '../components/UI'

export default function ApiCalls() {
  const { picker, data, empty } = usePicker()
  return (<>
    <h1 className="h1">Windows API Call Analysis</h1>{picker}{empty}
    {data && (!data.api.total ? <div className="glass">This analysis has no API calls (binary was not executed).</div> : <>
      <div className="grid lg:grid-cols-3 gap-4">
        <div className="glass"><b>Category mix</b><Cht type="doughnut" data={{ labels: Object.keys(data.api.categories), datasets: [{ data: Object.values(data.api.categories), backgroundColor: PALETTE, borderWidth: 0 }] }} /></div>
        <div className="glass lg:col-span-2"><b>Most frequent APIs</b><Cht type="bar" data={{ labels: Object.keys(data.api.counts).slice(0, 12), datasets: [{ data: Object.values(data.api.counts).slice(0, 12), backgroundColor: '#22d3ee' }] }} options={{ plugins: { legend: { display: false } } }} /></div></div>
      <div className="glass"><b>Suspicious API combinations</b>
        {data.combos.map(c => <div key={c.name} className="mt-2 text-sm"><Badge v={c.severity} /> <b>{c.name}</b> — {c.description}<div className="text-slate-400">APIs: {c.apis.join(', ')} · {c.technique} {c.technique_name}</div></div>)}
        {!data.combos.length && <div className="text-slate-400 text-sm">No suspicious combinations found.</div>}</div>
      <div className="glass overflow-x-auto"><b>Call sequence ({data.api.total} calls, showing first {data.api.sequence.length})</b>
        <table className="w-full text-sm mt-2"><thead><tr><th>#</th><th>API</th><th>Category</th><th>Risk</th><th>Description</th><th>ATT&CK</th></tr></thead>
          <tbody>{data.api.sequence.map(s => <tr key={s.index} className={s.weight >= 3 ? 'bg-red-500/10' : ''}><td>{s.index + 1}</td><td><code>{s.api}</code></td><td>{s.category}</td><td>{s.weight}/5</td><td className="text-slate-400">{s.description}</td><td>{s.technique || '—'}</td></tr>)}</tbody></table></div></>)}
  </>)
}
