import { useState } from 'react'
import { api } from '../services/api'
import CallGraph from '../graphs/CallGraph'
import { Badge, Err, Risk, usePicker } from '../components/UI'

export default function Reports() {
  const { picker, data, empty } = usePicker(), [err, setErr] = useState(''), [busy, setBusy] = useState(false)
  const dl = async () => {
    setErr(''); setBusy(true)
    try { const b = await api.pdf(data.id), u = URL.createObjectURL(b), a = document.createElement('a'); a.href = u; a.download = `aptshield_report_${data.id}.pdf`; a.click(); URL.revokeObjectURL(u) }
    catch (e) { setErr(e.message) } finally { setBusy(false) }
  }
  return (<>
    <h1 className="h1">Reports</h1>
    <div className="flex gap-2 flex-wrap">{picker}<button className="btn" disabled={!data || busy} onClick={dl}>{busy ? 'Generating…' : '⬇ Download PDF'}</button></div><Err e={err} />{empty}
    {data && <div className="glass space-y-4 text-sm">
      <div className="text-xs text-amber-300">{data.notice}</div>
      <section><b>File</b><div>{data.file.name} · {data.file.size} B</div><div className="break-all">SHA-256 <code className="text-cyan-300">{data.file.sha256}</code></div></section>
      <section className="flex items-center gap-3"><b>GNN classification</b><Badge v={data.classification} /> {Math.round((data.confidence || 0) * 100)}%</section>
      <Risk score={data.risk_score} />
      <section><b>API analysis</b><div>{data.api.total} calls · {data.api.unique} unique</div></section>
      <section><b>Suspicious behaviour</b>{data.combos.map(c => <div key={c.name}>• {c.name} ({c.technique}) — {c.description}</div>)}{!data.combos.length && <div className="text-slate-400">None</div>}</section>
      {!!data.graph.nodes.length && <section><b>Graph</b><CallGraph graph={data.graph} height={320} /></section>}
      <section><b>Possible APT associations (behavioural similarity only)</b>{data.apt.slice(0, 3).map(x => <div key={x.campaign}>• {x.campaign}: {x.similarity}%</div>)}</section>
      <section><b>Recommended defensive actions</b>{data.recommendations.map(r => <div key={r}>• {r}</div>)}</section></div>}
  </>)
}
