import { useEffect, useState } from 'react'
import { api } from '../services/api'
import Cht from '../charts/Charts'
import CallGraph from '../graphs/CallGraph'
import { Badge, Err, Notice, Risk } from '../components/UI'

const STEPS = ['Receive API data', 'Preprocess / normalise', 'Create graph nodes', 'Create sequence edges', 'Extract node/edge features', 'GCN message passing', 'Pool → embedding', 'Classify + confidence']
export default function Gnn() {
  const [text, setText] = useState('OpenProcess\nVirtualAllocEx\nWriteProcessMemory\nCreateRemoteThread\nInternetOpenA\nHttpSendRequestA'), [samples, setSamples] = useState({}), [r, setR] = useState(null), [err, setErr] = useState(''), [busy, setBusy] = useState(false)
  useEffect(() => { api.samples().then(setSamples).catch(() => {}) }, [])
  const go = async () => { setErr(''); setBusy(true); try { setR(await api.predict(text)) } catch (e) { setErr(e.message) } finally { setBusy(false) } }
  const p = r?.prediction
  return (<>
    <h1 className="h1">GNN-Based Behavior Analysis</h1>
    <Notice>The model is a <b>demonstration GCN trained on a synthetic dataset</b>. Its output illustrates the pipeline, not real-world detection accuracy.</Notice>
    <div className="glass flex flex-wrap gap-2">{STEPS.map((s, i) => <span key={s} className="text-xs px-2 py-1 rounded-full border border-cyan-400/30 text-cyan-200">{i + 1}. {s}</span>)}</div>
    <div className="glass space-y-2">
      <div className="flex gap-2 flex-wrap"><b>API call sequence</b><select className="inp !w-auto" defaultValue="" onChange={e => e.target.value && setText(samples[e.target.value])}><option value="">load sample…</option>{Object.keys(samples).map(s => <option key={s}>{s}</option>)}</select></div>
      <textarea className="inp font-mono text-sm" rows={7} value={text} onChange={e => setText(e.target.value)} />
      <button className="btn" disabled={busy} onClick={go}>{busy ? 'Predicting…' : 'Run GNN prediction'}</button><Err e={err} />
    </div>
    {r && <div className="grid lg:grid-cols-2 gap-4">
      <div className="glass space-y-3"><b>Prediction</b>
        <div className="flex gap-3 items-center"><Badge v={p.label} /><span>Confidence {(p.confidence * 100).toFixed(1)}%</span></div>
        <div className="text-sm text-slate-300">P(malicious) {(p.malicious_probability * 100).toFixed(1)}% · P(benign) {(p.benign_probability * 100).toFixed(1)}%</div>
        <Risk score={r.risk_score} />
        <div className="text-xs text-slate-400">Model: {p.model.name} · synthetic-set test accuracy {p.model.accuracy}</div>
        <div className="text-xs text-amber-300">{p.model.note}</div>
        <div className="text-sm">{r.preprocessing.normalized_total} calls → {r.graph.nodes.length} nodes, {r.graph.edges.length} edges</div></div>
      <div className="glass"><b>Graph embedding (32-d)</b><Cht type="bar" height={200} data={{ labels: p.embedding.map((_, i) => i), datasets: [{ data: p.embedding, backgroundColor: '#a78bfa' }] }} options={{ plugins: { legend: { display: false } } }} /></div>
      <div className="glass lg:col-span-2"><b>Behaviour graph</b><CallGraph graph={r.graph} height={420} /></div></div>}
  </>)
}
