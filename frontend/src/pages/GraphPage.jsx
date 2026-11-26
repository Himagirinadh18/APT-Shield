import { useMemo, useState } from 'react'
import CallGraph, { CAT_COLOR } from '../graphs/CallGraph'
import { Badge, usePicker } from '../components/UI'

export default function GraphPage() {
  const { picker, data, empty } = usePicker()
  const [sel, setSel] = useState(null), [off, setOff] = useState(new Set()), [only, setOnly] = useState(false)
  const filter = useMemo(() => ({ categories: new Set(Object.keys(CAT_COLOR).filter(c => !off.has(c))), onlySuspicious: only }), [off, only])
  const toggle = c => { const n = new Set(off); n.has(c) ? n.delete(c) : n.add(c); setOff(n) }
  return (<>
    <h1 className="h1">Interactive API Call Graph</h1>{picker}{empty}
    {data && (!data.graph.nodes.length ? <div className="glass">No graph for this analysis.</div> : <>
      <div className="glass flex flex-wrap gap-3 items-center text-sm"><b>Filter:</b>
        {Object.entries(CAT_COLOR).map(([c, col]) => <label key={c} className="flex items-center gap-1 cursor-pointer"><input type="checkbox" checked={!off.has(c)} onChange={() => toggle(c)} /><span style={{ color: col }}>● {c}</span></label>)}
        <label className="flex items-center gap-1 ml-auto cursor-pointer"><input type="checkbox" checked={only} onChange={e => setOnly(e.target.checked)} /> only suspicious (red ring)</label></div>
      <div className="grid lg:grid-cols-4 gap-4">
        <div className="lg:col-span-3 glass !p-2"><CallGraph graph={data.graph} filter={filter} onSelect={setSel} /><div className="text-xs text-slate-400 p-2">Scroll to zoom · drag to pan · click a node for details · node size = call frequency · edge width = transition count</div></div>
        <div className="glass text-sm space-y-2"><b>Node information</b>
          {sel ? <><div className="text-lg font-mono text-cyan-300">{sel.label}</div><div>Category: {sel.category}</div><div>Calls: {sel.count}</div><div>Risk weight: {sel.weight}/5 {sel.suspicious && <Badge v="high" />}</div><div>ATT&CK: {sel.technique || '—'}</div><p className="text-slate-400">{sel.description}</p></> : <p className="text-slate-400">Select a node.</p>}</div></div></>)}
  </>)
}
