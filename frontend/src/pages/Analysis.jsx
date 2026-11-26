import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../services/api'
import { Badge, Err, Notice, Risk } from '../components/UI'

export default function Analysis() {
  const [file, setFile] = useState(null), [samples, setSamples] = useState({}), [res, setRes] = useState(null), [step, setStep] = useState(''), [err, setErr] = useState('')
  const inp = useRef()
  useEffect(() => { api.samples().then(setSamples).catch(() => {}) }, [])
  const pick = name => { if (name) setFile(new File([samples[name]], name, { type: 'text/plain' })) }
  const run = async () => {
    setErr(''); setRes(null)
    try { setStep('Uploading & hashing…'); const up = await api.upload(file); setStep('Analyzing (graph + GNN)…'); setRes(await api.analyze(up.id)) }
    catch (e) { setErr(e.message) } finally { setStep('') }
  }
  return (<>
    <h1 className="h1">Malware Analysis</h1>
    <Notice>Uploaded files are <b>never executed</b>. API-call logs (.json/.txt/.log/.csv) are analysed statically; .exe/.dll get hash + metadata only. Sandbox traces here are simulated sample data.</Notice>
    <div className="glass space-y-3">
      <div className="flex flex-wrap gap-2 items-center">
        <input ref={inp} type="file" hidden accept=".json,.txt,.log,.csv,.exe,.dll" onChange={e => setFile(e.target.files[0] || null)} />
        <button className="btn2" onClick={() => inp.current.click()}>📁 Choose file</button>
        <select className="inp !w-auto" defaultValue="" onChange={e => pick(e.target.value)}><option value="">…or load a synthetic sample</option>{Object.keys(samples).map(s => <option key={s}>{s}</option>)}</select>
        <span className="text-sm text-slate-400">{file ? `${file.name} (${file.size} B)` : 'No file selected'}</span>
        <button className="btn ml-auto" disabled={!file || !!step} onClick={run}>{step || 'Upload & Analyze'}</button></div>
      <Err e={err} />
    </div>
    {res && <div className="grid lg:grid-cols-2 gap-4">
      <div className="glass space-y-2 text-sm"><b>File metadata</b>
        <div>Name: {res.file.name}</div><div>Size: {res.file.size} bytes · Type: {res.file.ext}</div><div className="break-all">SHA-256: <code className="text-cyan-300">{res.file.sha256}</code></div>
        <div>Status: <Badge v={res.status} /></div><div className="text-slate-400">{res.mode}</div>
        {res.static && <div>PE header: {String(res.static.pe_header_mz)} · Entropy: {res.static.entropy}</div>}</div>
      <div className="glass space-y-3"><b>Result</b>
        <div className="flex items-center gap-3"><Badge v={res.classification} /><span>Confidence {Math.round(res.confidence * 100)}%</span></div>
        <Risk score={res.risk_score} />
        <div className="text-xs text-amber-300">{res.notice}</div>
        <div className="flex flex-wrap gap-2 text-sm">{['api-calls', 'gnn', 'graph', 'apt', 'reports'].map(p => <Link key={p} className="btn2" onClick={() => sessionStorage.setItem('sel', res.id)} to={'/app/' + p}>{p}</Link>)}</div></div>
      <div className="glass lg:col-span-2"><b>Suspicious behaviour ({res.combos.length})</b>
        {res.combos.map(c => <div key={c.name} className="mt-2 text-sm"><Badge v={c.severity} /> <b>{c.name}</b> <span className="text-slate-400">({c.technique} {c.technique_name})</span> — {c.description}</div>)}
        {!res.combos.length && <div className="text-slate-400 text-sm mt-1">None detected.</div>}</div>
    </div>}
  </>)
}
