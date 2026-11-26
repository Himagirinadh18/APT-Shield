import { Link } from 'react-router-dom'
const F = [['🧬', 'API Call Graphs', 'Windows API sequences become behaviour graphs.'], ['🧠', 'GNN Classification', 'PyTorch Geometric GCN scores each graph.'],
  ['🎯', 'APT Similarity', 'Behavioural comparison with campaign profiles + MITRE ATT&CK.'], ['🛰️', 'Threat Intel', 'IOCs, severity and technique mappings.'],
  ['🕸️', 'Interactive Graphs', 'Zoom, pan, filter and inspect suspicious nodes.'], ['📄', 'PDF Reports', 'Evidence-backed reports with defensive actions.']]
const S = ['Upload an API-call log (never executes files)', 'Normalise APIs & build the behaviour graph', 'GNN predicts benign / suspicious / malicious', 'Compare with APT behaviour profiles & export report']
export default function Landing() {
  return (
    <div className="max-w-6xl mx-auto p-4 md:p-8 space-y-12">
      <nav className="flex justify-between items-center"><b className="h1">🛡️ APT Shield</b>
        <div className="flex gap-2"><Link className="btn2" to="/login">Login</Link><Link className="btn" to="/register">Register</Link></div></nav>
      <section className="text-center space-y-5 pt-10">
        <h1 className="text-4xl md:text-6xl font-extrabold h1" style={{ fontSize: undefined }}>AI-Powered Malware Analysis & Threat Intelligence</h1>
        <p className="text-slate-300 max-w-3xl mx-auto">APT campaign attribution via Graph Neural Network–based malware behaviour modelling of Windows API call graphs, for enterprise endpoint protection.</p>
        <Link className="btn inline-block text-lg" to="/register">Get Started</Link>
        <p className="text-xs text-amber-300">Academic demo: ships with a synthetic-data demonstration model. Predictions are not production detections.</p>
      </section>
      <section><h2 className="text-2xl font-bold mb-4">Features</h2>
        <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">{F.map(([i, t, d]) => <div key={t} className="glass hover:scale-[1.02] transition"><div className="text-3xl">{i}</div><b>{t}</b><p className="text-slate-400 text-sm">{d}</p></div>)}</div></section>
      <section><h2 className="text-2xl font-bold mb-4">How it works</h2>
        <div className="grid md:grid-cols-4 gap-4">{S.map((s, i) => <div key={i} className="glass"><div className="text-cyan-300 text-2xl font-bold">0{i + 1}</div><p className="text-sm text-slate-300">{s}</p></div>)}</div></section>
    </div>)
}
