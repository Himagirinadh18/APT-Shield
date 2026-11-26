import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, auth } from '../services/api'
import { Err } from '../components/UI'

export default function Auth({ mode }) {
  const reg = mode === 'register', nav = useNavigate()
  const [f, setF] = useState({ username: '', email: '', password: '' }), [err, setErr] = useState(''), [busy, setBusy] = useState(false)
  const submit = async e => {
    e.preventDefault(); setErr(''); setBusy(true)
    try { const r = reg ? await api.register(f) : await api.login({ username: f.username, password: f.password }); auth.set(r.token); nav('/app/dashboard') }
    catch (x) { setErr(x.message) } finally { setBusy(false) }
  }
  const set = k => e => setF({ ...f, [k]: e.target.value })
  return (
    <div className="min-h-screen grid place-items-center p-4">
      <form onSubmit={submit} className="glass w-full max-w-md space-y-3">
        <Link to="/" className="h1 block">🛡️ APT Shield</Link>
        <h2 className="text-xl font-bold">{reg ? 'Create account' : 'Sign in'}</h2>
        <input className="inp" placeholder="Username" value={f.username} onChange={set('username')} required minLength={3} />
        {reg && <input className="inp" type="email" placeholder="Email" value={f.email} onChange={set('email')} required />}
        <input className="inp" type="password" placeholder="Password (min 8 chars)" value={f.password} onChange={set('password')} required minLength={reg ? 8 : 1} />
        <Err e={err} />
        <button className="btn w-full" disabled={busy}>{busy ? 'Please wait…' : reg ? 'Register' : 'Login'}</button>
        <p className="text-sm text-slate-400">{reg ? <>Have an account? <Link className="text-cyan-300" to="/login">Login</Link></> : <>New here? <Link className="text-cyan-300" to="/register">Register</Link></>}</p>
      </form>
    </div>)
}
