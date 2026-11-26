// Token kept in sessionStorage (cleared when the tab closes). Production: use httpOnly cookies.
const K = 'aptshield_token'
const API_BASE = (import.meta.env.VITE_API_URL || '').replace(/\/$/, '')
export const auth = { get: () => sessionStorage.getItem(K), set: t => sessionStorage.setItem(K, t), clear: () => sessionStorage.removeItem(K) }

async function req(path, { json, blob, ...opts } = {}) {
  const headers = { ...(opts.headers || {}) }
  if (auth.get()) headers.Authorization = 'Bearer ' + auth.get()
  if (json) { headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(json) }
  const r = await fetch(API_BASE + '/api' + path, { ...opts, headers })
  if (!r.ok) {
    if (r.status === 401 && !path.startsWith('/auth')) { auth.clear(); location.href = '/login' }
    let m = 'Request failed (' + r.status + ')'
    try { const j = await r.json(); m = typeof j.detail === 'string' ? j.detail : (j.detail || []).map(d => d.loc?.slice(-1) + ': ' + d.msg).join('; ') } catch {}
    throw new Error(m)
  }
  return blob ? r.blob() : r.json()
}
export const api = {
  register: b => req('/auth/register', { method: 'POST', json: b }),
  login: b => req('/auth/login', { method: 'POST', json: b }),
  logout: () => req('/auth/logout', { method: 'POST' }),
  dashboard: () => req('/dashboard'),
  upload: file => { const f = new FormData(); f.append('file', file); return req('/malware/upload', { method: 'POST', body: f }) },
  analyze: file_id => req('/analyze', { method: 'POST', json: { file_id } }),
  analysis: id => req('/analysis/' + id),
  analyses: () => req('/analyses'),
  predict: api_calls => req('/gnn/predict', { method: 'POST', json: { api_calls } }),
  attribute: analysis_id => req('/apt/attribute', { method: 'POST', json: { analysis_id } }),
  intel: () => req('/threat-intelligence'),
  samples: () => req('/samples'),
  pdf: id => req('/reports/' + id + '?format=pdf', { blob: true }),
}
