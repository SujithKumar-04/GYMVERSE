// Talks to server.js. Exposes window.SG used by the app.
(() => {
  const call = async (method, url, body, raw) => {
    const opt = { method, credentials: 'same-origin', headers: { 'x-app': '1' } };
    if (raw) { opt.headers['content-type'] = raw.type; opt.body = raw; }
    else if (body !== undefined) { opt.headers['content-type'] = 'application/json'; opt.body = JSON.stringify(body); }
    let r; try { r = await fetch(url, opt); } catch { throw Object.assign(new Error('Cannot reach the server.'), { offline: true }); }
    let j = {}; try { j = await r.json(); } catch {}
    if (!r.ok) throw Object.assign(new Error(j.error || 'Request failed.'), { status: r.status });
    return j;
  };
  const coll = (name) => ({ get: async () => { const j = await call('GET', '/api/' + name); return { docs: j.docs.map((d) => ({ id: d.id, data: () => ({ json: d.json }) })) }; } });
  const DB = {
    collection: coll,
    doc: (p) => {
      const [c] = p.split('/');
      if (c === 'profiles' || c === 'shares') return { set: (o) => call('PUT', `/api/${c}/me`, { json: o.json }), delete: () => call('DELETE', `/api/${c}/me`) };
      throw new Error('unsupported');
    },
  };
  const store = {
    get: async (k) => { const j = await call('GET', '/api/kv/' + encodeURIComponent(k)); return j.value == null ? null : JSON.parse(j.value); },
    set: (k, v) => call('PUT', '/api/kv/' + encodeURIComponent(k), { value: JSON.stringify(v) }),
  };
  const assets = { upload: (blob) => call('POST', '/api/upload', undefined, blob.type ? blob : new Blob([blob], { type: 'image/jpeg' })), delete: (id) => call('DELETE', '/api/upload/' + id) };
  window.SG = { call, DB, store, assets };
})();
