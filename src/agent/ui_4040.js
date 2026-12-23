'use strict';

function renderInspectorHtml() {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>xgrok — Traffic Inspector (:4040)</title>
<style>
  :root {
    --bg:#0b0f14; --panel:#111720; --panel2:#161e2b; --border:#253042;
    --text:#e6edf3; --muted:#8b9bb4; --accent:#4da3ff; --ok:#2ea043;
    --warn:#d29922; --err:#f85149; --purple:#a371f7;
  }
  * { box-sizing:border-box; }
  body { margin:0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif; background:var(--bg); color:var(--text); height:100vh; display:flex; flex-direction:column; overflow:hidden; }
  header { display:flex; align-items:center; justify-content:space-between; padding:10px 16px; background:var(--panel); border-bottom:1px solid var(--border); gap:12px; }
  .brand { display:flex; align-items:center; gap:10px; font-weight:700; letter-spacing:.3px; }
  .dot { width:9px; height:9px; border-radius:50%; background:var(--ok); box-shadow:0 0 8px var(--ok); }
  .dot.off { background:var(--err); box-shadow:0 0 8px var(--err); }
  .tabs { display:flex; gap:6px; }
  .tab { background:transparent; border:1px solid transparent; color:var(--muted); padding:6px 12px; border-radius:6px; cursor:pointer; font-size:13px; font-weight:600; }
  .tab.active { background:var(--panel2); border-color:var(--border); color:var(--text); }
  .status-pills { display:flex; gap:10px; font-size:12px; color:var(--muted); font-family:ui-monospace,monospace; }
  .pill { background:var(--panel2); border:1px solid var(--border); padding:4px 8px; border-radius:5px; }
  main { flex:1; overflow:hidden; display:flex; flex-direction:column; }
  .view { display:none; flex:1; overflow:hidden; }
  .view.active { display:flex; flex-direction:column; }
  .toolbar { display:flex; gap:8px; padding:10px 14px; background:var(--panel); border-bottom:1px solid var(--border); align-items:center; flex-wrap:wrap; }
  input, select, textarea { background:var(--bg); color:var(--text); border:1px solid var(--border); border-radius:6px; padding:6px 10px; font-size:13px; }
  button { background:var(--panel2); color:var(--text); border:1px solid var(--border); border-radius:6px; padding:6px 11px; font-size:12px; font-weight:600; cursor:pointer; }
  button:hover { border-color:var(--accent); }
  button.primary { background:#1f6feb; border-color:#388bfd; color:#fff; }
  button.danger { background:#6e1a1a; border-color:#f85149; color:#fff; }
  .split { display:flex; flex:1; overflow:hidden; }
  .list-pane { width:42%; min-width:340px; border-right:1px solid var(--border); overflow-y:auto; }
  .detail-pane { flex:1; overflow-y:auto; padding:14px 18px; background:var(--bg); }
  .req-row { display:grid; grid-template-columns:62px 1fr 54px 66px; gap:8px; padding:9px 12px; border-bottom:1px solid #18202c; cursor:pointer; align-items:center; font-size:12.5px; font-family:ui-monospace,monospace; }
  .req-row:hover { background:#131b26; }
  .req-row.selected { background:#182438; border-left:3px solid var(--accent); padding-left:9px; }
  .m { font-weight:700; text-align:center; padding:2px 5px; border-radius:4px; font-size:11px; }
  .m-GET { background:#16304b; color:#6cb6ff; }
  .m-POST { background:#163826; color:#56d364; }
  .m-PUT,.m-PATCH { background:#3d2f14; color:#e3b341; }
  .m-DELETE { background:#44191e; color:#ff7b72; }
  .s2 { color:var(--ok); font-weight:700; }
  .s3 { color:var(--accent); font-weight:700; }
  .s4 { color:var(--warn); font-weight:700; }
  .s5 { color:var(--err); font-weight:700; }
  .path-cell { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .meta-line { display:flex; gap:10px; flex-wrap:wrap; margin-bottom:12px; font-size:12px; color:var(--muted); align-items:center; }
  .tag { background:#212c3d; color:#a5d6ff; padding:2px 7px; border-radius:4px; font-size:11px; font-family:ui-monospace,monospace; }
  .subtabs { display:flex; gap:6px; border-bottom:1px solid var(--border); margin:12px 0 10px; }
  .subtab { padding:6px 10px; cursor:pointer; font-size:12px; color:var(--muted); border-bottom:2px solid transparent; }
  .subtab.active { color:var(--accent); border-bottom-color:var(--accent); }
  pre { background:var(--panel); border:1px solid var(--border); border-radius:6px; padding:12px; overflow-x:auto; font-size:12px; line-height:1.45; font-family:ui-monospace,SFMono-Regular,Consolas,monospace; white-space:pre-wrap; word-break:break-word; }
  table.kv { width:100%; border-collapse:collapse; font-size:12px; font-family:ui-monospace,monospace; margin-bottom:12px; }
  table.kv td { padding:5px 8px; border-bottom:1px solid #1b2432; vertical-align:top; }
  table.kv td:first-child { width:220px; color:#79c0ff; }
  .pad { padding:16px 20px; overflow-y:auto; flex:1; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:12px; margin-bottom:16px; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:14px; }
  .card h4 { margin:0 0 8px; font-size:14px; color:var(--accent); }
  .modal-bg { position:fixed; inset:0; background:rgba(0,0,0,.72); display:none; align-items:center; justify-content:center; z-index:99; }
  .modal-bg.open { display:flex; }
  .modal { background:var(--panel); border:1px solid var(--border); border-radius:10px; width:min(760px,94vw); max-height:90vh; overflow-y:auto; padding:18px; display:flex; flex-direction:column; gap:10px; }
</style>
</head>
<body>
<header>
  <div class="brand"><span id="wsDot" class="dot"></span><span>xgrok Inspector</span></div>
  <div class="tabs">
    <button class="tab active" onclick="switchTab('inspect', this)">Traffic Inspector</button>
    <button class="tab" onclick="switchTab('tunnels', this)">Tunnels &amp; Metrics</button>
    <button class="tab" onclick="switchTab('policy', this)">Live Traffic Policy</button>
  </div>
  <div class="status-pills">
    <span class="pill" id="stStatus">online</span>
    <span class="pill" id="stRtt">RTT: 0ms</span>
    <span class="pill" id="stCount">0 reqs</span>
  </div>
</header>

<main>
  <!-- VIEW 1: INSPECT -->
  <section id="view-inspect" class="view active">
    <div class="toolbar">
      <input id="fSearch" placeholder="Search path, status, header, body..." oninput="renderList()" style="width:260px">
      <select id="fMethod" onchange="renderList()">
        <option value="">All Methods</option>
        <option>GET</option><option>POST</option><option>PUT</option><option>PATCH</option><option>DELETE</option>
      </select>
      <select id="fStatus" onchange="renderList()">
        <option value="">All Status</option>
        <option value="2">2xx</option><option value="3">3xx</option><option value="4">4xx</option><option value="5">5xx</option>
      </select>
      <button onclick="loadRequests()">Refresh</button>
      <button class="danger" onclick="clearRequests()">Clear All</button>
    </div>
    <div class="split">
      <div class="list-pane" id="reqList"></div>
      <div class="detail-pane" id="reqDetail">
        <div style="color:var(--muted);padding:40px 10px">Select any captured HTTP request on the left to inspect headers, body, timing, or replay it.</div>
      </div>
    </div>
  </section>

  <!-- VIEW 2: TUNNELS -->
  <section id="view-tunnels" class="view">
    <div class="pad">
      <div class="card" style="margin-bottom:16px">
        <h4>Start New Dynamic Tunnel</h4>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
          <input id="ntName" placeholder="name (e.g. api2)" style="width:130px">
          <select id="ntProto"><option value="https">https</option><option value="http">http</option><option value="tcp">tcp</option><option value="tls">tls</option></select>
          <input id="ntAddr" placeholder="addr (3000 or file:///path)" style="width:220px">
          <input id="ntDomain" placeholder="domain (optional)" style="width:180px">
          <button class="primary" onclick="createTunnel()">Start Tunnel</button>
        </div>
      </div>
      <div class="cards" id="tunnelsGrid"></div>
    </div>
  </section>

  <!-- VIEW 3: LIVE TRAFFIC POLICY -->
  <section id="view-policy" class="view">
    <div class="pad">
      <div style="display:flex;gap:8px;align-items:center;margin-bottom:10px;flex-wrap:wrap">
        <select id="polTunnel" onchange="loadPolicy()"></select>
        <button class="primary" onclick="savePolicy()">Apply Hot-Reload Policy</button>
        <button onclick="insertPreset('basic')">Preset: Basic Auth</button>
        <button onclick="insertPreset('ratelimit')">Preset: Rate Limit</button>
        <button onclick="insertPreset('webhook')">Preset: GitHub Webhook</button>
        <button onclick="insertPreset('ip')">Preset: IP Restrict</button>
        <button onclick="insertPreset('cors')">Preset: CORS + Compress</button>
        <span id="polMsg" style="font-size:12px;color:var(--ok)"></span>
      </div>
      <textarea id="polEditor" style="width:100%;height:68vh;font-family:ui-monospace,monospace;font-size:13px"></textarea>
    </div>
  </section>
</main>

<!-- EDIT & REPLAY MODAL -->
<div class="modal-bg" id="replayModal">
  <div class="modal">
    <div style="display:flex;justify-content:space-between;align-items:center">
      <strong>Modify &amp; Replay Request</strong>
      <button onclick="closeReplayModal()">Close</button>
    </div>
    <div style="display:flex;gap:8px">
      <input id="rmMethod" style="width:90px">
      <input id="rmPath" style="flex:1">
    </div>
    <label style="font-size:12px;color:var(--muted)">Headers (JSON object)</label>
    <textarea id="rmHeaders" rows="6" style="font-family:ui-monospace,monospace"></textarea>
    <label style="font-size:12px;color:var(--muted)">Body</label>
    <textarea id="rmBody" rows="7" style="font-family:ui-monospace,monospace"></textarea>
    <div style="display:flex;justify-content:flex-end;gap:8px">
      <button onclick="closeReplayModal()">Cancel</button>
      <button class="primary" onclick="submitModifiedReplay()">Fire Modified Replay</button>
    </div>
  </div>
</div>

<script>
let requests = [];
let selectedId = null;
let selectedDetail = null;
let detailSide = 'request';
let detailView = 'pretty';
let tunnels = [];

function switchTab(id, btn) {
  document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('view-' + id).classList.add('active');
  if (id === 'tunnels') loadTunnels();
  if (id === 'policy') loadTunnels().then(loadPolicy);
}

function esc(s){ return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); }

async function loadStatus() {
  const st = await fetch('/api/status').then(r=>r.json());
  document.getElementById('stStatus').textContent = st.status || 'online';
  document.getElementById('stRtt').textContent = 'RTT: ' + (st.rtt_ms || 0).toFixed(1) + 'ms';
}

async function loadRequests() {
  const data = await fetch('/api/requests/http?limit=250').then(r=>r.json());
  requests = data.requests || [];
  document.getElementById('stCount').textContent = requests.length + ' reqs';
  renderList();
}

function renderList() {
  const q = document.getElementById('fSearch').value.toLowerCase();
  const fm = document.getElementById('fMethod').value;
  const fs = document.getElementById('fStatus').value;
  const list = requests.filter(r => {
    if (fm && r.method !== fm) return false;
    if (fs && String(r.status_code || '')[0] !== fs) return false;
    if (q && !(r.path || '').toLowerCase().includes(q) && !String(r.status_code).includes(q)) return false;
    return true;
  });
  const el = document.getElementById('reqList');
  el.innerHTML = list.map(r => {
    const sc = 's' + String(r.status_code || 0)[0];
    const sel = r.id === selectedId ? ' selected' : '';
    return '<div class="req-row'+sel+'" data-id="'+esc(r.id)+'" onclick="selectReq(this.dataset.id)">'
      + '<span class="m m-'+esc(r.method)+'">'+esc(r.method)+'</span>'
      + '<span class="path-cell" title="'+esc(r.path)+'">'+esc(r.path)+(r.replayed_from?' <span class="tag">REPLAY</span>':'')+'</span>'
      + '<span class="'+sc+'">'+(r.status_code||'-')+'</span>'
      + '<span style="color:var(--muted);text-align:right">'+(r.duration_ms||0).toFixed(1)+'ms</span>'
      + '</div>';
  }).join('') || '<div style="padding:20px;color:var(--muted)">No captured requests yet.</div>';
}

async function selectReq(id) {
  selectedId = id;
  renderList();
  selectedDetail = await fetch('/api/requests/http/' + encodeURIComponent(id)).then(r=>r.json());
  renderDetail();
}

function formatBody(bodyText) {
  if (!bodyText) return '(empty)';
  try { return JSON.stringify(JSON.parse(bodyText), null, 2); } catch { return bodyText; }
}

function renderDetail() {
  const d = selectedDetail;
  if (!d) return;
  const side = detailSide === 'request' ? d.request : d.response;
  const hdrs = side.headers || {};
  const hdrRows = Object.entries(hdrs).map(([k,v]) => '<tr><td>'+esc(k)+'</td><td>'+esc(v)+'</td></tr>').join('');
  let contentHtml = '';
  if (detailView === 'pretty') {
    contentHtml = '<h4>Headers</h4><table class="kv">'+hdrRows+'</table><h4>Body</h4><pre>'+esc(formatBody(side.body_text))+'</pre>';
  } else if (detailView === 'raw') {
    contentHtml = '<pre>'+esc(side.raw || '')+'</pre>';
  } else if (detailView === 'curl') {
    contentHtml = '<pre>'+esc(d.curl || '')+'</pre>';
  }

  document.getElementById('reqDetail').innerHTML =
    '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">'
    + '<div><span class="m m-'+esc(d.method)+'">'+esc(d.method)+'</span> <strong>'+esc(d.path)+'</strong></div>'
    + '<div style="display:flex;gap:6px">'
    + '<button class="primary" data-id="'+esc(d.id)+'" onclick="replayNow(this.dataset.id)">Replay</button>'
    + '<button onclick="openReplayModal()">Edit &amp; Replay</button>'
    + '<button onclick="copyText(selectedDetail.curl)">Copy cURL</button>'
    + '</div></div>'
    + '<div class="meta-line" style="margin-top:8px">'
    + '<span>Status: <strong>'+d.status_code+'</strong></span>'
    + '<span>Duration: <strong>'+(d.duration_ms||0).toFixed(2)+'ms</strong></span>'
    + '<span>Client IP: <strong>'+esc(d.client_ip)+'</strong></span>'
    + '<span>Tunnel: <span class="tag">'+esc(d.tunnel_name)+'</span></span>'
    + (d.matched_actions||[]).map(a => '<span class="tag">policy:'+esc(a)+'</span>').join('')
    + '</div>'
    + '<div class="subtabs">'
    + '<div class="subtab '+(detailSide==='request'&&detailView==='pretty'?'active':'')+'" onclick="setDetail(\\'request\\',\\'pretty\\')">Request</div>'
    + '<div class="subtab '+(detailSide==='response'&&detailView==='pretty'?'active':'')+'" onclick="setDetail(\\'response\\',\\'pretty\\')">Response</div>'
    + '<div class="subtab '+(detailSide==='request'&&detailView==='raw'?'active':'')+'" onclick="setDetail(\\'request\\',\\'raw\\')">Raw Request</div>'
    + '<div class="subtab '+(detailSide==='response'&&detailView==='raw'?'active':'')+'" onclick="setDetail(\\'response\\',\\'raw\\')">Raw Response</div>'
    + '<div class="subtab '+(detailView==='curl'?'active':'')+'" onclick="setDetail(\\'request\\',\\'curl\\')">cURL</div>'
    + '</div>'
    + contentHtml;
}

function setDetail(side, view){ detailSide = side; detailView = view; renderDetail(); }
function copyText(txt){ navigator.clipboard && navigator.clipboard.writeText(txt); }

async function replayNow(id) {
  const res = await fetch('/api/requests/http', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({ id })
  }).then(r=>r.json());
  await loadRequests();
  if (res.id) selectReq(res.id);
}

function openReplayModal() {
  if (!selectedDetail) return;
  document.getElementById('rmMethod').value = selectedDetail.method;
  document.getElementById('rmPath').value = selectedDetail.path;
  document.getElementById('rmHeaders').value = JSON.stringify(selectedDetail.request.headers || {}, null, 2);
  document.getElementById('rmBody').value = selectedDetail.request.body_text || '';
  document.getElementById('replayModal').classList.add('open');
}
function closeReplayModal(){ document.getElementById('replayModal').classList.remove('open'); }

async function submitModifiedReplay() {
  let headers = {};
  try { headers = JSON.parse(document.getElementById('rmHeaders').value || '{}'); } catch { alert('Invalid headers JSON'); return; }
  const res = await fetch('/api/requests/http', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({
      id: selectedDetail.id,
      overrides: {
        method: document.getElementById('rmMethod').value,
        path: document.getElementById('rmPath').value,
        headers,
        body: document.getElementById('rmBody').value
      }
    })
  }).then(r=>r.json());
  closeReplayModal();
  await loadRequests();
  if (res.id) selectReq(res.id);
}

async function clearRequests() {
  await fetch('/api/requests/http', { method:'DELETE' });
  requests = []; selectedId = null; selectedDetail = null;
  renderList();
  document.getElementById('reqDetail').innerHTML = '';
}

async function loadTunnels() {
  const data = await fetch('/api/tunnels').then(r=>r.json());
  tunnels = data.tunnels || [];
  document.getElementById('tunnelsGrid').innerHTML = tunnels.map(t => {
    const m = t.metrics || { conns:{}, http:{} };
    const safeLink = /^https?:\\/\\//i.test(String(t.public_url || ''))
      ? '<a href="'+esc(t.public_url)+'" target="_blank" rel="noopener noreferrer" style="color:#58a6ff">'+esc(t.public_url)+'</a>'
      : '<span>'+esc(t.public_url)+'</span>';
    return '<div class="card">'
      + '<div style="display:flex;justify-content:space-between;align-items:center"><h4>'+esc(t.name)+' ('+esc(t.proto)+')</h4>'
      + '<button class="danger" data-name="'+esc(t.name)+'" onclick="deleteTunnel(this.dataset.name)">Stop</button></div>'
      + '<div style="font-family:ui-monospace,monospace;font-size:12px;margin:6px 0">'+safeLink+' &rarr; '+esc(t.config.addr)+'</div>'
      + '<div style="font-size:12px;color:var(--muted)">HTTP: '+m.http.count+' | rt1: '+m.http.rate1+'/s | p50: '+m.http.p50+'ms | p90: '+m.http.p90+'ms | p99: '+m.http.p99+'ms</div>'
      + '</div>';
  }).join('') || '<div style="color:var(--muted)">No active tunnels.</div>';

  const sel = document.getElementById('polTunnel');
  const prev = sel.value;
  sel.innerHTML = tunnels.map(t => '<option value="'+esc(t.name)+'">'+esc(t.name)+' ('+esc(t.public_url)+')</option>').join('');
  if (prev) sel.value = prev;
}

async function createTunnel() {
  const body = {
    name: document.getElementById('ntName').value || ('dyn_' + Date.now()),
    proto: document.getElementById('ntProto').value,
    addr: document.getElementById('ntAddr').value || '3000',
    domain: document.getElementById('ntDomain').value || undefined
  };
  await fetch('/api/tunnels', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body) });
  loadTunnels();
}

async function deleteTunnel(name) {
  await fetch('/api/tunnels/' + encodeURIComponent(name), { method:'DELETE' });
  loadTunnels();
}

async function loadPolicy() {
  const name = document.getElementById('polTunnel').value;
  if (!name) return;
  const data = await fetch('/api/policy?tunnel=' + encodeURIComponent(name)).then(r=>r.json());
  document.getElementById('polEditor').value = JSON.stringify(data.policy || { on_http_request: [], on_http_response: [] }, null, 2);
}

async function savePolicy() {
  const name = document.getElementById('polTunnel').value;
  let policy;
  try { policy = JSON.parse(document.getElementById('polEditor').value); } catch { alert('Invalid JSON policy'); return; }
  await fetch('/api/policy?tunnel=' + encodeURIComponent(name), {
    method:'PUT', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ policy })
  });
  document.getElementById('polMsg').textContent = 'Applied live at ' + new Date().toLocaleTimeString();
}

function insertPreset(kind) {
  const presets = {
    basic: { on_http_request: [{ actions: [{ type: 'basic-auth', config: { credentials: ['admin:secret'] } }] }] },
    ratelimit: { on_http_request: [{ actions: [{ type: 'rate-limit', config: { capacity: 30, rate: '60s' } }] }] },
    webhook: { on_http_request: [{ expressions: ["req.path.startsWith('/webhook')"], actions: [{ type: 'verify-webhook', config: { provider: 'github', secret: 'whsec_change_me' } }] }] },
    ip: { on_http_request: [{ actions: [{ type: 'restrict-ips', config: { allow: ['127.0.0.1/32', '10.0.0.0/8'] } }] }] },
    cors: { on_http_response: [{ actions: [{ type: 'add-headers', config: { headers: { 'access-control-allow-origin': '*' } } }, { type: 'compress-response', config: { algorithms: ['br', 'gzip'], min_bytes: 128 } }] }] }
  };
  document.getElementById('polEditor').value = JSON.stringify(presets[kind], null, 2);
}

function connectWs() {
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws = new WebSocket(proto + '//' + location.host + '/api/ws');
  ws.onopen = () => document.getElementById('wsDot').classList.remove('off');
  ws.onclose = () => { document.getElementById('wsDot').classList.add('off'); setTimeout(connectWs, 2000); };
  ws.onmessage = (ev) => {
    try {
      const msg = JSON.parse(ev.data);
      if (msg.type === 'http_request') {
        requests.unshift(msg.data);
        if (requests.length > 500) requests.pop();
        document.getElementById('stCount').textContent = requests.length + ' reqs';
        renderList();
      } else if (msg.type === 'status') {
        document.getElementById('stRtt').textContent = 'RTT: ' + (msg.rtt_ms || 0).toFixed(1) + 'ms';
      }
    } catch {}
  };
}

loadStatus(); loadRequests(); loadTunnels(); connectWs();
setInterval(loadStatus, 3000);
</script>
</body>
</html>`;
}

module.exports = { renderInspectorHtml };
