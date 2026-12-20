function loadSaved() {
  document.getElementById('t1_max').value = localStorage.getItem('t1_max') || 40;
  document.getElementById('t2_max').value = localStorage.getItem('t2_max') || 70;
  document.getElementById('t3_max').value = localStorage.getItem('t3_max') || 90;
  const ar = document.getElementById('auto_release');
  if (ar) ar.checked = localStorage.getItem('auto_release') === 'true';
  document.getElementById('release_threshold').value = localStorage.getItem('release_threshold') || 30;
  document.getElementById('max_sandbox').value = localStorage.getItem('max_sandbox') || 10;
  toggleAutoRelease(ar);
}

function toggleAutoRelease(cb) {
  const rt = document.getElementById('release_threshold');
  if (rt) rt.disabled = !cb || !cb.checked;
}

function showToast(msg, ok) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.style.background = ok ? '#22c55e' : '#ef4444';
  t.style.display = 'block';
  setTimeout(() => { t.style.display = 'none'; }, 3000);
}

function saveThresholds() {
  const t1 = parseInt(document.getElementById('t1_max').value);
  const t2 = parseInt(document.getElementById('t2_max').value);
  const t3 = parseInt(document.getElementById('t3_max').value);
  if (t1 >= t2 || t2 >= t3 || t3 >= 100) {
    showToast('Invalid: T1 < T2 < T3 < 100 required', false); return;
  }
  document.getElementById('t2_min').value = t1;
  document.getElementById('t3_min').value = t2;
  document.getElementById('t4_min').value = t3;
  localStorage.setItem('t1_max', t1);
  localStorage.setItem('t2_max', t2);
  localStorage.setItem('t3_max', t3);
  fetch('/api/settings/thresholds', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({t1_max: t1, t2_max: t2, t3_max: t3})
  }).then(r => showToast(r.ok ? 'Thresholds saved' : 'Saved locally', true))
    .catch(() => showToast('Saved locally', true));
}

function saveSandbox() {
  const auto = document.getElementById('auto_release').checked;
  const threshold = parseInt(document.getElementById('release_threshold').value);
  const maxSandbox = parseInt(document.getElementById('max_sandbox').value);
  localStorage.setItem('auto_release', auto);
  localStorage.setItem('release_threshold', threshold);
  localStorage.setItem('max_sandbox', maxSandbox);
  fetch('/api/settings/sandbox', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({auto_release: auto, release_threshold: threshold, max_sandbox: maxSandbox})
  }).then(r => showToast(r.ok ? 'Sandbox settings saved' : 'Saved locally', true))
    .catch(() => showToast('Saved locally', true));
}

function setStatus(id, ok, detail) {
  const ic = document.getElementById('ic-' + id);
  const det = document.getElementById(id + '-detail');
  if (ic) { ic.className = 'stic ' + (ok ? 'ok' : 'err'); ic.textContent = ok ? '✓' : '✗'; }
  if (det) det.textContent = detail;
}

function loadStatus() {
  ['redis','postgres','pipeline','meters'].forEach(id => {
    const ic = document.getElementById('ic-' + id);
    const det = document.getElementById(id + '-detail');
    if (ic) { ic.className = 'stic checking'; ic.textContent = '⟳'; }
    if (det) det.textContent = 'Checking...';
  });

  fetch('/api/settings/status')
    .then(r => r.json())
    .then(d => {
      setStatus('redis', d.redis, d.redis ? 'Connected' : 'Unreachable');
      setStatus('postgres', d.postgres, d.postgres ? 'Connected' : 'Unreachable');
      setStatus('pipeline', d.pipeline_active, d.pipeline_active ? d.active_meters + ' meters tracked' : 'No data yet');
      setStatus('meters', true, d.active_meters + ' active / ' + d.isolated_meters + ' isolated');
    })
    .catch(e => {
      console.error('Status fetch error:', e);
      ['redis','postgres','pipeline','meters'].forEach(id => setStatus(id, false, 'Error fetching'));
    });
}

document.addEventListener('DOMContentLoaded', () => { loadSaved(); loadStatus(); });
