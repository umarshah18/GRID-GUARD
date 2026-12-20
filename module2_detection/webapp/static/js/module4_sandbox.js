function updateSandboxStatusPill(activeCount) {
  const statusText = document.getElementById('sandbox-status-text');
  const statusDot = document.getElementById('sandbox-dot');
  if (statusText) statusText.textContent = `${activeCount} Active Isolation${activeCount === 1 ? '' : 's'}`;
  if (statusDot) statusDot.style.background = activeCount > 0 ? 'var(--accent-red)' : 'var(--status-normal)';
}

let selectedMeterForRelease = null;

function loadQuarantinedMeters() {
  fetch('/api/module4/quarantined-meters')
    .then(r => r.json())
    .then(meters => {
      const tbody = document.getElementById('quarantine-table-body');
      if (!tbody) return;
      if (!meters.length) {
        tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;padding:20px;">No quarantined meters</td></tr>';
        return;
      }
      tbody.innerHTML = meters.map(m => `
        <tr>
          <td><code>${m.meter_id}</code></td>
          <td>${m.ip_address || '—'}</td>
          <td><span style="background:var(--accent-red);color:white;padding:4px 8px;border-radius:4px;font-size:0.75rem">${m.state}</span></td>
          <td><span style="background:var(--bg-secondary);padding:2px 6px;border-radius:3px;font-size:0.75rem">Active</span></td>
          <td><span style="background:var(--bg-secondary);padding:2px 6px;border-radius:3px;font-size:0.75rem">Capturing</span></td>
          <td><button class="btn btn-primary" style="padding:4px 8px;font-size:0.75rem" onclick="openReleaseModal('${m.meter_id}')">Release</button></td>
        </tr>`).join('');
    })
    .catch(e => console.error('Failed to load meters:', e));
}

function loadStats() {
  fetch('/api/module4/stats')
    .then(r => r.json())
    .then(data => {
      const set = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
      set('stat-isolation-count', data.isolation_count);
      set('stat-dnat-count', data.dnat_count);
      set('stat-pcap-count', data.pcap_count);
      set('stat-released-count', data.released_count);
      updateSandboxStatusPill(data.isolation_count);
    })
    .catch(e => console.error('Failed to load stats:', e));
}

function openReleaseModal(meterId) {
  selectedMeterForRelease = meterId;
  const el = document.getElementById('release-modal-meter');
  if (el) el.textContent = `Meter: ${meterId}`;
  const notes = document.getElementById('release-notes');
  if (notes) notes.value = '';
  const modal = document.getElementById('release-modal');
  if (modal) modal.style.display = 'flex';
}

function closeReleaseModal() {
  const modal = document.getElementById('release-modal');
  if (modal) modal.style.display = 'none';
  selectedMeterForRelease = null;
}

function confirmRelease() {
  if (!selectedMeterForRelease) return;
  const notes = document.getElementById('release-notes')?.value || '';
  fetch(`/api/module4/release/${selectedMeterForRelease}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ notes })
  })
    .then(r => r.json())
    .then(data => {
      if (data.status === 'released') {
        alert('Meter ' + selectedMeterForRelease + ' released successfully');
        closeReleaseModal();
        loadQuarantinedMeters();
        loadStats();
      } else {
        alert('Release failed: ' + (data.error || 'Unknown error'));
      }
    })
    .catch(e => alert('Error: ' + e.message));
}

function loadM6Sessions() {
  fetch('/api/module6/sessions')
    .then(r => r.json())
    .then(sessions => {
      const tbody = document.getElementById('m6-session-tbody');
      if (!tbody) return;
      if (!sessions.length) {
        tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;padding:20px;">No sessions recorded</td></tr>';
        return;
      }
      const sc = {4:'var(--accent-red)',3:'orange',2:'var(--accent-yellow)',1:'var(--status-normal)'};
      tbody.innerHTML = sessions.map(s => {
        const dur = s.ended_at ? Math.round((new Date(s.ended_at)-new Date(s.started_at))/1000)+'s' : 'Active';
        return `<tr>
          <td><code>#${s.id}</code></td>
          <td>${s.meter_ip}</td>
          <td style="color:var(--accent-red);font-weight:600">${s.risk_score}%</td>
          <td><span style="background:${sc[s.tier]||'gray'};color:white;padding:2px 8px;border-radius:4px;font-size:0.75rem">T${s.tier}</span></td>
          <td style="font-size:0.8rem">${s.status.toUpperCase()}</td>
          <td style="font-size:0.78rem">${s.started_at.slice(0,19).replace('T',' ')}</td>
          <td style="font-size:0.78rem">${dur}</td>
          <td><button class="btn btn-outline" style="padding:3px 8px;font-size:0.72rem" onclick="showM6Detail(${s.id},'${s.meter_ip}')">View</button></td>
        </tr>`;
      }).join('');
    })
    .catch(e => console.error('M6 sessions error:', e));
}

function showM6Detail(id, ip) {
  const panel = document.getElementById('m6-detail-panel');
  if (!panel) return;
  document.getElementById('m6-detail-title').textContent = 'Session #' + id + ' — ' + ip;
  document.getElementById('m6-indicators-list').innerHTML = '<div style="color:var(--text-muted)">Loading...</div>';
  document.getElementById('m6-interactions-list').innerHTML = '<div style="color:var(--text-muted)">Loading...</div>';
  panel.style.display = 'block';
  panel.scrollIntoView({behavior:'smooth'});

  const sc = {CRITICAL:'var(--accent-red)',HIGH:'var(--accent-red)',MEDIUM:'orange',LOW:'var(--accent-yellow)'};
  fetch('/api/module6/indicators/' + id)
    .then(r => r.json())
    .then(rows => {
      const el = document.getElementById('m6-indicators-list');
      if (!el) return;
      if (!rows.length) { el.innerHTML = '<div style="color:var(--text-muted)">No indicators</div>'; return; }
      el.innerHTML = rows.map(r =>
        '<div style="margin-bottom:8px;padding:8px;background:var(--bg-secondary);border-radius:4px;border-left:3px solid ' + (sc[r.severity]||'gray') + '">' +
        '<div style="font-weight:600;color:' + (sc[r.severity]||'gray') + '">[' + r.severity.toUpperCase() + '] ' + r.indicator_type + '</div>' +
        '<div style="color:var(--text-muted);font-size:0.75rem">' + r.value + '</div>' +
        '<div style="color:var(--text-muted);font-size:0.7rem">' + r.detected_at.slice(11,19) + '</div></div>'
      ).join('');
    })
    .catch(() => { const el = document.getElementById('m6-indicators-list'); if (el) el.innerHTML = '<div style="color:var(--accent-red)">Error loading indicators.</div>'; });

  fetch('/api/module6/interactions/' + id)
    .then(r => r.json())
    .then(rows => {
      const el = document.getElementById('m6-interactions-list');
      if (!el) return;
      if (!rows.length) { el.innerHTML = '<div style="color:var(--text-muted)">No interactions</div>'; return; }
      el.innerHTML = rows.map(r =>
        '<div style="margin-bottom:6px;padding:6px 8px;background:var(--bg-secondary);border-radius:4px">' +
        '<span style="color:var(--text-muted);font-size:0.7rem">' + r.timestamp.slice(11,19) + '</span>' +
        '<span style="margin:0 6px;color:' + (r.direction==='inbound'?'var(--accent-red)':'var(--status-normal)') + '">' + (r.direction==='inbound'?'←':'→') + '</span>' +
        '<span style="color:#4fa3e0">' + r.protocol + '</span>' +
        (r.decoded_obis ? '<span style="color:var(--text-secondary);margin-left:6px">' + r.decoded_obis + '</span>' : '') +
        '</div>'
      ).join('');
    })
    .catch(() => { const el = document.getElementById('m6-interactions-list'); if (el) el.innerHTML = '<div style="color:var(--accent-red)">Error loading interactions.</div>'; });
}

function closeM6Detail() {
  const panel = document.getElementById('m6-detail-panel');
  if (panel) panel.style.display = 'none';
}

document.addEventListener('DOMContentLoaded', () => {
  loadQuarantinedMeters();
  loadStats();
  loadM6Sessions();
  document.getElementById('refresh-sandbox-btn')?.addEventListener('click', () => {
    loadQuarantinedMeters();
    loadStats();
    loadM6Sessions();
  });
  setInterval(loadQuarantinedMeters, 10000);
  setInterval(loadStats, 10000);
  setInterval(loadM6Sessions, 15000);
});
