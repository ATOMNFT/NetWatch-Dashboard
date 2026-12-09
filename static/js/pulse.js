/* Pulse dashboard: DOM text nodes only for network-derived data. */
(function () {
  'use strict';
  const byId = id => document.getElementById(id);
  const el = (tag, text, cls) => {
    const node = document.createElement(tag);
    if (text != null) node.textContent = text;
    if (cls) node.className = cls;
    return node;
  };
  const capitalize = value => value.charAt(0).toUpperCase() + value.slice(1);
  const pct = value => Math.round(value * 100) + '%';
  const date = value => value ? new Date(value).toLocaleString() : '—';
  const key = scope => JSON.stringify([scope.target, scope.coverage]);
  let state = null, busy = false, selected = '', generation = 0, hadError = false;
  function detail(id, title, open) {
    const node = el('details', null, 'pulse-detail');
    node.dataset.key = id;
    node.open = open.has(id);
    node.append(el('summary', title));
    return node;
  }
  function openKeys(container) {
    return new Set(Array.from(container.querySelectorAll('details[open]'), n => n.dataset.key));
  }
  function meter(name, value) {
    const row = el('div', null, 'pulse-meter');
    const bar = el('progress');
    bar.max = 1; bar.value = value;
    bar.setAttribute('aria-label', name);
    row.append(el('span', name), bar, el('span', pct(value)));
    return row;
  }
  function renderDevices() {
    const box = byId('pulseDevices'), open = openKeys(box);
    box.replaceChildren();
    for (const d of state.devices) {
      const node = detail(d.device_key, d.name + ' · ' + (d.learning ? 'Learning' : 'Learned'), open);
      node.append(el('p', d.device_key + ' · ' + (d.present ? 'Seen in latest scan' : 'Not seen in latest scan') +
        ' · ' + (d.trusted ? 'Trusted' : 'Unreviewed'), 'helper'));
      node.append(el('p', d.observations + ' sightings · Current IP: ' + (d.current_ip || '—')));
      node.append(meter('Presence', d.presence_frequency), el('h4', 'Open port frequency'));
      for (const [port, frequency] of Object.entries(d.port_frequency)) node.append(meter(port, frequency));
      if (!Object.keys(d.port_frequency).length) node.append(el('p', 'No open ports observed.', 'helper'));
      node.append(el('h4', 'IP frequency'));
      for (const [ip, frequency] of Object.entries(d.ip_frequency)) node.append(meter(ip, frequency));
      box.append(node);
    }
    if (!state.devices.length) box.append(el('p', 'No device observations yet. Run successful scans with the same target and scan options to build a baseline.', 'helper'));
  }
  function renderEvents() {
    if (!state) return;
    const box = byId('pulseEvents'), open = openKeys(box);
    const filter = byId('pulseFilter').value, level = byId('pulseLevel').value;
    const events = state.events.filter(e => (filter === 'all' || (filter === 'resolved') === !!e.resolved_at)
      && (level === 'all' || level === e.severity));
    box.replaceChildren();
    byId('pulseEventCount').textContent = events.length + ' matching episodes · latest ' + state.events.length +
      ' of ' + (state.counts.active + state.counts.resolved) + ' retained';
    for (const e of events) {
      const node = detail(String(e.id), e.name + ' · ' + e.score + '/100 · ' + capitalize(e.severity), open);
      node.querySelector('summary').classList.add('pulse-' + e.severity);
      node.append(el('p', (e.resolved_at ? 'Resolved' : 'Active') + ' · ' + e.occurrences + ' occurrences'));
      node.append(el('p', 'First: ' + date(e.first_seen) + ' · Last: ' + date(e.last_seen), 'helper'));
      if (e.resolved_at) node.append(el('p', 'Resolved: ' + date(e.resolved_at), 'helper'));
      const list = el('ul');
      for (const evidence of e.evidence) list.append(el('li', evidence.kind.replaceAll('_', ' ') +
        (evidence.subject ? ': ' + evidence.subject : '') + ' · +' + evidence.points +
        (evidence.frequency == null ? '' : ' · prior frequency ' + pct(evidence.frequency)) +
        ' · ' + evidence.samples + ' samples'));
      node.append(list); box.append(node);
    }
    if (!events.length) box.append(el('p', state.events.length ? 'No episodes match these filters.' : state.learning ? 'Pulse is still learning. Anomaly scoring begins after the minimum comparable scans.' : 'No anomaly episodes recorded in this scope.', 'helper'));
  }
  function render(data) {
    state = data;
    const select = byId('pulseScope');
    select.replaceChildren(el('option', 'Latest scan scope'));
    select.firstChild.value = '';
    for (const scope of data.scopes) {
      const option = el('option', scope.target + ' · ' + scope.coverage.slice(0, 8) + ' · ' + scope.samples + ' scans');
      option.value = key(scope); select.append(option);
    }
    select.value = selected;
    byId('pulseState').textContent = !data.enabled ? 'Paused' : !data.scope ? 'Waiting for scans' : data.learning ? 'Learning' : 'Baseline ready';
    byId('pulseStatus').textContent = !data.enabled ? 'Pulse is paused. Showing retained history.' : data.scope ? data.scope.target + ' · ' + data.sample_count +
      ' comparable scans · minimum ' + data.minimum_samples + ' · last scan ' + date(data.scope.last_scan) :
      'Run comparable successful scans to start learning.';
    const progress = byId('pulseProgress');
    progress.max = data.minimum_samples;
    progress.value = Math.min(data.sample_count || 0, data.minimum_samples);
    byId('pulseProgressText').textContent = progress.value + ' / ' + progress.max + (data.enabled ? '' : ' · Paused');
    byId('pulseStability').textContent = data.stability == null ? '—' : data.stability + '%';
    byId('pulseLearned').textContent = data.counts.learned;
    byId('pulseLearning').textContent = data.counts.learning;
    byId('pulseActive').textContent = data.counts.active;
    byId('pulseSeverity').replaceChildren(...['critical', 'high', 'moderate', 'low'].map(level =>
      el('span', capitalize(level) + ': ' + (data.severity_counts[level] || 0), 'pulse-' + level)));
    renderDevices(); renderEvents();
  }
  window.refreshPulse = async function () {
    if (busy) return;
    busy = true;
    const requestGeneration = generation;
    try {
      const params = new URLSearchParams();
      if (selected) {
        const [target, coverage] = JSON.parse(selected);
        params.set('target', target); params.set('coverage', coverage);
      }
      const response = await fetch('/api/pulse?' + params, {cache:'no-store'});
      if (!response.ok) throw new Error('Pulse request failed (' + response.status + ')');
      const data = await response.json();
      if (generation === requestGeneration) {
        if (selected && !data.scopes.some(s => key(s) === selected)) {
          selected = ''; generation++; return;
        }
        // Avoid rebuilding open details on unchanged polling responses.
        if (hadError || JSON.stringify(data) !== JSON.stringify(state)) render(data);
        hadError = false;
      }
    } catch (error) {
      hadError = true;
      byId('pulseStatus').textContent = error.message + ' · displayed data may be stale.';
    } finally {
      busy = false;
      if (generation !== requestGeneration) window.refreshPulse();
    }
  };
  byId('pulseScope').addEventListener('change', e => { selected = e.target.value; generation++; window.refreshPulse(); });
  byId('pulseRefresh').addEventListener('click', () => window.refreshPulse());
  byId('pulseFilter').addEventListener('change', renderEvents);
  byId('pulseLevel').addEventListener('change', renderEvents);
  setInterval(() => {
    if (byId('pulseView').classList.contains('active')) window.refreshPulse();
  }, 10000);
})();
