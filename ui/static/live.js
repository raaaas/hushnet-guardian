/* HUSH//NET Guardian — live wiring for the five Stitch pages.
 *
 * The Stitch HTML keeps its design and inline demo scripts. This file runs
 * after them (defer) and replaces the hard-coded demo data with data from the
 * Guardian API/WebSocket. It never blanks the UI: on API/source failure the
 * last rendered data stays and a source-health banner explains what happened.
 */
(() => {
  'use strict';

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));

  const SEV_CLASS = {
    critical: 'bg-threat-container text-on-threat-container border-threat/50',
    high: 'bg-threat-container text-on-threat-container border-threat/40',
    medium: 'bg-warning-container text-on-warning-container border-warning/40',
    low: 'bg-warning-container text-on-warning-container border-warning/30',
    informational: 'bg-healthy-container text-on-healthy-container border-healthy/30',
  };
  const SEV_RANK = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 };

  const S = {
    page: '',
    status: null,
    stats: null,
    alerts: [],
    aps: [],
    clients: [],
    config: null,
    blocks: [],
    actions: [],
    apiOk: false,
    lastOk: 0,
    ws: null,
    wsTimer: null,
    notified: new Set(),
    selectedDevice: null,
    selectedAlert: null,
    threatOpen: false,
    deviceFilter: 'all',
    threatFilter: 'all',
    threatQuery: '',
    manualState: null,
    manualUntil: 0,
    lastFrame: null,
    ssidInit: false,
    pendingAction: null,
    rules: {},
  };

  // ------------------------------------------------------------------ utils
  const fmtClock = (ts) => {
    if (!ts) return '--:--:--';
    return new Date(ts * 1000).toLocaleTimeString([], { hour12: false });
  };
  const fmtDateTime = (ts) => {
    if (!ts) return '—';
    const d = new Date(ts * 1000);
    return `${d.toLocaleDateString()} ${d.toLocaleTimeString([], { hour12: false })}`;
  };
  const ageOf = (ts) => {
    if (!ts) return 'never';
    const s = Math.max(0, Math.floor(Date.now() / 1000 - ts));
    if (s < 2) return 'just now';
    if (s < 60) return `${s}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return `${Math.floor(s / 86400)}d ago`;
  };
  const sevKey = (a) => (a.severity_key || a.severity || '').toLowerCase();
  const sevLabel = (a) => (a.severity || 'Low').toString();
  const latestOpen = () => {
    const open = openAlerts();
    open.sort((a, b) => (SEV_RANK[sevKey(b)] || 0) - (SEV_RANK[sevKey(a)] || 0) ||
      (b.last_seen || b.ts || 0) - (a.last_seen || a.ts || 0));
    return open[0] || null;
  };
  const openAlerts = () => S.alerts.filter((a) => a.status === 'new');
  const modeLabel = () => {
    const mode = S.status?.mode || S.config?.source || 'demo';
    if (mode === 'demo') return 'DEMO MODE';
    if (mode === 'pcap') return 'PCAP REPLAY';
    return 'LIVE MONITOR';
  };

  async function getJSON(url) {
    const r = await fetch(url, { cache: 'no-store' });
    if (!r.ok) throw new Error(`${url} -> ${r.status}`);
    return r.json();
  }
  async function sendJSON(url, method, body) {
    const r = await fetch(url, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (!r.ok) {
      let detail = `${r.status}`;
      try { detail = (await r.json()).detail || detail; } catch (_) { /* ignore */ }
      throw new Error(detail);
    }
    return r.json();
  }
  const post = (url, body) => sendJSON(url, 'POST', body);
  const put = (url, body) => sendJSON(url, 'PUT', body);

  // ------------------------------------------------------------------ ui chrome
  function ensureBanner() {
    if ($('#hn-banner')) return;
    const el = document.createElement('div');
    el.id = 'hn-banner';
    el.className = 'hidden fixed right-4 top-20 z-50 max-w-md rounded border px-gutter-md py-gutter-sm font-body text-body-sm shadow-lg';
    el.setAttribute('role', 'status');
    document.body.appendChild(el);
  }
  function ensureToast() {
    if ($('#hn-toast')) return;
    const el = document.createElement('div');
    el.id = 'hn-toast';
    el.className = 'hidden fixed bottom-6 left-1/2 -translate-x-1/2 z-50 max-w-lg px-gutter-md py-gutter-sm rounded bg-dark-surface-container-highest border border-dark-outline-variant text-dark-on-surface font-mono text-mono-sm';
    el.setAttribute('role', 'status');
    document.body.appendChild(el);
    el.addEventListener('click', () => el.classList.add('hidden'));
  }
  function ensureNotifyButton() {
    if ($('#hn-notify')) return;
    const settings = document.querySelector('button[aria-label="Settings and profile"]');
    const host = settings?.parentElement;
    if (!host) return;
    const btn = document.createElement('button');
    btn.id = 'hn-notify';
    btn.type = 'button';
    btn.title = 'Enable browser notifications for high/critical alerts';
    btn.setAttribute('aria-label', 'Enable browser notifications');
    btn.className = 'inline-flex items-center justify-center w-9 h-9 rounded-sm text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high border border-dark-outline-variant transition-colors duration-state-change';
    btn.innerHTML = '<span class="material-symbols-outlined text-[18px]" aria-hidden="true">notifications</span>';
    btn.addEventListener('click', enableNotifications);
    host.insertBefore(btn, settings);
  }
  let toastTimer = null;
  function showToast(msg, ms = 2800) {
    ensureToast();
    const el = $('#hn-toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add('hidden'), ms);
  }
  function setBanner(kind, msg) {
    ensureBanner();
    const el = $('#hn-banner');
    if (!msg) { el.classList.add('hidden'); return; }
    const styles = {
      threat: 'border-threat/60 bg-threat-container text-on-threat-container',
      warning: 'border-warning/50 bg-warning-container/90 text-on-warning-container',
      healthy: 'border-healthy/40 bg-healthy-container/80 text-on-healthy-container',
    };
    el.className = `fixed right-4 top-20 z-50 max-w-md rounded border px-gutter-md py-gutter-sm font-body text-body-sm shadow-lg ${styles[kind] || styles.warning}`;
    el.innerHTML = msg;
  }

  function updateBanner() {
    if (!S.apiOk) {
      setBanner('threat', '<strong>Guardian API unreachable.</strong> Showing the last known data. ' +
        `Last successful update: ${S.lastOk ? ageOf(S.lastOk / 1000) : 'never'}.`);
      return;
    }
    const st = S.status;
    if (!st) { setBanner('', ''); return; }
    if (!st.monitoring) {
      setBanner('warning', '<strong>Monitoring stopped.</strong> Last known topology and alerts are still shown. ' +
        'Use Connection → Start Monitoring.');
      return;
    }
    const src = st.source || {};
    if (src.state === 'unavailable') {
      const extra = st.mode === 'vr400'
        ? ' Retrying with backoff (1, 2, 5, 10, 30s). If wifit3 is attached, it must be closed first — the agent is single-client.'
        : ' Retrying automatically; cached data remains.';
      setBanner('warning', `<strong>Frame source unavailable.</strong> ${esc(src.last_error || 'connection lost')}.` +
        ` Last frame: ${esc(src.last_frame_age || st.last_frame_age || 'never')}.${extra}`);
      return;
    }
    if (src.state === 'connecting') {
      setBanner('warning', '<strong>Connecting to frame source…</strong> Cached data remains on screen.');
      return;
    }
    setBanner('', '');
  }

  function updateShell() {
    const st = S.status;
    if (!st) return;
    const src = st.source || {};
    const connected = st.monitoring && src.state === 'connected';
    const connecting = st.monitoring && src.state === 'connecting';
    const monitoring = !!st.monitoring;

    const ssidEl = $('#hdr-ssid');
    if (ssidEl) ssidEl.textContent = st.target?.ssid || '—';

    const textEl = $('#hdr-status-text');
    const dotEl = $('#hdr-status-dot');
    if (textEl) {
      const label = !monitoring ? 'STOPPED' : connected ? 'MONITORING' : connecting ? 'CONNECTING' : 'PAUSED';
      textEl.textContent = label;
      textEl.className = `font-medium ${connected ? 'text-healthy' : connecting ? 'text-warning' : 'text-threat'}`;
    }
    if (dotEl) {
      dotEl.className = `w-1.5 h-1.5 rounded-full ${connected ? 'bg-healthy' : connecting ? 'bg-warning' : 'bg-threat'}`;
    }
    const routerEl = $('#hdr-router');
    if (routerEl) {
      routerEl.textContent = !monitoring ? 'STOPPED'
        : connected ? (st.mode === 'demo' ? 'SIMULATED' : st.mode === 'pcap' ? 'REPLAY' : 'CONNECTED')
          : src.state === 'connecting' ? 'CONNECTING' : 'UNAVAILABLE';
    }
    const lastEl = $('#hdr-last-scan');
    if (lastEl) lastEl.textContent = src.last_frame_ts ? ageOf(src.last_frame_ts) : (st.last_frame_age || 'never');

    const mode = modeLabel();
    $$('span').forEach((el) => {
      if (el.children.length) return;
      const t = el.textContent.trim();
      if (t === 'DEMO MODE' || t === 'DEMO') el.textContent = mode;
    });
    // Keep the topology footer truthful about the active source.
    $$('span').forEach((el) => {
      if (el.children.length === 1 && el.textContent.trim().startsWith('Agent:')) {
        el.innerHTML = `Agent: <strong class="text-dark-on-surface font-medium">${esc(mode)} · ${esc(src.state || 'unknown')}</strong>`;
      }
    });
    const mobileLine = $('#mobile-network-line');
    if (mobileLine) {
      const suffix = st.mode === 'demo' ? 'VR400 V2 simulator' : st.mode === 'pcap' ? 'pcap replay' : `${src.name || 'VR400'}`;
      mobileLine.textContent = `${st.target?.ssid || '—'} · ${suffix}`;
    }
  }

  // ------------------------------------------------------------------ alerts
  function upsertAlerts(list) {
    if (!Array.isArray(list)) return;
    const byId = new Map(S.alerts.map((a) => [a.id, a]));
    list.forEach((a) => {
      if (!a || a.id === undefined) return;
      byId.set(a.id, { ...(byId.get(a.id) || {}), ...a });
      S.notified.add(a.id);
    });
    S.alerts = Array.from(byId.values()).sort((a, b) => (b.ts || 0) - (a.ts || 0));
  }
  function upsertOne(a, notify) {
    if (!a || a.id === undefined) return;
    const before = S.alerts.find((x) => x.id === a.id);
    const isNew = !before;
    S.alerts = [a, ...S.alerts.filter((x) => x.id !== a.id)]
      .sort((x, y) => (y.ts || 0) - (x.ts || 0));
    if (notify && isNew && !S.notified.has(a.id)) {
      S.notified.add(a.id);
      notifyAlert(a);
    }
    S.notified.add(a.id);
  }
  function notifyAlert(a) {
    const sev = sevKey(a);
    if (!(sev === 'critical' || sev === 'high')) return;
    const title = `HUSH//NET · ${sevLabel(a)}: ${a.title}`;
    const body = a.description || '';
    if ('Notification' in window && Notification.permission === 'granted') {
      try {
        const n = new Notification(title, { body, tag: `hushnet-${a.id}`, silent: false });
        n.onclick = () => { window.focus(); location.href = '/threats'; };
      } catch (_) { showToast(title); }
    } else {
      showToast(title);
    }
  }
  async function enableNotifications() {
    if (!('Notification' in window)) { showToast('Browser notifications are not supported'); return; }
    if (Notification.permission === 'granted') { showToast('Browser notifications already enabled'); return; }
    try {
      const p = await Notification.requestPermission();
      showToast(p === 'granted' ? 'Browser notifications enabled' : `Notification permission: ${p}`);
    } catch (_) { showToast('Could not request notification permission'); }
  }

  // ------------------------------------------------------------------ fetches
  async function refresh() {
    try {
      const [status, stats, alerts, aps, clients, config] = await Promise.all([
        getJSON('/api/status'),
        getJSON('/api/stats'),
        getJSON('/api/alerts?limit=200'),
        getJSON('/api/aps'),
        getJSON('/api/clients'),
        getJSON('/api/config'),
      ]);
      S.status = status;
      S.stats = stats;
      upsertAlerts(alerts.alerts || []);
      S.aps = aps.aps || [];
      S.clients = clients.clients || [];
      S.config = config;
      S.rules = config.rules || S.rules;
      S.apiOk = true;
      S.lastOk = Date.now();
      if (S.page === 'response') await refreshExtras();
      updateShell();
      updateBanner();
      renderPage();
    } catch (err) {
      S.apiOk = false;
      updateBanner();
      console.warn('[hushnet] refresh failed:', err.message);
    }
  }

  async function refreshExtras() {
    try {
      const [blocks, actions] = await Promise.all([
        getJSON('/api/blocklist'), getJSON('/api/actions?limit=40'),
      ]);
      S.blocks = blocks.blocklist || [];
      S.actions = actions.actions || [];
    } catch (_) { /* keep previous */ }
  }

  function connectWS() {
    if (S.ws && S.ws.readyState <= 1) return;
    let ws;
    try {
      const proto = location.protocol === 'https:' ? 'wss' : 'ws';
      ws = new WebSocket(`${proto}://${location.host}/ws`);
    } catch (_) { return; }
    S.ws = ws;
    ws.onmessage = (ev) => {
      let msg;
      try { msg = JSON.parse(ev.data); } catch (_) { return; }
      if (msg.type === 'alert') {
        upsertOne(msg.data, true);
        renderPage();
        updateShell();
      } else if (msg.type === 'status') {
        S.status = msg.data;
        updateShell();
        updateBanner();
        if (S.page === 'connection') renderConnection();
      } else if (msg.type === 'stats') {
        S.stats = msg.data;
        if (S.page === 'mobile') renderMobile();
      } else if (msg.type === 'frame') {
        S.lastFrame = msg.data;
        const el = $('#hdr-last-scan');
        if (el) el.textContent = 'just now';
      }
    };
    ws.onclose = () => {
      S.ws = null;
      clearTimeout(S.wsTimer);
      S.wsTimer = setTimeout(connectWS, 3000);
    };
    ws.onerror = () => { try { ws.close(); } catch (_) { /* ignore */ } };
  }

  // ------------------------------------------------------------------ devices
  function liveDevices() {
    const out = [];
    const positions = [
      [215, 105], [210, 255], [380, 52], [545, 105], [380, 310],
      [545, 245], [140, 180], [620, 180], [300, 65], [460, 300],
      [120, 90], [640, 290],
    ];
    const seen = new Set();
    const clients = (S.clients || []).slice().sort((a, b) =>
      ((b.threat ? 1 : 0) - (a.threat ? 1 : 0)) || ((b.last_seen || 0) - (a.last_seen || 0)));
    const targetAps = (S.aps || []).filter((ap) => ap.is_target).slice(0, 2);
    const targetBssids = new Set(
      (S.aps || []).filter((ap) => ap.is_target).map((ap) => ap.bssid)
    );
    targetAps.forEach((ap) => {
      if (out.length >= 10) return;
      const id = `a:${ap.bssid}`;
      if (seen.has(id)) return;
      seen.add(id);
      const online = ap.last_seen && Date.now() / 1000 - ap.last_seen < 300;
      out.push({
        id,
        mac: ap.bssid,
        name: ap.is_target ? `${ap.ssid || 'Target'} (AP)` : `${ap.ssid || 'Hidden'} (BSSID)`,
        vendor: ap.is_target ? 'Target AP (learned)' : (ap.vendor || 'Unknown AP'),
        category: ap.is_target ? 'Legitimate AP' : 'Observed BSSID',
        ip: '—',
        trust: ap.is_target ? 'trusted' : 'unknown',
        status: online ? 'online' : 'offline',
        firstSeen: fmtDateTime(ap.first_seen),
        lastSeen: ap.last_seen_age || ageOf(ap.last_seen),
        rssi: ap.rssi,
        probes: ap.beacons || 0,
        bssid: ap.bssid,
        channel: ap.channel,
        security: ap.security,
        x: 0, y: 0,
      });
    });
    clients.forEach((c) => {
      if (out.length >= 10) return;
      if (!c.mac || seen.has(c.mac)) return;
      // Only associated clients of the target AP belong in the device view;
      // unassociated random-MAC probes and neighbours' clients are not "devices".
      if (!c.threat && (!c.bssid || !targetBssids.has(c.bssid))) return;
      seen.add(c.mac);
      const online = c.last_seen && Date.now() / 1000 - c.last_seen < 180;
      const isThreat = !!c.threat;
      const random = !!c.is_random;
      out.push({
        id: `c:${c.mac}`,
        mac: c.mac,
        name: random ? `Client ${c.mac.slice(-5).toUpperCase()}` : (c.vendor || 'Wi-Fi client'),
        vendor: c.vendor || 'Unknown OUI',
        category: random ? 'Randomized MAC' : 'Wi-Fi station',
        ip: '—',
        trust: isThreat ? 'unknown' : random ? 'unknown' : 'trusted',
        status: isThreat ? 'threat' : online ? 'online' : 'offline',
        firstSeen: fmtDateTime(c.first_seen),
        lastSeen: c.last_seen_age || ageOf(c.last_seen),
        rssi: c.rssi,
        probes: c.probes || 0,
        bssid: c.bssid,
        x: 0, y: 0,
      });
    });
    out.slice(0, positions.length).forEach((d, i) => {
      d.x = positions[i][0];
      d.y = positions[i][1];
    });
    return out;
  }

  function deviceColor(d) {
    if (d.status === 'threat') return { stroke: '#E05252', fill: '#4A1215', dot: '#E05252', label: 'THREAT', badge: SEV_CLASS.critical };
    if (d.status === 'offline') return { stroke: '#3F4946', fill: '#181C1B', dot: '#88938F', label: 'OFFLINE', badge: 'bg-dark-surface-container text-dark-on-surface-variant border-dark-outline-variant' };
    if (d.trust === 'unknown') return { stroke: '#E2A856', fill: '#3A260A', dot: '#E2A856', label: 'UNKNOWN', badge: SEV_CLASS.medium };
    return { stroke: '#4F9E8E', fill: '#13352E', dot: '#4F9E8E', label: 'TRUSTED', badge: SEV_CLASS.informational };
  }

  function effectiveState() {
    if (S.manualState && Date.now() < S.manualUntil) return S.manualState;
    const st = S.status;
    if (!st) return 'normal';
    const src = st.source || {};
    if (st.monitoring && (src.state === 'unavailable' || src.state === 'connecting')) return 'disconnected';
    const open = openAlerts();
    if (open.some((a) => (sevKey(a) === 'critical' || sevKey(a) === 'high'))) return 'threat';
    if (open.length) return 'suspicious';
    return 'normal';
  }

  // Attribution for the topology "hostile entity". Never fall back to the
  // victim AP's BSSID: a spoofed deauth claims the AP as its source, so using
  // ap_bssid would blame the AP for the attack. Unknown attackers stay unknown.
  function attackerLabel(a) {
    if (!a) return '';
    if (a.attacker_mac) return a.attacker_mac;
    const ev = a.evidence || {};
    if (ev.spoofed_source || ev.claimed_source) return 'SPOOFED SOURCE';
    return 'UNKNOWN';
  }

  function latestAttacker() {
    return attackerLabel(latestOpen());
  }

  // ------------------------------------------------------------------ DASHBOARD
  function renderDashboard() {
    updateShell();
    // Reflect the live state on the scenario strip unless the user is previewing.
    if (!(S.manualState && Date.now() < S.manualUntil)) {
      const view = effectiveState();
      const pillState = view === 'threat' ? 'threat' : view === 'suspicious' ? 'suspicious'
        : view === 'disconnected' ? 'disconnected' : view === 'scanning' ? 'scanning' : 'normal';
      $$('.state-pill').forEach((btn) => {
        const active = btn.dataset.state === pillState;
        btn.className = active
          ? 'state-pill px-gutter-sm py-gutter-xs rounded-sm font-mono text-mono-sm bg-dark-primary text-dark-on-primary transition-colors duration-state-change'
          : 'state-pill px-gutter-sm py-gutter-xs rounded-sm font-mono text-mono-sm bg-dark-surface-container text-dark-on-surface-variant hover:text-dark-on-surface transition-colors duration-state-change';
      });
    }
    renderAlertBanner();
    renderTopology();
    renderInspector();
    renderTable();
  }

  function renderAlertBanner() {
    const banner = $('#alert-banner');
    if (!banner) return;
    const a = latestOpen();
    if (!a) { banner.classList.add('hidden'); return; }
    const sev = sevKey(a);
    const threat = sev === 'critical' || sev === 'high';
    banner.className = `rounded border px-gutter-lg py-gutter-md flex flex-wrap items-center justify-between gap-gutter-md ${threat ? 'border-threat/60 bg-threat-container text-on-threat-container' : 'border-warning/50 bg-warning-container/80 text-on-warning-container'}`;
    const icon = $('#alert-icon');
    if (icon) icon.textContent = threat ? 'gpp_bad' : 'warning';
    const title = $('#alert-title');
    if (title) title.textContent = `${sevLabel(a).toUpperCase()}: ${a.title}`;
    const desc = $('#alert-desc');
    if (desc) desc.textContent = `${a.description || ''} ${a.count > 1 ? `(${a.count} occurrences)` : ''}`;
  }

  function renderTopology() {
    const links = $('#svg-links');
    const nodes = $('#svg-nodes');
    if (!links || !nodes) return;
    const view = effectiveState();
    const devices = liveDevices();
    const latest = latestOpen();
    const showThreat = !!latest && (view === 'threat' || view === 'suspicious');
    const scanRing = $('#svg-scan-ring');
    const hostile = $('#hostile-entity');
    const legend = $('#legend-threat');
    if (scanRing) scanRing.classList.toggle('hidden', view !== 'scanning');
    if (hostile) {
      hostile.classList.toggle('hidden', !showThreat);
      const label = $('#entity-label');
      if (label && showThreat) {
        const a = latestOpen();
        label.textContent = `ANOMALY // ${attackerLabel(a).toUpperCase()}`;
      }
    }
    if (legend) legend.classList.toggle('hidden', !showThreat);
    const ring = $('#router-ring');
    const core = $('#router-core');
    if (ring) ring.setAttribute('stroke', view === 'disconnected' ? '#E05252' : '#4F9E8E');
    if (core) core.setAttribute('fill', view === 'disconnected' ? '#4A1215' : '#13352E');

    links.innerHTML = devices.map((d) => {
      const c = deviceColor(d);
      const dis = view === 'disconnected' || d.status === 'offline';
      const threatLink = showThreat && d.status === 'threat';
      const dash = dis ? 'stroke-dasharray="3 5" opacity="0.3"'
        : threatLink ? 'stroke-dasharray="5 3" class="animate-packet-flow"'
          : 'class="animate-packet-flow" opacity="0.7"';
      return `<line x1="380" y1="180" x2="${d.x}" y2="${d.y}" stroke="${threatLink ? '#E05252' : c.stroke}" stroke-width="${threatLink ? 1.8 : 1.2}" ${dash} />`;
    }).join('');

    nodes.innerHTML = devices.map((d) => {
      const c = deviceColor(d);
      const sel = S.selectedDevice === d.id && !S.threatOpen;
      return `
        <g class="cursor-pointer" data-device="${esc(d.id)}" role="button" tabindex="0" aria-label="${esc(d.name)} ${esc(d.mac)}">
          ${sel ? `<circle cx="${d.x}" cy="${d.y}" r="24" fill="none" stroke="#E0E3E1" stroke-width="1" stroke-dasharray="3 3" />` : ''}
          <circle cx="${d.x}" cy="${d.y}" r="18" fill="${c.fill}" stroke="${c.stroke}" stroke-width="1.5" />
          <circle cx="${d.x}" cy="${d.y}" r="4" fill="${c.dot}" />
          <text x="${d.x}" y="${d.y + 32}" text-anchor="middle" fill="#E0E3E1" font-family="Lato, sans-serif" font-size="11" font-weight="600">${esc(d.name.slice(0, 22))}</text>
          <text x="${d.x}" y="${d.y + 45}" text-anchor="middle" fill="#BEC9C5" font-family="Source Code Pro, monospace" font-size="10">${esc(d.mac)}</text>
        </g>`;
    }).join('');
    $$('[data-device]', nodes).forEach((el) => {
      el.addEventListener('click', () => selectDevice(el.dataset.device));
    });

    const online = devices.filter((d) => d.status !== 'offline').length;
    const offline = devices.length - online;
    const open = openAlerts().length;
    const summary = $('#topology-summary');
    if (summary) {
      summary.textContent = view === 'scanning'
        ? 'Scanning via 802.11 frames · listening on the monitored channels…'
        : `${online} active device${online === 1 ? '' : 's'} · ${offline} offline · ${open} open alert${open === 1 ? '' : 's'}`;
    }
    const countBadge = $('#device-count-badge');
    if (countBadge) countBadge.innerHTML = `<span data-design-text-token="mono-sm">${devices.length} devices</span>`;
  }

  function renderTable() {
    const tbody = $('#device-table-body');
    if (!tbody) return;
    const q = ($('#device-search')?.value || '').trim().toLowerCase();
    const list = liveDevices().filter((d) => {
      if (S.deviceFilter === 'trusted' && d.trust !== 'trusted') return false;
      if (S.deviceFilter === 'unknown' && d.trust !== 'unknown') return false;
      if (S.deviceFilter === 'offline' && d.status !== 'offline') return false;
      if (q && !`${d.name} ${d.vendor} ${d.ip} ${d.mac}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const badge = $('#device-count-badge');
    if (badge) badge.innerHTML = `<span data-design-text-token="mono-sm">${list.length} devices</span>`;
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="px-gutter-md py-gutter-lg font-body text-body-sm text-dark-on-surface-variant">No devices observed yet. Waiting for frames…</td></tr>`;
      return;
    }
    tbody.innerHTML = list.map((d) => {
      const c = deviceColor(d);
      return `
        <tr data-device="${esc(d.id)}" class="hover:bg-dark-surface-container transition-colors duration-state-change cursor-pointer">
          <td class="px-gutter-md py-gutter-sm font-body text-body-md text-dark-on-surface font-semibold">${esc(d.name)}</td>
          <td class="px-gutter-md py-gutter-sm font-body text-body-sm text-dark-on-surface-variant">${esc(d.vendor)}</td>
          <td class="px-gutter-md py-gutter-sm font-mono text-mono-sm text-dark-on-surface tabular-nums">${esc(d.ip)}</td>
          <td class="px-gutter-md py-gutter-sm font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">
            <button type="button" data-copy="${esc(d.mac)}" class="inline-flex items-center gap-1 hover:text-dark-primary" title="Copy MAC">${esc(d.mac)} <span class="material-symbols-outlined text-[13px] text-dark-outline">content_copy</span></button>
          </td>
          <td class="px-gutter-md py-gutter-sm"><span class="inline-flex items-center gap-1 px-gutter-sm py-0.5 rounded-sm border ${c.badge} font-mono text-mono-sm">${c.label}</span></td>
          <td class="px-gutter-md py-gutter-sm font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">${esc(d.firstSeen)}</td>
          <td class="px-gutter-md py-gutter-sm font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">${esc(d.lastSeen)}</td>
        </tr>`;
    }).join('');
    $$('[data-copy]', tbody).forEach((btn) => {
      btn.addEventListener('click', (ev) => { ev.stopPropagation(); copyText(btn.dataset.copy); });
    });
    $$('[data-device]', tbody).forEach((row) => {
      row.addEventListener('click', () => selectDevice(row.dataset.device));
    });
  }

  function renderInspector() {
    const box = $('#inspector-content');
    if (!box) return;
    if (S.threatOpen) {
      const a = S.selectedAlert || latestOpen();
      if (!a) { S.threatOpen = false; return renderInspector(); }
      const sev = sevKey(a);
      const threat = sev === 'critical' || sev === 'high';
      const evidence = Object.entries(a.evidence || {}).slice(0, 8)
        .map(([k, v]) => `<li class="flex items-start gap-gutter-xs"><span class="text-dark-primary">›</span><span><span class="text-dark-on-surface-variant">${esc(k)}:</span> ${esc(Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : v)}</span></li>`).join('');
      box.innerHTML = `
        <div class="flex items-start justify-between gap-gutter-md border-b border-dark-outline-variant pb-gutter-md">
          <div>
            <span class="px-gutter-sm py-0.5 rounded-sm border ${threat ? SEV_CLASS.critical : SEV_CLASS.medium} font-mono text-mono-sm">${esc(sevLabel(a).toUpperCase())} · ${esc((a.status || 'new').toUpperCase())}</span>
            <h2 class="font-headline text-headline-md text-dark-on-surface mt-gutter-sm">${esc(a.title)}</h2>
          </div>
          <button type="button" id="insp-close" aria-label="Close threat details" class="w-8 h-8 rounded-sm inline-flex items-center justify-center text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high"><span class="material-symbols-outlined text-[18px]">close</span></button>
        </div>
        <p class="font-body text-body-md text-dark-on-surface text-pretty">${esc(a.description || '')}</p>
        <div class="grid grid-cols-2 gap-gutter-sm font-mono text-mono-sm bg-dark-surface-container p-gutter-md rounded border border-dark-outline-variant">
          <div><span class="text-dark-on-surface-variant block">Rule</span><span class="text-dark-on-surface">${esc(a.rule)}</span></div>
          <div><span class="text-dark-on-surface-variant block">Confidence</span><span class="text-dark-on-surface">${Math.round(a.confidence || 0)}%</span></div>
          <div><span class="text-dark-on-surface-variant block">Attacker</span><span class="text-dark-on-surface">${esc(a.attacker_mac || '—')}</span></div>
          <div><span class="text-dark-on-surface-variant block">Target BSSID</span><span class="text-dark-on-surface">${esc(a.ap_bssid || '—')}</span></div>
          <div><span class="text-dark-on-surface-variant block">Channel</span><span class="text-dark-on-surface">${esc(a.channel ?? '—')}</span></div>
          <div><span class="text-dark-on-surface-variant block">Occurrences</span><span class="text-dark-on-surface">${esc(a.count || 1)}</span></div>
        </div>
        <div class="flex flex-col gap-gutter-xs">
          <h3 class="font-label text-label-sm text-dark-on-surface-variant uppercase tracking-wider">Evidence</h3>
          <ul class="flex flex-col gap-gutter-xs font-mono text-mono-sm text-dark-on-surface">${evidence || '<li>No packet details recorded.</li>'}</ul>
        </div>
        <div class="flex flex-wrap items-center gap-gutter-sm pt-gutter-sm border-t border-dark-outline-variant">
          <button type="button" id="insp-ack" class="px-gutter-md py-gutter-xs rounded-sm bg-dark-surface-container-high text-dark-on-surface border border-dark-outline-variant hover:border-dark-outline font-label text-label-sm">Acknowledge</button>
          <button type="button" id="insp-mute" class="px-gutter-md py-gutter-xs rounded-sm bg-dark-surface-container-high text-dark-on-surface border border-dark-outline-variant hover:border-dark-outline font-label text-label-sm">Mute alert</button>
          <a href="/threats" class="px-gutter-md py-gutter-xs rounded-sm bg-dark-primary text-dark-on-primary font-label text-label-sm ml-auto">Threat Center</a>
        </div>`;
      $('#insp-close')?.addEventListener('click', () => { S.threatOpen = false; renderTopology(); renderInspector(); });
      $('#insp-ack')?.addEventListener('click', () => ackAlert(a.id));
      $('#insp-mute')?.addEventListener('click', () => muteAlert(a.id));
      return;
    }
    const devices = liveDevices();
    const d = devices.find((x) => x.id === S.selectedDevice) ||
      devices.find((x) => x.status === 'threat') || devices[0];
    if (!d) {
      box.innerHTML = `<div class="text-center py-gutter-xl text-dark-on-surface-variant font-body text-body-sm">No stations observed yet.<br/>Waiting for 802.11 frames from the source.</div>`;
      return;
    }
    const c = deviceColor(d);
    const related = S.alerts.filter((a) => a.attacker_mac && a.attacker_mac.toLowerCase() === d.mac.toLowerCase()).slice(0, 3);
    box.innerHTML = `
      <div class="flex items-start justify-between gap-gutter-md border-b border-dark-outline-variant pb-gutter-md">
        <div>
          <span class="inline-flex items-center gap-gutter-xs px-gutter-sm py-0.5 rounded-sm border ${c.badge} font-mono text-mono-sm"><span class="w-1.5 h-1.5 rounded-full" style="background:${c.dot}"></span>${c.label}</span>
          <h2 class="font-headline text-headline-md text-dark-on-surface mt-gutter-sm">${esc(d.name)}</h2>
          <p class="font-body text-body-sm text-dark-on-surface-variant">${esc(d.vendor)} · ${esc(d.category)}</p>
        </div>
      </div>
      <div class="grid grid-cols-2 gap-gutter-sm font-mono text-mono-sm bg-dark-surface-container p-gutter-md rounded border border-dark-outline-variant">
        <div><span class="text-dark-on-surface-variant block">MAC Address</span><button type="button" id="insp-copy" class="text-dark-on-surface hover:text-dark-primary inline-flex items-center gap-1 tabular-nums">${esc(d.mac)} <span class="material-symbols-outlined text-[13px]">content_copy</span></button></div>
        <div><span class="text-dark-on-surface-variant block">BSSID</span><span class="text-dark-on-surface tabular-nums">${esc(d.bssid || '—')}</span></div>
        <div><span class="text-dark-on-surface-variant block">RSSI</span><span class="text-dark-on-surface tabular-nums">${d.rssi != null ? d.rssi + ' dBm' : '—'}</span></div>
        <div><span class="text-dark-on-surface-variant block">Probes</span><span class="text-dark-on-surface tabular-nums">${esc(d.probes)}</span></div>
        <div><span class="text-dark-on-surface-variant block">First Seen</span><span class="text-dark-on-surface tabular-nums">${esc(d.firstSeen)}</span></div>
        <div><span class="text-dark-on-surface-variant block">Last Seen</span><span class="text-dark-on-surface tabular-nums">${esc(d.lastSeen)}</span></div>
      </div>
      <div class="flex flex-col gap-gutter-xs">
        <h3 class="font-label text-label-sm text-dark-on-surface-variant uppercase tracking-wider">Recent alerts</h3>
        <ul class="flex flex-col gap-gutter-xs font-mono text-mono-sm text-dark-on-surface-variant">
          ${related.length ? related.map((a) => `<li class="flex items-start gap-gutter-xs"><span class="text-threat">›</span><span>${esc(sevLabel(a))} · ${esc(a.title)}</span></li>`).join('') : '<li class="flex items-start gap-gutter-xs"><span class="text-healthy">›</span><span>No alerts attributed to this MAC.</span></li>'}
        </ul>
      </div>
      <div class="flex flex-wrap items-center gap-gutter-sm pt-gutter-sm border-t border-dark-outline-variant mt-auto">
        <button type="button" id="insp-block" class="px-gutter-md py-gutter-xs rounded-sm bg-threat-container text-on-threat-container border border-threat/40 hover:bg-threat hover:text-on-threat font-label text-label-sm">Block (local)</button>
        <a href="/threats" class="px-gutter-md py-gutter-xs rounded-sm bg-dark-surface-container-high text-dark-on-surface border border-dark-outline-variant hover:border-dark-outline font-label text-label-sm">Threats</a>
      </div>`;
    $('#insp-copy')?.addEventListener('click', () => copyText(d.mac));
    $('#insp-block')?.addEventListener('click', () => blockLocal(d.mac, d.name));
  }

  function selectDevice(id) { S.threatOpen = false; S.selectedDevice = id; renderTopology(); renderInspector(); renderTable(); }
  function openThreatInspector() { S.threatOpen = true; S.selectedAlert = latestOpen(); renderTopology(); renderInspector(); }

  function setScenario(state) {
    if (!S.status || S.status.mode !== 'demo') {
      showToast('Live mode: the state follows real alerts, not a preview.');
      return;
    }
    S.manualState = state;
    S.manualUntil = Date.now() + 5000;
    $$('.state-pill').forEach((btn) => {
      const active = btn.dataset.state === state;
      btn.className = active
        ? 'state-pill px-gutter-sm py-gutter-xs rounded-sm font-mono text-mono-sm bg-dark-primary text-dark-on-primary transition-colors duration-state-change'
        : 'state-pill px-gutter-sm py-gutter-xs rounded-sm font-mono text-mono-sm bg-dark-surface-container text-dark-on-surface-variant hover:text-dark-on-surface transition-colors duration-state-change';
    });
    renderTopology(); renderInspector(); renderTable();
  }

  function triggerScan() {
    const btn = $('#scan-btn');
    const label = $('#scan-btn-label');
    const icon = $('#scan-btn-icon');
    if (label) label.textContent = 'Scanning…';
    if (icon) icon.textContent = 'sync';
    S.manualState = 'scanning'; S.manualUntil = Date.now() + 1600;
    renderTopology();
    refresh().finally(() => {
      setTimeout(() => {
        if (label) label.textContent = 'Scan Network';
        if (icon) icon.textContent = 'radar';
        S.manualState = null;
        renderTopology(); renderInspector(); renderTable();
      }, 1400);
    });
  }

  // ------------------------------------------------------------------ THREATS
  function ensureThreatSearch() {
    const first = $('.sev-btn');
    if (!first || $('#threat-search')) return;
    const group = first.parentElement;
    const wrap = document.createElement('div');
    wrap.className = 'relative mr-gutter-sm';
    wrap.innerHTML = `<span class="material-symbols-outlined text-[16px] text-dark-on-surface-variant absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true">search</span>
      <input id="threat-search" type="search" placeholder="Search rule, MAC, BSSID…" aria-label="Search threats" class="pl-8 pr-gutter-md py-gutter-xs rounded-sm bg-dark-surface-container border border-dark-outline-variant text-dark-on-surface placeholder:text-dark-outline font-body text-body-sm focus:border-dark-primary focus:ring-0">`;
    group.insertBefore(wrap, first);
    $('#threat-search').addEventListener('input', (e) => {
      S.threatQuery = e.target.value.trim().toLowerCase();
      renderThreats();
    });
  }

  function threatAlerts() {
    return S.alerts.filter((a) => {
      if (S.threatFilter !== 'all' && sevLabel(a).toLowerCase() !== S.threatFilter.toLowerCase()) return false;
      if (!S.threatQuery) return true;
      const blob = `${a.title} ${a.description} ${a.rule} ${a.attacker_mac || ''} ${a.ap_bssid || ''} ${a.ap_ssid || ''}`.toLowerCase();
      return blob.includes(S.threatQuery);
    });
  }

  function renderThreats() {
    updateShell();
    ensureThreatSearch();
    const timeline = $('#event-timeline');
    const inspector = $('#event-inspector');
    if (!timeline || !inspector) return;
    const list = threatAlerts();
    if (!S.selectedAlert || !list.some((a) => a.id === S.selectedAlert.id)) {
      S.selectedAlert = list[0] || null;
    }
    if (!list.length) {
      timeline.innerHTML = `<div class="bg-dark-surface-container-low border border-dark-outline-variant rounded-lg p-gutter-lg text-center font-body text-body-sm text-dark-on-surface-variant">No alerts match this filter. ${S.alerts.length ? '' : 'The guardian is listening; alerts will appear here.'}</div>`;
    } else {
      timeline.innerHTML = list.map((a) => {
        const sev = sevKey(a);
        const selected = S.selectedAlert && a.id === S.selectedAlert.id;
        return `
          <article role="button" tabindex="0" data-alert-id="${a.id}"
            class="bg-dark-surface-container-low border ${selected ? 'border-dark-primary' : 'border-dark-outline-variant hover:border-dark-outline'} rounded-lg p-gutter-lg flex flex-col gap-gutter-sm cursor-pointer transition-colors duration-state-change">
            <header class="flex flex-wrap items-center justify-between gap-gutter-sm">
              <div class="flex items-center gap-gutter-sm">
                <span class="px-gutter-sm py-0.5 rounded-sm border ${SEV_CLASS[sev] || SEV_CLASS.low} font-mono text-mono-sm">${esc(sevLabel(a).toUpperCase())}</span>
                <h2 class="font-title text-title-md text-dark-on-surface">${esc(a.title)}</h2>
              </div>
              <span class="font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">${esc(fmtClock(a.last_seen || a.ts))}</span>
            </header>
            <p class="font-body text-body-md text-dark-on-surface-variant text-pretty">${esc(a.description || '')}</p>
            <footer class="flex flex-wrap items-center justify-between gap-gutter-sm pt-gutter-xs font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">
              <span>${esc(attackerLabel(a))} · ${esc(a.rule)} · ch ${esc(a.channel ?? '—')}</span>
              <span class="text-dark-on-surface">${esc((a.status || 'new').toUpperCase())}${a.count > 1 ? ` ×${a.count}` : ''}</span>
            </footer>
          </article>`;
      }).join('');
      $$('[data-alert-id]', timeline).forEach((card) => {
        card.addEventListener('click', () => selectAlert(Number(card.dataset.alertId)));
      });
    }
    const counts = { all: S.alerts.length };
    S.alerts.forEach((a) => { const k = sevLabel(a).toLowerCase(); counts[k] = (counts[k] || 0) + 1; });
    $$('.sev-btn').forEach((btn) => {
      const sev = btn.dataset.sev;
      const label = sev === 'all' ? 'All' : sev;
      btn.textContent = `${label} (${counts[sev === 'all' ? 'all' : sev.toLowerCase()] || 0})`;
      const active = sev === S.threatFilter;
      const base = 'sev-btn px-gutter-sm py-gutter-xs rounded-sm font-label text-label-sm ';
      if (active) btn.className = base + 'bg-dark-surface-container-high text-dark-on-surface';
      else {
        const color = sev === 'Critical' || sev === 'High' ? 'text-threat' : sev === 'Medium' || sev === 'Low' ? 'text-warning' : sev === 'Informational' ? 'text-healthy' : 'text-dark-on-surface-variant';
        btn.className = base + `${color} hover:bg-dark-surface-container`;
      }
    });
    renderThreatInspector(list);
  }

  function renderThreatInspector(list) {
    const box = $('#event-inspector');
    if (!box) return;
    const a = S.selectedAlert;
    if (!a) {
      box.innerHTML = `<div class="flex flex-col gap-gutter-sm items-center justify-center text-center py-gutter-xl"><span class="material-symbols-outlined text-[32px] text-dark-outline">shield</span><p class="font-body text-body-sm text-dark-on-surface-variant">Select a security event to inspect packet reasoning and confidence.</p></div>`;
      return;
    }
    const sev = sevKey(a);
    const rules = S.rules || {};
    const rec = (rules[a.rule] && rules[a.rule].recommended) || 'Review the evidence, acknowledge the alert, and monitor for follow-up activity.';
    const evidence = Object.entries(a.evidence || {}).map(([k, v]) => {
      const val = Array.isArray(v) ? v.join(', ') : typeof v === 'object' && v !== null ? JSON.stringify(v) : v;
      return `<li class="flex items-start gap-gutter-sm"><span class="font-mono text-dark-primary">›</span><span><span class="text-dark-on-surface-variant">${esc(k)}:</span> ${esc(val)}</span></li>`;
    }).join('') || '<li class="text-dark-on-surface-variant">No additional evidence recorded.</li>';
    box.innerHTML = `
      <div class="flex items-start justify-between gap-gutter-md border-b border-dark-outline-variant pb-gutter-md">
        <div>
          <span class="px-gutter-sm py-0.5 rounded-sm border ${SEV_CLASS[sev] || SEV_CLASS.low} font-mono text-mono-sm">${esc(sevLabel(a).toUpperCase())} · ${esc((a.status || 'new').toUpperCase())}</span>
          <h2 class="font-headline text-headline-md text-dark-on-surface mt-gutter-sm">${esc(a.title)}</h2>
        </div>
      </div>
      <div class="grid grid-cols-2 gap-gutter-sm font-mono text-mono-sm bg-dark-surface-container p-gutter-md rounded border border-dark-outline-variant tabular-nums">
        <div><span class="text-dark-on-surface-variant block">Rule</span><span class="text-dark-on-surface">${esc(a.rule)}</span></div>
        <div><span class="text-dark-on-surface-variant block">Confidence</span><span class="text-dark-on-surface">${Math.round(a.confidence || 0)}%</span></div>
        <div><span class="text-dark-on-surface-variant block">Attacker MAC</span><span class="text-dark-on-surface">${esc(a.attacker_mac || '—')}</span></div>
        <div><span class="text-dark-on-surface-variant block">Victim / dest</span><span class="text-dark-on-surface">${esc(a.victim_mac || '—')}</span></div>
        <div><span class="text-dark-on-surface-variant block">Target AP</span><span class="text-dark-on-surface">${esc(a.ap_bssid || '—')}</span></div>
        <div><span class="text-dark-on-surface-variant block">Last seen</span><span class="text-dark-on-surface">${esc(a.last_seen_age || ageOf(a.last_seen))}</span></div>
      </div>
      <div class="flex flex-col gap-gutter-xs">
        <h3 class="font-label text-label-sm text-dark-on-surface-variant uppercase tracking-wider">Detection reasoning</h3>
        <p class="font-body text-body-sm text-dark-on-surface">${esc(a.description || '')}</p>
        <ul class="flex flex-col gap-gutter-sm font-mono text-mono-sm text-dark-on-surface">${evidence}</ul>
      </div>
      <div class="flex flex-col gap-gutter-xs bg-dark-surface-container p-gutter-md rounded border border-dark-outline-variant">
        <h3 class="font-label text-label-sm text-dark-on-surface-variant uppercase tracking-wider">Recommended action</h3>
        <p class="font-body text-body-sm text-dark-on-surface">${esc(rec)}</p>
      </div>
      <div class="flex flex-wrap items-center gap-gutter-sm pt-gutter-sm border-t border-dark-outline-variant">
        <button type="button" id="th-ack" class="px-gutter-md py-gutter-xs rounded-sm bg-dark-surface-container-high text-dark-on-surface border border-dark-outline-variant hover:border-dark-outline font-label text-label-lg">Acknowledge</button>
        <button type="button" id="th-mute" class="px-gutter-md py-gutter-xs rounded-sm bg-dark-surface-container-high text-dark-on-surface border border-dark-outline-variant hover:border-dark-outline font-label text-label-lg">Mute alert</button>
        <a href="/response" class="flex-1 text-center px-gutter-md py-gutter-sm rounded-sm bg-dark-primary text-dark-on-primary hover:bg-dark-primary-container hover:text-dark-on-primary-container font-label text-label-lg">Response Center</a>
      </div>`;
    $('#th-ack')?.addEventListener('click', () => ackAlert(a.id));
    $('#th-mute')?.addEventListener('click', () => muteAlert(a.id));
  }

  function selectAlert(id) {
    S.selectedAlert = S.alerts.find((a) => a.id === id) || null;
    renderThreats();
  }

  async function ackAlert(id) {
    try { await post(`/api/alerts/${id}/ack`); showToast('Alert acknowledged'); await refresh(); }
    catch (e) { showToast(`Acknowledge failed: ${e.message}`); }
  }
  async function muteAlert(id) {
    try { await post(`/api/alerts/${id}/mute`); showToast('Alert muted'); await refresh(); }
    catch (e) { showToast(`Mute failed: ${e.message}`); }
  }
  async function muteRule(rule, muted) {
    try {
      const out = await post(`/api/rules/${rule}/mute`);
      showToast(`${rule} ${out.muted_rules.includes(rule) ? 'muted' : 'un-muted'}`);
      await refresh();
    } catch (e) { showToast(`Rule toggle failed: ${e.message}`); }
  }

  // ------------------------------------------------------------------ RESPONSE
  function ensureResponseControls() {
    if ($('#guardian-controls')) return;
    const cards = $('#response-cards');
    if (!cards) return;
    const section = document.createElement('section');
    section.id = 'guardian-controls';
    section.className = 'bg-dark-surface-container-low border border-dark-outline-variant rounded-lg p-gutter-lg flex flex-col gap-gutter-md';
    section.innerHTML = `
      <div class="flex flex-wrap items-center justify-between gap-gutter-md">
        <div>
          <h2 class="font-headline text-headline-md text-dark-on-surface">Guardian Controls</h2>
          <p class="font-body text-body-sm text-dark-on-surface-variant">Local defensive actions only — HUSH//NET never transmits and does not modify the router.</p>
        </div>
        <div class="flex flex-wrap items-center gap-gutter-sm">
          <button type="button" id="ctl-ack-all" class="px-gutter-md py-gutter-xs rounded-sm bg-dark-primary text-dark-on-primary font-label text-label-sm hover:bg-dark-primary-container hover:text-dark-on-primary-container">Acknowledge all</button>
          <a href="/api/export?format=json" download class="px-gutter-md py-gutter-xs rounded-sm bg-dark-surface-container-high text-dark-on-surface border border-dark-outline-variant font-label text-label-sm">Export JSON</a>
          <a href="/api/export?format=csv" download class="px-gutter-md py-gutter-xs rounded-sm bg-dark-surface-container-high text-dark-on-surface border border-dark-outline-variant font-label text-label-sm">Export CSV</a>
          <button type="button" id="ctl-notify" class="px-gutter-md py-gutter-xs rounded-sm bg-dark-surface-container-high text-dark-on-surface border border-dark-outline-variant font-label text-label-sm">Enable notifications</button>
        </div>
      </div>
      <div class="grid grid-cols-1 xl:grid-cols-3 gap-gutter-md">
        <div class="flex flex-col gap-gutter-sm bg-dark-surface-container p-gutter-md rounded border border-dark-outline-variant">
          <h3 class="font-label text-label-sm text-dark-on-surface-variant uppercase tracking-wider">Simulate attack (demo only)</h3>
          <div class="flex items-center gap-gutter-sm">
            <select id="ctl-sim-rule" class="flex-1 px-gutter-sm py-gutter-xs rounded-sm bg-dark-surface-container-low border border-dark-outline-variant text-dark-on-surface font-mono text-mono-sm"></select>
            <button type="button" id="ctl-sim" class="px-gutter-md py-gutter-xs rounded-sm bg-threat-container text-on-threat-container border border-threat/40 font-label text-label-sm">Simulate</button>
          </div>
          <p class="font-mono text-mono-sm text-dark-on-surface-variant">Disabled outside demo mode.</p>
        </div>
        <div class="flex flex-col gap-gutter-sm bg-dark-surface-container p-gutter-md rounded border border-dark-outline-variant">
          <h3 class="font-label text-label-sm text-dark-on-surface-variant uppercase tracking-wider">Target settings</h3>
          <div class="flex items-center gap-gutter-sm">
            <input id="ctl-ssid" type="text" placeholder="Target SSID" class="flex-1 px-gutter-sm py-gutter-xs rounded-sm bg-dark-surface-container-low border border-dark-outline-variant text-dark-on-surface font-mono text-mono-sm">
            <input id="ctl-channel" type="number" min="0" max="14" placeholder="ch" class="w-16 px-gutter-sm py-gutter-xs rounded-sm bg-dark-surface-container-low border border-dark-outline-variant text-dark-on-surface font-mono text-mono-sm">
            <button type="button" id="ctl-save" class="px-gutter-md py-gutter-xs rounded-sm bg-dark-primary text-dark-on-primary font-label text-label-sm">Save</button>
          </div>
          <p class="font-mono text-mono-sm text-dark-on-surface-variant">Channel 0 = hop 1..13 every 250ms (flushes the VR400 batch).</p>
        </div>
        <div class="flex flex-col gap-gutter-sm bg-dark-surface-container p-gutter-md rounded border border-dark-outline-variant">
          <h3 class="font-label text-label-sm text-dark-on-surface-variant uppercase tracking-wider">Muted rules</h3>
          <div id="ctl-rules" class="flex flex-wrap gap-gutter-xs"></div>
          <h3 class="font-label text-label-sm text-dark-on-surface-variant uppercase tracking-wider mt-gutter-xs">Local blocklist</h3>
          <div id="ctl-blocks" class="flex flex-col gap-gutter-xs font-mono text-mono-sm text-dark-on-surface-variant"></div>
        </div>
      </div>`;
    cards.parentElement.insertBefore(section, cards);
    $('#ctl-ack-all').addEventListener('click', async () => {
      try { await post('/api/alerts/ack_all'); showToast('All alerts acknowledged'); await refresh(); }
      catch (e) { showToast(`Ack all failed: ${e.message}`); }
    });
    $('#ctl-notify').addEventListener('click', enableNotifications);
    $('#ctl-save').addEventListener('click', saveSettings);
    $('#ctl-sim').addEventListener('click', async () => {
      const rule = $('#ctl-sim-rule').value;
      try { await post('/api/demo/alert', { rule }); showToast(`Simulated ${rule}`); await refresh(); }
      catch (e) { showToast(`Simulation failed: ${e.message}`); }
    });
    const sel = $('#ctl-sim-rule');
    if (sel && S.rules) sel.innerHTML = Object.keys(S.rules).map((r) => `<option value="${esc(r)}">${esc(r)}</option>`).join('');
  }

  function renderResponse() {
    updateShell();
    ensureResponseControls();
    const st = S.status;
    const isDemo = !!(st && st.demo);
    const sim = $('#ctl-sim');
    const simRule = $('#ctl-sim-rule');
    if (sim) { sim.disabled = !isDemo; sim.className = isDemo ? 'px-gutter-md py-gutter-xs rounded-sm bg-threat-container text-on-threat-container border border-threat/40 font-label text-label-sm' : 'px-gutter-md py-gutter-xs rounded-sm bg-dark-surface-container-high text-dark-on-surface-variant border border-dark-outline-variant font-label text-label-sm cursor-not-allowed'; }
    if (simRule) simRule.disabled = !isDemo;

    const ssidIn = $('#ctl-ssid');
    const chIn = $('#ctl-channel');
    if (ssidIn && document.activeElement !== ssidIn) ssidIn.value = st?.target?.ssid || S.config?.ssid || '';
    if (chIn && document.activeElement !== chIn) chIn.value = S.config?.channel ?? 0;

    const rulesBox = $('#ctl-rules');
    if (rulesBox) {
      const muted = new Set(S.config?.muted_rules || []);
      rulesBox.innerHTML = Object.keys(S.rules || {}).map((r) => {
        const m = muted.has(r);
        return `<button type="button" data-rule="${esc(r)}" class="px-gutter-sm py-0.5 rounded-sm border font-mono text-mono-sm ${m ? 'bg-warning-container text-on-warning-container border-warning/40' : 'bg-dark-surface-container-high text-dark-on-surface-variant border-dark-outline-variant'}">${esc(r)}${m ? ' · muted' : ''}</button>`;
      }).join('');
      $$('[data-rule]', rulesBox).forEach((btn) => btn.addEventListener('click', () => muteRule(btn.dataset.rule)));
    }
    const blocksBox = $('#ctl-blocks');
    if (blocksBox) {
      blocksBox.innerHTML = S.blocks.length
        ? S.blocks.slice(0, 6).map((b) => `<div class="flex items-center justify-between gap-gutter-sm"><span>${esc(b.mac)}</span><button type="button" data-unblock="${esc(b.mac)}" class="text-threat hover:underline">remove</button></div>`).join('')
        : '<span>No local blocks.</span>';
      $$('[data-unblock]', blocksBox).forEach((btn) => btn.addEventListener('click', () => unblockLocal(btn.dataset.unblock)));
    }
    renderResponseCards();
    renderActionHistory();
  }

  function responseTargets() {
    const blocked = new Set(S.blocks.map((b) => b.mac.toLowerCase()));
    const groups = new Map();
    S.alerts.forEach((a) => {
      const mac = (a.attacker_mac || '').toLowerCase();
      if (!mac) return;
      const g = groups.get(mac) || { mac, alerts: [] };
      g.alerts.push(a);
      groups.set(mac, g);
    });
    let targets = Array.from(groups.values())
      .sort((a, b) => (SEV_RANK[sevKey(b.alerts[0])] || 0) - (SEV_RANK[sevKey(a.alerts[0])] || 0))
      .slice(0, 3)
      .map((g) => ({
        mac: g.mac,
        name: g.alerts[0].attacker_mac ? `Attacker ${g.mac.slice(-5).toUpperCase()}` : 'Unknown device',
        status: 'Suspicious',
        summary: `${g.alerts[0].title}. ${g.alerts[0].description || ''}`,
        blocked: blocked.has(g.mac),
      }));
    if (targets.length < 3) {
      (S.clients || []).filter((c) => !c.threat).slice(0, 3 - targets.length).forEach((c) => {
        if (targets.some((t) => t.mac === c.mac.toLowerCase())) return;
        targets.push({
          mac: c.mac, name: c.vendor || `Client ${c.mac.slice(-5).toUpperCase()}`,
          status: 'Trusted (Observed)',
          summary: `Observed station · ${c.probes || 0} probe requests · last seen ${c.last_seen_age || 'recently'}.`,
          blocked: blocked.has(c.mac.toLowerCase()),
        });
      });
    }
    return targets;
  }

  function renderResponseCards() {
    const box = $('#response-cards');
    if (!box) return;
    const targets = responseTargets();
    if (!targets.length) {
      box.innerHTML = `<div class="md:col-span-2 lg:col-span-3 bg-dark-surface-container-low border border-dark-outline-variant rounded-lg p-gutter-lg text-center font-body text-body-sm text-dark-on-surface-variant">No observed devices yet. Response actions become available once clients appear in the capture.</div>`;
      return;
    }
    box.innerHTML = targets.map((t) => {
      const susp = t.status === 'Suspicious' && !t.blocked;
      const badge = t.blocked
        ? 'bg-dark-surface-container-high text-dark-on-surface-variant border-dark-outline-variant'
        : susp ? 'bg-threat-container text-on-threat-container border-threat/40' : 'bg-healthy-container text-on-healthy-container border-healthy/30';
      return `
        <article class="bg-dark-surface-container-low border ${susp ? 'border-threat/50' : 'border-dark-outline-variant'} rounded-lg p-gutter-lg flex flex-col justify-between gap-gutter-md" data-target="${esc(t.mac)}">
          <div>
            <header class="flex items-start justify-between gap-gutter-md mb-gutter-sm">
              <div>
                <h3 class="font-title text-title-md text-dark-on-surface">${esc(t.name)}</h3>
                <button type="button" data-copy="${esc(t.mac)}" class="font-mono text-mono-sm text-dark-on-surface-variant hover:text-dark-primary tabular-nums">${esc(t.mac)}</button>
              </div>
              <span class="px-gutter-sm py-0.5 rounded-sm font-mono text-mono-sm border ${badge}">${t.blocked ? 'BLOCKED' : esc(t.status.toUpperCase())}</span>
            </header>
            <p class="font-body text-body-sm text-dark-on-surface-variant text-pretty">${esc(t.summary)}</p>
          </div>
          <footer class="flex flex-wrap items-center gap-gutter-xs pt-gutter-md border-t border-dark-outline-variant/60">
            ${t.blocked
              ? `<button type="button" data-act="unblock" data-mac="${esc(t.mac)}" class="px-gutter-md py-gutter-xs rounded-sm bg-dark-surface-container-high text-dark-on-surface border border-dark-outline-variant font-label text-label-sm">Unblock</button>`
              : `<button type="button" data-act="block" data-mac="${esc(t.mac)}" data-name="${esc(t.name)}" class="px-gutter-md py-gutter-xs rounded-sm bg-threat-container text-on-threat-container border border-threat/40 hover:bg-threat hover:text-on-threat font-label text-label-sm">Block MAC</button>`}
            <button type="button" data-act="isolate" data-mac="${esc(t.mac)}" data-name="${esc(t.name)}" class="px-gutter-md py-gutter-xs rounded-sm bg-dark-surface-container-high text-dark-on-surface border border-dark-outline-variant font-label text-label-sm">Isolate (log)</button>
            <button type="button" data-act="trust" data-mac="${esc(t.mac)}" data-name="${esc(t.name)}" class="px-gutter-md py-gutter-xs rounded-sm bg-healthy-container text-on-healthy-container border border-healthy/30 font-label text-label-sm ml-auto">Mark Trusted</button>
          </footer>
        </article>`;
    }).join('');
    $$('[data-copy]', box).forEach((b) => b.addEventListener('click', () => copyText(b.dataset.copy)));
    $$('[data-act]', box).forEach((b) => b.addEventListener('click', () => promptAction(b.dataset.act, b.dataset.mac, b.dataset.name)));
  }

  function renderActionHistory() {
    const tbody = $('#action-history-body');
    if (!tbody) return;
    if (!S.actions.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="px-gutter-md py-gutter-lg font-body text-body-sm text-dark-on-surface-variant">No local actions recorded yet. Actions here never modify the router.</td></tr>`;
      return;
    }
    const badge = (res) => res === 'SUCCESSFUL' ? 'bg-healthy-container text-on-healthy-container border-healthy/30'
      : res === 'PENDING' ? 'bg-warning-container text-on-warning-container border-warning/30'
        : res === 'LOCAL' ? 'bg-dark-surface-container-high text-dark-on-surface-variant border-dark-outline-variant'
          : 'bg-threat-container text-on-threat-container border-threat/40';
    tbody.innerHTML = S.actions.map((h) => `
      <tr class="hover:bg-dark-surface-container transition-colors">
        <td class="px-gutter-md py-gutter-sm font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">${esc(h.time || fmtClock(h.ts))}</td>
        <td class="px-gutter-md py-gutter-sm font-body text-body-md text-dark-on-surface">${esc(h.action)}</td>
        <td class="px-gutter-md py-gutter-sm font-body text-body-sm text-dark-on-surface-variant">${esc(h.target || '—')}</td>
        <td class="px-gutter-md py-gutter-sm font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">${esc(h.mac || '—')}</td>
        <td class="px-gutter-md py-gutter-sm"><span class="px-gutter-sm py-0.5 rounded-sm border font-mono text-mono-sm ${badge(h.result)}">${esc(h.result || 'LOCAL')}</span></td>
        <td class="px-gutter-md py-gutter-sm font-body text-body-sm text-dark-on-surface-variant">${esc(h.note || '')}</td>
      </tr>`).join('');
  }

  function promptAction(type, mac, name) {
    const dialog = $('#confirm-dialog');
    if (!dialog) return;
    S.pendingAction = { type, mac, name };
    const title = $('#confirm-title');
    const desc = $('#confirm-desc');
    if (type === 'block') {
      if (title) title.textContent = `Block ${name || mac}?`;
      if (desc) desc.textContent = `Adds ${mac} to the Guardian local blocklist and records the action. This does NOT change the Archer VR400 firewall.`;
      const btn = $('#confirm-submit-btn');
      if (btn) btn.textContent = 'Add local block';
    } else if (type === 'unblock') {
      if (title) title.textContent = `Unblock ${mac}?`;
      if (desc) desc.textContent = `Removes ${mac} from the local blocklist. The router was never modified.`;
      const btn = $('#confirm-submit-btn');
      if (btn) btn.textContent = 'Remove block';
    } else {
      if (title) title.textContent = `Log isolation for ${name || mac}?`;
      if (desc) desc.textContent = `Records a local isolation recommendation for ${mac}. No VLAN or router configuration is changed.`;
      const btn = $('#confirm-submit-btn');
      if (btn) btn.textContent = 'Log action';
    }
    try { dialog.showModal(); } catch (_) { /* already open */ }
  }
  async function executeConfirmedAction() {
    const p = S.pendingAction;
    const dialog = $('#confirm-dialog');
    if (dialog && dialog.open) dialog.close();
    if (!p) return;
    try {
      if (p.type === 'block') {
        await post('/api/blocklist', { mac: p.mac, reason: `Blocked from UI (${p.name || 'unknown'})` });
        showToast(`Local block added for ${p.mac}`);
      } else if (p.type === 'unblock') {
        await sendJSON(`/api/blocklist/${p.mac}`, 'DELETE');
        showToast(`Local block removed for ${p.mac}`);
      } else {
        await post('/api/actions', { action: 'Isolate Device (local recommendation)', target: p.name || '', mac: p.mac, result: 'LOCAL', note: 'Logged only; router not modified' });
        showToast(`Isolation logged for ${p.mac}`);
      }
    } catch (e) { showToast(`Action failed: ${e.message}`); }
    S.pendingAction = null;
    await refresh();
  }
  async function blockLocal(mac, name) { promptAction('block', mac, name); }
  async function unblockLocal(mac) {
    try { await sendJSON(`/api/blocklist/${mac}`, 'DELETE'); showToast(`Removed local block ${mac}`); await refresh(); }
    catch (e) { showToast(`Unblock failed: ${e.message}`); }
  }
  async function markTrusted(mac, name) {
    try {
      await post('/api/actions', { action: 'Mark as Trusted (local)', target: name || '', mac, result: 'LOCAL', note: 'Local view only; router not modified' });
      showToast(`${name || mac} marked trusted locally`); await refresh();
    } catch (e) { showToast(`Action failed: ${e.message}`); }
  }
  async function saveSettings() {
    const ssid = ($('#ctl-ssid')?.value || '').trim();
    const channel = Number($('#ctl-channel')?.value || 0);
    if (!ssid) { showToast('SSID is required'); return; }
    try {
      const out = await put('/api/config', { ssid, channel });
      showToast(out.restarted ? 'Settings saved — source restarting' : 'Settings saved');
      await refresh();
    } catch (e) { showToast(`Save failed: ${e.message}`); }
  }

  // ------------------------------------------------------------------ CONNECTION
  const CS_ACTIVE = 'cs-btn px-gutter-sm py-gutter-xs rounded-sm font-mono text-mono-sm bg-dark-primary text-dark-on-primary';
  const CS_IDLE = 'cs-btn px-gutter-sm py-gutter-xs rounded-sm font-mono text-mono-sm text-dark-on-surface-variant hover:text-dark-on-surface';

  function connStateFromStatus() {
    const st = S.status;
    if (!st || !st.monitoring) return 'not_connected';
    const state = st.source?.state || 'unavailable';
    if (state === 'connected') return 'connected';
    if (state === 'connecting') return 'connecting';
    return 'agent_unavailable';
  }

  function setConnState(state, detail) {
    $$('.cs-btn').forEach((b) => { b.className = b.dataset.cs === state ? CS_ACTIVE : CS_IDLE; });
    const rDot = $('#router-dot'), rTxt = $('#router-status');
    const aDot = $('#agent-dot'), aTxt = $('#agent-status');
    const fb = $('#conn-feedback'), btnLabel = $('#connect-btn-label');
    if (!rDot || !aDot) return;
    const st = S.status;
    const mode = st?.mode || S.config?.source || 'demo';
    const ssid = st?.target?.ssid || $('#ssid-input')?.value || S.config?.ssid || 'the target SSID';
    const err = detail || st?.source?.last_error || st?.last_error || '';
    if (fb) fb.classList.add('hidden');
    if (btnLabel) btnLabel.textContent = 'Start Monitoring';

    if (state === 'not_connected') {
      rDot.className = 'w-2 h-2 rounded-full bg-dark-outline';
      if (rTxt) rTxt.textContent = 'NOT CONNECTED';
      aDot.className = 'w-2 h-2 rounded-full bg-dark-outline';
      if (aTxt) aTxt.textContent = 'STANDBY';
    } else if (state === 'connecting') {
      rDot.className = 'w-2 h-2 rounded-full bg-warning';
      if (rTxt) rTxt.textContent = 'HANDSHAKE…';
      aDot.className = 'w-2 h-2 rounded-full bg-warning';
      if (aTxt) aTxt.textContent = 'PROBING…';
      if (btnLabel) btnLabel.textContent = 'Connecting…';
      if (fb) {
        fb.className = 'rounded border border-warning/40 bg-warning-container/60 text-on-warning-container px-gutter-md py-gutter-sm font-body text-body-sm';
        fb.textContent = `Opening the ${mode} frame source for ${ssid}. Waiting for frames…`;
      }
    } else if (state === 'connected') {
      rDot.className = 'w-2 h-2 rounded-full bg-healthy';
      if (rTxt) rTxt.textContent = mode === 'demo' ? 'SIMULATED' : mode === 'pcap' ? 'REPLAY' : 'CONNECTED';
      aDot.className = 'w-2 h-2 rounded-full bg-healthy';
      if (aTxt) aTxt.textContent = 'ACTIVE';
      if (btnLabel) btnLabel.textContent = 'Monitoring Active';
      if (fb) {
        fb.className = 'rounded border border-healthy/40 bg-healthy-container/60 text-on-healthy-container px-gutter-md py-gutter-sm font-body text-body-sm';
        fb.textContent = `Monitoring ${ssid} via ${mode}. ${st?.frames_per_sec || 0} frames/s · last frame ${st?.source?.last_frame_age || 'just now'} · ${st?.legit_bssids?.length || 0} learned AP BSSID(s).`;
      }
    } else if (state === 'agent_unavailable') {
      rDot.className = 'w-2 h-2 rounded-full ' + (mode === 'vr400' ? 'bg-threat' : 'bg-healthy');
      if (rTxt) rTxt.textContent = mode === 'vr400' ? 'UNAVAILABLE' : 'CONNECTED';
      aDot.className = 'w-2 h-2 rounded-full bg-warning';
      if (aTxt) aTxt.textContent = 'UNAVAILABLE';
      if (btnLabel) btnLabel.textContent = 'Retry Monitoring';
      if (fb) {
        fb.className = 'rounded border border-warning/40 bg-warning-container/70 text-on-warning-container px-gutter-md py-gutter-sm font-body text-body-sm';
        const note = mode === 'vr400' ? ' The VR400 agent is single-client: close wifit3 before reconnecting.' : '';
        fb.textContent = `Frame source unavailable${err ? `: ${err}` : ''}. Retrying with backoff (1, 2, 5, 10, 30s); cached UI data is preserved.${note}`;
      }
    } else if (state === 'failed') {
      rDot.className = 'w-2 h-2 rounded-full bg-threat';
      if (rTxt) rTxt.textContent = 'FAILED';
      aDot.className = 'w-2 h-2 rounded-full bg-dark-outline';
      if (aTxt) aTxt.textContent = 'UNREACHABLE';
      if (btnLabel) btnLabel.textContent = 'Retry Monitoring';
      if (fb) {
        fb.className = 'rounded border border-threat/50 bg-threat-container text-on-threat-container px-gutter-md py-gutter-sm font-body text-body-sm';
        fb.textContent = `Could not start monitoring${err ? `: ${err}` : ''}. Check the SSID and the selected source, then retry.`;
      }
    }
  }

  function renderConnection() {
    const input = $('#ssid-input');
    const st = S.status;
    if (input && !S.ssidInit && st) { input.value = st.target?.ssid || S.config?.ssid || input.value; S.ssidInit = true; }
    setConnState(connStateFromStatus());
    updateShell();
  }

  async function startHandshake() {
    if (S.status?.monitoring) {
      try { await post('/api/stop'); showToast('Monitoring stopped'); setConnState('not_connected'); await refresh(); }
      catch (e) { setConnState('failed', e.message); }
      return;
    }
    const input = $('#ssid-input');
    const ssid = (input?.value || '').trim() || S.config?.ssid || 'HOME_NETWORK';
    if (input) input.value = ssid;
    enableNotifications();
    setConnState('connecting');
    try {
      await put('/api/config', { ssid });
      await post('/api/start');
      showToast(`Monitoring ${ssid}`);
      setTimeout(refresh, 500);
    } catch (e) {
      setConnState('failed', e.message);
    }
  }

  // ------------------------------------------------------------------ MOBILE
  function renderMobile() {
    updateShell();
    const st = S.status;
    const open = openAlerts();
    const badge = $('#mobile-alert-badge');
    if (badge) {
      badge.textContent = `${open.length} ALERT${open.length === 1 ? '' : 'S'}`;
      badge.className = open.length
        ? 'px-gutter-xs py-0.5 rounded-sm bg-threat-container text-on-threat-container border border-threat/40'
        : 'px-gutter-xs py-0.5 rounded-sm bg-dark-surface-container-high text-dark-on-surface-variant border border-dark-outline-variant';
    }
    const active = $('#mobile-active-line');
    if (active) active.textContent = `${(S.clients || []).length} Active · ${open.length} Alert${open.length === 1 ? '' : 's'}`;
    const router = $('#mobile-router-status');
    const connected = st?.monitoring && st?.source?.state === 'connected';
    if (router) {
      router.textContent = !st?.monitoring ? 'STOPPED' : connected ? 'ONLINE' : st.source?.state === 'connecting' ? 'CONNECTING' : 'UNAVAILABLE';
      router.className = `font-mono text-mono-sm ${connected ? 'text-healthy' : st?.monitoring ? 'text-warning' : 'text-dark-on-surface-variant'}`;
    }
    const card = $('#mobile-alert-card');
    const a = latestOpen();
    if (card) {
      card.classList.toggle('hidden', !a);
      if (a) {
        const threat = sevKey(a) === 'critical' || sevKey(a) === 'high';
        card.className = `bg-threat-container/${threat ? '80' : '40'} border ${threat ? 'border-threat/50' : 'border-warning/50'} rounded p-gutter-md flex flex-col gap-gutter-sm`;
        const lvl = $('#mobile-alert-level'); if (lvl) lvl.textContent = `${sevLabel(a).toUpperCase()} · ${a.rule}`;
        const time = $('#mobile-alert-time'); if (time) time.textContent = fmtClock(a.last_seen || a.ts);
        const title = $('#mobile-alert-title'); if (title) title.textContent = a.title;
        const desc = $('#mobile-alert-desc'); if (desc) desc.textContent = a.description || '';
      }
    }
    const list = $('#mobile-node-list');
    if (list) {
      const devices = liveDevices();
      list.innerHTML = devices.length ? devices.slice(0, 12).map((d) => {
        const c = deviceColor(d);
        const dot = d.status === 'threat' ? 'bg-threat' : d.status === 'offline' ? 'bg-dark-outline' : d.trust === 'unknown' ? 'bg-warning' : 'bg-healthy';
        return `<button type="button" data-mobile-device="${esc(d.id)}" class="w-full text-left bg-dark-surface-container-low border border-dark-outline-variant rounded p-gutter-sm flex items-center justify-between hover:bg-dark-surface-container">
          <div class="flex items-center gap-gutter-sm">
            <span class="w-2 h-2 rounded-full ${dot}"></span>
            <div>
              <p class="font-body text-body-md text-dark-on-surface font-semibold">${esc(d.name)}</p>
              <p class="font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">${esc(d.mac)}</p>
            </div>
          </div>
          <span class="font-mono text-mono-sm ${d.status === 'threat' ? 'text-threat' : 'text-dark-on-surface-variant'}">${esc(c.label)}</span>
        </button>`;
      }).join('') : '<p class="font-body text-body-sm text-dark-on-surface-variant">No stations observed yet. Waiting for frames…</p>';
      $$('[data-mobile-device]', list).forEach((btn) => btn.addEventListener('click', () => openMobileInspector(btn.dataset.mobileDevice)));
    }
  }

  function openMobileInspector(id) {
    const d = liveDevices().find((x) => x.id === id);
    if (!d) return;
    showToast(`${d.name} · ${d.mac} · ${d.status.toUpperCase()} · ${d.lastSeen}`);
  }
  async function blockMobileUnknown() {
    const a = latestOpen();
    const mac = a?.attacker_mac;
    if (!mac) { showToast('No attacker MAC in the latest alert'); return; }
    try { await post('/api/blocklist', { mac, reason: 'Blocked from mobile observatory' }); showToast(`Local block added for ${mac}`); await refresh(); }
    catch (e) { showToast(`Block failed: ${e.message}`); }
  }

  // ------------------------------------------------------------------ shared actions
  function copyText(val) {
    if (navigator.clipboard) navigator.clipboard.writeText(val).catch(() => { /* ignore */ });
    showToast(`Copied ${val}`);
  }

  function wireDashboard() {
    $$('.state-pill').forEach((btn) => {
      btn.addEventListener('click', () => setScenario(btn.dataset.state));
    });
    $$('.filter-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        S.deviceFilter = btn.dataset.filter;
        $$('.filter-btn').forEach((b) => {
          b.className = b.dataset.filter === S.deviceFilter
            ? 'filter-btn px-gutter-sm py-0.5 rounded-sm bg-dark-surface-container-high text-dark-on-surface font-label text-label-sm'
            : 'filter-btn px-gutter-sm py-0.5 rounded-sm text-dark-on-surface-variant hover:text-dark-on-surface font-label text-label-sm';
        });
        renderTable();
      });
    });
    $('#device-search')?.addEventListener('input', renderTable);
  }
  function wireThreats() {
    $$('.sev-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        S.threatFilter = btn.dataset.sev;
        renderThreats();
      });
    });
  }
  function wireResponse() {
    $('#confirm-submit-btn')?.addEventListener('click', executeConfirmedAction);
  }

  function renderPage() {
    switch (S.page) {
      case 'dashboard': renderDashboard(); break;
      case 'threats': renderThreats(); break;
      case 'response': renderResponse(); break;
      case 'connection': renderConnection(); break;
      case 'mobile': renderMobile(); break;
      default: updateShell();
    }
  }

  // ------------------------------------------------------------------ page init
  function detectPage() {
    if ($('#topology-container')) return 'dashboard';
    if ($('#event-timeline')) return 'threats';
    if ($('#response-cards')) return 'response';
    if ($('#ssid-input')) return 'connection';
    if ($('#mobile-node-list')) return 'mobile';
    return 'unknown';
  }

  async function init() {
    S.page = detectPage();
    ensureBanner();
    ensureToast();
    ensureNotifyButton();
    if (S.page === 'dashboard') wireDashboard();
    if (S.page === 'threats') wireThreats();
    if (S.page === 'response') wireResponse();

    // Override the Stitch inline demo functions with live-aware versions.
    window.setScenario = setScenario;
    window.selectDevice = selectDevice;
    window.selectRouter = () => showToast(`Source ${S.status?.mode || 'demo'} · ${S.status?.source?.state || 'unknown'}`);
    window.openThreatInspector = openThreatInspector;
    window.closeThreatInspector = () => { S.threatOpen = false; renderTopology(); renderInspector(); };
    window.triggerScan = triggerScan;
    window.trustDevice = () => showToast('Trust is a local view only; no router change');
    window.renameDevicePrompt = () => showToast('Device naming is not persisted in this build');
    window.openSettingsNotice = () => showToast(`${modeLabel()} · ${S.status?.source?.state || 'waiting'}`);
    window.copyText = copyText;
    window.showToast = showToast;
    window.startHandshake = startHandshake;
    window.setConnState = setConnState;
    window.renderTimeline = renderThreats;
    window.renderInspector = renderInspector;
    window.selectEvent = () => showToast('Use the Threat Center live timeline');
    window.promptAction = (a, b, c) => promptAction(a, b, c);
    window.executeConfirmedAction = executeConfirmedAction;
    window.renderCards = renderResponseCards;
    window.renderHistory = renderActionHistory;
    window.markTrusted = markTrusted;
    window.renderMobileNodes = renderMobile;
    window.openMobileInspector = openMobileInspector;
    window.blockMobileUnknown = blockMobileUnknown;

    if (S.page === 'mobile') {
      $('#mobile-scan-btn')?.addEventListener('click', () => { showToast('Refreshing capture…'); refresh(); });
      $('#mobile-inspect-btn')?.addEventListener('click', () => { location.href = '/threats'; });
      $('#mobile-block-btn')?.addEventListener('click', blockMobileUnknown);
    }

    await refresh();
    connectWS();
    setInterval(refresh, 2500);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
