'use strict';
// Dwaalspoor GUI. Plain JavaScript, no build step, no libraries. All data goes
// into the page as text, never as HTML: names and logs can come from strangers.

let text = {}, timers = [];
const $ = id => document.getElementById(id), main = $('main');
const t = (k, ...a) => { let i = 0; return (text[k] ?? k).replace(/%[sd]/g, () => a[i++]); };

const svgTags = new Set(['svg', 'path', 'circle', 'line', 'text']);
function h(tag, attrs, ...kids) {
  const svg = svgTags.has(tag);
  const e = svg ? document.createElementNS('http://www.w3.org/2000/svg', tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k in e && !svg) e[k] = v;
    else if (v !== false && v != null) e.setAttribute(k, v);
  }
  e.append(...kids.flat().filter(x => x != null && x !== false && x !== ''));
  return e;
}

async function api(path, method = 'GET', data) {
  const r = await fetch('/api/' + path, { method, headers: { 'X-Dwaalspoor': Theme.get('half', '') }, body: data && JSON.stringify(data) });
  if (r.status === 401) { stop(); main.replaceChildren(h('div', { className: 'card empty' }, t('ui.login'))); throw null; }
  const j = await r.json();
  if (!r.ok) throw new Error(j.error);
  return j;
}

let toastTimer;
function toast(s) {
  $('toast').textContent = s; $('toast').classList.add('on');
  clearTimeout(toastTimer); toastTimer = setTimeout(() => $('toast').classList.remove('on'), 3500);
}
const attempt = f => async ev => { ev?.preventDefault?.(); try { await f(ev); } catch (e) { if (e) toast(e.message); } };

function stop() { timers.forEach(clearInterval); timers = []; onstatus = null; }
// every() repeats f while the page is visible. A hidden window costs nothing.
function every(ms, f) {
  let busy = false;
  const run = async () => {
    if (busy || document.hidden) return;
    busy = true;
    try { await f(); } catch { /* the side panel already tells that the node is gone */ }
    busy = false;
  };
  timers.push(setInterval(run, ms));
  return run();
}

// ----------------------------------------------------------------- status
// One request per second feeds the side panel and the page that is open.
let status = null, onstatus = null, asking = false;
const watch = f => { onstatus = f; if (status) f(status); };
async function pulse() {
  if (asking || document.hidden) return;
  asking = true;
  try { status = await api('status'); light(status); onstatus?.(status); } catch (e) { light(null); if (!e) clearInterval(beat); }
  asking = false;
}
let beat;
function light(s) {
  const why = !s ? 'offline' : s.problem === 'few_networks' ? 'nets' : s.state === 'error' ? 'few' : s.state === 'connecting' ? 'connecting' : s.reachable;
  put($('light'), 'className', 'state ' + ({ green: 'good', orange: 'warn' }[s?.light] || 'bad'));
  put($('light'), 'textContent', t('ui.light.' + why, s?.available_nodes, s?.needed_nodes));
  put($('down'), 'textContent', s ? bits(s.rate.down) : '–');
  put($('up'), 'textContent', s ? bits(s.rate.up) : '–');
  if (s) put($('version'), 'textContent', 'dwaalspoor-vpn ' + s.version);
  if (s && !restarting) notice(s);
}
let restarting = false;
let noticed = '';
function notice(s) {
  const fresh = s.update !== Theme.get('skip', '') && s.update, k = s.restart_needed ? 'restart' : fresh || '';
  if (k === noticed) return;
  noticed = k;
  $('notice').hidden = !k;
  if (k) $('notice').replaceChildren(h('div', { className: 'card alarm mild' }, s.restart_needed
    ? row(h('strong', null, t('ui.restart.needed')), t('ui.restart.d'), h('button', { type: 'button', onclick: attempt(restart) }, t('ui.restart')))
    : row(h('strong', null, t('update.new', fresh)), t('ui.update.d', s.version), h('div', { className: 'btns' },
      h('button', { type: 'button', className: 'quiet', onclick: () => { Theme.set('skip', fresh); notice(s); } }, t('ui.update.skip')),
      h('a', { className: 'button', target: '_blank', rel: 'noreferrer', href: 'https://github.com/theimpossibleastronaut/dwaalspoor-vpn/releases/tag/v' + fresh }, t('ui.update.get'))))));
}
// comeback waits until the node has restarted, and then shows the page as it is.
async function comeback() {
  restarting = true;
  toast(t('msg.restarting'));
  try {
    const was = status?.uptime_seconds ?? 0;
    for (let i = 0; i < 60; i++) {
      await new Promise(r => setTimeout(r, 500));
      try { status = await api('status'); if (status.uptime_seconds < Math.min(was, 30) || i > 20) break; } catch (e) { if (!e) return; }
    }
  } finally { restarting = false; }
  $('notice').hidden = true; noticed = '';
  await language(); show();
}
const restart = async () => { await api('restart', 'POST'); await comeback(); };

// ----------------------------------------------------------- small helpers

const fmt = new Map();
const num = (v, d = 0) => {
  const k = document.documentElement.lang + d;
  if (!fmt.has(k)) fmt.set(k, new Intl.NumberFormat(document.documentElement.lang, { maximumFractionDigits: d, minimumFractionDigits: d }));
  return fmt.get(k).format(v);
};
const scale = (v, units) => { let i = 0; while (v >= 1000 && i < units.length - 1) { v /= 1000; i++; } return num(v, v >= 100 || i === 0 ? 0 : 1) + ' ' + units[i]; };
const bytes = v => scale(v, ['B', 'kB', 'MB', 'GB', 'TB']), bits = v => scale(v * 8, ['bit/s', 'kbit/s', 'Mbit/s', 'Gbit/s']);
function ago(ts) {
  const s = Date.now() / 1000 - ts;
  if (s < 90) return t('ui.now');
  if (s < 5400) return t('ui.ago.min', Math.round(s / 60));
  return s < 129600 ? t('ui.ago.hour', Math.round(s / 3600)) : t('ui.ago.day', Math.round(s / 86400));
}
const span = s => s < 3600 ? Math.floor(s / 60) + ' min' : s < 86400 ? Math.floor(s / 3600) + ' h ' + Math.floor(s % 3600 / 60) + ' min' : Math.floor(s / 86400) + ' d ' + Math.floor(s % 86400 / 3600) + ' h';

const put = (el, k, v) => { if (el[k] !== v) el[k] = v; }; // leave alone what stays the same: selections survive
const group = (label, ...kids) => h('section', { className: 'group' }, label && h('h2', null, label), ...kids);
const card = (...kids) => h('div', { className: 'card' }, ...kids);
const row = (title, sub, end, cls) => h('div', { className: 'row' + (cls || '') }, h('div', null, title, sub && h('small', null, sub)), end);
const val = (...v) => h('div', { className: 'val' }, ...v);
// facts shows label and value in rows, and only touches what changed.
function facts() {
  const el = card(); let keys = '', vals = [];
  return { el, set(list) {
    list = list.filter(Boolean);
    const k = list.map(x => x[0]).join('\n');
    if (k !== keys) { keys = k; vals = list.map(([, , mono]) => h('div', { className: 'val' + (mono ? ' mono' : '') })); el.replaceChildren(...list.map(([a], i) => row(a, null, vals[i]))); }
    list.forEach(([, v], i) => put(vals[i], 'textContent', v));
  } };
}
const problem = s => t('problem.' + s.problem, ...(s.problem === 'few_networks' ? [s.available_networks, s.needed_networks] : s.problem === 'reseed' ? [s.reseed] : [s.available_nodes, s.needed_nodes]));
const empty = () => h('div', { className: 'empty' }, t('ui.empty'));
const field = (label, input, cls) => h('label', { className: cls || '' }, h('span', null, label), input);
const table = (cols, rows) => h('div', { className: 'scroll' }, h('table', null, h('thead', null, h('tr', null, cols.map(c => h('th', { className: c.n ? 'n' : '' }, c.t ?? c)))), h('tbody', null, rows)));
const copy = s => h('button', { type: 'button', className: 'quiet', onclick: attempt(async () => { await navigator.clipboard.writeText(s); toast(t('ui.copied')); }) }, t('ui.copy'));
// remove asks for confirmation inside the button, without a dialog.
function remove(f) {
  const b = h('button', { type: 'button', className: 'quiet', onclick: attempt(async () => {
    if (b.classList.contains('sure')) return f();
    b.classList.add('sure'); b.textContent = t('ui.confirmremove');
    setTimeout(() => { b.classList.remove('sure'); b.textContent = t('ui.remove'); }, 3000);
  }) }, t('ui.remove'));
  return b;
}
function head(title, ...actions) { $('title').textContent = title; $('actions').replaceChildren(...actions); }

// ---------------------------------------------------------------- overview

// trail draws the route with the real number of hops. We know our own half.
function trail(s) {
  const n = s.outbound_hops, W = main.clientWidth < 560 ? 360 : 784, H = 96, half = W * .56, pts = [];
  for (let i = 0; i <= n; i++) pts.push([9 + i * (half - 9) / Math.max(n, 1), i ? 40 + Math.sin(i * 2.1 + .6) * 22 : 52]);
  const curve = p => p.reduce((d, [x, y], i) => { if (!i) return `M${x} ${y}`; const [a, b] = p[i - 1], m = (a + x) / 2; return `${d} C${m} ${b} ${m} ${y} ${x} ${y}`; }, '');
  const fog = [pts[n], [half + W * .14, 66], [half + W * .28, 22], [W - 21, 48]];
  return h('svg', { class: 'trail' + (s.ready ? '' : ' off'), viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': `${t('st.hops')}: ${t('st.hopsv', s.inbound_hops, s.outbound_hops)}` },
    h('path', { class: 'fog', d: curve(fog) }), h('path', { class: 'known', d: curve(pts) }),
    pts.map(([x, y], i) => h('circle', { cx: x, cy: y, r: i ? 6 : 8, class: i ? '' : 'you' })), h('circle', { class: 'end', cx: W - 11, cy: 48, r: 10 }),
    h('text', { class: 'first', x: 0, y: 90 }, t('msg.traceyou')), h('text', { class: 'last', x: W, y: 90 }, '.dwaalspoor'));
}

function overview() {
  const alarm = h('div'), id = card(), port = portGuide(), route = h('div', { className: 'pad' }), state = facts(), prot = facts(), chart = makeChart(), integ = integrity(), vpn = vpnCard();
  main.replaceChildren(alarm, group(null, id), vpn.el, port.el, group(t('ui.g.route'), card(route)), group(null, chart.el), integ.el, group(t('ui.g.state'), state.el), group(t('ui.protection'), prot.el));
  let key = '', saved = true;
  every(10000, async () => { const i = await api('integrity'); integ.set(i); if (saved !== !!i.last_backup) { saved = !!i.last_backup; key = ''; if (status) onstatus?.(status); } });
  watch(s => {
    const name = s.name.name && s.name.name + '.dwaalspoor';
    const k = JSON.stringify([s.state, s.problem, s.available_nodes, s.available_networks, s.small_network, s.inbound_hops, s.outbound_hops, s.name, s.address, main.clientWidth < 560]);
    if (k !== key) {
      key = k;
      head(name || t('ui.overview'), h('span', { className: 'state ' + ({ ready: 'good', connecting: 'warn' }[s.state] || 'bad') }, t('st.' + s.state)));
      const few = s.problem === 'few_nodes' || s.problem === 'few_networks', bad = s.state === 'error';
      alarm.hidden = !bad && !s.small_network;
      alarm.replaceChildren(bad
        ? h('div', { className: 'card alarm', role: 'alert' }, row(h('strong', null, problem(s)), t('problem.' + s.problem + '.d')), few && s.available_nodes > 0 && accept(Math.min(s.available_nodes, 3)))
        : h('div', { className: 'card alarm mild' }, row(h('strong', null, t('small.title', s.available_nodes)), t('small.d', s.inbound_hops, s.outbound_hops))));
      id.replaceChildren(...[
        s.state === 'connecting' && row(h('span', { className: 'state warn' }, t('st.connecting')), problem(s)),
        name && row(t('st.name'), s.name.status !== 'active' && t('st.name.' + s.name.status), val(name)),
        row(t('st.address'), h('span', { className: 'mono' }, s.address), copy(s.address)),
        // Only for someone who has something to lose: visitors know this address.
        !saved && (name || s.services > 0) && row(h('span', { className: 'state warn' }, t('ui.backup.none')), t('ui.backup.none.d'), h('button', { type: 'button', onclick: () => { location.hash = '#settings/backup'; } }, t('ui.backup.make')))].filter(Boolean));
      route.replaceChildren(trail(s));
    }
    state.set([
      [t('st.reach'), t('st.reach.' + s.reachable) + (s.port_mapping ? ' · ' + s.port_mapping : '')],
      [t('st.routers'), t('st.connected', s.peers, s.known_routers)], [t('st.tunnels'), t('st.tunnelsv', s.own_tunnels, s.relayed_tunnels)],
      [t('st.mode'), t('st.mode.' + s.mode)], s.socks && ['SOCKS5', s.socks, 1],
      [t('st.traffic'), `↓ ${bytes(s.total_down)} · ↑ ${bytes(s.total_up)}`], [t('st.uptime'), span(s.uptime_seconds)]]);
    prot.set([['blocked', s.blocked_packets], ['refused', s.refused_connections], ['replayed', s.replayed_cells], ['corrupt', s.corrupt_cells], ['throttled', s.throttled_cells]].map(([a, b]) => [t('ui.' + a), num(b)]));
    chart.now(s.rate);
    port.set(s);
    vpn.set(s);
  });
  chart.start();
}

// vpnCard chooses what goes through the tunnel, and shows what others see of it.
function vpnCard() {
  const box = card(), leak = h('div', { className: 'leak', 'aria-live': 'polite' });
  let last = '', exits = [], own = false, busy = false, sure = false, result = null;
  const go = (mode, exit) => attempt(async () => {
    const r = await api('mode', 'POST', { mode, exit: exit || '' });
    own = false; last = '';
    if (!r.restart) return toast(t('msg.saved'));
    await comeback();
    if (mode && (status.mode === 'full') !== (mode === 'full')) { // it did not start that way: say why
      const why = (await api('audit?limit=5')).find(x => x.action === 'fallback');
      toast(t('audit.a.fallback') + (why ? ': ' + why.about : ''));
    }
  })();
  function drawLeak() {
    const word = { hidden: 'good', same: 'bad', none: '', unknown: '', tunnel: 'good', outside: 'bad' }, r = result, open = r?.verdict === 'open';
    const line = (k, seen, state, text) => h('div', { className: 'row slim' }, h('div', null, k), val(seen && h('span', { className: 'mono' }, seen + ' '), h('span', { className: 'state ' + (open ? '' : word[state]) }, text)));
    leak.replaceChildren(row(r ? h('span', { className: 'state ' + ({ hidden: 'good', leak: 'bad', unsure: 'warn' }[r.verdict] || '') }, t('leak.title')) : t('leak.title'), r ? t('leak.v.' + r.verdict) : t('leak.d'),
      h('button', { type: 'button', disabled: busy, onclick: attempt(async () => { busy = true; drawLeak(); try { result = await api('leaktest', 'POST'); } finally { busy = false; drawLeak(); } }) }, t(busy ? 'leak.busy' : 'leak.go'))),
    ...(r ? [line(t('leak.sees', 'IPv4'), r.ipv4.seen, r.ipv4.state, t('leak.s.' + r.ipv4.state)), line(t('leak.sees', 'IPv6'), r.ipv6.seen, r.ipv6.state, t('leak.s.' + r.ipv6.state)),
      r.mode === 'full' && line('DNS', '', r.dns, t('leak.dns.' + r.dns))].filter(Boolean) : []));
  }
  function draw(s) {
    const full = s.mode === 'full', none = !exits.length && !s.own_exit, can = !s.full_problem;
    const seg = h('div', { className: 'seg big', role: 'group', 'aria-label': t('vpn.what') }, [['split', !full], ['full', full]].map(([m, on]) => {
      const b = h('button', { type: 'button', 'aria-pressed': String(on), disabled: m === 'full' && !can && !full, onclick: () => {
        if (on) return;
        if (m === 'full' && none && !sure) { sure = true; b.classList.add('sure'); b.textContent = t('vpn.sure'); setTimeout(() => { sure = false; last = ''; }, 4000); return; }
        sure = false; go(m);
      } }, t('vpn.' + m));
      return b;
    }));
    const now = exits.find(e => e.current), pick = h('select', { 'aria-label': t('vpn.exit'), onchange: () => { if (pick.value === 'own') { own = true; draw(s); } else go('', pick.value); } },
      h('option', { value: 'auto', selected: !s.own_exit }, t('vpn.exit.auto')), s.own_exit && h('option', { value: '', selected: true }, short(s.exit)),
      exits.map(e => h('option', { value: e.hash }, `${e.hash.slice(0, 8)}… · ${e.network} · ${num(e.score)}`)), h('option', { value: 'own' }, t('vpn.exit.own')));
    const name = h('input', { type: 'text', placeholder: 'vps.dwaalspoor', 'aria-label': t('vpn.exit.ask') });
    box.replaceChildren(...[
      row(t('vpn.what'), can || full ? t(full ? 'vpn.full.d' : 'vpn.split.d') : t('vpn.no.' + s.full_problem), seg, ' stack'),
      own ? h('form', { className: 'pad', onsubmit: attempt(() => go('', name.value.trim())) }, field(t('vpn.exit.ask'), name, 'full'), h('div', { className: 'btns full' }, h('button', { className: 'main' }, t('ui.save')), h('button', { type: 'button', className: 'quiet', onclick: () => { own = false; draw(s); } }, t('ui.cancel'))))
        : (full || !none) && row(t('vpn.exit'), none ? h('span', { className: 'state warn' }, t('vpn.exit.none')) : t('vpn.exit.d') + (now ? ' ' + t('vpn.exit.now', now.network) : ''), h('div', { className: 'ctl' }, pick)),
      full && row(t('vpn.guard'), null, val(h('span', { className: 'state ' + (s.kill_switch ? 'good' : 'warn') }, t(s.kill_switch ? 'vpn.guard.on' : 'vpn.guard.off')))),
      leak].filter(Boolean));
    if (own) name.focus();
  }
  drawLeak();
  every(10000, async () => { exits = await api('exits'); if (status) set(status); });
  function set(s) {
    const k = JSON.stringify([s.mode, s.exit, s.own_exit, s.kill_switch, s.full_problem, exits.map(e => [e.hash, e.current, Math.round(e.score / 10)])]);
    if (k === last || own || sure) return;
    last = k; draw(s);
  }
  return { el: group('VPN', box), set };
}
const short = a => a.replace(/^(\w{8})\w{44}/, '$1…');

// integrity: can this network be trusted? A word first, the numbers below it.
function integrity() {
  const verdict = h('span', { className: 'state' }), box = card(), bar = h('div', { className: 'share', 'aria-hidden': 'true' }), names = h('div', { className: 'legend' });
  const trust = h('div', { className: 'row stack' }, h('div', null, t('integ.trust')), h('div', { className: 'spread' }, bar, names));
  const el = h('section', { className: 'group' }, h('h2', null, t('integ.title'), verdict), box);
  let last = '';
  return { el, set(i) {
    const n = i.tests_ok + i.tests_lost, k = JSON.stringify(i);
    if (k === last) return;
    last = k;
    verdict.className = 'state ' + ({ good: 'good', warn: 'warn', bad: 'bad' }[i.verdict] || '');
    verdict.textContent = t('integ.v.' + i.verdict);
    const why = r => i.reason === r && t('integ.why.' + r); // the reason stands with the number it is about
    const foul = [['banned', i.banned], ['forged', i.forged_records], ['names', i.name_conflicts]].filter(x => x[1] > 0).map(([a, v]) => t('integ.' + a, num(v)));
    const parts = [['good', 'high', i.trusted], ['', 'new', i.building_trust], ['bad', 'low', i.low_trust]].filter(p => p[2] > 0);
    bar.replaceChildren(...parts.map(([c, , v]) => { const e = h('i', { className: c }); e.style.flexGrow = v; return e; }));
    names.replaceChildren(...parts.map(([c, w, v]) => h('span', { className: 'state ' + c }, t('integ.' + w, v))));
    box.replaceChildren(...[
      i.reason === 'audit' && h('a', { className: 'row', href: '#logs/audit' }, h('div', null, h('span', { className: 'state bad' }, t('audit.broken')), h('small', null, i.audit_error)), val(t('ui.view'))),
      row(t('integ.tests'), why('tests'), val(n ? t('integ.testsv', num(100 * i.tests_ok / n, 1) + '%', n) : t('integ.none'))),
      row(t('integ.spread'), why('spread'), val(t('integ.spreadv', i.nodes, i.networks, i.largest_network))),
      parts.length > 0 && trust,
      row(t('integ.foul'), why('names'), val(foul.join(', ') || t('integ.clean'))),
      i.agent_actions_24h > 0 && h('a', { className: 'row', href: '#logs/audit' }, h('div', null, t('integ.agents')), val(num(i.agent_actions_24h)))].filter(Boolean));
  } };
}

// accept lets the owner run a network that is too small to be anonymous. It
// asks twice, in the button itself.
function accept(n) {
  const b = h('button', { type: 'button', onclick: attempt(async () => {
    if (!b.classList.contains('sure')) { b.classList.add('sure'); b.textContent = t('small.sure'); return; }
    await api('config', 'POST', { key: 'network.min_nodes', value: String(n) });
    toast(t('small.accepted'));
  }) }, t('small.accept'));
  return h('div', { className: 'row' }, h('div', null, t('small.offer', n), h('small', null, t('small.offer.d'))), b);
}

// portGuide tells what to forward in the home router, and tests it from outside.
function portGuide() {
  const el = h('div', { hidden: true });
  let last = '', busy = false, info = null, error = '', at = 0;
  const load = async () => { at = Date.now(); info = await api('port'); draw(); };
  const check = h('button', { type: 'button', className: 'main', onclick: attempt(async () => {
    busy = true; error = ''; draw();
    try { await api('port/check', 'POST'); } catch (e) { if (!e) throw e; error = e.message; }
    busy = false;
    await load();
  }) });
  const line = (k, v, can) => h('div', { className: 'row slim' }, h('div', null, t(k)), h('div', { className: 'val mono' }, v || '?'), can && v && copy(String(v)));
  function draw() {
    const p = info, c = p.check, open = p.reachable === 'yes' && p.port === p.open_port;
    check.disabled = busy || p.port !== p.open_port;
    check.className = open ? '' : 'main';
    check.textContent = t(busy ? 'port.checking' : 'port.check');
    const result = p.port !== p.open_port ? ['bad', t('port.taken', p.port), t('port.taken.d')]
      : busy ? ['warn', t('port.checking'), t('port.checking.d')]
      : error ? ['warn', t('port.nocheck'), error]
      : c && !c.ok ? ['bad', t('port.closed', p.port), t('port.votes', c.yes, c.asked) + ' · ' + ago(c.at)]
      : open ? ['good', t('port.open', p.port), c ? t('port.votes', c.yes, c.asked) + ' · ' + ago(c.at) : t('port.open.d')]
      : ['warn', t('port.unknown'), t('port.unknown.d')];
    const rows = [h('div', { className: 'row', 'aria-live': 'polite' }, h('div', null, h('span', { className: 'state ' + result[0] }, result[1]), h('small', null, result[2])), check)];
    if (p.local_ip_was) rows.push(row(t('port.moved'), t('port.moved.d', p.local_ip_was, p.local_ip)));
    if (!open && p.port === p.open_port) {
      if (p.family !== 'ipv4' && p.ipv6) rows.push(row(t('port.v6'), t('port.v6.d')), line('port.proto', 'UDP'), line('port.ip', p.ipv6, 1), line('port.inside', p.port, 1));
      if (p.needs_forward) rows.push(row(t('port.router'), t('port.router.d')), line('port.proto', 'UDP'), line('port.outside', p.port, 1), line('port.ip', p.local_ip, 1), line('port.inside', p.port, 1));
      rows.push(h('div', { className: 'row' }, h('div', null, t('port.firewall'), h('small', { className: 'mono' }, p.firewall)), copy(p.firewall)));
      if (c && !c.ok) rows.push(h('div', { className: 'pad' }, h('strong', null, t('port.help')), h('ul', null, [t('port.help.udp'), t('port.help.ip', p.local_ip), p.public_ip && t('port.help.cgnat', p.public_ip), t('port.help.firewall'), t('port.help.none')].filter(Boolean).map(x => h('li', null, x)))));
    }
    el.replaceChildren(group(t('port.title'), card(rows)));
  }
  return { el, set(s) {
    const show = s.participating && (!s.upnp || s.reachable === 'introducers' || s.reachable === 'no');
    el.hidden = !show;
    const k = [show, s.reachable, s.upnp].join();
    if (show && !busy && (k !== last || Date.now() - at > 30000)) { last = k; load().catch(() => {}); }
  } };
}

function makeChart() {
  const series = [['down', 'ui.download', 1], ['up', 'ui.upload', 2], ['relay', 'ui.relayed', 3]];
  const spans = [[900, t('ui.minutes', 15)], [3600, t('ui.hour')], [86400, t('ui.day')], [604800, t('ui.week')]];
  let range = 900, data = [], asTable = false, hover = false;
  const color = i => `var(--series-${i})`, box = h('div', { className: 'chart' }), vals = series.map(() => h('b', null, '–'));
  const line = i => { const e = h('i'); e.style.borderColor = color(i); return e; };
  const seg = h('div', { className: 'seg', role: 'group' }, spans.map(([v, l]) => h('button', { type: 'button', 'aria-pressed': String(v === range), onclick: attempt(async e => {
    range = v; for (const b of seg.children) b.setAttribute('aria-pressed', String(b === e.currentTarget)); await load(); }) }, l)));
  const tbl = h('button', { type: 'button', className: 'quiet', 'aria-pressed': 'false', onclick: () => { asTable = !asTable; tbl.setAttribute('aria-pressed', String(asTable)); draw(); } }, t('ui.table'));
  const el = h('div', { className: 'group' }, h('h2', null, t('ui.throughput'), seg), card(h('div', { className: 'pad' }, h('div', { className: 'legend' }, series.map(([, k, i], n) => h('span', null, line(i), t(k), vals[n]))), box, tbl)));
  const clock = ts => new Date(ts * 1000).toLocaleString(document.documentElement.lang, range > 90000 ? { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' } : { hour: '2-digit', minute: '2-digit', second: range <= 900 ? '2-digit' : undefined });
  const load = async () => { data = await api(`metrics?seconds=${range}&points=200`); draw(); };

  function draw() {
    if (!data.length) return box.replaceChildren(h('p', { className: 'off' }, t('ui.empty')));
    if (asTable) {
      const step = Math.ceil(data.length / 30);
      return box.replaceChildren(table([t('ui.time'), ...series.map(([, k]) => ({ t: t(k), n: true }))],
        data.filter((_, i) => i % step === 0).reverse().map(d => h('tr', null, h('td', null, clock(d.ts)), series.map(([k]) => h('td', { className: 'n' }, bits(d[k])))))));
    }
    const W = Math.max(280, box.clientWidth || 780), H = 200, L = 68, R = 2, T = 8, B = 24;
    const end = Math.max(Date.now() / 1000, data[data.length - 1].ts), start = end - range;
    const peak = Math.max(1000, ...data.flatMap(d => series.map(([k]) => d[k] * 8)));
    const mag = 10 ** Math.floor(Math.log10(peak)), max = [1, 2, 4, 5, 10].map(m => m * mag).find(v => v >= peak);
    const X = ts => L + (ts - start) / range * (W - L - R), Y = v => T + (1 - v * 8 / max) * (H - T - B);
    const gap = Math.max(15, range / 200 * 3); // a pause in the data stays a gap
    const path = k => data.reduce((d, p, i) => d + (i && p.ts - data[i - 1].ts < gap ? 'L' : 'M') + X(p.ts).toFixed(1) + ' ' + Y(p[k]).toFixed(1), '');
    const cross = h('line', { class: 'cross', y1: T, y2: H - B }), tip = h('div', { className: 'tip' });
    const svg = h('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': t('ui.throughput'), tabindex: 0 },
      [0, .5, 1].flatMap(f => [h('line', { class: 'grid', x1: L, x2: W - R, y1: Y(max * f / 8), y2: Y(max * f / 8) }), h('text', { class: 'axis', x: 0, y: Y(max * f / 8) + 4 }, bits(max * f / 8))]),
      (W < 520 ? [0, 1] : [0, .25, .5, .75, 1]).map(f => h('text', { class: 'axis', x: L + f * (W - L - R), y: H - 4, 'text-anchor': f === 1 ? 'end' : f ? 'middle' : 'start' }, clock(start + f * range))),
      series.map(([k, , i]) => { const p = h('path', { d: path(k) }); p.style.stroke = color(i); return p; }), cross);
    let at = data.length - 1;
    const show = i => {
      at = Math.min(data.length - 1, Math.max(0, i));
      const d = data[at], x = X(d.ts);
      cross.setAttribute('x1', x); cross.setAttribute('x2', x); cross.style.visibility = tip.style.visibility = 'visible';
      tip.replaceChildren(h('small', null, clock(d.ts)), ...series.map(([k, l, n]) => h('div', null, line(n), h('b', null, bits(d[k])), h('small', null, t(l)))));
      tip.style.left = Math.max(0, x > W / 2 ? x - tip.offsetWidth - 12 : x + 12) + 'px';
    };
    const hide = () => { cross.style.visibility = tip.style.visibility = 'hidden'; };
    svg.addEventListener('pointermove', e => {
      const r = svg.getBoundingClientRect(), ts = start + ((e.clientX - r.left) * W / r.width - L) / (W - L - R) * range;
      let b = 0; data.forEach((d, i) => { if (Math.abs(d.ts - ts) < Math.abs(data[b].ts - ts)) b = i; }); show(b);
    });
    svg.addEventListener('pointerleave', hide); svg.addEventListener('blur', hide);
    svg.addEventListener('keydown', e => { if (e.key === 'ArrowLeft') show(at - 1); else if (e.key === 'ArrowRight') show(at + 1); });
    box.replaceChildren(svg, tip);
  }
  box.addEventListener('pointerenter', () => { hover = true; }); box.addEventListener('pointerleave', () => { hover = false; });
  return { el, now: r => series.forEach(([k], i) => { vals[i].textContent = bits(r[k]); }), start: () => every(5000, async () => { if (!hover) await load(); }) };
}

// ------------------------------------------------------------------- nodes

const meter = v => { const i = h('i'); i.style.width = Math.round(v * 100) + '%'; return h('div', { className: 'meter' }, i); };

function nodes() {
  let list = [], open = null, q = '';
  const body = card(), sum = h('span', { className: 'off' }), search = h('input', { type: 'search', placeholder: t('ui.search'), 'aria-label': t('ui.search'), oninput: e => { q = e.target.value.toLowerCase(); draw(); } });
  head(t('ui.nodes'), sum);
  main.replaceChildren(search, group(null, body));
  function draw() {
    const l = list.filter(p => !q || [p.hash, p.network, p.caps].some(x => x.includes(q)));
    if (!l.length) return body.replaceChildren(empty());
    body.replaceChildren(table([t('col.router'), t('ui.trust'), t('ui.lastseen'), t('col.age'), t('col.network'), t('col.caps')], l.slice(0, 200).flatMap(p => {
      const r = [h('tr', { className: 'pick', tabIndex: 0, 'aria-expanded': String(open === p.hash), onclick: () => { open = open === p.hash ? null : p.hash; draw(); }, onkeydown: e => { if (e.key === 'Enter') e.currentTarget.click(); } },
        h('td', { className: 'mono' }, p.hash.slice(0, 10)), h('td', null, h('span', { className: 'trust' }, meter(p.score / 100), num(p.score))),
        h('td', null, p.connected ? h('span', { className: 'state good' }, num(p.rtt_ms) + ' ms') : ago(p.last_seen)),
        h('td', null, t('ui.days', num(p.known_days, 1))), h('td', null, p.network), h('td', null, p.caps.split(',').filter(c => c !== 'reachable').join(', ')))];
      if (open === p.hash) r.push(h('tr', null, h('td', { colSpan: 6 }, p.banned && h('p', { className: 'state bad' }, t('ui.banned', p.banned)), h('p', { className: 'mono off' }, p.hash),
        h('div', { className: 'parts' }, ['direct', 'age', 'reach', 'consensus'].map(k => h('div', null, h('span', null, t('ui.trust.' + k), h('b', null, num(p[k] * 100) + '%')), meter(p[k])))))));
      return r;
    })));
  }
  every(5000, async () => { list = await api('peers'); sum.textContent = t('st.connected', list.filter(p => p.connected).length, list.length); draw(); });
}

// ------------------------------------------------------ services and names

function services() {
  const body = card();
  const f = h('form', { className: 'pad', onsubmit: attempt(async () => {
    await api('services', 'POST', { name: f.name.value.trim(), port: +f.port.value, proto: f.proto.value, target: f.target.value.trim(), allow: f.allow.value.split(',').map(x => x.trim()).filter(Boolean), proxy_protocol: f.pp.checked });
    f.reset(); await load();
  }) },
    field(t('ui.svc.name'), h('input', { type: 'text', name: 'name', required: true, maxLength: 40, placeholder: 'web' })), field(t('ui.svc.target'), h('input', { type: 'text', name: 'target', required: true, placeholder: '127.0.0.1:8080' })),
    field(t('ui.svc.port'), h('input', { type: 'number', name: 'port', required: true, min: 1, max: 65535, placeholder: '80' })), field('TCP / UDP', h('select', { name: 'proto' }, h('option', { value: 'tcp' }, 'TCP'), h('option', { value: 'udp' }, 'UDP'))),
    field(t('ui.svc.allow'), h('input', { type: 'text', name: 'allow', placeholder: 'laptop.dwaalspoor' }), 'full'),
    h('label', { className: 'check full' }, h('input', { type: 'checkbox', name: 'pp' }), h('span', null, t('ui.svc.pp'))), h('div', { className: 'full' }, h('button', { className: 'main' }, t('ui.add'))));
  async function load() {
    const l = await api('services');
    body.replaceChildren(...(l.length ? l.map(s => { const r = row(s.name, `${s.port}/${s.proto} → ${s.target}`, val(s.allow?.length ? s.allow.join(', ') : t('col.everyone')));
      r.append(remove(() => api('services/' + encodeURIComponent(s.name), 'DELETE').then(load))); return r; }) : [empty()]));
  }
  head(t('ui.services'));
  main.replaceChildren(h('p', null, t('ui.svc.intro')), group(t('ui.g.exposed'), body), group(t('ui.g.new'), card(f)));
  attempt(load)();
}

function names() {
  const body = card();
  const f = h('form', { className: 'pad', onsubmit: attempt(async () => { await api('names', 'POST', { name: f.name.value, hash: f.hash.value }); f.reset(); await load(); }) },
    field(t('col.name'), h('input', { type: 'text', name: 'name', required: true, placeholder: 'marty.dwaalspoor' })), field(t('col.hash'), h('input', { type: 'text', name: 'hash', required: true })), h('div', { className: 'full' }, h('button', { className: 'main' }, t('ui.add'))));
  async function load() {
    const l = await api('names');
    body.replaceChildren(...(l.length ? l.map(e => { const r = row(e.name + '.dwaalspoor', h('span', { className: 'mono' }, e.hash), val(t('ui.names.' + e.source))); r.append(remove(() => api('names/' + e.name, 'DELETE').then(load))); return r; }) : [empty()]));
  }
  head(t('ui.names'));
  main.replaceChildren(h('p', null, t('ui.names.intro')), group(t('ui.g.pinned'), body), group(t('ui.g.new'), card(f)));
  attempt(load)();
}

// ------------------------------------------------------------------- tools

function tools() {
  const out = h('div', { 'aria-live': 'polite' }), input = h('input', { type: 'text', required: true, placeholder: 'marty.dwaalspoor', value: tools.last || '' });
  const rtt = v => v < 0 ? t('msg.lost') : num(v, 1) + ' ms';
  const go = (path, show) => attempt(async () => {
    if (!input.value.trim()) return input.focus();
    tools.last = input.value.trim(); out.replaceChildren(card(h('div', { className: 'empty' }, t('ui.busy'))));
    const all = f.querySelectorAll('button'); all.forEach(b => { b.disabled = true; });
    try { out.replaceChildren(card(...show(await api(path, 'POST', { target: tools.last, count: 5 })))); } catch (e) { if (e) out.replaceChildren(card(row(h('span', { className: 'state bad' }, e.message)))); }
    all.forEach(b => { b.disabled = false; });
  });
  const f = h('form', { className: 'pad', onsubmit: go('ping', r => [row(r.target, h('span', { className: 'mono' }, r.hash)), ...r.rtt_ms.map((v, i) => row(i + 1, null, val(rtt(v)))), row(t('msg.pingvia', r.own_relays))]) },
    field(t('ui.tools.target'), input, 'full'), h('div', { className: 'btns full' }, h('button', { className: 'main' }, 'Ping'),
      h('button', { type: 'button', onclick: go('trace', r => [...r.hops.map(x => row(h('span', { className: 'mono' }, `${x.n}  ${x.router}`), `${x.network} · ${t('col.score')} ${num(x.score)}`, val(x.rtt_ms.map(rtt).join(' · ')))),
        row(h('span', { className: 'off' }, t('msg.tracehidden'))), row(r.target, null, val((r.end_rtt_ms || []).map(rtt).join(' · ')))]) }, 'Trace'),
      h('button', { type: 'button', onclick: go('resolve', r => [row(h('span', { className: 'mono' }, r.hash), null, copy(r.hash)), row(h('span', { className: 'mono' }, r.ipv6), null, copy(r.ipv6))]) }, 'Resolve')));
  head(t('ui.tools'));
  main.replaceChildren(h('p', null, t('ui.tools.intro')), card(f), out);
}

// -------------------------------------------------------------------- logs

// tabs switches between two views of one page. The address keeps the choice.
const tabs = (now, list) => h('div', { className: 'seg', role: 'group' }, list.map(([hash, label]) => h('button', { type: 'button', 'aria-pressed': String(hash === now), onclick: () => { location.hash = hash; } }, label)));
const logTabs = now => tabs(now, [['#logs', t('ui.log.normal')], ['#logs/audit', t('audit.title')]]);

// audit shows every action, who did it, and how it went.
function audit() {
  let rows = [], agents = false;
  const check = h('p'), list = card(), who = w => w.startsWith('agent:') ? t('audit.agent', w.slice(6)) : t('audit.by.' + w.replace('owner:', ''));
  const get = before => api(`audit?who=${agents ? 'agent:' : ''}&limit=50&before=${before}`);
  const more = h('button', { type: 'button', onclick: attempt(async () => { const l = await get(rows[rows.length - 1]?.id || 0); rows.push(...l); more.hidden = l.length < 50; draw(true); }) }, t('ui.log.more'));
  const line = r => {
    const bad = r.result === 'failed' ? ['bad', t('audit.r.failed') + ': ' + r.error] : r.result ? null : ['warn', t('audit.r.open')];
    return h('div', { className: 'row' }, h('div', null, t('audit.a.' + r.action), r.about && h('small', { className: 'mono' }, r.about),
      h('small', null, [who(r.who), new Date(r.time).toLocaleString(document.documentElement.lang, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }), r.open_to_everyone && t('col.everyone'), r.level > 1 && t('ui.audit.risky')].filter(Boolean).join(' · ')),
      bad && h('small', null, h('span', { className: 'state ' + bad[0] }, bad[1]))),
      r.can_undo && h('button', { type: 'button', className: 'quiet', onclick: attempt(async () => { await api(`audit/${r.id}/undo`, 'POST'); toast(t('ui.audit.undone')); await load(); }) }, t('ui.audit.undo')));
  };
  let last = '';
  const draw = force => { const k = JSON.stringify(rows.slice(0, 50)); if (k === last && !force) return; last = k; list.replaceChildren(...(rows.length ? rows.map(line) : [empty()])); };
  const load = async () => { const l = await get(0), end = l[l.length - 1]?.id ?? 0; if (!rows.length) more.hidden = l.length < 50; rows = l.concat(rows.filter(r => r.id < end)); draw(); };
  const seg = h('div', { className: 'seg', role: 'group' }, [['ui.audit.all', false], ['ui.audit.agents', true]].map(([k, v]) => h('button', { type: 'button', 'aria-pressed': String(v === agents), onclick: attempt(async e => {
    agents = v; rows = []; for (const b of seg.children) b.setAttribute('aria-pressed', String(b === e.currentTarget)); await load(); }) }, t(k))));
  head(t('ui.logs'), logTabs('#logs/audit'));
  main.replaceChildren(h('div', { className: 'bar' }, check, seg), list, h('div', null, more));
  attempt(async () => { const c = await api('audit/check', 'POST'); check.replaceChildren(h('span', { className: 'state ' + (c.error ? 'bad' : 'good') }, c.error ? t('audit.broken') + ' ' + c.error : t('audit.whole', c.rows))); })();
  every(3000, load);
}

function logs(view) {
  if (view === 'audit') return audit();
  let level = 1, rows = [];
  const body = h('tbody'), names = ['debug', 'info', 'warn', 'error'], cls = ['', '', 'warn', 'bad'];
  const more = h('button', { type: 'button', onclick: attempt(async () => { const l = await api(`logs?level=${level}&limit=100&before=${rows[rows.length - 1]?.id || 0}`); rows.push(...l); more.disabled = l.length < 100; draw(); }) }, t('ui.log.more'));
  const draw = () => body.replaceChildren(...(rows.length ? rows.map(r => h('tr', null, h('td', null, h('time', null, new Date(r.time).toLocaleString(document.documentElement.lang, { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' }))),
    h('td', null, cls[r.level] ? h('span', { className: 'state ' + cls[r.level] }, names[r.level]) : names[r.level]), h('td', null, r.area), h('td', null, r.msg))) : [h('tr', null, h('td', { className: 'off' }, t('ui.empty')))]));
  const load = async () => { const l = await api(`logs?level=${level}&limit=100`), last = l[l.length - 1]?.id ?? 0; rows = l.concat(rows.filter(r => r.id < last)); draw(); };
  const seg = h('div', { className: 'seg', role: 'group', 'aria-label': t('ui.log.level') }, names.map((n, i) => h('button', { type: 'button', 'aria-pressed': String(i === level), onclick: attempt(async e => {
    level = i; rows = []; more.disabled = false; for (const b of seg.children) b.setAttribute('aria-pressed', String(b === e.currentTarget)); await load(); }) }, n)));
  head(t('ui.logs'), logTabs('#logs'));
  main.replaceChildren(h('div', { className: 'bar' }, h('p'), seg), card(h('div', { className: 'scroll' }, h('table', { className: 'log' }, body))), h('div', null, more));
  every(3000, load);
}

// ---------------------------------------------------------------- settings

const live = new Set(['node.language', 'node.update_check', 'participate.bandwidth_mbit', 'node.answer_ping', 'storage.keep_days', 'storage.keep_rows', 'mcp.enabled', 'listen.upnp', 'network.min_nodes', 'storage.audit_days', 'mcp.scopes', 'vpn.exit']);
const layout = () => [
  ['ui.g.network', ['node.hostname', 'hostname', 'text', 1], ['network.reseed', 'reseed', 'text', 1], ['listen.family', 'family', [['auto', t('ui.set.family.auto')], ['ipv4', 'IPv4'], ['ipv6', 'IPv6']], 1], ['participate.enabled', 'participate', 'bool', 1], ['participate.bandwidth_mbit', 'bandwidth', 'num'], ['network.min_nodes', 'minnodes', 'num', 1], ['listen.upnp', 'upnp', 'bool', 1], ['listen.port', 'port', 'num', 1], ['node.answer_ping', 'ping', 'bool']],
  ['ui.g.tunnels', ['tunnels.outbound_hops', 'outhops', 'num', 1], ['tunnels.inbound_hops', 'inhops', 'num', 1], ['tunnels.count', 'count', 'num', 1], ['tunnels.cover_traffic', 'cover', 'bool', 1]],
  ['ui.g.traffic', ['vpn.kill_switch', 'kill', 'bool', 1]],
  ['ui.g.own', ['exit.allow', 'exitallow', 'list', 1], ['lan.share', 'lanshare', 'list', 1], ['lan.allow', 'lanallow', 'list', 1], ['lan.reach', 'lanreach', 'list', 1]],
  ['ui.g.storage', ['storage.keep_days', 'days', 'num', 1], ['storage.keep_rows', 'rows', 'num'], ['storage.audit_days', 'auditdays', 'num', 1]],
];

// themePicker shows every theme as a small picture of this window. The list
// comes from the theme files, so a new theme appears here by itself.
async function themePicker() {
  const all = (await api('../themes.json')).flatMap(f => f.variants.map(v => ({ ...v, id: f.id + '-' + v.id, family: f.name })));
  const el = card(), cap = s => s[0].toUpperCase() + s.slice(1);
  const mode = h('div', { className: 'seg', role: 'group', 'aria-label': t('ui.theme.mode') }, ['auto', 'light', 'dark'].map(m => h('button', { type: 'button', 'aria-pressed': String(Theme.mode() === m), onclick: e => {
    Theme.set('mode', m); for (const b of mode.children) b.setAttribute('aria-pressed', String(b === e.currentTarget)); draw(); } }, t('ui.theme.' + m))));
  const picture = id => {
    const e = h('span', { className: 'shot', 'aria-hidden': 'true' }, h('span', null, h('i', { className: 'on' }), h('i'), h('i')), h('span', null, h('b'), h('i'), h('i'), h('em')));
    Theme.paint(e, id);
    return e;
  };
  const grid = dark => h('fieldset', { className: 'pad themes' }, h('legend', null, t(dark ? 'ui.theme.dark' : 'ui.theme.light')), all.filter(v => v.dark === dark).map(v => h('label', null,
    h('input', { type: 'radio', name: dark ? 'dark' : 'light', value: v.id, checked: v.id === Theme.id(dark), onchange: () => { Theme.set(dark ? 'dark' : 'light', v.id); dots(); } }),
    picture(v.id), h('span', null, v.family, h('small', null, v.name)))));
  const swatches = h('div', { className: 'dots', role: 'radiogroup', 'aria-label': t('ui.accent') });
  function dots() {
    const v = all.find(x => x.id === document.documentElement.dataset.theme), now = Theme.accent(v.id);
    swatches.replaceChildren(...v.accents.map((a, i) => {
      const b = h('input', { type: 'radio', name: 'accent', title: cap(a.name), 'aria-label': cap(a.name), checked: now === a.name || (now === 'default' && !i), onchange: () => {
        Theme.setAccent(v.id, a.name); const p = el.querySelector(`.shot[data-theme="${v.id}"]`); if (p) Theme.paint(p, v.id); } });
      b.style.background = a.color;
      return b;
    }));
  }
  function draw() {
    const m = Theme.mode();
    el.replaceChildren(...[row(t('ui.theme'), t('ui.theme.d'), mode, ' stack'), m !== 'dark' && grid(false), m !== 'light' && grid(true), row(t('ui.accent'), null, h('div', { className: 'ctl wide' }, swatches), ' stack')].filter(Boolean));
    dots();
  }
  Theme.system.onchange = () => { if (el.isConnected) dots(); };
  draw();
  return el;
}

// backupCard makes a backup and puts one back. The passphrase only goes to the
// node on this computer.
function backupCard(last) {
  const el = card(), pass = l => h('input', { type: 'password', autocomplete: 'new-password', 'aria-label': l });
  const close = () => draw();
  function draw(open, ...rest) {
    const file = h('input', { type: 'file', hidden: true, onchange: () => file.files[0] && draw(restoreForm(file.files[0])) });
    el.replaceChildren(open || h('div', null, row(t('ui.backup.make'), t('ui.backup.make.d', last ? ago(last) : t('backup.never')), h('button', { type: 'button', onclick: () => draw(makeForm()) }, t('ui.backup.make'))),
      row(t('ui.restore'), t('ui.restore.d'), h('button', { type: 'button', onclick: () => file.click() }, t('ui.restore.pick'))), file), ...rest);
    el.querySelector('input[type=password]')?.focus();
    if (open) el.scrollIntoView({ block: 'nearest' });
  }
  function makeForm() {
    const a = pass(t('ui.backup.pass')), b = pass(t('ui.backup.again')), note = h('p', { className: 'full small' }, t('backup.pass.d'));
    const own = h('button', { type: 'button', onclick: () => {
      const abc = 'abcdefghijklmnopqrstuvwxyz234567', r = [...crypto.getRandomValues(new Uint8Array(20))].map(x => abc[x & 31]).join('').match(/.{5}/g).join('-');
      a.type = b.type = 'text'; a.value = b.value = r; a.select(); note.textContent = t('backup.made');
    } }, t('ui.backup.generate'));
    return h('form', { className: 'pad', onsubmit: attempt(async () => {
      if (a.value !== b.value) throw new Error(t('backup.pass.differ'));
      const r = await api('backup', 'POST', { passphrase: a.value });
      const url = URL.createObjectURL(new Blob([Uint8Array.from(atob(r.data), c => c.charCodeAt(0))], { type: 'application/octet-stream' }));
      h('a', { href: url, download: r.name }).click();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
      last = Date.now() / 1000; toast(t('backup.done', r.name)); close();
    }) }, field(t('ui.backup.pass'), a), field(t('ui.backup.again'), b), note,
      h('div', { className: 'btns full' }, h('button', { className: 'main' }, t('ui.backup.download')), own, h('button', { type: 'button', className: 'quiet', onclick: close }, t('ui.cancel'))));
  }
  function restoreForm(f) {
    const p = pass(t('backup.pass.open'));
    return h('form', { className: 'pad', onsubmit: attempt(async () => {
      const data = await new Promise((ok, no) => { const r = new FileReader(); r.onload = () => ok(r.result.split(',')[1] || ''); r.onerror = () => no(r.error); r.readAsDataURL(f); });
      const i = await api('restore', 'POST', { passphrase: p.value, data });
      const sure = h('button', { type: 'button', className: 'main', onclick: attempt(async () => { await api('restore', 'POST', { passphrase: p.value, data, apply: true }); await restart(); }) }, t('ui.restore.go'));
      draw(h('div', null, row(t('backup.from'), null, val(new Date(i.created).toLocaleString(document.documentElement.lang, { dateStyle: 'long', timeStyle: 'short' }))), i.name && row(t('st.name'), null, val(i.name)),
        row(t('st.address'), h('span', { className: 'mono' }, i.address)), row(t('st.services'), null, val(num(i.services))), row(t('backup.names'), null, val(num(i.names))),
        h('div', { className: 'pad' }, h('p', { className: 'small' }, t('restore.warn')), h('div', { className: 'btns' }, sure, h('button', { type: 'button', className: 'quiet', onclick: close }, t('ui.cancel'))))));
    }) }, h('p', { className: 'full mono' }, f.name), field(t('backup.pass.open'), p, 'full'),
      h('div', { className: 'btns full' }, h('button', { className: 'main' }, t('ui.restore.open')), h('button', { type: 'button', className: 'quiet', onclick: close }, t('ui.cancel'))));
  }
  draw();
  return el;
}

// gatewayCard switches the gateway on, and tells what to fill in on a tv.
async function gatewayCard(cfg) {
  const g = await api('gateway'), box = h('input', { type: 'checkbox', checked: cfg['gateway.enabled'], disabled: !g.possible, 'aria-label': t('gw.title') });
  box.addEventListener('change', attempt(async () => {
    try { await api('config', 'POST', { key: 'gateway.enabled', value: String(box.checked) }); toast(t('ui.set.restart')); } catch (e) { box.checked = !box.checked; throw e; }
  }));
  const line = (k, v) => h('div', { className: 'row slim' }, h('div', null, k), h('div', { className: 'val mono' }, v), copy(v));
  const warn = (...x) => h('div', { className: 'pad small' }, h('span', { className: 'state warn' }, ...x));
  return card(row(t('gw.on.title'), g.possible ? t('gw.d') : t('gw.linux'), h('div', { className: 'ctl' }, box)),
    g.on && g.networks.flatMap(n => [row(t('gw.fill'), `${n.network} · ${n.interface}`), line(t('gw.router'), n.address), line('DNS', g.dns), line(t('gw.mask'), n.mask), n.ipv6 && warn(t('gw.ipv6'))]).filter(Boolean),
    g.on && !g.full && warn(t('gw.split')), g.on && row(t('gw.devices'), !g.devices && [t('gw.none') + ' ', h('span', { className: 'mono' }, g.firewall)], val(num(g.devices))));
}

async function settings(view) {
  head(t('ui.settings'));
  const cfg = await api('config');
  const save = (key, el, get) => attempt(async () => {
    try { const r = await api('config', 'POST', { key, value: get() }); cfg[key] = get(); if (key === 'node.language') { await language(); show(); } toast(t(r.restart ? 'ui.set.restart' : 'msg.saved')); }
    catch (e) { if (el.type === 'checkbox') el.checked = cfg[key]; else el.value = cfg[key]; throw e; }
  });
  const control = (key, type, label) => {
    const v = cfg[key], a = { 'aria-label': label };
    let el;
    if (type === 'bool') el = h('input', { ...a, type: 'checkbox', checked: v });
    else if (Array.isArray(type)) el = h('select', a, type.map(([x, y]) => h('option', { value: x, selected: x === v }, y)));
    else el = h('input', { ...a, type: type === 'num' ? 'number' : 'text', value: type === 'list' ? v.join(', ') : v, min: 0, step: 'any' });
    el.addEventListener('change', save(key, el, () => type === 'bool' ? String(el.checked) : el.value.trim()));
    return h('div', { className: 'ctl' + (type === 'list' ? ' wide' : '') }, el);
  };
  const line = ([key, name, type, desc]) => { const label = t('ui.set.' + name); return row(label, [desc && t(`ui.set.${name}.d`), !live.has(key) && `${desc ? ' ' : ''}(${t('ui.set.needs')})`].filter(Boolean).join(''), control(key, type, label), type === 'list' ? ' stack' : ''); };
  const may = s => {
    const box = h('input', { type: 'checkbox', 'aria-label': t('ui.scope.' + s), checked: cfg['mcp.scopes'].includes(s) });
    box.addEventListener('change', attempt(async () => {
      const l = cfg['mcp.scopes'].filter(x => x !== s).concat(box.checked ? s : []);
      try { await api('config', 'POST', { key: 'mcp.scopes', value: l.join(',') }); cfg['mcp.scopes'] = l; toast(t('msg.saved')); } catch (e) { box.checked = !box.checked; throw e; }
    }));
    return row(t('ui.scope.' + s), t(`ui.scope.${s}.d`), h('div', { className: 'ctl' }, box));
  };
  const agents = card(line(['mcp.enabled', 'agents', 'bool', 1]), ['status', 'diagnostics', 'services', 'manage', 'fetch'].map(may), h('a', { className: 'row', href: '#logs/audit' }, h('div', null, t('ui.agents.log')), val(t('ui.view'))));
  const gw = await gatewayCard(cfg);
  const saved = group(t('backup.title'), backupCard((await api('integrity')).last_backup));
  main.replaceChildren(group(t('ui.g.look'), await themePicker()), group(null, card(row(t('ui.set.language'), null, control('node.language', [['auto', t('ui.set.auto')], ['nl', 'Nederlands'], ['en', 'English'], ['de', 'Deutsch']], t('ui.set.language'))), line(['node.update_check', 'update', 'bool', 1]))),
    ...layout().flatMap(([g, ...rows]) => [group(t(g), card(rows.map(line))), g === 'ui.g.traffic' && group(t('gw.title'), gw)].filter(Boolean)), group(t('ui.g.agents'), agents), saved);
  if (view === 'backup') saved.scrollIntoView({ block: 'center' });
}

// ------------------------------------------------------------------ router

const pages = {
  overview: [overview, 'M4 5h6v6H4zM14 5h6v3h-6zM14 12h6v7h-6zM4 15h6v4H4z'],
  nodes: [nodes, 'M12 7.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5ZM5 21a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5ZM19 21a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5ZM10.7 7.2 6.3 16.3M13.3 7.2l4.4 9.1M7.5 18.5h9'],
  services: [services, 'M9 3v5M15 3v5M6 8h12v3a6 6 0 0 1-12 0zM12 17v4'],
  names: [names, 'M3 12V4h8l10 10-8 8zM7.5 8.5h.01'],
  tools: [tools, 'M3 12h4l3-8 4 16 3-8h4'],
  logs: [logs, 'M4 6h16M4 12h16M4 18h10'],
  settings: [v => attempt(() => settings(v))(), 'M4 7h9M17 7h3M4 17h3M11 17h9M15 9.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5ZM9 19.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Z'],
};
const place = () => location.hash.slice(1).split('/');
const current = () => pages[place()[0]] ? place()[0] : 'overview';

async function language() {
  const r = await (await fetch('/api/i18n')).json();
  text = r.text; document.documentElement.lang = r.lang;
}
function show() {
  stop();
  const cur = current();
  $('nav').replaceChildren(...Object.entries(pages).map(([p, [, d]]) => h('a', { href: '#' + p, 'aria-current': p === cur ? 'page' : null, 'aria-label': t('ui.' + p), title: t('ui.' + p) }, h('svg', { viewBox: '0 0 24 24', 'aria-hidden': 'true' }, h('path', { d })), h('span', null, t('ui.' + p)))));
  main.focus({ preventScroll: true }); scrollTo(0, 0);
  pages[cur][0](place()[1]);
}
addEventListener('hashchange', show);
$('logout').addEventListener('click', attempt(async () => { await api('logout', 'POST'); location.reload(); }));
language().then(() => { $('logout').textContent = t('ui.logout'); show(); pulse(); beat = setInterval(pulse, 1000); });
