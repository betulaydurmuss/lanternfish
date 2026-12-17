// lanternfish panel: hash-routed pages over the JSON API, redrawn when the
// server says a capture changed.
import { lanternMap, activity, kindIcon, friendly } from './map.js';

const $ = (sel) => document.querySelector(sel);
const page = $('#page');

const state = {
  token: '',
  meta: null,
  policy: null,
  captures: [],
  cid: sessionStorage.getItem('lanternfish.capture') || '',
  view: null,
  viewKey: '',
  checks: null,
  hostUI: { q: '', kind: '' },
  findUI: { level: '', open: new Set() },
  checkText: '',
  checkResult: null,
};

// --- DOM helper; text is always set as text ----------------------------------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : String(k));
  }
  return el;
}

// --- API -----------------------------------------------------------------------
function withToken(path) {
  if (!state.token) return path;
  return path + (path.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(state.token);
}

class Unauthorized extends Error {}

async function api(path, opts) {
  const res = await fetch(withToken(path), { cache: 'no-store', ...(opts || {}) });
  if (res.status === 401) throw new Unauthorized();
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || res.statusText);
  return body;
}

const current = () => state.captures.find((c) => c.id === state.cid) || null;

async function view() {
  const c = current();
  if (!c) return null;
  const key = c.id + ':' + c.version;
  if (state.view && state.viewKey === key) return state.view;
  state.view = await api(`/api/captures/${c.id}`);
  state.viewKey = key;
  return state.view;
}

async function checks() {
  if (!state.checks) state.checks = await api('/api/checks');
  return state.checks;
}

const checkFor = (code) => (state.checks || []).find((c) => c.code === code) || { code, level: 'warn', title: code, why: '', fix: '' };

// --- formatting ----------------------------------------------------------------
const num = (n) => Number(n || 0).toLocaleString('en');
const plural = (n, noun, many) => `${num(n)} ${n === 1 ? noun : many || noun + 's'}`;
const clock = (iso) => (iso && !iso.startsWith('0001') ? new Date(iso).toISOString().slice(11, 19) : '–');
const mono = (t) => h('span', { class: 'mono' }, t);
const dash = (v) => (v ? v : h('span', { class: 'muted' }, '–'));

function fmtSecs(sec) {
  if (!(sec > 0)) return '0 s';
  sec = Math.round(sec);
  if (sec < 60) return `${sec} s`;
  if (sec < 3600) return `${Math.floor(sec / 60)} min ${sec % 60} s`;
  return `${Math.floor(sec / 3600)} h ${Math.floor((sec % 3600) / 60)} min`;
}

function size(n) {
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KB`;
  return `${n} B`;
}

// show replaces the page, leaving out the parts a page did not need.
function show(...kids) {
  page.replaceChildren(...kids.flat(Infinity).filter((k) => k != null && k !== false));
}

// --- pieces ----------------------------------------------------------------------
function head(title, sub, ...right) {
  return h('div', { class: 'head' },
    h('div', {}, h('h1', {}, title), sub ? h('p', { class: 'sub' }, sub) : null),
    right.length ? h('div', { class: 'head-right' }, right) : null);
}

function noCapture() {
  show(head('No capture yet', 'Load one on the Captures page, or start lanternfish with a file.'),
    h('p', {}, h('a', { class: 'btn', href: '#/captures' }, 'Go to Captures')));
}

const LEVEL = { bad: 'serious', warn: 'warning', info: 'note' };
const level = (lv) => h('span', { class: `lv ${lv || 'none'}` }, LEVEL[lv] || 'fine');

const hostHref = (addr) => `#/host/${encodeURIComponent(addr)}`;
function hostLink(addr, label) {
  const name = label && label !== addr ? label : null;
  return h('a', { href: hostHref(addr) }, name || mono(addr));
}

function hostCell(x) {
  return [hostLink(x.addr, x.label), x.label !== x.addr ? h('span', { class: 'addr' }, x.addr, x.local === false ? ' · outside' : '') : x.local === false ? h('span', { class: 'addr' }, 'outside') : null];
}

function kindTag(kind) {
  return h('span', { class: 'kind' }, kindIcon(kind), kind);
}

function chips(list, cls, limit) {
  const items = (list || []).slice(0, limit || 99);
  const more = (list || []).length - items.length;
  return h('div', { class: 'chips' }, items.map((x) => h('span', { class: `chip ${cls || ''}` }, x)), more > 0 ? h('span', { class: 'chip' }, `+${more}`) : null);
}

function table(cols, rows) {
  return h('table', {}, h('thead', {}, h('tr', {}, cols.map((c) => h('th', { class: c.num ? 'num' : '' }, c.label)))),
    h('tbody', {}, rows.length ? rows : h('tr', {}, h('td', { colspan: cols.length, class: 'muted' }, 'Nothing here.'))));
}

function td(content, cls) { return h('td', { class: cls || '' }, content); }

function kv(list) {
  return h('dl', { class: 'kv' }, list.map(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));
}

function tabs(options, on, set) {
  return h('div', { class: 'tabs', role: 'group' }, options.map(([k, label]) => h('button', { 'aria-pressed': String(on === k), onclick: () => set(k) }, label)));
}

function findingList(fs) {
  if (!fs.length) return h('p', { class: 'muted' }, 'No findings.');
  return h('ul', { class: 'flist' }, fs.map((f) => h('li', {}, level(f.level), h('div', {}, h('strong', {}, f.title), h('div', { class: 'muted' }, f.detail)))));
}

function subjectOf(f) {
  if (f.kind === 'host') return hostLink(f.subject, f.label);
  return h('span', {}, f.label || f.subject);
}

// --- Map ----------------------------------------------------------------------------
const VERDICT = { bad: 'Under attack or exposed', warn: 'Needs attention', info: 'Quiet', '': 'Quiet' };

function worstOf(s) {
  if (s.bad) return 'bad';
  if (s.warn) return 'warn';
  return s.info ? 'info' : '';
}

function updateFacts(v) {
  const dl = $('#facts');
  if (!v) { dl.replaceChildren(); return; }
  const s = v.summary;
  const rows = [['Hosts', num(s.hosts)], ['Services', num(s.services)], ['UPnP devices', num(s.devices)], ['Lookups', num(s.lookups)], ['Serious', num(s.bad), s.bad ? 'bad' : ''], ['Span', fmtSecs(s.duration)]];
  dl.replaceChildren(...rows.flatMap(([k, val, cls]) => [h('dt', {}, k), h('dd', { class: cls || '' }, val)]));
}

async function mapPage() {
  setNav('map');
  const v = await view();
  if (!v) return noCapture();
  const s = v.summary;
  const w = worstOf(s);
  const worst = v.findings.filter((f) => f.level === 'bad').slice(0, 5);
  show(
    head('Map', `${v.info.name} · ${fmtSecs(s.duration)} · ${s.networks.length ? s.networks.join(', ') : 'no network heard'}`),
    h('div', { class: `verdict ${w}` }, h('span', { class: 'dot' }), VERDICT[w]),
    h('p', { class: 'muted' }, h('a', { href: '#/findings?level=bad' }, plural(s.bad, 'serious finding')), ', ',
      h('a', { href: '#/findings?level=warn' }, plural(s.warn, 'warning')), ', ', h('a', { href: '#/findings?level=info' }, plural(s.info, 'note')), '.'),
    h('div', { class: 'numbers' },
      [[s.hosts, 'hosts'], [s.services, 'services'], [s.devices, 'UPnP devices'], [s.lookups, 'names looked up'], [s.messages, 'messages']]
        .map(([n, l]) => h('div', {}, h('b', {}, num(n)), h('span', {}, l)))),
    h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, 'Who offers what'), h('span', { class: 'muted small' }, 'Hover a host or a service; click to open it.')),
      h('div', { class: 'map-wrap' }, lanternMap(v.hosts, (addr) => { location.hash = hostHref(addr); },
        (o) => { location.hash = o.startsWith('_') ? `#/services?type=${encodeURIComponent(o)}` : '#/devices'; })),
      h('div', { class: 'legend' }, h('span', {}, h('i', { class: 'bad' }), 'serious finding'), h('span', {}, h('i', { class: 'warn' }), 'warning'),
        h('span', {}, h('i', {}), 'host'), h('span', {}, h('i', { class: 'offer' }), 'service or device type, with how many hosts offer it'))),
    h('section', {}, h('h2', {}, 'Traffic over time'), activity(v.activity, clock)),
    worst.length ? h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, 'Serious findings'), h('a', { href: '#/findings' }, 'All findings')),
      h('ul', { class: 'flist' }, worst.map((f) => h('li', {}, level(f.level), h('div', {}, h('strong', {}, f.title), ' · ', subjectOf(f), h('div', { class: 'muted' }, f.detail)))))) : null);
}

// --- Hosts ----------------------------------------------------------------------------
async function hostsPage() {
  setNav('hosts');
  const v = await view();
  if (!v) return noCapture();
  const ui = state.hostUI;
  const kinds = [...new Set(v.hosts.map((x) => x.kind))];
  const search = h('input', { type: 'search', placeholder: 'Address, name, MAC or service', value: ui.q, 'aria-label': 'Filter hosts' });
  search.addEventListener('input', () => { ui.q = search.value; draw(); });
  const body = h('div', {});
  function draw() {
    const qq = ui.q.toLowerCase();
    const shown = v.hosts.filter((x) => (!ui.kind || x.kind === ui.kind) &&
      (!qq || [x.addr, x.label, ...x.names, ...x.macs, ...x.offers].some((t) => t.toLowerCase().includes(qq))));
    body.replaceChildren(table([{ label: 'Host' }, { label: 'Kind' }, { label: 'MAC' }, { label: 'mDNS', num: true }, { label: 'LLMNR', num: true }, { label: 'SSDP', num: true }, { label: 'Offers' }, { label: 'Worst' }],
      shown.map((x) => h('tr', {}, td(hostCell(x)), td(kindTag(x.kind)), td(x.macs.length ? mono(x.macs[0]) : dash()),
        td(num(x.mdns), 'num'), td(num(x.llmnr), 'num'), td(num(x.ssdp), 'num'), td(chips(x.offers.map(friendly), '', 4)), td(level(x.level))))));
  }
  show(head('Hosts', 'Every address heard speaking mDNS, LLMNR or SSDP, with what it offers. Outside addresses are marked.'),
    h('div', { class: 'toolbar' }, search, tabs([['', 'All'], ...kinds.map((k) => [k, k])], ui.kind, (k) => { ui.kind = k; hostsPage(); })), body);
  draw();
}

function lookupRows(ls) {
  return [h('div', { class: 'lookup head-row' }, h('span', {}, 'Name'), h('span', {}, 'Asked by'), h('span', {}), h('span', {}, 'Answered by'), h('span', { class: 'q' }, 'Queries')),
    ...ls.map((l) => h('div', { class: `lookup ${l.level || ''}` },
      h('span', { class: 'nm' }, l.name, h('span', { class: 'chip' }, l.protocol)),
      h('div', { class: 'chips' }, l.askers.map((a) => h('a', { class: 'chip mono', href: hostHref(a) }, a))),
      h('span', { class: 'arrow' }, '→'),
      l.answers.length ? h('div', { class: 'chips' }, l.answers.map((a) => h('a', { class: `chip ${l.level === 'bad' ? 'bad' : 'gold'}`, href: hostHref(a.by) },
        `${a.label !== a.by ? a.label + ' ' : ''}${a.by} says ${a.addrs.join(', ')}`))) : h('span', { class: 'muted' }, 'nobody answered'),
      h('span', { class: 'q' }, num(l.queries))))];
}

async function hostPage(addr) {
  setNav('hosts');
  const c = current();
  if (!c) return noCapture();
  const d = await api(`/api/captures/${c.id}/hosts/${encodeURIComponent(addr)}`);
  show(
    head(d.label !== d.addr ? d.label : d.addr, `${d.addr} · ${d.kind}${d.local ? '' : ' · outside the network'}`, level(d.level)),
    kv([
      ['MAC', d.macs.length ? d.macs.map((m) => mono(m + ' ')) : dash()],
      ['Names it claims', d.names.length ? chips(d.names, 'gold') : dash()],
      ['System', dash(d.hinfo)],
      ['Sent', `${num(d.mdns)} mDNS, ${num(d.llmnr)} LLMNR, ${num(d.ssdp)} SSDP (${size(d.bytes)})`],
      ['Asked, answered', `${num(d.asks)}, ${num(d.answers)}`],
      ['Searched for', d.searches.length ? chips(d.searches, 'mono') : dash()],
      ['Heard', `${clock(d.first)} to ${clock(d.last)}`],
    ]),
    h('section', {}, h('h2', {}, 'Findings'), findingList(d.findings)),
    d.services.length ? h('section', {}, h('h2', {}, 'Services it advertises'), serviceTable(d.services, false)) : null,
    d.devices.length ? h('section', {}, h('h2', {}, 'UPnP devices'), deviceTable(d.devices, false)) : null,
    d.asked.length ? h('section', {}, h('h2', {}, 'Names it looked up'), lookupRows(d.asked)) : null,
    d.answered.length ? h('section', {}, h('h2', {}, 'Lookups it answered'), lookupRows(d.answered)) : null,
    h('p', { class: 'muted small' }, h('a', { href: '#/hosts' }, '← All hosts')));
}

// --- Services ----------------------------------------------------------------------------
function serviceTable(ss, withHost) {
  const cols = [{ label: 'Instance' }, ...(withHost ? [{ label: 'Host' }] : [{ label: 'Type' }]), { label: 'Port', num: true }, { label: 'Target' }, { label: 'Text' }, { label: 'Announced', num: true }, { label: 'Worst' }];
  return table(cols, ss.map((x) => h('tr', {}, td([x.instance, x.gone ? h('span', { class: 'muted small' }, ' · gone') : null]),
    withHost ? td(hostCell({ addr: x.host, label: x.hostLabel })) : td(mono(x.type)),
    td(x.port || '–', 'num'), td(x.target ? mono(x.target) : dash()), td(x.text.length ? chips(x.text, 'mono', 3) : dash()),
    td(num(x.announcements), 'num'), td(level(x.level)))));
}

async function servicesPage(query) {
  setNav('services');
  const v = await view();
  if (!v) return noCapture();
  const want = new URLSearchParams(query || '').get('type');
  const groups = new Map();
  for (const x of v.services) (groups.get(x.type) || groups.set(x.type, []).get(x.type)).push(x);
  const order = [...groups.keys()].sort((a, b) => friendly(a).localeCompare(friendly(b)));
  show(head('Services', 'DNS-SD services advertised with multicast DNS, by type. Anyone on the link sees these.'),
    order.length ? order.filter((t) => !want || t === want).map((t) => h('div', { class: 'svc-group' },
      h('h3', {}, friendly(t), h('span', { class: 'mono' }, t), h('span', { class: 'muted small' }, plural(groups.get(t).length, 'instance'))),
      serviceTable(groups.get(t), true))) : h('p', { class: 'muted' }, 'No services were advertised.'),
    want ? h('p', { class: 'small' }, h('a', { href: '#/services' }, 'All service types')) : null);
}

// --- Devices ----------------------------------------------------------------------------
function deviceTable(ds, withHost) {
  const cols = [{ label: 'Device' }, ...(withHost ? [{ label: 'Host' }] : []), { label: 'Server' }, { label: 'Description at' }, { label: 'Services' }, { label: 'Seen' }, { label: 'Worst' }];
  return table(cols, ds.map((d) => h('tr', {},
    td([d.type ? friendly(d.type) : h('span', { class: 'muted' }, 'root device'), h('span', { class: 'addr', title: d.uuid }, d.uuid.length > 13 ? d.uuid.slice(0, 13) + '…' : d.uuid)]),
    withHost ? td(hostCell({ addr: d.host, label: d.hostLabel })) : null,
    td(d.server ? h('span', { class: 'small' }, d.server) : dash()),
    td(d.location ? mono(d.location) : dash()),
    td(d.services.length ? chips(d.services, '', 3) : dash()),
    td([h('span', { class: 'nowrap' }, `${num(d.notifies)} notify`), h('div', { class: 'nowrap' }, `${num(d.responses)} answer`), d.gone ? h('div', { class: 'muted small' }, 'said goodbye') : null]),
    td(level(d.level)))));
}

async function devicesPage() {
  setNav('devices');
  const v = await view();
  if (!v) return noCapture();
  show(head('UPnP devices', 'Devices that announced themselves with SSDP or answered a search, by UUID. The SERVER line names the UPnP library they run.'),
    deviceTable(v.devices, true));
}

// --- Names ----------------------------------------------------------------------------
async function namesPage() {
  setNav('names');
  const v = await view();
  if (!v) return noCapture();
  show(head('Name lookups', 'Names hosts asked the whole link for, with LLMNR or mDNS, and who answered. Any host can answer these: one that answers for many names is poisoning them.'),
    v.lookups.length ? lookupRows(v.lookups) : h('p', { class: 'muted' }, 'Nobody looked a name up.'));
}

// --- Findings ---------------------------------------------------------------------------
async function findingsPage(query) {
  setNav('findings');
  const v = await view();
  if (!v) return noCapture();
  await checks();
  const ui = state.findUI;
  const q = new URLSearchParams(query || '');
  if (q.has('level')) ui.level = q.get('level');
  const counts = { bad: 0, warn: 0, info: 0 };
  for (const f of v.findings) counts[f.level]++;
  const list = v.findings.filter((f) => !ui.level || f.level === ui.level);
  const items = list.map((f) => {
    const key = f.code + '|' + f.subject;
    const c = checkFor(f.code);
    const open = ui.open.has(key);
    return h('li', { class: `finding ${f.level}` },
      h('button', { class: 'frow', 'aria-expanded': String(open), onclick: () => { if (open) ui.open.delete(key); else ui.open.add(key); findingsPage(); } },
        level(f.level), h('span', { class: 'ftitle' }, f.title),
        h('span', { class: 'fsub' }, f.label, f.kind === 'host' && f.label !== f.subject ? h('span', { class: 'mono' }, ' ' + f.subject) : null),
        h('span', { class: 'fcount' }, `×${num(f.count)}`), h('span', { class: 'fwhen' }, clock(f.last))),
      open ? h('div', { class: 'fbody' },
        h('p', {}, subjectOf(f), ': ', f.detail),
        f.hosts.length ? h('p', {}, h('span', { class: 'muted' }, 'Hosts: '), f.hosts.map((x) => [hostLink(x), ' '])) : null,
        h('p', { class: 'muted' }, c.why),
        h('p', {}, h('b', {}, 'What to do. '), c.fix),
        h('p', { class: 'muted small' }, `Code ${f.code} · first ${clock(f.first)}, last ${clock(f.last)}`)) : null);
  });
  show(head('Findings', 'Poisoning, spoofing and exposure first, then weak settings, then things worth knowing. Open one for what it means.'),
    h('div', { class: 'toolbar' }, tabs([['', `All ${num(v.findings.length)}`], ['bad', `Serious ${num(counts.bad)}`], ['warn', `Warnings ${num(counts.warn)}`], ['info', `Notes ${num(counts.info)}`]],
      ui.level, (k) => { ui.level = k; findingsPage(); })),
    items.length ? h('ul', { class: 'findings' }, items) : h('p', { class: 'muted' }, 'No findings at this level.'));
}

// --- Policy ---------------------------------------------------------------------------------
async function copyText(btn, text) {
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = 'Copied';
  } catch {
    btn.textContent = 'Copy failed';
  }
  setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
}

async function policyPage() {
  setNav('policy');
  const pv = await api('/api/policy');
  const c = current();
  const v = c ? await view() : null;
  const p = pv.policy;
  const claimed = new Map();
  for (const x of v ? v.hosts : []) for (const n of x.names) {
    const key = n.toLowerCase().replace(/\.local$/, '');
    (claimed.get(key) || claimed.set(key, []).get(key)).push(x.addr);
  }
  const inForce = p ? h('section', {},
    h('h2', {}, `In force: ${p.source}`),
    kv([
      ['Networks', p.networks.length ? chips(p.networks, 'mono') : 'inferred from the capture'],
      ['LLMNR', p.llmnr || 'not said'],
      ['Denied services', p.deny.length ? chips(p.deny, 'mono') : 'none'],
    ]),
    table([{ label: 'Name' }, { label: 'May be claimed by' }, { label: 'Claimed in this capture by' }],
      p.hosts.map((x) => {
        const by = claimed.get(x.name) || [];
        return h('tr', {}, td(h('strong', {}, x.name)), td(chips(x.addrs, 'mono')),
          td(by.length ? h('div', { class: 'chips' }, by.map((a) => h('a', { class: `chip mono ${x.addrs.includes(a) ? '' : 'bad'}`, href: hostHref(a) }, a))) : h('span', { class: 'muted' }, 'not heard')));
      })))
    : h('section', {}, h('h2', {}, 'No policy'), h('p', { class: 'muted' }, 'Without a policy lanternfish takes the network from what it hears and cannot tell a stolen name from a new one. Start it with -policy, or draft one below.'));

  const area = h('textarea', { rows: 9, spellcheck: 'false', 'aria-label': 'Policy to check', placeholder: 'network 192.0.2.0/24\nhost storage 192.0.2.11\nllmnr off\ndeny-service _rfb._tcp' });
  area.value = state.checkText;
  const out = h('p', { class: 'status-line' });
  const showResult = () => {
    const r = state.checkResult;
    if (!r) return;
    out.className = r.ok ? 'status-line ok-text' : 'status-line bad-text';
    out.textContent = r.ok ? `Reads fine: ${plural(r.policy.networks.length, 'network')}, ${plural(r.policy.hosts.length, 'host')}, ${plural(r.policy.deny.length, 'denied service')}.` : r.error;
  };
  const run = async () => {
    state.checkText = area.value;
    state.checkResult = await api('/api/policy/check', { method: 'POST', body: area.value });
    showResult();
  };
  area.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });
  showResult();

  let draft = null;
  if (c) {
    const d = await api(`/api/captures/${c.id}/learn`);
    const copy = h('button', { class: 'btn small', onclick: () => copyText(copy, d.text) }, 'Copy');
    draft = h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, `Drafted from ${c.name}`),
      h('div', {}, copy, ' ', h('button', { class: 'btn small', onclick: () => { area.value = d.text; state.checkText = d.text; area.focus(); } }, 'Edit below'))),
    h('p', { class: 'muted' }, 'Every name one host claimed without trouble. Check each one before you trust it.'),
    h('pre', { class: 'code-block' }, d.text),
    d.skipped.length ? h('details', {}, h('summary', {}, `Left out ${plural(d.skipped.length, 'item')}`),
      h('ul', { class: 'plain' }, d.skipped.map((x) => h('li', {}, mono(x.subject), h('span', { class: 'muted' }, ` · ${x.reason}`))))) : null);
  }
  show(head('Policy', 'The subnets on the link, who owns which names, whether LLMNR may be used and which services must not be advertised.'),
    inForce, draft,
    h('section', {}, h('h2', {}, 'Check a policy'), area, h('div', { class: 'row' }, h('button', { class: 'btn primary', onclick: run }, 'Check'), h('span', { class: 'muted small' }, 'Ctrl+Enter')), out));
}

// --- Captures --------------------------------------------------------------------------------
async function capturesPage() {
  setNav('captures');
  const statusLine = h('p', { class: 'status-line' });
  const input = h('input', { type: 'file', accept: '.pcap,.pcapng,.cap', hidden: true });
  const drop = h('div', { class: 'drop' },
    h('strong', {}, 'Drop a pcap or pcapng here'),
    h('span', { class: 'muted' }, 'or ', h('button', { class: 'linkish', onclick: () => input.click() }, 'choose one'), '. A capture filtered to udp ports 5353, 5355 and 1900 is all lanternfish needs. It is read in memory; nothing leaves this machine.'));
  const upload = async (file) => {
    if (!file) return;
    statusLine.className = 'status-line';
    statusLine.textContent = `Reading ${file.name}…`;
    try {
      const info = await api(`/api/captures?name=${encodeURIComponent(file.name)}`, { method: 'POST', body: file });
      pick(info.id);
      statusLine.textContent = `${info.name}: ${plural(info.frames, 'frame')} (${info.link}).`;
      await refreshCaptures();
      location.hash = '#/map';
    } catch (e) {
      if (e instanceof Unauthorized) throw e;
      statusLine.className = 'status-line bad-text';
      statusLine.textContent = e.message;
    }
  };
  input.addEventListener('change', () => upload(input.files[0]));
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); upload(e.dataTransfer.files[0]); });

  const rows = state.captures.map((c) => {
    const skipped = Object.values(c.skipped || {}).reduce((a, b) => a + b, 0);
    return h('tr', {},
      td([h('a', { href: '#/map', onclick: () => pick(c.id) }, c.name), h('div', { class: 'muted small' }, c.source)]),
      td(c.format ? `${c.format} · ${c.link}` : '–'),
      td(num(c.frames), 'num'),
      td(skipped ? h('span', { title: Object.entries(c.skipped).map(([k, n]) => `${k}: ${n}`).join(', ') }, num(skipped)) : '–', 'num'),
      td(c.live ? h('span', { class: 'ok-text' }, 'live') : c.error ? h('span', { class: 'warn-text', title: c.error }, 'stopped early') : h('span', { class: 'muted' }, 'read')),
      td(h('div', { class: 'actions' }, ['markdown', 'json', 'table'].map((f) => h('a', { class: 'btn small', href: withToken(`/api/captures/${c.id}/report?format=${f}`) }, f === 'table' ? 'text' : f)))));
  });
  show(head('Captures', 'Files this panel has read. Frames that are not mDNS, LLMNR or SSDP are counted and skipped. Reports carry the summary and every finding.'),
    table([{ label: 'Name' }, { label: 'Format' }, { label: 'Frames', num: true }, { label: 'Skipped', num: true }, { label: 'State' }, { label: 'Report' }], rows),
    h('section', {}, h('h2', {}, 'Add a capture'),
      state.meta && state.meta.uploads ? [drop, input, statusLine] : h('p', { class: 'muted' }, 'Uploads are turned off for this panel (-max-upload 0). Start it with the files instead.')));
}

// --- About -----------------------------------------------------------------------------------
async function aboutPage() {
  setNav('about');
  const m = state.meta || {};
  const all = await checks();
  show(head('About', `lanternfish ${m.version || ''} · ${m.mode || ''} mode`),
    h('div', { class: 'prose' },
      h('p', {}, 'lanternfish reads packet captures and maps a local network from its service discovery traffic: the hosts that speak multicast DNS, LLMNR and SSDP, the names they claim, the services and UPnP devices they announce, and who answers the names others look up. It never sends a packet.'),
      h('h2', {}, 'Why it matters'),
      h('p', {}, 'Discovery protocols trust everyone on the link. When DNS does not know a name, Windows asks the whole link with LLMNR and takes the first answer, which is how tools like Responder collect credentials. Multicast DNS lets any host claim any name. UPnP devices describe themselves to anyone who asks, often running old libraries, and some answer searches from the internet, which makes them flood reflectors.'),
      h('h2', {}, 'Policy'),
      h('p', {}, 'A policy names the subnets of the link, the addresses that own important names, whether LLMNR may be used and which services must not be advertised. ', h('code', {}, 'lanternfish learn'), ' drafts one from a capture.'),
      h('h2', {}, 'What it checks'),
      h('table', { class: 'checks' }, h('tbody', {}, all.map((c) => h('tr', {}, h('th', {}, level(c.level)), h('td', {}, h('strong', {}, c.title), h('span', { class: 'code' }, c.code), c.policy ? h('span', { class: 'code' }, 'policy') : null, h('p', {}, c.why)))))),
      h('h2', {}, 'Privacy'),
      h('p', {}, 'A capture of discovery traffic lists every device on a network, its name and often its owner. It stays in this process; the panel listens on loopback unless started with ', h('code', {}, '-listen-any'), ', which needs a token.')));
}

// --- token prompt -----------------------------------------------------------------------------
function askToken() {
  const input = h('input', { type: 'password', placeholder: 'token', 'aria-label': 'API token' });
  const form = h('form', { class: 'token-form', onsubmit: (e) => { e.preventDefault(); state.token = input.value; sessionStorage.setItem('lanternfish.token', state.token); boot(); } },
    input, h('button', { class: 'btn primary', type: 'submit' }, 'Open'));
  show(head('Token needed', 'This panel was started with a token. Paste it to continue.'), form);
  input.focus();
}

// --- picker and navigation ---------------------------------------------------------------------
function pick(id) {
  state.cid = id;
  sessionStorage.setItem('lanternfish.capture', id);
  renderPicker();
}

function renderPicker() {
  const sel = $('#capture-pick');
  sel.replaceChildren(...(state.captures.length
    ? state.captures.map((c) => h('option', { value: c.id, selected: c.id === state.cid }, `${c.name}${c.live ? ' · live' : ''}`))
    : [h('option', { value: '' }, 'no capture')]));
}

$('#capture-pick').addEventListener('change', (e) => { pick(e.target.value); route(); });

function setNav(name) {
  for (const a of document.querySelectorAll('.nav a')) {
    if (a.dataset.page === name) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
}

let busy = false;
let again = false;

async function route(keep) {
  if (busy) { again = true; return; }
  busy = true;
  const [path, query] = (location.hash || '#/map').split('?');
  const [, name, ...rest] = path.split('/');
  const arg = decodeURIComponent(rest.join('/'));
  const y = keep ? window.scrollY : 0;
  try {
    switch (name) {
      case 'hosts': await hostsPage(); break;
      case 'host': await hostPage(arg); break;
      case 'services': await servicesPage(query); break;
      case 'devices': await devicesPage(); break;
      case 'names': await namesPage(); break;
      case 'findings': await findingsPage(keep ? '' : query); break;
      case 'policy': await policyPage(); break;
      case 'captures': await capturesPage(); break;
      case 'about': await aboutPage(); break;
      default: await mapPage();
    }
    updateFacts(current() ? await view() : null);
    if (keep) window.scrollTo(0, y);
  } catch (e) {
    if (e instanceof Unauthorized) askToken();
    else show(head('Something went wrong', e.message));
  } finally {
    busy = false;
    if (again) { again = false; route(true); }
  }
}

window.addEventListener('hashchange', () => { route(); page.focus({ preventScroll: true }); window.scrollTo(0, 0); });

async function refreshCaptures() {
  state.captures = await api('/api/captures');
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderPicker();
}

let lastRefresh = 0;
let pending = null;

function onCaptures(list) {
  const before = current();
  state.captures = list;
  if (!current() && list.length) state.cid = list[0].id;
  renderPicker();
  const now = current();
  if (!now || (before && before.version === now.version && before.id === now.id)) return;
  // Redraw at most every two seconds while a capture grows, and never
  // under someone typing.
  clearTimeout(pending);
  const wait = Math.max(0, 2000 - (Date.now() - lastRefresh));
  pending = setTimeout(() => {
    const name = (location.hash || '').split('/')[1];
    const active = document.activeElement;
    if (name === 'about' || name === 'policy' || (active && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA'))) return;
    lastRefresh = Date.now();
    route(true);
  }, wait);
}

function stream() {
  const conn = $('#conn');
  const es = new EventSource(withToken('/api/stream'));
  es.addEventListener('hello', (e) => { conn.className = 'conn on'; conn.title = 'connected'; onCaptures(JSON.parse(e.data)); });
  es.addEventListener('captures', (e) => onCaptures(JSON.parse(e.data)));
  es.onerror = () => { conn.className = 'conn off'; conn.title = 'reconnecting'; };
}

async function boot() {
  const params = new URLSearchParams(location.search);
  state.token = params.get('token') || sessionStorage.getItem('lanternfish.token') || state.token;
  if (params.get('token')) {
    sessionStorage.setItem('lanternfish.token', state.token);
    history.replaceState(null, '', location.pathname + location.hash);
  }
  try {
    state.meta = await api('/api/meta');
    state.policy = (await api('/api/policy')).policy;
  } catch (e) {
    if (e instanceof Unauthorized) return askToken();
    show(head('Cannot reach lanternfish', e.message));
    return;
  }
  state.captures = state.meta.captures;
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderPicker();
  stream();
  route();
}

boot();
