// Drawings for the lanternfish panel: the lantern map, which ties every
// host to what it offers, the activity strips and the small kind icons.
const NS = 'http://www.w3.org/2000/svg';

function s(tag, attrs, ...kids) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}

// Plain names for service and device types.
export const FRIENDLY = {
  '_ipp._tcp': 'Printing (IPP)', '_ipps._tcp': 'Printing (IPPS)', '_printer._tcp': 'Printing (LPD)', '_pdl-datastream._tcp': 'Printing (raw)',
  '_scanner._tcp': 'Scanning', '_http._tcp': 'Web page', '_https._tcp': 'Web page (TLS)', '_smb._tcp': 'File sharing (SMB)',
  '_afpovertcp._tcp': 'File sharing (AFP)', '_nfs._tcp': 'File sharing (NFS)', '_webdav._tcp': 'WebDAV', '_ssh._tcp': 'SSH',
  '_sftp-ssh._tcp': 'SFTP', '_rfb._tcp': 'Screen sharing (VNC)', '_rdp._tcp': 'Remote desktop', '_telnet._tcp': 'Telnet',
  '_workstation._tcp': 'Workstation', '_raop._tcp': 'Audio streaming', '_rtsp._tcp': 'Video stream (RTSP)', '_daap._tcp': 'Music library',
  '_device-info._tcp': 'Device info',
  InternetGatewayDevice: 'Internet gateway', WANDevice: 'WAN device', WANConnectionDevice: 'WAN connection', MediaServer: 'Media server',
  MediaRenderer: 'Media renderer', DigitalSecurityCamera: 'Camera', Printer: 'Printer', Basic: 'Basic device',
};

export const friendly = (t) => FRIENDLY[t] || (t.startsWith('_') ? t.replace(/^_/, '').replace(/\._(tcp|udp)$/, '') : t);

const ICONS = {
  router: 'M4 14h16v5H4zM8 14l-2-6M16 14l2-6M7.5 16.5h.01M11 16.5h.01',
  printer: 'M7 9V4h10v5M5 9h14v7h-3M8 13h8v7H8zM5 16H8',
  camera: 'M4 7h4l1.5-2h5L16 7h4v11H4zM12 15.5a3 3 0 1 0 0-6 3 3 0 0 0 0 6z',
  storage: 'M5 6c0-1.1 3.1-2 7-2s7 .9 7 2-3.1 2-7 2-7-.9-7-2zM5 6v12c0 1.1 3.1 2 7 2s7-.9 7-2V6M5 12c0 1.1 3.1 2 7 2s7-.9 7-2',
  media: 'M3 5h18v11H3zM9 20h6M12 16v4',
  computer: 'M5 6h14v9H5zM3 18h18',
  device: 'M7 7h10v10H7zM10 4v3M14 4v3M10 17v3M14 17v3',
};

export function kindIcon(kind) {
  return s('svg', { viewBox: '0 0 24 24', 'aria-hidden': 'true' }, s('path', { d: ICONS[kind] || ICONS.device }));
}

const KIND_ORDER = ['router', 'printer', 'storage', 'camera', 'media', 'computer', 'device'];

// lanternMap draws hosts on the left and what they offer on the right,
// joined by a line for every offer. Hovering one end lights its lines.
export function lanternMap(hosts, onHost, onOffer) {
  const W = 900;
  const rowH = 32;
  const top = 34;
  const ordered = [...hosts].sort((a, b) => {
    const k = KIND_ORDER.indexOf(a.kind) - KIND_ORDER.indexOf(b.kind);
    if (k) return k;
    return (b.offers.length - a.offers.length) || a.label.localeCompare(b.label);
  });
  const count = new Map();
  for (const hst of ordered) for (const o of hst.offers) count.set(o, (count.get(o) || 0) + 1);
  const offers = [...count.keys()].sort((a, b) => {
    const da = a.startsWith('_') ? 0 : 1;
    const db = b.startsWith('_') ? 0 : 1;
    return (da - db) || (count.get(b) - count.get(a)) || friendly(a).localeCompare(friendly(b));
  });
  const nServices = offers.filter((o) => o.startsWith('_')).length;
  const rightRows = offers.length + (nServices && nServices < offers.length ? 1 : 0);
  const rows = Math.max(ordered.length, rightRows, 3);
  const H = top + rows * rowH + 10;
  const leftY = (i) => top + (i + 0.5) * ((rows * rowH) / Math.max(1, ordered.length));
  const rightStep = (rows * rowH) / Math.max(1, rightRows);
  const offerY = new Map();
  offers.forEach((o, i) => {
    const slot = i + (i >= nServices && nServices && nServices < offers.length ? 1 : 0);
    offerY.set(o, top + (slot + 0.5) * rightStep);
  });
  const hx = 18;
  const ox = W - 250;
  const svg = s('svg', { class: 'map', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Hosts and what they offer' });
  svg.append(s('text', { class: 'group-t', x: hx - 6, y: 16 }, 'Hosts'));
  svg.append(s('text', { class: 'group-t', x: ox, y: 16 }, nServices ? 'Services' : 'UPnP devices'));
  if (nServices && nServices < offers.length) {
    svg.append(s('text', { class: 'group-t', x: ox, y: top + nServices * rightStep + rightStep * 0.6 }, 'UPnP devices'));
  }
  const links = s('g', {});
  svg.append(links);
  const byHost = new Map();
  const byOffer = new Map();
  ordered.forEach((hst, i) => {
    const y = leftY(i);
    for (const o of hst.offers) {
      const y2 = offerY.get(o);
      const mid = (hx + 200 + ox) / 2;
      const p = s('path', { class: `link ${hst.level === 'bad' ? 'bad' : ''}`, d: `M${hx + 190},${y} C${mid},${y} ${mid},${y2} ${ox - 4},${y2}` });
      links.append(p);
      (byHost.get(hst.addr) || byHost.set(hst.addr, []).get(hst.addr)).push(p);
      (byOffer.get(o) || byOffer.set(o, []).get(o)).push(p);
    }
  });
  const nodes = { host: new Map(), offer: new Map() };
  const light = (paths, ends) => {
    svg.classList.add('focus');
    for (const p of paths || []) p.classList.add('on');
    for (const e of ends) e.classList.add('on');
  };
  const dark = () => {
    svg.classList.remove('focus');
    for (const el of svg.querySelectorAll('.on')) el.classList.remove('on');
  };
  ordered.forEach((hst, i) => {
    const y = leftY(i);
    const name = hst.label === hst.addr ? hst.addr : hst.label;
    const g = s('g', {
      class: `host ${hst.level || ''} ${hst.local ? '' : 'outside'}`, tabindex: '0',
      onmouseenter: () => light(byHost.get(hst.addr), [g, ...hst.offers.map((o) => nodes.offer.get(o))]),
      onmouseleave: dark, onfocus: () => light(byHost.get(hst.addr), [g]), onblur: dark,
      onclick: () => onHost(hst.addr), onkeydown: (e) => { if (e.key === 'Enter') onHost(hst.addr); },
    },
    s('title', {}, `${name} ${hst.addr} · ${hst.kind}${hst.level ? ' · ' + hst.level : ''}`),
    s('circle', { cx: hx, cy: y, r: 6.5 }),
    s('text', { x: hx + 14, y: y - 1 }, name.length > 24 ? name.slice(0, 23) + '…' : name),
    name !== hst.addr ? s('text', { class: 'addr-t', x: hx + 14, y: y + 12 }, hst.addr) : null);
    nodes.host.set(hst.addr, g);
    svg.append(g);
  });
  for (const o of offers) {
    const y = offerY.get(o);
    const device = !o.startsWith('_');
    const users = ordered.filter((hst) => hst.offers.includes(o));
    const g = s('g', {
      class: `offer ${device ? 'device' : ''}`, tabindex: '0',
      onmouseenter: () => light(byOffer.get(o), [g, ...users.map((hst) => nodes.host.get(hst.addr))]),
      onmouseleave: dark, onfocus: () => light(byOffer.get(o), [g]), onblur: dark,
      onclick: () => onOffer(o), onkeydown: (e) => { if (e.key === 'Enter') onOffer(o); },
    },
    s('title', {}, `${friendly(o)} · ${o} · ${users.length} host${users.length === 1 ? '' : 's'}`),
    s('rect', { x: ox, y: y - 11, width: 232, height: 22, rx: 5 }),
    s('text', { x: ox + 9, y: y + 4.5 }, friendly(o)),
    s('text', { class: 'sub-t', x: ox + 224, y: y + 4, 'text-anchor': 'end' }, String(users.length)));
    nodes.offer.set(o, g);
    svg.append(g);
  }
  return svg;
}

// activity draws one strip of bars per protocol over the capture.
export function activity(act, clock) {
  const rows = [['mdns', 'mDNS'], ['llmnr', 'LLMNR'], ['ssdp', 'SSDP']];
  const n = Math.max(1, (act.mdns || []).length);
  const out = [];
  for (const [key, label] of rows) {
    const vals = act[key] || [];
    const max = Math.max(1, ...vals);
    const svg = s('svg', { viewBox: `0 0 ${n} 26`, preserveAspectRatio: 'none', role: 'img', 'aria-label': `${label} messages over time` },
      s('line', { class: 'base', x1: 0, x2: n, y1: 25.5, y2: 25.5, 'vector-effect': 'non-scaling-stroke' }),
      vals.map((v, i) => (v ? s('rect', { class: key, x: i + 0.1, width: 0.8, y: 26 - (24 * v) / max, height: (24 * v) / max },
        s('title', {}, `${label}: ${v} message${v === 1 ? '' : 's'} at ${clock(new Date(new Date(act.start).getTime() + i * act.step * 1000).toISOString())}`)) : null)));
    out.push(Object.assign(document.createElement('span'), { className: 'name', textContent: label }), svg);
  }
  const start = new Date(act.start).getTime();
  const end = start + n * (act.step || 1) * 1000;
  const axis = document.createElement('div');
  axis.className = 'axis-row';
  for (const t of [start, (start + end) / 2, end]) {
    const sp = document.createElement('span');
    sp.textContent = clock(new Date(t).toISOString());
    axis.append(sp);
  }
  out.push(document.createElement('span'), axis);
  const box = document.createElement('div');
  box.className = 'strips';
  box.append(...out);
  return box;
}
