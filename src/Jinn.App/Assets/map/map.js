'use strict';
const DOWN = '#338ced', BAD = '#eb6263', LAND = '#1e2738', EDGE = '#0f1520';
// One blue, darker to lighter, for how much traffic a country has had.
const RAMP = ['#1f3d63', '#235389', '#286db4', '#338ced', '#7cb6f5'];
const map = L.map('map', { zoomControl: false, minZoom: 1, maxZoom: 6, zoomSnap: .25, worldCopyJump: false, maxBounds: [[-75, -210], [88, 210]], maxBoundsViscosity: .8 });
L.control.zoom({ position: 'topright' }).addTo(map);
map.attributionControl.setPrefix(false).addAttribution('Leaflet · Natural Earth · IP Geolocation by DB-IP');
const fit = () => map.fitBounds([[-52, -140], [74, 160]], { animate: false });
fit();

const post = m => window.chrome?.webview?.postMessage(m);
const arcs = L.layerGroup().addTo(map), dots = L.layerGroup().addTo(map);
let places = {}, land, state = { home: '', selected: '', countries: [] }, byCode = {};

const bytes = n => { const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; while (n >= 1000 && i < 4) { n /= 1000; i++; } return (i && n < 10 ? n.toFixed(1) : Math.round(n)) + ' ' + u[i]; };
function tip(cc) {
  const box = document.createElement('div'), c = byCode[cc];
  const add = (tag, text) => { const e = document.createElement(tag); e.textContent = text; box.append(e); };
  add('b', places[cc]?.name ?? cc);
  if (!c) { add('span', cc === state.home ? 'This PC' : 'No connections'); return box; }
  add('span', `${c.hosts} server${c.hosts === 1 ? '' : 's'}`);
  add('span', `↓ ${bytes(c.in)}   ↑ ${bytes(c.out)}`);
  if (c.denied) add('span', `${c.denied} denied`);
  return box;
}
function shade(cc) {
  const c = byCode[cc], sel = cc === state.selected;
  let fill = LAND;
  if (c) {
    const max = Math.max(...state.countries.map(x => x.in + x.out), 1);
    fill = RAMP[Math.min(4, Math.floor(5 * Math.sqrt((c.in + c.out) / max) * .999))];
    if (c.in + c.out === 0 && c.denied) fill = '#5a2b33';
  }
  return { fillColor: fill, fillOpacity: 1, color: sel ? '#fff' : EDGE, weight: sel ? 1.6 : .7 };
}
function curve(a, b) {
  const pts = [], dx = b[1] - a[1], dy = b[0] - a[0], lift = Math.min(28, Math.hypot(dx, dy) * .22);
  const mid = [Math.min(80, (a[0] + b[0]) / 2 + lift), (a[1] + b[1]) / 2];
  for (let i = 0; i <= 40; i++) { const t = i / 40, u = 1 - t; pts.push([u * u * a[0] + 2 * u * t * mid[0] + t * t * b[0], u * u * a[1] + 2 * u * t * mid[1] + t * t * b[1]]); }
  return pts;
}
let drawn = '';
function draw() {
  if (!land) return;
  byCode = Object.fromEntries(state.countries.map(c => [c.cc, c]));
  land.setStyle(f => shade(f.properties.cc));
  // Rebuild lines only when they would look different, so the moving dashes do not jump every second.
  const key = JSON.stringify([state.home, state.selected, state.countries.map(c => [c.cc, c.live, !!c.denied, c.in + c.out > 0])]);
  if (key === drawn) return;
  drawn = key; arcs.clearLayers(); dots.clearLayers();
  const h = places[state.home], home = h && [h.lat, h.lon];
  for (const c of state.countries) {
    const p = places[c.cc]; if (!p) continue;
    const at = [p.lat, p.lon], onlyDenied = c.in + c.out === 0, col = onlyDenied ? BAD : DOWN;
    const dim = state.selected && state.selected !== c.cc;
    if (home && c.cc !== state.home) {
      L.polyline(curve(home, at), { color: col, weight: 1.2, opacity: dim ? .08 : .28, className: 'arc', interactive: false }).addTo(arcs);
      if (c.live && !dim) L.polyline(curve(home, at), { color: '#a9d2ff', weight: 2, opacity: .95, className: 'arc live', interactive: false }).addTo(arcs);
    }
    L.circleMarker(at, { radius: 4.5, color: '#0b0e14', weight: 2, fillColor: onlyDenied ? BAD : '#a9d2ff', fillOpacity: dim ? .3 : 1 })
      .bindTooltip(() => tip(c.cc), { sticky: true }).on('click', () => pick(c.cc)).addTo(dots);
  }
  if (home) {
    L.circleMarker(home, { radius: 11, stroke: false, fillColor: '#fff', fillOpacity: .15, interactive: false }).addTo(dots);
    L.circleMarker(home, { radius: 5, color: '#0b0e14', weight: 2, fillColor: '#fff', fillOpacity: 1 }).bindTooltip('This PC (country from Windows region settings)').addTo(dots);
  }
}
const pick = cc => post({ country: cc === state.selected ? '' : cc });
window.chrome?.webview?.addEventListener('message', e => { state = e.data; draw(); });
fetch('world.json').then(r => r.json()).then(j => {
  for (const f of j.features) places[f.properties.cc] = f.properties;
  land = L.geoJSON(j, { style: f => shade(f.properties.cc), onEachFeature: (f, l) => l.bindTooltip(() => tip(f.properties.cc), { sticky: true }).on('click', () => byCode[f.properties.cc] && pick(f.properties.cc)) }).addTo(map);
  land.bringToBack(); draw(); post({ ready: true });
});
map.on('click', e => { if (e.originalEvent.target.id === 'map' && state.selected) post({ country: '' }); });
let wait; new ResizeObserver(() => { clearTimeout(wait); wait = setTimeout(() => { map.invalidateSize(); fit(); }, 80); }).observe(document.getElementById('map'));
