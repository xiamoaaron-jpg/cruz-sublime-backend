/* Cruz Sublime · App de pedidos. Guarda la app para abrirla aunque no haya internet.
   Atiende los archivos de esta carpeta y las letras de /static; la API y el resto del sitio van directo a la red. */
const CACHE = "cs-app-v16";
const SHELL = ["./", "./index.html", "./manifest.webmanifest", "../icon-192.png", "../icon-512.png", "../apple-touch-icon.png"];
// Letras y el panel de apartados viven en /static: se guardan para que la app se vea bien sin internet.
const STATIC = ["../static/letras.css", "../static/apartados.js", "../static/moneda.js", "../static/inter-latin-400-normal.woff2", "../static/inter-latin-500-normal.woff2",
  "../static/inter-latin-600-normal.woff2", "../static/inter-latin-700-normal.woff2", "../static/inter-latin-800-normal.woff2",
  "../static/bricolage-grotesque-latin-600-normal.woff2", "../static/bricolage-grotesque-latin-800-normal.woff2"];
self.addEventListener("install", e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL).then(() => Promise.all(STATIC.map(u => c.add(u).catch(() => null))))).then(() => self.skipWaiting()));
});
self.addEventListener("activate", e => {
  e.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k.indexOf("cs-app-") === 0 && k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener("fetch", e => {
  const req = e.request, url = new URL(req.url);
  if (req.method === "GET" && url.origin === location.origin && /^\/static\/(letras\.css|apartados\.js|moneda\.js|[a-z-]+-latin-\d+-normal\.woff2)$/.test(url.pathname)) {
    // Lo guardado al instante; en segundo plano se trae la versión nueva para la próxima vez.
    e.respondWith(caches.open(CACHE).then(c => c.match(req).then(hit => {
      const net = fetch(req).then(r => { if (r.ok) c.put(req, r.clone()); return r; }).catch(() => hit);
      return hit || net;
    })));
    return;
  }
  if (req.method !== "GET" || url.origin !== location.origin || !url.pathname.startsWith(new URL("./", self.registration.scope).pathname)) return;
  if (req.mode === "navigate") {
    // Primero la versión nueva; si no hay internet, la guardada.
    e.respondWith(fetch(req).then(r => { const copy = r.clone(); caches.open(CACHE).then(c => c.put("./index.html", copy)); return r; })
      .catch(() => caches.match("./index.html")));
    return;
  }
  e.respondWith(caches.match(req).then(hit => hit || fetch(req).then(r => {
    if (r.ok) { const copy = r.clone(); caches.open(CACHE).then(c => c.put(req, copy)); }
    return r;
  })));
});
