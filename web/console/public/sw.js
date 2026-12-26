/* Kestiro console service worker (UI-016: phone approvals and stop agents).
 *
 * Registered only from the Approvals and Stop agents views (src/pwa/register.ts). It works only
 * for those two views: their page loads fall back to the cached app when the network is down,
 * and the app files they load are cached. It never caches or answers /api requests, so an
 * approval or a stop always reaches Kestiro or fails visibly.
 */
const VERSION = "kestiro-console-v1";
const SHELL = "index.html";
const VIEWS = ["approvals", "stop"];

function relPath(url) {
  const scope = new URL(self.registration.scope);
  const u = new URL(url);
  if (u.origin !== scope.origin || !u.pathname.startsWith(scope.pathname)) return null;
  return u.pathname.slice(scope.pathname.length).replace(/\/+$/, "");
}

function isPwaView(url) {
  const p = relPath(url);
  return p !== null && VIEWS.some((v) => p === v || p.startsWith(v + "/"));
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(VERSION)
      .then((cache) => cache.add(new Request(new URL(SHELL, self.registration.scope), { cache: "reload" })))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== VERSION).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const p = relPath(req.url);
  if (p === null || p.startsWith("api/")) return; // never touch the API

  if (req.mode === "navigate") {
    if (!isPwaView(req.url)) return;
    event.respondWith(
      fetch(req).catch(() => caches.open(VERSION).then((c) => c.match(new URL(SHELL, self.registration.scope)))),
    );
    return;
  }

  // App files (hashed, immutable) requested by the two views: cache first.
  if (p.startsWith("assets/") && req.referrer && isPwaView(req.referrer)) {
    event.respondWith(
      caches.open(VERSION).then((cache) =>
        cache.match(req).then(
          (hit) =>
            hit ||
            fetch(req).then((res) => {
              if (res.ok) cache.put(req, res.clone());
              return res;
            }),
        ),
      ),
    );
  }
});
