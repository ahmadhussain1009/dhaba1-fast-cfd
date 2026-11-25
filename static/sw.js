const CACHE_NAME = "dhaba-os-offline-v2";
const ASSETS = ["/"];

self.addEventListener("install", event => {
    event.waitUntil(
        caches.open(CACHE_NAME).then(cache => cache.addAll(ASSETS)).catch(() => {})
    );
    self.skipWaiting();
});

self.addEventListener("activate", event => {
    event.waitUntil(self.clients.claim());
});

self.addEventListener("fetch", event => {
    if (event.request.method !== "GET") return;
    const url = new URL(event.request.url);
    if (url.pathname === "/api/version") return;

    event.respondWith(
        fetch(event.request)
            .then(res => {
                if (res && res.status === 200 && (url.pathname === "/" || url.pathname === "/api/bootstrap")) {
                    const copy = res.clone();
                    caches.open(CACHE_NAME).then(cache => cache.put(event.request, copy));
                }
                return res;
            })
            .catch(() => caches.match(event.request))
    );
});
