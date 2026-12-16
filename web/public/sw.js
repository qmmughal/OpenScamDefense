const CACHE_NAME = "osd-shell-v1";
const STATIC_ASSETS = ["/", "/index.html", "/manifest.webmanifest"];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(STATIC_ASSETS))
  );
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  // Privacy invariant: never cache /api/* or /taxii2/* analysis responses
  if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/taxii2/")) {
    return;
  }
  event.respondWith(
    caches.match(event.request).then((cached) => cached || fetch(event.request))
  );
});
