// Live dashboard: the page is server-rendered and also carries a <meta refresh>
// fallback for no-JS clients. When JS + EventSource are available, we open an SSE
// channel that fires "changed" on real engagement activity and reload promptly —
// so the stats, health strip and CVE-intel panel stay current without a blind
// timer. Reloads are debounced and paused while the tab is hidden.
(function () {
  "use strict";
  if (!window.EventSource) return;

  var pending = false;
  function reloadSoon() {
    if (pending) return;
    pending = true;
    // small delay so a burst of events collapses into one reload
    setTimeout(function () {
      if (document.hidden) { pending = false; return; }
      window.location.reload();
    }, 800);
  }

  var es;
  function connect() {
    try {
      es = new EventSource("/dashboard/stream");
    } catch (e) {
      return;
    }
    es.addEventListener("changed", function () {
      if (!document.hidden) reloadSoon();
    });
    es.onerror = function () {
      // EventSource auto-reconnects; nothing to do.
    };
  }
  connect();
})();
