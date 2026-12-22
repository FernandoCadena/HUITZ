// HUITZ live command streaming (Server-Sent Events).
//
// Progressive enhancement: the task page works without this script (a <noscript>
// meta-refresh keeps it current). When JS is available, we open an EventSource
// to /tasks/<id>/stream and append command output live to a console, so the
// operator watches long-running tools in real time instead of waiting for the
// command to finish.
(function () {
  "use strict";
  var el = document.getElementById("live-console");
  if (!el || !window.EventSource) return;

  var taskId = el.getAttribute("data-task");
  var active = el.getAttribute("data-active") === "1";
  var body = document.getElementById("live-body");
  var statusEl = document.getElementById("live-status");
  if (!taskId || !body) return;

  function setStatus(text, cls) {
    if (!statusEl) return;
    statusEl.textContent = text;
    statusEl.className = "badge " + (cls || "");
  }

  // Keep the console from growing without bound.
  var MAX_NODES = 2000;
  function trim() {
    while (body.childNodes.length > MAX_NODES) body.removeChild(body.firstChild);
  }

  // Drop the server-rendered "waiting for activity…" placeholder the first time
  // live output arrives, so it does not sit above the stream.
  function dropPlaceholder() {
    var ph = body.querySelector(".muted");
    if (ph && /waiting for activity/i.test(ph.textContent)) ph.remove();
  }

  function line(text, cls) {
    dropPlaceholder();
    var div = document.createElement("div");
    if (cls) div.className = cls;
    div.textContent = text;
    body.appendChild(div);
    trim();
    body.scrollTop = body.scrollHeight;
  }

  // Append output chunks to a per-command <pre>, so partial lines coalesce.
  var current = null; // {argv, pre}
  function ensurePre() {
    if (current && current.pre) return current.pre;
    dropPlaceholder();
    var pre = document.createElement("pre");
    pre.className = "live-out";
    body.appendChild(pre);
    trim();
    current = current || {};
    current.pre = pre;
    return pre;
  }

  var es = new EventSource("/tasks/" + encodeURIComponent(taskId) + "/stream");

  es.addEventListener("command_start", function (ev) {
    var d = JSON.parse(ev.data);
    current = { argv: d.argv, pre: null };
    line("$ " + (d.argv || ""), "live-cmd");
  });

  es.addEventListener("output", function (ev) {
    var d = JSON.parse(ev.data);
    var pre = ensurePre();
    pre.appendChild(document.createTextNode(d.data || ""));
    if (d.stream === "stderr") pre.classList.add("has-err");
    body.scrollTop = body.scrollHeight;
  });

  es.addEventListener("command_end", function (ev) {
    var d = JSON.parse(ev.data);
    var code = typeof d.exit_code === "number" ? d.exit_code : "?";
    line("↳ exit " + code + (d.message ? " · " + d.message : ""), code === 0 ? "live-ok" : "live-bad");
    current = null;
  });

  es.addEventListener("audit", function (ev) {
    var d = JSON.parse(ev.data);
    // Surface meaningful milestones; skip noisy per-turn chatter.
    if (/^(finding|approval|task|oob|gate)\./.test(d.kind || "")) {
      line("• " + d.kind + (d.message ? ": " + d.message : ""), "live-audit");
    }
    if (d.kind === "task.complete" || d.kind === "task.failed") {
      setStatus("finished", "done");
      // Reload once so the recorded panels (findings, evidence) refresh.
      setTimeout(function () { location.reload(); }, 1200);
      es.close();
    }
  });

  es.onopen = function () { setStatus(active ? "live" : "connected", active ? "running" : ""); };
  es.onerror = function () {
    // EventSource auto-reconnects; just reflect the state.
    setStatus("reconnecting…", "");
  };
})();
