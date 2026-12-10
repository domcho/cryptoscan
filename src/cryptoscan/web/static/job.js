// Keeps the page of a running scan up to date without reloading it.
// It only reads /jobs/<id>.json and writes text into the page (never HTML).
(function () {
  "use strict";
  var box = document.getElementById("job");
  if (!box) { return; }
  var url = box.getAttribute("data-url");
  var tones = { high: "bad", medium: "warn", low: "low", info: "muted" };

  function el(id) { return document.getElementById(id); }

  function badge(text, tone) {
    var span = document.createElement("span");
    span.className = "badge " + (tones[tone] || "muted");
    span.textContent = text;
    return span;
  }

  function show(view) {
    el("p-phase").textContent = view.phase;
    el("p-detail").textContent = view.detail;
    el("p-current").textContent = view.current;
    var bar = el("p-bar");
    var busy = el("p-busy");
    bar.hidden = !view.total;
    busy.hidden = !!view.total;
    if (view.total) { bar.max = view.total; bar.value = view.done; }

    var tally = el("p-tally");
    tally.textContent = "";
    ["high", "medium", "low", "info"].forEach(function (level) {
      if (view.tally[level]) {
        tally.appendChild(badge(view.tally[level] + " " + level, level));
        tally.appendChild(document.createTextNode(" "));
      }
    });
    if (!tally.childNodes.length) { tally.textContent = "none yet"; }

    var recent = el("p-recent");
    recent.textContent = "";
    view.recent.forEach(function (item) {
      var row = document.createElement("li");
      row.appendChild(badge(item.severity.charAt(0).toUpperCase() + item.severity.slice(1), item.severity));
      var text = document.createElement("b");
      text.textContent = item.text;
      row.appendChild(text);
      var where = document.createElement("span");
      where.className = "muted";
      where.textContent = item.where;
      row.appendChild(where);
      recent.appendChild(row);
    });
    el("p-recent-title").hidden = !view.recent.length;
  }

  function tick() {
    fetch(url, { credentials: "same-origin", cache: "no-store" })
      .then(function (response) { return response.json(); })
      .then(function (view) {
        if (view.state !== "running") { window.location.reload(); return; }
        show(view);
        window.setTimeout(tick, 300);
      })
      .catch(function () { window.setTimeout(tick, 2000); });
  }
  tick();
})();
