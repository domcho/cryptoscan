// A button that opens something slow (the folder window) says so while it
// waits, and cannot be pressed a second time.
(function () {
  "use strict";
  Array.prototype.forEach.call(document.querySelectorAll("form[data-wait]"), function (form) {
    var button = form.querySelector("button");
    var label = button.textContent;
    form.addEventListener("submit", function () {
      // After the form has been sent: a disabled button would not send it.
      window.setTimeout(function () {
        button.textContent = form.getAttribute("data-wait");
        button.disabled = true;
      }, 0);
    });
    // Coming back to the page with the Back button shows it as it was left.
    window.addEventListener("pageshow", function (event) {
      if (event.persisted) { button.textContent = label; button.disabled = false; }
    });
  });
})();

// Tells Demaratus that a page is still open: started without a terminal, it
// stops by itself an hour after the last page is closed. If it no longer
// answers, the page says so. A refusal (403) is a Demaratus that runs but does
// not know this tab, one started since: its own page says what to do.
(function () {
  "use strict";
  var gone = document.getElementById("gone");
  if (!gone) { return; }
  var missed = 0;
  // The pages are under a path of their own (/s/<random>), and so is this call.
  var base = (window.location.pathname.match(/^\/s\/[^\/]+/) || [""])[0];
  function ping() {
    fetch(base + "/alive", { credentials: "same-origin", cache: "no-store" })
      .then(function (response) {
        if (response.status === 403) { window.location.replace("/"); return; }
        missed = response.ok ? 0 : missed + 1;
      })
      .catch(function () { missed += 1; })
      .then(function () {
        gone.hidden = missed < 2;
        window.setTimeout(ping, 20000);
      });
  }
  ping();
})();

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

// The theme switch: Light, Dark or System (follow the computer). The choice is a
// cookie for the whole of this address, so it lasts from one start to the next;
// the server reads it and draws each page in that theme from the start.
(function () {
  "use strict";
  var box = document.getElementById("theme");
  if (!box) { return; }
  var buttons = box.querySelectorAll("button");
  Array.prototype.forEach.call(buttons, function (button) {
    button.addEventListener("click", function () {
      var theme = button.value;
      document.cookie = "demaratus_theme=" + theme + "; Path=/; Max-Age=31536000; SameSite=Strict";
      document.documentElement.setAttribute("data-theme", theme);
      Array.prototype.forEach.call(buttons, function (other) {
        other.setAttribute("aria-pressed", String(other === button));
      });
    });
  });
  box.hidden = false;
})();
