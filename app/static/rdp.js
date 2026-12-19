/* Neacon 0.9.6 – Bildschirm über RDP (Guacamole-Client im Browser). */
(function () {
  "use strict";
  var body = document.body;
  var org = body.dataset.org, sid = body.dataset.session;
  var base = "/o/" + org + "/remote/rdp/" + sid;
  var csrf = (document.querySelector('meta[name="csrf"]') || {}).content || "";
  var token = (location.hash.match(/[#&]t=([^&]+)/) || [])[1] || "";
  var statusEl = document.getElementById("rdp-status");
  var msgEl = document.getElementById("rdp-msg");
  var displayEl = document.getElementById("rdp-display");
  var client = null, keyboard = null, ended = false;

  // Schlüssel aus der Adresszeile entfernen (bleibt nur im Speicher dieser Seite)
  if (token && history.replaceState) { history.replaceState(null, "", location.pathname); }

  function status(text, cls) { statusEl.textContent = text; statusEl.className = "rdp-status" + (cls ? " " + cls : ""); }
  function message(html) { msgEl.innerHTML = html; msgEl.style.display = ""; displayEl.style.display = "none"; }
  function esc(s) { var d = document.createElement("div"); d.textContent = String(s == null ? "" : s); return d.innerHTML; }

  function post(path) {
    return fetch(base + path, { method: "POST", headers: { "X-CSRF-Token": csrf }, credentials: "same-origin" })
      .then(function (r) { if (!r.ok) { throw new Error("HTTP " + r.status); } return r.json(); });
  }

  function size() {
    var stage = document.getElementById("rdp-stage");
    return { w: Math.max(320, Math.floor(stage.clientWidth)), h: Math.max(200, Math.floor(stage.clientHeight)) };
  }

  function connect() {
    if (!token) { message("<p>Der Sitzungsschlüssel fehlt – bitte die Sitzung in Neacon neu starten.</p>"); status("Fehler", "err"); return; }
    status("Verbinde …");
    var proto = location.protocol === "https:" ? "wss://" : "ws://";
    var tunnel = new Guacamole.WebSocketTunnel(proto + location.host + base + "/tunnel");
    client = new Guacamole.Client(tunnel);
    window.__neaconRdp = client;
    var display = client.getDisplay();
    displayEl.innerHTML = "";
    displayEl.appendChild(display.getElement());

    client.onstatechange = function (state) {
      if (state === 3) {               // CONNECTED
        msgEl.style.display = "none"; displayEl.style.display = "block";
        status("Verbunden", "ok");
        displayEl.focus();
      } else if (state === 5 && !ended) {   // DISCONNECTED
        status("Getrennt", "err");
        message("<p>Die Verbindung wurde getrennt.</p><p><button class=\"btn primary\" type=\"button\" id=\"rdp-retry\">Neu verbinden</button></p>");
        document.getElementById("rdp-retry").onclick = function () { connect(); };
      }
    };
    client.onerror = function (st) {
      var text = (st && st.message) ? st.message : "Unbekannter Fehler";
      status("Fehler", "err");
      message("<p><b>Bildschirm nicht verfügbar:</b> " + esc(text) + "</p>" +
        "<p class=\"muted\">Prüfen: Ist am Gerät jemand mit GNOME oder KDE Plasma angemeldet (bei KDE: Paket krdp installiert)? Läuft die Fernwartung (MeshCentral) auf dem Gerät?</p>" +
        "<p><button class=\"btn primary\" type=\"button\" id=\"rdp-retry\">Neu verbinden</button></p>");
      var b = document.getElementById("rdp-retry"); if (b) { b.onclick = function () { connect(); }; }
    };
    client.onclipboard = function (stream, mimetype) {
      if (!/^text\//.test(mimetype)) { return; }
      var reader = new Guacamole.StringReader(stream), data = "";
      reader.ontext = function (t) { data += t; };
      reader.onend = function () { if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(data).catch(function () {}); } };
    };

    var mouse = new Guacamole.Mouse(display.getElement());
    mouse.onEach(["mousedown", "mouseup", "mousemove"], function (e) { client.sendMouseState(e.state, true); });
    var touch = new Guacamole.Mouse.Touchscreen(display.getElement());
    touch.onEach(["mousedown", "mouseup", "mousemove"], function (e) { client.sendMouseState(e.state, true); });

    if (keyboard) { keyboard.onkeydown = keyboard.onkeyup = null; }
    keyboard = new Guacamole.Keyboard(displayEl);
    keyboard.onkeydown = function (k) { client.sendKeyEvent(1, k); return false; };
    keyboard.onkeyup = function (k) { client.sendKeyEvent(0, k); };

    var s = size();
    client.connect("token=" + encodeURIComponent(token) + "&width=" + s.w + "&height=" + s.h + "&dpi=" + Math.round(96 * (window.devicePixelRatio || 1)));
  }

  var resizeTimer = null;
  window.addEventListener("resize", function () {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(function () { if (client) { var s = size(); client.sendSize(s.w, s.h); } }, 300);
  });

  // Text aus der Zwischenablage des Technikers an das Gerät geben (Strg+V im Bild nutzt dann diesen Text)
  window.addEventListener("focus", function () {
    if (!client || !navigator.clipboard || !navigator.clipboard.readText) { return; }
    navigator.clipboard.readText().then(function (t) {
      if (!t) { return; }
      var stream = client.createClipboardStream("text/plain"), w = new Guacamole.StringWriter(stream);
      w.sendText(t); w.sendEnd();
    }).catch(function () {});
  });

  document.getElementById("rdp-full").onclick = function () {
    var el = document.documentElement;
    if (document.fullscreenElement) { document.exitFullscreen(); } else if (el.requestFullscreen) { el.requestFullscreen(); }
  };
  document.getElementById("rdp-end").onclick = function () {
    ended = true;
    if (client) { try { client.disconnect(); } catch (e) {} }
    status("Wird beendet …");
    post("/end").then(function () {
      status("Beendet");
      message("<p>Sitzung beendet. Neacon hat die Bildschirmfreigabe auf dem Gerät wieder ausgeschaltet.</p><p class=\"muted\">Dieses Fenster kann geschlossen werden.</p>");
    }).catch(function () { status("Fehler", "err"); });
  };
  window.addEventListener("beforeunload", function () { if (client) { try { client.disconnect(); } catch (e) {} } });

  if (body.dataset.active !== "1") {
    status("Beendet");
    message("<p>Diese Sitzung ist beendet oder abgelaufen. Bitte in Neacon eine neue starten.</p>");
    return;
  }
  post("/prepare").then(function (r) {
    if (!r.ok) {
      status("Fehler", "err");
      message("<p><b>Bildschirm konnte nicht vorbereitet werden:</b> " + esc(r.error) + "</p>" +
        "<p class=\"muted\">Terminal und Dateien funktionieren weiterhin über „Fernwartung“.</p>");
      return;
    }
    if (r.mode === "login") { status("Anmeldebildschirm"); }
    if (r.prompt) { status("Warte auf Bestätigung am Gerät"); }
    connect();
  }).catch(function (e) { status("Fehler", "err"); message("<p>Vorbereitung fehlgeschlagen: " + esc(e.message) + "</p>"); });
})();
