/* Cruz Sublime · Apartados de la tienda para el emprendedor (20 dic 2026).
   Lo usan la página (Mi Tienda) y la app del celular. Pinta cada apartado, sus botones y avisa cuando llega uno nuevo.
   Uso: CSAp.card(r) → HTML;  CSAp.act(boton, {call, raw, done, msg});  CSAp.check(lista, quien) → cuántos nuevos. */
(function () {
  "use strict";
  var ST = { pendiente: "Pendiente de pago", revision: "Pago en revisión", confirmado: "Apartado confirmado", liquidado: "Liquidado",
             entregado: "Entregado", vencido: "Reserva vencida", cancelado: "Cancelado" };
  var PW = { transfer: "💳 Transferencia", cashDep: "💵 Anticipo en efectivo", cashFull: "💵 Todo en efectivo al entregar" };
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
  function money(n) { n = Math.round((+n || 0) * 100) / 100; if (window.CSMoneda && CSMoneda.code !== "MXN") return CSMoneda.fmt(n, { minimumFractionDigits: n % 1 ? 2 : 0, maximumFractionDigits: 2 }); return "$" + n.toLocaleString("es-MX", { minimumFractionDigits: n % 1 ? 2 : 0, maximumFractionDigits: 2 }); }
  function left(iso) { var s = Math.floor((Date.parse(iso) - Date.now()) / 1000); if (!(s > 0)) return ""; var h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60); return h ? h + " h " + m + " min" : m + " min"; }
  function open(r) { return r.status === "pendiente" || r.status === "revision" || r.status === "confirmado" || r.status === "liquidado" || (r.status === "vencido" && r.receipt && !r.noStock); }
  function needs(r) { return r.status === "pendiente" || r.status === "revision" || (r.status === "vencido" && r.receipt); }
  function btn(a, f, txt, cls) { return '<button type="button" class="csap-b ' + (cls || "") + '" data-ra="' + a + '" data-f="' + esc(f) + '">' + txt + "</button>"; }
  function card(r) {
    var ph = String(r.phone || "").replace(/\D/g, ""), saldo = Math.max(0, (+r.total || 0) - (+r.paid || 0));
    var wa = ph ? "https://wa.me/" + (ph.length === 10 ? "52" + ph : ph) + "?text=" + encodeURIComponent("Hola " + r.client + " 👋, te escribo por tu apartado con folio " + r.folio + ".") : "";
    var t = new Date(r.created).toLocaleString("es-MX", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
    var st = r.status, f = r.folio, acts = "";
    if (st === "pendiente") acts += btn("review", f, "🔎 Pago en revisión") + btn("confirm", f, r.payWith === "cashFull" ? "✓ Dejar apartado" : "✓ Confirmar " + (r.pct === 100 ? "pago" : "anticipo"), "ok");
    if (st === "revision") acts += btn("confirm", f, "✓ Confirmar " + (r.pct === 100 ? "pago" : "anticipo"), "ok");
    if (st === "vencido" && r.receipt && !r.noStock) acts += btn("confirm", f, "✓ Confirmar pago tardío", "ok");
    if (st === "confirmado") acts += btn("pay", f, "＋ Registrar abono") + btn("settle", f, "✓ Liquidado", "ok");
    if (st === "confirmado" || st === "liquidado") acts += btn("deliver", f, "📦 Entregado", st === "liquidado" ? "ok" : "");
    if (r.receipt) acts += btn("receipt", f, "🧾 Ver comprobante");
    if (wa) acts += '<a class="csap-b" href="' + wa + '" target="_blank" rel="noopener">💬 Escribirle</a>';
    if (st !== "entregado" && st !== "cancelado") acts += btn("cancel", f, "Cancelar", "del");
    var warn = "";
    if (st === "vencido" && r.receipt && r.noStock) warn = '<p class="csap-w bad">Pagó después del tiempo y la pieza ya la apartó otra persona. No lo confirmes: devuélvele su dinero u ofrécele otra pieza.</p>';
    else if (st === "vencido" && r.receipt) warn = '<p class="csap-w">Mandó su comprobante tarde, pero la pieza sigue libre. Revisa tu banco antes de confirmar.</p>';
    else if (st === "revision") warn = '<p class="csap-w">Revisa en tu banco que llegó ' + money(r.pct === 100 ? r.total : r.deposit) + ' con el folio ' + esc(f) + '. La reserva sigue ' + (left(r.expires) ? "por " + left(r.expires) + " más" : "hoy") + '.</p>';
    return '<div class="csap ' + st + '"><div class="csap-h"><div><b>' + esc(r.client) + '</b><span class="csap-st ' + st + '">' + (ST[st] || st) + '</span>' +
      '<small>' + esc(t) + (st === "pendiente" && left(r.expires) ? " · se libera en " + left(r.expires) : "") + (PW[r.payWith] ? " · " + PW[r.payWith] : "") + "</small></div><span class=\"csap-f\">" + esc(f) + "</span></div>" +
      '<ul class="csap-i">' + (r.items || []).map(function (i) { return "<li>" + i.qty + " × " + esc(i.name) + [i.opt, i.size ? "Talla " + i.size : "", i.color].filter(Boolean).map(function (x) { return " · " + esc(x); }).join("") + " — " + money(i.qty * i.price) + "</li>"; }).join("") + "</ul>" +
      (r.notes ? '<p class="csap-n">📝 ' + esc(r.notes) + "</p>" : "") + warn +
      '<div class="csap-m"><span>Total <b>' + money(r.total) + "</b></span><span>" + (r.pct === 100 ? "Paga completo" : "Anticipo") + " <b>" + money(r.pct === 100 ? r.total : r.deposit) + "</b></span><span>Pagado <b>" + money(r.paid) + "</b></span><span>Saldo <b>" + money(saldo) + "</b></span></div>" +
      '<div class="csap-a">' + acts + "</div></div>";
  }
  var ASK = {
    review: function (r) { return "¿Marcar el folio " + r.folio + " como «pago en revisión»? La reserva se alarga hasta 24 horas mientras revisas tu banco."; },
    confirm: function (r) { return r.payWith === "cashFull" ? "¿Dejar apartado el folio " + r.folio + "? Ya no se libera solo y se crea el pedido en tu app." : "¿Ya revisaste en tu banco que llegó " + money(r.pct === 100 ? r.total : r.deposit) + " del folio " + r.folio + "? Quedará confirmado y se crea el pedido en tu app."; },
    settle: function (r) { return "¿Ya te pagó todo el folio " + r.folio + "? Quedará liquidado."; },
    deliver: function (r) { return "¿Marcar el folio " + r.folio + " como entregado? Se descuentan las piezas de tu tienda."; },
    cancel: function (r) { return "¿Cancelar el folio " + r.folio + "? Las piezas vuelven a quedar disponibles."; }
  };
  var DONE = { review: "Marcado en revisión.", confirm: "✓ Confirmado. El pedido ya está en tu app.", pay: "✓ Abono registrado.", settle: "✓ Liquidado.", deliver: "✓ Entregado. Se descontaron las piezas.", cancel: "Folio cancelado." };
  async function act(b, o) {
    var a = b.getAttribute("data-ra"), f = b.getAttribute("data-f"), r = (o.list() || []).filter(function (x) { return x.folio === f; })[0] || { folio: f };
    if (a === "receipt") { return showReceipt(f, o); }
    var body = { action: a };
    if (a === "pay") {
      var saldo = Math.max(0, (+r.total || 0) - (+r.paid || 0)), v = prompt("¿Cuánto te abonó? (saldo " + money(saldo) + ")", String(saldo));
      if (v == null) return; v = parseFloat(String(v).replace(/[^0-9.]/g, "")); if (!(v > 0)) { o.msg("Escribe una cantidad mayor a cero.", "err"); return; }
      body.amount = v;
    } else if (!confirm(ASK[a](r))) return;
    b.disabled = true;
    try { await o.call("/api/vip/catalog/requests/" + encodeURIComponent(f), { method: "POST", body: JSON.stringify(body) }); o.msg(DONE[a], "ok"); }
    catch (e) { o.msg(e.message || "No se pudo guardar.", "err"); }
    b.disabled = false; if (o.done) o.done();
  }
  async function showReceipt(f, o) {
    try {
      var r = await o.raw("/api/vip/catalog/requests/" + encodeURIComponent(f) + "/receipt");
      if (!r.ok) throw new Error(r.status === 404 ? "Ya no está el comprobante (se borran a los 30 días)." : "No se pudo abrir el comprobante.");
      var blob = await r.blob(), url = URL.createObjectURL(blob), pdf = /pdf/.test(blob.type);
      var d = document.createElement("div"); d.className = "csap-ov"; d.setAttribute("role", "dialog"); d.setAttribute("aria-label", "Comprobante del folio " + f);
      d.innerHTML = '<div class="csap-box"><div class="csap-bh"><b>Comprobante · ' + esc(f) + '</b><button type="button" aria-label="Cerrar">✕</button></div>' +
        (pdf ? '<a class="csap-b ok" href="' + url + '" target="_blank" rel="noopener">Abrir PDF</a>' : '<img alt="Comprobante del folio ' + esc(f) + '" src="' + url + '">') +
        '<p>Revisa en tu banco que el dinero sí llegó antes de confirmar: una captura se puede editar.</p></div>';
      d.addEventListener("click", function (e) { if (e.target === d || e.target.closest("button")) { d.remove(); URL.revokeObjectURL(url); } });
      document.body.appendChild(d);
    } catch (e) { o.msg(e.message, "err"); }
  }
  /* Avisos: cuenta apartados nuevos (o comprobantes nuevos) que la persona no ha visto en este aparato. */
  function check(list, who, quiet) {
    var key = "csap_seen_" + (who || ""), seen = {}, fresh = [];
    try { seen = JSON.parse(localStorage.getItem(key) || "{}") || {}; } catch (e) {}
    var first = !Object.keys(seen).length;
    (list || []).forEach(function (r) { var sig = r.status + (r.receipt ? "+c" : ""); if (needs(r) && seen[r.folio] !== sig) fresh.push(r); seen[r.folio] = sig; });
    try { localStorage.setItem(key, JSON.stringify(seen)); } catch (e) {}
    if (fresh.length && !first && !quiet) ding();
    var n = (list || []).filter(needs).length;
    try { if (navigator.setAppBadge) { n ? navigator.setAppBadge(n) : navigator.clearAppBadge(); } } catch (e) {}
    return first ? [] : fresh;
  }
  function ding() {
    try {
      if (localStorage.getItem("cs_voice") === "0") return;
      var C = window.AudioContext || window.webkitAudioContext; if (!C) return; var c = new C(), t = c.currentTime;
      [880, 1318.5].forEach(function (fq, i) { var o = c.createOscillator(), g = c.createGain(); o.type = "sine"; o.frequency.value = fq; o.connect(g); g.connect(c.destination);
        g.gain.setValueAtTime(0.0001, t + i * .14); g.gain.exponentialRampToValueAtTime(0.18, t + i * .14 + .02); g.gain.exponentialRampToValueAtTime(0.0001, t + i * .14 + .35);
        o.start(t + i * .14); o.stop(t + i * .14 + .4); });
      setTimeout(function () { try { c.close(); } catch (e) {} }, 1200);
    } catch (e) {}
  }
  var css = ".csap{background:#fff;border:1px solid #ede2e8;border-radius:16px;padding:14px;display:grid;gap:10px;color:#302536;text-align:left}" +
    ".csap.pendiente,.csap.revision{border-color:#e9a23b}.csap.vencido,.csap.cancelado{opacity:.85}" +
    ".csap-h{display:flex;justify-content:space-between;gap:10px}.csap-h>div{display:grid;gap:3px}.csap-h small{font-size:12px;color:#786b7a}" +
    ".csap-st{justify-self:start;padding:3px 8px;border-radius:999px;font-size:11.5px;font-weight:800;background:#f1ecfa;color:#4a3a8c}" +
    ".csap-st.pendiente{background:#fbf1e4;color:#7a4710}.csap-st.revision{background:#fde9e8;color:#8a2236}.csap-st.confirmado,.csap-st.liquidado{background:#e6f3ec;color:#1b6a47}" +
    ".csap-st.vencido,.csap-st.cancelado{background:#f3eef1;color:#5e5163}.csap-f{font:800 14px ui-monospace,Menlo,monospace;letter-spacing:.08em;color:#302536}" +
    ".csap-i{margin:0;padding-left:18px;font-size:13.5px;line-height:1.5}.csap-n{margin:0;font-size:13px;color:#5e5163}" +
    ".csap-w{margin:0;padding:10px 12px;border-radius:12px;background:#fbf1e4;color:#5a3a0c;font-size:13px;line-height:1.45}.csap-w.bad{background:#fbe8eb;color:#7a1f30}" +
    ".csap-m{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px;font-size:11.5px;color:#786b7a}.csap-m b{display:block;font-size:14px;color:#302536}" +
    ".csap-a{display:flex;flex-wrap:wrap;gap:8px}.csap-b{min-height:40px;padding:0 12px;border-radius:10px;border:1px solid #e3d3dc;background:#fff;color:#302536;font:700 13px Inter,system-ui,sans-serif;display:inline-flex;align-items:center;text-decoration:none;cursor:pointer}" +
    ".csap-b.ok{background:#23865b;border-color:#23865b;color:#fff}.csap-b.del{color:#a62f44;border-color:#f0c9d0}.csap-b:disabled{opacity:.5}" +
    ".csap-ov{position:fixed;inset:0;z-index:9999;background:#302536b3;display:grid;place-items:center;padding:16px}" +
    ".csap-box{background:#fff;border-radius:18px;padding:14px;max-width:520px;width:100%;max-height:92vh;overflow:auto;display:grid;gap:10px;color:#302536}" +
    ".csap-bh{display:flex;justify-content:space-between;align-items:center}.csap-bh button{width:44px;height:44px;border:0;border-radius:999px;background:#f1ecfa;font-size:16px;color:#302536}" +
    ".csap-box img{width:100%;border-radius:12px;border:1px solid #ede2e8}.csap-box p{margin:0;font-size:12.5px;color:#5e5163}";
  var s = document.createElement("style"); s.textContent = css; (document.head || document.documentElement).appendChild(s);
  window.CSAp = { ST: ST, card: card, act: act, check: check, needs: needs, open: open, money: money };
})();
