/* Cruz Sublime · Moneda de las herramientas (20 dic 2026).
   Cada persona elige su moneda una vez y se queda guardada en su aparato. Las calculadoras hacen la misma cuenta;
   solo cambia el símbolo, el nombre de la moneda y cómo se escriben las cantidades.
   Si nadie ha elegido, se adivina por la zona horaria del aparato; ante la duda, pesos mexicanos.
   Uso:  CSMoneda.fmt(123.5)  →  "$123.50"  ·  CSMoneda.code → "ARS"  ·  CSMoneda.loc → "es-AR"
         <span class="cs-mon">MXN</span> se cambia solo por el código elegido.
         CSMoneda.selector() → HTML de un selector listo para poner donde haga falta. */
(function () {
  "use strict";
  if (window.CSMoneda) return;
  var L = [
    ["MXN", "es-MX", "🇲🇽", "Peso mexicano"], ["ARS", "es-AR", "🇦🇷", "Peso argentino"], ["COP", "es-CO", "🇨🇴", "Peso colombiano"],
    ["CLP", "es-CL", "🇨🇱", "Peso chileno"], ["PEN", "es-PE", "🇵🇪", "Sol peruano"], ["USD", "es-US", "🇺🇸", "Dólar estadounidense"],
    ["EUR", "es-ES", "🇪🇸", "Euro"], ["GTQ", "es-GT", "🇬🇹", "Quetzal"], ["HNL", "es-HN", "🇭🇳", "Lempira"], ["NIO", "es-NI", "🇳🇮", "Córdoba"],
    ["CRC", "es-CR", "🇨🇷", "Colón costarricense"], ["DOP", "es-DO", "🇩🇴", "Peso dominicano"], ["BOB", "es-BO", "🇧🇴", "Boliviano"],
    ["PYG", "es-PY", "🇵🇾", "Guaraní"], ["UYU", "es-UY", "🇺🇾", "Peso uruguayo"], ["VES", "es-VE", "🇻🇪", "Bolívar"], ["BRL", "pt-BR", "🇧🇷", "Real brasileño"],
    ["CAD", "en-CA", "🇨🇦", "Dólar canadiense"]
  ];
  var BY = {}; L.forEach(function (x) { BY[x[0]] = x; });
  // Ecuador, El Salvador, Panamá y Puerto Rico usan dólar.
  var TZ = { "America/Argentina": "ARS", "America/Buenos_Aires": "ARS", "America/Cordoba": "ARS", "America/Bogota": "COP", "America/Santiago": "CLP",
    "America/Lima": "PEN", "America/Guatemala": "GTQ", "America/Tegucigalpa": "HNL", "America/Managua": "NIO", "America/Costa_Rica": "CRC",
    "America/Santo_Domingo": "DOP", "America/La_Paz": "BOB", "America/Asuncion": "PYG", "America/Montevideo": "UYU", "America/Caracas": "VES",
    "America/Guayaquil": "USD", "America/El_Salvador": "USD", "America/Panama": "USD", "America/Puerto_Rico": "USD", "America/Sao_Paulo": "BRL",
    "Europe/Madrid": "EUR", "America/Mexico_City": "MXN", "America/Monterrey": "MXN", "America/Cancun": "MXN", "America/Tijuana": "MXN",
    "America/Merida": "MXN", "America/Chihuahua": "MXN", "America/Hermosillo": "MXN", "America/Mazatlan": "MXN", "America/Matamoros": "MXN" };
  // Solo se cambia de pesos mexicanos si la zona horaria del aparato es claramente de otro país.
  // (El idioma no se usa: muchos celulares en México están en inglés o en español de EE. UU.)
  function guess() {
    try {
      var tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
      for (var k in TZ) if (tz === k || tz.indexOf(k + "/") === 0) return TZ[k];
    } catch (e) {}
    return "MXN";
  }
  var saved = null;
  try { saved = localStorage.getItem("cs_moneda"); } catch (e) {}
  var code = BY[saved] ? saved : guess();
  var M = {
    list: L,
    get code() { return code; },
    get loc() { return BY[code][1]; },
    get name() { return BY[code][3]; },
    get flag() { return BY[code][2]; },
    get chosen() { return !!BY[saved]; },
    get sym() {
      try { var p = new Intl.NumberFormat(BY[code][1], { style: "currency", currency: code }).formatToParts(1); for (var i = 0; i < p.length; i++) if (p[i].type === "currency") return p[i].value; } catch (e) {}
      return "$";
    },
    fmt: function (v, o) {
      var n = isFinite(+v) ? +v : 0;
      try { return new Intl.NumberFormat(BY[code][1], Object.assign({ style: "currency", currency: code }, o || {})).format(n); }
      catch (e) { return "$" + n.toFixed(2); }
    },
    set: function (c) {
      if (!BY[c]) return;
      code = c; saved = c;
      try { localStorage.setItem("cs_moneda", c); } catch (e) {}
      M.paint();
      try { window.dispatchEvent(new CustomEvent("cs:moneda", { detail: { code: c } })); } catch (e) {}
    },
    paint: function (root) {
      (root || document).querySelectorAll(".cs-mon").forEach(function (el) { el.textContent = code; });
      var sy = M.sym; (root || document).querySelectorAll(".cs-sym").forEach(function (el) { el.textContent = sy; });
      (root || document).querySelectorAll(".cs-mon-name").forEach(function (el) { el.textContent = BY[code][3].toLowerCase(); });
      (root || document).querySelectorAll("select.cs-mon-sel").forEach(function (s) { if (s.value !== code) s.value = code; });
    },
    selector: function (id) {
      return '<label class="cs-mon-pick"><span>Moneda</span><select class="cs-mon-sel"' + (id ? ' id="' + id + '"' : "") + ' aria-label="Moneda de las cantidades">' +
        L.map(function (x) { return '<option value="' + x[0] + '"' + (x[0] === code ? " selected" : "") + ">" + x[2] + " " + x[3] + " (" + x[0] + ")</option>"; }).join("") + "</select></label>";
    }
  };
  document.addEventListener("change", function (e) { var s = e.target; if (s && s.classList && s.classList.contains("cs-mon-sel")) M.set(s.value); });
  var css = ".cs-mon-pick{display:inline-flex;align-items:center;gap:8px;flex-wrap:wrap;font:600 13px Inter,system-ui,sans-serif;color:inherit}" +
    ".cs-mon-pick span{opacity:.85}.cs-mon-sel{min-height:40px;max-width:100%;padding:0 10px;border-radius:12px;border:1px solid rgba(128,100,200,.45);" +
    "background:#fff;color:#302536;font:600 14px Inter,system-ui,sans-serif}" +
    ".cs-mon-bar{display:flex;justify-content:flex-end;margin:0 0 12px}.cs-sym{font-style:normal}";
  var st = document.createElement("style"); st.textContent = css; (document.head || document.documentElement).appendChild(st);
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", function () { M.paint(); }); else M.paint();
  window.CSMoneda = M;
})();
