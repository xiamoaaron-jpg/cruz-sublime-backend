"""Revisión rápida de Cruz Sublime antes de entregar archivos.

Abre la página y la app en un navegador (compu y celular) y revisa que lo
importante siga funcionando. Si algo falla, NO se entregan archivos.

Uso (desde la carpeta del repositorio):
    python3 pruebas/revisar_pagina.py

Necesita: pip install playwright  y  playwright install chromium
"""
import asyncio, http.server, threading, functools, json, time, sys, os
from playwright.async_api import async_playwright

RAIZ = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PUERTO = 8799
fallas = []

def ok(cond, que):
    print(("  ✓ " if cond else "  ✗ ") + que)
    if not cond:
        fallas.append(que)

def servidor():
    h = functools.partial(http.server.SimpleHTTPRequestHandler, directory=RAIZ)
    h.log_message = lambda *a: None
    s = http.server.ThreadingHTTPServer(("127.0.0.1", PUERTO), h)
    threading.Thread(target=s.serve_forever, daemon=True).start()

async def solo_local(route):
    # Sin internet: la API, fuentes y logos externos se bloquean a propósito.
    if route.request.url.startswith(f"http://127.0.0.1:{PUERTO}"):
        await route.continue_()
    else:
        await route.abort()

async def pagina(b, nombre, w, h, movil):
    print(f"\nPágina en {nombre}")
    pg = await b.new_page(viewport={"width": w, "height": h}, is_mobile=movil, has_touch=movil)
    errores = []
    pg.on("pageerror", lambda e: errores.append(str(e)))
    await pg.route("**/*", solo_local)
    await pg.goto(f"http://127.0.0.1:{PUERTO}/index.html", wait_until="domcontentloaded")
    await pg.wait_for_timeout(2500)
    ok(not errores, "sin errores de código" + ("" if not errores else f": {errores[:2]}"))
    # Botones de pago: deben existir los de siempre (los usa el conteo de clics y Stripe/Mercado Pago)
    for i in ["btnBasico", "btnBasicoMP", "btnMedio", "btnMedioMP", "btnAnual", "btnAnualMP", "planPremiumVIP", "btnUnlock", "csShopGo"]:
        ok(await pg.evaluate(f"!!document.getElementById('{i}')"), f"existe #{i}")
    ok(await pg.is_visible("#csxPlans"), "se ven los planes compactos")
    ok(await pg.evaluate("document.querySelectorAll('.cs-accounts-grid>.plan').length") >= 6, "están las 6 cuentas Premium")
    for k, boton in [("basico", "btnBasicoMP"), ("medio", "btnMedioMP"), ("anual", "btnAnualMP"), ("vip", "planPremiumVIP")]:
        await pg.click(f"#csxPlans .csx-{k} .csx-go")
        await pg.wait_for_timeout(300)
        dentro = await pg.evaluate(f"!!document.querySelector('#csxModal #{boton}')")
        ok(await pg.evaluate("document.getElementById('csxModal').open") and dentro, f"«Elegir» {k} abre la ventana con sus pagos")
        await pg.click("#csxX")
        await pg.wait_for_timeout(200)
        ok(await pg.evaluate(f"!document.querySelector('#csxModal #{boton}')"), f"al cerrar, los pagos de {k} regresan a su lugar")
    await pg.click("#csxPlans .csx-medio .csx-go"); await pg.wait_for_timeout(200)
    await pg.click("#csxVidRow"); await pg.wait_for_timeout(300)
    ok(await pg.evaluate("document.getElementById('csxVid').open"), "el video de Mi Tienda se abre")
    await pg.click("#csxVidX"); await pg.keyboard.press("Escape"); await pg.wait_for_timeout(200)
    # Secciones ordenadas
    await pg.click("#csShopGo"); await pg.wait_for_timeout(300)
    ok(await pg.evaluate("!!document.querySelector('#csxModal #btnMedio')"), "«Quiero mi tienda» abre la ventana del plan Medio")
    await pg.click("#csxX"); await pg.wait_for_timeout(200)
    ok(not await pg.evaluate("document.getElementById('csxCmpBox').open"), "la comparación empieza cerrada")
    await pg.click("#csxCmpBox > summary"); await pg.wait_for_timeout(300)
    ok(await pg.evaluate("document.getElementById('csxCmpBox').open"), "«Compara todos los planes» se abre al tocarla")
    await pg.click("#csxCmpBox > summary"); await pg.wait_for_timeout(200)
    ok(await pg.evaluate("!!document.getElementById('btnCopyClabe')&&document.getElementById('clabeVal').textContent==='072580013897956190'"), "la transferencia tiene CLABE y botón para copiar")
    ok(await pg.evaluate("document.querySelectorAll('#faq details').length")==4, "las 4 preguntas se abren al tocarlas")
    ok(await pg.evaluate("!!document.querySelector('#csxModal .csx-mtr [data-csx-copy]')"), "la ventana de pago ofrece transferencia")
    # Pestañas: la Calculadora DTF es gratis y debe abrir sin cuenta
    await pg.evaluate("document.querySelector('.tabs .tab[data-tab=calc]').click()"); await pg.wait_for_timeout(300)
    ok(await pg.evaluate("document.getElementById('panel-calc').classList.contains('active')"), "la Calculadora DTF abre sin cuenta")
    ok(await pg.evaluate("['ctBank','ctHolder','ctClabe','ctCard','ctCashDep','ctCashFull','ctPay'].every(function(i){return !!document.getElementById(i)})"), "Mi Tienda tiene banco, CLABE, tarjeta y efectivo")
    ok(not errores, "sin errores después de usarla" + ("" if not errores else f": {errores[:2]}"))
    await pg.close()

# ---- Tienda pública (tienda.html) con una tienda de ejemplo; la API se contesta aquí mismo ----
TIENDA_BIZ = {"name": "Tienda Prueba", "phone": "527220000000", "accent": "#c43d78", "deposit": 50, "hold": 2,
              "bank": "BBVA", "holder": "Ana Prueba", "promo": "Promo de prueba", "clabe": "012180000000000000", "card": "4152310000000000", "cashDep": True, "cashFull": True}
TIENDA_PRODS = [{"id": "t1", "name": "Taza prueba", "price": 180, "kind": "listo", "stock": 3, "cat": "Tazas"},
                {"id": "t3", "name": "Termo prueba", "price": 320, "kind": "listo", "stock": 2, "cat": "Termos"},
                {"id": "t2", "name": "Playera prueba", "price": 250, "kind": "pedido", "days": 3, "cat": "Playeras", "sizes": ["M"]}]

async def tienda(b, nombre, w, h, movil):
    print(f"\nTienda pública en {nombre}")
    ctx = await b.new_context(viewport={"width": w, "height": h}, is_mobile=movil, has_touch=movil)
    await ctx.grant_permissions(["clipboard-read", "clipboard-write"])
    pg = await ctx.new_page(); errores = []; enviado = {}
    pg.on("pageerror", lambda e: errores.append(str(e)))
    html = open(os.path.join(RAIZ, "tienda.html"), encoding="utf-8").read()
    html = (html.replace("__TITLE__", "Tienda Prueba").replace("__DESC__", "").replace("__IMAGE__", "").replace("__ACCENT__", "#c43d78")
                .replace("__BOOT__", "window.__CAT__=" + json.dumps({"slug": "prueba", "base": ""}) + ";"))
    async def r(route):
        u = route.request.url
        if u.endswith("/c/prueba"):
            return await route.fulfill(body=html, content_type="text/html")
        if u.endswith("/api/catalog/prueba/request"):
            enviado.clear(); enviado.update(json.loads(route.request.post_data or "{}"))
            cf = enviado.get("payWith") == "cashFull"
            return await route.fulfill(json={"ok": True, "folio": "AB12C", "total": 180, "deposit": 0 if cf else 90, "pct": 0 if cf else 50,
                "hours": 3 if cf else 2, "payWith": enviado.get("payWith", ""), "expires": "2099-01-01T00:00:00Z",
                "items": [{"id": "t1", "name": "Taza prueba", "qty": 1, "price": 180, "kind": "listo"}]})
        if u.endswith("/api/catalog/prueba"):
            return await route.fulfill(json={"slug": "prueba", "data": {"biz": TIENDA_BIZ, "products": TIENDA_PRODS}, "held": {}, "premium": False})
        await solo_local(route)
    await pg.route("**/*", r)
    await pg.goto(f"http://127.0.0.1:{PUERTO}/c/prueba"); await pg.wait_for_timeout(1200)
    ok(await pg.is_visible("#czQ"), "el buscador se ve sin tocar nada")
    await pg.fill("#czQ", "zzz"); await pg.wait_for_timeout(200)
    ok(await pg.is_visible(".r2-empty [data-clear]"), "sin resultados ofrece «Ver todos los productos»")
    await pg.click(".r2-empty [data-clear]"); await pg.wait_for_timeout(200)
    ok(await pg.evaluate("document.querySelectorAll('.r2-grid .r2-card').length") >= 1, "al borrar la búsqueda regresan los productos")
    await pg.click(".r2-grid .r2-ph >> nth=0"); await pg.wait_for_timeout(300)
    ok(await pg.evaluate("!!document.querySelector('.sheet [data-now]')"), "el producto abre")
    wa = await pg.evaluate("(document.querySelector('.csx-ask')||{}).href||''")
    ok(wa.startswith("https://wa.me/527220000000?text=") and "Taza%20prueba" in wa, "«Consultar por WhatsApp» lleva el nombre del producto")
    for pw in ("transfer", "cashFull"):
        await pg.goto("about:blank"); await pg.goto(f"http://127.0.0.1:{PUERTO}/c/prueba#p=t1"); await pg.wait_for_timeout(1200)
        ok(await pg.evaluate("!!document.querySelector('.sheet [data-now]')"), f"el enlace #p= abre el producto directo ({pw})")
        await pg.click(".sheet [data-now]"); await pg.wait_for_timeout(300)
        await pg.click(f'[data-pw="{pw}"]'); await pg.fill("#czN", "Cliente Prueba"); await pg.fill("#czP", "7221234567")
        await pg.click("[data-send]"); await pg.wait_for_timeout(700)
        ok(enviado.get("payWith") == pw, f"se manda la forma de pago «{pw}»")
        txt = await pg.evaluate("document.querySelector('.sheet').innerText")
        if pw == "transfer":
            ok("0121 8000 0000 0000 00" in txt, "se ve la CLABE completa para transferir")
            await pg.click(".csx-cp >> nth=1 >> button"); await pg.wait_for_timeout(200)
            ok(await pg.evaluate("navigator.clipboard.readText()") == "012180000000000000", "«Copiar» copia la CLABE sin espacios")
            ok("¡Copiado!" in await pg.locator(".csx-cp >> nth=1 >> button").inner_text(), "el botón avisa «¡Copiado!»")
        else:
            ok("3 horas" in txt and "CLABE" not in txt, "todo en efectivo: apartado de 3 horas y sin datos de banco")
        await pg.evaluate("localStorage.clear()")
    # Rediseño: categorías con íconos, filtros, «+» rápido, aviso de promoción, letras propias
    await pg.goto("about:blank"); await pg.goto(f"http://127.0.0.1:{PUERTO}/c/prueba"); await pg.wait_for_timeout(1000)
    ok(await pg.evaluate("document.querySelectorAll('.r2-cats button svg').length") >= 3, "categorías con íconos")
    ok("Promo de prueba" in await pg.inner_text("body"), "se ve el aviso de promoción")
    ok(await pg.evaluate("!document.querySelector('link[href*=\"googleapis\"]')&&!!document.querySelector('link[href=\"/static/letras.css\"]')"), "las letras se cargan desde el propio sitio (sin Google)")
    await pg.click("[data-filters]"); await pg.wait_for_timeout(300)
    await pg.click('[data-fs="desc"]'); await pg.click("[data-fapply]"); await pg.wait_for_timeout(300)
    precios = await pg.evaluate("[...document.querySelectorAll('.r2-grid .r2-pr b')].map(function(e){return +e.textContent.replace(/[^0-9.]/g,'')})")
    ok(len(precios) >= 2 and precios == sorted(precios, reverse=True), "Filtros: «Mayor precio» ordena los productos")
    await pg.click("[data-filters]"); await pg.wait_for_timeout(300); await pg.click("[data-fclear]"); await pg.click("[data-fapply]"); await pg.wait_for_timeout(300)
    await pg.evaluate("localStorage.clear()"); await pg.reload(); await pg.wait_for_timeout(1000)
    await pg.click("[data-quick] >> nth=0"); await pg.wait_for_timeout(300)
    ok(await pg.is_visible("#czBag"), "el «+» agrega a la bolsa sin abrir el producto")
    TIENDA_BIZ["phone"] = ""
    await pg.reload(); await pg.wait_for_timeout(1000)
    await pg.click("#czBag"); await pg.wait_for_timeout(300); await pg.fill("#czN", "Cliente Prueba"); await pg.fill("#czP", "7221234567")
    ok(await pg.evaluate("!!document.querySelector('[data-send]')&&!document.querySelector('[data-send]').disabled"), "se puede apartar aunque la tienda no tenga WhatsApp")
    await pg.click("[data-send]"); await pg.wait_for_timeout(700)
    ok("AB12C" in await pg.evaluate("document.querySelector('.sheet').innerText") and not await pg.evaluate("!!document.querySelector('[data-wa]')"), "sin WhatsApp: da el folio y no muestra el botón de WhatsApp")
    TIENDA_BIZ["phone"] = "527220000000"
    await pg.evaluate("localStorage.clear()")
    ok(not errores, "sin errores de código en la tienda" + ("" if not errores else f": {errores[:2]}"))
    await ctx.close()

async def app(b):
    print("\nApp del celular")
    ctx = await b.new_context(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
    pg = await ctx.new_page(); errores = []
    pg.on("pageerror", lambda e: errores.append(str(e)))
    await pg.route("**/*", solo_local)
    m = {"code": "PRUEBA-1", "name": "Cliente Prueba", "plan": "basico", "days": 30, "exp": int(time.time() * 1000) + 864000000}
    await pg.add_init_script("localStorage.setItem('cruz_sublime_unlocked','1');localStorage.setItem('cruz_sublime_code','PRUEBA-1');"
                             "localStorage.setItem('cruz_sublime_user','prueba@correo.com');localStorage.setItem('cruz_sublime_plan','basico');"
                             f"localStorage.setItem('cruz_sublime_member',{json.dumps(json.dumps(m))});")
    await pg.goto(f"http://127.0.0.1:{PUERTO}/app/index.html"); await pg.wait_for_timeout(2500)
    ok(not errores, "sin errores de código" + ("" if not errores else f": {errores[:2]}"))
    saludo = await pg.evaluate("(document.querySelector('#hi h1')||{}).textContent||''")
    ok(saludo.startswith(("Buenos días", "Buenas tardes", "Buenas noches")), f"sale la bienvenida ({saludo or 'no salió'})")
    ok(await pg.evaluate("!!document.getElementById('shopVid')"), "el plan Básico ve el video de Mi Tienda")
    await ctx.close()

# ---- App: tablero nuevo, sincronización segura y cambio de cuenta (la nube se contesta aquí mismo) ----
def _pedido(i, total, paid, dias=0, cliente="Cliente"):
    d = time.strftime("%Y-%m-%d", time.localtime(time.time() - dias * 86400))
    return {"id": "t%03d" % i, "client": cliente + " %d" % i, "product": "Tazas", "qty": 2, "total": total, "paid": paid,
            "status": "En producción", "due": d, "created": d + "T10:00:00", "updated_ms": int(time.time() * 1000) - dias * 86400000}

async def app_nube(b):
    print("\nApp: tablero y nube")
    ctx = await b.new_context(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
    pg = await ctx.new_page(); errores = []; llamadas = []
    pg.on("pageerror", lambda e: errores.append(str(e)))
    rechazar = {"ids": ["t002"]}
    async def r(route):
        u = route.request.url
        if u.endswith("/api/orders/sync"):
            body = json.loads(route.request.post_data or "{}")
            ids = [o["id"] for o in body.get("orders", [])]
            llamadas.append(ids)
            bad = [i for i in rechazar["ids"] if i in ids]
            return await route.fulfill(json={"orders": [], "server_ms": int(time.time() * 1000), "rejected": len(bad), "rejected_ids": bad, "limit": 500})
        if u.endswith("/api/verify"):
            return await route.fulfill(json={"valid": False, "network": True})
        await solo_local(route)
    await pg.route("**/*", r)
    m = {"code": "PRUEBA-1", "name": "Ana", "plan": "medio", "days": 30, "exp": int(time.time() * 1000) + 864000000}
    peds = [_pedido(1, 1000, 500), _pedido(2, 400, 100), _pedido(3, 600, 600, 35)]
    await pg.add_init_script("if(!sessionStorage.getItem('ok1')){sessionStorage.setItem('ok1','1');sessionStorage.setItem('cruz_member_token','tok');"
        "localStorage.setItem('cruz_sublime_unlocked','1');localStorage.setItem('cruz_sublime_code','PRUEBA-1');localStorage.setItem('cruz_sublime_user','a@correo.com');"
        "localStorage.setItem('cruz_sublime_plan','medio');localStorage.setItem('cs_voice','0');localStorage.setItem('cs_hi_a@correo.com','x');"
        f"localStorage.setItem('cruz_sublime_member',{json.dumps(json.dumps(m))});localStorage.setItem('cs_orders_studio_pro_v1',{json.dumps(json.dumps(peds))});}}")
    await pg.goto(f"http://127.0.0.1:{PUERTO}/app/index.html"); await pg.wait_for_timeout(2000)
    await pg.evaluate("document.querySelectorAll('#hi').forEach(function(e){e.remove()})")
    ok(await pg.is_visible("#csxSplitTxt") and "Cobraste el" in await pg.inner_text("#csxSplitTxt"), "Inicio muestra cuánto de lo vendido ya se cobró")
    ok(await pg.evaluate("document.querySelectorAll('[data-collect]').length") == 2, "«Cobra hoy» lista los pedidos con saldo")
    await pg.click("[data-collect] >> nth=0"); await pg.wait_for_timeout(400)
    ok(await pg.evaluate("document.activeElement&&document.activeElement.id") == "dAb", "«Cobrar» abre el pedido listo para anotar el abono")
    await pg.keyboard.press("Escape")
    await pg.evaluate("window.CSCloud.sync()"); await pg.wait_for_timeout(600)
    ok(await pg.evaluate("JSON.parse(localStorage.getItem('cs_orders_retry_v1')||'[]').indexOf('t002')>=0"), "un pedido rechazado queda pendiente, no como subido")
    ok("Faltan" in await pg.evaluate("(document.getElementById('sync')||{}).textContent||''"), "la app avisa que faltan pedidos por subir")
    rechazar["ids"] = []
    await pg.evaluate("window.CSCloud.sync()"); await pg.wait_for_timeout(600)
    ok("t002" in llamadas[-1], "en la siguiente sincronización se vuelve a enviar")
    ok(await pg.evaluate("JSON.parse(localStorage.getItem('cs_orders_retry_v1')||'[]').length") == 0, "cuando el servidor lo acepta, ya no queda pendiente")
    # Cambio de cuenta con un pedido sin subir
    await pg.evaluate("(()=>{var l=window.CSCloud.list();var o={id:'t009',client:'Pendiente',product:'Termo',qty:1,total:300,paid:0,status:'Pendiente',due:'2026-12-30',created:'2026-12-19T10:00:00'};window.CSCloud.touch(o);l.push(o);localStorage.setItem(window.CSCloud.key,JSON.stringify(l));})()")
    await pg.route("**/api/orders/sync", lambda route: route.abort())
    await pg.evaluate("window.CSCloud.sync()"); await pg.wait_for_timeout(500)
    await pg.unroute("**/api/orders/sync")
    await pg.evaluate("localStorage.setItem('cruz_sublime_user','b@correo.com')")
    await pg.evaluate("window.CSCloud.sync()"); await pg.wait_for_timeout(600)
    ok(await pg.evaluate("!window.CSCloud.list().some(function(o){return o.id==='t009'})"), "al entrar con otra cuenta no se mezclan los pedidos")
    ok(await pg.evaluate("!!localStorage.getItem('cs_orders_stash_v1_a@correo.com')"), "el pedido sin subir de la otra cuenta se guarda aparte")
    await pg.evaluate("localStorage.setItem('cruz_sublime_user','a@correo.com')")
    await pg.evaluate("window.CSCloud.sync()"); await pg.wait_for_timeout(600)
    ok(await pg.evaluate("window.CSCloud.list().some(function(o){return o.id==='t009'})"), "al volver a su cuenta, el pedido regresa y se sube")
    ok("t009" in sum(llamadas[-2:], []), "el pedido recuperado se envía a la nube")
    await pg.click('.tabbar [data-tab="earn"]'); await pg.wait_for_timeout(500)
    ok(await pg.evaluate("document.querySelectorAll('#csxEarnChart button').length") == 6, "Ganancias muestra los últimos 6 meses")
    await pg.click("[data-costs-on]"); await pg.wait_for_timeout(300)
    await pg.click("#fab"); await pg.wait_for_timeout(400)
    ok(await pg.evaluate("!!document.getElementById('fCost')"), "con costos activados, el pedido tiene campo «Costo»")
    ok(await pg.evaluate("getComputedStyle(document.getElementById('fClient')).color") != "rgb(255, 255, 255)", "lo que se escribe en el formulario se ve (no es blanco sobre blanco)")
    ok(not errores, "sin errores de código en la app" + ("" if not errores else f": {errores[:2]}"))
    await ctx.close()

async def main():
    servidor()
    async with async_playwright() as p:
        b = await p.chromium.launch()
        await pagina(b, "computadora", 1440, 900, False)
        await pagina(b, "celular", 390, 844, True)
        await tienda(b, "celular", 390, 844, True)
        await tienda(b, "computadora", 1280, 860, False)
        await app(b)
        await app_nube(b)
        await b.close()
    print("\n" + ("TODO BIEN ✓  Ya se pueden entregar los archivos." if not fallas else f"HAY {len(fallas)} FALLAS ✗  No entregar hasta arreglarlas."))
    sys.exit(1 if fallas else 0)

asyncio.run(main())
