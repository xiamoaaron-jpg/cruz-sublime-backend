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
              "bank": "BBVA", "holder": "Ana Prueba", "clabe": "012180000000000000", "card": "4152310000000000", "cashDep": True, "cashFull": True}
TIENDA_PRODS = [{"id": "t1", "name": "Taza prueba", "price": 180, "kind": "listo", "stock": 3, "cat": "Tazas"},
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
    ok(await pg.is_visible(".empty [data-clear]"), "sin resultados ofrece «Ver todos los productos»")
    await pg.click(".empty [data-clear]"); await pg.wait_for_timeout(200)
    ok(await pg.evaluate("document.querySelectorAll('.grid .card').length") >= 1, "al borrar la búsqueda regresan los productos")
    await pg.click(".grid .card >> nth=0"); await pg.wait_for_timeout(300)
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

async def main():
    servidor()
    async with async_playwright() as p:
        b = await p.chromium.launch()
        await pagina(b, "computadora", 1440, 900, False)
        await pagina(b, "celular", 390, 844, True)
        await tienda(b, "celular", 390, 844, True)
        await tienda(b, "computadora", 1280, 860, False)
        await app(b)
        await b.close()
    print("\n" + ("TODO BIEN ✓  Ya se pueden entregar los archivos." if not fallas else f"HAY {len(fallas)} FALLAS ✗  No entregar hasta arreglarlas."))
    sys.exit(1 if fallas else 0)

asyncio.run(main())
