from flask import Flask, request, jsonify, render_template_string, session, redirect, url_for

import os
from datetime import datetime, timedelta
import requests
from PIL import Image
import io
import base64
import time
import hmac
import hashlib
import secrets
import re

app = Flask(__name__)

# ===== Límites de intentos (Flask-Limiter) =====
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from html import escape

def _ip():
    """IP real del visitante detrás del proxy de Render."""
    for header in ("CF-Connecting-IP", "True-Client-IP"):
        value = request.headers.get(header, "").strip()
        if value and len(value) <= 45:
            return value
    # X-Forwarded-For lo puede escribir el visitante (Render solo le agrega al final): no se usa para límites.
    return get_remote_address()

# Límite general para cualquier ruta sin uno propio; las rutas sensibles tienen límites más estrictos.
limiter = Limiter(_ip, app=app, default_limits=["300 per minute", "6000 per hour"], storage_uri="memory://")

def normalizar_correo(email):
    """Evita pruebas repetidas con alias: quita +etiqueta y, en Gmail, los puntos."""
    email = str(email or "").strip().lower()
    if "@" not in email:
        return email
    usuario, dominio = email.split("@", 1)
    usuario = usuario.split("+", 1)[0]
    if dominio in ("gmail.com", "googlemail.com"):
        usuario = usuario.replace(".", "")
        dominio = "gmail.com"
    return usuario + "@" + dominio

def normalizar_codigo(valor):
    """Acepta el código en minúsculas, con espacios o sin guion: 'jg2u ywl8' -> 'JG2U-YWL8'."""
    original = str(valor or "").strip().upper()
    limpio = re.sub(r"[^A-Z0-9]", "", original)
    if limpio.startswith("TRIAL") and len(limpio) > 5:
        return "TRIAL-" + limpio[5:]
    if len(limpio) == 8:
        return limpio[:4] + "-" + limpio[4:]
    return original

def limpiar_nombre(valor):
    """Nombre que el cliente ve en su insignia: sin caracteres de control, espacios simples, máximo 40."""
    nombre = re.sub(r"[\x00-\x1f\x7f<>]", "", str(valor or ""))
    nombre = re.sub(r"\s+", " ", nombre).strip()
    return nombre[:40]

# Sin O, 0, I, 1 ni L para que el cliente no confunda caracteres al escribir.
ALFABETO_CODIGOS = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

# Solo tu página puede llamar a la API desde el navegador. Para agregar otro dominio usa la
# variable ALLOWED_ORIGINS en Render (separados por coma).
ALLOWED_ORIGINS = {o.strip().rstrip("/") for o in (os.environ.get("ALLOWED_ORIGINS") or
                   "https://cruzsublim.com,https://www.cruzsublim.com,https://xiamoaaron-jpg.github.io,"
                   "https://cruz-sublime-api.onrender.com").split(",") if o.strip()}

def _cors(response):
    origin = request.headers.get("Origin", "").rstrip("/")
    if origin in ALLOWED_ORIGINS:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
        response.headers["Access-Control-Max-Age"] = "86400"
        response.headers.add("Vary", "Origin")
    return response

# Cabeceras de seguridad para todo lo que sirve el servidor.
_CSP_ADMIN = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
              "img-src 'self' data: blob: https://cruzsublim.com; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
              "form-action 'self'; object-src 'none'")
_CSP_STORE = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
              "img-src 'self' data: blob: https:; media-src https: blob:; connect-src 'self'; frame-ancestors 'none'; "
              "base-uri 'none'; form-action 'none'; object-src 'none'")

@app.after_request
def add_security_headers(response):
    _cors(response)
    h = response.headers
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
    h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    h.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    path = request.path or ""
    if path.startswith("/admin") or path == "/":
        h["X-Frame-Options"] = "DENY"
        h["Content-Security-Policy"] = _CSP_ADMIN
        h["Cache-Control"] = "no-store"
        h["X-Robots-Tag"] = "noindex, nofollow"
    elif path.startswith("/c/") and not path.startswith("/c/img/"):
        h["X-Frame-Options"] = "DENY"
        h.setdefault("Content-Security-Policy", _CSP_STORE)
    elif path.startswith("/api/"):
        h.setdefault("Cache-Control", "no-store")
    return response

@app.before_request
def force_https():
    """Render recibe todo por HTTPS; si algo llega por HTTP, se manda a HTTPS."""
    if request.headers.get("X-Forwarded-Proto", "https") == "http":
        return redirect(request.url.replace("http://", "https://", 1), code=301)

@app.errorhandler(500)
def handle_500(e):
    app.logger.exception("Error 500")
    return jsonify({"error": "Error interno"}), 500

@app.errorhandler(413)
def handle_413(e):
    return jsonify({"error": "El archivo o los datos son demasiado grandes"}), 413

@app.errorhandler(429)
def handle_429(e):
    _security_event("limite", f"{request.method} {request.path}")
    return jsonify({"valid": False, "success": False, "error": "Demasiados intentos",
                    "message": "Demasiados intentos. Espera unos minutos y vuelve a intentarlo."}), 429

@app.route('/api/<path:path>', methods=['OPTIONS'])
@limiter.exempt
def handle_options(path):
    return app.make_default_options_response()

# Nada que suba el navegador puede pasar de 20 MB (las fotos van en base64, máximo 8 MB reales).
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024
app.config["DEBUG"] = False
Image.MAX_IMAGE_PIXELS = 60_000_000

# ===== Registro de actividad sospechosa (se ve en el panel) =====
def _security_event(kind, detail=""):
    """Guarda un evento de seguridad. Nunca interrumpe la respuesta."""
    try:
        conn = get_conn()
        if not conn:
            return
        try:
            with conn.cursor() as c:
                c.execute("INSERT INTO security_events (kind, ip, detail) VALUES (%s, %s, %s)",
                          (str(kind)[:30], str(_ip() or "")[:60], str(detail or "")[:300]))
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass
DATABASE_URL = os.environ.get("DATABASE_URL")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
REPLICATE_TOKEN = os.environ.get("REPLICATE_API_TOKEN")
RESEND_API_KEY = os.environ.get("RESEND_API_KEY", "")
RESEND_FROM_EMAIL = "Cruz Sublime <acceso@cruzsublim.com>"

def enviar_acceso_prueba(correo, codigo_prueba):
    """Manda por correo el código de la prueba de 24 h con los pasos para entrar. Si falla, la prueba sigue activa."""
    if not RESEND_API_KEY:
        return False
    c = escape(codigo_prueba); e = escape(correo)
    html = f"""
    <div style="font-family:Arial,sans-serif;background:#0b0907;color:#f2e6c8;padding:28px;border-radius:18px;max-width:520px;margin:auto">
      <p style="text-align:center;color:#e2bd6a;font-weight:bold;letter-spacing:3px;font-size:12px;margin:0">PRUEBA GRATIS 24 HORAS</p>
      <h1 style="text-align:center;color:#f6dc93;font-family:Georgia,serif;margin:6px 0 18px">¡Tu prueba está lista! 🎉</h1>
      <p style="margin:0 0 6px;color:#d9c393;font-size:12px;font-weight:bold">1. CORREO ELECTRÓNICO</p>
      <div style="background:#000;border:2px solid #6b5833;border-radius:12px;padding:12px;color:#fff;font-weight:bold">{e}</div>
      <p style="margin:14px 0 6px;color:#d9c393;font-size:12px;font-weight:bold">2. CÓDIGO DE ACCESO</p>
      <div style="background:#000;border:2px solid #e2bd6a;border-radius:12px;padding:12px;color:#ffe39a;font-family:Consolas,monospace;font-weight:bold;font-size:15px;word-break:break-all">{c}</div>
      <p style="text-align:center;margin:22px 0 8px"><a href="https://cruzsublim.com" style="background:#d9a63f;color:#1b1407;text-decoration:none;font-weight:bold;padding:13px 22px;border-radius:12px;display:inline-block">Ir a cruzsublim.com →</a></p>
      <ol style="color:#efe3c4;line-height:1.7;padding-left:20px">
        <li>Entra a cruzsublim.com y toca <b>INICIAR SESIÓN</b>.</li>
        <li>Escribe tu correo y pega tu código.</li>
        <li>Toca <b>Entrar</b> ¡y listo!</li>
      </ol>
      <p style="color:#9c8c6a;font-size:12px;text-align:center">Tu prueba dura 24 horas. ¿Dudas? WhatsApp 56 6971 7042</p>
    </div>"""
    text = (f"Tu prueba gratis de Cruz Sublime está lista (24 horas).\n\nCorreo: {correo}\nCódigo de acceso: {codigo_prueba}\n\n"
            "1. Entra a cruzsublim.com y toca INICIAR SESIÓN.\n2. Escribe tu correo y pega tu código.\n3. Toca Entrar.\n\n¿Dudas? WhatsApp 56 6971 7042")
    try:
        r = requests.post("https://api.resend.com/emails",
                          headers={"Authorization": f"Bearer {RESEND_API_KEY}", "Content-Type": "application/json"},
                          json={"from": RESEND_FROM_EMAIL, "to": [correo],
                                "subject": "Tu acceso de prueba - Cruz Sublime", "html": html, "text": text},
                          timeout=10)
        if r.status_code == 200:
            return True
        print("Error de Resend (prueba):", r.status_code, r.text[:300])
    except Exception as ex:
        print("Error al mandar acceso de prueba:", ex)
    return False


# Responder a la invitación llega a este correo (cámbialo con la variable INVITE_REPLY_TO en Render).
INVITE_REPLY_TO = os.environ.get("INVITE_REPLY_TO", "cruzsublim@gmail.com")
WA_VENTAS = "527201520366"  # WhatsApp de paquetes (55, 99, 499 y 280)


def enviar_invitacion_prueba(correo):
    """Invita a quien ya usó su prueba de 24 h a activar una membresía, y le pregunta qué podemos mejorar."""
    if not RESEND_API_KEY:
        return False, "Falta RESEND_API_KEY en Render."
    wa = ("https://wa.me/" + WA_VENTAS + "?text=" +
          requests.utils.quote(f"[MEMBRESÍA] Hola, probé Cruz Sublime con el correo {correo} y quiero activar mi membresía."))
    html = f"""
    <div style="font-family:Arial,sans-serif;background:#0b0907;color:#f2e6c8;padding:28px;border-radius:18px;max-width:540px;margin:auto">
      <p style="text-align:center;color:#e2bd6a;font-weight:bold;letter-spacing:3px;font-size:12px;margin:0">CRUZ SUBLIME</p>
      <h1 style="text-align:center;color:#f6dc93;font-family:Georgia,serif;margin:6px 0 16px">¡Gracias por probarnos! 👑</h1>
      <p style="line-height:1.6;margin:0 0 12px">Hola, vimos que hace poco sacaste tu <b>prueba gratis de 24 horas</b> en Cruz Sublime. Esperamos que las herramientas te hayan servido.</p>
      <p style="line-height:1.6;margin:0 0 16px">Si quieres seguir usándolas, activa tu membresía y conserva todo en un solo lugar:</p>
      <table style="width:100%;border-collapse:collapse;margin:0 0 18px;color:#efe3c4;font-size:14px">
        <tr><td style="padding:8px;border-bottom:1px solid #3a2f1c">Básico</td><td style="padding:8px;border-bottom:1px solid #3a2f1c;text-align:right;color:#ffe39a;font-weight:bold">$55 al mes</td></tr>
        <tr><td style="padding:8px;border-bottom:1px solid #3a2f1c">Medio (incluye Canva Pro)</td><td style="padding:8px;border-bottom:1px solid #3a2f1c;text-align:right;color:#ffe39a;font-weight:bold">$99 al mes</td></tr>
        <tr><td style="padding:8px;border-bottom:1px solid #3a2f1c">Anual</td><td style="padding:8px;border-bottom:1px solid #3a2f1c;text-align:right;color:#ffe39a;font-weight:bold">$499 al año</td></tr>
        <tr><td style="padding:8px">Premium VIP</td><td style="padding:8px;text-align:right;color:#ffe39a;font-weight:bold">$280 por 30 días</td></tr>
      </table>
      <p style="text-align:center;margin:0 0 10px"><a href="https://cruzsublim.com/#panel-plans" style="background:#d9a63f;color:#1b1407;text-decoration:none;font-weight:bold;padding:13px 22px;border-radius:12px;display:inline-block">Ver membresías →</a></p>
      <p style="text-align:center;margin:0 0 20px"><a href="{wa}" style="color:#7ee0a1;font-weight:bold;text-decoration:none">💬 Activarla por WhatsApp (720 152 0366)</a></p>
      <div style="background:#16120c;border:1px solid #6b5833;border-radius:12px;padding:14px">
        <p style="margin:0;line-height:1.6"><b>¿Algo no te convenció?</b> Queremos escucharte. Responde este correo y cuéntanos qué te faltó o qué no funcionó como esperabas; lo leemos personalmente.</p>
      </div>
      <p style="color:#9c8c6a;font-size:12px;text-align:center;margin-top:18px">Recibes este correo porque pediste una prueba gratis en cruzsublim.com.</p>
    </div>"""
    text = ("¡Gracias por probar Cruz Sublime!\n\n"
            "Vimos que hace poco sacaste tu prueba gratis de 24 horas. Si quieres seguir usando las herramientas, activa tu membresía:\n"
            "- Básico: $55 al mes\n- Medio (incluye Canva Pro): $99 al mes\n- Anual: $499 al año\n- Premium VIP: $280 por 30 días\n\n"
            f"Ver membresías: https://cruzsublim.com\nActivarla por WhatsApp: {wa}\n\n"
            "¿Algo no te convenció? Queremos escucharte: responde este correo y cuéntanos qué te faltó.\n\n"
            "Recibes este correo porque pediste una prueba gratis en cruzsublim.com.")
    payload = {"from": RESEND_FROM_EMAIL, "to": [correo],
               "subject": "¿Seguimos? Tu prueba de Cruz Sublime terminó 👑", "html": html, "text": text}
    if INVITE_REPLY_TO:
        payload["reply_to"] = INVITE_REPLY_TO
    try:
        r = requests.post("https://api.resend.com/emails",
                          headers={"Authorization": f"Bearer {RESEND_API_KEY}", "Content-Type": "application/json"},
                          json=payload, timeout=10)
        if r.status_code == 200:
            return True, ""
        print("Error de Resend (invitación):", r.status_code, r.text[:300])
        return False, f"Resend respondió {r.status_code}: {r.text[:200]}"
    except Exception as ex:
        print("Error al mandar invitación:", ex)
        return False, "No se pudo conectar con Resend."


def enviar_codigo_verificacion(correo, codigo):
    if not RESEND_API_KEY:
        print("RESEND_API_KEY no está configurada.")
        return False

    try:
        respuesta = requests.post(
            "https://api.resend.com/emails",
            headers={
                "Authorization": f"Bearer {RESEND_API_KEY}",
                "Content-Type": "application/json"
            },
            json={
                "from": RESEND_FROM_EMAIL,
                "to": [correo],
                "subject": "Tu código de verificación - Cruz Sublime",
                "html": f"""
                <div style="font-family:Arial,sans-serif;padding:24px;">
                    <h2>Bienvenido a Cruz Sublime 💙👑</h2>
                    <p>Tu código de verificación es:</p>
                    <h1 style="letter-spacing:6px;">{codigo}</h1>
                    <p>Si no solicitaste este código, ignora este mensaje.</p>
                </div>
                """,
                "text": f"Bienvenido a Cruz Sublime.\n\nTu código de verificación es: {codigo}\n\nSi no solicitaste este código, ignora este mensaje."
            },
            timeout=15
        )

        if respuesta.status_code == 200:
            return True

        print("Error de Resend:", respuesta.status_code, respuesta.text[:300])
        return False

    except requests.RequestException as error:
        print("Error al enviar correo:", str(error))
        return False


def get_conn():
    if not DATABASE_URL:
        return None
    try:
        import psycopg2
        # Conexión cifrada a Supabase, salvo que la URL ya diga otra cosa o sea una base local.
        local = any(x in DATABASE_URL for x in ("localhost", "127.0.0.1", "host=/", "sslmode="))
        return psycopg2.connect(DATABASE_URL, connect_timeout=10, **({} if local else {"sslmode": "require"}))
    except Exception as e:
        print("DB error:", e)
        return None

def _harden_db():
    """Tabla de eventos y RLS: así nadie puede leer tus tablas con la API pública de Supabase.
    El servidor entra como dueño de las tablas, así que no le afecta."""
    conn = get_conn()
    if not conn:
        return
    try:
        with conn.cursor() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS security_events (id BIGSERIAL PRIMARY KEY, kind TEXT NOT NULL,
                         ip TEXT, detail TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())""")
            c.execute("CREATE INDEX IF NOT EXISTS security_events_created ON security_events(created_at DESC)")
            c.execute("SELECT tablename FROM pg_tables WHERE schemaname='public'")
            for (t,) in c.fetchall():
                c.execute('ALTER TABLE public."%s" ENABLE ROW LEVEL SECURITY' % t.replace('"', '""'))
        conn.commit()
        try:
            with conn.cursor() as c:
                c.execute("SELECT 1 FROM pg_roles WHERE rolname='anon'")
                if c.fetchone():
                    c.execute("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM anon, authenticated")
                    c.execute("REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM anon, authenticated")
            conn.commit()
        except Exception:
            conn.rollback()
    except Exception as e:
        conn.rollback()
        print("Hardening DB:", type(e).__name__)
    finally:
        conn.close()

def init_db():
    conn = get_conn()
    if not conn:
        print("No DB, skipping init")
        return
    try:
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS codes (
            code TEXT PRIMARY KEY,
            plan TEXT,
            days INTEGER,
            created_at TEXT,
            email TEXT
        )''')
        try:
            c.execute("ALTER TABLE codes ADD COLUMN IF NOT EXISTS email TEXT")
            c.execute("ALTER TABLE codes ADD COLUMN IF NOT EXISTS username TEXT")
            # App del celular: primera y última vez que el cliente la abrió, y si la tiene instalada.
            c.execute("ALTER TABLE codes ADD COLUMN IF NOT EXISTS app_first_seen TIMESTAMPTZ")
            c.execute("ALTER TABLE codes ADD COLUMN IF NOT EXISTS app_last_seen TIMESTAMPTZ")
            c.execute("ALTER TABLE codes ADD COLUMN IF NOT EXISTS app_installed BOOLEAN NOT NULL DEFAULT FALSE")
        except:
            pass
        c.execute('''CREATE TABLE IF NOT EXISTS usages (
            id SERIAL PRIMARY KEY,
            code TEXT,
            "user" TEXT,
            plan TEXT,
            used_at TEXT
        )''')
        c.execute('''CREATE TABLE IF NOT EXISTS canva_daily (
            day TEXT PRIMARY KEY,
            used INTEGER DEFAULT 0
        )''')
        c.execute('''CREATE TABLE IF NOT EXISTS free_trials (
            id SERIAL PRIMARY KEY,
            email TEXT UNIQUE NOT NULL,
            code TEXT UNIQUE NOT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP NOT NULL,
            status TEXT NOT NULL DEFAULT 'active'
        )''')
        try:
            # Cuándo se le mandó al correo la invitación a activar su membresía (desde el panel).
            c.execute("ALTER TABLE free_trials ADD COLUMN IF NOT EXISTS invited_at TIMESTAMPTZ")
        except Exception:
            pass
        c.execute("""
            CREATE TABLE IF NOT EXISTS trial_email_verifications (
                id SERIAL PRIMARY KEY,
                email TEXT NOT NULL,
                code_hash TEXT NOT NULL,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                expires_at TIMESTAMP NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                verified BOOLEAN NOT NULL DEFAULT FALSE
            )
        """)
        # Historial de renovaciones hechas desde el panel.
        c.execute("""
            CREATE TABLE IF NOT EXISTS code_renewals (
                id SERIAL PRIMARY KEY,
                code TEXT NOT NULL,
                plan TEXT,
                days_added INTEGER NOT NULL,
                old_expiry TEXT,
                new_expiry TEXT,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)
        # Intentos de ingreso rechazados: muestran en el panel por qué un cliente no pudo entrar.
        c.execute("""
            CREATE TABLE IF NOT EXISTS login_attempts (
                id SERIAL PRIMARY KEY,
                code TEXT,
                email TEXT,
                message TEXT,
                ip TEXT,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)
        conn.commit()
    except Exception as e:
        print("Init error:", e)
    finally:
        conn.close()

init_db()


def _otp_hash(codigo):
    key = (os.environ.get("SESSION_SECRET") or "cruz-sublime").encode()
    return hmac.new(key, ("otp:" + str(codigo)).encode(), hashlib.sha256).hexdigest()

@app.route("/api/free-trial/request-code", methods=["POST"])
@limiter.limit("3/hour;10/day")
def solicitar_codigo_prueba():
    import re

    data = request.get_json(silent=True) or {}
    # El correo se envía a la dirección escrita; se guarda normalizado.
    correo_destino = str(data.get("email", "")).strip().lower()
    email = normalizar_correo(correo_destino)

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return jsonify({
            "success": False,
            "message": "Escribe un correo electrónico válido."
        }), 400

    import secrets
    import hashlib
    from datetime import datetime, timedelta, timezone

    conn = get_conn()
    if not conn:
        return jsonify({
            "success": False,
            "message": "Servicio temporalmente no disponible."
        }), 503

    try:
        with conn.cursor() as c:
            c.execute(
                "SELECT id FROM free_trials WHERE email = %s",
                (email,)
            )
            if c.fetchone():
                return jsonify({
                    "success": False,
                    "message": "Este correo ya solicitó una prueba gratuita."
                }), 409

            from secrets import randbelow
            codigo = f"{randbelow(1000000):06d}"
            codigo_hash = _otp_hash(codigo)
            ahora = datetime.now(timezone.utc)
            vence = ahora + timedelta(minutes=10)

            c.execute(
                "DELETE FROM trial_email_verifications WHERE email = %s",
                (email,)
            )

            c.execute("""
                INSERT INTO trial_email_verifications
                (email, code_hash, created_at, expires_at, attempts, verified)
                VALUES (%s, %s, %s, %s, 0, FALSE)
            """, (email, codigo_hash, ahora, vence))

            if not enviar_codigo_verificacion(correo_destino, codigo):
                conn.rollback()
                return jsonify({
                    "success": False,
                    "message": "No se pudo enviar el correo de verificación."
                }), 502

            conn.commit()

        return jsonify({
            "success": True,
            "message": "Te enviamos un código de verificación a tu correo."
        }), 200

    except Exception:
        conn.rollback()
        app.logger.exception("Error al solicitar código de prueba")
        return jsonify({
            "success": False,
            "message": "No se pudo procesar la solicitud."
        }), 500

    finally:
        conn.close()


@app.route("/api/free-trial/verify-code", methods=["POST"])
@limiter.limit("10/hour")
def verificar_codigo_prueba():
    import re
    import hashlib
    import hmac
    from datetime import datetime, timezone

    data = request.get_json(silent=True) or {}
    email = normalizar_correo(data.get("email", ""))
    codigo = str(data.get("code", "")).strip()

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return jsonify({
            "success": False,
            "message": "Correo electrónico inválido."
        }), 400

    if not re.fullmatch(r"\d{6}", codigo):
        return jsonify({
            "success": False,
            "message": "Ingresa los 6 dígitos."
        }), 400

    conn = get_conn()
    if not conn:
        return jsonify({
            "success": False,
            "message": "Servicio no disponible."
        }), 503

    try:
        with conn.cursor() as c:
            c.execute("""
                SELECT id, code_hash, expires_at, attempts, verified
                FROM trial_email_verifications
                WHERE email = %s
                FOR UPDATE
            """, (email,))

            registro = c.fetchone()

            if not registro:
                return jsonify({
                    "success": False,
                    "message": "Primero solicita un código."
                }), 404

            registro_id, hash_guardado, vence, intentos, verificado = registro

            if verificado:
                return jsonify({
                    "success": False,
                    "message": "Este correo ya fue verificado."
                }), 409

            if datetime.now(timezone.utc) >= vence.replace(
                tzinfo=timezone.utc
            ) if vence.tzinfo is None else datetime.now(timezone.utc) >= vence:
                return jsonify({
                    "success": False,
                    "message": "El código ha vencido."
                }), 410

            if intentos >= 5:
                return jsonify({
                    "success": False,
                    "message": "Demasiados intentos. Solicita otro código."
                }), 429

            hash_ingresado = _otp_hash(codigo)
            legacy = hashlib.sha256(codigo.encode("utf-8")).hexdigest()
            if not (hmac.compare_digest(hash_ingresado, hash_guardado) or hmac.compare_digest(legacy, hash_guardado)):
                c.execute("""
                    UPDATE trial_email_verifications
                    SET attempts = attempts + 1
                    WHERE id = %s
                """, (registro_id,))
                conn.commit()
                return jsonify({
                    "success": False,
                    "message": "Código incorrecto."
                }), 400

            c.execute("""
                UPDATE trial_email_verifications
                SET verified = TRUE
                WHERE id = %s
            """, (registro_id,))

            conn.commit()

            return jsonify({
                "success": True,
                "message": "Correo verificado correctamente."
            }), 200

    except Exception:
        conn.rollback()
        app.logger.exception("Error al verificar código de prueba")
        return jsonify({
            "success": False,
            "message": "No se pudo verificar el código."
        }), 500

    finally:
        conn.close()

@app.route("/api/free-trial/register", methods=["POST"])
@limiter.limit("5/hour;20/day")
def register_free_trial():
    import re
    from datetime import datetime, timedelta, timezone

    data = request.get_json(silent=True) or {}
    email = normalizar_correo(data.get("email", ""))

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return jsonify({
            "success": False,
            "message": "Escribe un correo electrónico válido."
        }), 400

    conn = get_conn()
    if not conn:
        return jsonify({
            "success": False,
            "message": "Servicio no disponible. Intenta más tarde."
        }), 503

    try:
        c = conn.cursor()
        c.execute("""
            SELECT id
            FROM trial_email_verifications
            WHERE email = %s
              AND verified = TRUE
            ORDER BY id DESC
            LIMIT 1
        """, (email,))

        if not c.fetchone():
            return jsonify({
                "success": False,
                "message": "Primero debes verificar tu correo electrónico."
            }), 403

        # Un correo solamente puede solicitar una prueba.
        c.execute(
            "SELECT id FROM free_trials WHERE email = %s",
            (email,)
        )

        if c.fetchone():
            return jsonify({
                "success": False,
                "message": "Este correo ya solicitó una prueba gratuita."
            }), 409

        # La duración se calcula en el servidor.
        now = datetime.now(timezone.utc)
        expires = now + timedelta(hours=24)

        # Este código identifica la prueba, no una membresía de pago.
        trial_code = "TRIAL-" + secrets.token_hex(12).upper()

        c.execute("""
            INSERT INTO free_trials
                (email, code, created_at, expires_at, status)
            VALUES (%s, %s, %s, %s, %s)
        """, (email, trial_code, now, expires, "active"))

               
        

        c.execute(
            "DELETE FROM trial_email_verifications WHERE email = %s",
            (email,)
        )

        conn.commit()
        enviar_acceso_prueba(email, trial_code)

        return jsonify({
            "success": True,
            "message": "Tu prueba gratuita de 24 horas fue registrada.",
            "code": trial_code,
            "plan": "basico",
            "expires_at": expires.isoformat()
        }), 201

    except Exception as e:
        conn.rollback()
        print("Free trial registration error:", e)
        return jsonify({
            "success": False,
            "message": "No se pudo registrar la prueba."
        }), 500

    finally:
        conn.close()


@app.route("/")
def home():
    return "Cruz Sublime API OK"

def verify():
    """Lógica de verificación. La ruta /api/verify se registra más abajo (_secure_verify)."""
    data = request.get_json(silent=True) or {}
    code = normalizar_codigo(str(data.get("code", ""))[:60])
    user = str(data.get("user", "")).strip()[:160]
    if not code or not user:
        return jsonify({"valid": False, "message": "Faltan datos"})
    # Las pruebas TRIAL se validan en su propia tabla, sin alterar las membresías.
    if code.startswith("TRIAL-"):
        from datetime import timezone
        conn = get_conn()
        if not conn:
            return jsonify({"valid": False, "message": "Base de datos no disponible"}), 503
        try:
            with conn.cursor() as c:
                c.execute("SELECT email, expires_at, status FROM free_trials WHERE code = %s", (code,))
                trial = c.fetchone()
                if not trial:
                    return jsonify({"valid": False, "message": "Código de prueba inválido"})
                trial_email, expires_at, status = trial
                if normalizar_correo(trial_email) != normalizar_correo(user):
                    return jsonify({"valid": False, "message": "El código pertenece a otro correo"})
                # created_at y expires_at se almacenan en UTC en columnas TIMESTAMP.
                expiry = expires_at if isinstance(expires_at, datetime) else datetime.fromisoformat(str(expires_at))
                if expiry.tzinfo is None:
                    expiry = expiry.replace(tzinfo=timezone.utc)
                if status != "active" or datetime.now(timezone.utc) >= expiry:
                    return jsonify({"valid": False, "message": "La prueba gratuita ha vencido o fue desactivada"})
                # El frontend usa el plan basico para desbloquear sus herramientas.
                return jsonify({"valid": True, "plan": "basico", "expires": expiry.isoformat(), "trial": True})
        except Exception:
            app.logger.exception("Error al verificar prueba gratuita")
            return jsonify({"valid": False, "message": "No se pudo verificar la prueba"}), 500
        finally:
            conn.close()
    conn = get_conn()
    if not conn:
        return jsonify({"valid": False, "message": "Base de datos no disponible"})
    try:
        c = conn.cursor()
        c.execute("SELECT plan, email, days, created_at, username FROM codes WHERE code = %s", (code,))
        row = c.fetchone()
        if not row:
            return jsonify({"valid": False, "message": "Código inválido"})
        plan, email, days, created_at, username = row
        if email and email.lower() != user.lower():
            return jsonify({"valid": False, "message": "Este código está asociado a otro correo"})
        # Check expiration
        created = datetime.strptime(created_at, "%Y-%m-%d %H:%M:%S")
        expires = created + timedelta(days=days)
        if datetime.now() > expires:
            return jsonify({"valid": False, "message": "Código expirado"})
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        c.execute('INSERT INTO usages (code, "user", plan, used_at) VALUES (%s, %s, %s, %s)', (code, user, plan, now))
        conn.commit()
        # seconds_left lo calcula el servidor: la página no depende del reloj ni de la zona horaria del cliente.
        return jsonify({"valid": True, "plan": plan, "expires": expires.strftime("%Y-%m-%d %H:%M:%S"),
                        "username": username or "", "days": int(days),
                        "seconds_left": max(0, int((expires - datetime.now()).total_seconds()))})
    except Exception as e:
        print("Verify error:", e)
        return jsonify({"valid": False, "message": "Error interno"})
    finally:
        conn.close()


@app.route("/admin/clear-usages", methods=["POST"])
def admin_clear_usages():
    denied = _admin_post_guard()
    if denied: return denied
    conn = get_conn()
    if not conn:
        return "DB no disponible", 500
    try:
        c = conn.cursor()
        c.execute("DELETE FROM usages")
        conn.commit()
    except Exception as e:
        print("Clear usages error:", e)
    finally:
        conn.close()
    return f'<html><body style="font-family:Arial;background:#111;color:#eee;padding:40px;text-align:center"><h2>Usos vaciados</h2><a href="/admin" style="color:#3b82f6">Volver al panel</a></body></html>'

@app.route("/admin/delete-usage", methods=["POST"])
def admin_delete_usage():
    denied = _admin_post_guard()
    if denied: return denied
    usage_id = request.form.get("id", "").strip()
    if not usage_id:
        return "Falta ID", 400
    conn = get_conn()
    if not conn:
        return "DB no disponible", 500
    try:
        c = conn.cursor()
        c.execute("DELETE FROM usages WHERE id = %s", (usage_id,))
        conn.commit()
    except Exception as e:
        print("Delete usage error:", e)
    finally:
        conn.close()
    return f'<html><body style="font-family:Arial;background:#111;color:#eee;padding:40px;text-align:center"><h2>Uso eliminado</h2><a href="/admin" style="color:#3b82f6">Volver al panel</a></body></html>'

@app.route("/admin/delete", methods=["POST"])
def admin_delete():
    denied = _admin_post_guard()
    if denied: return denied
    code = request.form.get("code", "").strip().upper()
    if not code:
        return "Falta código", 400
    conn = get_conn()
    if not conn:
        return "DB no disponible", 500
    deleted = []
    try:
        with conn.cursor() as c:
            # Busca igual aunque el código se haya guardado con minúsculas o espacios.
            c.execute("DELETE FROM codes WHERE UPPER(TRIM(code)) = %s RETURNING code", (code,))
            deleted = [r[0] for r in c.fetchall()]
            if deleted:
                c.execute("DELETE FROM usages WHERE UPPER(TRIM(code)) = %s", (code,))
        conn.commit()
    except Exception as e:
        conn.rollback()
        app.logger.exception("Error al eliminar código")
        return _admin_msg("No se pudo eliminar", f"<p>{escape(code)}</p><p style='color:#fb7185'>Motivo: {escape(str(e))[:300]}</p>"), 500
    finally:
        conn.close()
    if not deleted:
        return _admin_msg("Ese código ya no existe", f"<p>{escape(code)}</p><p>Recarga el panel para ver la lista actualizada.</p>"), 404
    for real in deleted:
        try:
            _canva_release(real)
        except Exception:
            app.logger.exception("Error al liberar lugar de Canva")
    return redirect(url_for("admin"))


def _admin_msg(title, body):
    return f'''<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
    <body style="font-family:Arial;background:#111;color:#eee;padding:40px;text-align:center"><h2>{escape(title)}</h2>{body}
    <p><a href="/admin" style="color:#3b82f6">Volver al panel</a></p></body></html>'''


@app.route("/admin/delete-expired", methods=["POST"])
def admin_delete_expired():
    """Borra de un jalón las membresías vencidas (y, si se pide, las pruebas gratis vencidas)."""
    denied = _admin_post_guard()
    if denied: return denied
    try:
        older = int(request.form.get("older", 0))
        if older not in (0, 7, 30): raise ValueError()
    except (ValueError, TypeError):
        return "Opción inválida", 400
    with_trials = request.form.get("trials") == "1"
    conn = get_conn()
    if not conn:
        return "Base de datos no disponible", 503
    limit = datetime.now() - timedelta(days=older)
    gone, trials_gone, skipped = [], 0, 0
    try:
        with conn.cursor() as c:
            c.execute("SELECT code, days, created_at FROM codes FOR UPDATE")
            for code, days, created_at in c.fetchall():
                try:
                    expires = datetime.strptime(str(created_at).strip(), "%Y-%m-%d %H:%M:%S") + timedelta(days=int(days))
                except (ValueError, TypeError):
                    skipped += 1
                    continue
                if expires <= limit:
                    gone.append(code)
            if gone:
                c.execute("DELETE FROM usages WHERE code = ANY(%s)", (gone,))
                c.execute("DELETE FROM codes WHERE code = ANY(%s)", (gone,))
            if with_trials:
                c.execute("""DELETE FROM free_trials
                             WHERE expires_at <= (NOW() AT TIME ZONE 'UTC') - %s * INTERVAL '1 day'
                                OR status <> 'active'""", (older,))
                trials_gone = c.rowcount
        conn.commit()
    except Exception as e:
        conn.rollback()
        app.logger.exception("Error al borrar vencidos")
        return _admin_msg("No se pudieron borrar los vencidos", f"<p style='color:#fb7185'>Motivo: {escape(str(e))[:300]}</p><p>No se borró nada.</p>"), 500
    finally:
        conn.close()
    for code in gone:
        try:
            _canva_release(code)
        except Exception:
            app.logger.exception("Error al liberar lugar de Canva")
    extra = f"<p>Pruebas gratis borradas: <b>{trials_gone}</b></p>" if with_trials else ""
    aviso = f"<p class='muted'>{skipped} código(s) tienen una fecha que no se pudo leer y no se tocaron.</p>" if skipped else ""
    return _admin_msg("Limpieza lista ✅", f"<p>Membresías vencidas borradas: <b>{len(gone)}</b></p>{extra}{aviso}")


@app.route("/admin/set-username", methods=["POST"])
def admin_set_username():
    """Asigna o cambia el nombre de usuario de un código (sirve para los códigos que ya existían)."""
    denied = _admin_post_guard()
    if denied: return denied
    code = request.form.get("code", "").strip().upper()
    username = limpiar_nombre(request.form.get("username", ""))
    if not code:
        return "Falta código", 400
    conn = get_conn()
    if not conn:
        return "Base de datos no disponible", 503
    try:
        with conn.cursor() as c:
            c.execute("UPDATE codes SET username = %s WHERE code = %s", (username or None, code))
        conn.commit()
    except Exception:
        conn.rollback()
        app.logger.exception("Error al guardar nombre de usuario")
        return "No se pudo guardar el nombre", 500
    finally:
        conn.close()
    return redirect(url_for("admin"))


@app.route("/admin/renew", methods=["POST"])
def admin_renew():
    """Renueva un código existente: mismo código, correo y nombre de usuario.
    Si todavía está vigente, los días nuevos se suman a los que le quedan; si ya venció, cuentan desde hoy."""
    denied = _admin_post_guard()
    if denied: return denied
    code = request.form.get("code", "").strip().upper()
    plan = request.form.get("plan", "").strip()
    try:
        add = int(request.form.get("days", 30))
        if not 1 <= add <= 3650: raise ValueError()
    except (ValueError, TypeError):
        return "Los días deben estar entre 1 y 3650", 400
    conn = get_conn()
    if not conn:
        return "Base de datos no disponible", 503
    try:
        with conn.cursor() as c:
            c.execute("SELECT plan, days, created_at, email, username FROM codes WHERE code = %s FOR UPDATE", (code,))
            row = c.fetchone()
            if not row:
                return "Ese código ya no existe", 404
            old_plan, days, created_at, email, username = row
            plan = plan if plan in ("basico", "medio", "anual", "premium_vip") else old_plan
            created = datetime.strptime(str(created_at), "%Y-%m-%d %H:%M:%S")
            old_expiry = created + timedelta(days=int(days))
            now = datetime.now()
            if old_expiry > now:
                # Sigue vigente: conserva la fecha de inicio y suma los días.
                new_days, new_created = int(days) + add, created
            else:
                # Ya venció: el nuevo periodo empieza hoy.
                new_days, new_created = add, now.replace(microsecond=0)
            new_expiry = new_created + timedelta(days=new_days)
            c.execute("UPDATE codes SET plan = %s, days = %s, created_at = %s WHERE code = %s",
                      (plan, new_days, new_created.strftime("%Y-%m-%d %H:%M:%S"), code))
            c.execute("""INSERT INTO code_renewals (code, plan, days_added, old_expiry, new_expiry)
                         VALUES (%s, %s, %s, %s, %s)""",
                      (code, plan, add, old_expiry.strftime("%Y-%m-%d %H:%M:%S"), new_expiry.strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()
    except Exception:
        conn.rollback()
        app.logger.exception("Error al renovar código")
        return "No se pudo renovar. Revisa los logs.", 500
    finally:
        conn.close()
    from urllib.parse import quote
    nombres = {"basico": "Básico", "medio": "Medio", "anual": "Anual", "premium_vip": "Premium VIP"}
    vence_txt = new_expiry.strftime("%d/%m/%Y")
    aviso = ("Hola" + (" " + username if username else "") + ", te saludamos de Cruz Sublime 👑. "
             "Tu membresía " + nombres.get(plan, plan) + " fue renovada hasta el " + vence_txt + ". "
             "Entra con el mismo correo y el mismo código de siempre. ¡Gracias por seguir con nosotros!")
    cambio = "" if plan == old_plan else f"<p>Plan: {escape(nombres.get(old_plan, old_plan))} → <b>{escape(nombres.get(plan, plan))}</b></p>"
    return f"""
    <html><body style="font-family:Arial;background:#111;color:#eee;padding:40px;text-align:center">
    <h2>Membresía renovada ✅</h2>
    <p style="font-size:24px;font-weight:bold;color:#ec4899">{escape(code)}</p>
    <p>Usuario: <b>{escape(username or "—")}</b> · Correo: {escape(email or "—")}</p>
    {cambio}
    <p>Se agregaron <b>{add}</b> días. Antes vencía el {old_expiry.strftime("%d/%m/%Y")}; ahora vence el <b style="color:#10b981">{vence_txt}</b>.</p>
    <p><a href="https://wa.me/?text={quote(aviso)}" target="_blank" rel="noopener noreferrer" style="color:#25d366">Avisarle por WhatsApp ↗</a></p>
    <a href="/admin" style="color:#3b82f6">Volver al panel</a>
    </body></html>
    """


@app.route("/admin/delete-trial", methods=["POST"])
def admin_delete_trial():
    denied = _admin_post_guard()
    if denied: return denied
    trial_code = request.form.get("code", "").strip().upper()
    if not trial_code.startswith("TRIAL-") or len(trial_code) > 100:
        return "Código de prueba no válido", 400
    conn = get_conn()
    if not conn:
        return "Base de datos no disponible", 503
    try:
        with conn.cursor() as c:
            c.execute("DELETE FROM free_trials WHERE code = %s RETURNING id", (trial_code,))
            deleted = c.fetchone()
        conn.commit()
    except Exception:
        conn.rollback()
        app.logger.exception("Error al eliminar prueba gratuita")
        return "No se pudo eliminar la prueba", 500
    finally:
        conn.close()
    if not deleted:
        return "La prueba ya no existe", 404
    return redirect(url_for("admin"))


def _trial_invite_candidates(c, code=None):
    """Pruebas vencidas cuyo correo todavía no tiene membresía. Con code, solo esa prueba."""
    c.execute("ALTER TABLE free_trials ADD COLUMN IF NOT EXISTS invited_at TIMESTAMPTZ")
    sql = """SELECT t.code, t.email, t.invited_at FROM free_trials t
             WHERE t.expires_at < NOW() AT TIME ZONE 'UTC'
               AND NOT EXISTS (SELECT 1 FROM codes m WHERE LOWER(TRIM(m.email)) = LOWER(TRIM(t.email)))"""
    if code:
        c.execute(sql + " AND t.code = %s", (code,))
    else:
        c.execute(sql + " AND t.invited_at IS NULL ORDER BY t.expires_at DESC LIMIT 40")
    return c.fetchall()


@app.route("/admin/invite-trial", methods=["POST"])
def admin_invite_trial():
    denied = _admin_post_guard()
    if denied: return denied
    trial_code = request.form.get("code", "").strip().upper()
    if not trial_code.startswith("TRIAL-") or len(trial_code) > 100:
        return "Código de prueba no válido", 400
    conn = get_conn()
    if not conn:
        return "Base de datos no disponible", 503
    try:
        with conn.cursor() as c:
            rows = _trial_invite_candidates(c, trial_code)
            if not rows:
                conn.commit()
                return _admin_msg("No se mandó", "<p>Esa prueba todavía está activa, ya no existe o ese correo ya tiene membresía.</p>")
            _, email, _ = rows[0]
            ok, err = enviar_invitacion_prueba(email)
            if ok:
                c.execute("UPDATE free_trials SET invited_at = NOW() WHERE code = %s", (trial_code,))
        conn.commit()
    except Exception:
        conn.rollback()
        app.logger.exception("Error al invitar prueba")
        return "No se pudo mandar la invitación", 500
    finally:
        conn.close()
    if not ok:
        return _admin_msg("No se mandó la invitación", f"<p>{escape(err)}</p>")
    return redirect(url_for("admin") + "#pruebas")


@app.route("/admin/invite-trials-all", methods=["POST"])
def admin_invite_trials_all():
    denied = _admin_post_guard()
    if denied: return denied
    conn = get_conn()
    if not conn:
        return "Base de datos no disponible", 503
    sent, failed, last_err = [], 0, ""
    try:
        with conn.cursor() as c:
            for trial_code, email, _ in _trial_invite_candidates(c):
                ok, err = enviar_invitacion_prueba(email)
                if ok:
                    c.execute("UPDATE free_trials SET invited_at = NOW() WHERE code = %s", (trial_code,))
                    conn.commit()
                    sent.append(email)
                else:
                    failed += 1; last_err = err
                    if failed >= 3:  # si Resend falla varias veces seguidas, se detiene
                        break
                time.sleep(0.6)  # Resend permite 2 correos por segundo
        conn.commit()
    except Exception:
        conn.rollback()
        app.logger.exception("Error al invitar pruebas")
    finally:
        conn.close()
    body = f"<p>Invitaciones enviadas: <b>{len(sent)}</b></p>"
    if sent:
        body += "<p style='color:#aaa'>" + "<br>".join(escape(e) for e in sent) + "</p>"
    if failed:
        body += f"<p style='color:#f87171'>No se pudieron mandar: {failed}. {escape(last_err)}</p>"
    return _admin_msg("Invitaciones a pruebas vencidas", body)


ACCESS_CARD_JS = r"""<script>
/* Tarjeta de acceso: imagen tipo "Iniciar sesión" con el correo y el código del cliente, lista para mandar por WhatsApp. */
(function(){
  var PLAN={basico:"Básico",medio:"Medio",anual:"Anual",premium_vip:"Premium VIP"};
  var LOGO="https://cruzsublim.com/static/logo-neon.png", logoImg=null, logoTried=false;
  function loadLogo(cb){
    if(logoTried){cb();return;}
    logoTried=true; var im=new Image(), done=false; im.crossOrigin="anonymous";
    function fin(ok){if(done)return;done=true;if(ok)logoImg=im;cb();}
    im.onload=function(){fin(true);}; im.onerror=function(){fin(false);};
    setTimeout(function(){fin(false);},6000); im.src=LOGO;
  }
  function rr(x,c,y,w,h,r){x.beginPath();x.moveTo(c+r,y);x.arcTo(c+w,y,c+w,y+h,r);x.arcTo(c+w,y+h,c,y+h,r);x.arcTo(c,y+h,c,y,r);x.arcTo(c,y,c+w,y,r);x.closePath();}
  function fit(x,text,font,max,size){var s=size;do{x.font=font.replace("%",s);s-=2;}while(x.measureText(text).width>max&&s>18);return s+2;}
  function fmtDate(raw){var m=String(raw||"").match(/(\d{4})-(\d{2})-(\d{2})/);return m?m[3]+"/"+m[2]+"/"+m[1]:"";}
  function draw(d){
    var W=1080,H=1610,cv=document.createElement("canvas");cv.width=W;cv.height=H;var x=cv.getContext("2d");
    var gold="#e2bd6a",soft="#d9c393";
    var bg=x.createRadialGradient(W/2,260,60,W/2,700,1100);bg.addColorStop(0,"#2a2012");bg.addColorStop(.45,"#110d08");bg.addColorStop(1,"#040303");
    x.fillStyle=bg;x.fillRect(0,0,W,H);
    // marco
    rr(x,40,40,W-80,H-80,46);x.lineWidth=3;x.strokeStyle="rgba(226,189,106,.65)";x.stroke();
    rr(x,56,56,W-112,H-112,38);x.lineWidth=1;x.strokeStyle="rgba(226,189,106,.25)";x.stroke();
    x.textAlign="center";x.textBaseline="alphabetic";
    // escudo con logo
    var cx=W/2,cy=200;x.save();x.shadowColor="rgba(226,189,106,.45)";x.shadowBlur=50;
    x.beginPath();x.arc(cx,cy,92,0,Math.PI*2);var cg=x.createRadialGradient(cx-30,cy-30,10,cx,cy,92);cg.addColorStop(0,"#2b2112");cg.addColorStop(1,"#0b0907");x.fillStyle=cg;x.fill();x.restore();
    x.beginPath();x.arc(cx,cy,92,0,Math.PI*2);x.lineWidth=3;x.strokeStyle=gold;x.stroke();
    if(logoImg){var s=150;x.drawImage(logoImg,cx-s/2,cy-s/2,s,s);}else{x.fillStyle=gold;x.font="700 64px Georgia,serif";x.fillText("CS",cx,cy+22);}
    x.fillStyle=gold;x.font="800 24px system-ui,Segoe UI,Arial,sans-serif";x.fillText("✦  Á R E A   D E   M I E M B R O S  ✦",cx,350);
    var tg=x.createLinearGradient(260,0,820,0);tg.addColorStop(0,"#fff3cc");tg.addColorStop(.5,"#e2b04a");tg.addColorStop(1,"#fff3cc");
    x.fillStyle=tg;x.font="700 88px 'Cormorant Garamond',Georgia,serif";x.fillText("Iniciar sesión",cx,440);
    var hello="¡Hola"+(d.user?", "+d.user:"")+"! Tu membresía "+(PLAN[d.plan]||d.plan||"")+" ya está activa.";
    x.fillStyle="#efe3c4";fit(x,hello,"500 %px system-ui,Segoe UI,Arial,sans-serif",W-200,34);x.fillText(hello,cx,505);
    x.fillStyle="#bfae88";x.font="400 28px system-ui,Segoe UI,Arial,sans-serif";x.fillText("Escribe estos datos exactamente como aparecen aquí:",cx,553);
    // campos
    var L=120,FW=W-240;
    function field(y,label,value,isCode){
      x.textAlign="left";x.fillStyle=soft;x.font="800 25px system-ui,Segoe UI,Arial,sans-serif";x.fillText(label,L+6,y);
      rr(x,L,y+18,FW,isCode?128:112,26);x.fillStyle="#0a0908";x.fill();x.lineWidth=isCode?4:2.5;x.strokeStyle=isCode?gold:"#6b5833";x.stroke();
      x.fillStyle=isCode?"#ffe39a":"#ffffff";
      var max=FW-70,font=isCode?"800 %px ui-monospace,Menlo,Consolas,monospace":"600 %px system-ui,Segoe UI,Arial,sans-serif";
      var txt=isCode?value.split("").join(" "):value;
      fit(x,txt,font,max,isCode?70:46);x.textAlign="center";x.fillText(txt,cx,y+18+(isCode?88:72));
    }
    field(640,"CORREO ELECTRÓNICO",d.email||"—",false);
    field(830,"CÓDIGO DE ACCESO",d.code||"",true);
    // botón Entrar
    var by=1010;rr(x,L,by,FW,108,26);var bgd=x.createLinearGradient(L,0,L+FW,0);bgd.addColorStop(0,"#f6dc93");bgd.addColorStop(.5,"#d9a63f");bgd.addColorStop(1,"#f6dc93");
    x.fillStyle=bgd;x.fill();x.fillStyle="#1b1407";x.textAlign="center";x.font="800 40px system-ui,Segoe UI,Arial,sans-serif";x.fillText("Entrar a mis herramientas  →",cx,by+68);
    x.font="56px system-ui,Apple Color Emoji,Segoe UI Emoji,sans-serif";x.fillText("👆",L+FW-70,by+150);
    // pasos
    var sy=1180;rr(x,L,sy,FW,250,26);x.fillStyle="rgba(226,189,106,.08)";x.fill();x.lineWidth=1.5;x.strokeStyle="rgba(226,189,106,.4)";x.stroke();
    var steps=["Entra a cruzsublim.com","Toca el botón “INICIAR SESIÓN”","Escribe tu correo y tu código de arriba","Toca “Entrar” y ¡listo!"];
    x.textAlign="left";
    steps.forEach(function(t,i){var yy=sy+62+i*52;x.beginPath();x.arc(L+52,yy-10,20,0,Math.PI*2);x.fillStyle=gold;x.fill();
      x.fillStyle="#1b1407";x.textAlign="center";x.font="800 24px system-ui,Segoe UI,Arial,sans-serif";x.fillText(String(i+1),L+52,yy-2);
      x.textAlign="left";x.fillStyle="#f2e6c8";x.font="500 31px system-ui,Segoe UI,Arial,sans-serif";x.fillText(t,L+90,yy);});
    // pie
    x.textAlign="center";
    var foot=(d.expires?"Vigente hasta el "+fmtDate(d.expires)+"   ·   ":"")+"📱 App: cruzsublim.com/app";
    x.fillStyle="#cdbf9f";fit(x,foot,"600 %px system-ui,Segoe UI,Arial,sans-serif",W-200,28);x.fillText(foot,cx,1488);
    x.fillStyle="#9c8c6a";x.font="500 24px system-ui,Segoe UI,Arial,sans-serif";x.fillText("Guarda esta imagen · ¿Dudas? WhatsApp 56 6971 7042",cx,1532);
    return cv;
  }
  function fileName(d){return "acceso-cruz-sublime-"+String(d.code||"codigo").replace(/[^A-Za-z0-9-]/g,"")+".png";}
  function modal(d){
    var old=document.getElementById("csCardModal");if(old)old.remove();
    var m=document.createElement("div");m.id="csCardModal";
    m.style.cssText="position:fixed;inset:0;z-index:9999;background:rgba(0,0,0,.82);display:flex;align-items:center;justify-content:center;padding:16px;overflow:auto";
    m.innerHTML='<div style="background:#111;border:1px solid #333;border-radius:16px;padding:16px;max-width:440px;width:100%;text-align:center;font-family:system-ui,Segoe UI,Arial,sans-serif;color:#eee">'+
      '<div id="csCardImg" style="min-height:120px;color:#aaa">Creando imagen…</div>'+
      '<div style="display:flex;flex-wrap:wrap;gap:8px;justify-content:center;margin-top:12px">'+
      '<button type="button" id="csCardShare" style="background:#25d366;color:#fff;border:0;border-radius:10px;padding:11px 14px;font-weight:800;cursor:pointer">📤 Compartir imagen</button>'+
      '<button type="button" id="csCardDl" style="background:linear-gradient(90deg,#3b82f6,#ec4899);color:#fff;border:0;border-radius:10px;padding:11px 14px;font-weight:800;cursor:pointer">⬇️ Descargar imagen</button>'+
      '<a id="csCardCode" target="_blank" rel="noopener noreferrer" style="display:inline-block;background:#1f2937;color:#fff;border-radius:10px;padding:11px 14px;font-weight:800;text-decoration:none">💬 Mandar el código solo</a>'+
      '<button type="button" id="csCardClose" style="background:#333;color:#fff;border:0;border-radius:10px;padding:11px 14px;font-weight:700;cursor:pointer">Cerrar</button></div>'+
      '<p style="color:#999;font-size:12px;margin:10px 0 0">“Mandar el código solo” abre WhatsApp con un mensaje que trae solo el código, para que el cliente lo deje presionado y lo copie fácil.</p></div>';
    document.body.appendChild(m);
    m.addEventListener("click",function(e){if(e.target===m)m.remove();});
    document.getElementById("csCardClose").onclick=function(){m.remove();};
    document.getElementById("csCardCode").href="https://wa.me/?text="+encodeURIComponent(d.code||"");
    loadLogo(function(){
      var cv;try{cv=draw(d);}catch(e){document.getElementById("csCardImg").textContent="No se pudo crear la imagen.";return;}
      var url;try{url=cv.toDataURL("image/png");}catch(e){logoImg=null;cv=draw(d);url=cv.toDataURL("image/png");}
      document.getElementById("csCardImg").innerHTML='<img alt="Imagen de acceso" style="width:100%;border-radius:10px;display:block" src="'+url+'">';
      function blob(cb){cv.toBlob(function(b){cb(b);},"image/png");}
      function download(){var a=document.createElement("a");a.href=url;a.download=fileName(d);document.body.appendChild(a);a.click();a.remove();}
      document.getElementById("csCardDl").onclick=download;
      var share=document.getElementById("csCardShare");
      share.onclick=function(){blob(function(b){
        var f=b&&typeof File==="function"?new File([b],fileName(d),{type:"image/png"}):null;
        if(f&&navigator.canShare&&navigator.canShare({files:[f]})){navigator.share({files:[f],title:"Tu acceso a Cruz Sublime"}).catch(function(){});}
        else{download();alert("Tu navegador no deja compartir directo. La imagen se descargó: adjúntala en WhatsApp.");}
      });};
    });
  }
  window.csAccessCard=modal;
  window.csCardFrom=function(el){modal({code:el.dataset.code,email:el.dataset.email,user:el.dataset.user,plan:el.dataset.plan,expires:el.dataset.expires});};
})();
</script>
"""


@app.route("/admin")
def admin():
    from urllib.parse import quote
    denied = _admin_guard()
    if denied: return denied
    conn = get_conn()
    codes, usages, trials, attempts = [], [], [], []
    trials_to_invite = 0
    sec_events, sec_fails = [], 0
    if conn:
        try:
            with conn.cursor() as c:
                # Un solo resumen por código; funciona incluso con miles de accesos.
                c.execute("""
                    SELECT c.code, c.plan, c.days, c.created_at, c.email,
                           MIN(u.used_at) AS first_used,
                           COUNT(u.id) AS access_count, c.username,
                           to_char(c.app_last_seen AT TIME ZONE 'America/Mexico_City', 'DD/MM/YYYY HH24:MI'),
                           c.app_installed
                    FROM codes c
                    LEFT JOIN usages u ON u.code = c.code
                    GROUP BY c.code, c.plan, c.days, c.created_at, c.email, c.username, c.app_last_seen, c.app_installed
                    ORDER BY c.created_at DESC
                """)
                rows = c.fetchall()
                now = datetime.now()
                for code, plan, days, created_at, email, first_used, count, username, app_seen, app_installed in rows:
                    created = datetime.strptime(str(created_at), "%Y-%m-%d %H:%M:%S")
                    expires = created + timedelta(days=int(days))
                    remaining = max(0, (expires.date() - now.date()).days)
                    if expires <= now:
                        status, css = "⛔ Vencido", "expired"
                    elif expires - now <= timedelta(days=3):
                        status, css = "🔴 Urgente", "urgent"
                    elif expires - now <= timedelta(days=7):
                        status, css = "🟡 Por vencer", "soon"
                    else:
                        status, css = "🟢 Vigente", "active"
                    first_use = str(first_used) if first_used else None
                    message = (
                        "Hola, te saludamos de Cruz Sublime 👑. "
                        "Tu membresía está próxima a vencer. "
                        "¿Te gustaría renovarla para seguir usando nuestras herramientas?"
                    )
                    codes.append({
                        "code": code, "plan": plan, "days": days, "username": username or "",
                        "created": str(created_at), "expires": expires.strftime("%Y-%m-%d %H:%M:%S"),
                        "email": email or "—", "first_used": first_use,
                        "used": bool(first_use), "count": count,
                        "remaining": remaining, "status": status, "css": css,
                        "whatsapp": "https://wa.me/?text=" + quote(message),
                        "app_seen": app_seen, "app_installed": bool(app_installed),
                        "app_invite": "https://wa.me/?text=" + quote(
                            "Hola" + (" " + username if username else "") + ", te saludamos de Cruz Sublime 👑. "
                            "Ya puedes llevar tus pedidos, ventas y abonos desde tu celular con nuestra app. "
                            "Ábrela aquí: https://cruzsublim.com/app/ y entra con tu mismo correo y código. "
                            "En el menú del navegador toca \"Agregar a pantalla de inicio\" para instalarla.")
                    })
                c.execute('SELECT id, code, "user", plan, used_at FROM usages ORDER BY used_at DESC LIMIT 50')
                usages = c.fetchall()
                c.execute("ALTER TABLE free_trials ADD COLUMN IF NOT EXISTS invited_at TIMESTAMPTZ")
                c.execute("""SELECT t.email, t.code, t.created_at, t.expires_at, t.status, t.invited_at,
                                    EXISTS (SELECT 1 FROM codes m WHERE LOWER(TRIM(m.email)) = LOWER(TRIM(t.email)))
                             FROM free_trials t ORDER BY t.created_at DESC LIMIT 500""")
                trial_rows = c.fetchall()
                from datetime import timezone
                trials = []
                for trial_email, trial_code, created_at, expires_at, trial_status, invited_at, is_member in trial_rows:
                    expiry = expires_at if isinstance(expires_at, datetime) else datetime.fromisoformat(str(expires_at))
                    if expiry.tzinfo is None:
                        expiry = expiry.replace(tzinfo=timezone.utc)
                    is_active = trial_status == "active" and datetime.now(timezone.utc) < expiry
                    mx = timezone(timedelta(hours=-6))  # CDMX (sin horario de verano desde 2022)
                    created_dt = created_at if isinstance(created_at, datetime) else datetime.fromisoformat(str(created_at))
                    if created_dt.tzinfo is None:
                        created_dt = created_dt.replace(tzinfo=timezone.utc)
                    trials.append({"email": trial_email, "code": trial_code,
                                   "created": created_dt.astimezone(mx).strftime("%d/%m/%Y %H:%M"),
                                   "expires": expiry.astimezone(mx).strftime("%d/%m/%Y %H:%M"),
                                   "expires_iso": expiry.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                   "active": is_active, "member": bool(is_member),
                                   "invited": (invited_at.astimezone(mx).strftime("%d/%m/%Y %H:%M") if isinstance(invited_at, datetime) else "")})
                trials_to_invite = sum(1 for t in trials if not t["active"] and not t["member"] and not t["invited"])
                # Intentos rechazados (últimos 30 días), en hora de CDMX, con el correo registrado del código.
                c.execute("DELETE FROM login_attempts WHERE created_at < NOW() - INTERVAL '30 days'")
                c.execute("""
                    SELECT to_char(a.created_at AT TIME ZONE 'America/Mexico_City', 'YYYY-MM-DD HH24:MI:SS'),
                           a.code, a.email, COALESCE(c.email, t.email), a.message, a.ip
                    FROM login_attempts a
                    LEFT JOIN codes c ON c.code = a.code
                    LEFT JOIN free_trials t ON t.code = a.code
                    ORDER BY a.id DESC LIMIT 50
                """)
                attempts = c.fetchall()
                # Actividad sospechosa: fallos del panel, IPs bloqueadas y límites de peticiones (14 días).
                try:
                    c.execute("DELETE FROM security_events WHERE created_at < NOW() - INTERVAL '14 days'")
                    c.execute("""SELECT to_char(created_at AT TIME ZONE 'America/Mexico_City','YYYY-MM-DD HH24:MI:SS'), kind, ip, detail
                                 FROM security_events ORDER BY id DESC LIMIT 60""")
                    sec_events = c.fetchall()
                    c.execute("""SELECT COUNT(*) FROM security_events WHERE kind='admin_fallo' AND created_at > NOW() - INTERVAL '24 hours'""")
                    sec_fails = c.fetchone()[0]
                except Exception:
                    conn.rollback(); sec_events, sec_fails = [], 0
            conn.commit()
        except Exception:
            app.logger.exception("Error al consultar panel de membresías")
            return "No se pudo cargar el panel. Revisa los logs de Render.", 500
        finally:
            conn.close()
    else:
        return "Base de datos no disponible", 503

    html = """
    <!doctype html><html lang="es"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Administrador | Cruz Sublime</title>
    <style>
      *{box-sizing:border-box}
      body{font-family:'Segoe UI',system-ui,sans-serif;background:#050505;color:#f2f2f2;padding:25px;margin:0}
      h2{background:linear-gradient(90deg,#3b82f6,#ec4899);-webkit-background-clip:text;background-clip:text;color:transparent;font-size:28px}
      h3{color:#3b82f6;margin-top:30px}
      form{display:flex;gap:9px;flex-wrap:wrap;align-items:center}
      .generator{background:#141414;padding:16px;border-radius:12px;border:1px solid #292929}
      input,select,button{background:#0d0d0d;color:#f2f2f2;border:1px solid #303030;padding:9px 12px;border-radius:8px;font-size:14px}
      button{background:linear-gradient(90deg,#3b82f6,#ec4899);color:#fff;font-weight:700;border:none;cursor:pointer}
      button:hover{opacity:.9}
      .table-wrap{overflow-x:auto}
      table{width:100%;border-collapse:collapse;margin-top:12px;background:#0d0d0d;min-width:1050px}
      th{background:#141414;color:#ec4899;padding:10px;text-align:left;font-size:13px}
      td{padding:10px;border-top:1px solid #292929;font-size:13px}
      tr:hover td{background:#141414}
      a{color:#76b4ff;text-decoration:none}
      .active{color:#4ade80}.soon{color:#fde047}.urgent{color:#fb7185}.expired{color:#a1a1aa}
      .used{color:#4ade80;font-weight:700}.unused{color:#aaa}
      .danger{background:#c72c45}.muted{color:#aaa;font-size:13px}
      .small{font-size:12px;padding:7px 9px}
      .copy-actions{display:flex;gap:6px;flex-wrap:wrap}
      .copy-actions button{white-space:nowrap}
      .summary{display:flex;flex-wrap:wrap;gap:10px;margin:15px 0}
      .summary span{background:#161616;border:1px solid #333;border-radius:9px;padding:10px}
      .renew-form{flex-wrap:nowrap;gap:5px}.renew-form input{width:64px;padding:7px 8px;font-size:13px}.renew-form select{padding:7px 6px;font-size:13px}
      .name-form{flex-wrap:nowrap;gap:5px}.name-form input{width:150px;padding:7px 9px;font-size:13px}
    </style></head><body>
    <h2>👑 Panel Cruz Sublime</h2>
    <form action="/admin/logout" method="post"><input type="hidden" name="csrf" value="{{ csrf }}"><button type="submit">Cerrar sesión</button></form>
    <h3>Generar membresía (después de confirmar el pago)</h3>
    <form class="generator" action="/admin/generate" method="post"><input type="hidden" name="csrf" value="{{ csrf }}">
      <label>Plan:
        <select name="plan">
          <option value="basico">Básico</option>
          <option value="medio">Medio</option>
          <option value="anual">Anual</option>
          <option value="premium_vip">Premium VIP</option>
        </select>
      </label>
      <label>Días: <input type="number" name="days" value="30" min="1" max="3650" required style="width:85px"></label>
      <label>Correo: <input type="email" name="email" placeholder="correo@ejemplo.com" required></label>
      <label>Nombre de usuario: <input type="text" name="username" placeholder="Ej. Estampados Luna" maxlength="40" required></label>
      <button type="submit">Generar y activar código</button>
    </form>
    <p class="muted">La vigencia comienza al generar el código. El primer ingreso del cliente se registra por separado y no cambia el vencimiento.<br>
    <b>Renovar:</b> usa el botón 🔄 de su fila (mismo código, correo y usuario). Si aún tiene días, se suman a los que le quedan; si ya venció, los días cuentan desde hoy.</p>
    <div class="summary">
      <span>Total de códigos: <b>{{ codes|length }}</b></span>
      <span>Ya utilizados: <b>{{ codes|selectattr('used')|list|length }}</b></span>
      <span>Sin utilizar: <b>{{ codes|rejectattr('used')|list|length }}</b></span>
      <span>Con la app: <b>{{ codes|selectattr('app_seen')|list|length }}</b></span>
      <span>Vencidos: <b>{{ codes|selectattr('css','equalto','expired')|list|length }}</b></span>
      {% if canva %}<span>Canva Pro este periodo: <b>{{ canva.left }} de {{ canva.total }}</b> libres · se renueva el {{ canva.resets_at[:10] }}</span>{% endif %}
    </div>
    <h3>Membresías y vencimientos</h3>
    {% set n_exp = codes|selectattr('css','equalto','expired')|list|length %}
    <form class="generator" action="/admin/delete-expired" method="post" onsubmit="return csConfirmExpired(this)"><input type="hidden" name="csrf" value="{{ csrf }}">
      <b>🗑️ Limpiar vencidos</b>
      <label>Borrar membresías vencidas hace
        <select name="older">
          <option value="0">cualquier tiempo ({{ n_exp }})</option>
          <option value="7">más de 7 días</option>
          <option value="30">más de 30 días</option>
        </select>
      </label>
      <label title="Si borras una prueba, ese correo podrá pedir otra prueba gratis."><input type="checkbox" name="trials" value="1"> También pruebas gratis vencidas</label>
      <button type="submit" class="danger small">Borrar vencidos</button>
    </form>
    <p class="muted">Se borra el código, su historial de accesos y su lugar de Canva. Los pedidos que el cliente guardó en la app no se tocan. Si después renueva, se le genera un código nuevo.</p>
    <div class="table-wrap"><table>
      <tr><th>Código</th><th>Usuario</th><th>Plan</th><th>Correo</th><th>Inicio administrativo</th>
          <th>Primer ingreso</th><th>Uso</th><th>Vence</th><th>Días restantes</th>
          <th>Estado</th><th>📱 App</th><th>Recordatorio</th><th>Copiar</th><th>Renovar</th><th>Acción</th></tr>
      {% for c in codes %}
      <tr>
        <td><b>{{ c.code }}</b></td>
        <td><form class="name-form" action="/admin/set-username" method="post"><input type="hidden" name="csrf" value="{{ csrf }}">
          <input type="hidden" name="code" value="{{ c.code }}">
          <input type="text" name="username" value="{{ c.username }}" placeholder="Sin nombre" maxlength="40">
          <button type="submit" class="small">Guardar</button></form></td>
        <td>{{ c.plan }}</td><td>{{ c.email }}</td>
        <td>{{ c.created }}</td>
        <td>{{ c.first_used or '—' }}</td>
        <td>{% if c.used %}<span class="used">✅ Usado</span>{% else %}<span class="unused">⚪ Sin usar</span>{% endif %}</td>
        <td>{{ c.expires }}</td><td>{{ c.remaining }}</td>
        <td class="{{ c.css }}">{{ c.status }}</td>
        <td>{% if c.app_seen %}<span class="used">{{ '✅ Instalada' if c.app_installed else '🌐 En navegador' }}</span><br><span class="muted">{{ c.app_seen }}</span>
            {% else %}<span class="unused">❌ No la ha abierto</span><br><a href="{{ c.app_invite }}" target="_blank" rel="noopener noreferrer">Invitar ↗</a>{% endif %}</td>
        <td><a href="{{ c.whatsapp }}" target="_blank" rel="noopener noreferrer">WhatsApp ↗</a></td>
        <td><div class="copy-actions">
          <button type="button" class="small" data-copy="{{ c.code }}" onclick="csCopy(this)">📋 Código</button>
          {% if c.email != '—' %}<button type="button" class="small" data-copy="{{ c.email }}" onclick="csCopy(this)">📧 Correo</button>{% endif %}
          <button type="button" class="small" data-code="{{ c.code }}" data-email="{{ c.email if c.email != '—' else '' }}" data-user="{{ c.username }}" data-plan="{{ c.plan }}" data-expires="{{ c.expires }}" onclick="csCardFrom(this)">🖼️ Imagen</button>
        </div></td>
        <td><form class="renew-form" action="/admin/renew" method="post" onsubmit="return confirm('¿Renovar ' + this.days.value + ' días a {{ c.code }}? Conserva el mismo código, correo y usuario.')"><input type="hidden" name="csrf" value="{{ csrf }}">
          <input type="hidden" name="code" value="{{ c.code }}">
          <input type="number" name="days" value="30" min="1" max="3650" required title="Días a agregar">
          <select name="plan" title="Plan después de renovar">
            {% for p in ['basico','medio','anual','premium_vip'] %}<option value="{{ p }}" {{ 'selected' if p == c.plan }}>{{ {'basico':'Básico','medio':'Medio','anual':'Anual','premium_vip':'Premium VIP'}[p] }}</option>{% endfor %}
          </select>
          <button type="submit" class="small">🔄 Renovar</button>
        </form></td>
        <td><form action="/admin/delete" method="post" onsubmit="return confirm('¿Eliminar este código y revocar su acceso definitivamente?')"><input type="hidden" name="csrf" value="{{ csrf }}">
          <input type="hidden" name="code" value="{{ c.code }}">
          <button type="submit" class="danger small">Eliminar</button>
        </form></td>
      </tr>
      {% else %}<tr><td colspan="15">Todavía no hay códigos.</td></tr>{% endfor %}
    </table></div>
    <p class="muted">WhatsApp abre un mensaje preparado; tú eliges al destinatario y lo envías manualmente.</p>
    <h3 id="pagos">💳 Pagos con código automático</h3>
    <p class="muted">Tarjeta (Stripe): {% if pay_on %}🟢 encendido{% else %}⚪ apagado, falta STRIPE_WEBHOOK_SECRET en Render{% endif %} ·
      Mercado Pago: {% if mp_on %}🟢 encendido{% else %}⚪ apagado, falta MP_ACCESS_TOKEN en Render{% endif %} ·
      Sandbox de Stripe: {% if test_on %}🧪 encendida (solo códigos de PRUEBA, se borran en 24 h){% else %}⚪ apagada{% endif %}.
      El código se crea y se manda solo por correo: <b>no generes otro a mano para estos pagos.</b> La transferencia se sigue activando a mano.</p>
    <div class="table-wrap"><table><tr><th>Fecha</th><th>Medio</th><th>Cliente</th><th>Correo</th><th>Plan</th><th>Pago</th><th>Código</th><th>Estado</th></tr>
      {% for p in pays %}<tr><td>{{ p.when }}</td><td>{% if p.test %}🧪 PRUEBA · {% endif %}{{ p.via }}</td><td>{{ p.name or "—" }}</td><td>{{ p.email or "—" }}</td><td>{{ pay_names.get(p.plan, "—") }}</td>
        <td>${{ "%.2f"|format((p.amount or 0) / 100) }} {{ (p.currency or "")|upper }}</td><td><b>{{ p.code or "—" }}</b></td>
        <td>{% if not p.code %}🔴 Revisar a mano: {{ p.note }}{% elif not p.mail_ok %}🟡 Código {{ p.action }}, pero el correo no salió: mándaselo tú{% else %}🟢 Código {{ p.action }} y enviado{% endif %}</td></tr>
      {% else %}<tr><td colspan="8">Todavía no hay pagos automáticos.</td></tr>{% endfor %}
    </table></div>
    <h4>🔁 Suscripciones (tarjeta y Mercado Pago)</h4>
    <div class="table-wrap"><table><tr><th>Actualizada</th><th>Correo</th><th>Plan</th><th>Código</th><th>Vence</th><th>Estado</th></tr>
      {% for s in subs %}<tr><td>{{ s.when }}</td><td>{% if s.test %}🧪 PRUEBA · {% endif %}{{ s.email or "—" }}</td><td>{{ pay_names.get(s.plan, "—") }}</td>
        <td><b>{{ s.code or "—" }}</b></td><td>{{ s.vence }}</td>
        <td>{% if s.status == "activa" %}🟢 Activa{% elif s.status == "cancelará" %}🟡 Cancelada, sin más cobros{% elif s.status == "cancelada" %}⚪ Terminada{% elif s.status == "cobro_fallido" %}🔴 Cobro rechazado{% else %}{{ s.status }}{% endif %}{% if s.note %}: {{ s.note }}{% endif %}
        <br><small class="muted">{% if s.consent_at %}✔ Aceptó el cobro automático el {{ s.consent_at }}{% else %}Sin registro de aceptación (anterior a la casilla){% endif %}{% if s.folio %} · Folio de cancelación {{ s.folio }}{% endif %}</small>
        {% if s.mp and s.status != "cancelada" and mp_on %}<form action="/admin/mp-cancel" method="post" style="margin-top:6px" onsubmit="return confirm('¿Cancelar la suscripción de Mercado Pago de {{ s.email }}? Ya no se le cobrará; conserva el acceso hasta el fin del periodo que ya pagó.')"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="sub" value="{{ s.sub_id }}"><button type="submit" class="small">Cancelar suscripción</button></form>{% endif %}</td></tr>
      {% else %}<tr><td colspan="6">Todavía no hay suscripciones.</td></tr>{% endfor %}
    </table></div>
    {% if mp_on %}<p class="muted">Revisión diaria de Mercado Pago: {{ mp_daily or "todavía no corre" }}.</p>{% endif %}
    <p class="muted">Tareas automáticas (avisos de renovación): {{ tareas or "todavía no corren" }}.</p>
    <h3 id="pruebas">🎁 Pruebas gratuitas de 24 horas</h3>
    <p class="muted">Códigos generados automáticamente. Se muestran las últimas 500 solicitudes.</p>
    <form action="/admin/invite-trials-all" method="post" style="margin:6px 0 12px" onsubmit="return confirm('¿Mandar la invitación por correo a las pruebas vencidas que todavía no la tienen ({{ trials_to_invite }})? Se mandan hasta 40 por vez.')">
      <input type="hidden" name="csrf" value="{{ csrf }}">
      <button type="submit" class="small" {{ 'disabled' if not trials_to_invite }}>✉️ Invitar a todas las vencidas sin invitar ({{ trials_to_invite }})</button>
      <span class="muted">Les llega un correo invitándolas a activar su membresía y preguntando si algo no les convenció. No se manda a quien ya es miembro.</span>
    </form>
    <div class="table-wrap"><table>
      <tr><th>Correo</th><th>Código</th><th>Registrada (CDMX)</th><th>Vence (CDMX)</th><th>⏳ Tiempo restante</th><th>Estado</th><th>Copiar</th><th>Invitar</th><th>Acción</th></tr>
      {% for t in trials %}
      <tr><td>{{ t.email }}</td><td><code>{{ t.code }}</code></td><td>{{ t.created }}</td>
          <td>{{ t.expires }}</td>
          <td><strong class="cs-admin-trial-timer" data-expiry="{{ t.expires_iso }}" data-active="{{ '1' if t.active else '0' }}">Calculando...</strong>
              <div class="cs-trial-bar"><i></i></div></td>
          <td class="{{ 'active' if t.active else 'expired' }}">{{ '🟢 Activa' if t.active else '⛔ Vencida o inactiva' }}</td>
          <td><div class="copy-actions">
            <button type="button" class="small" data-copy="{{ t.code }}" onclick="csCopy(this)">📋 Código</button>
            <button type="button" class="small" data-copy="{{ t.email }}" onclick="csCopy(this)">📧 Correo</button>
          </div></td>
          <td>{% if t.member %}<span class="active">✅ Ya es miembro</span>
              {% elif t.active %}<span class="muted">En prueba</span>
              {% else %}{% if t.invited %}<span class="muted">📨 Invitada {{ t.invited }}</span><br>{% endif %}
              <form action="/admin/invite-trial" method="post" style="margin-top:4px" onsubmit="return confirm('{{ '¿Volver a mandar' if t.invited else '¿Mandar' }} la invitación por correo a esta persona?')">
                <input type="hidden" name="csrf" value="{{ csrf }}">
                <input type="hidden" name="code" value="{{ t.code }}">
                <button type="submit" class="small">✉️ {{ 'Reenviar' if t.invited else 'Invitar' }}</button>
              </form>{% endif %}</td>
          <td><form action="/admin/delete-trial" method="post" onsubmit="return confirm('¿Eliminar esta prueba gratuita? Su código dejará de funcionar y el correo podrá solicitar otra prueba. Esta acción no se puede deshacer.')">
            <input type="hidden" name="csrf" value="{{ csrf }}">
            <input type="hidden" name="code" value="{{ t.code }}">
            <button type="submit" class="danger small">🗑️ Eliminar</button>
          </form></td></tr>
      {% else %}<tr><td colspan="9">Todavía no hay pruebas gratuitas registradas.</td></tr>{% endfor %}
    </table></div>
    <h3>🛡️ Seguridad</h3>
    <p class="muted">Entradas al panel, contraseñas equivocadas y visitantes frenados por hacer demasiadas peticiones. Hora de CDMX · se conservan 14 días.</p>
    {% if sec_fails >= 5 %}<p class="urgent">⚠️ {{ sec_fails }} contraseñas equivocadas del panel en las últimas 24 horas. Si no fuiste tú, cambia la contraseña.</p>{% endif %}
    <div class="table-wrap"><table>
      <tr><th>Fecha (CDMX)</th><th>Evento</th><th>IP</th><th>Detalle</th></tr>
      {% for e in sec_events %}
      <tr><td>{{ e[0] }}</td><td>{{ {'admin_ok':'✅ Entrada al panel','admin_fallo':'❌ Contraseña equivocada','limite':'⏱️ Demasiadas peticiones','admin_ip':'🚫 IP no permitida'}.get(e[1], e[1]) }}</td>
          <td class="muted">{{ e[2] }}</td><td class="muted">{{ e[3] }}</td></tr>
      {% else %}<tr><td colspan="4">Sin eventos.</td></tr>{% endfor %}
    </table></div>
    <h3>🚫 Intentos de ingreso rechazados</h3>
    <p class="muted">Aquí ves por qué un cliente no pudo entrar: correo distinto, código mal escrito, vencido, etc. Hora de CDMX · se conservan 30 días.</p>
    <div class="table-wrap"><table>
      <tr><th>Fecha (CDMX)</th><th>Código escrito</th><th>Correo escrito</th><th>Correo registrado</th><th>Motivo</th><th>IP</th></tr>
      {% for a in attempts %}
      <tr><td>{{ a[0] }}</td><td><code>{{ a[1] or '—' }}</code></td><td>{{ a[2] or '—' }}</td>
          <td>{% if a[3] %}{{ a[3] }}{% else %}<span class="muted">El código no existe</span>{% endif %}</td>
          <td class="urgent">{{ a[4] }}</td><td class="muted">{{ a[5] }}</td></tr>
      {% else %}<tr><td colspan="6">Sin intentos rechazados.</td></tr>{% endfor %}
    </table></div>
    <h3>Últimos 50 accesos</h3>
    <form action="/admin/clear-usages" method="post" onsubmit="return confirm('¿Borrar TODOS los registros de uso? Esto eliminará también el historial de primera conexión.')"><input type="hidden" name="csrf" value="{{ csrf }}">
      <button class="danger small" type="submit">Vaciar historial de usos</button>
    </form>
    <div class="table-wrap"><table>
      <tr><th>Código</th><th>Correo</th><th>Plan</th><th>Fecha</th><th>Acción</th></tr>
      {% for u in usages %}
      <tr><td>{{ u[1] }}</td><td>{{ u[2] }}</td><td>{{ u[3] }}</td><td>{{ u[4] }}</td>
      <td><form action="/admin/delete-usage" method="post" onsubmit="return confirm('¿Eliminar este registro de uso?')"><input type="hidden" name="csrf" value="{{ csrf }}">
        <input type="hidden" name="id" value="{{ u[0] }}">
        <button type="submit" class="danger small">Eliminar</button>
      </form></td></tr>
      {% else %}<tr><td colspan="5">Sin accesos registrados.</td></tr>{% endfor %}
    </table></div>
    <script>
    function csConfirmExpired(form){
      var t=form.older.options[form.older.selectedIndex].text;
      return confirm('¿Borrar las membresías vencidas ('+t+')'+(form.trials.checked?' y las pruebas gratis vencidas':'')+'?\\n\\nNo se puede deshacer.');
    }
    function csCopy(button){
      var value=button.dataset.copy;
      var original=button.textContent;
      function success(){button.textContent='✓ Copiado';setTimeout(function(){button.textContent=original},1600)}
      if(navigator.clipboard && window.isSecureContext){
        navigator.clipboard.writeText(value).then(success).catch(function(){window.prompt('Copia este dato:',value)});
      }else{window.prompt('Copia este dato:',value)}
    }
    /* barra de tiempo restante */
    (function(){var st=document.createElement('style');st.textContent='.cs-trial-bar{height:5px;border-radius:9px;background:#222;margin-top:6px;overflow:hidden;min-width:120px}.cs-trial-bar i{display:block;height:100%;width:0;border-radius:9px;transition:width .5s}';document.head.appendChild(st);})();
    /* Temporizador visual de pruebas, sin cambiar códigos ni membresías. */
    (function(){
      function draw(){
        document.querySelectorAll('.cs-admin-trial-timer').forEach(function(el){
          if(el.dataset.active!=='1'){el.textContent='⛔ Vencida';return;}
          var until=Date.parse(el.dataset.expiry.trim());
          if(!Number.isFinite(until)){el.textContent='Fecha no disponible';return;}
          var left=Math.max(0,Math.floor((until-Date.now())/1000));
          var bar=el.parentNode.querySelector('.cs-trial-bar i');
          if(!left){el.textContent='⛔ Vencida';if(bar)bar.style.width='0';return;}
          var hh=Math.floor(left/3600),mm=Math.floor(left%3600/60),ss=left%60;
          el.textContent='⏳ '+hh+' h '+String(mm).padStart(2,'0')+' min '+String(ss).padStart(2,'0')+' s';
          var color=left<3600?'#ff7a7a':(left<6*3600?'#ffc35a':'#4ade80');
          el.style.color=color;
          if(bar){bar.style.width=Math.min(100,left/864)+'%';bar.style.background=color;}
        });
      }
      draw();setInterval(draw,1000);
    })();
    </script>
    """ + ACCESS_CARD_JS + """
    </body></html>
    """
    try:
        canva = _canva_status()
    except Exception:
        canva = None
    return render_template_string(html, codes=codes, usages=usages, trials=trials, trials_to_invite=trials_to_invite, attempts=attempts, sec_events=sec_events, sec_fails=sec_fails, csrf=session["admin_csrf"], canva=canva,
                                  pays=(_pay_cleanup_tests(), _pay_recent())[1], subs=_pay_subs(), mp_daily=_mp_daily_last(), tareas=_pay_tasks_last(), pay_on=bool(STRIPE_WEBHOOK_SECRET),
                                  test_on=bool(STRIPE_WEBHOOK_SECRET_TEST), mp_on=bool(MP_ACCESS_TOKEN), pay_names=PAY_NAMES)

@app.route("/admin/generate", methods=["POST"])
def admin_generate():
    denied = _admin_post_guard()
    if denied: return denied
    plan = request.form.get("plan", "basico")
    if plan not in ("basico", "medio", "anual", "premium_vip"):
        return "Plan inválido", 400
    try:
        days = int(request.form.get("days", 30))
        if not 1 <= days <= 3650: raise ValueError()
    except (ValueError, TypeError):
        return "Los días deben estar entre 1 y 3650", 400
    email = request.form.get("email", "").strip()
    username = limpiar_nombre(request.form.get("username", ""))
    if len(username) < 2:
        return "Escribe un nombre de usuario (mínimo 2 caracteres)", 400
    code = ''.join(secrets.choice(ALFABETO_CODIGOS) for _ in range(8))
    code = f"{code[:4]}-{code[4:]}"
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_conn()
    error_msg = ""
    if conn:
        try:
            c = conn.cursor()
            c.execute("INSERT INTO codes (code, plan, days, created_at, email, username) VALUES (%s, %s, %s, %s, %s, %s)",
                      (code, plan, days, now, email or None, username))
            conn.commit()
        except Exception as e:
            error_msg = str(e)
            print("Generate error:", e)
        finally:
            conn.close()
    else:
        error_msg = "No hay conexión a la base de datos"
    canva_msg = ""
    if not error_msg and plan in CANVA_PLANS:
        try:
            taken = _canva_take(code, plan)
            st = _canva_status()
            if taken:
                canva_msg = f"<p style='color:#c4b5fd'>Canva Pro: se descontó 1 lugar. Quedan {st['left']} de {st['total']} en este periodo.</p>"
            else:
                canva_msg = "<p style='color:#fbbf24'>Canva Pro: ya no quedan lugares en este periodo; no se descontó. Se renueva el " + escape(st['resets_at'][:10]) + ".</p>"
        except Exception:
            app.logger.exception("Error en contador Canva")
            canva_msg = "<p style='color:#fbbf24'>Canva Pro: no se pudo actualizar el contador. El código sí se guardó.</p>"
    card_btn = "" if error_msg else (
        '<p><button type="button" id="csCardBtn" style="background:#25d366;color:#fff;border:0;border-radius:10px;'
        'padding:13px 18px;font-size:16px;font-weight:800;cursor:pointer"'
        f' data-code="{escape(code)}" data-email="{escape(email)}" data-user="{escape(username)}" data-plan="{escape(plan)}"'
        f' data-expires="{(datetime.now() + timedelta(days=days)).strftime("%Y-%m-%d")}"'
        ' onclick="csCardFrom(this)">🖼️ Imagen de acceso para el cliente</button></p>')
    return f"""
    <html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head><body style="font-family:Arial;background:#111;color:#eee;padding:40px;text-align:center">
    <h2>{"No se pudo guardar el código" if error_msg else "Código generado"}</h2>
    {"<p style='font-size:28px;font-weight:bold;color:#ec4899'>" + code + "</p>" if not error_msg else ""}
    <p>Usuario: <b>{escape(username)}</b> · Plan: {plan} · Días: {days}</p>
    {"<p style='color:#e63946'>No se pudo guardar el código. Revisa los logs.</p>" if error_msg else "<p style='color:#10b981'>Guardado correctamente</p>"}
    {canva_msg}
    {card_btn}
    <a href="/admin" style="color:#3b82f6">Volver al panel</a>
    """ + ("" if error_msg else ACCESS_CARD_JS + "<script>setTimeout(function(){var b=document.getElementById('csCardBtn');if(b)csCardFrom(b);},150);</script>") + """
    </body></html>
    """


# ===== PRUEBA: separación GPU / Replicate y créditos VIP =====
# Configure GPU_WORKER_URL with a real trusted GPU worker; no CPU fallback is advertised as GPU.
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
import uuid

VIP_PLAN = "premium_vip"
VIP_UPSCALE_CREDIT_LIMIT = 40  # Saldo compartido del estudio VIP (Clarity / Topaz)
GPU_WORKER_URL = os.environ.get("GPU_WORKER_URL", "").rstrip("/")
GPU_WORKER_KEY = os.environ.get("GPU_WORKER_KEY", "")
SESSION_SECRET = os.environ.get("SESSION_SECRET", "")

app.secret_key = SESSION_SECRET
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=True, SESSION_COOKIE_NAME="__Host-cs_admin",
                  SESSION_COOKIE_SAMESITE="Strict", PERMANENT_SESSION_LIFETIME=timedelta(hours=8))

# Contraseña del panel guardada como hash (recomendado). Genérala con:
#   python -c "from werkzeug.security import generate_password_hash as g; print(g('TU-CONTRASEÑA'))"
# y ponla en ADMIN_PASSWORD_HASH en Render. Si existe, ADMIN_PASSWORD ya no se usa.
from werkzeug.security import check_password_hash as _check_pw
ADMIN_PASSWORD_HASH = os.environ.get("ADMIN_PASSWORD_HASH", "").strip()
# Opcional: solo estas IPs pueden abrir el panel (separadas por coma).
ADMIN_ALLOWED_IPS = {x.strip() for x in os.environ.get("ADMIN_ALLOWED_IPS", "").split(",") if x.strip()}
_ADMIN_SECRET_ID = hashlib.sha256((ADMIN_PASSWORD_HASH or ADMIN_PASSWORD or "").encode()).hexdigest()

def _admin_configured():
    return bool((ADMIN_PASSWORD_HASH or ADMIN_PASSWORD) and SESSION_SECRET and len(SESSION_SECRET) >= 32)

def _admin_password_ok(pw):
    if ADMIN_PASSWORD_HASH:
        try:
            return _check_pw(ADMIN_PASSWORD_HASH, pw)
        except Exception:
            return False
    return bool(ADMIN_PASSWORD) and hmac.compare_digest(pw.encode(), ADMIN_PASSWORD.encode())

@app.before_request
def _admin_ip_gate():
    if ADMIN_ALLOWED_IPS and (request.path or "").startswith("/admin") and _ip() not in ADMIN_ALLOWED_IPS:
        _security_event("admin_ip", request.path)
        return "No encontrado", 404

def _admin_authenticated():
    if not _admin_configured():
        return False
    expected = hmac.new(SESSION_SECRET.encode(), _ADMIN_SECRET_ID.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(str(session.get("admin_auth", "")), expected)

def _admin_guard():
    return None if _admin_authenticated() else redirect(url_for("admin_login"))

def _admin_post_guard():
    if not _admin_authenticated():
        return redirect(url_for("admin_login"))
    token = request.form.get("csrf", "")
    expected = session.get("admin_csrf", "")
    if not token or not expected or not hmac.compare_digest(token, expected):
        return "Solicitud no autorizada. Recarga el panel.", 403
    return None

@app.route("/admin/login", methods=["GET", "POST"])
@limiter.limit("5/minute;20/hour", methods=["POST"])
def admin_login():
    if not _admin_configured():
        return "Panel no configurado: revisa ADMIN_PASSWORD_HASH (o ADMIN_PASSWORD) y SESSION_SECRET.", 503
    message = ""
    if request.method == "POST":
        if _admin_password_ok(request.form.get("password", "")[:200]):
            session.clear()
            session.permanent = True
            session["admin_auth"] = hmac.new(SESSION_SECRET.encode(), _ADMIN_SECRET_ID.encode(), hashlib.sha256).hexdigest()
            session["admin_csrf"] = secrets.token_urlsafe(32)
            _security_event("admin_ok", "Entrada al panel")
            return redirect(url_for("admin"), code=303)
        _security_event("admin_fallo", "Contraseña incorrecta en el panel")
        time.sleep(0.8)
        message = "Contraseña incorrecta"
    elif _admin_authenticated():
        return redirect(url_for("admin"))
    return render_template_string("""
    <!doctype html><html lang="es"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Administrador | Cruz Sublime</title>
    <style>
    body{background:#070707;color:#f5f5f5;font-family:system-ui,Arial;min-height:100vh;display:grid;place-items:center;margin:0}
    main{width:min(400px,90vw);background:#151515;border:1px solid #59451f;border-radius:18px;padding:30px;box-sizing:border-box}
    h1{color:#e5bc68;font-size:26px}label{display:block;margin:22px 0 8px}
    input{width:100%;box-sizing:border-box;padding:13px;background:#090909;color:white;border:1px solid #777;border-radius:9px}
    button{margin-top:20px;padding:13px;width:100%;background:#c79b4c;border:0;border-radius:9px;font-weight:bold;cursor:pointer}
    .error{color:#ff9292}
    </style></head><body><main><h1>👑 Cruz Sublime</h1>
    <p>Acceso al generador de códigos</p><p class="error">{{ message }}</p>
    <form method="post" action="{{ url_for('admin_login') }}">
    <label for="password">Contraseña de administrador</label>
    <input id="password" name="password" type="password" required autocomplete="current-password" autofocus>
    <button type="submit">Entrar al panel</button></form></main></body></html>
    """, message=message)

@app.route("/admin/logout", methods=["POST"])
def admin_logout():
    denied = _admin_post_guard()
    if denied: return denied
    session.clear()
    return redirect(url_for("admin_login"), code=303)


def _signer():
    if not SESSION_SECRET or len(SESSION_SECRET) < 32:
        raise RuntimeError("Configure SESSION_SECRET con al menos 32 caracteres")
    return URLSafeTimedSerializer(SESSION_SECRET, salt="cruz-sublime-test-v1")

def _member():
    bearer = request.headers.get("Authorization", "")
    if not bearer.startswith("Bearer "):
        return None
    try:
        identity = _signer().loads(bearer[7:], max_age=60 * 60 * 24)
    except (BadSignature, SignatureExpired, RuntimeError):
        return None
    conn = get_conn()
    if not conn:
        return None
    try:
        with conn.cursor() as c:
            c.execute("SELECT plan,email,days,created_at FROM codes WHERE code=%s", (identity.get("code"),))
            row = c.fetchone()
        if not row or not row[1] or row[1].lower() != identity.get("email", "").lower():
            return None
        expiry = datetime.strptime(row[3], "%Y-%m-%d %H:%M:%S") + timedelta(days=row[2])
        if datetime.now() >= expiry:
            return None
        return {"code": identity["code"], "email": identity["email"], "plan": row[0], "expires": expiry}
    finally:
        conn.close()

_original_verify = verify

def _log_attempt(code, email, message):
    """Guarda un ingreso rechazado. Nunca interrumpe la respuesta al cliente."""
    conn = get_conn()
    if not conn:
        return
    try:
        with conn.cursor() as c:
            c.execute(
                "INSERT INTO login_attempts (code, email, message, ip) VALUES (%s, %s, %s, %s)",
                (normalizar_codigo(code)[:60], str(email or "").strip()[:160],
                 str(message or "Rechazado")[:200], str(_ip() or "")[:60]))
        conn.commit()
    except Exception:
        conn.rollback()
        app.logger.exception("No se pudo registrar el intento fallido")
    finally:
        conn.close()

# La página revisa la sesión desde varias herramientas en cada carga (hasta ~7 llamadas),
# así que el límite deja margen para el uso normal y frena a quien intente adivinar códigos.
@app.route("/api/verify", methods=["POST"], endpoint="verify")
@limiter.limit("30/minute;300/hour")
def _secure_verify():
    result = _original_verify()
    if not hasattr(result, "get_json"):
        return result
    data = result.get_json(silent=True) or {}
    submitted = request.get_json(silent=True) or {}
    if not data.get("valid"):
        _log_attempt(submitted.get("code", ""), submitted.get("user", ""), data.get("message"))
    if data.get("valid"):
        code = normalizar_codigo(submitted.get("code", ""))
        email = str(submitted.get("user", "")).strip().lower()
        conn = get_conn()
        if conn:
            try:
                with conn.cursor() as c:
                    # Claim unbound legacy codes once, atomically; never issue a token for another email.
                    c.execute("UPDATE codes SET email=%s WHERE code=%s AND (email IS NULL OR email='')", (email, code))
                    c.execute("SELECT email FROM codes WHERE code=%s", (code,))
                    row = c.fetchone()
                    if submitted.get("source") == "app" and row and row[0] and row[0].lower() == email:
                        c.execute("""UPDATE codes SET app_first_seen = COALESCE(app_first_seen, NOW()),
                                     app_last_seen = NOW(), app_installed = (app_installed OR %s)
                                     WHERE code = %s""", (bool(submitted.get("installed")), code))
                conn.commit()
                if row and row[0] and row[0].lower() == email:
                    data["token"] = _signer().dumps({"code": code, "email": email})
                    ren = _pay_renewal_info(code)
                    if ren:
                        data["renewal"] = ren
            except Exception:
                conn.rollback()
            finally:
                conn.close()
    return jsonify(data)

def _init_vip():
    conn = get_conn()
    if not conn: return
    try:
        with conn.cursor() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS vip_credit_jobs (
                job_id TEXT PRIMARY KEY, code TEXT NOT NULL, period TEXT NOT NULL,
                status TEXT NOT NULL, result TEXT, created_at TIMESTAMP DEFAULT NOW(),
                prediction_id TEXT
            )""")
            c.execute("ALTER TABLE vip_credit_jobs ADD COLUMN IF NOT EXISTS prediction_id TEXT")
            c.execute("ALTER TABLE vip_credit_jobs ADD COLUMN IF NOT EXISTS credit_cost INTEGER NOT NULL DEFAULT 1")
        conn.commit()
    finally: conn.close()
_init_vip()

def _vip_period(member):
    # Credits reset on newly issued 30-day code; reissuing a code requires verified renewal.
    return member["expires"].strftime("%Y-%m-%d %H:%M:%S")

def _vip_status(member):
    conn = get_conn()
    if not conn: return None
    try:
        with conn.cursor() as c:
            c.execute("SELECT COALESCE(SUM(credit_cost),0) FROM vip_credit_jobs WHERE code=%s AND period=%s AND status IN ('reserved','completed','uncertain')", (member["code"], _vip_period(member)))
            used = c.fetchone()[0]
        return {"max":VIP_UPSCALE_CREDIT_LIMIT,"used":used,"left":max(0,VIP_UPSCALE_CREDIT_LIMIT-used)}
    finally: conn.close()

def _vip_output_url(prediction):
    out = prediction.get("output")
    if isinstance(out, list):
        out = out[0] if out else None
    if isinstance(out, dict):
        out = out.get("image") or out.get("url")
    return out if isinstance(out, str) and out.startswith("http") else None

def _vip_check_job(job_id, status, prediction_id, age_seconds):
    """Pone al día un trabajo pendiente del Mejorador Premium consultando Replicate.
    Así ningún crédito se queda apartado para siempre:
      - Terminó bien  -> 'completed' (se cobra y se guarda el resultado).
      - Falló         -> 'failed' (el crédito regresa solo).
      - Sin id de Replicate tras 10 min, o sigue corriendo tras 30 min -> se cancela y se devuelve.
    Regresa (status, image_url)."""
    if status not in ("reserved", "uncertain"):
        return status, None
    if not prediction_id:
        if age_seconds > 600:
            _job_update(job_id, "failed")
            return "failed", None
        return status, None
    if not REPLICATE_TOKEN:
        return status, None
    try:
        r = requests.get("https://api.replicate.com/v1/predictions/" + prediction_id,
                         headers={"Authorization": "Bearer " + REPLICATE_TOKEN}, timeout=12)
        r.raise_for_status()
        p = r.json()
    except Exception:
        return status, None
    state = p.get("status")
    if state == "succeeded":
        out = _vip_output_url(p)
        if out:
            _job_update(job_id, "completed", out)
            return "completed", out
        _job_update(job_id, "failed")
        return "failed", None
    if state in ("failed", "canceled", "aborted"):
        _job_update(job_id, "failed")
        return "failed", None
    if age_seconds > 1800:
        try:
            requests.post("https://api.replicate.com/v1/predictions/" + prediction_id + "/cancel",
                          headers={"Authorization": "Bearer " + REPLICATE_TOKEN}, timeout=12)
        except Exception:
            pass
        _job_update(job_id, "failed")
        return "failed", None
    return "processing", None

def _vip_reconcile(member, limit=8):
    """Revisa los trabajos pendientes de este miembro antes de mostrar o cobrar créditos."""
    conn = get_conn()
    if not conn:
        return
    try:
        with conn.cursor() as c:
            c.execute("""SELECT job_id, status, prediction_id, EXTRACT(EPOCH FROM (NOW() - created_at))
                         FROM vip_credit_jobs WHERE code=%s AND status IN ('reserved','uncertain')
                         ORDER BY created_at DESC LIMIT %s""", (member["code"], limit))
            rows = c.fetchall()
    except Exception:
        rows = []
    finally:
        conn.close()
    for job_id, status, prediction_id, age in rows:
        try:
            _vip_check_job(job_id, status, prediction_id, float(age or 0))
        except Exception:
            app.logger.exception("No se pudo conciliar el trabajo VIP")

@app.route("/api/vip/credits", methods=["GET"])
def vip_credits():
    member = _member()
    if not member: return jsonify(error="Acceso no autorizado"), 401
    if member["plan"] != VIP_PLAN: return jsonify(error="Solo Premium VIP"), 403
    _vip_reconcile(member)
    return jsonify(_vip_status(member))

@app.route("/api/vip/history", methods=["GET"])
def vip_history():
    """Últimas mejoras del día: así el cliente recupera una imagen aunque haya cerrado la página.
    Los enlaces de Replicate duran 1 hora, por eso solo se entrega la imagen de trabajos recientes."""
    member = _member()
    if not member or member["plan"] != VIP_PLAN:
        return jsonify(error="Acceso no autorizado"), 401
    _vip_reconcile(member)
    conn = get_conn()
    if not conn:
        return jsonify(error="Base de datos no disponible"), 503
    try:
        with conn.cursor() as c:
            c.execute("""SELECT job_id, status, credit_cost, result, EXTRACT(EPOCH FROM (NOW() - created_at))
                         FROM vip_credit_jobs WHERE code=%s AND created_at > NOW() - INTERVAL '24 hours'
                         ORDER BY created_at DESC LIMIT 12""", (member["code"],))
            rows = c.fetchall()
    finally:
        conn.close()
    jobs = []
    for job_id, status, cost, result, age in rows:
        age = float(age or 0)
        jobs.append({"job_id": job_id, "status": "processing" if status in ("reserved", "uncertain") else status,
                     "credits": cost, "minutes_ago": int(age // 60),
                     "image": result if status == "completed" and result and age < 3300 else None})
    return jsonify(jobs=jobs, credits=_vip_status(member))

def _reserve(member, job_id, credit_cost=1):
    conn = get_conn()
    if not conn: return None, "Base de datos no disponible"
    try:
        with conn.cursor() as c:
            c.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (member["code"],))
            c.execute("SELECT status,result FROM vip_credit_jobs WHERE job_id=%s AND code=%s", (job_id, member["code"]))
            prior = c.fetchone()
            if prior:
                conn.commit()
                return ("already_" + prior[0], prior[1]), None
            c.execute("SELECT COALESCE(SUM(credit_cost),0) FROM vip_credit_jobs WHERE code=%s AND period=%s AND status IN ('reserved','completed','uncertain')", (member["code"], _vip_period(member)))
            if c.fetchone()[0] + credit_cost > VIP_UPSCALE_CREDIT_LIMIT:
                conn.commit()
                return None, "Créditos agotados"
            c.execute("INSERT INTO vip_credit_jobs(job_id,code,period,status,credit_cost) VALUES (%s,%s,%s,'reserved',%s)", (job_id,member["code"],_vip_period(member),credit_cost))
        conn.commit()
        return ("reserved", None), None
    except Exception:
        conn.rollback()
        return None, "Error al reservar crédito"
    finally: conn.close()

def _job_update(job_id, status, result=None, prediction_id=None):
    conn = get_conn()
    if not conn: return
    try:
        with conn.cursor() as c:
            c.execute("UPDATE vip_credit_jobs SET status=%s,result=COALESCE(%s,result),prediction_id=COALESCE(%s,prediction_id) WHERE job_id=%s", (status, result, prediction_id, job_id))
        conn.commit()
    finally: conn.close()

# ===== Mejora en la nube (Real-ESRGAN) para planes basico / medio / anual =====
# 50 mejoras por correo al mes. Se cobra al iniciar y se devuelve si Replicate falla.
# Los códigos de prueba gratis no reciben token, así que no gastan Replicate.
BASIC_CLOUD_LIMIT = int(os.environ.get("BASIC_CLOUD_LIMIT", "50"))
BASIC_CLOUD_PLANS = ("basico", "medio", "anual")
# Dic 2026: la mejora en la nube quedó solo para Premium VIP (Clarity / Topaz). Los demás planes mejoran en su computadora.
# No afecta al Removedor de fondo. Para volver a abrirla: BASIC_CLOUD_ENABLED=1 en Render.
BASIC_CLOUD_ENABLED = os.environ.get("BASIC_CLOUD_ENABLED", "0") == "1"
_ESRGAN = {"version": os.environ.get("REPLICATE_ESRGAN_VERSION", "").strip()}

def _esrgan_version():
    """Usa REPLICATE_ESRGAN_VERSION si existe; si no, pide a Replicate la versión más reciente."""
    if _ESRGAN["version"]:
        return _ESRGAN["version"]
    r = requests.get("https://api.replicate.com/v1/models/nightmareai/real-esrgan",
                     headers={"Authorization": "Bearer " + REPLICATE_TOKEN}, timeout=12)
    r.raise_for_status()
    version = (r.json().get("latest_version") or {}).get("id")
    if version:
        _ESRGAN["version"] = version
    return version

def _cloud_db(work):
    conn = get_conn()
    if not conn:
        raise RuntimeError("Base de datos no disponible")
    try:
        with conn.cursor() as c:
            result = work(c)
        conn.commit()
        return result
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def _init_cloud():
    def work(c):
        c.execute("""CREATE TABLE IF NOT EXISTS cloud_upscale_monthly (
            email TEXT NOT NULL, month TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (email, month))""")
        c.execute("""CREATE TABLE IF NOT EXISTS cloud_upscale_jobs (
            prediction_id TEXT PRIMARY KEY, email TEXT NOT NULL, month TEXT NOT NULL,
            status TEXT NOT NULL, created_at TIMESTAMP DEFAULT NOW())""")
    try:
        _cloud_db(work)
    except Exception as e:
        print("Cloud init:", type(e).__name__)
_init_cloud()

def _cloud_member():
    member = _member()
    if not member:
        return None, (jsonify(error="Inicia sesión con tu código para usar la mejora en la nube"), 401)
    if member["plan"] not in BASIC_CLOUD_PLANS:
        return None, (jsonify(error="Tu plan usa el Estudio Premium VIP"), 403)
    return member, None

def _cloud_used(email, month):
    def work(c):
        c.execute("SELECT used FROM cloud_upscale_monthly WHERE email=%s AND month=%s", (email, month))
        row = c.fetchone()
        return row[0] if row else 0
    return _cloud_db(work)

def _cloud_info(used):
    return {"max": BASIC_CLOUD_LIMIT, "used": used, "left": max(0, BASIC_CLOUD_LIMIT - used)}

def _cloud_refund(email, month):
    _cloud_db(lambda c: c.execute(
        "UPDATE cloud_upscale_monthly SET used = GREATEST(used - 1, 0) WHERE email=%s AND month=%s",
        (email, month)))

@app.route("/api/cloud/credits", methods=["GET"])
def cloud_credits():
    member, error = _cloud_member()
    if error:
        return error
    try:
        return jsonify(_cloud_info(_cloud_used(member["email"].lower(), datetime.now().strftime("%Y-%m"))))
    except Exception:
        return jsonify(error="No se pudo consultar tu saldo"), 503

@app.route("/api/cloud/upscale", methods=["POST"])
def cloud_upscale():
    member, error = _cloud_member()
    if error:
        return error
    if not BASIC_CLOUD_ENABLED:
        return jsonify(error="La mejora ahora se hace en tu computadora, gratis y sin límite. Recarga la página para verla."), 403
    if not REPLICATE_TOKEN:
        return jsonify(error="Mejora en la nube no configurada"), 503
    data = request.get_json(silent=True) or {}
    img = data.get("image")
    if not isinstance(img, str) or not img or len(img) > 16_000_000:
        return jsonify(error="Imagen faltante o demasiado grande (máximo 8 MB)"), 400
    image_uri = img if img.startswith("data:") else "data:image/png;base64," + img
    try:
        w, h = Image.open(io.BytesIO(base64.b64decode(image_uri.split(",", 1)[-1]))).size
    except Exception:
        return jsonify(error="No se pudo leer la imagen"), 400
    if max(w, h) > 2000:
        return jsonify(error="La imagen mide más de 2000 px por lado; ya tiene buena resolución o usa el mejorador local"), 400
    scale = 4 if max(w, h) <= 1000 else 2
    email, month = member["email"].lower(), datetime.now().strftime("%Y-%m")

    def reserve(c):
        c.execute("""INSERT INTO cloud_upscale_monthly (email, month, used) VALUES (%s, %s, 1)
                     ON CONFLICT (email, month) DO UPDATE SET used = cloud_upscale_monthly.used + 1
                     WHERE cloud_upscale_monthly.used < %s RETURNING used""",
                  (email, month, BASIC_CLOUD_LIMIT))
        row = c.fetchone()
        return row[0] if row else None
    try:
        used = _cloud_db(reserve)
    except Exception:
        return jsonify(error="No se pudo reservar tu mejora; intenta de nuevo"), 503
    if used is None:
        return jsonify(error="Ya usaste tus %d mejoras en la nube de este mes" % BASIC_CLOUD_LIMIT,
                       credits=_cloud_info(BASIC_CLOUD_LIMIT)), 402
    try:
        version = _esrgan_version()
        if not version:
            raise RuntimeError("Sin versión")
        r = requests.post("https://api.replicate.com/v1/predictions", timeout=30,
                          headers={"Authorization": "Bearer " + REPLICATE_TOKEN, "Content-Type": "application/json"},
                          json={"version": version, "input": {"image": image_uri, "scale": scale, "face_enhance": False}})
        r.raise_for_status()
        prediction_id = r.json()["id"]
        _cloud_db(lambda c: c.execute(
            "INSERT INTO cloud_upscale_jobs (prediction_id, email, month, status) VALUES (%s, %s, %s, 'running')",
            (prediction_id, email, month)))
    except Exception as e:
        print("Cloud upscale start:", type(e).__name__)
        try:
            _cloud_refund(email, month)
        except Exception:
            pass
        return jsonify(error="No se pudo iniciar la mejora; no se descontó"), 502
    return jsonify(job_id=prediction_id, scale=scale, credits=_cloud_info(used)), 202

@app.route("/api/cloud/job/<prediction_id>", methods=["GET"])
def cloud_job(prediction_id):
    member, error = _cloud_member()
    if error:
        return error
    if not re.fullmatch(r"[A-Za-z0-9]{8,64}", prediction_id or ""):
        return jsonify(error="Trabajo no válido"), 400
    email = member["email"].lower()

    def find(c):
        c.execute("SELECT month, status FROM cloud_upscale_jobs WHERE prediction_id=%s AND email=%s",
                  (prediction_id, email))
        return c.fetchone()
    try:
        job = _cloud_db(find)
    except Exception:
        return jsonify(status="processing"), 202
    if not job:
        return jsonify(error="Trabajo no encontrado"), 404
    month = job[0]
    try:
        p = requests.get("https://api.replicate.com/v1/predictions/" + prediction_id,
                         headers={"Authorization": "Bearer " + REPLICATE_TOKEN}, timeout=12).json()
    except Exception:
        return jsonify(status="processing"), 202
    state = p.get("status")
    if state == "succeeded":
        out = p.get("output")
        out = out[0] if isinstance(out, list) and out else out
        if isinstance(out, str):
            _cloud_db(lambda c: c.execute(
                "UPDATE cloud_upscale_jobs SET status='completed' WHERE prediction_id=%s", (prediction_id,)))
            return jsonify(status="completed", image=out, credits=_cloud_info(_cloud_used(email, month)))
        state = "failed"
    if state in ("failed", "canceled"):
        def mark_failed(c):
            c.execute("UPDATE cloud_upscale_jobs SET status='failed' WHERE prediction_id=%s AND status='running' RETURNING 1",
                      (prediction_id,))
            return c.fetchone()
        if _cloud_db(mark_failed):
            _cloud_refund(email, month)
        return jsonify(status="failed", error="La mejora no se completó; tu mejora se devolvió",
                       credits=_cloud_info(_cloud_used(email, month)))
    return jsonify(status="processing"), 202



# ===== Removedor de fondo con Bria (planes basico / medio / anual) =====
# 50 recortes por correo al mes. Se descuenta al iniciar y se devuelve si Replicate falla.
# Premium VIP usa su propio Removedor VIP; las pruebas gratis no reciben token.
BASIC_BG_LIMIT = int(os.environ.get("BASIC_BG_LIMIT", "50"))
BASIC_BG_MODEL = (os.environ.get("REPLICATE_BG_VERSION") or "bria/remove-background").strip()

def _init_basic_bg():
    def work(c):
        c.execute("""CREATE TABLE IF NOT EXISTS basic_bg_monthly (
            email TEXT NOT NULL, month TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (email, month))""")
        c.execute("""CREATE TABLE IF NOT EXISTS basic_bg_jobs (
            prediction_id TEXT PRIMARY KEY, email TEXT NOT NULL, month TEXT NOT NULL,
            status TEXT NOT NULL, result TEXT, created_at TIMESTAMP DEFAULT NOW())""")
    try:
        _cloud_db(work)
    except Exception as e:
        print("Basic bg init:", type(e).__name__)
_init_basic_bg()

def _bg_member():
    member = _member()
    if not member:
        return None, (jsonify(error="Inicia sesión con tu código y correo para usar la IA profesional"), 401)
    # Premium VIP también puede usarlo: se descuenta de sus 50 créditos del Removedor VIP (no recibe recortes extra).
    if member["plan"] not in BASIC_CLOUD_PLANS and member["plan"] != VIP_PLAN:
        return None, (jsonify(error="Tu plan no incluye la IA profesional"), 403)
    return member, None

def _bg_used(email, month):
    def work(c):
        c.execute("SELECT used FROM basic_bg_monthly WHERE email=%s AND month=%s", (email, month))
        row = c.fetchone()
        return row[0] if row else 0
    return _cloud_db(work)

def _bg_info(used):
    return {"max": BASIC_BG_LIMIT, "used": used, "left": max(0, BASIC_BG_LIMIT - used)}

def _bg_credits_for(member, month=None):
    if member["plan"] == VIP_PLAN:
        b = _bg_balance(member) or {"max": 50, "used": 0, "pending": 0, "left": 0}
        b = dict(b); b["vip"] = True
        return b
    return _bg_info(_bg_used(member["email"].lower(), month or datetime.now().strftime("%Y-%m")))

def _bg_refund(email, month):
    _cloud_db(lambda c: c.execute(
        "UPDATE basic_bg_monthly SET used = GREATEST(used - 1, 0) WHERE email=%s AND month=%s", (email, month)))

@app.route("/api/bg/credits", methods=["GET"])
def basic_bg_credits():
    member, error = _bg_member()
    if error:
        return error
    try:
        return jsonify(_bg_credits_for(member))
    except Exception:
        return jsonify(error="No se pudo consultar tu saldo"), 503

@app.route("/api/bg/remove", methods=["POST"])
@limiter.limit("20/minute;200/day")
def basic_bg_remove():
    member, error = _bg_member()
    if error:
        return error
    if not REPLICATE_TOKEN:
        return jsonify(error="La IA profesional no está configurada en el servidor"), 503
    data = request.get_json(silent=True) or {}
    img = data.get("image")
    if not isinstance(img, str) or len(img) > 16_000_000 or not img.startswith(
            ("data:image/png;base64,", "data:image/jpeg;base64,", "data:image/webp;base64,")):
        return jsonify(error="Imagen inválida o demasiado grande (máximo 8 MB)"), 400
    try:
        raw = base64.b64decode(img.split(",", 1)[1], validate=True)
        if len(raw) > 8 * 1024 * 1024:
            raise ValueError()
        with Image.open(io.BytesIO(raw)) as im:
            im.verify()
    except Exception:
        return jsonify(error="Archivo de imagen inválido"), 400
    email, month = member["email"].lower(), datetime.now().strftime("%Y-%m")
    vip_job = None
    if member["plan"] == VIP_PLAN:
        vip_job = str(uuid.uuid4())
        reservation, err = _bg_reserve(member, vip_job)
        if err:
            return jsonify(error=("Ya usaste los 50 créditos de tu Removedor VIP de este periodo. «Fondo de color» sigue siendo gratis."
                                  if "agotados" in err else err), credits=_bg_credits_for(member)), (402 if "agotados" in err else 503)
        month = "vip:" + vip_job

    def reserve(c):
        c.execute("""INSERT INTO basic_bg_monthly (email, month, used) VALUES (%s, %s, 1)
                     ON CONFLICT (email, month) DO UPDATE SET used = basic_bg_monthly.used + 1
                     WHERE basic_bg_monthly.used < %s RETURNING used""",
                  (email, month, BASIC_BG_LIMIT))
        row = c.fetchone()
        return row[0] if row else None
    try:
        used = 0 if vip_job else _cloud_db(reserve)
    except Exception:
        return jsonify(error="No se pudo reservar tu recorte; intenta de nuevo"), 503
    if used is None:
        return jsonify(error="Ya usaste tus %d recortes con IA profesional de este mes. «Fondo de color» sigue siendo gratis." % BASIC_BG_LIMIT,
                       credits=_bg_info(BASIC_BG_LIMIT)), 402
    headers = {"Authorization": "Bearer " + REPLICATE_TOKEN, "Content-Type": "application/json"}
    try:
        if "/" in BASIC_BG_MODEL and ":" not in BASIC_BG_MODEL:
            url = "https://api.replicate.com/v1/models/" + BASIC_BG_MODEL + "/predictions"
            payload = {"input": {"image": img, "preserve_alpha": True}}
        else:
            url = "https://api.replicate.com/v1/predictions"
            payload = {"version": BASIC_BG_MODEL.split(":")[-1], "input": {"image": img}}
        r = requests.post(url, headers=headers, json=payload, timeout=30)
        r.raise_for_status()
        prediction_id = r.json()["id"]
        _cloud_db(lambda c: c.execute(
            "INSERT INTO basic_bg_jobs (prediction_id, email, month, status) VALUES (%s, %s, %s, 'running')",
            (prediction_id, email, month)))
        if vip_job:
            _bg_update(vip_job, "reserved", prediction_id=prediction_id)
    except Exception as e:
        print("Basic bg start:", type(e).__name__)
        try:
            if vip_job:
                _bg_update(vip_job, "failed")
            else:
                _bg_refund(email, month)
        except Exception:
            pass
        return jsonify(error="No se pudo iniciar el recorte; no se descontó"), 502
    return jsonify(job_id=prediction_id, credits=_bg_credits_for(member) if vip_job else _bg_info(used)), 202

def _bg_result_url(prediction):
    out = prediction.get("output")
    if isinstance(out, list):
        out = out[0] if out else None
    if isinstance(out, dict):
        out = out.get("image") or out.get("url")
    return out if isinstance(out, str) and out.startswith("https://") else None

@app.route("/api/bg/job/<prediction_id>", methods=["GET"])
def basic_bg_job(prediction_id):
    member, error = _bg_member()
    if error:
        return error
    if not re.fullmatch(r"[A-Za-z0-9]{8,64}", prediction_id or ""):
        return jsonify(error="Trabajo no válido"), 400
    email = member["email"].lower()
    try:
        job = _cloud_db(lambda c: (c.execute(
            "SELECT month, status FROM basic_bg_jobs WHERE prediction_id=%s AND email=%s",
            (prediction_id, email)), c.fetchone())[1])
    except Exception:
        return jsonify(status="processing"), 202
    if not job:
        return jsonify(error="Trabajo no encontrado"), 404
    month, status = job
    vip_job = month[4:] if month.startswith("vip:") else None
    credits = lambda: _bg_credits_for(member, None if vip_job else month)
    if status == "completed":
        return jsonify(status="completed", credits=credits())
    if status == "failed":
        return jsonify(status="failed", error="El recorte no se completó; tu recorte se devolvió",
                       credits=credits())
    try:
        p = requests.get("https://api.replicate.com/v1/predictions/" + prediction_id,
                         headers={"Authorization": "Bearer " + REPLICATE_TOKEN}, timeout=12).json()
    except Exception:
        return jsonify(status="processing"), 202
    state = p.get("status")
    if state == "succeeded":
        out = _bg_result_url(p)
        if out:
            _cloud_db(lambda c: c.execute(
                "UPDATE basic_bg_jobs SET status='completed', result=%s WHERE prediction_id=%s", (out, prediction_id)))
            if vip_job:
                _bg_update(vip_job, "completed", result=out)
            return jsonify(status="completed", credits=credits())
        state = "failed"
    if state in ("failed", "canceled"):
        def mark_failed(c):
            c.execute("UPDATE basic_bg_jobs SET status='failed' WHERE prediction_id=%s AND status='running' RETURNING 1",
                      (prediction_id,))
            return c.fetchone()
        if _cloud_db(mark_failed):
            if vip_job:
                _bg_update(vip_job, "failed")
            else:
                _bg_refund(email, month)
        return jsonify(status="failed", error="El recorte no se completó; tu recorte se devolvió",
                       credits=credits())
    return jsonify(status="processing", phase=state or "processing"), 202

@app.route("/api/bg/result/<prediction_id>", methods=["GET"])
def basic_bg_result(prediction_id):
    """Entrega el PNG desde este servidor para que la página pueda editarlo (evita bloqueos de CORS)."""
    member, error = _bg_member()
    if error:
        return error
    if not re.fullmatch(r"[A-Za-z0-9]{8,64}", prediction_id or ""):
        return jsonify(error="Trabajo no válido"), 400
    try:
        row = _cloud_db(lambda c: (c.execute(
            "SELECT result FROM basic_bg_jobs WHERE prediction_id=%s AND email=%s AND status='completed'",
            (prediction_id, member["email"].lower())), c.fetchone())[1])
    except Exception:
        return jsonify(error="Base de datos no disponible"), 503
    if not row or not row[0]:
        return jsonify(error="Resultado no disponible"), 404
    from urllib.parse import urlparse
    host = (urlparse(row[0]).hostname or "").lower()
    if not (host == "replicate.delivery" or host.endswith(".replicate.delivery")):
        return jsonify(error="Origen de resultado no permitido"), 400
    try:
        r = requests.get(row[0], timeout=30)
        r.raise_for_status()
    except Exception:
        return jsonify(error="El resultado ya no está disponible; vuelve a procesar"), 502
    if len(r.content) > 60 * 1024 * 1024:
        return jsonify(error="Resultado demasiado grande"), 502
    from flask import Response
    resp = Response(r.content, mimetype=r.headers.get("Content-Type", "image/png").split(";")[0])
    resp.headers["Cache-Control"] = "private, no-store"
    return resp

def _process_trial(kind):
    member = _member()
    if not member: return jsonify(error="Inicia sesión con tu código"), 401
    data = request.get_json(silent=True) or {}
    img = data.get("image")
    if not isinstance(img,str) or not img or len(img) > 16_000_000:
        return jsonify(error="Imagen faltante o demasiado grande"), 400
    if member["plan"] != VIP_PLAN:
        if not GPU_WORKER_URL or not GPU_WORKER_KEY:
            return jsonify(error="GPU pendiente de configurar; no se consumió Replicate"), 503
        try:
            r = requests.post(GPU_WORKER_URL + "/" + kind, json={"image":img},
                headers={"Authorization":"Bearer " + GPU_WORKER_KEY},timeout=150)
            r.raise_for_status()
            output = r.json()
            if not output.get("image"): raise ValueError("GPU sin imagen de salida")
            return jsonify(image=output["image"],processor="gpu")
        except Exception:
            return jsonify(error="El servicio GPU no respondió correctamente"), 502
    # Retratos usan Topaz; Clarity conserva exactamente su configuración previa.
    mode = data.get("mode", "detalle") if kind == "upscale" else "detalle"
    if mode not in ("detalle", "retrato"):
        return jsonify(error="Modo de mejora no válido"), 400
    is_topaz = kind == "upscale" and mode == "retrato"
    credit_cost = 2 if is_topaz else 1
    job_id = str(data.get("job_id", ""))
    try: uuid.UUID(job_id)
    except (ValueError,AttributeError): return jsonify(error="Se requiere job_id UUID para evitar doble cobro"), 400
    # Antes de apartar, libera los créditos de trabajos viejos que fallaron o se quedaron colgados.
    _vip_reconcile(member)
    reservation, error = _reserve(member, job_id, credit_cost)
    if error: return jsonify(error=error), 402 if error == "Créditos agotados" else 503
    state, prior_result = reservation
    if state in ("completed", "already_completed"): return jsonify(image=prior_result, credits=_vip_status(member), processor="replicate")
    if state in ("uncertain", "failed", "already_reserved", "already_uncertain", "already_failed"):
        return jsonify(error="Consulta soporte para reconciliar el trabajo anterior"), 409
    # A concurrent retry of an existing reserved job must not start a second prediction.
    # For production, use a durable worker queue; synchronous demo marks ambiguous failures uncertain.
    try:
        if not REPLICATE_TOKEN:
            _job_update(job_id, "failed")
            return jsonify(error="Replicate no configurado; crédito liberado"), 503
        image_uri = img if img.startswith("data:") else "data:image/png;base64," + img
        headers = {"Authorization":"Bearer " + REPLICATE_TOKEN, "Content-Type":"application/json"}
        version = ("topazlabs/image-upscale" if is_topaz else os.environ.get("REPLICATE_UPSCALE_VERSION")) if kind == "upscale" else os.environ.get("REPLICATE_HALFTONE_VERSION", "aa0216c7968dd050f73f3f3d5eee023c07bc5d265cb06b44c6dd94fb31ce973b")
        if not version:
            _job_update(job_id, "failed")
            return jsonify(error="Falta REPLICATE_UPSCALE_VERSION; crédito liberado"), 503
        inputs = {"image": image_uri}
        if is_topaz:
            # Fotos pequeñas -> Low Resolution V2; fotos medianas/grandes -> High Fidelity V2
            # (respeta mejor los rasgos). Creatividad facial en 0 para NO inventar rostros.
            try:
                raw = base64.b64decode(image_uri.split(",", 1)[-1])
                w, h = Image.open(io.BytesIO(raw)).size
            except Exception:
                w = h = 0
            small = 0 < min(w, h) < 700
            factor = "4x" if max(w, h) <= 1500 else "2x"
            inputs.update({
                "enhance_model": "Low Resolution V2" if small else "High Fidelity V2",
                "upscale_factor": factor,
                "output_format": "png",
                "face_enhancement": True,
                "subject_detection": "Foreground",
                "face_enhancement_strength": 0.45,
                "face_enhancement_creativity": 0,
            })
        elif kind == "upscale":
            # Ajustes aprobados en la prueba visual de Clarity para diseños y letras.
            inputs.update({
                "scale_factor": 3,
                # Creatividad baja = Clarity no "re-dibuja" ojos, bocas ni letras.
                "creativity": 0.12,
                "resemblance": 1.5,
                "num_inference_steps": 18,
            })
        if kind == "halftone": inputs["halftone_only"] = True
        r = requests.post(("https://api.replicate.com/v1/models/topazlabs/image-upscale/predictions" if is_topaz else "https://api.replicate.com/v1/predictions"), headers=headers, json=({"input":inputs} if is_topaz else {"version":version,"input":inputs}),timeout=30)
        if r.status_code not in (200, 201):
            _job_update(job_id, "failed")
            return jsonify(error="Replicate rechazó el trabajo; crédito liberado"), 502
        prediction = r.json()
        url = prediction.get("urls",{}).get("get")
        if not url or not prediction.get("id"):
            _job_update(job_id, "uncertain")
            return jsonify(error="No se pudo verificar el identificador del trabajo"), 502
        _job_update(job_id, "reserved", prediction_id=prediction["id"])
        # No esperamos aquí: Render queda libre y la página consulta /api/vip/jobs/<job_id>.
        return jsonify(status="processing", job_id=job_id,
                       credits=_vip_status(member)), 202
    except Exception:
        _job_update(job_id,"uncertain")
        return jsonify(error="No se pudo confirmar el resultado; crédito reservado para conciliación"),502

# Rutas que conectan el estudio Premium VIP con el procesador existente.
@app.route("/api/vip/upscale", methods=["POST"])
def vip_upscale():
    return _process_trial("upscale")

@app.route("/api/vip/halftone", methods=["POST"])
def vip_halftone():
    return _process_trial("halftone")

@app.route("/api/vip/jobs/<job_id>", methods=["GET"])
def vip_job_status(job_id):
    """Reconciles a pending Replicate job without charging a second credit."""
    member = _member()
    if not member or member["plan"] != VIP_PLAN:
        return jsonify(error="Acceso no autorizado"), 401
    try:
        uuid.UUID(job_id)
    except ValueError:
        return jsonify(error="ID inválido"), 400
    conn = get_conn()
    if not conn:
        return jsonify(error="Base de datos no disponible"), 503
    try:
        with conn.cursor() as c:
            c.execute("""SELECT status,result,prediction_id,EXTRACT(EPOCH FROM (NOW() - created_at))
                         FROM vip_credit_jobs WHERE job_id=%s AND code=%s""", (job_id, member["code"]))
            job = c.fetchone()
    finally:
        conn.close()
    if not job:
        return jsonify(error="Trabajo no encontrado"), 404
    status, result, prediction_id, age = job
    if status == "completed":
        return jsonify(status="completed", image=result, credits=_vip_status(member))
    if status == "failed":
        return jsonify(status="failed", error="La mejora no se completó; tu crédito se devolvió", credits=_vip_status(member))
    status, image = _vip_check_job(job_id, status, prediction_id, float(age or 0))
    if status == "completed":
        return jsonify(status="completed", image=image, credits=_vip_status(member))
    if status == "failed":
        return jsonify(status="failed", error="La mejora no se completó; tu crédito se devolvió", credits=_vip_status(member))
    return jsonify(status="processing", credits=_vip_status(member)), 202


# ===== REMOVEDOR VIP: 50 créditos INDEPENDIENTES del Mejorador =====
# Configurar REPLICATE_BG_VERSION=bria/remove-background para BRIA oficial,
# o un identificador de versión de otro modelo que acepte input.image.
# No se realizan predicciones si falta esa configuración.
def _init_bg_vip():
    conn = get_conn()
    if not conn: return
    try:
        with conn.cursor() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS vip_bg_jobs (
                job_id TEXT PRIMARY KEY, code TEXT NOT NULL, period TEXT NOT NULL,
                status TEXT NOT NULL, result TEXT, prediction_id TEXT,
                created_at TIMESTAMP DEFAULT NOW()
            )""")
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally: conn.close()
_init_bg_vip()

def _bg_balance(member):
    conn = get_conn()
    if not conn: return None
    try:
        with conn.cursor() as c:
            c.execute("""SELECT COUNT(*) FILTER (WHERE status='completed'),
                       COUNT(*) FILTER (WHERE status IN ('reserved','uncertain'))
                       FROM vip_bg_jobs WHERE code=%s AND period=%s""",
                      (member['code'], _vip_period(member)))
            used,pending = c.fetchone()
        return {'max':50,'used':used,'pending':pending,'left':max(0,50-used-pending)}
    finally: conn.close()

@app.route('/api/vip/background/credits', methods=['GET'])
def vip_bg_credits():
    member=_member()
    if not member or member['plan'] != VIP_PLAN: return jsonify(error='Acceso exclusivo Premium VIP'),401
    balance=_bg_balance(member)
    return jsonify(balance) if balance is not None else (jsonify(error='Base de datos no disponible'),503)

def _bg_reserve(member, job_id):
    conn=get_conn()
    if not conn: return None,'Base de datos no disponible'
    try:
        with conn.cursor() as c:
            c.execute('SELECT pg_advisory_xact_lock(hashtext(%s))',(member['code']+'-bg',))
            c.execute('SELECT status,result FROM vip_bg_jobs WHERE job_id=%s AND code=%s',(job_id,member['code']))
            prior=c.fetchone()
            if prior:
                conn.commit()
                return ('already_'+prior[0],prior[1]),None
            c.execute("""SELECT COUNT(*) FROM vip_bg_jobs WHERE code=%s AND period=%s
                         AND status IN ('reserved','uncertain','completed')""",
                      (member['code'],_vip_period(member)))
            if c.fetchone()[0]>=50:
                conn.commit()
                return None,'Créditos del removedor agotados'
            c.execute("""INSERT INTO vip_bg_jobs(job_id,code,period,status)
                         VALUES (%s,%s,%s,'reserved')""",(job_id,member['code'],_vip_period(member)))
        conn.commit()
        return ('reserved',None),None
    except Exception:
        conn.rollback()
        return None,'No se pudo reservar crédito'
    finally: conn.close()

def _bg_update(job_id,status,result=None,prediction_id=None):
    conn=get_conn()
    if not conn: return
    try:
        with conn.cursor() as c:
            c.execute("""UPDATE vip_bg_jobs SET status=%s,result=COALESCE(%s,result),
                         prediction_id=COALESCE(%s,prediction_id) WHERE job_id=%s""",
                      (status,result,prediction_id,job_id))
        conn.commit()
    finally: conn.close()

def _bg_output(prediction):
    output=prediction.get('output')
    if isinstance(output,list): output=output[0] if output else None
    if isinstance(output,dict): output=output.get('image') or output.get('url')
    return output if isinstance(output,str) and output.startswith('https://') else None

@app.route('/api/vip/background/remove', methods=['POST'])
def vip_bg_remove():
    member=_member()
    if not member or member['plan']!=VIP_PLAN: return jsonify(error='Inicia sesión Premium VIP'),401
    version=os.environ.get('REPLICATE_BG_VERSION','').strip()
    if not REPLICATE_TOKEN or not version:
        return jsonify(error='El Removedor VIP aún no está configurado en el servidor'),503
    data=request.get_json(silent=True) or {}
    img=data.get('image')
    if not isinstance(img,str) or len(img)>16_000_000 or not img.startswith(('data:image/png;base64,','data:image/jpeg;base64,','data:image/webp;base64,')):
        return jsonify(error='Imagen inválida o demasiado grande (máximo 8 MB)'),400
    try:
        raw=base64.b64decode(img.split(',',1)[1],validate=True)
        if len(raw)>8*1024*1024: raise ValueError()
        with Image.open(io.BytesIO(raw)) as im:
            im.verify()
    except Exception:
        return jsonify(error='Archivo de imagen inválido'),400
    job_id=str(data.get('job_id',''))
    try: uuid.UUID(job_id)
    except (ValueError,AttributeError): return jsonify(error='Identificador de trabajo inválido'),400
    reservation,error=_bg_reserve(member,job_id)
    if error: return jsonify(error=error),402 if 'agotados' in error else 503
    state,prior=reservation
    if state=='already_completed': return jsonify(image=prior,credits=_bg_balance(member))
    if state!='reserved': return jsonify(error='Trabajo existente: consulta su estado antes de repetir'),409
    headers={'Authorization':'Bearer '+REPLICATE_TOKEN,'Content-Type':'application/json'}
    try:
        # Los modelos oficiales de Replicate usan una ruta propia, sin version hash.
        if version == 'bria/remove-background':
            prediction_url='https://api.replicate.com/v1/models/bria/remove-background/predictions'
            payload={'input':{'image':img,'preserve_alpha':True}}
        else:
            # Compatibilidad con versiones hash de otros modelos.
            prediction_url='https://api.replicate.com/v1/predictions'
            payload={'version':version,'input':{'image':img}}
        r=requests.post(prediction_url,headers=headers,json=payload,timeout=30)
        if r.status_code not in (200,201):
            _bg_update(job_id,'failed')
            return jsonify(error='Replicate rechazó el trabajo; crédito liberado'),502
        pred=r.json()
        if not pred.get('id'):
            _bg_update(job_id,'uncertain')
            return jsonify(error='No se pudo confirmar el trabajo; consulta soporte'),502
        _bg_update(job_id,'reserved',prediction_id=pred['id'])
        return jsonify(status='processing',job_id=job_id,credits=_bg_balance(member)),202
    except requests.RequestException:
        _bg_update(job_id,'uncertain')
        return jsonify(error='No se confirmó el envío. Crédito reservado para revisión; no vuelvas a procesar'),502

@app.route('/api/vip/background/job/<job_id>',methods=['GET'])
def vip_bg_job(job_id):
    member=_member()
    if not member or member['plan']!=VIP_PLAN: return jsonify(error='Acceso no autorizado'),401
    try: uuid.UUID(job_id)
    except ValueError: return jsonify(error='ID inválido'),400
    conn=get_conn()
    if not conn: return jsonify(error='Base de datos no disponible'),503
    try:
        with conn.cursor() as c:
            c.execute('SELECT status,result,prediction_id FROM vip_bg_jobs WHERE job_id=%s AND code=%s',(job_id,member['code']))
            row=c.fetchone()
    finally: conn.close()
    if not row: return jsonify(error='Trabajo no encontrado'),404
    state,result,prediction_id=row
    if state=='completed': return jsonify(status='completed',image=result,credits=_bg_balance(member))
    if state=='failed': return jsonify(status='failed',credits=_bg_balance(member))
    if not prediction_id: return jsonify(status='uncertain',error='Consulta soporte antes de repetir'),202
    try:
        r=requests.get('https://api.replicate.com/v1/predictions/'+prediction_id,
                       headers={'Authorization':'Bearer '+REPLICATE_TOKEN},timeout=15)
        r.raise_for_status()
        pred=r.json()
        if pred.get('status')=='succeeded':
            output=_bg_output(pred)
            if not output: return jsonify(status='uncertain',error='Salida incompatible con PNG transparente'),202
            _bg_update(job_id,'completed',result=output)
            return jsonify(status='completed',image=output,credits=_bg_balance(member))
        if pred.get('status') in ('failed','canceled'):
            _bg_update(job_id,'failed')
            return jsonify(status='failed',error='El procesamiento falló; crédito liberado'),200
        # phase: 'starting' = en cola / encendiendo el modelo; 'processing' = la IA ya está trabajando.
        # El reloj del Removedor VIP usa este dato para mostrar la etapa real.
        return jsonify(status='processing',phase=pred.get('status') or 'processing',credits=_bg_balance(member)),202
    except requests.RequestException:
        return jsonify(status='uncertain',error='No se pudo consultar Replicate. Reintenta consultar, no procesar.'),202


# ===================== Catálogo WhatsApp (Estudio VIII · Premium VIP) =====================
# Cada cliente Premium arma su tienda (logo, productos, precios, tallas) y la comparte con un enlace
# público /c/<enlace>. El pedido llega a su WhatsApp con el total calculado.
import json as _cat_json
import html as _cat_html
from flask import Response as _CatResponse

CAT_MAX_JSON = 250_000           # tamaño máximo del catálogo (sin imágenes)
CAT_MAX_UPLOAD = 1_400_000       # bytes de la imagen subida (ya comprimida en el navegador)
CAT_MAX_IMAGES = 160             # fotos guardadas por cliente
CAT_MAX_PRODUCTS = 80
CAT_SLUG_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{1,38})[a-z0-9]$')
CAT_IMG_RE = re.compile(r'^[0-9a-f]{32}$')
CAT_RESERVED = {"admin", "api", "www", "img", "cruz", "cruzsublime", "cruz-sublime", "soporte", "ayuda",
                "login", "catalogo", "catalogos", "tienda", "pedidos", "test", "demo"}

def _init_catalog():
    def work(c):
        c.execute("""CREATE TABLE IF NOT EXISTS vip_catalogs (
            slug TEXT PRIMARY KEY, owner TEXT UNIQUE NOT NULL, data TEXT NOT NULL,
            views INTEGER NOT NULL DEFAULT 0, orders INTEGER NOT NULL DEFAULT 0,
            updated_at TIMESTAMP DEFAULT NOW())""")
        c.execute("""CREATE TABLE IF NOT EXISTS vip_catalog_images (
            id TEXT PRIMARY KEY, owner TEXT NOT NULL, mime TEXT NOT NULL, data BYTEA NOT NULL,
            created_at TIMESTAMP DEFAULT NOW())""")
        c.execute("CREATE INDEX IF NOT EXISTS vip_catalog_images_owner ON vip_catalog_images(owner)")
        c.execute("""CREATE TABLE IF NOT EXISTS vip_catalog_videos (
            guid TEXT PRIMARY KEY, owner TEXT NOT NULL, created_at TIMESTAMP DEFAULT NOW())""")
        c.execute("CREATE INDEX IF NOT EXISTS vip_catalog_videos_owner ON vip_catalog_videos(owner)")
    try:
        _cloud_db(work)
    except Exception as e:
        print("Catalog init:", type(e).__name__)
_init_catalog()

# La tienda en línea viene incluida desde el paquete Medio ($99): Medio, Anual y Premium VIP.
STORE_PLANS = ("medio", "anual", VIP_PLAN)

def _cat_member():
    member = _member()
    if not member:
        return None, (jsonify(error="Inicia sesión con tu correo y tu código para usar tu tienda"), 401)
    if member["plan"] not in STORE_PLANS:
        return None, (jsonify(error="Mi Tienda está incluida desde el paquete Medio de $99"), 403)
    return member, None

def _cat_owner_active(owner):
    """La tienda se ve mientras el dueño tenga algún código vigente de un plan con tienda (también al renovar)."""
    rows = _cloud_db(lambda c: (c.execute("SELECT days,created_at FROM codes WHERE LOWER(email)=%s AND plan = ANY(%s)",
                                          (owner, list(STORE_PLANS))), c.fetchall())[1])
    now = datetime.now()
    for days, created in rows or []:
        try:
            if now < datetime.strptime(str(created), "%Y-%m-%d %H:%M:%S") + timedelta(days=int(days)):
                return True
        except Exception:
            continue
    return False

def _cat_s(value, limit):
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(value if value is not None else ""))[:limit].strip()

def _cat_img(value):
    value = str(value or "")
    return value if CAT_IMG_RE.match(value) else ""

def _cat_list(values, limit_items, limit_len):
    out = []
    for v in (values if isinstance(values, list) else [])[:limit_items]:
        v = _cat_s(v, limit_len)
        if v and v not in out:
            out.append(v)
    return out

def _cat_digits(value, sizes):
    """Solo números y del largo correcto (CLABE 18, tarjeta 15 o 16); si no, se guarda vacío."""
    d = re.sub(r"\D", "", str(value or ""))
    return d if len(d) in sizes else ""

CAT_CURRENCIES = ("MXN", "ARS", "COP", "CLP", "PEN", "USD", "EUR", "GTQ", "HNL", "NIO", "CRC", "DOP", "BOB", "PYG", "UYU", "VES", "BRL", "CAD")


def _cat_clean(data):
    biz = data.get("biz") if isinstance(data.get("biz"), dict) else {}
    accent = str(biz.get("accent") or "")
    clean = {"biz": {
        "name": _cat_s(biz.get("name"), 60), "slogan": _cat_s(biz.get("slogan"), 100),
        "phone": re.sub(r"\D", "", str(biz.get("phone") or ""))[:15],
        "logo": _cat_img(biz.get("logo")), "accent": accent if re.match(r"^#[0-9a-fA-F]{6}$", accent) else "#8e2a8c",
        # Estilo de la tienda: 1 a 4; vacío = marfil, como siempre. 27 dic 2026.
        "estilo": str(biz.get("estilo") or "") if str(biz.get("estilo") or "") in ("1", "2", "3", "4") else "",
        "note": _cat_s(biz.get("note"), 400), "delivery": _cat_s(biz.get("delivery"), 120),
        # Cómo se paga el anticipo (datos de transferencia, etc.), porcentaje y horas que dura un apartado sin confirmar.
        "pay": _cat_s(biz.get("pay"), 400), "deposit": _cat_int(biz.get("deposit"), 50, 0, 100),
        "hold": _cat_int(biz.get("hold"), 5, 1, 48),
        # Datos para pagar sin comisión (el cliente los copia con un botón) y opciones de efectivo. 19 dic 2026.
        "bank": _cat_s(biz.get("bank"), 40), "holder": _cat_s(biz.get("holder"), 80),
        # Aviso de promoción opcional que el emprendedor escribe para su portada. 19 dic 2026.
        "promo": _cat_s(biz.get("promo"), 70), "promoSub": _cat_s(biz.get("promoSub"), 90),
        "clabe": _cat_digits(biz.get("clabe"), (18,)), "card": _cat_digits(biz.get("card"), (15, 16)),
        "cashDep": biz.get("cashDep") is True, "cashFull": biz.get("cashFull") is True,
        # Moneda en que la tienda muestra sus precios (20 dic 2026). Si no viene o no es válida, pesos mexicanos como antes.
        "cur": str(biz.get("cur") or "") if str(biz.get("cur") or "") in CAT_CURRENCIES else "MXN"},
        "products": []}
    seen = set()
    for p in (data.get("products") if isinstance(data.get("products"), list) else [])[:CAT_MAX_PRODUCTS]:
        if not isinstance(p, dict):
            continue
        pid = re.sub(r"[^a-zA-Z0-9_-]", "", str(p.get("id") or ""))[:24] or uuid.uuid4().hex[:10]
        if pid in seen:
            pid = uuid.uuid4().hex[:10]
        seen.add(pid)
        try:
            price = round(float(p.get("price") or 0), 2)
        except (TypeError, ValueError):
            price = 0.0
        clean["products"].append({
            "id": pid, "name": _cat_s(p.get("name"), 80), "price": max(0.0, min(price, 1_000_000.0)),
            "desc": _cat_s(p.get("desc"), 500), "cat": _cat_s(p.get("cat"), 40),
            "sizes": _cat_list(p.get("sizes"), 20, 16), "colors": _cat_list(p.get("colors"), 20, 24),
            "img": _cat_img(p.get("img")), "on": p.get("on") is not False, "star": bool(p.get("star")),
            # listo = ya hecho (entrega inmediata, se aparta); pedido = se manda a hacer.
            "kind": "listo" if p.get("kind") == "listo" else "pedido",
            "stock": _cat_int(p.get("stock"), 1, 0, 9999), "days": _cat_int(p.get("days"), 3, 0, 120),
            "imgs": [i for i in (_cat_img(x) for x in (p.get("imgs") if isinstance(p.get("imgs"), list) else [])[:4]) if i],
            "video": _cat_video(p.get("video")), "opts": _cat_opts(p.get("opts"))})
    return clean

def _cat_int(value, default, low, high):
    try:
        v = int(float(value))
    except (TypeError, ValueError):
        return default
    return max(low, min(v, high))

CAT_VIDEO_RE = re.compile(r'^https://[A-Za-z0-9.-]+/[^\s"\'<>]{1,400}$')
def _cat_video(value):
    """Enlace https a un video (mp4/webm o de Bunny). Se muestra en la tienda en bucle y sin sonido.
    Los videos solo son de Premium VIP: en otros planes se quitan al guardar (ver _cat_videos_allowed)."""
    value = str(value or "").strip()
    return value if CAT_VIDEO_RE.match(value) else ""

# ---------- Videos de producto en Bunny Stream (solo Premium VIP) ----------
# El video viaja directo del navegador a Bunny (subida TUS firmada aquí), así no pasa por Render
# ni choca con el límite de 20 MB por petición. Variables en Render:
#   BUNNY_LIBRARY_ID  número de la biblioteca "cruz-sublime-tienda"
#   BUNNY_STREAM_KEY  clave API de esa biblioteca (Stream → API → API Key)
#   BUNNY_CDN_HOST    hostname del CDN, ej. vz-1234abcd-567.b-cdn.net
# En la biblioteca debe estar activado "MP4 Fallback" (pestaña Encoding).
BUNNY_LIBRARY_ID = re.sub(r"\D", "", os.environ.get("BUNNY_LIBRARY_ID", ""))
BUNNY_STREAM_KEY = os.environ.get("BUNNY_STREAM_KEY", "").strip()
BUNNY_CDN_HOST = os.environ.get("BUNNY_CDN_HOST", "").strip().lower().replace("https://", "").strip("/")
BUNNY_API = "https://video.bunnycdn.com/library/"
CAT_MAX_VIDEOS = 20              # videos guardados por cliente
CAT_VIDEO_MAX_SECONDS = 20       # los videos de producto son cortos (ideal ~10 s)
CAT_GUID_RE = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')

def _bunny_ready():
    return bool(BUNNY_LIBRARY_ID and BUNNY_STREAM_KEY and re.match(r'^[a-z0-9.-]+\.b-cdn\.net$', BUNNY_CDN_HOST))

def _bunny(method, path, **kw):
    return requests.request(method, BUNNY_API + BUNNY_LIBRARY_ID + path, timeout=15,
                            headers={"AccessKey": BUNNY_STREAM_KEY, "Accept": "application/json"}, **kw)

def _bunny_guid(url):
    """GUID del video si el enlace es de nuestro CDN de Bunny; None si es de otro sitio."""
    m = re.match(r'^https://([^/]+)/([0-9a-f-]{36})/', str(url or ""))
    if m and BUNNY_CDN_HOST and m.group(1).lower() == BUNNY_CDN_HOST:
        return m.group(2)
    return None

def _cat_own_videos(owner):
    try:
        return {r[0] for r in _cloud_db(lambda c: (c.execute("SELECT guid FROM vip_catalog_videos WHERE owner=%s",
                                                              (owner,)), c.fetchall())[1]) or []}
    except Exception:
        return set()

def _cat_videos_allowed(clean, plan, own):
    """Quita los videos si el plan no es Premium VIP, y los de Bunny que no son de este dueño."""
    for p in clean["products"]:
        v = p.get("video") or ""
        if not v:
            continue
        guid = _bunny_guid(v)
        if plan != VIP_PLAN or (guid is not None and guid not in own) or \
           (guid is None and "b-cdn.net/" in v and BUNNY_CDN_HOST):
            p["video"] = ""
    return clean

def _cat_purge_videos(owner, keep, older_than=timedelta(hours=2)):
    """Borra en Bunny los videos de este dueño que ya no usa ningún producto (con margen para subidas recientes)."""
    if not _bunny_ready():
        return
    cutoff = datetime.now() - older_than
    try:
        rows = _cloud_db(lambda c: (c.execute("SELECT guid,created_at FROM vip_catalog_videos WHERE owner=%s",
                                              (owner,)), c.fetchall())[1]) or []
    except Exception:
        return
    for guid, created in rows:
        if guid in keep or not isinstance(created, datetime) or created >= cutoff:
            continue
        try:
            r = _bunny("DELETE", "/videos/" + guid)
            if r.status_code in (200, 204, 404):
                _cloud_db(lambda c: c.execute("DELETE FROM vip_catalog_videos WHERE guid=%s AND owner=%s", (guid, owner)))
        except Exception:
            continue

def _cat_video_refs(clean):
    return {g for g in (_bunny_guid(p.get("video")) for p in clean["products"]) if g}

def _cat_opts(values):
    """Opciones para comparar (ej. Algodón $220 vs Dry-fit $250), cada una con su precio y detalle."""
    out = []
    for o in (values if isinstance(values, list) else [])[:6]:
        if not isinstance(o, dict):
            continue
        name = _cat_s(o.get("n"), 40)
        if not name:
            continue
        try:
            price = round(float(o.get("p") or 0), 2)
        except (TypeError, ValueError):
            price = 0.0
        out.append({"n": name, "p": max(0.0, min(price, 1_000_000.0)), "d": _cat_s(o.get("d"), 160)})
    return out

def _cat_refs(clean):
    refs = {clean["biz"]["logo"]} | {p["img"] for p in clean["products"]} | {i for p in clean["products"] for i in p.get("imgs", [])}
    refs.discard("")
    return refs

@app.route("/api/vip/catalog", methods=["GET"])
def cat_get_mine():
    member, error = _cat_member()
    if error:
        return error
    owner = member["email"].lower()
    try:
        row = _cloud_db(lambda c: (c.execute("SELECT slug,data,views,orders FROM vip_catalogs WHERE owner=%s", (owner,)),
                                   c.fetchone())[1])
    except Exception:
        return jsonify(error="Base de datos no disponible"), 503
    if not row:
        return jsonify(catalog=None)
    return jsonify(catalog={"slug": row[0], "data": _cat_json.loads(row[1]), "views": row[2], "orders": row[3]})

@app.route("/api/vip/catalog", methods=["POST"])
@limiter.limit("30/minute;400/day")
def cat_save_mine():
    member, error = _cat_member()
    if error:
        return error
    owner = member["email"].lower()
    body = request.get_json(silent=True) or {}
    slug = str(body.get("slug") or "").strip().lower()
    if not CAT_SLUG_RE.match(slug) or "--" in slug:
        return jsonify(error="El enlace debe tener de 3 a 40 letras, números o guiones"), 400
    if slug in CAT_RESERVED:
        return jsonify(error="Ese enlace está reservado, elige otro"), 400
    if not isinstance(body.get("data"), dict):
        return jsonify(error="Catálogo inválido"), 400
    clean = _cat_videos_allowed(_cat_clean(body["data"]), member["plan"], _cat_own_videos(owner))
    payload = _cat_json.dumps(clean, ensure_ascii=False)
    if len(payload.encode("utf-8")) > CAT_MAX_JSON:
        return jsonify(error="El catálogo es demasiado grande"), 413
    refs = _cat_refs(clean)
    cutoff = datetime.now() - timedelta(hours=2)
    def work(c):
        c.execute("SELECT owner FROM vip_catalogs WHERE slug=%s", (slug,))
        taken = c.fetchone()
        if taken and taken[0] != owner:
            return "taken"
        c.execute("SELECT slug FROM vip_catalogs WHERE owner=%s", (owner,))
        mine = c.fetchone()
        if mine:
            c.execute("UPDATE vip_catalogs SET slug=%s,data=%s,updated_at=%s WHERE owner=%s",
                      (slug, payload, datetime.now(), owner))
        else:
            c.execute("INSERT INTO vip_catalogs (slug,owner,data) VALUES (%s,%s,%s)", (slug, owner, payload))
        # Fotos que ya no usa ningún producto (con margen para subidas recientes aún sin guardar)
        c.execute("SELECT id,created_at FROM vip_catalog_images WHERE owner=%s", (owner,))
        for img_id, created in c.fetchall():
            try:
                old = created < cutoff if isinstance(created, datetime) else \
                      datetime.strptime(str(created)[:19], "%Y-%m-%d %H:%M:%S") < cutoff
            except Exception:
                old = False
            if img_id not in refs and old:
                c.execute("DELETE FROM vip_catalog_images WHERE id=%s AND owner=%s", (img_id, owner))
        c.execute("SELECT views,orders FROM vip_catalogs WHERE owner=%s", (owner,))
        return c.fetchone()
    try:
        result = _cloud_db(work)
    except Exception:
        return jsonify(error="No se pudo guardar. Si el enlace es nuevo, prueba con otro."), 409
    if result == "taken":
        return jsonify(error="Ese enlace ya lo usa otro negocio, elige otro"), 409
    _cat_purge_videos(owner, _cat_video_refs(clean))
    return jsonify(ok=True, slug=slug, path="/c/" + slug, views=result[0], orders=result[1], data=clean)

def _cat_vip_member():
    member, error = _cat_member()
    if error:
        return None, error
    if member["plan"] != VIP_PLAN:
        return None, (jsonify(error="Los videos en tu tienda vienen con Premium VIP"), 403)
    if not _bunny_ready():
        return None, (jsonify(error="La subida de videos todavía no está activada"), 503)
    return member, None

@app.route("/api/vip/catalog/video", methods=["POST"])
@limiter.limit("10/hour;30/day")
def cat_video_create():
    """Crea el video en Bunny y devuelve la firma para que el navegador lo suba directo (TUS)."""
    member, error = _cat_vip_member()
    if error:
        return error
    owner = member["email"].lower()
    body = request.get_json(silent=True) or {}
    title = _cat_s(body.get("title"), 80) or "Producto"
    try:
        count = _cloud_db(lambda c: (c.execute("SELECT COUNT(*) FROM vip_catalog_videos WHERE owner=%s", (owner,)),
                                     c.fetchone()[0])[1])
    except Exception:
        return jsonify(error="Base de datos no disponible"), 503
    if count >= CAT_MAX_VIDEOS:
        _cat_purge_videos(owner, _cat_video_refs({"products": _cat_saved_products(owner)}))
        try:
            count = _cloud_db(lambda c: (c.execute("SELECT COUNT(*) FROM vip_catalog_videos WHERE owner=%s", (owner,)),
                                         c.fetchone()[0])[1])
        except Exception:
            return jsonify(error="Base de datos no disponible"), 503
        if count >= CAT_MAX_VIDEOS:
            return jsonify(error="Llegaste al límite de %d videos. Quita videos que ya no uses y guarda tu tienda." % CAT_MAX_VIDEOS), 409
    try:
        r = _bunny("POST", "/videos", json={"title": title[:80]})
        guid = str((r.json() or {}).get("guid") or "") if r.ok else ""
    except Exception:
        guid = ""
    if not CAT_GUID_RE.match(guid):
        return jsonify(error="Bunny no respondió. Intenta de nuevo en un momento."), 502
    try:
        _cloud_db(lambda c: c.execute("INSERT INTO vip_catalog_videos (guid,owner) VALUES (%s,%s)", (guid, owner)))
    except Exception:
        try:
            _bunny("DELETE", "/videos/" + guid)
        except Exception:
            pass
        return jsonify(error="Base de datos no disponible"), 503
    expire = int(time.time()) + 2 * 3600
    signature = hashlib.sha256((BUNNY_LIBRARY_ID + BUNNY_STREAM_KEY + str(expire) + guid).encode()).hexdigest()
    return jsonify(guid=guid, library=BUNNY_LIBRARY_ID, expire=expire, signature=signature,
                   endpoint="https://video.bunnycdn.com/tusupload", max_seconds=CAT_VIDEO_MAX_SECONDS)

def _cat_saved_products(owner):
    try:
        row = _cloud_db(lambda c: (c.execute("SELECT data FROM vip_catalogs WHERE owner=%s", (owner,)), c.fetchone())[1])
        return (_cat_json.loads(row[0]).get("products") or []) if row else []
    except Exception:
        return []

@app.route("/api/vip/catalog/video/<guid>", methods=["GET"])
@limiter.limit("60/minute")
def cat_video_status(guid):
    """Estado del video en Bunny. Cuando termina de procesarse devuelve el enlace MP4 para la tienda."""
    member, error = _cat_vip_member()
    if error:
        return error
    owner = member["email"].lower()
    if not CAT_GUID_RE.match(guid) or guid not in _cat_own_videos(owner):
        return jsonify(error="Video no encontrado"), 404
    try:
        r = _bunny("GET", "/videos/" + guid)
        v = r.json() if r.ok else None
    except Exception:
        v = None
    if not isinstance(v, dict):
        return jsonify(state="processing", progress=0)
    status = int(v.get("status") or 0)
    length = int(v.get("length") or 0)
    if status in (5, 6):
        return jsonify(state="error", error="Bunny no pudo procesar el video. Prueba con otro archivo (MP4 o MOV).")
    if length > CAT_VIDEO_MAX_SECONDS:
        try:
            _bunny("DELETE", "/videos/" + guid)
            _cloud_db(lambda c: c.execute("DELETE FROM vip_catalog_videos WHERE guid=%s AND owner=%s", (guid, owner)))
        except Exception:
            pass
        return jsonify(state="error", error="El video dura %d segundos. El máximo es %d: recórtalo y vuelve a subirlo."
                       % (length, CAT_VIDEO_MAX_SECONDS))
    if status != 4:
        return jsonify(state="uploading" if status == 0 else "processing", progress=int(v.get("encodeProgress") or 0))
    # Resolución MP4 más alta disponible hasta 720p (más ligero para el celular del cliente).
    res = []
    try:
        ri = _bunny("GET", "/videos/%s/resolutions" % guid)
        data = ((ri.json() or {}).get("data") or {}) if ri.ok else {}
        res = [str(x.get("resolution") or "") for x in (data.get("mp4Resolutions") or []) if isinstance(x, dict)]
    except Exception:
        res = []
    if not res:
        res = [x.strip() for x in str(v.get("availableResolutions") or "").split(",")]
    pick = next((q for q in ("720p", "360p", "240p") if q in res), None)
    if not pick:
        return jsonify(state="processing", progress=99)
    base = "https://%s/%s/" % (BUNNY_CDN_HOST, guid)
    return jsonify(state="ready", url=base + "play_%s.mp4" % pick, poster=base + "thumbnail.jpg", seconds=length)

@app.route("/api/vip/catalog/image", methods=["POST"])
@limiter.limit("30/minute;300/day")
def cat_upload_image():
    member, error = _cat_member()
    if error:
        return error
    owner = member["email"].lower()
    body = request.get_json(silent=True) or {}
    match = re.match(r"^data:image/(png|jpeg|jpg|webp);base64,([A-Za-z0-9+/=]+)$", str(body.get("data") or ""))
    if not match:
        return jsonify(error="Formato de imagen no válido"), 400
    try:
        raw = base64.b64decode(match.group(2))
    except Exception:
        return jsonify(error="Imagen dañada"), 400
    if len(raw) > CAT_MAX_UPLOAD:
        return jsonify(error="La imagen pesa demasiado"), 413
    try:
        im = Image.open(io.BytesIO(raw))
        if im.width * im.height > 30_000_000:
            raise ValueError("demasiado grande")
        im.load()
        side = 520 if body.get("kind") == "logo" else 1100
        im.thumbnail((side, side))
        alpha = im.mode in ("RGBA", "LA") or (im.mode == "P" and "transparency" in im.info)
        out = io.BytesIO()
        if alpha:
            im.convert("RGBA").save(out, "PNG", optimize=True)
            mime = "image/png"
        else:
            im.convert("RGB").save(out, "JPEG", quality=82, optimize=True, progressive=True)
            mime = "image/jpeg"
        blob = out.getvalue()
    except Exception:
        return jsonify(error="No se pudo leer la imagen"), 400
    img_id = uuid.uuid4().hex
    def work(c):
        c.execute("SELECT COUNT(*) FROM vip_catalog_images WHERE owner=%s", (owner,))
        if c.fetchone()[0] >= CAT_MAX_IMAGES:
            return False
        c.execute("INSERT INTO vip_catalog_images (id,owner,mime,data) VALUES (%s,%s,%s,%s)", (img_id, owner, mime, blob))
        return True
    try:
        ok = _cloud_db(work)
    except Exception:
        return jsonify(error="Base de datos no disponible"), 503
    if not ok:
        return jsonify(error="Llegaste al límite de fotos. Guarda tu catálogo para liberar las que ya no usas."), 409
    return jsonify(id=img_id)

def _cat_owner_premium(owner):
    """¿El dueño tiene un código Premium VIP vigente? (Medio y Anual llevan la tienda de $99)."""
    try:
        rows = _cloud_db(lambda c: (c.execute("SELECT days,created_at FROM codes WHERE LOWER(email)=%s AND plan=%s",
                                              (owner, VIP_PLAN)), c.fetchall())[1])
    except Exception:
        return False
    now = datetime.now()
    for days, created in rows or []:
        try:
            if now < datetime.strptime(str(created), "%Y-%m-%d %H:%M:%S") + timedelta(days=int(days)):
                return True
        except Exception:
            continue
    return False

def _cat_public_row(slug):
    slug = str(slug or "").lower()
    if not CAT_SLUG_RE.match(slug):
        return None
    row = _cloud_db(lambda c: (c.execute("SELECT owner,data FROM vip_catalogs WHERE slug=%s", (slug,)), c.fetchone())[1])
    if not row or not _cat_owner_active(row[0]):
        return None
    return row

@app.route("/api/catalog/<slug>", methods=["GET"])
def cat_public_data(slug):
    try:
        row = _cat_public_row(slug)
    except Exception:
        return jsonify(error="No disponible por ahora"), 503
    if not row:
        return jsonify(error="Este catálogo no está disponible"), 404
    try:
        _cloud_db(lambda c: c.execute("UPDATE vip_catalogs SET views=views+1 WHERE slug=%s", (slug.lower(),)))
    except Exception:
        pass
    try:
        held = _cloud_db(lambda c: _store_state(c, slug.lower()))
    except Exception:
        held = {}
    resp = jsonify(slug=slug.lower(), data=_cat_json.loads(row[1]), held=held, premium=_cat_owner_premium(row[0]))
    resp.headers["Cache-Control"] = "no-store"
    return resp

@app.route("/api/catalog/<slug>/order", methods=["POST"])
@limiter.limit("20/10 minutes")
def cat_public_order(slug):
    slug = str(slug or "").lower()
    if CAT_SLUG_RE.match(slug):
        try:
            _cloud_db(lambda c: c.execute("UPDATE vip_catalogs SET orders=orders+1 WHERE slug=%s", (slug,)))
        except Exception:
            pass
    return jsonify(ok=True)

# ===================== Mi Tienda: apartados y pedidos con anticipo =====================
# Al confirmar en la tienda se crea una solicitud con folio. Los productos "listo" quedan
# "en proceso de apartado" unas horas (biz.hold) mientras el cliente manda su anticipo.
# El dueño la confirma en su panel (pasa a "Apartado" y se crea el pedido en su app),
# la marca entregada (se descuentan las piezas) o la cancela.
STORE_FOLIO_RE = re.compile(r'^[A-Z0-9]{6}$')

def _init_store():
    def work(c):
        c.execute("""CREATE TABLE IF NOT EXISTS store_requests (
            folio TEXT PRIMARY KEY, slug TEXT NOT NULL, owner TEXT NOT NULL, data TEXT NOT NULL,
            client TEXT NOT NULL DEFAULT '', phone TEXT NOT NULL DEFAULT '',
            total NUMERIC(12,2) NOT NULL DEFAULT 0, deposit NUMERIC(12,2) NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'pendiente',
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), expires_at TIMESTAMPTZ NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())""")
        c.execute("CREATE INDEX IF NOT EXISTS store_requests_owner ON store_requests(owner, created_at DESC)")
        c.execute("CREATE INDEX IF NOT EXISTS store_requests_slug ON store_requests(slug, status)")
        # Comprobantes que sube el comprador: privados (solo los ve el dueño) y se borran solos a los 30 días.
        c.execute("""CREATE TABLE IF NOT EXISTS store_receipts (
            folio TEXT PRIMARY KEY, mime TEXT NOT NULL, data BYTEA NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())""")
    try:
        _cloud_db(work)
    except Exception as e:
        print("Store init:", type(e).__name__)
_init_store()

def _store_held(c, slug):
    """Piezas comprometidas por producto: apartados confirmados y apartados en proceso que no han vencido."""
    c.execute("""SELECT data FROM store_requests WHERE slug=%s AND
                 (status IN ('confirmado','liquidado') OR (status IN ('pendiente','revision') AND expires_at > NOW()))""", (slug,))
    held = {}
    for (data,) in c.fetchall():
        try:
            items = _cat_json.loads(data).get("items") or []
        except Exception:
            continue
        for it in items:
            if it.get("kind") == "listo":
                held[it.get("id")] = held.get(it.get("id"), 0) + int(it.get("qty") or 0)
    return held

def _store_state(c, slug):
    """Por producto listo: piezas libres y si hay apartados (para mostrar 'Apartado')."""
    c.execute("""SELECT data, status FROM store_requests WHERE slug=%s AND
                 (status IN ('confirmado','liquidado') OR (status IN ('pendiente','revision') AND expires_at > NOW()))""", (slug,))
    out = {}
    for data, status in c.fetchall():
        try:
            items = _cat_json.loads(data).get("items") or []
        except Exception:
            continue
        for it in items:
            if it.get("kind") != "listo":
                continue
            s = out.setdefault(it.get("id"), {"held": 0, "paid": 0})
            s["held"] += int(it.get("qty") or 0)
            if status in ("confirmado", "liquidado"):
                s["paid"] += int(it.get("qty") or 0)
    return out

@app.route("/api/catalog/<slug>/state", methods=["GET"])
def store_public_state(slug):
    slug = str(slug or "").lower()
    if not CAT_SLUG_RE.match(slug):
        return jsonify(held={})
    try:
        held = _cloud_db(lambda c: _store_state(c, slug))
    except Exception:
        held = {}
    resp = jsonify(held=held)
    resp.headers["Cache-Control"] = "no-store"
    return resp

def _store_folio():
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(6))

@app.route("/api/catalog/<slug>/request", methods=["POST"])
@limiter.limit("6/10 minutes;30/day")
def store_public_request(slug):
    slug = str(slug or "").lower()
    try:
        row = _cat_public_row(slug)
    except Exception:
        return jsonify(error="La tienda no está disponible por ahora, intenta en un momento."), 503
    if not row:
        return jsonify(error="Esta tienda no está disponible."), 404
    owner, data = row[0], _cat_json.loads(row[1])
    biz = data.get("biz") or {}
    products = {p["id"]: p for p in data.get("products") or [] if p.get("name")}
    body = request.get_json(silent=True) or {}
    client = _cat_s(body.get("name"), 60)
    phone = re.sub(r"\D", "", str(body.get("phone") or ""))[:15]
    notes = _cat_s(body.get("notes"), 300)
    if len(client) < 2:
        return jsonify(error="Escribe tu nombre."), 400
    # El teléfono es opcional (23 dic 2026): muchos clientes ya hablan con la tienda por WhatsApp.
    # Si lo escriben, tiene que estar completo.
    if phone and len(phone) < 10:
        return jsonify(error="Tu teléfono está incompleto: escríbelo a 10 dígitos o déjalo vacío."), 400
    raw = body.get("items") if isinstance(body.get("items"), list) else []
    items, total = [], 0.0
    for it in raw[:30]:
        if not isinstance(it, dict):
            continue
        p = products.get(str(it.get("id") or ""))
        if not p or p.get("on") is False:
            return jsonify(error="Un producto de tu pedido ya no está disponible. Revisa tu bolsa."), 409
        qty = _cat_int(it.get("qty"), 1, 1, 999)
        price, opt = float(p.get("price") or 0), ""
        if p.get("opts"):
            chosen = next((o for o in p["opts"] if o["n"] == str(it.get("opt") or "")), None)
            if not chosen:
                return jsonify(error=f"Elige una opción para «{p['name']}»."), 400
            price, opt = float(chosen["p"]), chosen["n"]
        size = _cat_s(it.get("size"), 16) if p.get("sizes") else ""
        color = _cat_s(it.get("color"), 24) if p.get("colors") else ""
        items.append({"id": p["id"], "name": p["name"], "kind": p.get("kind", "pedido"), "qty": qty,
                      "price": round(price, 2), "opt": opt, "size": size, "color": color,
                      "days": int(p.get("days") or 0) if p.get("kind") != "listo" else 0})
        total += price * qty
    if not items:
        return jsonify(error="Tu bolsa está vacía."), 400
    pct = _cat_int(biz.get("deposit"), 50, 0, 100)
    hours = _cat_int(biz.get("hold"), 5, 1, 48)
    # Cómo dice el cliente que va a pagar. "cashFull" (todo en efectivo al entregar) solo si la tienda lo permite:
    # entonces no hay anticipo y el apartado dura 3 horas; el vendedor lo confirma o lo cancela desde su lista.
    pay_with = str(body.get("payWith") or "")
    if pay_with not in ("transfer", "cashDep", "cashFull") or (pay_with == "cashFull" and not biz.get("cashFull")) \
            or (pay_with == "cashDep" and not biz.get("cashDep")):
        pay_with = "transfer" if pay_with else ""
    if pay_with == "cashFull":
        pct, hours = 0, 3
    elif body.get("payPct") == 100 or str(body.get("payPct")) == "100":
        pct = 100  # el cliente eligió pagar todo de una vez
    deposit = round(total * pct / 100.0, 2)
    key = secrets.token_urlsafe(12)  # llave privada del enlace de seguimiento del comprador
    sig = "|".join(sorted(f"{i['id']}:{i['qty']}:{i['opt']}:{i['size']}:{i['color']}" for i in items))

    def work(c):
        c.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ("store:" + slug,))
        c.execute("SELECT COUNT(*) FROM store_requests WHERE slug=%s AND status IN ('pendiente','revision') AND expires_at > NOW()", (slug,))
        if c.fetchone()[0] >= 60:
            return "full"
        # Sin duplicados ni abusos: el mismo teléfono no puede tener más de 2 apartados activos en la tienda,
        # y si vuelve a mandar la misma bolsa en 15 minutos se le regresa el folio que ya tiene.
        # Sin teléfono se reconoce al cliente por su nombre (solo para no duplicar la misma bolsa).
        if phone:
            c.execute("""SELECT folio, data, expires_at, created_at FROM store_requests WHERE slug=%s AND phone=%s
                         AND status IN ('pendiente','revision') AND expires_at > NOW() ORDER BY created_at DESC""", (slug, phone))
        else:
            c.execute("""SELECT folio, data, expires_at, created_at FROM store_requests WHERE slug=%s AND phone='' AND lower(client)=lower(%s)
                         AND status IN ('pendiente','revision') AND expires_at > NOW() ORDER BY created_at DESC""", (slug, client))
        mine = c.fetchall()
        for f0, d0, e0, c0 in mine:
            try:
                d0 = _cat_json.loads(d0)
            except Exception:
                continue
            if d0.get("sig") == sig and c0 and (datetime.now(c0.tzinfo) - c0).total_seconds() < 900:
                return ("dup", f0, e0, d0)
        if len(mine) >= 2:
            return ("many", mine[0][0])
        held = _store_held(c, slug)
        need = {}
        for it in items:
            if it["kind"] == "listo":
                need[it["id"]] = need.get(it["id"], 0) + it["qty"]
        for pid, q in need.items():
            free = int(products[pid].get("stock") or 0) - held.get(pid, 0)
            if q > free:
                return ("gone", products[pid]["name"], max(0, free))
        for _ in range(5):
            folio = _store_folio()
            c.execute("SELECT 1 FROM store_requests WHERE folio=%s", (folio,))
            if not c.fetchone():
                break
        c.execute("""INSERT INTO store_requests (folio,slug,owner,data,client,phone,total,deposit,status,expires_at)
                     VALUES (%s,%s,%s,%s,%s,%s,%s,%s,'pendiente',NOW() + make_interval(hours => %s))
                     RETURNING expires_at""",
                  (folio, slug, owner, _cat_json.dumps({"items": items, "notes": notes, "pct": pct, "payWith": pay_with, "k": key, "sig": sig,
                                                        "paid": 0, "hist": [{"s": "pendiente", "at": datetime.now().isoformat(timespec="seconds")}]},
                                                       ensure_ascii=False),
                   client, phone, round(total, 2), deposit, hours))
        exp = c.fetchone()[0]
        c.execute("UPDATE vip_catalogs SET orders=orders+1 WHERE slug=%s", (slug,))
        return ("ok", folio, exp)
    try:
        res = _cloud_db(work)
    except Exception:
        app.logger.exception("Error al crear solicitud de tienda")
        return jsonify(error="No se pudo registrar tu pedido. Intenta de nuevo."), 503
    if res == "full":
        return jsonify(error="La tienda tiene muchos apartados pendientes. Escríbele directo por WhatsApp."), 429
    if res[0] == "many":
        return jsonify(error=f"Ya tienes 2 apartados esperando pago en esta tienda (folio {res[1]}). Termina esos o espera a que venzan."), 429
    if res[0] == "dup":
        _, folio, exp, d0 = res
        return jsonify(ok=True, dup=True, folio=folio, key=d0.get("k", ""), total=round(total, 2), deposit=deposit, pct=d0.get("pct", pct),
                       hours=hours, payWith=d0.get("payWith", pay_with), items=d0.get("items") or items,
                       expires=exp.isoformat() if hasattr(exp, "isoformat") else str(exp))
    if res[0] == "gone":
        left = res[2]
        return jsonify(error=f"«{res[1]}» ya se apartó" + (f": quedan {left}." if left else "."), gone=True), 409
    _, folio, exp = res
    return jsonify(ok=True, folio=folio, key=key, total=round(total, 2), deposit=deposit, pct=pct, hours=hours, payWith=pay_with,
                   expires=exp.isoformat() if hasattr(exp, "isoformat") else str(exp), items=items)

def _store_row_json(r):
    folio, data, client, phone, total, deposit, status, created, expires, updated = r
    try:
        d = _cat_json.loads(data)
    except Exception:
        d = {}
    now = datetime.now(created.tzinfo) if getattr(created, "tzinfo", None) else datetime.now()
    # pendiente o revisión cuyo tiempo ya pasó = reserva vencida (las piezas quedan libres solas)
    state = "vencido" if status in ("pendiente", "revision") and expires and expires < now else status
    paid = float(d.get("paid") or 0)
    if status in ("confirmado",) and not paid:
        paid = float(deposit)  # apartados confirmados antes de este cambio
    if status in ("liquidado", "entregado") and not paid:
        paid = float(total)
    rc = d.get("receipt") or {}
    return {"folio": folio, "items": d.get("items") or [], "notes": d.get("notes") or "", "client": client, "phone": phone,
            "total": float(total), "deposit": float(deposit), "status": state, "payWith": d.get("payWith") or "",
            "pct": d.get("pct", 50), "paid": round(paid, 2), "receipt": bool(rc), "receiptAt": rc.get("at", ""),
            "receiptLate": bool(rc.get("late")), "noStock": bool(rc.get("noStock")), "hist": d.get("hist") or [],
            "created": created.isoformat() if created else "", "expires": expires.isoformat() if expires else ""}

@app.route("/api/vip/catalog/requests", methods=["GET"])
def store_owner_requests():
    member, error = _cat_member()
    if error:
        return error
    owner = member["email"].lower()
    try:
        rows = _cloud_db(lambda c: (c.execute("""SELECT folio,data,client,phone,total,deposit,status,created_at,expires_at,updated_at
                                                 FROM store_requests WHERE owner=%s AND created_at > NOW() - INTERVAL '60 days'
                                                 ORDER BY created_at DESC LIMIT 150""", (owner,)), c.fetchall())[1])
    except Exception:
        return jsonify(error="Base de datos no disponible"), 503
    return jsonify(requests=[_store_row_json(r) for r in rows])

def _store_member_order(c, owner, folio, req, status, paid):
    """Copia la solicitud a los pedidos de la app del dueño (id tienda-<folio>) para verla en su celular."""
    items = req["items"]
    days = max([int(i.get("days") or 0) for i in items] + [0])
    label = "; ".join(f"{i['name']}{' · ' + i['opt'] if i.get('opt') else ''}"
                      f"{' · ' + i['size'] if i.get('size') else ''}{' · ' + i['color'] if i.get('color') else ''}"
                      + (f" ×{i['qty']}" if len(items) > 1 else "") for i in items)
    now = datetime.now()
    order = _ord_clean({"client": req["client"], "phone": req["phone"], "product": ("🛍️ " + label)[:120],
                        "qty": sum(int(i.get("qty") or 1) for i in items), "total": req["total"], "paid": paid,
                        "unitPrice": round(req["total"] / max(1, sum(int(i.get('qty') or 1) for i in items)), 2),
                        "due": (now + timedelta(days=days)).strftime("%Y-%m-%d"), "status": status,
                        "notes": f"Desde tu tienda · folio {folio}" + (f"\n{req['notes']}" if req.get("notes") else ""),
                        "folio": "T-" + folio, "created": now.isoformat(), "updated": now.isoformat()})
    ms = int(time.time() * 1000)
    c.execute("""INSERT INTO member_orders (owner, id, data, updated_ms, deleted, synced_ms) VALUES (%s,%s,%s,%s,FALSE,%s)
                 ON CONFLICT (owner, id) DO UPDATE SET data=EXCLUDED.data, updated_ms=EXCLUDED.updated_ms,
                 deleted=FALSE, synced_ms=EXCLUDED.synced_ms""",
              (owner, "tienda-" + folio, _cat_json.dumps(order, ensure_ascii=False), ms, ms))

def _store_free_ok(c, slug, req):
    """¿Siguen libres las piezas listas de este apartado? (sin contarlo a él mismo: se llama cuando ya venció)."""
    c.execute("SELECT data FROM vip_catalogs WHERE slug=%s", (slug,))
    cat = c.fetchone()
    prods = {p["id"]: p for p in (_cat_json.loads(cat[0]).get("products") or [])} if cat else {}
    held = _store_held(c, slug)
    for it in req["items"]:
        if it.get("kind") == "listo" and int(prods.get(it["id"], {}).get("stock") or 0) - held.get(it["id"], 0) < int(it["qty"]):
            return it["name"]
    return None

def _store_save(c, folio, d, status=None, extend_hours=None):
    """Guarda los datos del apartado y anota el cambio de estado en su historial."""
    if status:
        d.setdefault("hist", []).append({"s": status, "at": datetime.now().isoformat(timespec="seconds")})
        d["hist"] = d["hist"][-20:]
    sql = "UPDATE store_requests SET data=%s, updated_at=NOW()"
    args = [_cat_json.dumps(d, ensure_ascii=False)]
    if status:
        sql += ", status=%s"; args.append(status)
    if extend_hours:
        sql += ", expires_at=GREATEST(expires_at, NOW() + make_interval(hours => %s))"; args.append(extend_hours)
    c.execute(sql + " WHERE folio=%s", args + [folio])

STORE_REVIEW_HOURS = 24  # plazo controlado: un comprobante en revisión conserva la reserva hasta 24 h más

@app.route("/api/vip/catalog/requests/<folio>", methods=["POST"])
def store_owner_update(folio):
    member, error = _cat_member()
    if error:
        return error
    owner = member["email"].lower()
    folio = str(folio or "").upper()
    body = request.get_json(silent=True) or {}
    action = str(body.get("action") or "")
    if not STORE_FOLIO_RE.match(folio) or action not in ("review", "confirm", "pay", "settle", "deliver", "cancel"):
        return jsonify(error="Solicitud no válida"), 400
    try:
        amount = round(float(body.get("amount") or 0), 2)
    except (TypeError, ValueError):
        amount = 0
    if amount < 0 or amount > 10_000_000:
        return jsonify(error="Escribe una cantidad válida"), 400

    def work(c):
        c.execute("""SELECT folio,data,client,phone,total,deposit,status,created_at,expires_at,updated_at,slug
                     FROM store_requests WHERE folio=%s AND owner=%s FOR UPDATE""", (folio, owner))
        r = c.fetchone()
        if not r:
            return "missing"
        req, slug = _store_row_json(r[:10]), r[10]
        try:
            d = _cat_json.loads(r[1])
        except Exception:
            d = {}
        st, total, paid = req["status"], req["total"], req["paid"]
        ready = all(i.get("kind") == "listo" for i in req["items"])
        if action == "review":
            if st not in ("pendiente", "vencido"):
                return "state"
            if st == "vencido":
                gone = _store_free_ok(c, slug, req)
                if gone:
                    return ("gone", gone)
            _store_save(c, folio, d, "revision", STORE_REVIEW_HOURS)
        elif action == "confirm":
            if st not in ("pendiente", "revision", "vencido"):
                return "state"
            if st == "vencido":  # pago que llegó tarde: solo si las piezas siguen libres
                gone = _store_free_ok(c, slug, req)
                if gone:
                    return ("gone", gone)
            got = amount if amount > 0 else (req["deposit"] if req["deposit"] > 0 else 0)
            d["paid"] = round(min(total, max(paid, got)), 2)
            new = "liquidado" if d["paid"] >= total and total > 0 else "confirmado"
            _store_save(c, folio, d, new)
            _store_member_order(c, owner, folio, req, "Listo" if ready else "Pendiente", d["paid"])
        elif action == "pay":
            if st != "confirmado" or amount <= 0:
                return "state"
            d["paid"] = round(min(total, paid + amount), 2)
            new = "liquidado" if d["paid"] >= total else None
            _store_save(c, folio, d, new)
            _store_member_order(c, owner, folio, req, "Listo" if ready else "Pendiente", d["paid"])
        elif action == "settle":
            if st not in ("confirmado",):
                return "state"
            d["paid"] = total
            _store_save(c, folio, d, "liquidado")
            _store_member_order(c, owner, folio, req, "Listo" if ready else "Pendiente", total)
        elif action == "deliver":
            if st not in ("pendiente", "revision", "vencido", "confirmado", "liquidado"):
                return "state"
            if st == "vencido":
                gone = _store_free_ok(c, slug, req)
                if gone:
                    return ("gone", gone)
            c.execute("SELECT data FROM vip_catalogs WHERE slug=%s FOR UPDATE", (slug,))
            cat = c.fetchone()
            if cat:
                data = _cat_json.loads(cat[0])
                for p in data.get("products") or []:
                    for it in req["items"]:
                        if it.get("kind") == "listo" and it["id"] == p.get("id"):
                            p["stock"] = max(0, int(p.get("stock") or 0) - int(it["qty"]))
                c.execute("UPDATE vip_catalogs SET data=%s, updated_at=%s WHERE slug=%s",
                          (_cat_json.dumps(data, ensure_ascii=False), datetime.now(), slug))
            d["paid"] = total
            _store_save(c, folio, d, "entregado")
            _store_member_order(c, owner, folio, req, "Entregado", total)
        else:
            if st in ("entregado", "cancelado"):
                return "state"
            _store_save(c, folio, d, "cancelado")
            if st in ("confirmado", "liquidado"):
                _store_member_order(c, owner, folio, req, "Cancelado", paid)
        return "ok"
    try:
        res = _cloud_db(work)
    except Exception:
        app.logger.exception("Error al actualizar solicitud de tienda")
        return jsonify(error="No se pudo guardar. Intenta de nuevo."), 503
    if res == "missing":
        return jsonify(error="Esa solicitud ya no existe"), 404
    if res == "state":
        return jsonify(error="Esa solicitud ya cambió de estado. Recarga la lista."), 409
    if isinstance(res, tuple):
        return jsonify(error=f"«{res[1]}» ya no tiene piezas libres: alguien más lo apartó. No confirmes este pago; devuélvelo u ofrécele otra pieza."), 409
    return jsonify(ok=True)

@app.route("/api/vip/catalog/requests/<folio>/receipt", methods=["GET"])
def store_owner_receipt(folio):
    """El comprobante solo lo ve el dueño de la tienda."""
    member, error = _cat_member()
    if error:
        return error
    folio = str(folio or "").upper()
    if not STORE_FOLIO_RE.match(folio):
        return "", 404
    try:
        row = _cloud_db(lambda c: (c.execute("""SELECT r.mime, r.data FROM store_receipts r JOIN store_requests q ON q.folio=r.folio
                                                WHERE r.folio=%s AND q.owner=%s""", (folio, member["email"].lower())), c.fetchone())[1])
    except Exception:
        return jsonify(error="Base de datos no disponible"), 503
    if not row:
        return jsonify(error="No hay comprobante"), 404
    resp = _CatResponse(bytes(row[1]), mimetype=row[0])
    resp.headers["Cache-Control"] = "private, no-store"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Content-Disposition"] = f'inline; filename="comprobante-{folio}"'
    return resp

# ---- Seguimiento privado para el comprador (sin cuenta): /c/<slug>#f=FOLIO.LLAVE ----
STORE_KEY_RE = re.compile(r'^[A-Za-z0-9_-]{10,40}$')

def _store_public_row(c, slug, folio, key, lock=False):
    c.execute("""SELECT folio,data,client,phone,total,deposit,status,created_at,expires_at,updated_at
                 FROM store_requests WHERE folio=%s AND slug=%s""" + (" FOR UPDATE" if lock else ""), (folio, slug))
    r = c.fetchone()
    if not r:
        return None, None
    try:
        d = _cat_json.loads(r[1])
    except Exception:
        d = {}
    if not d.get("k") or not secrets.compare_digest(str(d.get("k")), key):
        return None, None
    return r, d

def _store_public_json(r):
    j = _store_row_json(r)
    first = (j["client"] or "").split(" ")[0]  # no se devuelve el teléfono ni el nombre completo
    return {"folio": j["folio"], "client": first, "items": j["items"], "total": j["total"], "deposit": j["deposit"],
            "pct": j["pct"], "paid": j["paid"], "status": j["status"], "payWith": j["payWith"], "receipt": j["receipt"],
            "receiptLate": j["receiptLate"], "noStock": j["noStock"], "hist": j["hist"], "created": j["created"], "expires": j["expires"]}

@app.route("/api/catalog/<slug>/order/<folio>", methods=["GET"])
@limiter.limit("60/minute")
def store_public_order(slug, folio):
    slug, folio, key = str(slug or "").lower(), str(folio or "").upper(), str(request.args.get("k") or "")
    if not CAT_SLUG_RE.match(slug) or not STORE_FOLIO_RE.match(folio) or not STORE_KEY_RE.match(key):
        return jsonify(error="Enlace no válido"), 404
    try:
        r, d = _cloud_db(lambda c: _store_public_row(c, slug, folio, key))
    except Exception:
        return jsonify(error="No se pudo consultar. Intenta en un momento."), 503
    if not r:
        return jsonify(error="No encontramos ese pedido. Revisa tu enlace."), 404
    resp = jsonify(order=_store_public_json(r))
    resp.headers["Cache-Control"] = "no-store"
    return resp

RECEIPT_MAX = 3 * 1024 * 1024
RECEIPT_MIMES = {"image/jpeg": b"\xff\xd8\xff", "image/png": b"\x89PNG", "image/webp": b"RIFF", "application/pdf": b"%PDF"}

@app.route("/api/catalog/<slug>/order/<folio>/receipt", methods=["POST"])
@limiter.limit("8/10 minutes;30/day")
def store_public_receipt(slug, folio):
    slug, folio = str(slug or "").lower(), str(folio or "").upper()
    body = request.get_json(silent=True) or {}
    key = str(body.get("k") or "")
    if not CAT_SLUG_RE.match(slug) or not STORE_FOLIO_RE.match(folio) or not STORE_KEY_RE.match(key):
        return jsonify(error="Enlace no válido"), 404
    mime = str(body.get("mime") or "")
    try:
        raw = base64.b64decode(str(body.get("data") or ""), validate=True)
    except Exception:
        return jsonify(error="No se pudo leer el archivo. Intenta con una foto o PDF."), 400
    if mime not in RECEIPT_MIMES or not raw.startswith(RECEIPT_MIMES[mime]) or (mime == "image/webp" and raw[8:12] != b"WEBP"):
        return jsonify(error="Sube una foto (JPG, PNG o WEBP) o un PDF."), 400
    if len(raw) > RECEIPT_MAX:
        return jsonify(error="El archivo pesa más de 3 MB. Manda una captura de pantalla."), 413

    def work(c):
        c.execute("DELETE FROM store_receipts WHERE created_at < NOW() - INTERVAL '30 days'")
        c.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ("store:" + slug,))
        r, d = _store_public_row(c, slug, folio, key, lock=True)
        if not r:
            return "missing"
        j = _store_row_json(r)
        st = j["status"]
        if st in ("cancelado", "entregado", "liquidado"):
            return "state"
        rc = {"at": datetime.now().isoformat(timespec="seconds"), "mime": mime, "size": len(raw)}
        c.execute("""INSERT INTO store_receipts (folio, mime, data) VALUES (%s,%s,%s)
                     ON CONFLICT (folio) DO UPDATE SET mime=EXCLUDED.mime, data=EXCLUDED.data, created_at=NOW()""",
                  (folio, mime, raw))
        if st == "confirmado":  # comprobante del saldo
            rc["kind"] = "saldo"; d["receipt"] = rc
            _store_save(c, folio, d)
        elif st == "vencido":  # llegó tarde: se vuelve a apartar solo si las piezas siguen libres
            rc["late"] = True
            gone = _store_free_ok(c, slug, j)
            if gone:
                rc["noStock"] = True; d["receipt"] = rc
                _store_save(c, folio, d)
            else:
                d["receipt"] = rc
                _store_save(c, folio, d, "revision", STORE_REVIEW_HOURS)
        else:
            d["receipt"] = rc
            _store_save(c, folio, d, "revision" if st == "pendiente" else None, STORE_REVIEW_HOURS)
        c.execute("""SELECT folio,data,client,phone,total,deposit,status,created_at,expires_at,updated_at
                     FROM store_requests WHERE folio=%s""", (folio,))
        return c.fetchone()
    try:
        res = _cloud_db(work)
    except Exception:
        app.logger.exception("Error al guardar comprobante")
        return jsonify(error="No se pudo subir. Intenta de nuevo."), 503
    if res == "missing":
        return jsonify(error="No encontramos ese pedido."), 404
    if res == "state":
        return jsonify(error="Este pedido ya no necesita comprobante."), 409
    return jsonify(ok=True, order=_store_public_json(res))

@app.route("/c/img/<img_id>", methods=["GET"])
@limiter.limit("1200/minute")
def cat_image(img_id):
    if not CAT_IMG_RE.match(img_id or ""):
        return "", 404
    try:
        row = _cloud_db(lambda c: (c.execute("SELECT mime,data FROM vip_catalog_images WHERE id=%s", (img_id,)), c.fetchone())[1])
    except Exception:
        return "", 503
    if not row:
        return "", 404
    resp = _CatResponse(bytes(row[1]), mimetype=row[0])
    resp.headers["Cache-Control"] = "public, max-age=31536000, immutable"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp

@app.route("/c/<slug>", methods=["GET"])
def cat_page(slug):
    slug = str(slug or "").lower()
    title, desc, image, accent = "Catálogo", "Haz tu pedido por WhatsApp.", "", "#8e2a8c"
    try:
        row = _cat_public_row(slug)
    except Exception:
        row = None
    if row:
        biz = (_cat_json.loads(row[1]).get("biz") or {})
        title = (biz.get("name") or "Catálogo") + " · Catálogo"
        desc = biz.get("slogan") or "Mira nuestros productos y haz tu pedido por WhatsApp."
        if biz.get("logo"):
            image = "https://" + request.host + "/c/img/" + biz["logo"]
        accent = biz.get("accent") or accent
    boot = "window.__CAT__=" + _cat_json.dumps({"slug": slug, "base": ""}).replace("</", "<\\/") + ";"
    page = (_store_page().replace("__TITLE__", _cat_html.escape(title)).replace("__DESC__", _cat_html.escape(desc))
            .replace("__IMAGE__", _cat_html.escape(image)).replace("__ACCENT__", _cat_html.escape(accent))
            .replace("__BOOT__", boot))
    resp = _CatResponse(page, mimetype="text/html")
    resp.headers["Cache-Control"] = "no-cache"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp

_STORE_PAGE = None
def _store_page():
    """La tienda pública vive en tienda.html (en la raíz del repositorio); si falta, se usa el catálogo anterior."""
    global _STORE_PAGE
    if _STORE_PAGE is None:
        try:
            with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "tienda.html"), encoding="utf-8") as f:
                _STORE_PAGE = f.read()
        except Exception:
            _STORE_PAGE = CAT_PAGE_HTML
    return _STORE_PAGE

CAT_PAGE_HTML = r"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>__TITLE__</title>
<meta name="description" content="__DESC__">
<meta property="og:type" content="website">
<meta property="og:title" content="__TITLE__">
<meta property="og:description" content="__DESC__">
<meta property="og:image" content="__IMAGE__">
<meta name="theme-color" content="__ACCENT__">
<style>
:root{--ac:#c9973f;--act:#fff;--bg:#f6f4f0;--card:#fff;--tx:#1d1a16;--mu:#6f675b;--ln:#e7e1d6;--ok:#1fa855}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html,body{margin:0;background:var(--bg);color:var(--tx);font-family:system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif}
button,input,textarea{font:inherit;color:inherit}
img{display:block;max-width:100%}
.wrap{max-width:980px;margin:0 auto;padding:0 14px 120px}
.ld,.na{min-height:70vh;display:grid;place-items:center;text-align:center;color:var(--mu);padding:30px}
.na b{display:block;font-size:20px;color:var(--tx);margin-bottom:6px}
.hero{position:relative;margin:0;padding:26px 18px 22px;background:linear-gradient(135deg,var(--ac),color-mix(in srgb,var(--ac) 65%,#000));color:var(--act);overflow:hidden}
.hero::after{content:"";position:absolute;right:-60px;top:-60px;width:220px;height:220px;border-radius:50%;background:rgba(255,255,255,.12)}
.hero-in{position:relative;z-index:1;display:flex;gap:14px;align-items:center;max-width:952px;margin:0 auto}
.logo{flex:none;width:74px;height:74px;border-radius:50%;background:#fff;border:3px solid rgba(255,255,255,.7);overflow:hidden;display:grid;place-items:center;font-weight:800;font-size:28px;color:var(--ac);box-shadow:0 6px 18px rgba(0,0,0,.18)}
.logo img{width:100%;height:100%;object-fit:cover}
.hero h1{margin:0;font-size:24px;line-height:1.15;letter-spacing:-.01em}
.hero p{margin:4px 0 0;font-size:14px;opacity:.9}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}
.chip{font-size:12px;font-weight:700;padding:5px 10px;border-radius:20px;background:rgba(255,255,255,.18);border:1px solid rgba(255,255,255,.3)}
.note{margin:14px 0 0;background:var(--card);border:1px solid var(--ln);border-radius:14px;padding:12px 14px;font-size:14px;line-height:1.5;color:var(--mu);white-space:pre-line}
.tools{position:sticky;top:0;z-index:5;background:var(--bg);padding:12px 0 8px;margin-top:4px}
.search{width:100%;border:1px solid var(--ln);background:var(--card);border-radius:12px;padding:12px 14px;font-size:15px;outline:none}
.search:focus{border-color:var(--ac)}
.cats{display:flex;gap:6px;overflow-x:auto;padding:10px 0 2px;scrollbar-width:none}
.cats::-webkit-scrollbar{display:none}
.cats button{flex:none;border:1px solid var(--ln);background:var(--card);border-radius:20px;padding:7px 14px;font-size:13px;font-weight:700;cursor:pointer;color:var(--mu)}
.cats button.on{background:var(--ac);border-color:var(--ac);color:var(--act)}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-top:6px}
@media(min-width:640px){.grid{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media(min-width:900px){.grid{grid-template-columns:repeat(4,minmax(0,1fr))}}
.card{position:relative;background:var(--card);border:1px solid var(--ln);border-radius:14px;overflow:hidden;cursor:pointer;display:flex;flex-direction:column;text-align:left;padding:0}
.ph{position:relative;aspect-ratio:1/1;background:linear-gradient(135deg,color-mix(in srgb,var(--ac) 25%,#fff),color-mix(in srgb,var(--ac) 8%,#fff));display:grid;place-items:center;font-size:34px;font-weight:800;color:color-mix(in srgb,var(--ac) 70%,#000)}
.ph img{position:absolute;inset:0;width:100%;height:100%;object-fit:cover}
.badge{position:absolute;left:8px;top:8px;z-index:1;font-size:11px;font-weight:800;padding:4px 8px;border-radius:20px;background:var(--ac);color:var(--act)}
.out{position:absolute;inset:0;z-index:2;background:rgba(255,255,255,.6);display:grid;place-items:center;font-weight:800;font-size:13px;color:#7a2a2a;letter-spacing:.06em}
.ci{padding:10px 11px 12px;display:grid;gap:3px}
.ci b{font-size:14px;line-height:1.25;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.ci span{font-size:15px;font-weight:800;color:color-mix(in srgb,var(--ac) 80%,#000)}
.add{position:absolute;right:8px;bottom:8px;width:34px;height:34px;border-radius:50%;border:0;background:var(--ac);color:var(--act);font-size:20px;font-weight:700;line-height:1;cursor:pointer;box-shadow:0 4px 12px rgba(0,0,0,.18)}
.empty{grid-column:1/-1;text-align:center;color:var(--mu);padding:30px 10px;font-size:14px}
.bar{position:fixed;left:0;right:0;bottom:0;z-index:20;padding:10px 14px calc(10px + env(safe-area-inset-bottom));background:linear-gradient(transparent,rgba(0,0,0,.08) 30%)}
.bar button{display:flex;justify-content:space-between;align-items:center;width:100%;max-width:560px;margin:0 auto;border:0;border-radius:16px;padding:15px 18px;background:var(--ok);color:#fff;font-size:15px;font-weight:800;cursor:pointer;box-shadow:0 10px 26px rgba(31,168,85,.35)}
.ov{position:fixed;inset:0;z-index:30;background:rgba(10,8,6,.5);display:flex;align-items:flex-end;justify-content:center;animation:fd .2s}
@keyframes fd{from{opacity:0}}
.sheet{width:100%;max-width:560px;max-height:92vh;overflow:auto;background:var(--card);border-radius:22px 22px 0 0;padding:0 0 calc(18px + env(safe-area-inset-bottom));animation:up .25s}
@keyframes up{from{transform:translateY(40px);opacity:.5}}
@media(min-width:640px){.ov{align-items:center}.sheet{border-radius:22px}}
.sh-img{position:relative;aspect-ratio:4/3;background:var(--bg)}
.sh-img img{width:100%;height:100%;object-fit:contain;background:#fff}
.x{position:absolute;right:10px;top:10px;z-index:2;width:36px;height:36px;border-radius:50%;border:0;background:rgba(255,255,255,.92);font-size:18px;cursor:pointer;box-shadow:0 2px 8px rgba(0,0,0,.2)}
.sh-b{padding:16px 18px;display:grid;gap:12px}
.sh-b h2{margin:0;font-size:20px}
.price{font-size:20px;font-weight:800;color:color-mix(in srgb,var(--ac) 80%,#000)}
.desc{margin:0;color:var(--mu);font-size:14px;line-height:1.5;white-space:pre-line}
.lbl{font-size:12px;font-weight:800;letter-spacing:.06em;text-transform:uppercase;color:var(--mu);margin-bottom:6px}
.opts{display:flex;flex-wrap:wrap;gap:6px}
.opts button{min-width:44px;border:1.5px solid var(--ln);background:#fff;border-radius:10px;padding:8px 12px;font-weight:700;cursor:pointer}
.opts button.on{border-color:var(--ac);background:color-mix(in srgb,var(--ac) 14%,#fff)}
.need{color:#b3261e;font-size:12px;font-weight:700}
.row{display:flex;align-items:center;justify-content:space-between;gap:12px}
.qty{display:flex;align-items:center;border:1px solid var(--ln);border-radius:12px;overflow:hidden}
.qty button{width:40px;height:40px;border:0;background:#fff;font-size:20px;cursor:pointer}
.qty span{min-width:34px;text-align:center;font-weight:800}
.cta{width:100%;border:0;border-radius:14px;padding:15px;background:var(--ac);color:var(--act);font-size:16px;font-weight:800;cursor:pointer}
.cta.wa{background:var(--ok);color:#fff}
.cta:disabled{opacity:.5;cursor:not-allowed}
.it{display:grid;grid-template-columns:56px minmax(0,1fr) auto;gap:10px;align-items:center;padding:10px 0;border-bottom:1px solid var(--ln)}
.it .ph{border-radius:10px;font-size:18px;aspect-ratio:1/1;overflow:hidden}
.it b{font-size:14px;display:block}.it small{color:var(--mu);font-size:12px}
.it .qty button{width:32px;height:32px;font-size:16px}
.fld{display:grid;gap:5px;font-size:13px;font-weight:700;color:var(--mu)}
.fld input,.fld textarea{border:1px solid var(--ln);border-radius:11px;padding:11px 12px;font-size:15px;font-weight:400;color:var(--tx);outline:none;resize:vertical}
.fld input:focus,.fld textarea:focus{border-color:var(--ac)}
.tot{display:flex;justify-content:space-between;font-size:18px;font-weight:800}
.msg{white-space:pre-wrap;background:#e9f9ef;border:1px solid #bfe8cf;border-radius:12px;padding:12px;font-size:13px;line-height:1.45}
.toast{position:fixed;left:50%;bottom:90px;transform:translateX(-50%);z-index:40;background:#1d1a16;color:#fff;padding:10px 16px;border-radius:30px;font-size:14px;font-weight:700;animation:fd .2s}
.foot{text-align:center;margin:30px 0 0;font-size:12px;color:var(--mu)}
.foot a{color:inherit;font-weight:700}
</style>
</head>
<body>
<div id="app"><div class="ld">Cargando catálogo…</div></div>
<script>__BOOT__</script>
<script>
(function(){
"use strict";
var C=window.__CAT__||{},base=C.base||"",slug=C.slug||"",app=document.getElementById("app");
var D=null,cart=[],cat="Todos",q="";
function esc(t){return String(t==null?"":t).replace(/[&<>"']/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c];});}
function money(v){try{return Number(v||0).toLocaleString("es-MX",{style:"currency",currency:"MXN",maximumFractionDigits:2});}catch(e){return "$"+(Math.round(v*100)/100);}}
function img(v){if(!v)return"";if(/^data:image\//.test(v))return v;if(/^[0-9a-f]{32}$/.test(v))return base+"/c/img/"+v;return"";}
function initial(t){return esc((String(t||"?").trim()[0]||"?").toUpperCase());}
function key(){return "cz_cart_"+slug;}
function load(){if(C.preview)return;try{var a=JSON.parse(localStorage.getItem(key())||"[]");if(Array.isArray(a))cart=a;}catch(e){}}
function save(){if(C.preview)return;try{localStorage.setItem(key(),JSON.stringify(cart));}catch(e){}}
function lum(h){var n=parseInt(String(h).slice(1),16);if(isNaN(n))return 0;return((n>>16)*.299+(n>>8&255)*.587+(n&255)*.114)/255;}
function toast(t){var d=document.createElement("div");d.className="toast";d.textContent=t;document.body.appendChild(d);setTimeout(function(){d.remove();},1500);}
function prod(id){for(var i=0;i<D.products.length;i++)if(D.products[i].id===id)return D.products[i];return null;}
function render(){var b=D.biz||{},ps=(D.products||[]).filter(function(p){return p.name;});
 var ac=/^#[0-9a-fA-F]{6}$/.test(b.accent||"")?b.accent:"#c9973f";document.documentElement.style.setProperty("--ac",ac);document.documentElement.style.setProperty("--act",lum(ac)>.62?"#1d1a16":"#fff");
 if(!C.preview&&b.name)document.title=b.name+" · Catálogo";
 var cats=["Todos"];ps.forEach(function(p){if(p.cat&&cats.indexOf(p.cat)<0)cats.push(p.cat);});if(cats.indexOf(cat)<0)cat="Todos";
 var list=ps.filter(function(p){return(cat==="Todos"||p.cat===cat)&&(!q||(p.name+" "+(p.desc||"")+" "+(p.cat||"")).toLowerCase().indexOf(q)>=0);});
 list.sort(function(a,c){return(c.star?1:0)-(a.star?1:0)||(c.on===false?0:1)-(a.on===false?0:1);});
 var lg=img(b.logo);
 app.innerHTML='<header class="hero"><div class="hero-in"><div class="logo">'+(lg?'<img src="'+esc(lg)+'" alt="">':initial(b.name))+'</div><div><h1>'+esc(b.name||"Mi negocio")+'</h1>'+(b.slogan?'<p>'+esc(b.slogan)+'</p>':'')+'<div class="chips"><span class="chip">💬 Pedidos por WhatsApp</span>'+(b.delivery?'<span class="chip">🚚 '+esc(b.delivery)+'</span>':'')+'</div></div></div></header>'+
 '<div class="wrap">'+(b.note?'<div class="note">'+esc(b.note)+'</div>':'')+
 '<div class="tools"><input class="search" id="czQ" placeholder="Buscar producto…" value="'+esc(q)+'" aria-label="Buscar producto">'+(cats.length>2?'<div class="cats">'+cats.map(function(c){return'<button type="button" data-cat="'+esc(c)+'" class="'+(c===cat?"on":"")+'">'+esc(c)+'</button>';}).join("")+'</div>':'')+'</div>'+
 '<div class="grid">'+(list.length?list.map(function(p){var u=img(p.img),off=p.on===false;return'<div class="card" role="button" tabindex="0" data-p="'+esc(p.id)+'"><div class="ph">'+(u?'<img loading="lazy" src="'+esc(u)+'" alt="">':initial(p.name))+(p.star?'<span class="badge">⭐ Destacado</span>':'')+(off?'<span class="out">AGOTADO</span>':'')+'</div><div class="ci"><b>'+esc(p.name)+'</b><span>'+money(p.price)+'</span></div>'+(off?'':'<button type="button" class="add" data-add="'+esc(p.id)+'" aria-label="Agregar '+esc(p.name)+'">+</button>')+'</div>';}).join(""):'<div class="empty">'+(ps.length?'No hay productos con esa búsqueda.':'Aún no hay productos en este catálogo.')+'</div>')+'</div>'+
 '<p class="foot">Catálogo creado con <a href="https://cruzsublim.com" target="_blank" rel="noopener">Cruz Sublime</a></p></div>'+bar();
 var s=document.getElementById("czQ");s.addEventListener("input",function(){q=s.value.trim().toLowerCase();var pos=s.selectionStart;render();var n=document.getElementById("czQ");n.focus();try{n.setSelectionRange(pos,pos);}catch(e){}});}
function count(){return cart.reduce(function(a,i){return a+i.qty;},0);}
function total(){return cart.reduce(function(a,i){return a+i.qty*i.price;},0);}
function bar(){var n=count();return n?'<div class="bar"><button type="button" id="czCart"><span>🛒 '+n+' producto'+(n>1?'s':'')+' · '+money(total())+'</span><span>Ver pedido →</span></button></div>':'';}
function close(){var o=document.querySelector(".ov");if(o)o.remove();document.body.style.overflow="";}
function sheet(html){close();var o=document.createElement("div");o.className="ov";o.innerHTML='<div class="sheet" role="dialog" aria-modal="true">'+html+'</div>';o.addEventListener("click",function(e){if(e.target===o)close();});document.body.appendChild(o);document.body.style.overflow="hidden";return o;}
function openProduct(id){var p=prod(id);if(!p)return;var st={size:"",color:"",qty:1},u=img(p.img);
 var o=sheet('<div class="sh-img">'+(u?'<img src="'+esc(u)+'" alt="">':'<div class="ph" style="height:100%;aspect-ratio:auto">'+initial(p.name)+'</div>')+'<button type="button" class="x" data-x aria-label="Cerrar">✕</button></div><div class="sh-b"><div><h2>'+esc(p.name)+'</h2><div class="price">'+money(p.price)+'</div></div>'+(p.desc?'<p class="desc">'+esc(p.desc)+'</p>':'')+
  (p.sizes&&p.sizes.length?'<div><div class="lbl">Talla <span class="need" data-need="size" hidden>· elige una</span></div><div class="opts" data-o="size">'+p.sizes.map(function(s){return'<button type="button" data-v="'+esc(s)+'">'+esc(s)+'</button>';}).join("")+'</div></div>':'')+
  (p.colors&&p.colors.length?'<div><div class="lbl">Color <span class="need" data-need="color" hidden>· elige uno</span></div><div class="opts" data-o="color">'+p.colors.map(function(s){return'<button type="button" data-v="'+esc(s)+'">'+esc(s)+'</button>';}).join("")+'</div></div>':'')+
  '<div class="row"><div class="lbl" style="margin:0">Cantidad</div><div class="qty"><button type="button" data-q="-1" aria-label="Menos">−</button><span data-qv>1</span><button type="button" data-q="1" aria-label="Más">+</button></div></div>'+
  (p.on===false?'<button type="button" class="cta" disabled>Agotado</button>':'<button type="button" class="cta" data-addc>Agregar · '+money(p.price)+'</button>')+'</div>');
 o.addEventListener("click",function(e){var t=e.target.closest("button");if(!t)return;
  if(t.hasAttribute("data-x")){close();return;}
  var grp=t.parentElement&&t.parentElement.getAttribute("data-o");if(grp){st[grp]=t.getAttribute("data-v");t.parentElement.querySelectorAll("button").forEach(function(b){b.classList.toggle("on",b===t);});var nd=o.querySelector('[data-need="'+grp+'"]');if(nd)nd.hidden=true;return;}
  if(t.hasAttribute("data-q")){st.qty=Math.max(1,Math.min(999,st.qty+parseInt(t.getAttribute("data-q"),10)));o.querySelector("[data-qv]").textContent=st.qty;var c=o.querySelector("[data-addc]");if(c)c.textContent="Agregar · "+money(p.price*st.qty);return;}
  if(t.hasAttribute("data-addc")){var miss=false;if(p.sizes&&p.sizes.length&&!st.size){o.querySelector('[data-need="size"]').hidden=false;miss=true;}if(p.colors&&p.colors.length&&!st.color){o.querySelector('[data-need="color"]').hidden=false;miss=true;}if(miss)return;
   addItem(p,st.size,st.color,st.qty);close();toast("Agregado al pedido ✓");}});}
function addItem(p,size,color,qty){var k=p.id+"|"+size+"|"+color;for(var i=0;i<cart.length;i++)if(cart[i].k===k){cart[i].qty+=qty;save();render();return;}
 cart.push({k:k,id:p.id,name:p.name,price:Number(p.price)||0,size:size,color:color,qty:qty,img:p.img||""});save();render();}
function message(name,notes){var b=D.biz||{},L=["¡Hola"+(b.name?" "+b.name:"")+"! 👋 Quiero hacer este pedido:",""];
 cart.forEach(function(i){var ex=[i.size?"Talla "+i.size:"",i.color||""].filter(Boolean).join(", ");L.push("• "+i.qty+" × "+i.name+(ex?" ("+ex+")":"")+" — "+money(i.qty*i.price));});
 L.push("","*Total: "+money(total())+" MXN*");if(name)L.push("Nombre: "+name);if(notes)L.push("Notas: "+notes);
 if(!C.preview&&slug)L.push("","Pedido desde el catálogo: "+location.origin+"/c/"+slug);return L.join("\n");}
function openCart(){var b=D.biz||{},phone=String(b.phone||"").replace(/\D/g,"");
 function body(){return'<div class="sh-b" style="padding-top:20px"><div class="row"><h2>Tu pedido</h2><button type="button" class="x" style="position:static" data-x aria-label="Cerrar">✕</button></div><div>'+cart.map(function(i,ix){var u=img(i.img),ex=[i.size?"Talla "+i.size:"",i.color||""].filter(Boolean).join(" · ");return'<div class="it"><div class="ph">'+(u?'<img src="'+esc(u)+'" alt="">':initial(i.name))+'</div><div><b>'+esc(i.name)+'</b><small>'+esc(ex)+(ex?" · ":"")+money(i.price)+'</small></div><div class="qty"><button type="button" data-ci="'+ix+'" data-d="-1" aria-label="Menos">−</button><span>'+i.qty+'</span><button type="button" data-ci="'+ix+'" data-d="1" aria-label="Más">+</button></div></div>';}).join("")+'</div>'+
  '<div class="tot"><span>Total</span><span>'+money(total())+'</span></div><label class="fld">Tu nombre<input id="czName" maxlength="60" autocomplete="name" placeholder="Opcional"></label><label class="fld">Notas para el pedido<textarea id="czNotes" rows="2" maxlength="300" placeholder="Ej. para el viernes, entrega en el centro"></textarea></label>'+
  (phone?'<button type="button" class="cta wa" data-send>💬 Pedir por WhatsApp</button>':'<button type="button" class="cta wa" disabled>El negocio aún no configuró su WhatsApp</button>')+'<div data-prev></div></div>';}
 var o=sheet(body()),nm="",nt="";
 o.addEventListener("input",function(e){if(e.target.id==="czName")nm=e.target.value;if(e.target.id==="czNotes")nt=e.target.value;});
 o.addEventListener("click",function(e){var t=e.target.closest("button");if(!t)return;if(t.hasAttribute("data-x")){close();return;}
  if(t.hasAttribute("data-ci")){var i=parseInt(t.getAttribute("data-ci"),10),d=parseInt(t.getAttribute("data-d"),10);cart[i].qty+=d;if(cart[i].qty<=0)cart.splice(i,1);save();render();if(!cart.length){close();return;}o.querySelector(".sheet").innerHTML=body();var a=o.querySelector("#czName"),n2=o.querySelector("#czNotes");a.value=nm;n2.value=nt;return;}
  if(t.hasAttribute("data-send")){var msg=message(nm.trim(),nt.trim());
   if(C.preview){o.querySelector("[data-prev]").innerHTML='<div class="lbl">Vista previa del mensaje</div><div class="msg">'+esc(msg)+'</div>';return;}
   try{fetch(base+"/api/catalog/"+encodeURIComponent(slug)+"/order",{method:"POST",keepalive:true});}catch(err){}
   location.href="https://wa.me/"+phone+"?text="+encodeURIComponent(msg);}});}
app.addEventListener("click",function(e){var a=e.target.closest("[data-add]");if(a){var p=prod(a.getAttribute("data-add"));if(p&&!(p.sizes&&p.sizes.length)&&!(p.colors&&p.colors.length)){addItem(p,"","",1);toast("Agregado al pedido ✓");}else openProduct(a.getAttribute("data-add"));return;}
 var c=e.target.closest("[data-p]");if(c){openProduct(c.getAttribute("data-p"));return;}
 var k=e.target.closest("[data-cat]");if(k){cat=k.getAttribute("data-cat");render();return;}
 if(e.target.closest("#czCart"))openCart();});
app.addEventListener("keydown",function(e){if(e.key==="Enter"){var c=e.target.closest("[data-p]");if(c)openProduct(c.getAttribute("data-p"));}});
document.addEventListener("keydown",function(e){if(e.key==="Escape")close();});
function start(d){D=d||{biz:{},products:[]};D.products=D.products||[];load();cart=cart.filter(function(i){return prod(i.id);});render();}
window.addEventListener("message",function(e){if(C.preview&&e.data&&e.data.type==="cz-data"){D=e.data.data;D.products=D.products||[];render();}});
if(C.data)start(C.data);
else if(slug)fetch(base+"/api/catalog/"+encodeURIComponent(slug)).then(function(r){if(!r.ok)throw 0;return r.json();}).then(function(j){start(j.data);}).catch(function(){app.innerHTML='<div class="na"><div><b>Este catálogo no está disponible</b>Pídele al negocio su enlace actualizado.</div></div>';});
else app.innerHTML='<div class="na"><div><b>Catálogo no encontrado</b></div></div>';
})();
</script>
</body>
</html>
"""


# ===================== Pedidos en la nube (app del celular + Gestor de Pedidos) =====================
# Cada miembro con código vigente (cualquier plan) guarda sus pedidos ligados a su correo,
# así los ve igual en la computadora y en el celular, y no los pierde al renovar.
# Sincronización: el dispositivo manda solo lo que cambió y recibe lo que cambió en otros dispositivos.
# Gana la versión con updated_ms más reciente; los borrados se guardan como "lápida" para propagarse.
ORDERS_MAX = 5000
ORDERS_PER_SYNC = 1000
ORDER_STATUSES = ("Pendiente", "En producción", "Listo", "Entregado", "Cancelado")
ORDER_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{6,64}$")

def _init_orders():
    def work(c):
        c.execute("""CREATE TABLE IF NOT EXISTS member_orders (
            owner TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL DEFAULT '{}',
            updated_ms BIGINT NOT NULL DEFAULT 0, deleted BOOLEAN NOT NULL DEFAULT FALSE,
            synced_ms BIGINT NOT NULL DEFAULT 0, PRIMARY KEY (owner, id))""")
        c.execute("CREATE INDEX IF NOT EXISTS member_orders_sync ON member_orders(owner, synced_ms)")
    try:
        _cloud_db(work)
    except Exception as e:
        print("Orders init:", type(e).__name__)
_init_orders()

def _ord_num(value, top):
    try:
        v = float(value)
    except (TypeError, ValueError):
        return 0.0
    if v != v:  # NaN
        return 0.0
    return round(max(0.0, min(v, top)), 2)

def _ord_clean(o):
    """Solo se guardan los campos conocidos, con largo y valores acotados."""
    s = lambda k, n: re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(o.get(k) or ""))[:n].strip()
    due = s("due", 10)
    status = s("status", 20)
    try:
        qty = int(float(o.get("qty") or 1))
    except (TypeError, ValueError):
        qty = 1
    return {
        "client": s("client", 100), "phone": s("phone", 30), "product": s("product", 120),
        "qty": max(1, min(qty, 100000)), "unitPrice": _ord_num(o.get("unitPrice"), 10_000_000),
        "total": _ord_num(o.get("total"), 10_000_000), "paid": _ord_num(o.get("paid"), 10_000_000),
        "due": due if re.match(r"^\d{4}-\d{2}-\d{2}$", due) else "",
        "status": status if status in ORDER_STATUSES else "Pendiente",
        "notes": s("notes", 1500), "folio": s("folio", 40), "created": s("created", 40), "updated": s("updated", 40),
        # Costo del pedido (material, tinta, envío): opcional, para la "Ganancia estimada". 19 dic 2026.
        "cost": _ord_num(o.get("cost"), 10_000_000),
    }

@app.route("/api/orders/sync", methods=["POST"])
@limiter.limit("60/minute;2000/day")
def orders_sync():
    member = _member()
    if not member:
        return jsonify(error="Tu sesión venció o tu membresía no está vigente. Vuelve a entrar con tu correo y código."), 401
    owner = member["email"].lower()
    body = request.get_json(silent=True) or {}
    items = body.get("orders") if isinstance(body.get("orders"), list) else []
    if len(items) > ORDERS_PER_SYNC:
        return jsonify(error="Demasiados cambios en un solo envío"), 413
    try:
        since = max(0, int(body.get("since") or 0))
    except (TypeError, ValueError):
        since = 0
    now_ms = int(time.time() * 1000)

    def work(c):
        c.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ("orders:" + owner,))
        c.execute("SELECT COUNT(*) FROM member_orders WHERE owner=%s AND NOT deleted", (owner,))
        active = c.fetchone()[0]
        rejected = 0
        rejected_ids = []  # los que NO se guardaron: la app los conserva como pendientes y vuelve a intentar
        for raw in items:
            if not isinstance(raw, dict):
                continue
            oid = str(raw.get("id") or "")
            if not ORDER_ID_RE.match(oid):
                rejected += 1
                if oid:
                    rejected_ids.append(oid[:80])
                continue
            try:
                upd = int(raw.get("updated_ms") or 0)
            except (TypeError, ValueError):
                upd = 0
            upd = max(0, min(upd, now_ms + 86_400_000))  # no se aceptan fechas del futuro lejano
            deleted = bool(raw.get("deleted"))
            data = "{}" if deleted else _cat_json.dumps(_ord_clean(raw), ensure_ascii=False)
            if not deleted:
                c.execute("SELECT deleted FROM member_orders WHERE owner=%s AND id=%s", (owner, oid))
                row = c.fetchone()
                if (row is None or row[0]) and active >= ORDERS_MAX:
                    rejected += 1
                    rejected_ids.append(oid)
                    continue
            c.execute("""INSERT INTO member_orders (owner, id, data, updated_ms, deleted, synced_ms)
                         VALUES (%s, %s, %s, %s, %s, %s)
                         ON CONFLICT (owner, id) DO UPDATE SET data=EXCLUDED.data, updated_ms=EXCLUDED.updated_ms,
                             deleted=EXCLUDED.deleted, synced_ms=EXCLUDED.synced_ms
                         WHERE member_orders.updated_ms < EXCLUDED.updated_ms
                         RETURNING (xmax = 0)""", (owner, oid, data, upd, deleted, now_ms))
            res = c.fetchone()
            if res is not None and not deleted and res[0]:
                active += 1
        # Margen de 5 s para no perder cambios que llegan casi al mismo tiempo (la mezcla es idempotente).
        c.execute("""SELECT id, data, updated_ms, deleted FROM member_orders
                     WHERE owner=%s AND synced_ms >= %s ORDER BY updated_ms""", (owner, max(0, since - 5000)))
        return c.fetchall(), rejected, rejected_ids
    try:
        rows, rejected, rejected_ids = _cloud_db(work)
    except Exception:
        app.logger.exception("Error al sincronizar pedidos")
        return jsonify(error="No se pudieron guardar tus pedidos en la nube; siguen guardados en tu dispositivo"), 503
    out = []
    for oid, data, upd, deleted in rows:
        if deleted:
            out.append({"id": oid, "updated_ms": upd, "deleted": True})
        else:
            try:
                d = _cat_json.loads(data)
            except Exception:
                continue
            d.update({"id": oid, "updated_ms": upd})
            out.append(d)
    resp = jsonify(orders=out, server_ms=now_ms, rejected=rejected, rejected_ids=rejected_ids, limit=ORDERS_MAX)
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ===================== Contador de Canva Pro (lugares reales por periodo) =====================
# 15 lugares cada 3 días. Solo baja cuando el administrador genera un código de plan
# Medio, Premium VIP o Anual (es decir, después de verificar el pago). Nunca baja solo.
from datetime import timezone as _tz

CANVA_SLOTS_TOTAL = int(os.environ.get("CANVA_SLOTS_TOTAL", "15"))
CANVA_PERIOD_DAYS = int(os.environ.get("CANVA_PERIOD_DAYS", "3"))
CANVA_PLANS = ("medio", "premium_vip", "anual")
_MX = _tz(timedelta(hours=-6))  # Ciudad de México (sin horario de verano desde 2022)
# Inicio del primer periodo: 18 nov 2026, 00:00 hora de CDMX. Se puede cambiar con CANVA_PERIOD_ANCHOR (AAAA-MM-DD).
_anchor_txt = os.environ.get("CANVA_PERIOD_ANCHOR", "2026-11-18").strip()
try:
    CANVA_ANCHOR = datetime.strptime(_anchor_txt, "%Y-%m-%d").replace(tzinfo=_MX)
except ValueError:
    CANVA_ANCHOR = datetime(2026, 11, 18, tzinfo=_MX)

def _canva_period(now=None):
    now = now or datetime.now(_tz.utc)
    span = timedelta(days=CANVA_PERIOD_DAYS)
    idx = int((now - CANVA_ANCHOR) // span)
    start = CANVA_ANCHOR + idx * span
    return start.strftime("%Y-%m-%d"), start, start + span

def _init_canva():
    def work(c):
        c.execute("""CREATE TABLE IF NOT EXISTS canva_slot_periods (
            period TEXT PRIMARY KEY, used INTEGER NOT NULL DEFAULT 0,
            updated_at TIMESTAMP DEFAULT NOW())""")
        c.execute("""CREATE TABLE IF NOT EXISTS canva_slot_log (
            code TEXT PRIMARY KEY, period TEXT NOT NULL, plan TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT NOW())""")
    try:
        _cloud_db(work)
    except Exception as e:
        print("Canva init:", type(e).__name__)
_init_canva()

def _canva_status():
    period, start, end = _canva_period()
    def work(c):
        c.execute("SELECT used FROM canva_slot_periods WHERE period=%s", (period,))
        row = c.fetchone()
        return row[0] if row else 0
    used = min(_cloud_db(work), CANVA_SLOTS_TOTAL)
    return {"total": CANVA_SLOTS_TOTAL, "used": used, "left": max(0, CANVA_SLOTS_TOTAL - used),
            "period_days": CANVA_PERIOD_DAYS, "period_start": start.isoformat(),
            "resets_at": end.isoformat()}

def _canva_take(code, plan):
    """Descuenta un lugar al generar un código de plan con Canva. Devuelve True si se descontó."""
    if plan not in CANVA_PLANS:
        return False
    period = _canva_period()[0]
    def work(c):
        c.execute("""INSERT INTO canva_slot_periods (period, used) VALUES (%s, 1)
                     ON CONFLICT (period) DO UPDATE SET used = canva_slot_periods.used + 1, updated_at = NOW()
                     WHERE canva_slot_periods.used < %s RETURNING used""", (period, CANVA_SLOTS_TOTAL))
        if not c.fetchone():
            return False
        c.execute("INSERT INTO canva_slot_log (code, period, plan) VALUES (%s, %s, %s) ON CONFLICT (code) DO NOTHING",
                  (code, period, plan))
        return True
    return _cloud_db(work)

def _canva_release(code):
    """Si se elimina un código del periodo actual, su lugar vuelve a quedar libre."""
    period = _canva_period()[0]
    def work(c):
        c.execute("DELETE FROM canva_slot_log WHERE code=%s AND period=%s RETURNING 1", (code, period))
        if c.fetchone():
            c.execute("UPDATE canva_slot_periods SET used = GREATEST(used - 1, 0), updated_at = NOW() WHERE period=%s",
                      (period,))
            return True
        c.execute("DELETE FROM canva_slot_log WHERE code=%s", (code,))
        return False
    return _cloud_db(work)

@app.route("/api/canva/slots", methods=["GET"])
@limiter.limit("60/minute")
def canva_slots():
    try:
        info = _canva_status()
    except Exception:
        return jsonify(error="Contador no disponible"), 503
    resp = jsonify(info)
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ===================== Entrega automática de códigos al pagar con tarjeta (Stripe) =====================
# 21 dic 2026. Stripe avisa a /api/pagos/stripe cuando un pago queda cobrado; aquí se crea (o renueva) el código
# y se le manda al cliente por correo. El panel manual sigue igual. Mientras no exista la variable
# STRIPE_WEBHOOK_SECRET en Render, todo esto queda apagado.
import hmac as _pay_hmac, hashlib as _pay_hashlib, json as _pay_json

STRIPE_WEBHOOK_SECRET = os.environ.get("STRIPE_WEBHOOK_SECRET", "").strip()
# Sandbox de Stripe (pruebas). Llega a otra dirección (/api/pagos/stripe-prueba), con otra clave, y solo crea
# códigos de PRUEBA para los correos de STRIPE_TEST_EMAILS; nunca toca códigos reales y se borran a las 24 horas.
STRIPE_WEBHOOK_SECRET_TEST = os.environ.get("STRIPE_WEBHOOK_SECRET_TEST", "").strip()
STRIPE_TEST_EMAILS = {e.strip().lower() for e in os.environ.get("STRIPE_TEST_EMAILS", "").split(",") if "@" in e}
# Portal de clientes de Stripe (donde el cliente cancela su suscripción). Opcional.
STRIPE_PORTAL_URL = os.environ.get("STRIPE_PORTAL_URL", "").strip()
STRIPE_PORTAL_URL_TEST = os.environ.get("STRIPE_PORTAL_URL_TEST", "").strip()
PAY_TEST_PREFIX = "PRUEBA · "
# Periodicidad de cada plan en Stripe: si una factura no cuadra (p. ej. el Anual cobrado cada mes),
# no se da acceso y queda "para revisar", porque el precio en Stripe estaría mal configurado.
PAY_PERIOD = {"basico": "mes", "medio": "mes", "premium_vip": "mes", "anual": "año"}
# El acceso termina en la fecha real de fin del periodo que facturó Stripe, más este margen. El margen cubre
# la hora o dos que Stripe tarda en cobrar la renovación, para que el cliente no se quede fuera mientras tanto.
# Solo aplica a suscripciones que se van a renovar: una cancelada vence justo al terminar lo que pagó.
# Ponlo en 0 para cortar exactamente en la fecha de Stripe.
PAY_GRACE = timedelta(hours=int(os.environ.get("STRIPE_GRACE_HOURS", "24") or 0))
# Precio cobrado en MXN (centavos) -> plan y días. Si cambias un precio en Stripe, cámbialo también aquí.
PAY_PLANS = {5500: ("basico", 30), 9900: ("medio", 30), 49900: ("anual", 365), 28000: ("premium_vip", 30)}
PAY_NAMES = {"basico": "Básico", "medio": "Medio", "anual": "Anual", "premium_vip": "Premium VIP"}
PAY_MAIL_TRIES = 5  # veces que se intenta mandar el correo antes de dejarlo para revisar a mano

def _init_pagos():
    def work(c):
        c.execute("""CREATE TABLE IF NOT EXISTS auto_payments (
            id TEXT PRIMARY KEY, email TEXT, name TEXT, plan TEXT, amount INTEGER, currency TEXT,
            code TEXT, action TEXT NOT NULL, expires TEXT, show_code BOOLEAN NOT NULL DEFAULT FALSE,
            mail_ok BOOLEAN NOT NULL DEFAULT FALSE, mail_tries INTEGER NOT NULL DEFAULT 0,
            note TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())""")
        c.execute("ALTER TABLE auto_payments ADD COLUMN IF NOT EXISTS ref TEXT")
        c.execute("CREATE INDEX IF NOT EXISTS auto_payments_ref ON auto_payments(ref)")
        c.execute("ALTER TABLE auto_payments ADD COLUMN IF NOT EXISTS test BOOLEAN NOT NULL DEFAULT FALSE")
        c.execute("ALTER TABLE auto_payments ADD COLUMN IF NOT EXISTS sub TEXT")
        c.execute("CREATE INDEX IF NOT EXISTS auto_payments_sub ON auto_payments(sub)")
        # Una fila por suscripción de Stripe: a qué código renueva y en qué estado está.
        c.execute("""CREATE TABLE IF NOT EXISTS stripe_subs (
            sub_id TEXT PRIMARY KEY, test BOOLEAN NOT NULL DEFAULT FALSE, code TEXT, email TEXT, plan TEXT,
            session_id TEXT, status TEXT NOT NULL DEFAULT 'activa', note TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())""")
        c.execute("CREATE INDEX IF NOT EXISTS stripe_subs_session ON stripe_subs(session_id)")
        c.execute("ALTER TABLE stripe_subs ADD COLUMN IF NOT EXISTS period_end TEXT")
        # Hora (de Stripe) del último aviso que cambió el estado: uno más viejo que llegue tarde no lo pisa.
        c.execute("ALTER TABLE stripe_subs ADD COLUMN IF NOT EXISTS status_at BIGINT")
        c.execute("""CREATE TABLE IF NOT EXISTS stripe_events (
            id TEXT PRIMARY KEY, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())""")
        c.execute("""CREATE TABLE IF NOT EXISTS mp_orders (
            ref TEXT PRIMARY KEY, plan TEXT NOT NULL, email TEXT NOT NULL, name TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())""")
        # Suscripción de Mercado Pago (preapproval) que nació de esta orden.
        c.execute("ALTER TABLE mp_orders ADD COLUMN IF NOT EXISTS preapproval_id TEXT")
        c.execute("CREATE INDEX IF NOT EXISTS mp_orders_preapproval ON mp_orders(preapproval_id)")
        # Control de tareas automáticas (la revisión diaria de Mercado Pago corre una sola vez al día).
        c.execute("CREATE TABLE IF NOT EXISTS pay_jobs (name TEXT PRIMARY KEY, last_run TIMESTAMPTZ, last_note TEXT)")
        # Consentimiento expreso del cobro automático (LFPC art. 76 Bis, fr. VIII). Solo se agregan registros.
        c.execute("""CREATE TABLE IF NOT EXISTS consents (
            folio TEXT PRIMARY KEY, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), medio TEXT NOT NULL, plan TEXT NOT NULL,
            amount INTEGER, periodicidad TEXT, email TEXT, texto TEXT NOT NULL, version_terminos TEXT, version_aviso TEXT,
            ip TEXT, ua TEXT, ref TEXT, sub TEXT, session_id TEXT, linked_at TIMESTAMPTZ)""")
        c.execute("CREATE INDEX IF NOT EXISTS consents_sub ON consents(sub)")
        # Nombre que el cliente escribió en la ventana (para el saludo de bienvenida).
        c.execute("ALTER TABLE consents ADD COLUMN IF NOT EXISTS nombre TEXT")
        # Cancelaciones con folio (LFPC art. 76 Bis, fr. IX).
        c.execute("""CREATE TABLE IF NOT EXISTS cancelaciones (
            folio TEXT PRIMARY KEY, sub_id TEXT NOT NULL, test BOOLEAN NOT NULL DEFAULT FALSE, email TEXT, code TEXT, plan TEXT,
            medio TEXT, origen TEXT, access_until TEXT, mail_ok BOOLEAN NOT NULL DEFAULT FALSE,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())""")
        c.execute("CREATE INDEX IF NOT EXISTS cancelaciones_sub ON cancelaciones(sub_id)")
        for t in ("consents", "cancelaciones"):
            c.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
    try:
        _cloud_db(work)
    except Exception as e:
        print("Pagos init:", type(e).__name__)
_init_pagos()

def _pay_signature_ok(payload, header, secret):
    """Comprueba que el aviso lo firmó Stripe y que tiene menos de 5 minutos."""
    stamp, sigs = "", []
    for part in str(header or "").split(","):
        k, _, v = part.strip().partition("=")
        if k == "t": stamp = v
        elif k == "v1": sigs.append(v)
    if not stamp.isdigit() or abs(time.time() - int(stamp)) > 300:
        return False
    if not secret:
        return False
    good = _pay_hmac.new(secret.encode(), stamp.encode() + b"." + payload, _pay_hashlib.sha256).hexdigest()
    return any(_pay_hmac.compare_digest(good.encode(), s.encode("utf-8", "replace")) for s in sigs)

def _pay_mail(to, subject, html, text):
    if not RESEND_API_KEY or not to:
        return False
    payload = {"from": RESEND_FROM_EMAIL, "to": [to], "subject": subject, "html": html, "text": text}
    if INVITE_REPLY_TO:
        payload["reply_to"] = INVITE_REPLY_TO
    try:
        r = requests.post("https://api.resend.com/emails", json=payload, timeout=10,
                          headers={"Authorization": f"Bearer {RESEND_API_KEY}", "Content-Type": "application/json"})
        if r.status_code == 200:
            return True
        print("Error de Resend (pago):", r.status_code, r.text[:300])
    except Exception as ex:
        print("Error al mandar código de pago:", type(ex).__name__)
    return False

def _pay_mail_client(p):
    """Correo del cliente: mismos pasos que el de la prueba de 24 h."""
    plan, renewed = PAY_NAMES[p["plan"]], p["action"] == "renovado"
    vence = datetime.strptime(p["expires"], "%Y-%m-%d %H:%M:%S").strftime("%d/%m/%Y")
    title = "¡Tu membresía fue renovada! 🎉" if renewed else "¡Tu membresía está lista! 🎉"
    canva = "Tu plan incluye 1 mes de Canva Pro de regalo. Para pedirlo, escríbenos por WhatsApp al 720 152 0366." \
        if p["plan"] in CANVA_PLANS and not renewed else ""
    e, c = escape(p["email"]), escape(p["code"])
    is_mp = str(p.get("sub") or "").startswith("mp:")
    portal = (STRIPE_PORTAL_URL_TEST if p.get("test") else STRIPE_PORTAL_URL) if p.get("sub") and not is_mp else ""
    cada = "cada año" if p.get("plan") == "anual" else "cada mes"
    cancel = (f"Tu suscripción se renueva sola {cada}. Puedes cancelarla cuando quieras y conservas el acceso "
              "hasta que termine el periodo que ya pagaste.") if p.get("sub") else ""
    html = f"""
    <div style="font-family:Arial,sans-serif;background:#0b0907;color:#f2e6c8;padding:28px;border-radius:18px;max-width:520px;margin:auto">
      <p style="text-align:center;color:#e2bd6a;font-weight:bold;letter-spacing:3px;font-size:12px;margin:0">PLAN {plan.upper()}</p>
      <h1 style="text-align:center;color:#f6dc93;font-family:Georgia,serif;margin:6px 0 18px">{title}</h1>
      <p style="margin:0 0 6px;color:#d9c393;font-size:12px;font-weight:bold">1. CORREO ELECTRÓNICO</p>
      <div style="background:#000;border:2px solid #6b5833;border-radius:12px;padding:12px;color:#fff;font-weight:bold">{e}</div>
      <p style="margin:14px 0 6px;color:#d9c393;font-size:12px;font-weight:bold">2. CÓDIGO DE ACCESO</p>
      <div style="background:#000;border:2px solid #e2bd6a;border-radius:12px;padding:12px;color:#ffe39a;font-family:Consolas,monospace;font-weight:bold;font-size:22px;text-align:center">{c}</div>
      <p style="text-align:center;margin:14px 0 0">Vigente hasta el <b>{vence}</b></p>
      <p style="text-align:center;margin:22px 0 8px"><a href="https://cruzsublim.com" style="background:#d9a63f;color:#1b1407;text-decoration:none;font-weight:bold;padding:13px 22px;border-radius:12px;display:inline-block">Ir a cruzsublim.com →</a></p>
      <ol style="color:#efe3c4;line-height:1.7;padding-left:20px">
        <li>Entra a cruzsublim.com y toca <b>INICIAR SESIÓN</b>.</li>
        <li>Escribe este mismo correo y tu código.</li>
        <li>Toca <b>Entrar</b> ¡y listo!</li>
      </ol>
      {f'<p style="line-height:1.6">🎨 {canva}</p>' if canva else ''}
      {f'<p style="line-height:1.6;font-size:14px">🔁 {cancel} <a href="{escape(PAY_CANCEL_URL)}" style="color:#f6dc93">Cancelar mi membresía</a>' + (f' · <a href="{escape(portal)}" style="color:#f6dc93">Administrar mi suscripción</a>' if portal else '') + '</p>' if cancel else ''}
      <p style="color:#9c8c6a;font-size:12px;text-align:center">Guarda este correo. ¿Dudas con tu membresía? WhatsApp {PAY_WHATSAPP}</p>
    </div>"""
    text = (f"{title}\n\nPlan: {plan}\nCorreo: {p['email']}\nCódigo de acceso: {p['code']}\nVigente hasta el {vence}\n\n"
            "1. Entra a cruzsublim.com y toca INICIAR SESIÓN.\n2. Escribe este mismo correo y tu código.\n3. Toca Entrar.\n\n"
            + (canva + "\n\n" if canva else "")
            + (cancel + " Cancelar mi membresía: " + PAY_CANCEL_URL + ("\nAdministrar mi suscripción: " + portal if portal else "") + "\n\n" if cancel else "")
            + "¿Dudas con tu membresía? WhatsApp " + PAY_WHATSAPP)
    subject = ("[PRUEBA] " if p.get("test") else "") + ("Membresía renovada" if renewed else "Tu código de acceso") + " - Cruz Sublime"
    return _pay_mail(p["email"], subject, html, text)

def _pay_mail_owner(p):
    """Aviso corto para el dueño. Si falla, no detiene nada: el pago también sale en el panel."""
    lines = [("Mercado Pago · " if str(p["id"]).startswith("mp_") else "Tarjeta (Stripe) · ") + f"{PAY_NAMES.get(p['plan'], 'Plan sin identificar')} · ${(p['amount'] or 0) / 100:.2f} {str(p['currency'] or '').upper()}",
             f"Cliente: {p['name'] or '—'} · {p['email'] or 'sin correo'}",
             f"Código: {p['code']} ({p['action']}), vence {p['expires'][:10]}" if p["code"] else f"REVÍSALO A MANO: {p['note']}"]
    subject = "Pago recibido: código entregado" if p["code"] and p["mail_ok"] else "Pago recibido: revísalo en el panel"
    _pay_owner_note(subject, lines, p.get("test"))

def _pay_owner_note(subject, lines, test=False):
    _pay_mail(INVITE_REPLY_TO, ("[PRUEBA] " if test else "") + subject, "<br>".join(escape(x) for x in lines), "\n".join(lines))

def _pay_fmt(d):
    return d.strftime("%Y-%m-%d %H:%M:%S")

def _pay_issue(pid, email, name, amount, currency, ref=None, test=False, sub=None, days=None, period_end=None, period_days=None,
               event_at=None):
    """Registra el pago una sola vez y crea o renueva el código. Devuelve (pago, es_nuevo).
    sub: suscripción de Stripe (cada cobro renueva el mismo código).
    period_end: fin real del periodo que pagó (fecha de Stripe). Con él, el acceso queda hasta esa fecha
    (+ PAY_GRACE) y nunca se acorta; una factura repetida o atrasada no suma nada.
    Sin period_end (pagos de un solo cobro y Mercado Pago) se suman los días del plan, como antes."""
    cols = "id,email,name,plan,amount,currency,code,action,expires,show_code,mail_ok,mail_tries,note,ref,test,sub"
    plan, plan_days = PAY_PLANS.get(amount, (None, 0)) if currency == "mxn" else (None, 0)
    days = days or plan_days
    def work(c):
        c.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ("pago:" + (email or pid),))
        c.execute(f"SELECT {cols} FROM auto_payments WHERE id=%s", (pid,))
        row = c.fetchone()
        if row:
            return dict(zip(cols.split(","), row)), False
        p = {"id": pid, "email": email, "name": name, "plan": plan, "amount": amount, "currency": currency, "code": None,
             "action": "revisar", "expires": None, "show_code": False, "mail_ok": False, "mail_tries": 0, "note": None,
             "ref": ref, "test": bool(test), "sub": sub}
        now = datetime.now().replace(microsecond=0)
        sub_status = None
        if sub:
            c.execute("SELECT status FROM stripe_subs WHERE sub_id=%s", (sub,))
            r = c.fetchone()
            sub_status = r[0] if r else None
        grace = timedelta(0) if sub_status in PAY_ENDING else PAY_GRACE
        until = period_end + grace if period_end else None
        wrong_period = period_days is not None and plan and (
            (PAY_PERIOD.get(plan) == "año") != (period_days > 300) or not 27 <= period_days <= 367)
        if not plan:
            p["note"] = "El precio no corresponde a ningún plan"
        elif wrong_period:
            p["note"] = (f"El plan {PAY_NAMES[plan]} debe cobrarse cada {PAY_PERIOD[plan]}, pero Stripe facturó "
                         f"{period_days} días: revisa el precio en Stripe")
        elif not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            p["note"] = "El pago llegó sin un correo válido"
        elif test and email not in STRIPE_TEST_EMAILS:
            p["note"] = "Pago de prueba con un correo que no está en STRIPE_TEST_EMAILS: no se crea código"
        else:
            target = None
            if sub:  # la suscripción ya tiene su código: se renueva ese y ningún otro
                c.execute("""SELECT k.code, k.plan, k.days, k.created_at FROM stripe_subs s JOIN codes k ON k.code = s.code
                             WHERE s.sub_id=%s AND s.test=%s FOR UPDATE OF k""", (sub, bool(test)))
                r = c.fetchone()
                if r:
                    start = datetime.strptime(str(r[3]), "%Y-%m-%d %H:%M:%S")
                    target = (start + timedelta(days=int(r[2])), r[0], r[1], int(r[2]), start)
            mine = []
            if not target and not test:
                c.execute("SELECT code, plan, days, created_at FROM codes WHERE LOWER(TRIM(email))=%s FOR UPDATE", (email,))
                for code, old_plan, old_days, created_at in c.fetchall():
                    start = datetime.strptime(str(created_at), "%Y-%m-%d %H:%M:%S")
                    mine.append((start + timedelta(days=int(old_days)), code, old_plan, int(old_days), start))
                mine.sort(reverse=True)
                # Mismo plan: se renueva su código. Otro plan todavía vigente: código aparte, para no regalar
                # días de un plan más caro ni quitarle los que ya pagó. Todo vencido: se reactiva su último código.
                target = next((m for m in mine if m[2] == plan), None)
                if not target and mine and mine[0][0] <= now:
                    target = mine[0]
            if target:
                old_expiry, code, _, old_days, start = target
                if old_expiry <= now:
                    start = now
                if until:
                    expires = max(old_expiry, until)  # fecha real de Stripe; nunca se acorta ni se suma dos veces
                else:
                    expires = max(old_expiry, now) + timedelta(days=days)
                new_days = max(1, -(-int((expires - start).total_seconds()) // 86400))
                start = expires - timedelta(days=new_days)  # así inicio + días = vencimiento exacto
                c.execute("UPDATE codes SET plan=%s, days=%s, created_at=%s WHERE code=%s", (plan, new_days, _pay_fmt(start), code))
                c.execute("""INSERT INTO code_renewals (code, plan, days_added, old_expiry, new_expiry)
                             VALUES (%s,%s,%s,%s,%s)""", (code, plan, days, _pay_fmt(old_expiry), _pay_fmt(expires)))
                p["action"] = "renovado"
            else:
                raw = "".join(secrets.choice(ALFABETO_CODIGOS) for _ in range(8))
                code = f"{raw[:4]}-{raw[4:]}"
                expires = until if until else now + timedelta(days=days)
                new_days = max(1, -(-int((expires - now).total_seconds()) // 86400))
                start = expires - timedelta(days=new_days)
                if sub:  # el nombre que el cliente escribió en la ventana manda sobre el de la tarjeta
                    c.execute("SELECT nombre FROM consents WHERE sub=%s AND nombre IS NOT NULL LIMIT 1", (sub,))
                    k = c.fetchone()
                    nm = (k[0] if k else None) or name
                else:
                    nm = name
                user = (PAY_TEST_PREFIX if test else "") + (nm or "Cliente")
                c.execute("INSERT INTO codes (code, plan, days, created_at, email, username) VALUES (%s,%s,%s,%s,%s,%s)",
                          (code, plan, new_days, _pay_fmt(start), email, user[:60]))
                p["action"] = "nuevo"
                # En pantalla solo se enseña a clientes nuevos: si el correo ya tenía cuenta, el código
                # va únicamente a ese correo (nadie puede entrar a una cuenta ajena pagando con su correo).
                p["show_code"] = not mine
            p["code"], p["expires"] = code, _pay_fmt(expires)
            if sub:
                c.execute("""INSERT INTO stripe_subs (sub_id, test, code, email, plan, status, period_end, status_at)
                             VALUES (%s,%s,%s,%s,%s,'activa',%s,%s)
                             ON CONFLICT (sub_id) DO UPDATE SET code=EXCLUDED.code, email=EXCLUDED.email, plan=EXCLUDED.plan,
                               status=CASE WHEN stripe_subs.status IN ('cancelará','cancelada') THEN stripe_subs.status
                                           WHEN stripe_subs.status_at IS NOT NULL AND EXCLUDED.status_at IS NOT NULL
                                                AND EXCLUDED.status_at < stripe_subs.status_at THEN stripe_subs.status
                                           ELSE 'activa' END,
                               note=CASE WHEN stripe_subs.status = 'cobro_fallido' AND (stripe_subs.status_at IS NULL OR EXCLUDED.status_at IS NULL
                                              OR EXCLUDED.status_at >= stripe_subs.status_at) THEN NULL ELSE stripe_subs.note END,
                               period_end=GREATEST(COALESCE(stripe_subs.period_end, ''), COALESCE(EXCLUDED.period_end, '')),
                               status_at=GREATEST(stripe_subs.status_at, EXCLUDED.status_at),
                               updated_at=NOW()""", (sub, bool(test), code, email, plan, _pay_fmt(period_end) if period_end else None, event_at))
        c.execute(f"INSERT INTO auto_payments ({cols}) VALUES ({','.join(['%s'] * 16)})", tuple(p[k] for k in cols.split(",")))
        return p, True
    return _cloud_db(work)

def _pay_obj_sub(o):
    """Id de la suscripción de una factura (sirve con versiones viejas y nuevas de la API de Stripe)."""
    sub = o.get("subscription")
    if isinstance(sub, dict):
        sub = sub.get("id")
    if not sub:
        sub = (((o.get("parent") or {}).get("subscription_details") or {}).get("subscription"))
    return str(sub or "")[:200] or None

PAY_ENDING = ("cancelará", "cancelada")

def _pay_set_expiry(c, code, expires):
    days = max(1, -(-int((expires - datetime.now()).total_seconds()) // 86400))
    c.execute("UPDATE codes SET days=%s, created_at=%s WHERE code=%s", (days, _pay_fmt(expires - timedelta(days=days)), code))

def _pay_sub_status(sub, test, status, note=None, at=None, email=None):
    """Cambia el estado de la suscripción. Al cancelarla se quita el margen: vence justo al terminar el
    periodo pagado. Si la reactiva, el margen vuelve. Nunca toca días que no correspondan a ese periodo."""
    def work(c):
        c.execute("""INSERT INTO stripe_subs (sub_id, test, status, note, status_at, email) VALUES (%s,%s,%s,%s,%s,%s)
                     ON CONFLICT (sub_id) DO UPDATE SET status=EXCLUDED.status, note=EXCLUDED.note,
                       status_at=EXCLUDED.status_at, email=COALESCE(stripe_subs.email, EXCLUDED.email), updated_at=NOW()
                     WHERE stripe_subs.status_at IS NULL OR EXCLUDED.status_at IS NULL OR EXCLUDED.status_at >= stripe_subs.status_at
                     RETURNING email, code, plan, period_end""", (sub, bool(test), status, note, at, email))
        r = c.fetchone()
        if not r:
            return None  # aviso viejo que llegó tarde: ya hay uno más nuevo aplicado
        if r and r[1] and r[3]:
            c.execute("SELECT days, created_at FROM codes WHERE code=%s FOR UPDATE", (r[1],))
            k = c.fetchone()
            if k:
                end = datetime.strptime(r[3], "%Y-%m-%d %H:%M:%S")
                now_exp = datetime.strptime(str(k[1]), "%Y-%m-%d %H:%M:%S") + timedelta(days=int(k[0]))
                want = end if status in PAY_ENDING else end + PAY_GRACE
                # solo se mueve dentro del margen de ese periodo: [fin, fin + margen]
                if now_exp != want and end <= now_exp <= end + PAY_GRACE:
                    _pay_set_expiry(c, r[1], want)
        return r[:3] if r else None
    return _cloud_db(work)

def _pay_first_time(event_id):
    """True la primera vez que llega este aviso (para no avisar dos veces de un fallo o una cancelación)."""
    def work(c):
        c.execute("INSERT INTO stripe_events (id) VALUES (%s) ON CONFLICT DO NOTHING", (event_id,))
        return c.rowcount == 1
    return _cloud_db(work)

def _pay_cleanup_tests():
    """Borra los códigos de PRUEBA con más de 24 horas. Solo toca códigos que nacieron de un pago de prueba
    y cuyo nombre empieza con «PRUEBA · », así que nunca puede borrar un código real."""
    def work(c):
        c.execute("""SELECT DISTINCT a.code FROM auto_payments a JOIN codes k ON k.code = a.code
                     WHERE a.test AND a.action = 'nuevo' AND a.created_at < NOW() - INTERVAL '24 hours'
                       AND k.username LIKE %s""", (PAY_TEST_PREFIX + "%",))
        gone = [r[0] for r in c.fetchall()]
        if gone:
            c.execute("DELETE FROM usages WHERE code = ANY(%s)", (gone,))
            c.execute("DELETE FROM codes WHERE code = ANY(%s)", (gone,))
        return len(gone)
    try:
        return _cloud_db(work)
    except Exception:
        app.logger.exception("No se pudieron limpiar los códigos de prueba")
        return 0

def _pay_handle(event, test):
    """Atiende un aviso de Stripe ya verificado. Devuelve la respuesta para Stripe."""
    kind, o = event.get("type"), (event.get("data") or {}).get("object") or {}
    eid = str(event.get("id") or "")[:200]
    if test:
        _pay_cleanup_tests()
    if kind in ("checkout.session.completed", "checkout.session.async_payment_succeeded"):
        who = o.get("customer_details") or {}
        email = str(who.get("email") or o.get("customer_email") or "").strip().lower()[:160]
        if o.get("mode") == "subscription":
            # El código se da con la factura pagada (invoice.paid); aquí solo se anota la sesión
            # para que la página /pago/listo encuentre el código de esta suscripción.
            sub = str(o.get("subscription") or "")[:200]
            if sub:
                _cloud_db(lambda c: c.execute("""INSERT INTO stripe_subs (sub_id, test, email, session_id) VALUES (%s,%s,%s,%s)
                    ON CONFLICT (sub_id) DO UPDATE SET session_id=EXCLUDED.session_id, updated_at=NOW()""",
                    (sub, bool(test), email, str(o.get("id") or "")[:200])))
            if not _consent_link(o.get("client_reference_id"), session_id=o.get("id"), sub=sub, email=email) \
                    and _pay_first_time("sinconsent:" + str(o.get("id") or sub)):
                # Los enlaces de Stripe son públicos: alguien pudo pagar sin pasar por la casilla.
                _pay_owner_note("Pago con tarjeta SIN registro de aceptación", [f"Cliente: {email or '—'}", f"Suscripción: {sub or '—'}",
                    "Pagó sin pasar por la casilla de la página (o el registro no llegó). Revísalo en el panel."], test)
            return jsonify(ok=True)
        if o.get("payment_status") != "paid":
            return jsonify(ok=True, ignored=True)  # p. ej. OXXO: todavía no paga; Stripe avisa otra vez cuando se cobra
        amount, currency = o.get("amount_subtotal"), o.get("currency")
        conv = o.get("currency_conversion") or {}
        if conv.get("source_currency"):  # pagó en la moneda de su país: se usa el precio original en MXN
            amount, currency = conv.get("amount_subtotal"), conv.get("source_currency")
        data = dict(pid=str(o.get("id") or "")[:200], email=email, name=limpiar_nombre(who.get("name")),
                    amount=amount if isinstance(amount, int) else 0, currency=str(currency or "").lower()[:10], test=test)
    elif kind == "invoice.paid":
        sub = _pay_obj_sub(o)
        if not sub:
            return jsonify(ok=True, ignored=True)  # factura suelta, no es de una suscripción
        if o.get("subtotal") == 0 and o.get("total") == 0:
            return jsonify(ok=True, ignored=True)  # factura de $0 (periodo de prueba gratis): no es un cobro
        # Fecha real del periodo pagado: la línea que termina más tarde (en un cobro normal hay una sola).
        pers = [(l.get("period") or {}) for l in ((o.get("lines") or {}).get("data") or [])]
        pers = [(q["start"], q["end"]) for q in pers if isinstance(q.get("start"), int) and isinstance(q.get("end"), int) and q["end"] > q["start"]]
        if not pers:
            app.logger.warning("Factura de suscripción sin periodo: %s", o.get("id"))
            return jsonify(ok=True, ignored=True)
        start, end = max(pers, key=lambda q: q[1])
        period_end, period_days = datetime.fromtimestamp(end), round((end - start) / 86400)
        amount = o.get("subtotal")
        data = dict(pid=str(o.get("id") or "")[:200], email=str(o.get("customer_email") or "").strip().lower()[:160],
                    name=limpiar_nombre(o.get("customer_name")), amount=amount if isinstance(amount, int) else 0,
                    currency=str(o.get("currency") or "").lower()[:10], test=test, sub=sub, period_end=period_end,
                    period_days=period_days, event_at=event.get("created"))
    elif kind == "invoice.payment_failed":
        sub = _pay_obj_sub(o)
        if sub and _pay_first_time(eid):
            nxt = o.get("next_payment_attempt")
            when = datetime.fromtimestamp(nxt).strftime("%d/%m/%Y") if isinstance(nxt, int) else None
            note = f"Cobro rechazado (intento {o.get('attempt_count') or 1})." + (f" Stripe lo reintenta el {when}." if when else "")
            r = _pay_sub_status(sub, test, "cobro_fallido", note, event.get("created"),
                                str(o.get("customer_email") or "").strip().lower()[:160] or None)
            # Stripe reintenta varias veces: te avisa solo del primer rechazo (y luego, si se cancela, de eso).
            if r is not None and (o.get("attempt_count") or 1) == 1:
                _pay_owner_note("Cobro de suscripción rechazado", [
                    f"Cliente: {o.get('customer_email') or (r and r[0]) or '—'}", f"Código: {(r and r[1]) or '—'}",
                    note + " No se suman días; el acceso sigue hasta su fecha de vencimiento."], test)
        return jsonify(ok=True)
    elif kind in ("customer.subscription.updated", "customer.subscription.deleted"):
        sub = str(o.get("id") or "")[:200]
        if not sub:
            return jsonify(ok=True, ignored=True)
        if kind == "customer.subscription.deleted" or o.get("status") == "canceled":
            status, note = "cancelada", "Suscripción terminada. Ya no habrá cobros; el acceso sigue hasta su fecha."
            if ((o.get("cancellation_details") or {}).get("reason")) == "payment_failed":
                note = "Stripe la canceló porque no pudo cobrar después de todos sus reintentos. El acceso sigue hasta lo último que pagó."
        elif o.get("cancel_at_period_end") or o.get("cancel_at"):
            at = o.get("cancel_at")
            status = "cancelará"
            note = "El cliente canceló: no habrá más cobros" + (
                f" después del {datetime.fromtimestamp(at).strftime('%d/%m/%Y')}" if isinstance(at, int) else "") + ". Conserva el acceso hasta su fecha."
        elif o.get("status") in ("past_due", "unpaid"):
            status, note = "cobro_fallido", "Hay un cobro pendiente; Stripe lo está reintentando."
        else:
            status, note = "activa", None
        r = _pay_sub_status(sub, test, status, note, event.get("created"))
        if r is not None and status in ("cancelará", "cancelada") and _pay_first_time(eid):
            _pay_owner_note("Suscripción cancelada" if status == "cancelada" else "Un cliente canceló su suscripción",
                            [f"Cliente: {(r and r[0]) or '—'}", f"Código: {(r and r[1]) or '—'}", note], test)
        if r is not None and status in ("cancelará", "cancelada"):
            _pay_cancel_confirm(sub, _pay_medio(sub), "Stripe")
        return jsonify(ok=True)
    else:
        return jsonify(ok=True, ignored=True)
    if not data["pid"]:
        return jsonify(ok=True, ignored=True)
    try:
        p, retry = _pay_deliver(**data)
    except Exception:
        app.logger.exception("No se pudo registrar el pago")
        return jsonify(error="Intenta de nuevo"), 503  # Stripe vuelve a avisar solo
    if retry:
        return jsonify(error="El código está guardado, falta el correo"), 503
    return jsonify(ok=True)

def _pay_webhook(secret, test):
    if not secret:
        return jsonify(error="Entrega automática apagada"), 503
    payload = request.get_data()
    if not _pay_signature_ok(payload, request.headers.get("Stripe-Signature"), secret):
        return jsonify(error="Firma inválida"), 400
    try:
        event = _pay_json.loads(payload)
    except ValueError:
        return jsonify(error="Aviso ilegible"), 400
    # Un aviso de la sandbox nunca se acepta en la dirección real, ni uno real en la de prueba.
    if bool(event.get("livemode")) == bool(test):
        return jsonify(error="Este aviso es de " + ("la cuenta real" if event.get("livemode") else "la sandbox")), 400
    try:
        return _pay_handle(event, test)
    except Exception:
        app.logger.exception("No se pudo procesar el aviso de Stripe")
        return jsonify(error="Intenta de nuevo"), 503  # Stripe vuelve a avisar solo

@app.route("/api/pagos/stripe", methods=["POST"])
@limiter.exempt
def pagos_stripe():
    return _pay_webhook(STRIPE_WEBHOOK_SECRET, False)

@app.route("/api/pagos/stripe-prueba", methods=["POST"])
@limiter.exempt
def pagos_stripe_prueba():
    return _pay_webhook(STRIPE_WEBHOOK_SECRET_TEST, True)

def _pay_deliver(pid, email, name, amount, currency, ref=None, **extra):
    """Crea o renueva el código y manda los correos. Devuelve (pago, hay_que_reintentar_el_correo)."""
    p, fresh = _pay_issue(pid, email, name, amount, currency, ref, **extra)
    if fresh and p["action"] == "nuevo" and not p.get("test"):
        try:
            _canva_take(p["code"], p["plan"])
        except Exception:
            app.logger.exception("Error en contador Canva")
    retry = False
    if p["code"] and not p["mail_ok"] and p["mail_tries"] < PAY_MAIL_TRIES:
        p["mail_ok"], p["mail_tries"] = _pay_mail_client(p), p["mail_tries"] + 1
        try:
            _cloud_db(lambda c: c.execute("UPDATE auto_payments SET mail_ok=%s, mail_tries=%s WHERE id=%s",
                                          (p["mail_ok"], p["mail_tries"], p["id"])))
        except Exception:
            app.logger.exception("No se pudo anotar el envío del correo")
        retry = not p["mail_ok"] and p["mail_tries"] < PAY_MAIL_TRIES
    if fresh:
        _pay_mail_owner(p)
    return p, retry

def _pay_listo_sub(row):
    if not row[5]:
        return ""
    is_mp = str(row[5]).startswith("mp:")
    portal = "" if is_mp else (STRIPE_PORTAL_URL_TEST if row[6] else STRIPE_PORTAL_URL)
    cada = "cada año" if row[1] == "anual" else "cada mes"
    return (f'<p class="m">🔁 Tu suscripción se renueva sola {cada}. Si la cancelas, conservas el acceso hasta que termine '
            'el periodo que ya pagaste.' + (f' <a href="{escape(portal)}">Administrar o cancelar</a>' if portal else (' Para cancelarla, entra a tu cuenta de Mercado Pago, en Suscripciones.' if is_mp else '')) + '</p>'
            + ('<p class="m"><b>PAGO DE PRUEBA</b>: este código se borra solo en 24 horas.</p>' if row[6] else ''))

@app.route("/pago/listo", methods=["GET"])
@limiter.limit("60/minute")
def pago_listo():
    """Página a la que Stripe regresa al cliente: le enseña su código, como en la prueba gratuita."""
    sid, ref = request.args.get("s", "")[:200], request.args.get("r", "")[:60]
    mp_pay = re.sub(r"\D", "", request.args.get("payment_id", ""))[:20]
    row, key = None, None
    if re.fullmatch(r"cs_[A-Za-z0-9_]{20,}", sid):
        key = ("id", sid)
    elif re.fullmatch(r"[A-Za-z0-9_-]{20,40}", ref):
        key = ("ref", ref)
        sid = ref
    def look():
        def work(c):
            # Con suscripción, el código sale de la primera factura pagada, no de la sesión.
            c.execute(f"""SELECT email, plan, code, action, show_code, sub, test FROM auto_payments
                          WHERE ({key[0]}=%s OR sub=(SELECT sub_id FROM stripe_subs WHERE session_id=%s LIMIT 1))
                            AND created_at > NOW() - INTERVAL '24 hours'
                          ORDER BY (code IS NOT NULL) DESC, created_at ASC LIMIT 1""", (key[1], key[1]))
            return c.fetchone()
        try:
            return _cloud_db(work)
        except Exception:
            return None
    if key:
        row = look()
        if not row and key[0] == "ref" and MP_ACCESS_TOKEN:
            # Si el aviso de Mercado Pago todavía no llega, se pregunta directo a Mercado Pago.
            try:
                pre = _cloud_db(lambda c: (c.execute("SELECT preapproval_id FROM mp_orders WHERE ref=%s", (ref,)), c.fetchone())[1])
                if pre and pre[0]:
                    _mpsub_sync(pre[0])
                elif mp_pay:
                    _mp_process(mp_pay)
            except Exception:
                app.logger.exception("No se pudo revisar el pago de Mercado Pago")
            row = look()
    try:
        n = min(99, max(0, int(request.args.get("n", 0))))
    except ValueError:
        n = 0
    refresh, wa = "", '<p class="m">¿Necesitas ayuda? <a href="https://wa.me/527201520366">WhatsApp 720 152 0366</a></p>'
    if row and row[2] and row[4]:
        body = (f'<h1>¡Tu membresía está lista! 🎉</h1><p>Plan <b>{PAY_NAMES[row[1]]}</b></p><small>TU CORREO</small>'
                f'<div class="b">{escape(row[0])}</div><small>TU CÓDIGO DE ACCESO</small><div class="b c" id="cod">{escape(row[2])}</div>'
                '<button type="button" class="cp" id="cp">📋 Copiar código</button>'
                '<p>Guárdalo o tómale captura. También te lo mandamos por correo.</p>'
                '<script>(function(){var b=document.getElementById("cp"),t=document.getElementById("cod").textContent.trim();'
                'function ok(){b.textContent="✅ ¡Código copiado!";setTimeout(function(){b.textContent="📋 Copiar código";},2000);}'
                'function plan(){var r=document.createRange();r.selectNodeContents(document.getElementById("cod"));'
                'var s=getSelection();s.removeAllRanges();s.addRange(r);try{document.execCommand("copy")&&ok();}catch(e){}}'
                'b.addEventListener("click",function(){if(navigator.clipboard&&navigator.clipboard.writeText)'
                'navigator.clipboard.writeText(t).then(ok,plan);else plan();});})();</script>'
                '<a class="go" href="https://cruzsublim.com">Ir a cruzsublim.com →</a><p class="m">Toca INICIAR SESIÓN y escribe tu correo y tu código.</p>'
                + _pay_listo_sub(row))
    elif row and row[2]:
        body = ('<h1>¡Pago recibido! 🎉</h1><p>Este correo ya tenía una membresía, así que por seguridad mandamos '
                'los datos de acceso <b>a tu correo</b>. Revisa también la carpeta de spam.</p>'
                '<a class="go" href="https://cruzsublim.com">Ir a cruzsublim.com →</a>' + _pay_listo_sub(row))
    elif row or not sid or n >= 24:
        body = ('<h1>¡Gracias por tu pago!</h1><p>Tu código te llega por correo. Si no lo ves en unos minutos, revisa spam '
                'o escríbenos por WhatsApp y te lo damos.</p>')
    else:
        from urllib.parse import quote
        q = (f"r={quote(ref)}&amp;payment_id={quote(mp_pay)}" if key and key[0] == "ref" else f"s={quote(sid)}")
        refresh = f'<meta http-equiv="refresh" content="5;url=/pago/listo?{q}&amp;n={n + 1}">'
        body = '<h1>Estamos preparando tu código…</h1><p>No cierres esta página, tarda unos segundos.</p>'
    page = ('<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta name="robots" content="noindex">' + refresh + '<title>Tu membresía · Cruz Sublime</title><style>'
            'body{margin:0;min-height:100vh;display:grid;place-items:center;background:#FFF8F7;color:#302536;font:17px/1.5 system-ui,Arial,sans-serif}'
            'main{box-sizing:border-box;width:min(92vw,440px);padding:28px;margin:20px 0;background:#fff;border:1px solid #F9E4EC;border-radius:22px;text-align:center;box-shadow:0 12px 40px #C43D7822}'
            'h1{font-size:25px;line-height:1.2;margin:0 0 12px}small{display:block;margin:16px 0 5px;font-weight:700;color:#6b4bb8}'
            '.b{background:#F1ECFA;border-radius:12px;padding:12px;font-weight:700;overflow-wrap:anywhere}.c{font-size:29px;letter-spacing:2px;color:#a82c62;user-select:all}'
            '.cp{margin-top:10px;padding:11px 18px;border:2px solid #C43D78;border-radius:12px;background:#fff;color:#a82c62;font:700 16px system-ui,Arial,sans-serif;cursor:pointer}'
            '.go{display:block;margin-top:18px;padding:14px;border-radius:14px;background:#C43D78;color:#fff;font-weight:700;text-decoration:none}'
            '.m{font-size:14px;color:#6b5d72}.m a{color:#a82c62}</style></head><body><main>' + body + wa + '</main></body></html>')
    resp = app.make_response(page)
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


# ===================== Mercado Pago: suscripciones (22 dic 2026) =====================
# La página pide el correo; el servidor crea una SUSCRIPCIÓN de Mercado Pago (preapproval, sin plan) que cobra sola
# cada mes (el Anual, cada 12 meses) y manda al cliente a autorizarla. Mercado Pago avisa a /api/pagos/mp:
#   subscription_authorized_payment -> un cobro de la suscripción (aprobado: da o renueva el código)
#   subscription_preapproval        -> la suscripción cambió (autorizada, pausada, cancelada)
# Ningún aviso se cree tal cual: siempre se consulta a Mercado Pago con tu clave. Si MP_WEBHOOK_SECRET existe,
# además se verifica la firma del aviso. Sin MP_ACCESS_TOKEN todo queda apagado.
MP_ACCESS_TOKEN = os.environ.get("MP_ACCESS_TOKEN", "").strip()
MP_WEBHOOK_SECRET = os.environ.get("MP_WEBHOOK_SECRET", "").strip()
PUBLIC_API_URL = os.environ.get("PUBLIC_API_URL", "https://cruz-sublime-api.onrender.com").rstrip("/")
MP_PRICES = {plan: cents for cents, (plan, _days) in PAY_PLANS.items()}
MP_MONTHS = {"basico": 1, "medio": 1, "premium_vip": 1, "anual": 12}

def _mp_api(method, path, **kw):
    return requests.request(method, "https://api.mercadopago.com" + path, timeout=12,
                            headers={"Authorization": "Bearer " + MP_ACCESS_TOKEN, "Content-Type": "application/json",
                                     **kw.pop("headers", {})}, **kw)

def _mp_time(value):
    """Fecha de Mercado Pago (ISO con zona) -> hora local sin zona, como el resto del servidor."""
    try:
        d = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return d.astimezone().replace(tzinfo=None, microsecond=0) if d.tzinfo else d.replace(microsecond=0)
    except (TypeError, ValueError):
        return None

def _mp_add_months(d, months):
    y, m = divmod(d.month - 1 + months, 12)
    y, m = d.year + y, m + 1
    last = [31, 29 if (y % 4 == 0 and (y % 100 or y % 400 == 0)) else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1]
    return d.replace(year=y, month=m, day=min(d.day, last))

def _mp_signature_ok(data_id):
    """Firma x-signature de Mercado Pago (solo si configuraste MP_WEBHOOK_SECRET)."""
    if not MP_WEBHOOK_SECRET:
        return True
    parts = dict(p.strip().split("=", 1) for p in request.headers.get("x-signature", "").split(",") if "=" in p)
    ts, v1 = parts.get("ts", ""), parts.get("v1", "")
    manifest = f"id:{str(data_id).lower()};request-id:{request.headers.get('x-request-id', '')};ts:{ts};"
    good = _pay_hmac.new(MP_WEBHOOK_SECRET.encode(), manifest.encode(), _pay_hashlib.sha256).hexdigest()
    return bool(ts and v1) and _pay_hmac.compare_digest(good, v1)

@app.route("/api/pagos/mp/estado", methods=["GET"])
def mp_estado():
    return jsonify(on=bool(MP_ACCESS_TOKEN))

@app.route("/api/pagos/mp/crear", methods=["POST"])
@limiter.limit("8/minute;40/hour")
def mp_crear():
    if not MP_ACCESS_TOKEN:
        return jsonify(error="apagado"), 503
    body = request.get_json(silent=True) or {}
    plan = str(body.get("plan") or "")
    email = str(body.get("email") or "").strip().lower()[:160]
    name = limpiar_nombre(body.get("name"))
    if plan not in MP_PRICES:
        return jsonify(error="Plan inválido"), 400
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return jsonify(error="Escribe un correo válido"), 400
    consent = _consent_from_body(body)
    if not consent:
        return jsonify(error="Para continuar, marca la casilla de aceptación."), 400
    ref = secrets.token_urlsafe(18)
    try:
        _cloud_db(lambda c: (c.execute("DELETE FROM mp_orders WHERE created_at < NOW() - INTERVAL '60 days' AND preapproval_id IS NULL"),
                             c.execute("INSERT INTO mp_orders (ref, plan, email, name) VALUES (%s,%s,%s,%s)",
                                       (ref, plan, email, name))))
        _consent_save("mp-" + ref, "Mercado Pago", plan, email, consent, ref=ref, nombre=name)
    except Exception:
        app.logger.exception("No se pudo guardar la orden de Mercado Pago")
        return jsonify(error="Intenta de nuevo"), 503
    sub = {"reason": ("Cruz Sublime · Plan " + PAY_NAMES[plan])[:60], "external_reference": ref, "payer_email": email,
           "auto_recurring": {"frequency": MP_MONTHS[plan], "frequency_type": "months",
                              "transaction_amount": MP_PRICES[plan] / 100, "currency_id": "MXN"},
           "back_url": PUBLIC_API_URL + "/pago/listo?r=" + ref, "status": "pending"}
    r = None
    try:
        r = _mp_api("POST", "/preapproval", json=sub, headers={"X-Idempotency-Key": ref})
        j = r.json() if r.status_code in (200, 201) else {}
        url, pid = j.get("init_point"), str(j.get("id") or "")[:80]
    except Exception:
        url, pid = None, ""
    if not url or not pid:
        print("Mercado Pago no creó la suscripción:", getattr(r, "status_code", "sin respuesta"), (getattr(r, "text", "") or "")[:200])
        return jsonify(error="Mercado Pago no respondió"), 502
    _cloud_db(lambda c: c.execute("UPDATE mp_orders SET preapproval_id=%s WHERE ref=%s", (pid, ref)))
    _consent_link("mp-" + ref, sub="mp:" + pid, email=email)
    return jsonify(url=url)

def _mp_order_of(pre):
    ref = str(pre.get("external_reference") or "")[:60]
    if not ref:
        return None
    return _cloud_db(lambda c: (c.execute("SELECT ref, plan, email, name FROM mp_orders WHERE ref=%s", (ref,)), c.fetchone())[1])

def _mp_get_preapproval(pre_id):
    r = _mp_api("GET", "/preapproval/" + pre_id)
    if r.status_code == 404:
        return {}
    if r.status_code != 200:
        raise RuntimeError("preapproval %s" % r.status_code)
    return r.json() or {}

def _mpsub_payment(ap_id):
    """Un cobro de una suscripción. Devuelve False si hay que reintentar."""
    r = _mp_api("GET", "/authorized_payments/" + ap_id)
    if r.status_code == 404:
        return True
    if r.status_code != 200:
        return False
    ap = r.json() or {}
    pre_id = str(ap.get("preapproval_id") or "")[:80]
    pre = _mp_get_preapproval(pre_id) if pre_id else {}
    order = _mp_order_of(pre) if pre else None
    if not order:
        return True  # suscripción que no nació de esta página: se atiende a mano
    ref, plan, email, name = order
    key = "mp:" + pre_id
    pay = ap.get("payment") or {}
    when = _mp_time(ap.get("last_modified") or ap.get("date_created"))
    at = int(when.timestamp()) if when else None
    if pay.get("status") == "approved":
        start = _mp_time(ap.get("debit_date") or ap.get("date_created")) or datetime.now().replace(microsecond=0)
        months = int(((pre.get("auto_recurring") or {}).get("frequency")) or MP_MONTHS.get(plan, 1))
        end = _mp_add_months(start, months)  # fin del periodo que se acaba de cobrar
        nxt = _mp_time(pre.get("next_payment_date"))
        if nxt and end - timedelta(days=5) <= nxt <= end + timedelta(days=5):
            end = nxt  # si Mercado Pago ya programó el siguiente cobro, se usa esa fecha real
        try:
            amount = int(round(float(ap.get("transaction_amount") or 0) * 100))
        except (TypeError, ValueError):
            amount = 0
        p, retry = _pay_deliver("mpap_" + ap_id, email, name, amount, str(ap.get("currency_id") or "").lower(), ref,
                                sub=key, period_end=end, period_days=round((end - start).total_seconds() / 86400), event_at=at)
        return not retry
    if pay.get("status") in ("rejected", "cancelled") or ap.get("status") in ("recycling",):
        attempt = ap.get("retry_attempt")
        note = "Mercado Pago rechazó el cobro" + (f" (intento {attempt})" if attempt else "") + "; lo reintenta solo."
        res = _pay_sub_status(key, False, "cobro_fallido", note, at, email)
        if res is not None and (attempt in (None, 0, 1)) and _pay_first_time("mpfail:" + ap_id):
            _pay_owner_note("Cobro de suscripción rechazado (Mercado Pago)",
                            [f"Cliente: {email}", f"Código: {(res and res[1]) or '—'}", note + " El acceso sigue hasta su fecha."])
    return True

def _mpsub_preapproval(pre_id):
    """La suscripción cambió de estado. Devuelve False si hay que reintentar."""
    pre = _mp_get_preapproval(pre_id)
    order = _mp_order_of(pre) if pre else None
    if not order:
        return True
    ref, plan, email, name = order
    _cloud_db(lambda c: c.execute("UPDATE mp_orders SET preapproval_id=%s WHERE ref=%s AND preapproval_id IS NULL", (pre_id, ref)))
    when = _mp_time(pre.get("last_modified") or pre.get("date_created"))
    at = int(when.timestamp()) if when else None
    st = pre.get("status")
    if st == "cancelled":
        status, note = "cancelada", "Suscripción de Mercado Pago cancelada: no habrá más cobros; el acceso sigue hasta lo que ya pagó."
    elif st == "paused":
        status, note = "cancelará", "Suscripción de Mercado Pago en pausa: sin cobros; el acceso sigue hasta lo que ya pagó."
    elif st == "authorized":
        status, note = "activa", None
    else:
        return True  # pending: el cliente todavía no autoriza
    res = _pay_sub_status("mp:" + pre_id, False, status, note, at, email)
    if res is not None and status == "cancelada":
        _pay_cancel_confirm("mp:" + pre_id, "Mercado Pago")
    if res is not None and status in PAY_ENDING and _pay_first_time(f"mppre:{pre_id}:{status}"):
        _pay_owner_note("Suscripción de Mercado Pago " + ("cancelada" if status == "cancelada" else "en pausa"),
                        [f"Cliente: {email}", f"Código: {(res and res[1]) or '—'}", note])
    return True

def _mpsub_sync(pre_id):
    """Si el aviso todavía no llega (p. ej. al regresar a /pago/listo), se pregunta directo a Mercado Pago."""
    r = _mp_api("GET", "/authorized_payments/search", params={"preapproval_id": pre_id})
    if r.status_code != 200:
        return
    for ap in ((r.json() or {}).get("results") or []):
        if ap.get("id"):
            _mpsub_payment(str(ap["id"]))

def _mp_process(payment_id):
    """Pago único de Mercado Pago (órdenes viejas, de antes de las suscripciones).
    Los cobros de una suscripción se atienden por subscription_authorized_payment, nunca aquí."""
    r = _mp_api("GET", "/v1/payments/" + payment_id)
    if r.status_code == 404:
        return True
    if r.status_code != 200:
        return False
    pay = r.json() or {}
    if pay.get("status") != "approved":
        return True  # pendiente (OXXO, revisión) o rechazado: llegará otro aviso si se aprueba
    if pay.get("operation_type") == "recurring_payment" or (pay.get("metadata") or {}).get("preapproval_id") \
            or (pay.get("point_of_interaction") or {}).get("type") == "SUBSCRIPTIONS":
        return True  # cobro de una suscripción: no se cuenta dos veces
    ref = str(pay.get("external_reference") or "")[:60]
    order = _cloud_db(lambda c: (c.execute("SELECT plan, email, name, preapproval_id FROM mp_orders WHERE ref=%s", (ref,)), c.fetchone())[1]) if ref else None
    if not order or order[3]:
        return True  # enlace viejo, cobro hecho a mano, u orden de suscripción (se atiende por su propio aviso)
    plan, email, name, _ = order
    try:
        amount = int(round(float(pay.get("transaction_amount") or 0) * 100))
    except (TypeError, ValueError):
        amount = 0
    p, retry = _pay_deliver("mp_" + payment_id, email, name, amount, str(pay.get("currency_id") or "").lower(), ref)
    return not retry

@app.route("/api/pagos/mp", methods=["POST", "GET"])
@limiter.limit("120/minute")
def mp_aviso():
    if not MP_ACCESS_TOKEN:
        return jsonify(error="apagado"), 503
    body = request.get_json(silent=True) or {}
    kind = str(body.get("type") or request.args.get("type") or request.args.get("topic") or "")
    did = str((body.get("data") or {}).get("id") or request.args.get("data.id") or request.args.get("id") or "")[:80]
    if not did or not re.fullmatch(r"[A-Za-z0-9_-]+", did):
        return jsonify(ok=True, ignored=True)
    if not _mp_signature_ok(request.args.get("data.id") or did):
        return jsonify(error="Firma inválida"), 400
    try:
        if kind == "payment":
            done = _mp_process(re.sub(r"\D", "", did)[:20]) if re.sub(r"\D", "", did) else True
        elif kind in ("subscription_authorized_payment", "authorized_payment"):
            done = _mpsub_payment(re.sub(r"\D", "", did)[:20])
        elif kind in ("subscription_preapproval", "preapproval"):
            done = _mpsub_preapproval(did)
        else:
            return jsonify(ok=True, ignored=True)
    except Exception:
        app.logger.exception("Error al procesar aviso de Mercado Pago")
        done = False
    return (jsonify(ok=True), 200) if done else (jsonify(error="Intenta de nuevo"), 503)

# ---------- Cancelar desde el panel y revisión diaria de respaldo (Mercado Pago) ----------
def _mpsub_cancel(pre_id, note=None, origen="panel"):
    """Cancela en Mercado Pago (no habrá más cobros). El código sigue hasta el fin del periodo ya pagado.
    Devuelve (ok, mensaje)."""
    r = _mp_api("PUT", "/preapproval/" + pre_id, json={"status": "cancelled"})
    if r.status_code not in (200, 201) and (_mp_get_preapproval(pre_id) or {}).get("status") == "cancelled":
        # Mercado Pago ya la había cancelado por su cuenta (p. ej. tras un primer cobro rechazado):
        # se confirma con Mercado Pago y se anota igual que una cancelación normal.
        r = None
    if r is not None and r.status_code not in (200, 201):
        try:
            why = (r.json() or {}).get("message") or ""
        except Exception:
            why = ""
        return False, ("Mercado Pago no la canceló (%s) %s" % (r.status_code, why)).strip()
    try:
        st = (r.json() or {}).get("status") if r is not None else "cancelled"
    except Exception:
        st = None
    if st != "cancelled":
        st = (_mp_get_preapproval(pre_id) or {}).get("status")  # se confirma con Mercado Pago antes de dar folio
    if st != "cancelled":
        return False, "Mercado Pago no confirmó la cancelación (estado: %s)." % (st or "desconocido")
    _pay_first_time(f"mppre:{pre_id}:cancelada")  # para no mandarte otro correo cuando llegue el aviso
    res = _pay_sub_status("mp:" + pre_id, False, "cancelada", note or
                          "Cancelada por ti desde el panel: no habrá más cobros; el acceso sigue hasta lo que ya pagó.",
                          int(time.time()))
    conf = _pay_cancel_confirm("mp:" + pre_id, "Mercado Pago", origen) if res is not None else None
    return True, ("Cancelada. " + (("El código " + res[1] + " sigue activo hasta el fin del periodo pagado.") if res and res[1] else "")
                  + (" Folio " + conf["folio"] + "." if conf else ""))

@app.route("/admin/mp-cancel", methods=["POST"])
def admin_mp_cancel():
    denied = _admin_post_guard()
    if denied: return denied
    sub = request.form.get("sub", "").strip()
    pre_id = sub[3:] if sub.startswith("mp:") else ""
    if not MP_ACCESS_TOKEN:
        return "Mercado Pago no está conectado (falta MP_ACCESS_TOKEN en Render).", 503
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", pre_id or "-") or not pre_id:
        return "Suscripción inválida", 400
    row = _cloud_db(lambda c: (c.execute("SELECT email, code, status FROM stripe_subs WHERE sub_id=%s", (sub,)), c.fetchone())[1])
    if not row:
        return "Esa suscripción no existe", 404
    if row[2] == "cancelada":
        ok, msg = True, "Esa suscripción ya estaba cancelada."
    else:
        try:
            ok, msg = _mpsub_cancel(pre_id)
        except Exception:
            app.logger.exception("No se pudo cancelar la suscripción de Mercado Pago")
            ok, msg = False, "No se pudo hablar con Mercado Pago. Intenta de nuevo en un momento."
    return f"""<html><body style="font-family:Arial;background:#111;color:#eee;padding:40px;text-align:center">
    <h2>{"Suscripción cancelada ✅" if ok else "No se canceló ⚠️"}</h2><p>{escape(row[0] or "")}</p><p>{escape(msg)}</p>
    <a href="/admin" style="color:#3b82f6">Volver al panel</a></body></html>""", (200 if ok else 502)

MP_DAILY_HOURS = 20

def _mpsub_daily(force=False):
    """Revisión de respaldo: pregunta a Mercado Pago por cada suscripción que siga viva, por si algún aviso
    se perdió. No puede duplicar: cada cobro tiene su id (mpap_<id>) y se cuenta una sola vez, y el vencimiento
    nunca pasa del periodo realmente cobrado (+24 h). Corre como máximo una vez cada 20 horas."""
    if not MP_ACCESS_TOKEN:
        return None
    if not force:
        won = _cloud_db(lambda c: (c.execute("""INSERT INTO pay_jobs (name, last_run) VALUES ('mp_daily', NOW())
                ON CONFLICT (name) DO UPDATE SET last_run = NOW()
                WHERE pay_jobs.last_run IS NULL OR pay_jobs.last_run < NOW() - make_interval(hours => %s)
                RETURNING 1""", (MP_DAILY_HOURS,)), c.fetchone())[1])
        if not won:
            return None  # ya corrió hace poco (o la está corriendo otro proceso)
    subs = _cloud_db(lambda c: (c.execute("""SELECT substr(sub_id, 4) FROM stripe_subs
            WHERE sub_id LIKE 'mp:%%' AND COALESCE(status, '') <> 'cancelada'
            ORDER BY updated_at LIMIT 300"""), [r[0] for r in c.fetchall()])[1])
    # Órdenes recientes cuya suscripción todavía no aparece (el primer aviso pudo perderse).
    news = _cloud_db(lambda c: (c.execute("""SELECT o.preapproval_id FROM mp_orders o
            WHERE o.preapproval_id IS NOT NULL AND o.created_at > NOW() - INTERVAL '10 days'
              AND NOT EXISTS (SELECT 1 FROM stripe_subs s WHERE s.sub_id = 'mp:' || o.preapproval_id)
            LIMIT 100"""), [r[0] for r in c.fetchall()])[1])
    done = fails = 0
    for pre_id in dict.fromkeys(subs + news):
        try:
            _mpsub_sync(pre_id)
            _mpsub_preapproval(pre_id)
            done += 1
        except Exception:
            fails += 1
            app.logger.exception("Revisión diaria: no se pudo revisar %s", pre_id)
    note = f"{done} revisadas" + (f", {fails} con error" if fails else "")
    _cloud_db(lambda c: c.execute("UPDATE pay_jobs SET last_note=%s WHERE name='mp_daily'", (note,)))
    return done, fails

def _mpsub_daily_safe():
    try:
        _mpsub_daily()
    except Exception:
        app.logger.exception("Falló la revisión diaria de Mercado Pago")

_mp_daily_started = False

def _mp_daily_loop():
    time.sleep(120)  # deja arrancar el servidor
    while True:
        _pay_tasks()
        time.sleep(3600)  # cada hora: recordatorios (sin repetir) y, una vez cada 20 horas, la revisión de Mercado Pago

@app.before_request
def _mp_daily_start():
    global _mp_daily_started
    if _mp_daily_started or os.environ.get("CS_SIN_TAREAS"):
        return
    _mp_daily_started = True
    import threading
    threading.Thread(target=_mp_daily_loop, daemon=True, name="mp-daily").start()

def _pay_tasks_last():
    try:
        r = _cloud_db(lambda c: (c.execute("""SELECT to_char(last_run AT TIME ZONE 'America/Mexico_City','DD/MM/YYYY HH24:MI'), last_note
                                               FROM pay_jobs WHERE name='tareas'"""), c.fetchone())[1])
        return (r[0] + " · " + (r[1] or "")) if r else None
    except Exception:
        return None

def _mp_daily_last():
    try:
        r = _cloud_db(lambda c: (c.execute("""SELECT to_char(last_run AT TIME ZONE 'America/Mexico_City','DD/MM/YYYY HH24:MI'), last_note
                                               FROM pay_jobs WHERE name='mp_daily'"""), c.fetchone())[1])
        return (r[0] + (" · " + r[1] if r[1] else "")) if r else None
    except Exception:
        return None

# ===================== Consentimiento, recordatorios y cancelación (22 dic 2026) =====================
# LFPC art. 76 Bis (reforma DOF 12-12-2025): fr. VIII consentimiento expreso y aviso 5 días antes de renovar;
# fr. IX cancelación inmediata. Nada de esto cambia cómo se cobra ni cómo se entregan los códigos.
PAY_CANCEL_URL = os.environ.get("PAY_CANCEL_URL", PUBLIC_API_URL + "/cancelar").strip()
PAY_WHATSAPP = "56 6971 7042"
PAY_REMIND_DAYS = 7          # el correo sale 7 días antes del cobro (la ley pide al menos 5)
PAY_REMIND_LATE_DAYS = 5     # si por algo sale con menos de 5 días, te llega una alerta
STRIPE_API_KEY = os.environ.get("STRIPE_API_KEY", "").strip()            # clave RESTRINGIDA: solo suscripciones
STRIPE_API_KEY_TEST = os.environ.get("STRIPE_API_KEY_TEST", "").strip()
TAREAS_SECRET = os.environ.get("TAREAS_SECRET", "").strip()
PAY_PERIOD_TXT = {"anual": "cada 12 meses"}

def _pay_price_txt(plan):
    cents = MP_PRICES.get(plan)
    return f"${cents // 100} MXN" if cents else "—"

def _pay_medio(sub):
    return "Mercado Pago" if str(sub or "").startswith("mp:") else "tarjeta"

def _consent_from_body(body):
    """Datos de la casilla enviados por la página. None si no se marcó."""
    if body.get("acepta") is not True:
        return None
    texto = str(body.get("texto") or "").strip()[:600]
    if len(texto) < 20 or "Acepto" not in texto:
        return None
    return {"texto": texto, "vt": str(body.get("version_terminos") or "")[:60], "va": str(body.get("version_aviso") or "")[:60]}

def _consent_save(folio, medio, plan, email, consent, ref=None, sub=None, nombre=None):
    cents = MP_PRICES.get(plan)
    _cloud_db(lambda c: c.execute("""INSERT INTO consents (folio, medio, plan, amount, periodicidad, email, texto,
            version_terminos, version_aviso, ip, ua, ref, sub, nombre) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (folio) DO NOTHING""",
        (folio, medio, plan, cents, PAY_PERIOD_TXT.get(plan, "cada mes"), email or None, consent["texto"],
         consent["vt"], consent["va"], _ip(), str(request.headers.get("User-Agent") or "")[:300], ref, sub, nombre or None)))

def _consent_link(folio, session_id=None, sub=None, email=None):
    """Liga el consentimiento con el pago cuando llega. Solo completa datos vacíos: lo aceptado no se cambia."""
    folio = str(folio or "")[:60]
    if not folio:
        return False
    try:
        def work(c):
            c.execute("""UPDATE consents SET session_id=COALESCE(session_id, %s), sub=COALESCE(sub, %s),
                email=COALESCE(email, %s), linked_at=COALESCE(linked_at, NOW()) WHERE folio=%s RETURNING nombre, sub""",
                (str(session_id or "")[:200] or None, str(sub or "")[:200] or None, email or None, folio))
            r = c.fetchone()
            if r and r[0] and r[1]:
                # Si el cobro llegó antes que este aviso, su código nuevo se quedó con el nombre de la tarjeta:
                # se le pone el nombre que el cliente escribió. Solo a códigos nuevos de esta misma suscripción.
                c.execute("""SELECT code, test FROM auto_payments WHERE sub=%s AND action='nuevo' AND code IS NOT NULL
                             ORDER BY created_at LIMIT 1""", (r[1],))
                k = c.fetchone()
                if k:
                    c.execute("UPDATE codes SET username=%s WHERE code=%s", (((PAY_TEST_PREFIX if k[1] else "") + r[0])[:60], k[0]))
            return r is not None
        return bool(_cloud_db(work))
    except Exception:
        app.logger.exception("No se pudo ligar el consentimiento %s", folio)
        return False

@app.route("/api/consentimiento", methods=["POST"])
@limiter.limit("20/minute;200/hour")
def api_consentimiento():
    """La ventana de tarjeta guarda aquí la casilla antes de ir al enlace de Stripe de siempre."""
    body = request.get_json(silent=True) or {}
    folio, plan = str(body.get("folio") or ""), str(body.get("plan") or "")
    consent = _consent_from_body(body)
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,40}", folio) or plan not in MP_PRICES or not consent:
        return jsonify(error="Datos inválidos"), 400
    try:
        _consent_save("st-" + folio, "tarjeta", plan, None, consent, nombre=limpiar_nombre(body.get("name")))
    except Exception:
        app.logger.exception("No se pudo guardar el consentimiento de tarjeta")
        return jsonify(error="Intenta de nuevo"), 503
    return jsonify(ok=True)

def _pay_expiry_of(c, code):
    c.execute("SELECT created_at, days FROM codes WHERE code=%s", (code,))
    k = c.fetchone()
    try:
        return datetime.strptime(str(k[0]), "%Y-%m-%d %H:%M:%S") + timedelta(days=int(k[1])) if k else None
    except (TypeError, ValueError):
        return None

def _pay_renewal_info(code):
    """Para el aviso de "Mi cuenta": si este código tiene renovación automática y cuándo."""
    try:
        def work(c):
            c.execute("""SELECT sub_id, status, plan, period_end FROM stripe_subs WHERE code=%s
                         ORDER BY updated_at DESC LIMIT 1""", (code,))
            r = c.fetchone()
            if not r:
                return None
            sub, status, plan, end = r
            if status == "cancelará" and sub.startswith("mp:"):
                status = "pausada"
            exp = _pay_expiry_of(c, code)
            date = (end or "")[:10] if status in ("activa", "cobro_fallido") else (exp.strftime("%Y-%m-%d") if exp else None)
            return {"auto": status in ("activa", "cobro_fallido"), "status": status, "date": date,
                    "amount": (MP_PRICES.get(plan) or 0) // 100, "medio": _pay_medio(sub), "cancel_url": PAY_CANCEL_URL}
        return _cloud_db(work)
    except Exception:
        return None

def _pay_foot_html():
    return (f'<p style="color:#9c8c6a;font-size:12px;text-align:center;margin-top:18px">Cruz Sublime · Aarón Alcántara Cruz · '
            f'WhatsApp {PAY_WHATSAPP} · aronalcantaracruz17@outlook.com</p>')

def _pay_box(title, rows, body_html, eyebrow):
    trs = "".join(f'<tr><td style="padding:8px 0;color:#d9c393">{escape(k)}</td><td style="padding:8px 0;text-align:right;color:#fff;font-weight:bold">{escape(v)}</td></tr>' for k, v in rows)
    return f"""<div style="font-family:Arial,sans-serif;background:#0b0907;color:#f2e6c8;padding:28px;border-radius:18px;max-width:520px;margin:auto">
      <p style="text-align:center;color:#e2bd6a;font-weight:bold;letter-spacing:3px;font-size:12px;margin:0">{escape(eyebrow)}</p>
      <h1 style="text-align:center;color:#f6dc93;font-family:Georgia,serif;margin:6px 0 18px;font-size:24px">{escape(title)}</h1>
      <table style="width:100%;border-collapse:collapse;border-top:1px solid #3a3020;border-bottom:1px solid #3a3020">{trs}</table>
      {body_html}{_pay_foot_html()}</div>"""

def _pay_cancel_confirm(sub, medio, origen=None):
    """Folio y correo de confirmación de una cancelación, venga de donde venga (página, portal de Stripe,
    cuenta de Mercado Pago o tu panel). Una sola vez por suscripción y periodo pagado."""
    try:
        def work(c):
            c.execute("SELECT test, email, code, plan, status FROM stripe_subs WHERE sub_id=%s", (sub,))
            r = c.fetchone()
            if not r:
                return None
            test, email, code, plan, st = r
            # Nunca se confirma una pausa: en Mercado Pago solo cuenta "cancelada"; en Stripe, "cancelará" o "cancelada".
            if st != "cancelada" and not (st == "cancelará" and not sub.startswith("mp:")):
                return None
            exp = _pay_expiry_of(c, code) if code else None
            until = exp.strftime("%Y-%m-%d %H:%M:%S") if exp else None
            c.execute("SELECT folio, mail_ok FROM cancelaciones WHERE sub_id=%s AND access_until IS NOT DISTINCT FROM %s", (sub, until))
            have = c.fetchone()
            if have:
                return dict(folio=have[0], mail_ok=have[1], test=test, email=email, code=code, plan=plan, until=exp, new=False)
            for _ in range(5):
                folio = "CAN-" + datetime.now().strftime("%Y%m%d") + "-" + "".join(secrets.choice("ABCDEFGHJKMNPQRSTUVWXYZ23456789") for _ in range(4))
                c.execute("""INSERT INTO cancelaciones (folio, sub_id, test, email, code, plan, medio, origen, access_until)
                             VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (folio) DO NOTHING""",
                          (folio, sub, bool(test), email, code, plan, medio, origen, until))
                if c.rowcount == 1:
                    return dict(folio=folio, mail_ok=False, test=test, email=email, code=code, plan=plan, until=exp, new=True)
            return None
        info = _cloud_db(work)
        if not info:
            return None
        if not info["mail_ok"] and info["email"]:
            hasta = info["until"].strftime("%d/%m/%Y") if info["until"] else "el fin del periodo que pagaste"
            rows = [("Folio", info["folio"]), ("Plan", PAY_NAMES.get(info["plan"], "—")), ("Pagabas con", medio),
                    ("Conservas el acceso hasta", hasta)]
            body = ('<p style="line-height:1.6">Tu suscripción quedó <b>cancelada</b>. <b>No se harán más cobros.</b> '
                    'Puedes seguir usando tus herramientas hasta la fecha de arriba con tu mismo correo y código.</p>'
                    '<p style="line-height:1.6;font-size:14px">Guarda este correo y el folio para cualquier aclaración.</p>')
            text = (f"Tu suscripción quedó cancelada.\nFolio: {info['folio']}\nPlan: {PAY_NAMES.get(info['plan'], '—')}\n"
                    f"Pagabas con: {medio}\nConservas el acceso hasta: {hasta}\n\nNo se harán más cobros. Guarda este correo y el folio.\n\n"
                    f"Cruz Sublime · Aarón Alcántara Cruz · WhatsApp {PAY_WHATSAPP}")
            subject = ("[PRUEBA] " if info["test"] else "") + f"Cancelación confirmada · Folio {info['folio']} - Cruz Sublime"
            if _pay_mail(info["email"], subject, _pay_box("Cancelación confirmada", rows, body, "CRUZ SUBLIME"), text):
                _cloud_db(lambda c: c.execute("UPDATE cancelaciones SET mail_ok=TRUE WHERE folio=%s", (info["folio"],)))
                info["mail_ok"] = True
        info["hasta"] = info["until"].strftime("%d/%m/%Y") if info["until"] else None
        return info
    except Exception:
        app.logger.exception("No se pudo confirmar la cancelación de %s", sub)
        return None

def _pay_reminders(now=None):
    """Correo 7 días antes de cada cobro automático. Uno por suscripción y por periodo; si falla, se reintenta."""
    now = now or datetime.now()
    rows = _cloud_db(lambda c: (c.execute("""SELECT sub_id, test, email, plan, code, period_end FROM stripe_subs
            WHERE status='activa' AND code IS NOT NULL AND email IS NOT NULL AND period_end IS NOT NULL"""), c.fetchall())[1])
    sent = late = failed = 0
    for sub, test, email, plan, code, period_end in rows:
        try:
            end = datetime.strptime(period_end, "%Y-%m-%d %H:%M:%S")
        except (TypeError, ValueError):
            continue
        if not (now < end <= now + timedelta(days=PAY_REMIND_DAYS)):
            continue
        key = f"rem:{sub}:{period_end}"
        if not _pay_first_time(key):
            continue
        medio, precio = _pay_medio(sub), _pay_price_txt(plan)
        fecha = end.strftime("%d/%m/%Y")
        rows_ = [("Plan", PAY_NAMES.get(plan, "—")), ("Fecha del cobro", fecha), ("Monto", precio), ("Se cobra con", medio)]
        body = (f'<p style="line-height:1.6">Tu membresía se renovará <b>automáticamente</b> el <b>{fecha}</b>. '
                f'Si quieres seguir, no tienes que hacer nada.</p>'
                f'<p style="line-height:1.6">Si no quieres renovar, cancela antes de esa fecha y no se te cobrará. '
                f'Conservas tu acceso hasta el {fecha}.</p>'
                f'<p style="text-align:center;margin:20px 0 6px"><a href="{escape(PAY_CANCEL_URL)}" style="background:#d9a63f;color:#1b1407;'
                f'text-decoration:none;font-weight:bold;padding:12px 20px;border-radius:12px;display:inline-block">Cancelar mi membresía</a></p>')
        text = (f"Tu membresía {PAY_NAMES.get(plan, '')} de Cruz Sublime se renovará automáticamente el {fecha}.\n"
                f"Monto: {precio} · Se cobra con: {medio}\n\nSi quieres seguir, no tienes que hacer nada.\n"
                f"Si no quieres renovar, cancela antes de esa fecha y no se te cobrará: {PAY_CANCEL_URL}\n\n"
                f"Cruz Sublime · Aarón Alcántara Cruz · WhatsApp {PAY_WHATSAPP}")
        subject = ("[PRUEBA] " if test else "") + f"Tu membresía se renueva el {fecha} - Cruz Sublime"
        try:
            mailed = _pay_mail(email, subject, _pay_box("Aviso de renovación", rows_, body, "PLAN " + PAY_NAMES.get(plan, "").upper()), text)
        except Exception:
            app.logger.exception("Falló el aviso de renovación de %s", sub)
            mailed = False
        if not mailed:
            failed += 1
            _cloud_db(lambda c: c.execute("DELETE FROM stripe_events WHERE id=%s", (key,)))  # se reintenta en la siguiente vuelta
            continue
        sent += 1
        if end - now < timedelta(days=PAY_REMIND_LATE_DAYS):
            late += 1
            _pay_owner_note("Aviso de renovación enviado tarde",
                            [f"Cliente: {email}", f"Código: {code}", f"Se cobra el {fecha}; el aviso salió con menos de {PAY_REMIND_LATE_DAYS} días.",
                             "Revisa que la tarea diaria esté despertando al servidor."], test)
    return sent, late, failed

def _pay_tasks():
    """Corre las tareas y dice la verdad: ok=False si algún aviso no salió o algo falló (se reintenta en la siguiente vuelta)."""
    out = {"ok": True, "recordatorios": 0, "tarde": 0, "fallidos": 0, "errores": []}
    try:
        out["recordatorios"], out["tarde"], out["fallidos"] = _pay_reminders()
        if out["fallidos"]:
            out["ok"] = False
            out["errores"].append(f"{out['fallidos']} aviso(s) de renovación no salieron")
    except Exception:
        app.logger.exception("Fallaron los recordatorios de renovación")
        out["ok"] = False
        out["errores"].append("los recordatorios no pudieron correr")
    try:
        r = _mpsub_daily()
        if r and r[1]:
            out["ok"] = False
            out["errores"].append(f"{r[1]} suscripción(es) de Mercado Pago no se pudieron revisar")
    except Exception:
        app.logger.exception("Falló la revisión diaria de Mercado Pago")
        out["ok"] = False
        out["errores"].append("la revisión de Mercado Pago no pudo correr")
    note = ("Bien" if out["ok"] else "Con fallas: " + "; ".join(out["errores"])) + f" · avisos enviados: {out['recordatorios']}"
    try:
        _cloud_db(lambda c: c.execute("""INSERT INTO pay_jobs (name, last_run, last_note) VALUES ('tareas', NOW(), %s)
            ON CONFLICT (name) DO UPDATE SET last_run=NOW(), last_note=EXCLUDED.last_note""", (note,)))
    except Exception:
        out["ok"] = False
    return out

@app.route("/api/tareas/diario", methods=["GET", "POST"])
@limiter.limit("10/hour")
def api_tareas_diario():
    """Lo llama una vez o dos al día un programador externo gratuito (GitHub Actions), para despertar al servidor."""
    key = request.headers.get("X-Tareas-Clave", "")
    if not TAREAS_SECRET or not _pay_hmac.compare_digest(key.encode(), TAREAS_SECRET.encode()):
        return jsonify(error="No autorizado"), 403
    r = _pay_tasks()
    return jsonify(r), (200 if r["ok"] else 500)  # con 500, GitHub Actions marca la tarea en rojo y te avisa

def _stripe_cancel_at_period_end(sub, test):
    """Cancela en Stripe al final del periodo pagado. Solo si Render tiene la clave restringida."""
    key = STRIPE_API_KEY_TEST if test else STRIPE_API_KEY
    if not key:
        return None
    r = requests.post("https://api.stripe.com/v1/subscriptions/" + sub, data={"cancel_at_period_end": "true"},
                      headers={"Authorization": "Bearer " + key}, timeout=12)
    if r.status_code != 200:
        print("Stripe no canceló la suscripción:", r.status_code, r.text[:200])
        return False
    return True

_CANCEL_PAGE = """<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>Cancelar mi membresía · Cruz Sublime</title>
<style>*{box-sizing:border-box}body{margin:0;min-height:100vh;background:#FFF8F7;color:#302536;font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif;display:flex;justify-content:center;padding:28px 16px}
.c{width:min(100%,440px)}.b{font-weight:800;color:#8064C8;font-size:13px;letter-spacing:.04em;text-transform:uppercase}h1{font-size:26px;margin:6px 0 6px}
p{color:#5c4d63;margin:0 0 14px}form{display:grid;gap:12px;background:#fff;border:1px solid #eedde5;border-radius:18px;padding:20px}
label{display:grid;gap:5px;font-weight:700;font-size:14px;color:#302536}input{font:inherit;padding:12px 13px;border:1.5px solid #e6d3dc;border-radius:12px}
input:focus{outline:2px solid #8064C8;border-color:#8064C8}button{border:0;border-radius:14px;padding:14px;background:#302536;color:#fff;font:700 16px system-ui;cursor:pointer}
button[disabled]{opacity:.6;cursor:wait}.m{min-height:1.2em;color:#a82c62;font-weight:600;font-size:14px;margin:0}.ok{background:#fff;border:1px solid #eedde5;border-radius:18px;padding:20px}
.ok h2{margin:0 0 8px;font-size:21px}.f{font:700 20px ui-monospace,Consolas,monospace;color:#8064C8;margin:8px 0 14px}.s{font-size:13px;color:#8a7a90;margin-top:16px}
a{color:#8064C8}.go{display:block;text-align:center;background:#8064C8;color:#fff;text-decoration:none;border-radius:14px;padding:14px;font-weight:700;margin-top:10px}</style></head>
<body><div class="c"><div class="b">Cruz Sublime</div><h1>Cancelar mi membresía</h1>
<p>Escribe el correo y el código de tu membresía. La renovación automática se cancela al instante, sin penalización, y conservas tu acceso hasta el final del periodo que ya pagaste.</p>
<form id="f"><label>Correo electrónico<input id="e" type="email" autocomplete="email" required maxlength="160"></label>
<label>Código de acceso<input id="k" type="text" autocomplete="off" required maxlength="40" style="text-transform:uppercase"></label>
<p class="m" id="m" role="status"></p><button id="g" type="submit">Cancelar mi membresía</button></form>
<div class="ok" id="r" hidden></div>
<p class="s">¿Dudas? WhatsApp WAPP · <a href="https://cruzsublim.com">Volver a cruzsublim.com</a></p></div>
<script>
(function(){var f=document.getElementById("f"),m=document.getElementById("m"),g=document.getElementById("g"),r=document.getElementById("r");
function esc(t){return String(t==null?"":t).replace(/[&<>"']/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c];});}
try{var u=localStorage.getItem("cruz_sublime_user");if(u)document.getElementById("e").value=u;}catch(x){}
f.addEventListener("submit",function(ev){ev.preventDefault();m.textContent="";g.disabled=true;g.textContent="Cancelando…";
fetch("/api/cancelar",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email:document.getElementById("e").value,code:document.getElementById("k").value})})
.then(function(x){return x.json().then(function(j){return [x.status,j];});}).then(function(a){var s=a[0],j=a[1]||{};
 if(j.ok){f.hidden=true;r.hidden=false;r.innerHTML="<h2>"+(j.ya?"Tu membresía ya estaba cancelada":"Cancelación confirmada")+"</h2><p>No se harán más cobros.</p><div>Folio</div><div class='f'>"+esc(j.folio||"—")+"</div><p>Conservas tu acceso hasta el <b>"+esc(j.hasta||"fin del periodo pagado")+"</b>.</p><p>"+(j.correo?"Te enviamos la confirmación a tu correo.":"Guarda este folio.")+"</p>";return;}
 if(j.portal){f.hidden=true;r.hidden=false;r.innerHTML="<h2>Un paso más</h2><p>Tu membresía se paga con tarjeta. Termina la cancelación en la página segura de Stripe; al hacerlo te llega tu folio por correo.</p><a class='go' href='"+esc(j.portal)+"'>Ir a cancelar con Stripe →</a>";return;}
 m.textContent=j.error||"No se pudo cancelar. Intenta de nuevo.";g.disabled=false;g.textContent="Cancelar mi membresía";})
.catch(function(){m.textContent="No hay conexión. Intenta de nuevo en un momento.";g.disabled=false;g.textContent="Cancelar mi membresía";});});})();
</script></body></html>"""

@app.route("/cancelar", methods=["GET"])
def cancelar_page():
    resp = app.response_class(_CANCEL_PAGE.replace("WAPP", PAY_WHATSAPP), mimetype="text/html")
    resp.headers["Content-Security-Policy"] = _CSP_ADMIN
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Cache-Control"] = "no-store"
    return resp

@app.route("/api/cancelar", methods=["POST"])
@limiter.limit("6/minute;30/hour")
def api_cancelar():
    body = request.get_json(silent=True) or {}
    email = str(body.get("email") or "").strip().lower()[:160]
    code = normalizar_codigo(body.get("code") or "")
    nope = (jsonify(error="No encontramos una membresía con ese correo y ese código. Revisa que estén bien escritos."), 404)
    if not email or not code:
        return nope
    def work(c):
        c.execute("SELECT lower(coalesce(email,'')) FROM codes WHERE code=%s", (code,))
        k = c.fetchone()
        if not k or k[0] != email:
            return None, None
        c.execute("""SELECT sub_id, test, status FROM stripe_subs WHERE code=%s AND lower(coalesce(email,''))=%s
                     ORDER BY (status='cancelada'), updated_at DESC""", (code, email))
        return True, c.fetchall()
    try:
        found, subs = _cloud_db(work)
    except Exception:
        return jsonify(error="Intenta de nuevo en un momento."), 503
    if not found:
        _log_attempt(code, email, "cancelar: no coincide")
        return nope
    # Stripe "cancelará" = ya no habrá cobros. Mercado Pago "cancelará" = solo en PAUSA (se puede reactivar): se cancela.
    live = [s for s in subs if s[2] != "cancelada" and (s[2] != "cancelará" or s[0].startswith("mp:"))]
    if not subs:
        exp = _cloud_db(lambda c: _pay_expiry_of(c, code))
        return jsonify(error="Tu membresía no tiene renovación automática, así que no hay ningún cobro que cancelar."
                       + (f" Tu acceso sigue hasta el {exp.strftime('%d/%m/%Y')}." if exp else "")), 409
    if not live:
        sub = subs[0][0]
        conf = _pay_cancel_confirm(sub, _pay_medio(sub), "página")
        return jsonify(ok=True, ya=True, folio=conf and conf["folio"], hasta=conf and conf["hasta"], correo=bool(conf and conf["mail_ok"]))
    sub, test, _ = live[0]
    note = "Cancelada por el cliente en la página «Cancelar mi membresía»: no habrá más cobros; conserva el acceso hasta lo que ya pagó."
    try:
        if sub.startswith("mp:"):
            if not MP_ACCESS_TOKEN:
                return jsonify(error=f"No pudimos cancelar en este momento. Escríbenos por WhatsApp al {PAY_WHATSAPP}."), 503
            ok, msg = _mpsub_cancel(sub[3:], note, "página")
            if not ok:
                return jsonify(error=f"Mercado Pago no respondió. Intenta de nuevo en unos minutos o escríbenos por WhatsApp al {PAY_WHATSAPP}."), 502
        else:
            done = _stripe_cancel_at_period_end(sub, test)
            if done is None:
                portal = STRIPE_PORTAL_URL_TEST if test else STRIPE_PORTAL_URL
                if portal:
                    return jsonify(portal=portal)
                return jsonify(error=f"Escríbenos por WhatsApp al {PAY_WHATSAPP} y la cancelamos de inmediato."), 503
            if not done:
                return jsonify(error=f"Stripe no respondió. Intenta de nuevo en unos minutos o escríbenos por WhatsApp al {PAY_WHATSAPP}."), 502
            _pay_sub_status(sub, test, "cancelará", note, int(time.time()))
            if _pay_first_time(f"stcancel:{sub}"):
                _pay_owner_note("Un cliente canceló su suscripción", [f"Cliente: {email}", f"Código: {code}", note], test)
    except Exception:
        app.logger.exception("No se pudo cancelar %s", sub)
        return jsonify(error=f"No pudimos cancelar en este momento. Intenta de nuevo o escríbenos por WhatsApp al {PAY_WHATSAPP}."), 503
    conf = _pay_cancel_confirm(sub, _pay_medio(sub), "página")
    return jsonify(ok=True, folio=conf and conf["folio"], hasta=conf and conf["hasta"], correo=bool(conf and conf["mail_ok"]))

def _pay_subs():
    """Suscripciones de Stripe y su estado, para el panel."""
    def work(c):
        c.execute("""SELECT to_char(s.updated_at AT TIME ZONE 'America/Mexico_City','DD/MM/YYYY HH24:MI'),
                            s.email || CASE WHEN s.sub_id LIKE 'mp:%%' THEN ' (Mercado Pago)' ELSE '' END, s.plan, s.code,
                            s.status, s.note, s.test, k.created_at, k.days, s.sub_id,
                            (SELECT to_char(min(n.created_at) AT TIME ZONE 'America/Mexico_City','DD/MM/YYYY HH24:MI') FROM consents n WHERE n.sub = s.sub_id),
                            (SELECT max(x.folio) FROM cancelaciones x WHERE x.sub_id = s.sub_id)
                     FROM stripe_subs s LEFT JOIN codes k ON k.code = s.code ORDER BY s.updated_at DESC LIMIT 40""")
        out = []
        for when, email, plan, code, status, note, test, created, days, sub_id, consent_at, folio in c.fetchall():
            vence = "—"
            try:
                vence = (datetime.strptime(str(created), "%Y-%m-%d %H:%M:%S") + timedelta(days=int(days))).strftime("%d/%m/%Y")
            except (TypeError, ValueError):
                pass
            out.append(dict(when=when, email=email, plan=plan, code=code, status=status, note=note, test=test, vence=vence,
                            sub_id=sub_id, mp=str(sub_id or "").startswith("mp:"), consent_at=consent_at, folio=folio))
        return out
    try:
        return _cloud_db(work)
    except Exception:
        return []

def _pay_recent():
    """Últimos pagos automáticos, para el panel."""
    def work(c):
        c.execute("""SELECT to_char(created_at AT TIME ZONE 'America/Mexico_City','DD/MM/YYYY HH24:MI'), name, email, plan,
                            amount, currency, code, action, mail_ok, note,
                            CASE WHEN id LIKE 'mpap\\_%%' THEN 'Mercado Pago (suscripción)' WHEN id LIKE 'mp\\_%%' THEN 'Mercado Pago'
                                 WHEN sub IS NOT NULL THEN 'Tarjeta (suscripción)' ELSE 'Tarjeta' END, test
                     FROM auto_payments ORDER BY created_at DESC LIMIT 40""")
        return [dict(zip(("when", "name", "email", "plan", "amount", "currency", "code", "action", "mail_ok", "note", "via", "test"), r)) for r in c.fetchall()]
    try:
        return _cloud_db(work)
    except Exception:
        return []


_harden_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 10000)))