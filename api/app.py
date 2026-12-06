from flask import Flask, request, jsonify
import sqlite3, os, json, logging, re, ipaddress, subprocess
from datetime import datetime, timezone, timedelta
from werkzeug.security import generate_password_hash, check_password_hash
import jwt  # PyJWT (paquete Debian python3-jwt)

# ============================================================================
#  API REST - VERSION ENDURECIDA (Fase 3 - Gobierno / Hardening)
#  Correcciones frente a app_vulnerable.py:
#    VULN 1 (SQLi)  -> consultas parametrizadas + hash de contrasenas
#    VULN 2 (BOLA)  -> autenticacion JWT + autorizacion por objeto (propiedad)
#    VULN 3 (RCE)   -> sin shell; validacion estricta de entrada + subprocess
#  Refs: OWASP API Security Top 10 (2023), OWASP Top 10, MITRE ATT&CK.
# ============================================================================

app = Flask(__name__)

# Secreto de firma JWT: se toma del entorno (definido en docker-compose.yml).
JWT_SECRET = os.environ.get("JWT_SECRET", "cambia-este-secreto-en-produccion")
JWT_ALG = "HS256"
JWT_TTL_SECONDS = 900  # token de vida corta: 15 minutos

# Ruta de la base de datos. En /tmp (tmpfs) para permitir root filesystem de solo
# lectura (hardening Fase 3). init_db() la re-siembra en cada arranque.
DB_PATH = os.environ.get("DB_PATH", "/tmp/lab.db")

# Log estructurado en JSON para que Wazuh lo decodifique con su decoder integrado.
# Se mantiene intacto: los intentos de ataque se siguen registrando y detectando
# (Fase 2), aunque ahora queden BLOQUEADOS (medicion en Fase 4).
os.makedirs("/var/log/api", exist_ok=True)
event_logger = logging.getLogger("apievents")
event_logger.setLevel(logging.INFO)
_fh = logging.FileHandler("/var/log/api/api.log")
_fh.setFormatter(logging.Formatter("%(message)s"))
event_logger.addHandler(_fh)
event_logger.propagate = False


@app.before_request
def log_request():
    event_logger.info(json.dumps({
        "event": "api_request",
        "ts": datetime.utcnow().isoformat(),
        "srcip": request.remote_addr,
        "method": request.method,
        "path": request.path,
        "body": request.get_data(as_text=True),
    }))


def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("CREATE TABLE IF NOT EXISTS users"
              "(id INTEGER PRIMARY KEY, username TEXT, password TEXT, saldo TEXT)")
    c.execute("DELETE FROM users")
    # HARDENING: las contrasenas se almacenan con hash (no en texto plano).
    seed = [("admin", "s3cr3t", "100000"),
            ("mauricio", "1234", "500"),
            ("aaron", "abcd", "750")]
    c.executemany("INSERT INTO users (username,password,saldo) VALUES (?,?,?)",
                  [(u, generate_password_hash(p), s) for (u, p, s) in seed])
    conn.commit()
    conn.close()


def make_token(uid, username):
    now = datetime.now(timezone.utc)
    payload = {
        "sub": uid,
        "username": username,
        "iat": now,
        "exp": now + timedelta(seconds=JWT_TTL_SECONDS),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)


def require_auth():
    """Valida el Bearer JWT. Devuelve (payload, None) o (None, respuesta_error)."""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None, (jsonify({"error": "autenticacion requerida"}), 401)
    token = auth[len("Bearer "):].strip()
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALG])
    except jwt.ExpiredSignatureError:
        return None, (jsonify({"error": "token expirado"}), 401)
    except jwt.InvalidTokenError:
        return None, (jsonify({"error": "token invalido"}), 401)
    return payload, None


# --- FIX VULN 1: Inyeccion SQL / bypass de autenticacion ---------------------
# Consulta parametrizada (sin concatenacion) + verificacion de hash.
@app.route("/login", methods=["POST"])
def login():
    d = request.get_json(force=True, silent=True) or {}
    u, p = d.get("username", ""), d.get("password", "")
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, username, password FROM users WHERE username = ?", (u,))
    row = c.fetchone()
    conn.close()
    # Mensaje generico: no se revela si el usuario existe o no.
    if row and check_password_hash(row[2], p):
        token = make_token(row[0], row[1])
        return jsonify({"status": "ok", "id": row[0], "user": row[1], "token": token})
    return jsonify({"status": "fail", "error": "credenciales invalidas"}), 401


# --- FIX VULN 2: BOLA / IDOR -------------------------------------------------
# Requiere JWT valido y autorizacion por objeto: solo el propietario lee su recurso.
@app.route("/users/<int:uid>", methods=["GET"])
def get_user(uid):
    payload, err = require_auth()
    if err:
        return err
    if int(payload.get("sub", -1)) != uid:
        # Autorizacion a nivel de objeto (OWASP API1:2023).
        return jsonify({"error": "prohibido: no eres el propietario de este objeto"}), 403
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, username, saldo FROM users WHERE id = ?", (uid,))
    row = c.fetchone()
    conn.close()
    if row:
        return jsonify({"id": row[0], "user": row[1], "saldo": row[2]})
    return jsonify({"error": "not found"}), 404


# --- FIX VULN 3: Inyeccion de comandos / RCE ---------------------------------
# Sin shell: se valida la entrada y se ejecuta con lista de argumentos + timeout.
def host_valido(h):
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        # hostname simple: letras, digitos, punto y guion; sin '..'
        return bool(re.fullmatch(r"[A-Za-z0-9.-]{1,253}", h)) and ".." not in h


@app.route("/ping", methods=["POST"])
def ping():
    payload, err = require_auth()
    if err:
        return err
    d = request.get_json(force=True, silent=True) or {}
    host = d.get("host", "127.0.0.1")
    if not host_valido(host):
        return jsonify({"error": "host invalido"}), 400
    try:
        res = subprocess.run(
            ["ping", "-c", "1", "-w", "2", host],
            capture_output=True, text=True, timeout=5,
        )
    except subprocess.TimeoutExpired:
        return jsonify({"error": "timeout"}), 504
    return jsonify({"output": res.stdout})


# Endpoint de salud para el HEALTHCHECK del contenedor (sin autenticacion).
@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "up"})


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000)
