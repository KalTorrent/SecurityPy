# app.py - API REST intencionalmente vulnerable. SOLO para laboratorio aislado.
from flask import Flask, request, jsonify
import sqlite3, os, logging, sys

app = Flask(__name__)

# Log a stdout: Docker lo captura y el Equipo Azul (Wazuh) lo leera en Fase 2.
# Registra el CUERPO de la peticion, donde viajan los payloads de inyeccion.
logging.basicConfig(stream=sys.stdout, level=logging.INFO,
                    format="%(asctime)s API %(message)s")


@app.before_request
def log_request():
    logging.info("src=%s %s %s body=%s",
                 request.remote_addr, request.method, request.path,
                 request.get_data(as_text=True))


def init_db():
    conn = sqlite3.connect("lab.db")
    c = conn.cursor()
    c.execute("CREATE TABLE IF NOT EXISTS users"
              "(id INTEGER PRIMARY KEY, username TEXT, password TEXT, saldo TEXT)")
    c.execute("DELETE FROM users")
    c.executemany("INSERT INTO users (username,password,saldo) VALUES (?,?,?)",
                  [("admin", "s3cr3t", "100000"),
                   ("mauricio", "1234", "500"),
                   ("aaron", "abcd", "750")])
    conn.commit()
    conn.close()


# VULN 1: Inyeccion SQL / bypass de autenticacion -> MITRE T1190, OWASP API
@app.route("/login", methods=["POST"])
def login():
    d = request.get_json(force=True)
    u, p = d.get("username", ""), d.get("password", "")
    conn = sqlite3.connect("lab.db")
    c = conn.cursor()
    # Consulta por concatenacion = vulnerable a SQLi
    query = "SELECT id, username FROM users WHERE username='%s' AND password='%s'" % (u, p)
    try:
        c.execute(query)
        row = c.fetchone()
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        conn.close()
    if row:
        return jsonify({"status": "ok", "id": row[0], "user": row[1]})
    return jsonify({"status": "fail"}), 401


# VULN 2: BOLA - no valida la propiedad del objeto -> OWASP API1:2023
@app.route("/users/<int:uid>", methods=["GET"])
def get_user(uid):
    conn = sqlite3.connect("lab.db")
    c = conn.cursor()
    c.execute("SELECT id, username, saldo FROM users WHERE id=?", (uid,))
    row = c.fetchone()
    conn.close()
    if row:
        return jsonify({"id": row[0], "user": row[1], "saldo": row[2]})
    return jsonify({"error": "not found"}), 404


# VULN 3: Inyeccion de comandos -> RCE / shell reversa -> T1190 -> T1059.004
@app.route("/ping", methods=["POST"])
def ping():
    d = request.get_json(force=True)
    host = d.get("host", "127.0.0.1")
    # Concatena entrada del usuario en un comando de shell = command injection
    salida = os.popen("ping -c 1 " + host).read()
    return jsonify({"output": salida})


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000)