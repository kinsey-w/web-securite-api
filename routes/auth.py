import jwt, datetime, os, bcrypt, time
from flask import request, jsonify
from db import get_connection
from middlewares import require_auth

LAST_LOGIN_ATTEMPT = {}         
PASSWORD_CHANGED_AT = {}        

SECRET = os.getenv("JWT_SECRET")


def register_auth_routes(app):

    @app.route('/login', methods=['POST'])
    def login():
        data = request.get_json()
        email, password = data.get('email'), data.get('password')

        # Vérifie le délai minimal entre 2 connexions
        now = time.time()
        last_attempt = LAST_LOGIN_ATTEMPT.get(email, 0)
        if now - last_attempt < 5:
            return jsonify({"error": "Please wait 5 seconds before trying again"}), 429
        LAST_LOGIN_ATTEMPT[email] = now

        # Vérifie les identifiants dans la base
        conn = get_connection(); cur = conn.cursor()
        cur.execute("SELECT id, name, password FROM users WHERE email=%s", (email,))
        u = cur.fetchone(); cur.close(); conn.close()
        if not u or not bcrypt.checkpw(password.encode(), u[2].encode()):
            return jsonify({"error": "Invalid credentials"}), 401

        # Génère un token JWT valable 1 heure
        now_dt = datetime.datetime.now()
        token = jwt.encode({
            "id": str(u[0]),
            "name": u[1],
            "iat": int(now_dt.timestamp()),               
            "exp": now_dt + datetime.timedelta(hours=1) 
        }, SECRET, algorithm="HS256")

        if isinstance(token, bytes):
            token = token.decode("utf-8")

        return jsonify({"token": token})


    @app.route('/my-user', methods=['GET'])
    @require_auth
    def my_user(user):
        return jsonify({
            "id": user["id"],
            "name": user["name"],
            "iat": user["iat"],
            "exp": user["exp"]
        })


    @app.route('/change-password', methods=['POST'])
    @require_auth
    def change_password(user):
        data = request.get_json()
        old_pw = data.get('old_password')
        new_pw = data.get('new_password')

        # Vérifie que les champs sont présents
        if not all([old_pw, new_pw]):
            return jsonify({"error": "Missing fields"}), 400

        # Vérifie l'ancien mot de passe
        conn = get_connection(); cur = conn.cursor()
        cur.execute("SELECT password FROM users WHERE id=%s", (user["id"],))
        row = cur.fetchone()

        if not row or not bcrypt.checkpw(old_pw.encode(), row[0].encode()):
            cur.close(); conn.close()
            return jsonify({"error": "Incorrect old password"}), 401

        # Hash le nouveau mot de passe et met à jour la BDD
        new_hash = bcrypt.hashpw(new_pw.encode(), bcrypt.gensalt()).decode()
        cur.execute("UPDATE users SET password=%s WHERE id=%s", (new_hash, user["id"]))
        conn.commit(); cur.close(); conn.close()

        # Invalide immédiatement tous les anciens tokens pour ce user
        PASSWORD_CHANGED_AT[user["id"]] = time.time()

        return jsonify({"message": "Password changed successfully. Please log in again."})
