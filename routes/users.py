from flask import request, jsonify
import bcrypt
from db import get_connection
from middlewares import require_auth, require_permission


def register_user_routes(app):

    @app.route('/health')
    def health():
        return jsonify({"test": "hello world"})


    @app.route('/register', methods=['POST'])
    def register():
        data = request.get_json()
        name, email, password = data.get('name'), data.get('email'), data.get('password')

        # Vérifie que tous les champs sont bien présents
        if not all([name, email, password]):
            return jsonify({"error": "Missing fields"}), 400

        # Hachage du mot de passe avec bcrypt
        hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

        # Connexion à la base Supabase pour insérer le nouvel utilisateur
        conn = get_connection(); cur = conn.cursor()
        cur.execute(
            "INSERT INTO users (name, email, password) VALUES (%s, %s, %s)",
            (name, email, hashed)
        )
        conn.commit(); cur.close(); conn.close()

        return jsonify({"message": "User registered!"}), 201


def register_admin_routes(app):

    @app.route("/users", methods=["GET"])
    @require_auth                     
    @require_permission("can_get_users")
    def list_users(user):
        conn = get_connection()
        cur = conn.cursor()

        # Récupère tous les utilisateurs
        cur.execute("SELECT id, name, email FROM users")
        rows = cur.fetchall()
        cur.close()
        conn.close()

        users = [{"id": str(r[0]), "name": r[1], "email": r[2]} for r in rows]
        return jsonify(users)
