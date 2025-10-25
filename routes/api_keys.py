from flask import request, jsonify
import secrets
from db import get_connection
from middlewares import require_auth


def register_api_key_routes(app):

    @app.route("/api-keys", methods=["POST"])
    @require_auth
    def create_api_key(user):
        data = request.get_json()
        name = data.get("name")

        if not name:
            return jsonify({"error": "Missing name"}), 400

        # Génère une clé aléatoire de 64 caractères
        new_key = secrets.token_hex(32)

        conn = get_connection()
        cur = conn.cursor()
        try:
            # Enregistre la clé dans la table api_keys
            cur.execute(
                "INSERT INTO api_keys (user_id, name, key) VALUES (%s, %s, %s) RETURNING key",
                (user["id"], name, new_key),
            )
            key = cur.fetchone()[0]
            conn.commit()

            return jsonify({"api_key": key}), 201

        except Exception as e:
            conn.rollback()
            return jsonify({"error": str(e)}), 500

        finally:
            cur.close()
            conn.close()


    @app.route("/api-keys", methods=["GET"])
    @require_auth
    def list_api_keys(user):
        conn = get_connection()
        cur = conn.cursor()
        cur.execute(
            "SELECT id, name, created_at FROM api_keys WHERE user_id = %s ORDER BY created_at DESC",
            (user["id"],),
        )
        rows = cur.fetchall()
        cur.close()
        conn.close()

        keys = [
            {"id": str(r[0]), "name": r[1], "created_at": r[2]} for r in rows
        ]
        return jsonify(keys)


    @app.route("/api-keys/<key_id>", methods=["DELETE"])
    @require_auth
    def delete_api_key(user, key_id):
        conn = get_connection()
        cur = conn.cursor()
        cur.execute(
            "DELETE FROM api_keys WHERE id = %s AND user_id = %s RETURNING id",
            (key_id, user["id"]),
        )
        deleted = cur.fetchone()
        conn.commit()
        cur.close()
        conn.close()

        if not deleted:
            return jsonify({"error": "Key not found or not yours"}), 404

        return jsonify({"message": "API key deleted"})
