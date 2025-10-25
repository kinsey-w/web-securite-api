import os, hmac, hashlib, base64
from flask import request, jsonify
from db import get_connection


def register_webhook_routes(app):

    @app.route("/webhooks/shopify-sales", methods=["POST"])
    def shopify_sales():
        # Clé secrète fournie par Shopify
        secret = os.getenv("SHOPIFY_WEBHOOK_SECRET", "").encode("utf-8")

        raw_body = request.get_data()
        header_sig = request.headers.get("X-Shopify-Hmac-Sha256", "")

        # Calcul de la signature HMAC à partir du corps et du secret
        digest = hmac.new(secret, raw_body, hashlib.sha256).digest()
        calc_sig = base64.b64encode(digest).decode()

        # Debug
        print("Secret:", os.getenv("SHOPIFY_WEBHOOK_SECRET"))
        print("Raw body bytes:", raw_body)
        print("Header HMAC:", header_sig)
        print("Calculated HMAC:", calc_sig)

        # Vérifie que la signature envoyée par Shopify correspond à celle qu’on calcule
        if not hmac.compare_digest(calc_sig, header_sig):
            return jsonify({"error": "Invalid signature"}), 401

        payload = request.get_json(force=True, silent=True) or {}

        # Boucle sur tous les articles de la commande
        for item in payload.get("line_items", []):
            shopify_id = str(item.get("product_id"))
            qty = int(item.get("quantity", 1))

            # Incrémente le compteur de ventes pour chaque produit
            conn = get_connection(); cur = conn.cursor()
            cur.execute(
                "UPDATE products SET sales_count = sales_count + %s WHERE shopify_id = %s",
                (qty, shopify_id)
            )
            conn.commit(); cur.close(); conn.close()

        return jsonify({"message": "Sales updated"}), 200
