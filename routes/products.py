import os, requests
from flask import request, jsonify
from db import get_connection
from middlewares import require_auth, require_permission, require_auth_or_api_key, require_premium


def register_product_routes(app):

    @app.route("/products", methods=["POST"])
    @require_auth_or_api_key                    # Authentification : JWT ou clé API
    @require_permission("can_post_products")    # Vérifie la permission de créer un produit
    def create_product(user):
        data = request.get_json()
        name = data.get("name")
        price = data.get("price")
        image_data = data.get("image")

        # Vérifie que les champs obligatoires sont présents
        if not all([name, price]):
            return jsonify({"error": "Missing name or price"}), 400

        # Si une image est fournie, on vérifie que l’utilisateur est PREMIUM
        if image_data:
            conn = get_connection(); cur = conn.cursor()
            cur.execute(
                "SELECT roles.name FROM roles JOIN users ON users.role_id = roles.id WHERE users.id = %s",
                (user["id"],)
            )
            role = cur.fetchone()[0]
            cur.close(); conn.close()

            if role.upper() != "PREMIUM":
                return jsonify({"error": "Only PREMIUM users can upload images"}), 403

        # Prépare les données à envoyer à Shopify
        product = {"title": name, "variants": [{"price": price}]}
        if image_data:
            product["images"] = [{"attachment": image_data}]

        # En-têtes d’authentification pour Shopify
        headers = {
            "X-Shopify-Access-Token": os.getenv("SHOPIFY_ACCESS_TOKEN"),
            "Content-Type": "application/json"
        }

        # URL complète de l’API Shopify
        url = f"{os.getenv('SHOPIFY_STORE_URL')}/admin/api/{os.getenv('SHOPIFY_API_VERSION')}/products.json"

        # Envoi de la requête POST vers Shopify
        r = requests.post(url, json={"product": product}, headers=headers)

        if r.status_code not in [200, 201]:
            return jsonify({"error": "Shopify error", "details": r.text}), 500

        # Récupération de l’ID du produit créé sur Shopify
        shopify_id = r.json()["product"]["id"]

        # Sauvegarde du produit dans la base Supabase
        conn = get_connection(); cur = conn.cursor()
        cur.execute("INSERT INTO products (shopify_id, created_by) VALUES (%s, %s)", (shopify_id, user["id"]))
        conn.commit(); cur.close(); conn.close()

        return jsonify({"message": "Product created", "shopify_id": shopify_id}), 201


    @app.route("/products", methods=["GET"])
    @require_auth_or_api_key
    def get_all_products(user):
        conn = get_connection(); cur = conn.cursor()
        cur.execute("SELECT shopify_id, created_by, sales_count FROM products ORDER BY sales_count DESC")
        rows = cur.fetchall(); cur.close(); conn.close()

        # Retourne un tableau JSON des produits triés par ventes
        return jsonify([
            {"shopify_id": str(r[0]), "created_by": str(r[1]), "sales_count": r[2]}
            for r in rows
        ])


    @app.route('/my-products')
    @require_auth
    def my_products(user):
        conn = get_connection(); cur = conn.cursor()
        cur.execute("SELECT id, shopify_id, created_by, sales_count FROM products WHERE created_by=%s", (user["id"],))
        rows = cur.fetchall(); cur.close(); conn.close()

        return jsonify([
            {
                "id": str(r[0]),
                "shopify_id": str(r[1]),
                "created_by": str(r[2]),
                "sales_count": r[3]
            } for r in rows
        ])


    @app.route("/my-bestsellers", methods=["GET"])
    @require_auth
    @require_premium   # Vérifie que le rôle est PREMIUM avant d’accéder à la route
    def my_bestsellers(user):
        conn = get_connection(); cur = conn.cursor()
        cur.execute(
            "SELECT shopify_id, sales_count FROM products WHERE created_by=%s ORDER BY sales_count DESC",
            (user["id"],)
        )
        data = cur.fetchall(); cur.close(); conn.close()

        # Retourne les produits triés par nombre de ventes décroissant
        results = [{"shopify_id": r[0], "sales_count": r[1]} for r in data]
        return jsonify(results)
