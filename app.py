from flask import Flask
from flask_cors import CORS

from routes.users import register_user_routes
from routes.auth import register_auth_routes
from routes.products import register_product_routes
from routes.api_keys import register_api_key_routes
from routes.webhooks import register_webhook_routes
from routes.users import register_admin_routes


def create_app():
    """Create and configure the Flask application."""
    app = Flask(__name__)
    CORS(app)

    register_user_routes(app)      # /health, /register
    register_auth_routes(app)      # /login, /my-user, /vhange-password
    register_product_routes(app)   # /products, /my-products
    register_api_key_routes(app)   # /api-keys
    register_webhook_routes(app)   # /webhooks/shopify-sales
    register_admin_routes(app)     # /users

    return app


if __name__ == "__main__":
    app = create_app()
    app.run(debug=True, host="127.0.0.1", port=5000)
