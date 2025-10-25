from functools import wraps
from flask import request, jsonify
import jwt, os
from db import get_connection
SECRET = os.getenv("JWT_SECRET")

def require_auth(f):
    @wraps(f)
    def wrapper(*args,**kwargs):
        token = request.headers.get("Authorization","").replace("Bearer ","")
        if not token: return jsonify({"error":"No token"}),401
        try:
            user = jwt.decode(token, SECRET, algorithms=["HS256"])
        except: return jsonify({"error":"Invalid"}),401
        kwargs["user"]=user
        return f(*args,**kwargs)
    return wrapper

def require_permission(field):
    def decorator(f):
        @wraps(f)
        def wrapper(*args,**kwargs):
            u = kwargs["user"]; conn=get_connection(); cur=conn.cursor()
            cur.execute(f"select roles.{field} from users join roles on roles.id=users.role_id where users.id=%s",(u["id"],))
            ok=cur.fetchone()[0]; cur.close(); conn.close()
            if not ok: return jsonify({"error":"Permission denied"}),403
            return f(*args,**kwargs)
        return wrapper
    return decorator

def require_auth_or_api_key(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        print("🔐 Headers received:", dict(request.headers))
        print("📦 Request content-type:", request.headers.get("Content-Type"))

        api_key = request.headers.get("x-api-key")
        if api_key:
            conn = get_connection()
            cur = conn.cursor()
            cur.execute("SELECT user_id FROM api_keys WHERE key = %s", (api_key,))
            result = cur.fetchone()
            cur.close()
            conn.close()

            if not result:
                return jsonify({"error": "Invalid API key"}), 401

            kwargs["user"] = {"id": str(result[0])}
            return f(*args, **kwargs)

        auth_header = request.headers.get("Authorization", "")
        token = auth_header.replace("Bearer ", "")

        if not token:
            return jsonify({"error": "Missing token or API key"}), 401

        try:
            user = jwt.decode(token, SECRET, algorithms=["HS256"])
            kwargs["user"] = user
            return f(*args, **kwargs)
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token expired"}), 401
        except Exception:
            return jsonify({"error": "Invalid token"}), 401

    return wrapper

def require_premium(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        user = kwargs.get("user")
        conn = get_connection()
        cur = conn.cursor()
        cur.execute(
                "SELECT roles.name FROM roles JOIN users ON users.role_id = roles.id WHERE users.id = %s",
            (user["id"],)
        )
        role = cur.fetchone()
        cur.close(); conn.close()

        if not role or role[0].upper() != "PREMIUM":
            return jsonify({"error": "Premium account required"}), 403

        return f(*args, **kwargs)
    return wrapper
