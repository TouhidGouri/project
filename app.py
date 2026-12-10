import hashlib
import secrets
import sqlite3
import os
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, EmailStr


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "vero.db"


def get_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


def hash_password(password: str, salt: Optional[str] = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 120000)
    return f"{salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
        candidate = hash_password(password, salt)
        return secrets.compare_digest(candidate, stored)
    except ValueError:
        return False


def init_db():
    db = get_db()
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            is_admin INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            price INTEGER NOT NULL,
            category TEXT NOT NULL,
            image TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS cart_items (
            user_id INTEGER NOT NULL,
            product_id INTEGER NOT NULL,
            quantity INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY(user_id, product_id),
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(product_id) REFERENCES products(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            total INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS order_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id INTEGER NOT NULL,
            product_id INTEGER NOT NULL,
            quantity INTEGER NOT NULL,
            price INTEGER NOT NULL,
            FOREIGN KEY(order_id) REFERENCES orders(id) ON DELETE CASCADE,
            FOREIGN KEY(product_id) REFERENCES products(id)
        );
        """
    )

    products = [
        (1, "Essential Cotton Tee", 499, "Fashion", "https://images.unsplash.com/photo-1521572163474-6864f9cf17ab?auto=format&fit=crop&w=700&q=85"),
        (2, "Daylight Sneakers", 999, "Footwear", "https://images.unsplash.com/photo-1542291026-7eec264c27ff?auto=format&fit=crop&w=700&q=85"),
        (3, "Studio Headphones", 799, "Tech", "https://images.unsplash.com/photo-1505740420928-5e560c06d30e?auto=format&fit=crop&w=700&q=85"),
        (4, "Classic Watch", 1499, "Accessories", "https://images.unsplash.com/photo-1523275335684-37898b6baf30?auto=format&fit=crop&w=700&q=85"),
        (5, "Linen Overshirt", 1299, "Fashion", "https://images.unsplash.com/photo-1596755094514-f87e34085b2c?auto=format&fit=crop&w=700&q=85"),
        (6, "Everyday Sunglasses", 699, "Accessories", "https://images.unsplash.com/photo-1511499767150-a48a237f0083?auto=format&fit=crop&w=700&q=85"),
        (7, "Canvas Carry Bag", 899, "Accessories", "https://images.unsplash.com/photo-1553062407-98eeb64c6a62?auto=format&fit=crop&w=700&q=85"),
        (8, "Minimal Running Shoes", 1799, "Footwear", "https://images.unsplash.com/photo-1549298916-b41d501d3772?auto=format&fit=crop&w=700&q=85"),
        (9, "Relaxed Denim Jacket", 1899, "Fashion", "https://images.unsplash.com/photo-1544022613-e87ca75a784a?auto=format&fit=crop&w=700&q=85"),
        (10, "Premium Leather Boots", 2499, "Footwear", "https://images.unsplash.com/photo-1608256246200-53e635b5b65f?auto=format&fit=crop&w=700&q=85"),
        (11, "Wireless Earbuds", 1199, "Tech", "https://images.unsplash.com/photo-1590658268037-6bf12165a8df?auto=format&fit=crop&w=700&q=85"),
        (12, "Everyday Smart Watch", 2999, "Tech", "https://images.unsplash.com/photo-1544117519-31a4b719223d?auto=format&fit=crop&w=700&q=85"),
        (13, "Streetwear Hoodie", 1599, "Fashion", "https://images.unsplash.com/photo-1556821840-3a63f95609a7?auto=format&fit=crop&w=700&q=85"),
        (14, "Classic Leather Belt", 599, "Accessories", "https://images.unsplash.com/photo-1624222247344-550fb60583dc?auto=format&fit=crop&w=700&q=85"),
        (15, "Urban Backpack", 1399, "Accessories", "https://images.unsplash.com/photo-1585916420730-bd25b76e5f7c?auto=format&fit=crop&w=700&q=85"),
        (16, "Retro Sports Sneakers", 2099, "Footwear", "https://images.unsplash.com/photo-1460353581641-37baddab0fa2?auto=format&fit=crop&w=700&q=85"),
        (17, "Portable Speaker", 1699, "Tech", "https://images.unsplash.com/photo-1608043152269-423dbba4e7e1?auto=format&fit=crop&w=700&q=85"),
        (18, "Minimal Linen Shirt", 1099, "Fashion", "https://images.unsplash.com/photo-1602810318383-e386cc2a3ccf?auto=format&fit=crop&w=700&q=85"),
        (19, "Travel Sunglasses", 849, "Accessories", "https://images.unsplash.com/photo-1577803645773-f96470509666?auto=format&fit=crop&w=700&q=85"),
        (20, "Compact Power Bank", 949, "Tech", "https://images.unsplash.com/photo-1609091839311-d5365f9ff1c5?auto=format&fit=crop&w=700&q=85"),
    ]
    db.executemany(
        "INSERT OR IGNORE INTO products(id,name,price,category,image) VALUES(?,?,?,?,?)",
        products,
    )
    db.commit()
    db.close()


init_db()


def ensure_admin():
    email = os.getenv("VERO_ADMIN_EMAIL", "admin@vero.com").strip().lower()
    db = get_db()
    existing = db.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
    if not existing:
        password = os.getenv("VERO_ADMIN_PASSWORD") or secrets.token_urlsafe(16)
        db.execute(
            "INSERT INTO users(name,email,password_hash,is_admin) VALUES(?,?,?,1)",
            ("VERO Admin", email, hash_password(password)),
        )
        db.commit()
        print(f"Initial VERO admin login: {email} / {password}")
    db.close()


ensure_admin()

app = FastAPI(title="VERO Store API")


class SignupInput(BaseModel):
    name: str
    email: EmailStr
    password: str


class LoginInput(BaseModel):
    email: EmailStr
    password: str


class CartInput(BaseModel):
    product_id: int
    quantity: int = 1


class CartUpdateInput(BaseModel):
    items: list[CartInput]


class ProductInput(BaseModel):
    name: str
    price: int
    category: str
    image: str


def get_current_user(authorization: Optional[str] = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Login required")
    token = authorization.removeprefix("Bearer ").strip()
    db = get_db()
    row = db.execute(
        "SELECT u.* FROM users u JOIN sessions s ON s.user_id=u.id WHERE s.token=?",
        (token,),
    ).fetchone()
    db.close()
    if not row:
        raise HTTPException(status_code=401, detail="Invalid session")
    return dict(row)


@app.get("/api/products")
def list_products(category: Optional[str] = None):
    db = get_db()
    if category:
        rows = db.execute(
            "SELECT * FROM products WHERE active=1 AND category=? ORDER BY id",
            (category,),
        ).fetchall()
    else:
        rows = db.execute("SELECT * FROM products WHERE active=1 ORDER BY id").fetchall()
    db.close()
    return [dict(row) for row in rows]


@app.post("/api/auth/signup")
def signup(payload: SignupInput):
    name = payload.name.strip()
    email = str(payload.email).lower()
    if len(name) < 2:
        raise HTTPException(status_code=400, detail="Name is required")
    if len(payload.password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters")
    db = get_db()
    if db.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone():
        db.close()
        raise HTTPException(status_code=409, detail="An account with this email already exists")
    cursor = db.execute(
        "INSERT INTO users(name,email,password_hash) VALUES(?,?,?)",
        (name, email, hash_password(payload.password)),
    )
    user_id = cursor.lastrowid
    token = secrets.token_urlsafe(32)
    db.execute("INSERT INTO sessions(token,user_id) VALUES(?,?)", (token, user_id))
    db.commit()
    db.close()
    return {"token": token, "user": {"id": user_id, "name": name, "email": email}}


@app.post("/api/auth/login")
def login(payload: LoginInput):
    email = str(payload.email).lower()
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if not user or not verify_password(payload.password, user["password_hash"]):
        db.close()
        raise HTTPException(status_code=401, detail="Email or password is incorrect")
    token = secrets.token_urlsafe(32)
    db.execute("INSERT INTO sessions(token,user_id) VALUES(?,?)", (token, user["id"]))
    db.commit()
    db.close()
    return {"token": token, "user": {"id": user["id"], "name": user["name"], "email": user["email"], "is_admin": bool(user["is_admin"])}}


@app.post("/api/auth/logout")
def logout(authorization: Optional[str] = Header(None)):
    if authorization and authorization.startswith("Bearer "):
        token = authorization.removeprefix("Bearer ").strip()
        db = get_db()
        db.execute("DELETE FROM sessions WHERE token=?", (token,))
        db.commit()
        db.close()
    return {"success": True}


@app.get("/api/account")
def account(authorization: Optional[str] = Header(None)):
    user = get_current_user(authorization)
    return {"id": user["id"], "name": user["name"], "email": user["email"], "is_admin": bool(user["is_admin"])}


@app.get("/api/cart")
def get_cart(authorization: Optional[str] = Header(None)):
    user = get_current_user(authorization)
    db = get_db()
    rows = db.execute(
        "SELECT c.product_id, c.quantity, p.name, p.price, p.image "
        "FROM cart_items c JOIN products p ON p.id=c.product_id WHERE c.user_id=?",
        (user["id"],),
    ).fetchall()
    db.close()
    return [dict(row) for row in rows]


@app.post("/api/cart")
def set_cart_item(payload: CartInput, authorization: Optional[str] = Header(None)):
    user = get_current_user(authorization)
    if payload.quantity < 1:
        raise HTTPException(status_code=400, detail="Quantity must be at least 1")
    db = get_db()
    if not db.execute("SELECT id FROM products WHERE id=?", (payload.product_id,)).fetchone():
        db.close()
        raise HTTPException(status_code=404, detail="Product not found")
    db.execute(
        "INSERT INTO cart_items(user_id,product_id,quantity) VALUES(?,?,?) "
        "ON CONFLICT(user_id,product_id) DO UPDATE SET quantity=excluded.quantity",
        (user["id"], payload.product_id, payload.quantity),
    )
    db.commit()
    db.close()
    return {"success": True}


@app.put("/api/cart")
def replace_cart(payload: CartUpdateInput, authorization: Optional[str] = Header(None)):
    user = get_current_user(authorization)
    if any(item.quantity < 1 for item in payload.items):
        raise HTTPException(status_code=400, detail="Quantity must be at least 1")
    db = get_db()
    for item in payload.items:
        if not db.execute("SELECT id FROM products WHERE id=?", (item.product_id,)).fetchone():
            db.close()
            raise HTTPException(status_code=404, detail=f"Product {item.product_id} not found")
    db.execute("DELETE FROM cart_items WHERE user_id=?", (user["id"],))
    db.executemany(
        "INSERT INTO cart_items(user_id,product_id,quantity) VALUES(?,?,?)",
        [(user["id"], item.product_id, item.quantity) for item in payload.items],
    )
    db.commit()
    db.close()
    return {"success": True}


@app.delete("/api/cart/{product_id}")
def delete_cart_item(product_id: int, authorization: Optional[str] = Header(None)):
    user = get_current_user(authorization)
    db = get_db()
    db.execute("DELETE FROM cart_items WHERE user_id=? AND product_id=?", (user["id"], product_id))
    db.commit()
    db.close()
    return {"success": True}


@app.post("/api/orders")
def checkout(authorization: Optional[str] = Header(None)):
    user = get_current_user(authorization)
    db = get_db()
    items = db.execute(
        "SELECT c.product_id,c.quantity,p.price FROM cart_items c "
        "JOIN products p ON p.id=c.product_id WHERE c.user_id=?",
        (user["id"],),
    ).fetchall()
    if not items:
        db.close()
        raise HTTPException(status_code=400, detail="Cart is empty")
    total = sum(row["price"] * row["quantity"] for row in items)
    cursor = db.execute("INSERT INTO orders(user_id,total) VALUES(?,?)", (user["id"], total))
    order_id = cursor.lastrowid
    db.executemany(
        "INSERT INTO order_items(order_id,product_id,quantity,price) VALUES(?,?,?,?)",
        [(order_id, row["product_id"], row["quantity"], row["price"]) for row in items],
    )
    db.execute("DELETE FROM cart_items WHERE user_id=?", (user["id"],))
    db.commit()
    db.close()
    return {"order_id": order_id, "total": total, "status": "pending"}


def require_admin(authorization: Optional[str]):
    user = get_current_user(authorization)
    if not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Admin access required")
    return user


@app.post("/api/admin/products")
def create_product(payload: ProductInput, authorization: Optional[str] = Header(None)):
    require_admin(authorization)
    db = get_db()
    cursor = db.execute(
        "INSERT INTO products(name,price,category,image) VALUES(?,?,?,?)",
        (payload.name, payload.price, payload.category, payload.image),
    )
    product_id = cursor.lastrowid
    db.commit()
    db.close()
    return {"id": product_id}


@app.get("/api/admin/orders")
def admin_orders(authorization: Optional[str] = Header(None)):
    require_admin(authorization)
    db = get_db()
    rows = db.execute(
        "SELECT o.id,o.total,o.status,o.created_at,u.name,u.email "
        "FROM orders o JOIN users u ON u.id=o.user_id ORDER BY o.id DESC"
    ).fetchall()
    db.close()
    return [dict(row) for row in rows]


@app.get("/api/admin/stats")
def admin_stats(authorization: Optional[str] = Header(None)):
    require_admin(authorization)
    db = get_db()
    stats = {
        "users": db.execute("SELECT COUNT(*) FROM users").fetchone()[0],
        "products": db.execute("SELECT COUNT(*) FROM products WHERE active=1").fetchone()[0],
        "orders": db.execute("SELECT COUNT(*) FROM orders").fetchone()[0],
        "revenue": db.execute("SELECT COALESCE(SUM(total),0) FROM orders").fetchone()[0],
    }
    db.close()
    return stats


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(BASE_DIR / "index.html")


@app.get("/admin", include_in_schema=False)
def admin_page():
    return FileResponse(BASE_DIR / "admin.html")




