from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, EmailStr
from typing import Optional, List
from datetime import datetime, timedelta
from jose import JWTError, jwt
from passlib.context import CryptContext
import uvicorn
import json
import os

# ─── Config ───────────────────────────────────────────────────────────────────
SECRET_KEY = "your-secret-key-change-in-production"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24

app = FastAPI(title="WoodCraft Furniture API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

# ─── In-Memory "Database" (replace with real DB in production) ─────────────
DB_FILE = "db.json"

def load_db():
    if os.path.exists(DB_FILE):
        with open(DB_FILE) as f:
            return json.load(f)
    return {
        "users": [
            {
                "id": 1,
                "name": "Admin User",
                "email": "admin@woodcraft.com",
                "hashed_password": pwd_context.hash("admin123"),
                "is_admin": True
            }
        ],
        "products": [
            {"id": 1, "name": "Royal Oak Bed", "category": "Beds", "price": 45000, "stock": 10, "description": "Solid sheesham wood king-size bed with intricate carvings.", "image": "https://images.unsplash.com/photo-1505693416388-ac5ce068fe85?w=600", "rating": 4.8},
            {"id": 2, "name": "Teak Wardrobe 3-Door", "category": "Cupboards", "price": 32000, "stock": 5, "description": "Premium teak wood wardrobe with full-length mirror.", "image": "https://images.unsplash.com/photo-1558618666-fcd25c85cd64?w=600", "rating": 4.6},
            {"id": 3, "name": "Mango Wood Dining Set", "category": "Dining", "price": 28000, "stock": 8, "description": "6-seater dining table with chairs in mango wood finish.", "image": "https://images.unsplash.com/photo-1555041469-a586c61ea9bc?w=600", "rating": 4.7},
            {"id": 4, "name": "Walnut Study Table", "category": "Tables", "price": 12500, "stock": 15, "description": "Elegant walnut wood study table with drawer storage.", "image": "https://images.unsplash.com/photo-1518455027359-f3f8164ba6bd?w=600", "rating": 4.5},
            {"id": 5, "name": "Sheesham Bookshelf", "category": "Storage", "price": 8500, "stock": 20, "description": "5-shelf solid sheesham wood bookshelf with natural finish.", "image": "https://images.unsplash.com/photo-1507003211169-0a1dd7228f2d?w=600", "rating": 4.4},
            {"id": 6, "name": "Rosewood Sofa Set", "category": "Sofas", "price": 55000, "stock": 3, "description": "Premium rosewood 3+1+1 sofa set with cushion upholstery.", "image": "https://images.unsplash.com/photo-1555041469-a586c61ea9bc?w=600", "rating": 4.9},
        ],
        "carts": {},
        "orders": []
    }

def save_db(db):
    with open(DB_FILE, "w") as f:
        json.dump(db, f, indent=2)

# ─── Models ──────────────────────────────────────────────────────────────────
class UserCreate(BaseModel):
    name: str
    email: str
    password: str

class Token(BaseModel):
    access_token: str
    token_type: str
    user: dict

class ProductCreate(BaseModel):
    name: str
    category: str
    price: float
    stock: int
    description: str
    image: str
    rating: float = 4.0

class CartItem(BaseModel):
    product_id: int
    quantity: int

# ─── Auth Helpers ─────────────────────────────────────────────────────────────
def create_access_token(data: dict):
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    return jwt.encode({**data, "exp": expire}, SECRET_KEY, algorithm=ALGORITHM)

def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email = payload.get("sub")
        db = load_db()
        user = next((u for u in db["users"] if u["email"] == email), None)
        if not user:
            raise HTTPException(status_code=401, detail="Invalid token")
        return user
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# ─── Auth Routes ──────────────────────────────────────────────────────────────
@app.post("/register")
def register(user: UserCreate):
    db = load_db()
    if any(u["email"] == user.email for u in db["users"]):
        raise HTTPException(status_code=400, detail="Email already registered")
    new_user = {
        "id": len(db["users"]) + 1,
        "name": user.name,
        "email": user.email,
        "hashed_password": pwd_context.hash(user.password),
        "is_admin": False
    }
    db["users"].append(new_user)
    save_db(db)
    token = create_access_token({"sub": user.email})
    return {"access_token": token, "token_type": "bearer", "user": {"name": new_user["name"], "email": new_user["email"], "is_admin": False}}

@app.post("/token")
def login(form: OAuth2PasswordRequestForm = Depends()):
    db = load_db()
    user = next((u for u in db["users"] if u["email"] == form.username), None)
    if not user or not pwd_context.verify(form.password, user["hashed_password"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    token = create_access_token({"sub": user["email"]})
    return {"access_token": token, "token_type": "bearer", "user": {"name": user["name"], "email": user["email"], "is_admin": user.get("is_admin", False)}}

# ─── Product Routes ───────────────────────────────────────────────────────────
@app.get("/products")
def get_products(search: str = "", category: str = "", min_price: float = 0, max_price: float = 9999999):
    db = load_db()
    products = db["products"]
    if search:
        products = [p for p in products if search.lower() in p["name"].lower() or search.lower() in p["description"].lower()]
    if category:
        products = [p for p in products if p["category"] == category]
    products = [p for p in products if min_price <= p["price"] <= max_price]
    return products

@app.get("/products/{product_id}")
def get_product(product_id: int):
    db = load_db()
    product = next((p for p in db["products"] if p["id"] == product_id), None)
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    return product

@app.post("/products")
def add_product(product: ProductCreate, user=Depends(get_current_user)):
    if not user.get("is_admin"):
        raise HTTPException(status_code=403, detail="Admin only")
    db = load_db()
    new_product = {"id": len(db["products"]) + 1, **product.dict()}
    db["products"].append(new_product)
    save_db(db)
    return new_product

@app.put("/products/{product_id}")
def update_product(product_id: int, product: ProductCreate, user=Depends(get_current_user)):
    if not user.get("is_admin"):
        raise HTTPException(status_code=403, detail="Admin only")
    db = load_db()
    idx = next((i for i, p in enumerate(db["products"]) if p["id"] == product_id), None)
    if idx is None:
        raise HTTPException(status_code=404, detail="Product not found")
    db["products"][idx] = {"id": product_id, **product.dict()}
    save_db(db)
    return db["products"][idx]

@app.delete("/products/{product_id}")
def delete_product(product_id: int, user=Depends(get_current_user)):
    if not user.get("is_admin"):
        raise HTTPException(status_code=403, detail="Admin only")
    db = load_db()
    db["products"] = [p for p in db["products"] if p["id"] != product_id]
    save_db(db)
    return {"message": "Deleted"}

@app.get("/categories")
def get_categories():
    db = load_db()
    return list(set(p["category"] for p in db["products"]))

# ─── Cart Routes ──────────────────────────────────────────────────────────────
@app.get("/cart")
def get_cart(user=Depends(get_current_user)):
    db = load_db()
    cart = db["carts"].get(str(user["id"]), [])
    result = []
    for item in cart:
        product = next((p for p in db["products"] if p["id"] == item["product_id"]), None)
        if product:
            result.append({**product, "quantity": item["quantity"]})
    return result

@app.post("/cart")
def add_to_cart(item: CartItem, user=Depends(get_current_user)):
    db = load_db()
    uid = str(user["id"])
    cart = db["carts"].get(uid, [])
    existing = next((i for i in cart if i["product_id"] == item.product_id), None)
    if existing:
        existing["quantity"] += item.quantity
    else:
        cart.append({"product_id": item.product_id, "quantity": item.quantity})
    db["carts"][uid] = cart
    save_db(db)
    return {"message": "Added to cart"}

@app.delete("/cart/{product_id}")
def remove_from_cart(product_id: int, user=Depends(get_current_user)):
    db = load_db()
    uid = str(user["id"])
    db["carts"][uid] = [i for i in db["carts"].get(uid, []) if i["product_id"] != product_id]
    save_db(db)
    return {"message": "Removed"}

@app.post("/cart/checkout")
def checkout(user=Depends(get_current_user)):
    db = load_db()
    uid = str(user["id"])
    cart = db["carts"].get(uid, [])
    if not cart:
        raise HTTPException(status_code=400, detail="Cart is empty")
    order = {"id": len(db["orders"]) + 1, "user_id": user["id"], "items": cart, "status": "Confirmed", "created_at": datetime.utcnow().isoformat()}
    db["orders"].append(order)
    db["carts"][uid] = []
    save_db(db)
    return {"message": "Order placed!", "order_id": order["id"]}

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
