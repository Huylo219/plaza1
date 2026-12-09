import os
import secrets
from datetime import datetime
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-only-change-me")
uri = os.environ.get("DATABASE_URL", "sqlite:///plazashop.db")
for prefix in ("postgres://", "postgresql://"):  # явно выбираем драйвер psycopg 3
    if uri.startswith(prefix):
        uri = "postgresql+psycopg://" + uri[len(prefix):]
app.config["SQLALCHEMY_DATABASE_URI"] = uri
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {"pool_pre_ping": True}
db = SQLAlchemy(app)

CATEGORIES = ["Одежда", "Электроника", "Дом", "Книги", "Хобби", "Другое"]
PER_PAGE = 12


# ---------- Модели ----------
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    name = db.Column(db.String(80), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    is_seller = db.Column(db.Boolean, default=False)


class Product(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    seller_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    title = db.Column(db.String(120), nullable=False)
    description = db.Column(db.Text, default="")
    price_cents = db.Column(db.Integer, nullable=False)
    stock = db.Column(db.Integer, default=1)
    category = db.Column(db.String(40), default="Другое")
    image = db.Column(db.String(200))
    created = db.Column(db.DateTime, default=datetime.utcnow)
    seller = db.relationship("User")


class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    buyer_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    total_cents = db.Column(db.Integer, nullable=False)
    created = db.Column(db.DateTime, default=datetime.utcnow)
    items = db.relationship("OrderItem", backref="order")


class OrderItem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey("order.id"), nullable=False)
    seller_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    title = db.Column(db.String(120), nullable=False)  # копия на момент покупки
    price_cents = db.Column(db.Integer, nullable=False)
    qty = db.Column(db.Integer, nullable=False)


# ---------- Вспомогательное ----------
@app.before_request
def load_user():
    g.user = db.session.get(User, session["uid"]) if "uid" in session else None
    if request.method == "POST":
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "x")):
            abort(400, "Сессия устарела. Обновите страницу и повторите.")


@app.context_processor
def inject():
    session.setdefault("csrf", secrets.token_hex(16))
    cart = session.get("cart", {})
    return {"user": g.user, "csrf": session["csrf"], "cart_count": sum(cart.values()),
            "categories": CATEGORIES}


@app.template_filter("money")
def money(cents):
    return f"{cents / 100:,.2f}".replace(",", " ").replace(".00", "") + " ₽"


def login_required(seller=False):
    def deco(f):
        @wraps(f)
        def wrapper(*a, **kw):
            if not g.user:
                return redirect(url_for("login", next=request.path))
            if seller and not g.user.is_seller:
                abort(403)
            return f(*a, **kw)
        return wrapper
    return deco


def parse_product_form():
    f = request.form
    try:
        price = round(float(f["price"].replace(",", ".")) * 100)
        stock = int(f["stock"])
    except (ValueError, KeyError):
        return None, "Цена и количество должны быть числами."
    title = f.get("title", "").strip()
    if not title or price <= 0 or stock < 0:
        return None, "Укажите название, цену больше нуля и количество от нуля."
    img = f.get("image", "").strip()
    cat = f.get("category") if f.get("category") in CATEGORIES else "Другое"
    return dict(title=title[:120], description=f.get("description", "").strip(),
                price_cents=price, stock=stock, category=cat,
                image=img if img.startswith("https://") else None), None


# ---------- Каталог ----------
@app.route("/")
def index():
    q, cat = request.args.get("q", "").strip(), request.args.get("cat", "")
    page = max(request.args.get("page", 1, type=int), 1)
    query = Product.query.filter(Product.stock > 0)
    if q:
        query = query.filter(Product.title.ilike(f"%{q}%"))
    if cat in CATEGORIES:
        query = query.filter_by(category=cat)
    pag = query.order_by(Product.created.desc()).paginate(page=page, per_page=PER_PAGE, error_out=False)
    return render_template("index.html", pag=pag, q=q, cat=cat)


@app.route("/product/<int:pid>")
def product(pid):
    return render_template("product.html", p=db.get_or_404(Product, pid))


# ---------- Аккаунты ----------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        name, pw = request.form.get("name", "").strip(), request.form.get("password", "")
        if "@" not in email or not name or len(pw) < 8:
            flash("Проверьте данные: нужен email, имя и пароль от 8 символов.", "error")
        elif User.query.filter_by(email=email).first():
            flash("Этот email уже зарегистрирован. Попробуйте войти.", "error")
        else:
            u = User(email=email, name=name, password_hash=generate_password_hash(pw),
                     is_seller=bool(request.form.get("is_seller")))
            db.session.add(u)
            db.session.commit()
            session.clear()
            session["uid"] = u.id
            return redirect(url_for("index"))
    return render_template("auth.html", mode="register")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = User.query.filter_by(email=request.form.get("email", "").strip().lower()).first()
        if u and check_password_hash(u.password_hash, request.form.get("password", "")):
            cart = session.get("cart")
            session.clear()
            session["uid"] = u.id
            if cart:
                session["cart"] = cart
            nxt = request.args.get("next", "")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("index"))
        flash("Неверный email или пароль.", "error")
    return render_template("auth.html", mode="login")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("index"))


# ---------- Корзина и заказы ----------
def cart_lines():
    cart, lines = session.get("cart", {}), []
    for pid, qty in cart.items():
        p = db.session.get(Product, int(pid))
        if p:
            lines.append((p, min(qty, p.stock)))
    return lines


@app.route("/cart")
def cart():
    lines = cart_lines()
    return render_template("cart.html", lines=lines, total=sum(p.price_cents * q for p, q in lines))


@app.post("/cart/add/<int:pid>")
def cart_add(pid):
    p = db.get_or_404(Product, pid)
    c = session.get("cart", {})
    if g.user and p.seller_id == g.user.id:
        flash("Нельзя купить собственный товар.", "error")
    elif c.get(str(pid), 0) + 1 > p.stock:
        flash("Больше нет в наличии.", "error")
    else:
        c[str(pid)] = c.get(str(pid), 0) + 1
        session["cart"] = c
        flash(f"«{p.title}» добавлен в корзину.", "ok")
    return redirect(request.referrer or url_for("cart"))


@app.post("/cart/remove/<int:pid>")
def cart_remove(pid):
    c = session.get("cart", {})
    c.pop(str(pid), None)
    session["cart"] = c
    return redirect(url_for("cart"))


@app.post("/checkout")
@login_required()
def checkout():
    lines = cart_lines()
    if not lines:
        return redirect(url_for("cart"))
    for p, qty in lines:  # блокируем строки, чтобы два покупателя не купили последний товар
        locked = db.session.query(Product).filter_by(id=p.id).with_for_update().one()
        if locked.stock < qty:
            db.session.rollback()
            flash(f"«{p.title}»: осталось только {locked.stock} шт. Измените корзину.", "error")
            return redirect(url_for("cart"))
    order = Order(buyer_id=g.user.id, total_cents=sum(p.price_cents * q for p, q in lines))
    db.session.add(order)
    db.session.flush()
    for p, qty in lines:
        p.stock -= qty
        db.session.add(OrderItem(order_id=order.id, seller_id=p.seller_id, title=p.title,
                                 price_cents=p.price_cents, qty=qty))
    db.session.commit()
    session.pop("cart", None)
    flash(f"Заказ №{order.id} оформлен. Спасибо!", "ok")
    return redirect(url_for("orders"))


@app.route("/orders")
@login_required()
def orders():
    items = Order.query.filter_by(buyer_id=g.user.id).order_by(Order.created.desc()).all()
    return render_template("orders.html", orders=items)


# ---------- Кабинет продавца ----------
@app.route("/sell")
@login_required(seller=True)
def sell():
    products = Product.query.filter_by(seller_id=g.user.id).order_by(Product.created.desc()).all()
    sales = OrderItem.query.filter_by(seller_id=g.user.id).order_by(OrderItem.id.desc()).limit(20).all()
    revenue = sum(i.price_cents * i.qty for i in OrderItem.query.filter_by(seller_id=g.user.id))
    return render_template("sell.html", products=products, sales=sales, revenue=revenue)


@app.route("/sell/new", methods=["GET", "POST"])
@app.route("/sell/<int:pid>/edit", methods=["GET", "POST"])
@login_required(seller=True)
def product_form(pid=None):
    p = db.get_or_404(Product, pid) if pid else None
    if p and p.seller_id != g.user.id:
        abort(403)
    if request.method == "POST":
        data, err = parse_product_form()
        if err:
            flash(err, "error")
        else:
            p = p or Product(seller_id=g.user.id)
            for k, v in data.items():
                setattr(p, k, v)
            db.session.add(p)
            db.session.commit()
            flash("Товар сохранён.", "ok")
            return redirect(url_for("sell"))
    return render_template("product_form.html", p=p)


@app.post("/sell/<int:pid>/delete")
@login_required(seller=True)
def product_delete(pid):
    p = db.get_or_404(Product, pid)
    if p.seller_id != g.user.id:
        abort(403)
    db.session.delete(p)
    db.session.commit()
    flash("Товар удалён.", "ok")
    return redirect(url_for("sell"))


# ---------- Инициализация ----------
def seed():
    if User.query.first():
        return
    anna = User(email="demo@plazashop.test", name="Мастерская Анны", is_seller=True,
                password_hash=generate_password_hash("demo1234"))
    tech = User(email="tech@plazashop.test", name="TechYard", is_seller=True,
                password_hash=generate_password_hash("demo1234"))
    db.session.add_all([anna, tech])
    db.session.flush()
    demo = [  # (продавец, название, описание, цена в копейках, остаток, категория, картинка)
        (anna, "Керамическая кружка", "Ручная работа, 300 мл.", 180000, 12, "Дом", "mug"),
        (anna, "Винтажный фотоаппарат", "Рабочий, 1978 год.", 750000, 1, "Электроника", "camera"),
        (anna, "Вязаный шарф", "Шерсть мериноса.", 320000, 5, "Одежда", "scarf"),
        (anna, "Набор акварели", "24 цвета, кисти в комплекте.", 245000, 8, "Хобби", "paint"),
        (tech, "Наушники Nova X", "Беспроводные, шумоподавление, 40 часов работы.", 899000, 14, "Электроника", "headphones"),
        (tech, "Смарт-часы Pulse 2", "AMOLED-экран, пульс, GPS, защита от воды.", 1249000, 9, "Электроника", "watch"),
        (tech, "Клавиатура K75", "Механическая, горячая замена свитчей, подсветка.", 720000, 6, "Электроника", "keyboard"),
        (tech, "Ноутбук AeroBook 14", "14 дюймов, 16 ГБ памяти, SSD 512 ГБ, 1,2 кг.", 6490000, 3, "Электроника", "laptop"),
        (tech, "Квадрокоптер Skyline Mini", "Камера 4K, стабилизация, до 30 минут полёта.", 1530000, 4, "Хобби", "drone"),
        (anna, "Виниловый проигрыватель Groove", "Ременной привод, Bluetooth, два скорости.", 1180000, 2, "Электроника", "vinyl"),
        (tech, "Настольная лампа Lumen", "Регулируемая температура света, сенсорное управление.", 340000, 20, "Дом", "lamp"),
        (anna, "Рюкзак Urban Shell", "Водоотталкивающая ткань, отсек для ноутбука 15\".", 470000, 11, "Одежда", "backpack"),
        (tech, "Книга «Основы Python»", "Практическое введение с проектами, 420 страниц.", 125000, 30, "Книги", "book"),
        (anna, "Умный горшок с растением", "Подсветка, датчик влажности, суккулент в комплекте.", 210000, 7, "Дом", "plant"),
        (tech, "Колонка Orbit", "Портативная, 360° звук, защита IP67.", 560000, 12, "Электроника", "speaker"),
        (tech, "Геймпад Vortex", "Беспроводной, вибрация, работает с ПК и телефоном.", 390000, 15, "Хобби", "gamepad"),
    ]
    for u, t, d, pr, st, c, img in demo:
        db.session.add(Product(seller_id=u.id, title=t, description=d, price_cents=pr, stock=st,
                               category=c, image=f"/static/img/{img}.svg"))
    db.session.commit()


with app.app_context():
    db.create_all()
    seed()

if __name__ == "__main__":
    app.run(debug=True)
