import os
import jwt
from datetime import datetime, timedelta, timezone
from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_cors import CORS
from dotenv import load_dotenv
import cloudinary
import cloudinary.uploader
from werkzeug.security import generate_password_hash, check_password_hash

load_dotenv()
app = Flask(__name__)
CORS(app)

app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'taqueria-secreta-2026')
cloudinary.config(
    cloud_name=os.getenv('CLOUDINARY_CLOUD_NAME'),
    api_key=os.getenv('CLOUDINARY_API_KEY'),
    api_secret=os.getenv('CLOUDINARY_API_SECRET')
)

app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

# --- MODELOS ORIGINALES ---
class Category(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    order = db.Column(db.Integer, default=1)
    def to_dict(self): return {'id': self.id, 'name': self.name, 'order': self.order}

class Product(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    description = db.Column(db.Text, nullable=True)
    price = db.Column(db.Float, nullable=False)
    image_url = db.Column(db.String(255), nullable=True)
    category_id = db.Column(db.Integer, db.ForeignKey('category.id'), nullable=True)
    def to_dict(self): return {'id': self.id, 'name': self.name, 'description': self.description, 'price': self.price, 'image': self.image_url, 'category_id': self.category_id}

class Config(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    navbar_title = db.Column(db.String(255), default='Taquería')
    logo = db.Column(db.String(255), nullable=True)
    cover = db.Column(db.String(255), default='https://images.unsplash.com/photo-1551504734-5ee1c4a1479b')
    cover_subtitle = db.Column(db.Text, default='Los mejores tacos de la ciudad, directo a tu mesa.')
    video_fb = db.Column(db.Text, nullable=True)
    link_fb = db.Column(db.String(255), nullable=True)
    link_rappi = db.Column(db.String(255), nullable=True)
    link_didi = db.Column(db.String(255), nullable=True)
    def to_dict(self): return {'navbarTitle': self.navbar_title, 'logo': self.logo, 'cover': self.cover, 'coverSubtitle': self.cover_subtitle, 'videoFb': self.video_fb, 'linkFb': self.link_fb, 'linkRappi': self.link_rappi, 'linkDidi': self.link_didi}

# --- NUEVO MODELO DE SEGURIDAD ---
class AdminUser(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    password_hash = db.Column(db.String(255), nullable=False)

with app.app_context():
    db.create_all()
    # Forzar columnas de config si no existen
    try:
        db.session.execute(db.text("ALTER TABLE config ADD COLUMN navbar_title VARCHAR(255) DEFAULT 'Taquería'"))
        db.session.commit()
    except: db.session.rollback()
    try:
        db.session.execute(db.text("ALTER TABLE config ADD COLUMN cover_subtitle TEXT DEFAULT 'Los mejores tacos de la ciudad, directo a tu mesa.'"))
        db.session.commit()
    except: db.session.rollback()

    if not Config.query.first():
        db.session.add(Config())
        db.session.commit()
    
    # Crear contraseña por defecto si no existe
    if not AdminUser.query.first():
        db.session.add(AdminUser(password_hash=generate_password_hash('admin2026')))
        db.session.commit()

# --- VERIFICADOR DE SEGURIDAD ---
def verify_token(req):
    auth_header = req.headers.get('Authorization')
    if not auth_header: return False
    try:
        token = auth_header.split(" ")[1]
        jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
        return True
    except: return False

# --- RUTAS DE AUTENTICACIÓN ---
@app.route('/login', methods=['POST'])
def login():
    admin = AdminUser.query.first()
    if admin and check_password_hash(admin.password_hash, request.json.get('password')):
        token = jwt.encode({'admin': True, 'exp': datetime.now(timezone.utc) + timedelta(hours=12)}, app.config['SECRET_KEY'], algorithm="HS256")
        return jsonify({'token': token})
    return jsonify({'message': 'Contraseña incorrecta'}), 401

@app.route('/change-password', methods=['POST'])
def change_password():
    if not verify_token(request): return jsonify({'error': 'No autorizado'}), 401
    admin = AdminUser.query.first()
    if not check_password_hash(admin.password_hash, request.json.get('currentPassword')):
        return jsonify({'error': 'Contraseña actual incorrecta'}), 401
    admin.password_hash = generate_password_hash(request.json.get('newPassword'))
    db.session.commit()
    return jsonify({'message': 'Contraseña actualizada con éxito'})

# --- RUTAS ORIGINALES PROTEGIDAS ---
@app.route('/public-data', methods=['GET'])
def get_public_data():
    return jsonify({'categorias': [c.to_dict() for c in Category.query.order_by(Category.order).all()], 'productos': [p.to_dict() for p in Product.query.all()], 'config': Config.query.first().to_dict()})

@app.route('/categorias', methods=['GET', 'POST'])
def manage_categories():
    if request.method == 'POST':
        if not verify_token(request): return jsonify({'error': 'No autorizado'}), 401
        nueva_cat = Category(name=request.json['name'], order=request.json.get('order', 1))
        db.session.add(nueva_cat)
        db.session.commit()
        return jsonify(nueva_cat.to_dict()), 201
    return jsonify([c.to_dict() for c in Category.query.order_by(Category.order).all()])

@app.route('/categorias/<int:id>', methods=['PUT', 'DELETE'])
def manage_category(id):
    if not verify_token(request): return jsonify({'error': 'No autorizado'}), 401
    cat = Category.query.get_or_404(id)
    if request.method == 'DELETE':
        db.session.delete(cat)
        db.session.commit()
        return jsonify({'message': 'Eliminada'})
    cat.name = request.json.get('name', cat.name)
    cat.order = request.json.get('order', cat.order)
    db.session.commit()
    return jsonify(cat.to_dict())

@app.route('/productos', methods=['GET', 'POST'])
def manage_products():
    if request.method == 'POST':
        if not verify_token(request): return jsonify({'error': 'No autorizado'}), 401
        category_id = request.form.get('category_id')
        img = cloudinary.uploader.upload(request.files['image'], folder="taqueria_productos").get('secure_url') if 'image' in request.files else ''
        nuevo_prod = Product(name=request.form.get('name'), price=float(request.form.get('price')), description=request.form.get('description', ''), image_url=img, category_id=category_id if category_id != 'null' else None)
        db.session.add(nuevo_prod)
        db.session.commit()
        return jsonify(nuevo_prod.to_dict()), 201
    return jsonify([p.to_dict() for p in Product.query.all()])

@app.route('/productos/<int:id>', methods=['PUT', 'DELETE'])
def manage_product(id):
    if not verify_token(request): return jsonify({'error': 'No autorizado'}), 401
    prod = Product.query.get_or_404(id)
    if request.method == 'DELETE':
        db.session.delete(prod)
        db.session.commit()
        return jsonify({'message': 'Eliminado'})
    prod.name = request.form.get('name', prod.name)
    prod.price = float(request.form.get('price', prod.price))
    prod.description = request.form.get('description', prod.description)
    category_id = request.form.get('category_id')
    if category_id and category_id != 'null': prod.category_id = category_id
    if 'image' in request.files: prod.image_url = cloudinary.uploader.upload(request.files['image'], folder="taqueria_productos").get('secure_url')
    db.session.commit()
    return jsonify(prod.to_dict())

@app.route('/configuracion', methods=['PUT'])
def manage_config():
    if not verify_token(request): return jsonify({'error': 'No autorizado'}), 401
    c = Config.query.first()
    c.navbar_title = request.form.get('navbarTitle', c.navbar_title)
    c.cover_subtitle = request.form.get('coverSubtitle', c.cover_subtitle)
    c.video_fb = request.form.get('videoFb', c.video_fb)
    c.link_fb = request.form.get('linkFb', c.link_fb)
    c.link_rappi = request.form.get('linkRappi', c.link_rappi)
    c.link_didi = request.form.get('linkDidi', c.link_didi)
    if 'logo' in request.files: c.logo = cloudinary.uploader.upload(request.files['logo'], folder="taqueria_config").get('secure_url')
    if 'cover' in request.files: c.cover = cloudinary.uploader.upload(request.files['cover'], folder="taqueria_config").get('secure_url')
    db.session.commit()
    return jsonify(c.to_dict())

if __name__ == '__main__':
    app.run(debug=True, port=5000)