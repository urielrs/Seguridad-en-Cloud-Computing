from flask import Blueprint, render_template, request, jsonify
import random
import string

contrasenas_bp = Blueprint('contrasenas', __name__)

def generate_password(length):
    letras = string.ascii_letters
    numeros = string.digits
    especiales = "!@#$%^&*()-_=+[]{}|;:,." 
    chars = letras + numeros + especiales
    
    while True:
        password = ''.join(random.choice(chars) for _ in range(length))
        if (any(c.islower() for c in password) and
            any(c.isupper() for c in password) and
            any(c.isdigit() for c in password) and
            any(c in especiales for c in password)):
            return password

@contrasenas_bp.route("/")
def index():
    return render_template("contrasenas.html")

@contrasenas_bp.route("/generate", methods=["POST"])
def generate():
    data = request.json
    try:
        length = int(data.get("length", 16))
        amount = int(data.get("amount", 4))
    except (ValueError, TypeError):
        return jsonify({"error": "Ingresa números válidos"}), 400

    # Esta es la validación que pedías
    if length < 8:
        return jsonify({"error": "Mínimo 8 caracteres no se puede"})
    
    passwords = [generate_password(length) for _ in range(amount)]
    return jsonify({"passwords": passwords})