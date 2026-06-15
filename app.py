from flask import Flask, render_template, request, redirect, url_for, session, flash
from tools.escaneo import escaneo_bp
from tools.contrasenas import contrasenas_bp
from tools.sniffer import sniffer_bp
from tools.keylogger import keylogger_bp
import os

app = Flask(__name__)
app.secret_key = 'cyber_sentinel_ultra_secret_2026'

# Registro de Blueprints según tu estructura
app.register_blueprint(escaneo_bp, url_prefix='/escaneo')
app.register_blueprint(contrasenas_bp, url_prefix='/contrasenas')
app.register_blueprint(sniffer_bp, url_prefix='/sniffer')
app.register_blueprint(keylogger_bp, url_prefix='/keylogger')

# Base de datos de usuarios en memoria (se reinicia con el server)
USUARIOS = {"admin": "1234"}

@app.route("/")
def index():
    if 'user' in session:
        return render_template("index.html", usuario=session['user'])
    return render_template("login.html")

@app.route("/login", methods=["POST"])
def login():
    user = request.form.get("username")
    pas = request.form.get("password")
    
    if user in USUARIOS and USUARIOS[user] == pas:
        session['user'] = user
        return redirect(url_for('index'))
    else:
        flash("Credenciales incorrectas")
        return redirect(url_for('index'))

@app.route("/registro")
def registro():
    return render_template("registro.html")

@app.route("/registro_process", methods=["POST"])
def registro_process():
    nuevo_usuario = request.form.get("username")
    nueva_pass = request.form.get("password")
    confirm_pass = request.form.get("confirm_password")

    if nueva_pass != confirm_pass:
        flash("Las contraseñas no coinciden")
        return redirect(url_for('registro'))
    
    if nuevo_usuario in USUARIOS:
        flash("El usuario ya existe")
        return redirect(url_for('registro'))

    USUARIOS[nuevo_usuario] = nueva_pass
    flash("Registro exitoso, ahora inicia sesión")
    return redirect(url_for('index'))

@app.route("/logout")
def logout():
    session.pop('user', None)
    return redirect(url_for('index'))

if __name__ == "__main__":
    # Ejecución con host abierto para pruebas en red local
    app.run(debug=True, host='0.0.0.0', port=5000)