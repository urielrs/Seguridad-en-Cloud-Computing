from flask import Blueprint, render_template

keylogger_bp = Blueprint('keylogger', __name__)

@keylogger_bp.route('/')
def index():
    return render_template('keylogger.html')
