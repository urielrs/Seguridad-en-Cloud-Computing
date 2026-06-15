from flask import Blueprint, render_template, request, jsonify
import socket
from concurrent.futures import ThreadPoolExecutor
import threading

escaneo_bp = Blueprint('escaneo', __name__)

scan_data = {
    "progress": 0,
    "total": 0,
    "current": 0,
    "results": [],
    "running": False
}

def check_port(host, port):
    """Función que será ejecutada por cada hilo"""
    global scan_data
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5) # Balance entre velocidad y precisión
    try:
        result = s.connect_ex((host, port))
        if result == 0:
            scan_data["results"].append({"port": port, "status": "abierto"})
    except:
        pass
    finally:
        s.close()
    
    # Actualizar progreso
    scan_data["current"] += 1
    scan_data["progress"] = int((scan_data["current"] / scan_data["total"]) * 100)

def scan_manager(host, start, end):
    """Administra el grupo de hilos"""
    global scan_data
    scan_data["running"] = True
    scan_data["results"] = []
    scan_data["current"] = 0
    scan_data["total"] = end - start + 1

    # max_workers=100 permite escanear 100 puertos al mismo tiempo
    with ThreadPoolExecutor(max_workers=100) as executor:
        for port in range(start, end + 1):
            if not scan_data["running"]:
                break
            executor.submit(check_port, host, port)

    scan_data["running"] = False

@escaneo_bp.route("/")
def index():
    return render_template("escaneo.html")

@escaneo_bp.route("/start", methods=["POST"])
def start_scan():
    global scan_data
    if scan_data["running"]:
        return jsonify({"message": "Escaneo en curso"}), 400

    data = request.json
    host = data.get("host", "127.0.0.1")
    mode = data.get("mode")

    if mode == "single":
        start, end = int(data["port"]), int(data["port"])
    elif mode == "range":
        start, end = int(data["start"]), int(data["end"])
    else:
        start, end = 1, 65535

    # Lanzamos el administrador en un hilo separado para no bloquear Flask
    threading.Thread(target=scan_manager, args=(host, start, end), daemon=True).start()
    return jsonify({"message": "Escaneo ultra-rápido iniciado"})

@escaneo_bp.route("/progress")
def progress():
    # Ordenar los resultados antes de enviarlos para que se vean bien en la web
    scan_data["results"] = sorted(scan_data["results"], key=lambda x: x["port"])
    return jsonify(scan_data)

@escaneo_bp.route("/stop", methods=["POST"])
def stop():
    global scan_data
    scan_data["running"] = False
    return jsonify({"status": "detenido"})