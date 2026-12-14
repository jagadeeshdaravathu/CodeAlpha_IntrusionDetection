from flask import Flask, render_template, jsonify
from datetime import datetime
from threading import Thread
from detector import start_detection, alerts, packet_count
import detector

app = Flask(__name__)

monitoring = False
NETWORK_INTERFACE = r"\Device\NPF_{E0BED044-79B6-499B-8FCB-44B34667238B}"


def run_monitoring():
    global monitoring
    monitoring = True

    try:
        start_detection(interface=NETWORK_INTERFACE)
    finally:
        monitoring = False


@app.route("/")
def dashboard():
    return render_template("index.html")


@app.route("/api/alerts")
def get_alerts():
    return jsonify(alerts[-50:])


@app.route("/api/status")
def get_status():
    return jsonify({
        "monitoring": monitoring,
        "total_alerts": len(alerts),
        "packets": detector.packet_count,
        "time": datetime.now().strftime("%H:%M:%S")
    })


@app.route("/api/start", methods=["POST"])
def start_monitoring():
    global monitoring

    if not monitoring:
        Thread(target=run_monitoring, daemon=True).start()

    return jsonify({"message": "Monitoring started"})


if __name__ == "__main__":
    app.run(debug=False, host="127.0.0.1", port=5000)
