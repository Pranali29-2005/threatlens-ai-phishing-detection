import json
import os
from datetime import datetime
from pathlib import Path

from flask import Flask, abort, jsonify, redirect, render_template, request, send_file, url_for

from config import SECRET_KEY
from database import get_all_scans, get_recent_scans, get_scan, init_db, save_scan, update_report_paths
from utils.feature_extractor import explain_feature_reasons, extract_features, normalize_url
from utils.ml_engine import PhishingModel
from utils.osint import collect_osint
from utils.report_generator import generate_json_report, generate_pdf_report
from utils.risk_engine import final_classification, heuristic_risk


app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY
model = PhishingModel()


@app.before_request
def ensure_database():
    init_db()


@app.route("/")
def landing():
    return render_template("landing.html")


@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html", scans=get_recent_scans(), metrics=model.metrics)


@app.route("/scan", methods=["POST"])
def scan():
    url = normalize_url(request.form.get("url", ""))
    if not url:
        return redirect(url_for("dashboard"))

    osint_data = collect_osint(url)
    ml_label, ml_confidence = model.predict(url)
    heuristic_score = heuristic_risk(url, osint_data)
    result, risk_score, confidence = final_classification(ml_label, ml_confidence, heuristic_score)
    reasons = explain_feature_reasons(url, osint_data)
    features = extract_features(url)
    timestamp = datetime.utcnow().isoformat(timespec="seconds") + "Z"

    report_payload = {
        "url": url,
        "result": result,
        "risk_score": risk_score,
        "confidence": confidence,
        "reasons": reasons,
        "osint": osint_data,
        "features": features,
        "ml_prediction": ml_label,
        "ml_confidence": round(ml_confidence * 100, 2),
        "timestamp": timestamp,
    }

    scan_id = save_scan(
        url=url,
        result=result,
        risk_score=risk_score,
        confidence=confidence,
        reasons=json.dumps(reasons),
        osint_json=json.dumps(osint_data),
    )
    pdf_path = generate_pdf_report(scan_id, report_payload)
    json_path = generate_json_report(scan_id, report_payload)
    update_report_paths(scan_id, pdf_path, json_path)

    return redirect(url_for("scan_result", scan_id=scan_id))


@app.route("/result/<int:scan_id>")
def scan_result(scan_id):
    scan_row = get_scan(scan_id)
    if not scan_row:
        abort(404)
    scan_row["reasons"] = json.loads(scan_row["reasons"])
    scan_row["osint"] = json.loads(scan_row["osint_json"])
    scan_row["features"] = extract_features(scan_row["url"])
    return render_template("result.html", scan=scan_row, metrics=model.metrics)


@app.route("/reports")
def reports():
    return render_template("reports.html", scans=get_all_scans())


@app.route("/download/<int:scan_id>/<file_type>")
def download_report(scan_id, file_type):
    scan_row = get_scan(scan_id)
    if not scan_row:
        abort(404)
    path = scan_row["report_pdf"] if file_type == "pdf" else scan_row["report_json"]
    if not path or not Path(path).exists():
        abort(404)
    return send_file(path, as_attachment=True)


@app.route("/about")
def about():
    return render_template("about.html")


@app.route("/api/scan", methods=["POST"])
def api_scan():
    payload = request.get_json(silent=True) or {}
    url = normalize_url(payload.get("url", ""))
    if not url:
        return jsonify({"error": "URL is required"}), 400

    osint_data = collect_osint(url)
    ml_label, ml_confidence = model.predict(url)
    heuristic_score = heuristic_risk(url, osint_data)
    result, risk_score, confidence = final_classification(ml_label, ml_confidence, heuristic_score)
    reasons = explain_feature_reasons(url, osint_data)
    return jsonify(
        {
            "url": url,
            "result": result,
            "risk_score": risk_score,
            "confidence": confidence,
            "reasons": reasons,
            "osint": osint_data,
            "features": extract_features(url),
        }
    )


if __name__ == "__main__":
    init_db()
    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", "5000")),
        debug=os.getenv("FLASK_DEBUG") == "1",
    )
