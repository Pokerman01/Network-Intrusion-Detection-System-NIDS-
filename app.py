"""
NIDS demo: upload a CSV of network connection records and the trained MLP model
labels each row as Normal or Attack.

Run:
    .\venv\Scripts\Activate.ps1
    python app.py
Then open http://127.0.0.1:5001
"""
import os
import threading

import joblib
import pandas as pd
from flask import Flask, Response, jsonify, redirect, render_template, request, send_file, url_for
from tensorflow import keras

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "data")
THRESHOLD = 0.5  # default probability cutoff between Normal and Attack
MAX_UPLOAD_MB = 20

# Human-readable labels and groups for Model Lab (matches experiment_results.csv)
EXP_LABELS = {
    "E4_batchnorm": "Batch Normalization (Final)",
    "E2_dropout0.3": "Dropout 0.3",
    "F1_final_tuned": "All techniques combined",
    "C1_batch32": "Batch size 32 (15 ep)",
    "E5_early_stop": "Early Stopping",
    "C2_batch128": "Batch size 128 (15 ep)",
    "E3_l2_1e-4": "L2 regularization (1e-4)",
    "B1_adam_lr0.01": "Adam lr 0.01",
    "E1_baseline_adam": "Baseline (Adam 0.001)",
    "A1_adam_lr0.001": "Adam lr 0.001 (A1)",
    "B2_adam_lr0.001": "Adam lr 0.001 (B2)",
    "D1_constant_lr": "Constant LR (30 ep)",
    "C3_batch512": "Batch size 512 (15 ep)",
    "D2_with_scheduler": "ReduceLROnPlateau (30 ep)",
    "B3_adam_lr0.0001": "Adam lr 0.0001",
    "A3_sgd_momentum_lr0.01": "SGD + Momentum 0.9",
    "A2_sgd_lr0.01": "SGD lr 0.01",
}
OPT_DISPLAY = {"adam": "Adam", "sgd": "SGD", "sgd_momentum": "SGD+M"}
CAT_COLS = ("protocol_type", "service", "flag")


class ApiError(Exception):
    """Structured error so the UI can show translated EN / TH messages."""

    def __init__(self, message, code, meta=None, status=400):
        super().__init__(message)
        self.message = message
        self.code = code
        self.meta = meta or {}
        self.status = status


def error_response(message, code, meta=None, status=400):
    payload = {"ok": False, "error": message, "error_code": code}
    if meta:
        payload["error_meta"] = meta
    return jsonify(payload), status


def find_data_file(filename):
    """Look in data/ first, then next to app.py as a fallback."""
    in_data = os.path.join(DATA, filename)
    if os.path.exists(in_data):
        return in_data
    return os.path.join(BASE, filename)


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024
app.config["TEMPLATES_AUTO_RELOAD"] = True

# Load the trained BatchNorm MLP, fitted preprocessor, and 41 NSL-KDD column names
model = keras.models.load_model(find_data_file("nids_model.keras"))
preprocessor = joblib.load(find_data_file("preprocessor.joblib"))
feature_cols = joblib.load(find_data_file("feature_cols.joblib"))
num_feature_cols = [c for c in feature_cols if c not in CAT_COLS]
predict_lock = threading.Lock()


def read_csv_safe(source):
    """Read a CSV file and map empty files to our structured empty_csv error."""
    try:
        return pd.read_csv(source)
    except pd.errors.EmptyDataError as exc:
        raise ApiError(
            "The CSV file has headers, but 0 connection rows.",
            "empty_csv",
        ) from exc


def load_experiments():
    """Load the 17 measured Colab runs from data/experiment_results.csv."""
    path = find_data_file("experiment_results.csv")
    if not os.path.exists(path):
        return []
    df = pd.read_csv(path)
    items = []
    for _, row in df.iterrows():
        exp_id = str(row["experiment"]).strip()
        if exp_id.startswith("A") or exp_id == "E1_baseline_adam":
            group = "opt"
        elif exp_id.startswith(("E", "F")):
            group = "reg"
        else:
            group = "bs"
        opt_raw = str(row["optimizer"]).strip()
        items.append({
            "id": exp_id,
            "label": EXP_LABELS.get(exp_id, exp_id),
            "group": group,
            "opt": OPT_DISPLAY.get(opt_raw, opt_raw),
            "lr": float(row["lr"]),
            "bs": int(row["batch_size"]),
            "ep": int(row["epochs_run"]),
            "valAcc": round(float(row["val_acc"]) * 100, 2),
            "testAcc": round(float(row["test_acc"]) * 100, 2),
            "prec": round(float(row["test_precision"]), 4),
            "rec": round(float(row["test_recall"]), 4),
            "f1": round(float(row["test_f1"]), 4),
            "sec": round(float(row["time_sec"]), 1),
            "final": exp_id == "E4_batchnorm",
        })
    items.sort(key=lambda x: (-x["testAcc"], x["id"]))
    return items


def analyze(df):
    """Validate an NSL-KDD DataFrame, run the MLP model, and return JSON-ready rows."""
    df.columns = [str(c).strip() for c in df.columns]

    missing = [c for c in feature_cols if c not in df.columns]
    if missing:
        raise ApiError(
            f"Missing {len(missing)} required column(s), for example: "
            f"{', '.join(missing[:5])}. The CSV needs a header row with all "
            f"{len(feature_cols)} NSL-KDD feature names (see sample_traffic.csv).",
            "missing_columns",
            meta={
                "count": len(missing),
                "sample": missing[:5],
                "total": len(feature_cols),
            },
        )

    if df.empty:
        raise ApiError(
            "The CSV file has headers, but 0 connection rows.",
            "empty_csv",
        )

    X_raw = df[feature_cols].copy()
    if X_raw.isnull().any().any():
        raise ApiError(
            "The file has empty cells in the feature columns. "
            "Please fill or remove those rows and try again.",
            "null_cells",
        )

    # Trim whitespace on categorical values and verify numeric columns are valid numbers
    for col in CAT_COLS:
        X_raw[col] = X_raw[col].astype(str).str.strip()
    for col in num_feature_cols:
        X_raw[col] = pd.to_numeric(X_raw[col], errors="coerce")
    if X_raw[num_feature_cols].isnull().any().any():
        raise ApiError(
            "The file has non-numeric or empty values in numeric feature columns. "
            "Please check the CSV and try again.",
            "null_cells",
        )

    # Scale numeric columns + one-hot encode categorical columns, then predict
    X = preprocessor.transform(X_raw).astype("float32")
    with predict_lock:
        prob = model.predict(X, verbose=0).ravel()

    has_actual = "label" in df.columns
    actual_vals = df["label"].astype(str).str.strip().tolist() if has_actual else None

    # Pack the columns displayed across the dashboard charts, table, and inspector
    protos = X_raw["protocol_type"].tolist()
    services = X_raw["service"].tolist()
    flags = X_raw["flag"].tolist()
    src_bytes = X_raw["src_bytes"].round().astype(int).tolist()
    dst_bytes = X_raw["dst_bytes"].round().astype(int).tolist()
    durations = X_raw["duration"].astype(float).tolist()
    logged_in = X_raw["logged_in"].round().astype(int).tolist()
    counts = X_raw["count"].round().astype(int).tolist()
    srv_counts = X_raw["srv_count"].round().astype(int).tolist()
    serrors = X_raw["serror_rate"].astype(float).tolist()
    rerrors = X_raw["rerror_rate"].astype(float).tolist()
    dst_hosts = X_raw["dst_host_count"].round().astype(int).tolist()
    hots = X_raw["hot"].round().astype(int).tolist()
    comps = X_raw["num_compromised"].round().astype(int).tolist()
    root_shells = X_raw["root_shell"].round().astype(int).tolist()

    rows = []
    for i, p in enumerate(prob):
        dur_val = durations[i]
        dur_clean = int(dur_val) if dur_val.is_integer() else round(dur_val, 2)
        item = [
            i + 1,
            round(float(p), 5),
            protos[i],
            services[i],
            flags[i],
            src_bytes[i],
            dst_bytes[i],
            dur_clean,
            logged_in[i],
            counts[i],
            srv_counts[i],
            round(serrors[i], 4),
            round(rerrors[i], 4),
            dst_hosts[i],
            hots[i],
            comps[i],
            root_shells[i],
        ]
        if has_actual:
            item.append(actual_vals[i])
        rows.append(item)

    total = len(rows)
    n_attack = int((prob > THRESHOLD).sum())
    return {
        "total": total,
        "n_attack": n_attack,
        "n_normal": total - n_attack,
        "pct_attack": round(100 * n_attack / total, 1) if total else 0,
        "has_actual": has_actual,
        "rows": rows,
    }


@app.errorhandler(413)
def file_too_large(_err):
    return error_response(
        f"File exceeds the {MAX_UPLOAD_MB} MB upload limit.",
        "file_too_large",
        meta={"max_mb": MAX_UPLOAD_MB},
        status=413,
    )


@app.route("/")
def index():
    """Serve the main NIDS dashboard UI."""
    return render_template("index.html")


@app.route("/sample")
def sample_redirect():
    """Keep /sample working by redirecting to the main dashboard."""
    return redirect(url_for("index"))


@app.route("/api/experiments")
def api_experiments():
    """Return the 17 measured Colab tuning runs from data/experiment_results.csv."""
    try:
        return jsonify({"ok": True, "experiments": load_experiments()})
    except Exception as exc:
        return error_response(
            f"Could not read experiment_results.csv: {exc}",
            "generic",
            status=500,
        )


@app.route("/api/sample")
def api_sample():
    """Score data/sample_traffic.csv with the trained MLP model."""
    path = find_data_file("sample_traffic.csv")
    if not os.path.exists(path):
        return error_response(
            "sample_traffic.csv was not found.",
            "sample_not_found",
            status=404,
        )
    try:
        result = analyze(read_csv_safe(path))
        return jsonify({"ok": True, "filename": "sample_traffic.csv", **result})
    except ApiError as err:
        return error_response(err.message, err.code, err.meta, err.status)
    except Exception as exc:
        return error_response(
            f"Could not score sample_traffic.csv: {exc}",
            "sample_score_error",
            meta={"detail": str(exc)},
            status=400,
        )


@app.route("/api/sample/download")
def api_sample_download():
    """Download the built-in 50-row sample_traffic.csv file."""
    path = find_data_file("sample_traffic.csv")
    if not os.path.exists(path):
        return error_response(
            "sample_traffic.csv was not found.",
            "sample_not_found",
            status=404,
        )
    return send_file(
        path,
        mimetype="text/csv; charset=utf-8",
        as_attachment=True,
        download_name="sample_traffic.csv",
    )


@app.route("/api/template/download")
def api_template_download():
    """Download a starter CSV with all 41 NSL-KDD headers and 1 normal example row."""
    cols = list(feature_cols)
    path = find_data_file("sample_traffic.csv")
    csv_text = ",".join(cols) + "\n"
    if os.path.exists(path):
        try:
            df = pd.read_csv(path)
            df.columns = [str(c).strip() for c in df.columns]
            if all(c in df.columns for c in cols) and not df.empty:
                http_sf = df[(df["service"] == "http") & (df["flag"] == "SF")]
                pick = http_sf.iloc[[0]] if not http_sf.empty else df.iloc[[0]]
                csv_text = pick[cols].to_csv(index=False, lineterminator="\n")
        except Exception:
            pass
    return Response(
        csv_text,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="nids_template.csv"'},
    )


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    """Score an uploaded CSV file with the trained MLP model."""
    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        return error_response(
            "Please choose a CSV file first.",
            "no_file",
            status=400,
        )
    try:
        df = read_csv_safe(uploaded)
        result = analyze(df)
        return jsonify({"ok": True, "filename": uploaded.filename, **result})
    except ApiError as err:
        return error_response(err.message, err.code, err.meta, err.status)
    except Exception as exc:
        return error_response(
            f"Could not analyze {uploaded.filename}: {exc}",
            "analyze_error",
            meta={"filename": uploaded.filename, "detail": str(exc)},
            status=400,
        )


if __name__ == "__main__":
    # Port 5001 because port 5000 already in used na kup
    app.run(debug=False, port=5001)
