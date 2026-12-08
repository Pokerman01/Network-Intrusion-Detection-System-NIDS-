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
import numpy as np
import pandas as pd
from flask import Flask, Response, jsonify, redirect, render_template, request, send_file, url_for
from tensorflow import keras

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "data")
THRESHOLD = 0.5  # default probability cutoff between Normal and Attack
MAX_UPLOAD_MB = 20
INFER_BATCH_SIZE = 4096  # chunk size for batched forward passes on large CSVs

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
INT_DISPLAY_COLS = (
    "src_bytes", "dst_bytes", "logged_in", "count", "srv_count",
    "dst_host_count", "hot", "num_compromised", "root_shell",
)
# 2^53 - 1: exact in IEEE-754 float64, safe in JS Number, and well below int64 max
MAX_SAFE_INT = (1 << 53) - 1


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
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0

# Load the trained BatchNorm MLP, fitted preprocessor, and 41 NSL-KDD column names
model = keras.models.load_model(find_data_file("nids_model.keras"))
preprocessor = joblib.load(find_data_file("preprocessor.joblib"))
feature_cols = joblib.load(find_data_file("feature_cols.joblib"))
num_feature_cols = [c for c in feature_cols if c not in CAT_COLS]
SAFE_INT_CHECK_COLS = (*INT_DISPLAY_COLS, "duration")
safe_int_check_cols_list = list(SAFE_INT_CHECK_COLS)
predict_lock = threading.Lock()
_cache_lock = threading.Lock()
_experiments_cache = {"key": None, "items": None}
_template_cache = {"key": None, "csv": None}


def read_csv_safe(source):
    """Read a CSV file and map empty, undecodable, or malformed inputs to ApiError."""
    try:
        return pd.read_csv(source)
    except pd.errors.EmptyDataError as exc:
        raise ApiError(
            "The CSV file has headers, but 0 connection rows.",
            "empty_csv",
        ) from exc
    except UnicodeDecodeError as exc:
        raise ApiError(
            "The file could not be decoded as UTF-8 text. "
            "Please save it as a UTF-8 CSV and try again.",
            "invalid_encoding",
        ) from exc
    except pd.errors.ParserError as exc:
        raise ApiError(
            "The CSV file format is invalid and could not be parsed. "
            "Please check commas and quotes, then try again.",
            "malformed_csv",
        ) from exc


def _file_cache_key(path):
    """Return a (path, mtime_ns, size) cache key, or None if the file is unavailable."""
    try:
        st = os.stat(path)
        return (path, st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def load_experiments():
    """Load the 17 measured Colab runs from data/experiment_results.csv (mtime-cached)."""
    path = find_data_file("experiment_results.csv")
    key = _file_cache_key(path)
    if key is None:
        return []
    with _cache_lock:
        if _experiments_cache["key"] == key and _experiments_cache["items"] is not None:
            return [dict(item) for item in _experiments_cache["items"]]

    df = pd.read_csv(path)
    items = []
    for row in df.itertuples(index=False):
        exp_id = str(row.experiment).strip()
        if exp_id.startswith("A") or exp_id == "E1_baseline_adam":
            group = "opt"
        elif exp_id.startswith(("E", "F")):
            group = "reg"
        else:
            group = "bs"
        opt_raw = str(row.optimizer).strip()
        items.append({
            "id": exp_id,
            "label": EXP_LABELS.get(exp_id, exp_id),
            "group": group,
            "opt": OPT_DISPLAY.get(opt_raw, opt_raw),
            "lr": float(row.lr),
            "bs": int(row.batch_size),
            "ep": int(row.epochs_run),
            "valAcc": round(float(row.val_acc) * 100, 2),
            "testAcc": round(float(row.test_acc) * 100, 2),
            "prec": round(float(row.test_precision), 4),
            "rec": round(float(row.test_recall), 4),
            "f1": round(float(row.test_f1), 4),
            "sec": round(float(row.time_sec), 1),
            "final": exp_id == "E4_batchnorm",
        })
    items.sort(key=lambda x: (-x["testAcc"], x["id"]))
    with _cache_lock:
        _experiments_cache["key"] = key
        _experiments_cache["items"] = items
    return [dict(item) for item in items]


def _build_template_csv():
    """Build and cache the starter CSV with 41 NSL-KDD headers and 1 normal example row."""
    path = find_data_file("sample_traffic.csv")
    key = _file_cache_key(path) or ("missing", 0, 0)
    with _cache_lock:
        if _template_cache["key"] == key and _template_cache["csv"] is not None:
            return _template_cache["csv"]

    cols = list(feature_cols)
    csv_text = ",".join(cols) + "\n"
    if key[0] != "missing":
        try:
            df = pd.read_csv(path)
            df.columns = [str(c).strip() for c in df.columns]
            if all(c in df.columns for c in cols) and not df.empty:
                http_sf = df[(df["service"] == "http") & (df["flag"] == "SF")]
                pick = http_sf.iloc[[0]] if not http_sf.empty else df.iloc[[0]]
                csv_text = pick[cols].to_csv(index=False, lineterminator="\n")
        except Exception:
            app.logger.warning(
                "Could not build example row from sample_traffic.csv; returning header-only template",
                exc_info=True,
            )
    with _cache_lock:
        _template_cache["key"] = key
        _template_cache["csv"] = csv_text
    return csv_text


def _prepare_features(df):
    """Validate headers, trim categoricals, coerce numerics, and guard numeric bounds."""
    stripped_cols = [str(c).strip() for c in df.columns]
    seen = set()
    dupes = []
    for col in stripped_cols:
        if col in seen and col not in dupes:
            dupes.append(col)
        seen.add(col)
    if dupes:
        raise ApiError(
            f"Duplicate column name(s) found: {', '.join(dupes[:5])}. "
            "Each column header in the CSV must be unique.",
            "duplicate_columns",
            meta={"count": len(dupes), "sample": dupes[:5]},
        )
    df.columns = stripped_cols

    missing = [c for c in feature_cols if c not in seen]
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
    null_cells_msg = (
        "The file has empty cells in the feature columns. "
        "Please fill or remove those rows and try again."
    )
    if X_raw.isnull().any().any():
        raise ApiError(null_cells_msg, "null_cells")

    for col in CAT_COLS:
        X_raw[col] = X_raw[col].astype(str).str.strip()
        if X_raw[col].eq("").any():
            raise ApiError(null_cells_msg, "null_cells")

    bad_num_cols = []
    for col in num_feature_cols:
        series = X_raw[col]
        if pd.api.types.is_bool_dtype(series):
            bad_num_cols.append(col)
            continue
        if pd.api.types.is_numeric_dtype(series):
            continue
        if series.astype(str).str.strip().eq("").any():
            raise ApiError(null_cells_msg, "null_cells")
        coerced = pd.to_numeric(series, errors="coerce")
        X_raw[col] = coerced
        if coerced.isnull().any():
            bad_num_cols.append(col)

    if bad_num_cols:
        raise ApiError(
            f"Non-numeric value(s) found in numeric column(s): {', '.join(bad_num_cols[:5])}. "
            "Please check the CSV and try again.",
            "non_numeric",
            meta={"count": len(bad_num_cols), "sample": bad_num_cols[:5]},
        )

    num_block = X_raw[num_feature_cols].to_numpy(dtype=np.float64)
    finite_mask = np.isfinite(num_block)
    if not finite_mask.all():
        col_ok = finite_mask.all(axis=0)
        non_finite_cols = [c for c, ok in zip(num_feature_cols, col_ok) if not ok]
        raise ApiError(
            f"Out-of-range or infinite numeric value(s) in column(s): {', '.join(non_finite_cols[:5])}.",
            "out_of_range",
            meta={"count": len(non_finite_cols), "sample": non_finite_cols[:5]},
        )

    int_block = X_raw[safe_int_check_cols_list].to_numpy(dtype=np.float64)
    overflow_mask = np.abs(int_block) > MAX_SAFE_INT
    if overflow_mask.any():
        col_bad = overflow_mask.any(axis=0)
        overflow_cols = [c for c, bad in zip(SAFE_INT_CHECK_COLS, col_bad) if bad]
        raise ApiError(
            f"Numeric value(s) exceed the supported integer range in column(s): {', '.join(overflow_cols[:5])}.",
            "out_of_range",
            meta={"count": len(overflow_cols), "sample": overflow_cols[:5]},
        )

    return X_raw


def _pack_rows(X_raw, prob, actual_vals):
    """Pack model probabilities and displayed NSL-KDD fields into compact JSON rows."""
    int_cols = {c: X_raw[c].round().astype("int64").tolist() for c in INT_DISPLAY_COLS}
    packed = zip(
        range(1, len(prob) + 1),
        prob.tolist(),
        X_raw["protocol_type"].tolist(),
        X_raw["service"].tolist(),
        X_raw["flag"].tolist(),
        int_cols["src_bytes"],
        int_cols["dst_bytes"],
        X_raw["duration"].astype(float).tolist(),
        int_cols["logged_in"],
        int_cols["count"],
        int_cols["srv_count"],
        X_raw["serror_rate"].astype(float).tolist(),
        X_raw["rerror_rate"].astype(float).tolist(),
        int_cols["dst_host_count"],
        int_cols["hot"],
        int_cols["num_compromised"],
        int_cols["root_shell"],
    )
    rows = []
    for idx, (
        row_num, p, proto, service, flag, src_b, dst_b, dur,
        logged_in, cnt, srv_cnt, serr, rerr, dst_host, hot, comp, root_shell,
    ) in enumerate(packed):
        dur_clean = int(dur) if dur.is_integer() else round(dur, 2)
        item = [
            row_num,
            round(float(p), 5),
            proto,
            service,
            flag,
            src_b,
            dst_b,
            dur_clean,
            logged_in,
            cnt,
            srv_cnt,
            round(serr, 4),
            round(rerr, 4),
            dst_host,
            hot,
            comp,
            root_shell,
        ]
        if actual_vals is not None:
            item.append(actual_vals[idx])
        rows.append(item)
    return rows


def _predict_probabilities(X):
    """Run batched forward pass under predict_lock without model.predict() overhead."""
    n = X.shape[0]
    with predict_lock:
        if n <= INFER_BATCH_SIZE:
            return model(X, training=False).numpy().ravel()
        out = np.empty(n, dtype=np.float32)
        for start in range(0, n, INFER_BATCH_SIZE):
            end = min(start + INFER_BATCH_SIZE, n)
            out[start:end] = model(X[start:end], training=False).numpy().ravel()
        return out


def analyze(df):
    """Validate an NSL-KDD DataFrame, run the MLP model, and return JSON-ready rows."""
    X_raw = _prepare_features(df)

    # Scale numeric columns + one-hot encode categorical columns, then predict
    X_scaled = preprocessor.transform(X_raw)
    if not np.isfinite(X_scaled).all() or (np.abs(X_scaled) > np.finfo(np.float32).max).any():
        raise ApiError(
            "Numeric feature values overflowed during scaling. "
            "Please check extreme numbers in the CSV and try again.",
            "out_of_range",
        )
    X = np.ascontiguousarray(X_scaled, dtype=np.float32)

    prob = _predict_probabilities(X)

    if not np.isfinite(prob).all():
        raise ApiError(
            "Model produced non-finite probabilities for this input. "
            "Please check extreme values in the CSV and try again.",
            "out_of_range",
        )
    prob = np.clip(prob, 0.0, 1.0)

    has_actual = "label" in df.columns
    actual_vals = (
        ["" if pd.isna(v) else str(v).strip() for v in df["label"]]
        if has_actual
        else None
    )
    rows = _pack_rows(X_raw, prob, actual_vals)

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
    except Exception:
        app.logger.exception("Failed to read experiment_results.csv")
        return error_response(
            "Could not read experiment_results.csv.",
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
    except Exception:
        app.logger.exception("Unexpected error scoring sample_traffic.csv")
        return error_response(
            "Could not score sample_traffic.csv.",
            "sample_score_error",
            status=500,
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
        mimetype="text/csv",
        as_attachment=True,
        download_name="sample_traffic.csv",
    )


@app.route("/api/template/download")
def api_template_download():
    """Download a starter CSV with all 41 NSL-KDD headers and 1 normal example row."""
    return Response(
        _build_template_csv(),
        mimetype="text/csv",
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
    except Exception:
        app.logger.exception("Unexpected error analyzing uploaded CSV '%s'", uploaded.filename)
        return error_response(
            f"Could not analyze {uploaded.filename}.",
            "analyze_error",
            meta={"filename": uploaded.filename},
            status=500,
        )


if __name__ == "__main__":
    # Port 5001 because port 5000 already in used na kup
    app.run(debug=False, port=5001)
