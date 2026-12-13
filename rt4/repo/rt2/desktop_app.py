#!/usr/bin/env python3
"""Автономное настольное приложение (Windows .exe) для дашборда.

В отличие от ``web/app.py`` этот вариант не требует PyTorch: оценка
аномальности выполняется обученной моделью, экспортированной в формат ONNX
(``models/model.onnx`` + ``models/model_onnx.json``). Поэтому приложение
можно упаковать в компактный исполняемый файл PyInstaller.

Запуск из исходников:
    python desktop_app.py
    python desktop_app.py --data reports/detections.csv --port 5000 --no-browser
"""
from __future__ import annotations

import argparse
import io
import json
import logging
import os
import socket
import sys
import threading
import webbrowser
from pathlib import Path

import numpy as np
import pandas as pd
from flask import Flask, Response, jsonify, render_template, request

LOG_PATH: Path | None = None

# --- пути к ресурсам (работают и в исходниках, и внутри PyInstaller) --------


def resource_dir() -> Path:
    """Каталог с ресурсами: временная папка PyInstaller или корень проекта."""
    bundled = getattr(sys, "_MEIPASS", None)
    if bundled:
        return Path(bundled)
    return Path(__file__).resolve().parent


BASE_DIR = resource_dir()
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from src.data import ALL_FEATURES, FEATURES, TIME_FEATURES, add_time_features  # noqa: E402

app = Flask(__name__, template_folder=str(BASE_DIR / "web" / "templates"))
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024 * 1024
STATE: dict = {}
MODEL: dict = {}

METRIC_LABELS = {
    "cpu_percent": "CPU, %",
    "memory_mb": "Память, МБ",
    "latency_p95_ms": "Latency p95, мс",
    "request_rate_rps": "Запросы, rps",
    "error_rate_pct": "Ошибки, %",
    "queue_size": "Очередь, шт.",
    "disk_io_mbs": "Диск I/O, МБ/с",
    "gc_pause_ms": "GC-паузы, мс",
    "thread_pool_busy_pct": "Занятость пула, %",
    "network_kb_s": "Сеть, КБ/с",
}


# --- журналирование (важно для оконного .exe без консоли) ------------------


def setup_logging() -> None:
    """Пишет журнал в файл, чтобы окно приложения не зависело от консоли."""
    global LOG_PATH
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
    log_dir = Path(base) / "AnomalyDetector" if base else Path.home() / ".anomaly_detector"
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        LOG_PATH = log_dir / "app.log"
        handler = logging.FileHandler(LOG_PATH, encoding="utf-8")
    except OSError:
        LOG_PATH = None
        handler = logging.StreamHandler(stream=sys.stderr)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[handler],
        force=True,
    )
    # В оконной сборке PyInstaller sys.stdout/stderr могут быть None.
    if sys.stdout is None or sys.stderr is None:
        stream = open(LOG_PATH, "a", encoding="utf-8") if LOG_PATH else open(os.devnull, "w")
        if sys.stdout is None:
            sys.stdout = stream
        if sys.stderr is None:
            sys.stderr = stream
    logging.getLogger("werkzeug").setLevel(logging.WARNING)


def log(message: str) -> None:
    print(message, flush=True)
    logging.getLogger("app").info(message)


# --- загрузка ONNX-модели ---------------------------------------------------


def load_onnx_model(model_path: Path, meta_path: Path) -> dict:
    import onnxruntime as ort

    with open(meta_path, encoding="utf-8") as f:
        meta = json.load(f)
    session = ort.InferenceSession(str(model_path), providers=["CPUExecutionProvider"])
    meta["session"] = session
    meta["input_name"] = session.get_inputs()[0].name
    meta["mean"] = np.asarray(meta["mean"], dtype=np.float64)
    meta["scale"] = np.asarray(meta["scale"], dtype=np.float64)
    return meta


def onnx_reconstruct(
    df: pd.DataFrame, batch_size: int = 512
) -> tuple[np.ndarray, np.ndarray]:
    """MSE реконструкции окна и вклад каждого признака в ошибку.

    Возвращает ``(scores, feature_errors)``: оценка аномальности для точки,
    в которой заканчивается окно, и средний квадрат ошибки по признакам.
    """
    model = MODEL
    window = int(model["window"])
    arch = str(model.get("arch", "mlp"))
    n_features = len(ALL_FEATURES)
    values = df[ALL_FEATURES].to_numpy(dtype=np.float64)
    scores = np.full(len(df), np.nan)
    feature_errors = np.full((len(df), n_features), np.nan)
    n_windows = len(values) - window + 1
    if n_windows <= 0:
        return scores, feature_errors

    mean, scale = model["mean"], model["scale"]
    session, input_name = model["session"], model["input_name"]
    scaled = np.clip((values - mean) / scale, -8.0, 8.0).astype(np.float32)
    windows = np.lib.stride_tricks.sliding_window_view(
        scaled, (window, n_features)
    )[:, 0]
    if arch == "mlp":
        windows = windows.reshape(n_windows, window * n_features)

    out = np.empty(n_windows, dtype=np.float64)
    ferr = np.empty((n_windows, n_features), dtype=np.float64)
    for start in range(0, n_windows, batch_size):
        end = min(start + batch_size, n_windows)
        batch = np.ascontiguousarray(windows[start:end])
        recon = session.run(None, {input_name: batch})[0]
        if arch == "mlp":
            squared = (recon - batch).reshape(end - start, window, n_features) ** 2
        else:
            squared = (recon - batch) ** 2
        out[start:end] = squared.mean(axis=(1, 2))
        ferr[start:end] = squared.mean(axis=1)
    scores[window - 1 :] = out
    feature_errors[window - 1 :] = ferr
    return scores, feature_errors


def onnx_scores(df: pd.DataFrame, batch_size: int = 512) -> np.ndarray:
    """MSE реконструкции для окна, заканчивающегося в каждой точке ряда."""
    return onnx_reconstruct(df, batch_size)[0]


def top_features_labels(
    feature_errors: np.ndarray, names: list[str], top_k: int = 3
) -> list[str]:
    """Строка с признаками, сильнее всего исказившими окно (для объяснения)."""
    result: list[str] = []
    for row in feature_errors:
        finite = np.isfinite(row)
        if not finite.any():
            result.append("")
            continue
        values = np.where(finite, row, -np.inf)
        order = np.argsort(values)[::-1][:top_k]
        result.append(";".join(names[i] for i in order))
    return result


def select_threshold(
    scores: np.ndarray, labels: np.ndarray | None, quantile: float = 0.995
) -> tuple[float, str]:
    """Порог по F1 на размеченных точках либо по квантилю, если разметки нет."""
    mask = np.isfinite(scores)
    s = scores[mask]
    if len(s) == 0:
        return 0.0, "empty"
    if labels is None or labels.sum() == 0:
        return float(np.quantile(s, quantile)), "quantile"
    y = labels[mask]
    candidates = np.unique(np.quantile(s, np.linspace(0.50, 0.9999, 600)))
    best_f1, best_t = -1.0, float(candidates[-1])
    for threshold in candidates:
        pred = s >= threshold
        tp = int((pred & (y == 1)).sum())
        fp = int((pred & (y == 0)).sum())
        fn = int((~pred & (y == 1)).sum())
        denom = 2 * tp + fp + fn
        f1 = (2 * tp / denom) if denom > 0 else 0.0
        if f1 > best_f1 + 1e-12:
            best_f1, best_t = f1, float(threshold)
    return best_t, "auto"


# --- метрики без scikit-learn ----------------------------------------------


def _safe_div(a: float, b: float) -> float:
    return float(a) / float(b) if b else 0.0


def classification_metrics(
    y_true: np.ndarray, y_pred: np.ndarray, scores: np.ndarray
) -> dict:
    tp = int(((y_pred == 1) & (y_true == 1)).sum())
    fp = int(((y_pred == 1) & (y_true == 0)).sum())
    fn = int(((y_pred == 0) & (y_true == 1)).sum())
    tn = int(((y_pred == 0) & (y_true == 0)).sum())
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": _safe_div(2 * precision * recall, precision + recall),
        "accuracy": _safe_div(tp + tn, tp + fp + fn + tn),
    }


def event_spans(df: pd.DataFrame) -> list[dict]:
    events: list[dict] = []
    mask = df["is_anomaly"].to_numpy() == 1
    if not mask.any():
        return events
    if "anomaly_id" in df.columns and (df["anomaly_id"] > 0).any():
        for anomaly_id in pd.unique(df.loc[mask, "anomaly_id"]):
            part = df[(df["anomaly_id"] == anomaly_id) & mask]
            events.append(
                {
                    "start": part["timestamp"].min(),
                    "end": part["timestamp"].max(),
                    "type": str(part["anomaly_type"].iloc[0])
                    if "anomaly_type" in part
                    else "",
                }
            )
        return events
    starts = np.flatnonzero(mask & ~np.concatenate(([False], mask[:-1])))
    ends = np.flatnonzero(mask & ~np.concatenate((mask[1:], [False])))
    for s, e in zip(starts, ends):
        events.append(
            {
                "start": df["timestamp"].iloc[s],
                "end": df["timestamp"].iloc[e],
                "type": str(df["anomaly_type"].iloc[s])
                if "anomaly_type" in df
                else "",
            }
        )
    return events


def tolerance_mask(df: pd.DataFrame, window: int) -> np.ndarray:
    keep = np.ones(len(df), dtype=bool)
    for event in event_spans(df):
        tail = (df["timestamp"] > event["end"]) & (
            df["timestamp"] <= event["end"] + pd.Timedelta(minutes=window)
        )
        keep &= ~tail.to_numpy()
    return keep


def predicted_episodes(
    df: pd.DataFrame, gap_minutes: int = 5, min_points: int = 3
) -> list[dict]:
    part = df.dropna(subset=["score"])
    pred = part["is_anomaly_pred"].to_numpy() == 1
    if not pred.any():
        return []
    timestamps = part["timestamp"].to_numpy()
    change = np.flatnonzero(pred[1:] != pred[:-1]) + 1
    bounds = [0, *change.tolist(), len(pred)]
    episodes: list[dict] = []
    for s, e in zip(bounds[:-1], bounds[1:]):
        if not pred[s]:
            continue
        start = pd.Timestamp(timestamps[s])
        end = pd.Timestamp(timestamps[e - 1])
        if episodes and (start - episodes[-1]["end"]) <= pd.Timedelta(minutes=gap_minutes):
            episodes[-1]["end"] = end
            episodes[-1]["points"] += int(e - s)
            episodes[-1]["max_score"] = max(
                episodes[-1]["max_score"], float(part["score"].iloc[s:e].max())
            )
        else:
            episodes.append(
                {
                    "start": start,
                    "end": end,
                    "points": int(e - s),
                    "max_score": float(part["score"].iloc[s:e].max()),
                }
            )
    return [episode for episode in episodes if episode["points"] >= min_points]


def event_metrics(df: pd.DataFrame, window: int) -> dict:
    events = event_spans(df)
    part = df.dropna(subset=["score"])
    detected = 0
    delays: list[float] = []
    for event in events:
        end_limit = event["end"] + pd.Timedelta(minutes=window)
        segment = part[
            (part["timestamp"] >= event["start"]) & (part["timestamp"] <= end_limit)
        ]
        hits = segment.index[segment["is_anomaly_pred"] == 1]
        if len(hits):
            detected += 1
            delays.append(
                (part.loc[hits[0], "timestamp"] - event["start"]).total_seconds() / 60.0
            )
    false_alarms = 0
    for episode in predicted_episodes(df):
        overlap = any(
            episode["start"] <= event["end"] + pd.Timedelta(minutes=window)
            and episode["end"] >= event["start"]
            for event in events
        )
        if not overlap:
            false_alarms += 1
    return {
        "total_events": len(events),
        "detected_events": detected,
        "detection_rate": _safe_div(detected, len(events)),
        "mean_delay_min": float(np.mean(delays)) if delays else None,
        "max_delay_min": float(np.max(delays)) if delays else None,
        "false_alarm_episodes": false_alarms,
    }


def _metrics(df: pd.DataFrame) -> dict:
    window = int(STATE.get("summary", {}).get("window", MODEL.get("window", 30)))
    part = df
    if "split" in df.columns and (df["split"] == "test").any():
        part = df[df["split"] == "test"]
    part = part.dropna(subset=["score"])
    if part.empty:
        return {}
    if not STATE.get("labeled", True):
        return {
            "labeled": False,
            "points": int(len(part)),
            "predicted_anomalies": int(part["is_anomaly_pred"].sum()),
            "episodes": len(predicted_episodes(part)),
        }
    keep = tolerance_mask(part, window) if "is_anomaly" in part else np.ones(len(part), bool)
    y = part["is_anomaly"].to_numpy(dtype=np.int64)[keep]
    p = part["is_anomaly_pred"].to_numpy(dtype=np.int64)[keep]
    s = part["score"].to_numpy(dtype=np.float64)[keep]
    adjusted = classification_metrics(y, p, s)
    adjusted["points_evaluated"] = int(keep.sum())
    adjusted["points_excluded"] = int((~keep).sum())
    events = event_metrics(part, window)
    return {
        **adjusted,
        "labeled": True,
        "points": int(len(part)),
        "true_anomalies": int(part["is_anomaly"].sum()),
        "predicted_anomalies": int(part["is_anomaly_pred"].sum()),
        "false_positives": adjusted.get("fp", 0),
        "detected_events": events["detected_events"],
        "total_events": events["total_events"],
        "false_alarm_episodes": events["false_alarm_episodes"],
    }


# --- данные и API -----------------------------------------------------------


def prepare_telemetry(df: pd.DataFrame, summary: dict, labeled: bool) -> pd.DataFrame:
    """Приводит столбцы к стандартному виду и при необходимости считает оценки.

    Если в CSV уже есть столбец ``score`` (результаты обнаружения), он
    используется как есть. Иначе оценки вычисляются ONNX-моделью, порог
    подбирается по F1 на разметке либо по квантилю, если разметки нет.
    """
    df = df.sort_values("timestamp").drop_duplicates("timestamp").reset_index(drop=True)
    if "is_anomaly" not in df.columns:
        df["is_anomaly"] = 0
    if "anomaly_type" not in df.columns:
        df["anomaly_type"] = ""
    if "anomaly_id" not in df.columns:
        df["anomaly_id"] = -1
    if "service" not in df.columns:
        df["service"] = "service-1"
    if "top_features" not in df.columns:
        df["top_features"] = ""

    if "score" not in df.columns:
        if not MODEL:
            raise ValueError("В CSV нет оценок аномальности, а ONNX-модель не загружена.")
        df = add_time_features(df)
        scores, feature_errors = onnx_reconstruct(df)
        df["score"] = scores
        df["top_features"] = top_features_labels(feature_errors, ALL_FEATURES)
        labels = df["is_anomaly"].to_numpy(dtype=np.int64) if labeled else None
        threshold, method = select_threshold(scores, labels)
        if summary.get("threshold"):
            threshold = float(summary["threshold"])
            method = str(summary.get("threshold_method", "manual"))
        df["threshold"] = threshold
        df["is_anomaly_pred"] = (
            np.isfinite(df["score"]) & (df["score"] >= threshold)
        ).astype(int)
        summary.setdefault("threshold", threshold)
        summary.setdefault("threshold_method", method)
        summary.setdefault("window", int(MODEL["window"]))
        summary.setdefault("model_arch", MODEL.get("arch", "mlp"))

    if "is_anomaly_pred" not in df.columns:
        df["is_anomaly_pred"] = 0
    if "threshold" not in df.columns:
        df["threshold"] = summary.get("threshold", 0.0)
    return df


def load_data(path: str | Path) -> None:
    df = pd.read_csv(path, parse_dates=["timestamp"])
    labeled = "is_anomaly" in df.columns
    summary: dict = {}
    summary_path = Path(path).parent / "summary.json"
    if summary_path.exists():
        with open(summary_path, encoding="utf-8") as f:
            summary = json.load(f)
    df = prepare_telemetry(df, summary, labeled)
    STATE["df"] = df
    STATE["summary"] = summary
    STATE["labeled"] = labeled
    STATE["source"] = Path(path).name
    STATE["metrics"] = [
        {"key": name, "label": METRIC_LABELS.get(name, name)} for name in FEATURES
    ]


def _downsample(df: pd.DataFrame, limit: int) -> pd.DataFrame:
    if len(df) <= limit:
        return df
    step = max(1, len(df) // limit)
    base = df.iloc[::step]
    hot = df[(df["is_anomaly_pred"] == 1) | (df["is_anomaly"] == 1)]
    return (
        pd.concat([base, hot])
        .drop_duplicates(subset=["timestamp"])
        .sort_values("timestamp")
    )


@app.get("/")
def index():
    return render_template(
        "index.html", metrics=STATE.get("metrics", []), feature_labels=METRIC_LABELS
    )


@app.get("/api/health")
def api_health():
    return jsonify(
        {
            "status": "ok",
            "data_loaded": STATE.get("df") is not None,
            "model_available": bool(MODEL),
            "labeled": bool(STATE.get("labeled", False)),
            "source": STATE.get("source", ""),
        }
    )


@app.errorhandler(413)
def too_large(_error):
    return jsonify({"error": "Файл слишком большой (максимум 64 МБ)"}), 413


@app.get("/api/summary")
def api_summary():
    df = STATE.get("df")
    if df is None:
        return jsonify({"error": "Данные не загружены"}), 500
    summary = STATE.get("summary", {})
    return jsonify(
        {
            **_metrics(df),
            "labeled": bool(STATE.get("labeled", False)),
            "source": STATE.get("source", ""),
            "threshold": summary.get("threshold"),
            "threshold_method": summary.get("threshold_method"),
            "model_arch": summary.get("model_arch"),
            "window": summary.get("window"),
            "period": [
                df["timestamp"].min().isoformat(),
                df["timestamp"].max().isoformat(),
            ],
            "service": str(df["service"].iloc[0]) if "service" in df else "",
        }
    )


@app.get("/api/series")
def api_series():
    df = STATE.get("df")
    if df is None:
        return jsonify({"error": "Данные не загружены"}), 500
    metric = request.args.get("metric", "cpu_percent")
    if metric not in FEATURES:
        metric = "cpu_percent"
    range_key = request.args.get("range", "all")
    part = df
    if range_key in ("24h", "72h"):
        hours = 24 if range_key == "24h" else 72
        cutoff = df["timestamp"].max() - pd.Timedelta(hours=hours)
        part = df[df["timestamp"] >= cutoff]
    limit = min(max(int(request.args.get("limit", 1500)), 100), 5000)
    part = _downsample(part, limit)
    points = [
        {
            "t": row.timestamp.isoformat(),
            "v": None
            if pd.isna(getattr(row, metric))
            else round(float(getattr(row, metric)), 3),
            "s": None if pd.isna(row.score) else float(row.score),
            "p": int(row.is_anomaly_pred),
            "y": int(row.is_anomaly),
        }
        for row in part.itertuples(index=False)
    ]
    return jsonify(
        {
            "metric": metric,
            "label": METRIC_LABELS.get(metric, metric),
            "range": range_key,
            "points": points,
            "threshold": STATE.get("summary", {}).get("threshold"),
        }
    )


@app.get("/api/anomalies")
def api_anomalies():
    df = STATE.get("df")
    if df is None:
        return jsonify({"error": "Данные не загружены"}), 500
    episodes = predicted_episodes(df, gap_minutes=5, min_points=3)
    events: list[dict] = []
    for episode in episodes:
        window = df[
            (df["timestamp"] >= episode["start"])
            & (df["timestamp"] <= episode["end"])
        ]
        true_types = window.loc[window["is_anomaly"] == 1, "anomaly_type"]
        type_str = str(true_types.mode().iloc[0]) if len(true_types) else ""
        top_features = ""
        if "top_features" in window.columns:
            non_empty = window["top_features"].dropna().astype(str)
            non_empty = non_empty[non_empty.str.strip() != ""]
            if len(non_empty):
                top_features = str(non_empty.mode().iloc[0])
        events.append(
            {
                "start": episode["start"].isoformat(),
                "end": episode["end"].isoformat(),
                "duration_min": round(
                    (episode["end"] - episode["start"]).total_seconds() / 60.0, 1
                ),
                "max_score": round(float(episode["max_score"]), 6),
                "points": int(episode["points"]),
                "true_type": type_str,
                "top_features": top_features,
            }
        )
    events.sort(key=lambda item: item["max_score"], reverse=True)
    return jsonify({"events": events[:100], "total": len(events)})


@app.post("/api/detect")
def api_detect():
    payload = request.get_json(silent=True) or {}
    rows = payload.get("rows") or payload.get("data")
    if not isinstance(rows, list) or not rows:
        return jsonify({"error": "Ожидается JSON вида {\"rows\": [...]}"}), 400
    if not MODEL:
        return jsonify({"error": "ONNX-модель не загружена"}), 503
    try:
        df = pd.DataFrame(rows)
        missing = {"timestamp", *FEATURES} - set(df.columns)
        if missing:
            return jsonify({"error": "Нет столбцов: " + ", ".join(sorted(missing))}), 400
        df["timestamp"] = pd.to_datetime(df["timestamp"])
        df = df.sort_values("timestamp").drop_duplicates("timestamp").reset_index(drop=True)
        df[FEATURES] = df[FEATURES].apply(pd.to_numeric, errors="coerce")
        df[FEATURES] = df[FEATURES].ffill().bfill()
        df = add_time_features(df)
        scores = onnx_scores(df)
    except Exception as exc:  # noqa: BLE001 - показываем причину клиенту
        return jsonify({"error": f"Не удалось обработать данные: {exc}"}), 400

    threshold = STATE.get("summary", {}).get("threshold")
    points = []
    for i, row in enumerate(df.itertuples(index=False)):
        score = None if not np.isfinite(scores[i]) else float(scores[i])
        points.append(
            {
                "t": row.timestamp.isoformat(),
                "s": score,
                "p": int(
                    score is not None
                    and threshold is not None
                    and score >= threshold
                ),
            }
        )
    return jsonify({"points": points, "threshold": threshold})


@app.post("/api/load")
def api_load():
    """Загружает CSV с телеметрией пользователя и анализирует его моделью.

    Принимает multipart-форму с полем ``file``. Обязательные столбцы:
    ``timestamp`` и признаки телеметрии. Разметка ``is_anomaly`` необязательна:
    без неё порог подбирается по квантилю, метрики качества не рассчитываются.
    """
    file = request.files.get("file")
    if file is None or not file.filename:
        return jsonify({"error": "Выберите CSV-файл"}), 400
    if not file.filename.lower().endswith(".csv"):
        return jsonify({"error": "Ожидается файл .csv"}), 400
    try:
        df = pd.read_csv(file)
    except Exception as exc:  # noqa: BLE001 - причина нужна пользователю
        return jsonify({"error": f"Не удалось прочитать CSV: {exc}"}), 400
    if "timestamp" not in df.columns:
        return jsonify({"error": "В CSV нет столбца timestamp"}), 400
    missing = set(FEATURES) - set(df.columns)
    if missing and "score" not in df.columns:
        return jsonify({"error": "Нет столбцов: " + ", ".join(sorted(missing))}), 400
    if "score" not in df.columns and not MODEL:
        return jsonify({"error": "ONNX-модель не загружена"}), 503

    labeled = "is_anomaly" in df.columns
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.dropna(subset=["timestamp"])
    present = [name for name in FEATURES if name in df.columns]
    df[present] = df[present].apply(pd.to_numeric, errors="coerce")
    df[present] = df[present].ffill().bfill()
    if labeled:
        df["is_anomaly"] = (
            pd.to_numeric(df["is_anomaly"], errors="coerce").fillna(0).astype(int)
        )
    window = int(MODEL.get("window", 30)) if MODEL else 30
    if len(df) < window:
        return jsonify(
            {"error": f"Слишком мало строк: нужно не менее {window} последовательных точек"}
        ), 400

    summary: dict = {}
    try:
        df = prepare_telemetry(df, summary, labeled)
    except Exception as exc:  # noqa: BLE001 - причина нужна пользователю
        return jsonify({"error": f"Не удалось проанализировать данные: {exc}"}), 400
    STATE["df"] = df
    STATE["summary"] = summary
    STATE["labeled"] = labeled
    STATE["source"] = file.filename
    STATE["metrics"] = [
        {"key": name, "label": METRIC_LABELS.get(name, name)} for name in FEATURES
    ]
    log(f"Загружены данные: {file.filename} ({len(df)} точек)")
    return jsonify(
        {
            "points": int(len(df)),
            "labeled": labeled,
            "source": file.filename,
            "threshold": summary.get("threshold"),
            "predicted_anomalies": int(df["is_anomaly_pred"].sum()),
        }
    )


@app.post("/api/threshold")
def api_threshold():
    """Изменяет порог аномальности и пересчитывает срабатывания."""
    df = STATE.get("df")
    if df is None:
        return jsonify({"error": "Данные не загружены"}), 500
    payload = request.get_json(silent=True) or {}
    try:
        value = float(payload.get("value"))
    except (TypeError, ValueError):
        return jsonify({"error": "Укажите числовой порог"}), 400
    if not np.isfinite(value) or value < 0:
        return jsonify({"error": "Порог должен быть неотрицательным числом"}), 400
    STATE["summary"]["threshold"] = value
    STATE["summary"]["threshold_method"] = "manual"
    df["threshold"] = value
    df["is_anomaly_pred"] = (
        np.isfinite(df["score"]) & (df["score"] >= value)
    ).astype(int)
    return jsonify(
        {
            "threshold": value,
            "predicted_anomalies": int(df["is_anomaly_pred"].sum()),
        }
    )


@app.get("/api/export")
def api_export():
    """Отдаёт текущие результаты обнаружения в формате CSV."""
    df = STATE.get("df")
    if df is None:
        return jsonify({"error": "Данные не загружены"}), 500
    columns = [
        column
        for column in (
            "timestamp",
            "service",
            *FEATURES,
            *TIME_FEATURES,
            "score",
            "is_anomaly",
            "is_anomaly_pred",
            "threshold",
            "split",
            "anomaly_type",
            "anomaly_id",
            "top_features",
        )
        if column in df.columns
    ]
    buf = io.StringIO()
    df[columns].to_csv(buf, index=False)
    stem = Path(str(STATE.get("source", "data.csv"))).stem
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="detections_{stem}.csv"'},
    )


# --- запуск -----------------------------------------------------------------


def _free_port(preferred: int) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", preferred))
            return preferred
        except OSError:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])


def _open_browser_later(url: str, delay: float = 1.2) -> None:
    threading.Timer(delay, lambda: webbrowser.open(url)).start()


def main() -> None:
    parser = argparse.ArgumentParser(description="Настольный дашборд аномалий (ONNX)")
    parser.add_argument(
        "--data",
        default=str(BASE_DIR / "reports" / "detections.csv"),
        help="CSV с результатами обнаружения или сырой телеметрией",
    )
    parser.add_argument(
        "--model", default=str(BASE_DIR / "models" / "model.onnx")
    )
    parser.add_argument(
        "--meta", default=str(BASE_DIR / "models" / "model_onnx.json")
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--no-browser", action="store_true", help="не открывать браузер")
    args = parser.parse_args()

    global MODEL
    setup_logging()
    model_path, meta_path = Path(args.model), Path(args.meta)
    if model_path.exists() and meta_path.exists():
        try:
            MODEL = load_onnx_model(model_path, meta_path)
            log(f"ONNX-модель: {model_path.name} (окно {MODEL['window']} мин)")
        except ImportError as exc:
            log(f"ВНИМАНИЕ: {exc}")
            log("Онлайн-обнаружение недоступно. Установите зависимость командой:")
            log("    python -m pip install onnxruntime")
        except Exception as exc:  # noqa: BLE001 - не валим приложение из-за модели
            log(f"ВНИМАНИЕ: не удалось загрузить ONNX-модель: {exc}")
    else:
        log("Внимание: ONNX-модель не найдена, онлайн-обнаружение недоступно.")

    data_path = Path(args.data)
    if not data_path.exists():
        raise SystemExit(f"Файл данных не найден: {data_path}")
    try:
        load_data(data_path)
    except ValueError as exc:
        raise SystemExit(
            f"{exc}\nУстановите onnxruntime (python -m pip install onnxruntime) "
            "или выполните python run_all.py, чтобы получить reports/detections.csv."
        ) from exc
    log(f"Данные: {data_path} ({len(STATE['df'])} точек)")

    port = _free_port(args.port)
    url = f"http://{args.host}:{port}"
    log(f"Дашборд запущен: {url}")
    log("Для остановки закройте это окно.")
    if not args.no_browser:
        _open_browser_later(url)
    app.run(host=args.host, port=port, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
