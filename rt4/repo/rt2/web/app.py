#!/usr/bin/env python3
"""Веб-дашборд системы обнаружения аномалий.

Запуск:
    python web/app.py --data reports/detections.csv --port 5000
"""
from __future__ import annotations

import argparse
import io
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import numpy as np
import pandas as pd
from flask import Flask, Response, jsonify, render_template, request

from src.data import FEATURES, add_time_features
from src.detect import compute_scores, load_model_bundle
from src.metrics import adjusted_point_metrics, event_metrics, predicted_episodes

app = Flask(__name__, template_folder="templates")
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024 * 1024
STATE: dict = {}
MODEL_PATH: Path = ROOT / "models" / "model.pt"
_MODEL_BUNDLE: dict | None = None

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


def prepare_telemetry(df: pd.DataFrame, summary: dict, labeled: bool) -> pd.DataFrame:
    """Приводит столбцы к стандартному виду; при отсутствии оценок считает их моделью."""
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
        bundle = _get_model()
        df = add_time_features(df)
        scores, feature_errors = compute_scores_with_features(df, bundle)
        df["score"] = scores
        df["top_features"] = top_features_labels(feature_errors, ALL_FEATURES)
        threshold, method = select_threshold(
            scores, df["is_anomaly"].to_numpy(dtype=np.int64), mode="auto"
        )
        if summary.get("threshold"):
            threshold = float(summary["threshold"])
            method = str(summary.get("threshold_method", "manual"))
        df["threshold"] = threshold
        df["is_anomaly_pred"] = (
            np.isfinite(df["score"]) & (df["score"] >= threshold)
        ).astype(int)
        summary.setdefault("threshold", threshold)
        summary.setdefault("threshold_method", method)
        summary.setdefault("window", int(bundle["window"]))
        summary.setdefault("model_arch", bundle["arch"])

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


def _metrics(df: pd.DataFrame) -> dict:
    window = int(STATE.get("summary", {}).get("window", 30))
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
    adjusted = adjusted_point_metrics(part, window)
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


def _downsample(df: pd.DataFrame, limit: int) -> pd.DataFrame:
    if len(df) <= limit:
        return df
    step = max(1, len(df) // limit)
    base = df.iloc[::step]
    hot = df[(df["is_anomaly_pred"] == 1) | (df["is_anomaly"] == 1)]
    out = pd.concat([base, hot]).drop_duplicates(subset=["timestamp"])
    return out.sort_values("timestamp")


@app.get("/")
def index():
    return render_template(
        "index.html",
        metrics=STATE.get("metrics", []),
        feature_labels=METRIC_LABELS,
    )


def _get_model() -> dict:
    """Лениво загружает чекпоинт модели для онлайн-обнаружения."""
    global _MODEL_BUNDLE
    if _MODEL_BUNDLE is None:
        _MODEL_BUNDLE = load_model_bundle(MODEL_PATH)
    return _MODEL_BUNDLE


@app.get("/api/health")
def api_health():
    return jsonify(
        {
            "status": "ok",
            "data_loaded": STATE.get("df") is not None,
            "model_available": MODEL_PATH.exists(),
        }
    )


@app.post("/api/detect")
def api_detect():
    """Онлайн-обнаружение: принимает JSON с новыми точками телеметрии.

    Формат запроса: ``{"rows": [{"timestamp": "...", "cpu_percent": ..., ...}]}``.
    Возвращает ошибку реконструкции и флаг аномальности для каждой точки.
    """
    payload = request.get_json(silent=True) or {}
    rows = payload.get("rows") or payload.get("data")
    if not isinstance(rows, list) or not rows:
        return jsonify({"error": "Ожидается JSON вида {\"rows\": [...]}"}), 400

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
        scores = compute_scores(df, _get_model())
    except Exception as exc:  # noqa: BLE001 - возвращаем понятную ошибку клиенту
        return jsonify({"error": f"Не удалось обработать данные: {exc}"}), 400

    threshold = STATE.get("summary", {}).get("threshold")
    points = []
    for i, row in enumerate(df.itertuples(index=False)):
        score = None if not np.isfinite(scores[i]) else float(scores[i])
        points.append(
            {
                "t": row.timestamp.isoformat(),
                "s": score,
                "p": int(score is not None and threshold is not None and score >= threshold),
            }
        )
    return jsonify({"points": points, "threshold": threshold})


@app.get("/api/summary")
def api_summary():
    df = STATE.get("df")
    if df is None:
        return jsonify({"error": "Данные не загружены"}), 500
    metrics = _metrics(df)
    summary = STATE.get("summary", {})
    return jsonify(
        {
            **metrics,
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
            "v": None if pd.isna(getattr(row, metric)) else round(float(getattr(row, metric)), 3),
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
        window = df[(df["timestamp"] >= episode["start"]) & (df["timestamp"] <= episode["end"])]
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


@app.post("/api/load")
def api_load():
    """Загружает CSV с телеметрией пользователя и анализирует его моделью.

    Принимает multipart-форму с полем ``file``. Обязательные столбцы:
    ``timestamp`` и признаки телеметрии. Разметка ``is_anomaly`` необязательна.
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
    if "score" not in df.columns and not MODEL_PATH.exists():
        return jsonify({"error": f"Модель не найдена: {MODEL_PATH}"}), 503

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
    window = 30
    try:
        window = int(_get_model()["window"]) if "score" not in df.columns else 30
    except Exception:  # noqa: BLE001 - окно уточнится при расчёте
        pass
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


@app.errorhandler(413)
def too_large(_error):
    return jsonify({"error": "Файл слишком большой (максимум 64 МБ)"}), 413


def main() -> None:
    global MODEL_PATH
    parser = argparse.ArgumentParser(description="Веб-дашборд аномалий")
    parser.add_argument("--data", default="reports/detections.csv")
    parser.add_argument("--model", default="models/model.pt")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()

    MODEL_PATH = Path(args.model)
    if not Path(args.data).exists():
        raise SystemExit(
            f"Файл данных не найден: {args.data}. Выполните python run_all.py."
        )
    try:
        load_data(args.data)
    except (ValueError, FileNotFoundError) as exc:
        raise SystemExit(str(exc)) from exc
    print(f"Дашборд: http://localhost:{args.port}")
    app.run(host=args.host, port=args.port, debug=False)


if __name__ == "__main__":
    main()
