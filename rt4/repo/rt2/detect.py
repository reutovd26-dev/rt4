#!/usr/bin/env python3
"""Обнаружение аномалий обученным автоэнкодером."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from config import Config
from src.data import load_telemetry
from src.detect import load_model_bundle, run_detection, save_results


def main() -> None:
    parser = argparse.ArgumentParser(description="Обнаружение аномалий")
    parser.add_argument("--data", default="data/telemetry.csv", help="CSV с телеметрией")
    parser.add_argument("--model", default="models/model.pt", help="чекпоинт модели")
    parser.add_argument(
        "--threshold",
        default=None,
        help="auto | quantile | числовое значение порога",
    )
    parser.add_argument("--out", default="reports/detections.csv", help="CSV с результатами")
    args = parser.parse_args()

    cfg = Config()
    cfg.ensure_dirs()

    threshold_mode = None
    threshold_value = None
    if args.threshold:
        lowered = args.threshold.lower()
        if lowered in ("auto", "quantile"):
            threshold_mode = lowered
        else:
            threshold_value = float(args.threshold)

    df = load_telemetry(args.data)
    bundle = load_model_bundle(args.model)
    result, summary = run_detection(
        cfg, df, bundle, threshold_mode=threshold_mode, threshold_value=threshold_value
    )

    out_csv = Path(args.out)
    out_json = out_csv.parent / "summary.json"
    save_results(result, summary, out_csv, out_json)

    print(
        f"Порог: {summary['threshold']:.6f} ({summary['threshold_method']})\n"
        f"Всего точек: {summary['total_points']}, "
        f"истинных аномалий: {summary['anomalies_true']}, "
        f"обнаружено: {summary['anomalies_predicted']}\n"
        f"Тест: {summary['test_points']} точек, "
        f"истинных аномалий: {summary['test_true']}, "
        f"обнаружено: {summary['test_predicted']}\n"
        f"Результаты: {out_csv}\nСводка: {out_json}"
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
