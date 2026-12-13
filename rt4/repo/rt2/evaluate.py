#!/usr/bin/env python3
"""Оценка качества обнаружения аномалий и построение отчёта."""
from __future__ import annotations

import argparse
from pathlib import Path

from src.evaluate import evaluate


def main() -> None:
    parser = argparse.ArgumentParser(description="Оценка качества обнаружения")
    parser.add_argument(
        "--detections", default="reports/detections.csv", help="CSV с результатами"
    )
    parser.add_argument("--out", default="reports", help="папка отчётов")
    parser.add_argument(
        "--no-baseline",
        action="store_true",
        help="не обучать Isolation Forest (экономит память и время)",
    )
    args = parser.parse_args()

    evaluate(args.detections, Path(args.out), run_baseline=not args.no_baseline)


if __name__ == "__main__":
    main()
