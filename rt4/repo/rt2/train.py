#!/usr/bin/env python3
"""Обучение автоэнкодера на телеметрии."""
from __future__ import annotations

import argparse

from config import Config
from src.data import load_telemetry
from src.train import train


def main() -> None:
    parser = argparse.ArgumentParser(description="Обучение автоэнкодера")
    parser.add_argument("--data", default="data/telemetry.csv", help="CSV с телеметрией")
    parser.add_argument("--arch", choices=["mlp", "lstm"], default=None)
    parser.add_argument("--window", type=int, default=None)
    parser.add_argument("--latent-dim", type=int, default=None)
    parser.add_argument("--epochs", type=int, default=None)
    parser.add_argument("--batch-size", type=int, default=None)
    parser.add_argument("--lr", type=float, default=None)
    parser.add_argument("--dropout", type=float, default=None)
    parser.add_argument("--out", default="models/model.pt", help="путь к чекпоинту")
    args = parser.parse_args()

    cfg = Config()
    if args.arch:
        cfg.arch = args.arch
    if args.window:
        cfg.window = args.window
    if args.latent_dim:
        cfg.latent_dim = args.latent_dim
    if args.epochs:
        cfg.epochs = args.epochs
    if args.batch_size:
        cfg.batch_size = args.batch_size
    if args.lr is not None:
        cfg.lr = args.lr
    if args.dropout is not None:
        cfg.dropout = args.dropout

    cfg.ensure_dirs()
    df = load_telemetry(args.data)
    print(f"Загружено {len(df)} точек телеметрии из {args.data}")
    train(cfg, df, model_path=args.out)


if __name__ == "__main__":
    main()
