"""Центральная конфигурация проекта.

Все параметры собраны в одном месте, чтобы их было легко менять
для экспериментов в дипломной работе.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass
class Config:
    # --- пути ---
    data_dir: Path = Path("data")
    model_dir: Path = Path("models")
    report_dir: Path = Path("reports")

    # --- разбиение данных по времени (доли от общего ряда) ---
    train_frac: float = 8 / 14
    val_frac: float = 3 / 14
    # оставшаяся часть (3/14) идёт в тест

    # --- скользящее окно ---
    window: int = 30          # длина окна, шагов (минут)
    stride: int = 1           # шаг окна

    # --- архитектура ---
    arch: str = "mlp"         # "mlp" | "lstm"
    latent_dim: int = 8       # размер латентного вектора
    hidden_dims: tuple[int, ...] = (64, 32)
    dropout: float = 0.1

    # --- обучение ---
    epochs: int = 100
    batch_size: int = 256
    lr: float = 1e-3
    weight_decay: float = 1e-5
    patience: int = 10        # ранняя остановка
    min_delta: float = 1e-6
    val_fraction: float = 0.15  # доля train-окон для валидации при обучении
    seed: int = 42

    # --- порог аномальности ---
    threshold_mode: str = "auto"      # "auto" (подбор по F1) | "quantile"
    threshold_quantile: float = 0.995

    def ensure_dirs(self) -> None:
        for path in (self.data_dir, self.model_dir, self.report_dir):
            path.mkdir(parents=True, exist_ok=True)

    def as_dict(self) -> dict:
        data = asdict(self)
        data["hidden_dims"] = list(self.hidden_dims)
        for key in ("data_dir", "model_dir", "report_dir"):
            data[key] = str(getattr(self, key))
        return data
