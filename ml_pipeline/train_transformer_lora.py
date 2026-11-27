"""Transformer Architecture + LoRA (PEFT) Fine-Tuning for Security Log & CVE Triage.

Demonstrates parameter-efficient fine-tuning (LoRA low-rank adaptation) on
transformer attention/projection layers for classifying cybersecurity incident
descriptions and CVE advisories, recording baseline vs. LoRA fine-tuned metrics.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import numpy as np
import torch
import torch.nn as nn
from sklearn.metrics import accuracy_score, f1_score
from torch.utils.data import DataLoader, TensorDataset

CLASSES = ["IAM_PRIVILEGE_ESCALATION", "DATA_EXFILTRATION", "VULNERABILITY_RCE", "SQL_PERFORMANCE_ISSUE"]

SYNTHETIC_TEXT_SAMPLES = [
    ("AssumeRole called off-hours with privilege_delta=4 and wildcard Action *", 0),
    ("IAM policy modified without MFA attaching AdministratorAccess policy", 0),
    ("STS role elevation attempt from unrecognized ASN after role switch", 0),
    ("Bulk export of 45MB client custody positions to external geo RU", 1),
    ("Repeated SELECT positions transfer exceeding 20MB on swift-gateway", 1),
    ("Broken object level authorization bulk account download on settlement-api", 1),
    ("CVE-2025-24813 Tomcat partial PUT deserialization RCE CVSS 9.8", 2),
    ("Critical SSH server auth bypass vulnerability in golang.org/x/crypto", 2),
    ("Container breakout runc file descriptor leak in ECS worker node", 2),
    ("Sequential scan on 250k iam_audit_events causing 400ms latency spike", 3),
    ("Missing composite index on service_name and event_time hurting p95 SLA", 3),
    ("Stale PostgreSQL planner stats after bulk ingest causing bad join plan", 3),
]


class LoRALinear(nn.Module):
    """Parameter-efficient Low-Rank Adaptation wrapper (W_0 + (alpha/r) * B @ A)."""

    def __init__(self, base_linear: nn.Linear, rank: int = 4, alpha: float = 8.0) -> None:
        super().__init__()
        self.base = base_linear
        for p in self.base.parameters():
            p.requires_grad = False
        self.lora_a = nn.Parameter(torch.randn(rank, base_linear.in_features) * 0.02)
        self.lora_b = nn.Parameter(torch.zeros(base_linear.out_features, rank))
        self.scaling = alpha / rank

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        base_out = self.base(x)
        lora_out = (x @ self.lora_a.t() @ self.lora_b.t()) * self.scaling
        return base_out + lora_out


class SecurityTransformerClassifier(nn.Module):
    """Transformer Encoder classifier with LoRA-adaptable projection layers."""

    def __init__(self, vocab_size: int = 512, d_model: int = 64, nhead: int = 4, num_classes: int = 4) -> None:
        super().__init__()
        self.embedding = nn.Embedding(vocab_size, d_model)
        self.pos_encoding = nn.Parameter(torch.randn(1, 32, d_model) * 0.02)
        encoder_layer = nn.TransformerEncoderLayer(
            d_model=d_model, nhead=nhead, dim_feedforward=128, dropout=0.1, batch_first=True
        )
        self.encoder = nn.TransformerEncoder(encoder_layer, num_layers=2)
        self.pre_head = nn.Linear(d_model, d_model)
        self.classifier = nn.Linear(d_model, num_classes)

    def inject_lora(self, rank: int = 4) -> None:
        for p in self.parameters():
            p.requires_grad = False
        self.pre_head = LoRALinear(self.pre_head, rank=rank, alpha=8.0)
        for p in self.classifier.parameters():
            p.requires_grad = True

    def forward(self, token_ids: torch.Tensor) -> torch.Tensor:
        x = self.embedding(token_ids) + self.pos_encoding[:, : token_ids.size(1), :]
        x = self.encoder(x)
        pooled = x.mean(dim=1)
        h = torch.relu(self.pre_head(pooled))
        return self.classifier(h)


def _hash_tokenize(texts: list[str], max_len: int = 24, vocab_size: int = 512) -> torch.Tensor:
    rows = []
    for text in texts:
        tokens = [1 + (abs(hash(tok.lower().strip(".,():="))) % (vocab_size - 2)) for tok in text.split()[:max_len]]
        tokens += [0] * (max_len - len(tokens))
        rows.append(tokens)
    return torch.tensor(rows, dtype=torch.long)


def _build_augmented_corpus(n_repeat: int = 24, seed: int = 42) -> tuple[list[str], list[int]]:
    rng = np.random.default_rng(seed)
    suffixes = ["urgent alert", "prod cluster", "ticket escalated", "custody telemetry", "audit finding"]
    texts, labels = [], []
    for _ in range(n_repeat):
        for txt, lbl in SYNTHETIC_TEXT_SAMPLES:
            noise = suffixes[int(rng.integers(0, len(suffixes)))]
            texts.append(f"{txt} {noise}")
            labels.append(lbl)
    return texts, labels


def run_lora_experiment(out_dir: Path) -> dict[str, Any]:
    torch.manual_seed(42)
    texts, labels = _build_augmented_corpus()
    X_ids = _hash_tokenize(texts)
    y = torch.tensor(labels, dtype=torch.long)

    split = int(len(texts) * 0.75)
    X_tr, X_val = X_ids[:split], X_ids[split:]
    y_tr, y_val = y[:split], y[split:]

    model = SecurityTransformerClassifier()
    # Evaluate untrained/zero-shot baseline
    model.eval()
    with torch.no_grad():
        base_preds = model(X_val).argmax(dim=1).numpy()
    baseline_acc = float(accuracy_score(y_val.numpy(), base_preds))
    baseline_f1 = float(f1_score(y_val.numpy(), base_preds, average="macro"))

    # Warm-start encoder briefly, then freeze backbone & apply LoRA adapter fine-tuning
    opt_pre = torch.optim.AdamW(model.parameters(), lr=3e-3)
    loss_fn = nn.CrossEntropyLoss()
    loader = DataLoader(TensorDataset(X_tr, y_tr), batch_size=32, shuffle=True)
    model.train()
    for _ in range(4):
        for bx, by in loader:
            opt_pre.zero_grad()
            loss_fn(model(bx), by).backward()
            opt_pre.step()

    total_params = sum(p.numel() for p in model.parameters())
    model.inject_lora(rank=4)
    trainable_params = sum(p.numel() for p in model.parameters() if p.requires_grad)

    opt_lora = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=5e-3)
    for _ in range(18):
        for bx, by in loader:
            opt_lora.zero_grad()
            loss_fn(model(bx), by).backward()
            opt_lora.step()

    model.eval()
    with torch.no_grad():
        lora_preds = model(X_val).argmax(dim=1).numpy()
    lora_acc = float(accuracy_score(y_val.numpy(), lora_preds))
    lora_f1 = float(f1_score(y_val.numpy(), lora_preds, average="macro"))

    out_dir.mkdir(parents=True, exist_ok=True)
    torch.save(model.state_dict(), out_dir / "transformer_lora.pt")
    report = {
        "architecture": "2-Layer PyTorch TransformerEncoder + LoRA (rank=4)",
        "total_parameters": int(total_params),
        "trainable_lora_parameters": int(trainable_params),
        "trainable_param_pct": round(100.0 * trainable_params / max(total_params, 1), 2),
        "baseline_zero_shot_acc": round(baseline_acc, 4),
        "baseline_zero_shot_f1": round(baseline_f1, 4),
        "lora_finetuned_acc": round(lora_acc, 4),
        "lora_finetuned_f1": round(lora_f1, 4),
        "classes": CLASSES,
    }
    (out_dir / "lora_metrics.json").write_text(json.dumps(report, indent=2))
    print("LoRA Transformer experiment:", json.dumps(report, indent=2))
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Transformer + LoRA security text fine-tuning")
    parser.add_argument("--out-dir", type=Path, default=Path("artifacts/models/lora_adapter"))
    args = parser.parse_args()
    run_lora_experiment(args.out_dir)


if __name__ == "__main__":
    main()
