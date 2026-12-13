import csv
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

BASE = Path("results/loss_sensitivity_300_v2")
INPUT = BASE / "loss_marginal_effects_99ci.csv"

METRICS = {
    "delivery_ratio": "Application Delivery Ratio",
    "packet_ack_completion_ratio": "Packet ACK Completion Ratio",
    "ack_frame_delivery_ratio": "ACK-Frame Delivery Ratio",
    "retransmissions": "Mean Retransmissions",
    "normalized_energy_cost": "Normalized Energy Cost",
}

with INPUT.open(newline="") as f:
    rows = list(csv.DictReader(f))

for metric, title in METRICS.items():
    fig, ax = plt.subplots(figsize=(8, 5))

    for factor, label, marker in [
        ("data_loss_probability", "Data loss", "o"),
        ("ack_loss_probability", "ACK loss", "s"),
    ]:
        selected = sorted(
            [
                r for r in rows
                if r["metric"] == metric and r["factor"] == factor
            ],
            key=lambda r: float(r["loss_level"]),
        )

        x = np.array([100 * float(r["loss_level"]) for r in selected])
        y = np.array([float(r["mean"]) for r in selected])
        lower = np.array([float(r["ci99_lower"]) for r in selected])
        upper = np.array([float(r["ci99_upper"]) for r in selected])

        ax.errorbar(
            x, y,
            yerr=[y - lower, upper - y],
            marker=marker,
            capsize=3,
            linewidth=1.6,
            markersize=5,
            label=label,
        )

    ax.set_xlabel("Loss probability (%)")
    ax.set_ylabel(title)
    ax.set_title(title + " with 99% Confidence Intervals")
    ax.set_xticks(range(0, 61, 10))
    ax.grid(True, alpha=0.3)
    ax.legend()
    fig.tight_layout()

    fig.savefig(BASE / (metric + "_marginal_effects.pdf"),
                bbox_inches="tight")
    fig.savefig(BASE / (metric + "_marginal_effects.png"),
                dpi=300, bbox_inches="tight")
    plt.close(fig)

print("GENERATED 4 MARGINAL-EFFECT FIGURES")
for metric in METRICS:
    print(BASE / (metric + "_marginal_effects.pdf"))
