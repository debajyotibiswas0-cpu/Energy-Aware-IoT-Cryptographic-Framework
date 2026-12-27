import csv
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

base = Path("results/loss_sensitivity_300_v2")
with (base / "sweep_summary.csv").open(newline="") as f:
    rows = list(csv.DictReader(f))

levels = [round(i / 10, 1) for i in range(7)]

metrics = {
    "delivery_ratio": ("Delivery Ratio", ".3f"),
    "packet_ack_completion_ratio": ("Packet ACK Completion Ratio", ".3f"),
    "ack_frame_delivery_ratio": ("ACK-Frame Delivery Ratio", ".3f"),
    "retransmissions": ("Mean Retransmissions", ".0f"),
    "normalized_energy_cost": ("Normalized Energy Cost", ".3f"),
    "mean_residual_energy": ("Mean Residual Energy", ".3f"),
}

for metric, (title, fmt) in metrics.items():
    matrix = np.full((7, 7), np.nan)

    for row in rows:
        if row["metric"] != metric:
            continue
        i = levels.index(round(float(row["data_loss_probability"]), 1))
        j = levels.index(round(float(row["ack_loss_probability"]), 1))
        matrix[i, j] = float(row["mean"])

    fig, ax = plt.subplots(figsize=(9, 7))
    image = ax.imshow(matrix, aspect="auto", origin="lower")

    ax.set_xticks(range(7))
    ax.set_yticks(range(7))
    ax.set_xticklabels(["{}%".format(int(x * 100)) for x in levels])
    ax.set_yticklabels(["{}%".format(int(x * 100)) for x in levels])
    ax.set_xlabel("ACK Loss Probability")
    ax.set_ylabel("Data Loss Probability")
    ax.set_title(title)

    for i in range(7):
        for j in range(7):
            ax.text(j, i, format(matrix[i, j], fmt),
                    ha="center", va="center", fontsize=8)

    colorbar = fig.colorbar(image, ax=ax)
    colorbar.set_label(title)

    fig.tight_layout()
    fig.savefig(base / "{}_heatmap.pdf".format(metric), bbox_inches="tight")
    fig.savefig(base / "{}_heatmap.png".format(metric),
                dpi=300, bbox_inches="tight")
    plt.close(fig)

print("GENERATED 5 HEATMAPS")
for metric in metrics:
    print(base / "{}_heatmap.pdf".format(metric))
    print(base / "{}_heatmap.png".format(metric))
