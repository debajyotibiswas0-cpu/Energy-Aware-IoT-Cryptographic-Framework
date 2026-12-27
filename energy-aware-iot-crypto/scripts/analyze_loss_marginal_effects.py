import csv
from collections import defaultdict
from pathlib import Path

import numpy as np
from scipy.stats import t

BASE = Path("results/loss_sensitivity_300_v2")
INPUT = BASE / "sweep_trial_results.csv"
OUTPUT = BASE / "loss_marginal_effects_99ci.csv"

METRICS = [
    "delivery_ratio",
    "packet_ack_completion_ratio",
    "ack_frame_delivery_ratio",
    "retransmissions",
    "normalized_energy_cost",
]

with INPUT.open(newline="") as f:
    rows = list(csv.DictReader(f))

seeds = sorted({int(r["seed"]) for r in rows})
levels = sorted({float(r["data_loss_probability"]) for r in rows})

results = []

for factor in ("data_loss_probability", "ack_loss_probability"):
    for metric in METRICS:
        for level in levels:
            by_seed = defaultdict(list)

            for row in rows:
                if float(row[factor]) == level:
                    by_seed[int(row["seed"])].append(float(row[metric]))

            # Average over the other factor within each paired seed.
            values = np.array([
                np.mean(by_seed[seed]) for seed in seeds
            ])

            mean = float(values.mean())
            sd = float(values.std(ddof=1))
            se = sd / np.sqrt(len(values))
            margin = float(t.ppf(0.995, len(values) - 1) * se)

            results.append({
                "factor": factor,
                "metric": metric,
                "loss_level": level,
                "mean": mean,
                "standard_deviation": sd,
                "standard_error": se,
                "ci99_lower": mean - margin,
                "ci99_upper": mean + margin,
                "paired_seeds": len(values),
            })

with OUTPUT.open("w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=list(results[0].keys()))
    writer.writeheader()
    writer.writerows(results)

print("Generated:", OUTPUT)
print("Paired seeds per marginal estimate:", len(seeds))

for factor in ("data_loss_probability", "ack_loss_probability"):
    print("\n", factor)
    for metric in METRICS:
        print("\n", metric)
        for r in results:
            if r["factor"] == factor and r["metric"] == metric:
                print(
                    "{:.0f}%: mean={:.6f}, 99% CI=[{:.6f}, {:.6f}]".format(
                        100 * r["loss_level"],
                        r["mean"],
                        r["ci99_lower"],
                        r["ci99_upper"],
                    )
                )
