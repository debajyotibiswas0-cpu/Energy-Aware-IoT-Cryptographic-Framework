import csv
from pathlib import Path

import numpy as np
from scipy.linalg import helmert
from scipy.stats import f as f_dist

BASE = Path("results/loss_sensitivity_300_v2")
INPUT = BASE / "sweep_trial_results.csv"
OUTPUT = BASE / "factorial_repeated_measures_results.csv"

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
ack_levels = sorted({float(r["ack_loss_probability"]) for r in rows})

n, a, b = len(seeds), len(levels), len(ack_levels)
seed_index = {v: i for i, v in enumerate(seeds)}
a_index = {v: i for i, v in enumerate(levels)}
b_index = {v: i for i, v in enumerate(ack_levels)}

if len(rows) != n * a * b:
    raise ValueError("Incomplete or duplicated factorial design")

H_A = helmert(a, full=False)
H_B = helmert(b, full=False)

def effect_test(scores):
    """One-sample repeated-measures F test on orthogonal contrasts."""
    scores = np.asarray(scores, dtype=float)
    d = scores.shape[1]
    covariance = np.cov(scores, rowvar=False, ddof=1)
    trace = np.trace(covariance)
    trace_sq = np.trace(covariance @ covariance)

    epsilon = 1.0 if trace_sq == 0 else trace**2 / (d * trace_sq)
    epsilon = float(np.clip(epsilon, 1.0 / d, 1.0))

    mean_scores = scores.mean(axis=0)
    ss_effect = n * float(mean_scores @ mean_scores)
    ss_error = float(np.sum((scores - mean_scores) ** 2))

    df_effect = d
    df_error = (n - 1) * d
    ms_effect = ss_effect / df_effect
    ms_error = ss_error / df_error
    statistic = ms_effect / ms_error if ms_error > 0 else np.inf

    p_raw = float(f_dist.sf(statistic, df_effect, df_error))
    p_corrected = float(
        f_dist.sf(statistic, epsilon * df_effect,
                  epsilon * df_error)
    )

    eta_partial = (
        ss_effect / (ss_effect + ss_error)
        if ss_effect + ss_error > 0 else 0.0
    )

    return {
        "F": statistic,
        "df1": df_effect,
        "df2": df_error,
        "GG_epsilon": epsilon,
        "p_uncorrected": p_raw,
        "p_GG_corrected": p_corrected,
        "partial_eta_squared": eta_partial,
    }

results = []

for metric in METRICS:
    Y = np.full((n, a, b), np.nan)

    for r in rows:
        i = seed_index[int(r["seed"])]
        j = a_index[float(r["data_loss_probability"])]
        k = b_index[float(r["ack_loss_probability"])]
        Y[i, j, k] = float(r[metric])

    if not np.isfinite(Y).all():
        raise ValueError("Missing observations for metric: " + metric)

    # Data-loss main effect: average across ACK-loss levels.
    A_scores = Y.mean(axis=2) @ H_A.T

    # ACK-loss main effect: average across data-loss levels.
    B_scores = Y.mean(axis=1) @ H_B.T

    # Interaction: two-dimensional orthogonal contrasts.
    AB_scores = np.einsum("ai,nij,bj->nab", H_A, Y, H_B)
    AB_scores = AB_scores.reshape(n, (a - 1) * (b - 1))

    for effect, scores in [
        ("data_loss", A_scores),
        ("ack_loss", B_scores),
        ("interaction", AB_scores),
    ]:
        test = effect_test(scores)
        results.append({"metric": metric, "effect": effect, **test})

with OUTPUT.open("w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=list(results[0].keys()))
    writer.writeheader()
    writer.writerows(results)

print("PAIRED TWO-FACTOR REPEATED-MEASURES ANALYSIS")
print("Seeds:", n, "| Data-loss levels:", a, "| ACK-loss levels:", b)
print("Observations:", len(rows))
print("Sphericity correction: Greenhouse-Geisser")
print()

for r in results:
    print(
        "{} | {} | F({:.0f}, {:.0f})={:.4f} | "
        "GG epsilon={:.4f} | p(GG)={:.6g} | partial eta^2={:.5f}".format(
            r["metric"], r["effect"], r["df1"], r["df2"],
            r["F"], r["GG_epsilon"], r["p_GG_corrected"],
            r["partial_eta_squared"]
        )
    )

print("\nSaved:", OUTPUT)
