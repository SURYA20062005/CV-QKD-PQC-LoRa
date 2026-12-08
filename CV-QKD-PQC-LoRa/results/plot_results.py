import csv
import math
import statistics
import sys
from pathlib import Path
import matplotlib.pyplot as plt

def plot(paths, fields, title, filename):
    means, errors, labels = [], [], []
    for path, field, label in zip(paths, fields, ("Alice", "Bob")):
        with open(path, newline="") as f:
            values = []
            for row in csv.DictReader(f):
                try:
                    v = float(row[field])
                    if math.isfinite(v):
                        values.append(v)
                except (KeyError, ValueError, TypeError):
                    continue
        if not values:
            raise ValueError(f"No valid measurements for {field} in {path}")
        means.append(statistics.mean(values))
        errors.append(statistics.stdev(values) if len(values) > 1 else 0)
        labels.append(f"{label} (n={len(values)})")
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.bar(labels, means, yerr=errors, capsize=5)
    ax.set_ylabel("Time (s)")
    ax.set_title(title)
    fig.tight_layout()
    fig.savefig(Path(__file__).parent / filename, dpi=180)
    plt.close(fig)

if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Usage: python results/plot_results.py ALICE.csv BOB.csv")
    plot(sys.argv[1:], ["handshake_alice_full_s", "handshake_bob_full_s"], "Local handshake intervals (different start points)", "handshake_performance.png")
    plot(sys.argv[1:], ["postprocessing_wall_s"] * 2, "Local post-processing time", "post_processing_performance.png")
