import json
import matplotlib.pyplot as plt
import numpy as np

# ─── LOAD DATA FROM eval_summary.json ─────────────────────────────────────────
with open("eval_summary.json", "r") as f:
    summary = json.load(f)

overall      = summary["overall"]
per_attack   = summary["per_attack_type"]

# ─── BUILD DATA ────────────────────────────────────────────────────────────────
attack_types = {**per_attack, "Overall": {
    "precision": overall["precision"],
    "recall":    overall["recall"],
    "f1":        overall["f1"]
}}

# ─── PLOT ──────────────────────────────────────────────────────────────────────
fig, ax = plt.subplots(figsize=(10, 6))
fig.suptitle("LLM-Based Intrusion Detection — Evaluation Results", fontsize=13, fontweight="bold")

atypes = list(attack_types.keys())
prec   = [attack_types[a]["precision"] for a in atypes]
rec    = [attack_types[a]["recall"]    for a in atypes]
f1     = [attack_types[a]["f1"]        for a in atypes]

x     = np.arange(len(atypes))
width = 0.25

bars1 = ax.bar(x - width, prec, width, label="Precision", color="#2E5090", alpha=0.85)
bars2 = ax.bar(x,          rec,  width, label="Recall",    color="#E07B39", alpha=0.85)
bars3 = ax.bar(x + width,  f1,   width, label="F1-Score",  color="#2E8B57", alpha=0.85)

ax.set_xlabel("Attack Type")
ax.set_ylabel("Score")
ax.set_xticks(x)
ax.set_xticklabels(atypes, fontsize=10)
ax.set_ylim(0, 1.15)
ax.legend()
ax.grid(axis="y", alpha=0.3)

for bar in [*bars1, *bars2, *bars3]:
    height = bar.get_height()
    ax.annotate(f"{height:.2f}",
                xy=(bar.get_x() + bar.get_width() / 2, height),
                xytext=(0, 3), textcoords="offset points",
                ha="center", va="bottom", fontsize=9)

plt.tight_layout()
plt.savefig("evaluation_results.png", dpi=150, bbox_inches="tight")
print("[+] Chart saved to evaluation_results.png")
plt.show()
