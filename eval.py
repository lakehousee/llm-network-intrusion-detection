import json
from pathlib import Path
from collections import defaultdict

# ─── CONFIG ───────────────────────────────────────────────────────────────────
INPUT_FILE = "agent_results.json"

# CICIDS labels that count as attacks
ATTACK_LABELS = [
    "DoS Hulk", "DoS GoldenEye", "DoS slowloris", "DoS Slowhttptest",
    "DDoS", "PortScan", "FTP-Patator", "SSH-Patator",
    "Bot", "Infiltration", "Web Attack - Brute Force",
    "Web Attack - XSS", "Web Attack - Sql Injection", "Heartbleed"
]

# ─── FUNCTIONS ────────────────────────────────────────────────────────────────

def normalize_label(label: str) -> str:
    """Convert CICIDS label to ATTACK or BENIGN."""
    if label.upper() == "BENIGN":
        return "BENIGN"
    return "ATTACK"


def compute_metrics(tp, fp, fn) -> dict:
    """Compute precision, recall, F1 from counts."""
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall    = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1        = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    return {"precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3)}


def evaluate(input_file: str):
    """Load agent results and compute evaluation metrics."""
    
    with open(input_file, "r") as f:
        results = json.load(f)
    
    # Filter out errors
    valid = [r for r in results if r.get("classification") != "ERROR"]
    print(f"[*] Evaluating {len(valid)} valid results ({len(results) - len(valid)} errors skipped)\n")
    
    # ── Overall binary classification ──────────────────────────────────────────
    tp = fp = tn = fn = 0
    
    for r in valid:
        gt  = normalize_label(r["ground_truth"])
        pred = r["classification"].upper()
        
        if gt == "ATTACK" and pred == "ATTACK":
            tp += 1
        elif gt == "BENIGN" and pred == "ATTACK":
            fp += 1
        elif gt == "BENIGN" and pred == "BENIGN":
            tn += 1
        elif gt == "ATTACK" and pred == "BENIGN":
            fn += 1
    
    overall = compute_metrics(tp, fp, fn)
    accuracy = (tp + tn) / len(valid) if valid else 0
    
    print("=" * 55)
    print("  OVERALL BINARY CLASSIFICATION (Attack vs Benign)")
    print("=" * 55)
    print(f"  True Positives  (TP): {tp}")
    print(f"  False Positives (FP): {fp}")
    print(f"  True Negatives  (TN): {tn}")
    print(f"  False Negatives (FN): {fn}")
    print(f"  Accuracy:   {accuracy:.3f}")
    print(f"  Precision:  {overall['precision']}")
    print(f"  Recall:     {overall['recall']}")
    print(f"  F1-Score:   {overall['f1']}")
    
    # ── Per attack type breakdown ──────────────────────────────────────────────
    attack_counts = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    
    for r in valid:
        gt_label = r["ground_truth"]
        pred     = r["classification"].upper()
        
        if gt_label != "BENIGN":
            if pred == "ATTACK":
                attack_counts[gt_label]["tp"] += 1
            else:
                attack_counts[gt_label]["fn"] += 1
    
    if attack_counts:
        print("\n" + "=" * 55)
        print("  PER ATTACK TYPE BREAKDOWN")
        print("=" * 55)
        print(f"  {'Attack Type':<30} {'Prec':>6} {'Rec':>6} {'F1':>6}")
        print(f"  {'-'*30} {'-'*6} {'-'*6} {'-'*6}")
        
        for attack_type, counts in sorted(attack_counts.items()):
            m = compute_metrics(counts["tp"], counts["fp"], counts["fn"])
            print(f"  {attack_type:<30} {m['precision']:>6} {m['recall']:>6} {m['f1']:>6}")
    
    # ── Sample predictions ─────────────────────────────────────────────────────
    print("\n" + "=" * 55)
    print("  SAMPLE PREDICTIONS (first 5)")
    print("=" * 55)
    for r in valid[:5]:
        gt   = r["ground_truth"]
        pred = r["classification"]
        match = "✓" if normalize_label(gt) == pred.upper() else "✗"
        print(f"  {match} GT: {gt:<25} → LLM: {pred} ({r.get('attack_type', '?')})")
    
    # ── Save summary ───────────────────────────────────────────────────────────
    summary = {
        "total_records": len(valid),
        "overall": {**overall, "accuracy": round(accuracy, 3)},
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "per_attack_type": {
            k: compute_metrics(v["tp"], v["fp"], v["fn"])
            for k, v in attack_counts.items()
        }
    }
    
    with open("eval_summary.json", "w") as f:
        json.dump(summary, f, indent=2)
    
    print(f"\n[+] Summary saved to eval_summary.json")


# ─── MAIN ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    evaluate(INPUT_FILE)
