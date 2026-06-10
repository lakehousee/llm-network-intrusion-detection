import pandas as pd
import json
import sys
from pathlib import Path

# ─── CONFIG ───────────────────────────────────────────────────────────────────
# Columns we care about — CICIDS has 80+ columns, we only need these
RELEVANT_COLUMNS = [
    " Destination Port",
    " Flow Duration",
    " Total Fwd Packets",
    " Total Backward Packets",
    " Total Length of Fwd Packets",
    " Total Length of Bwd Packets",
    " Flow Bytes/s",
    " Flow Packets/s",
    " Flow IAT Mean",
    " Flow IAT Std",
    " Min Packet Length",
    " Max Packet Length",
    " Packet Length Mean",
    " Packet Length Std",
    " SYN Flag Count",
    " ACK Flag Count",
    " RST Flag Count",
    " FIN Flag Count",
    " Down/Up Ratio",
    " Average Packet Size",
    " Label"
]

# Attack labels we want to keep (drop BENIGN to focus on threats)
ATTACK_LABELS = [
    "DoS Hulk", "DoS GoldenEye", "DoS slowloris", "DoS Slowhttptest",
    "DDoS", "PortScan", "FTP-Patator", "SSH-Patator",
    "Bot", "Infiltration", "Web Attack - Brute Force",
    "Web Attack - XSS", "Web Attack - Sql Injection", "Heartbleed"
]

PROTOCOL_MAP = {0: "HOPOPT", 6: "TCP", 17: "UDP"}

# ─── FUNCTIONS ────────────────────────────────────────────────────────────────

def load_csv(filepath: str) -> pd.DataFrame:
    """Load CICIDS CSV, strip whitespace from column names."""
    print(f"[*] Loading: {filepath}")
    df = pd.read_csv(filepath, low_memory=False)
    df.columns = df.columns.str.strip()
    print(f"[*] Total records loaded: {len(df):,}")
    return df


def filter_attacks(df: pd.DataFrame) -> pd.DataFrame:
    """Keep 25 attack records and 25 BENIGN records for balanced evaluation."""
    df_attacks = df[df["Label"] != "BENIGN"].copy()
    df_benign  = df[df["Label"] == "BENIGN"].copy()
    
    df_attacks = df_attacks.sample(n=min(25, len(df_attacks)), random_state=99)
    df_benign  = df_benign.sample(n=min(25, len(df_benign)), random_state=99)
    
    result = pd.concat([df_attacks, df_benign]).sample(frac=1, random_state=99)
    
    print(f"[*] Attack records: {len(df_attacks)}")
    print(f"[*] BENIGN records: {len(df_benign)}")
    
    return result

def select_columns(df: pd.DataFrame) -> pd.DataFrame:
    """Select only relevant columns, handle missing ones gracefully."""
    available = [col for col in RELEVANT_COLUMNS if col.strip() in df.columns]
    missing = [col for col in RELEVANT_COLUMNS if col.strip() not in df.columns]
    if missing:
        print(f"[!] Warning: columns not found (skipping): {missing}")
    df = df[[col for col in df.columns if col in [c.strip() for c in available]]].copy()
    return df


def clean_data(df: pd.DataFrame) -> pd.DataFrame:
    """Remove rows with infinite or NaN values."""
    before = len(df)
    df.replace([float("inf"), float("-inf")], pd.NA, inplace=True)
    df.dropna(inplace=True)
    print(f"[*] Removed {before - len(df):,} rows with invalid values")
    return df


def normalize_record(row: pd.Series) -> dict:
    """Convert a single row into a clean JSON-ready dict."""
    record = {}
    for col in row.index:
        if col == "Label":
            record["label"] = str(row[col])
        else:
            try:
                record[col.lower().replace(" ", "_").replace("/", "_per_")] = round(float(row[col]), 2)
            except:
                record[col.lower().replace(" ", "_")] = str(row[col])
    return record


def parse_logs(filepath: str, sample_size: int = 50, output_file: str = "parsed_logs.json"):
    """Full pipeline: load → filter → clean → normalize → save."""
    
    # Load
    df = load_csv(filepath)
    
    # Select columns
    df = select_columns(df)
    
    # Filter attacks only
    df = filter_attacks(df)
    
    # Clean
    df = clean_data(df)
    
    # Sample
    if len(df) > sample_size:
        df_sample = df.sample(n=sample_size, random_state=99)
        print(f"[*] Sampled {sample_size} records for LLM processing")
    else:
        df_sample = df
        print(f"[*] Using all {len(df_sample)} records")
    
    # Normalize to JSON
    records = [normalize_record(row) for _, row in df_sample.iterrows()]
    
    # Save output
    output_path = Path(output_file)
    with open(output_path, "w") as f:
        json.dump(records, f, indent=2)
    
    print(f"\n[+] Done! Parsed {len(records)} records saved to: {output_path}")
    print(f"\n[*] Sample output (first 2 records):")
    for record in records[:2]:
        print(json.dumps(record, indent=2))
    
    return records


# ─── MAIN ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python parser.py <path_to_cicids_csv> [sample_size]")
        print("Example: python parser.py Wednesday-workingHours.pcap_ISCX.csv 50")
        sys.exit(1)
    
    csv_path = sys.argv[1]
    sample_size = int(sys.argv[2]) if len(sys.argv) > 2 else 50
    
    parse_logs(csv_path, sample_size=sample_size)
