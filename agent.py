import json
import requests
import time
from rag import query_mitre

# ─── CONFIG ───────────────────────────────────────────────────────────────────
OLLAMA_URL = "https://tw-07.access.glows.ai:26712"
TOKEN      = "ZC8ReI1j71"
MODEL      = "gpt-oss:20b"



INPUT_FILE  = "parsed_logs.json"
OUTPUT_FILE = "agent_results.json"

# ─── SYSTEM PROMPT ────────────────────────────────────────────────────────────
SYSTEM_PROMPT = """You are a cybersecurity analyst specialized in CICIDS-2017 network intrusion detection.
Your task is to analyze a single network flow record and classify it as either ATTACK or BENIGN.
Evaluate all provided features and determine whether the observed behavior is consistent with normal network traffic or with one of the following attack categories:
- DoS
- DDoS
- PortScan
- BruteForce

Classification Guidelines:
DoS:
- Extremely high packet or byte rates.
- Strong asymmetry between forward and backward traffic.
- Burst-like traffic patterns.
- Excessive requests targeting a service.

DDoS:
- Similar characteristics to DoS but with exceptionally high traffic volume and packet rates.
- Indicators of large-scale flooding behavior.

PortScan:
- Very short-duration flows.
- Low payload volume.
- SYN-heavy or RST-heavy traffic.
- Many connection attempts with limited bidirectional communication.

BruteForce:
- Repetitive short authentication-related sessions.
- Repeated connection attempts.
- Moderate traffic rates but recurring connection patterns.

Benign:
- Balanced bidirectional communication.
- Reasonable packet and byte rates.
- Typical TCP flag behavior.
- Normal packet sizes and timing characteristics.

Decision Rules:
1. Use all provided features including MITRE ATT&CK context if provided.
2. Do not assume values for missing features.
3. Base reasoning only on observed data.
4. Do not invent attack indicators.
5. If evidence is weak, contradictory, or insufficient, classify as BENIGN.
6. Assign severity according to confidence and potential impact.

EXAMPLES from real CICIDS-2017 data:

# DoS slowloris
Input: {"destination_port": 80, "flow_duration": 3001583, "total_fwd_packets": 3, "total_backward_packets": 0, "flow_bytes_per_s": 0.0, "flow_packets_per_s": 1.0, "flow_iat_mean": 1500791.5}
Output: {"classification": "ATTACK", "severity": "HIGH", "attack_type": "DoS", "reasoning": "Very long duration with only 3 forward packets and no response — classic slowloris connection-holding pattern."}

# DoS Hulk (burst)
Input: {"destination_port": 80, "flow_duration": 3, "total_fwd_packets": 2, "total_backward_packets": 0, "flow_bytes_per_s": 0.0, "flow_packets_per_s": 666666.67, "average_packet_size": 0.0}
Output: {"classification": "ATTACK", "severity": "HIGH", "attack_type": "DoS", "reasoning": "Extremely high packet rate over near-zero duration with no backward traffic and no payload — DoS burst flood."}

# DoS Hulk (asymmetric)
Input: {"destination_port": 80, "flow_duration": 2798, "total_fwd_packets": 3, "total_backward_packets": 6, "flow_bytes_per_s": 4267691.21, "flow_packets_per_s": 3216.58, "total_length_of_bwd_packets": 11595}
Output: {"classification": "ATTACK", "severity": "HIGH", "attack_type": "DoS", "reasoning": "Extremely high byte and packet rate with disproportionately large backward payload — DoS flood pattern."}

# DoS GoldenEye
Input: {"destination_port": 80, "flow_duration": 10371887, "total_fwd_packets": 8, "total_backward_packets": 5, "flow_bytes_per_s": 1173.85, "flow_packets_per_s": 1.25, "total_length_of_bwd_packets": 11632, "packet_length_mean": 869.64}
Output: {"classification": "ATTACK", "severity": "LOW", "attack_type": "DoS", "reasoning": "Long-duration HTTP flow with asymmetric byte distribution and large backward payload — GoldenEye slow HTTP attack."}

# BENIGN
Input: {"destination_port": 80, "flow_duration": 116033393, "total_fwd_packets": 18, "total_backward_packets": 16, "flow_bytes_per_s": 32.6, "flow_packets_per_s": 0.29, "packet_length_mean": 108.09}
Output: {"classification": "BENIGN", "severity": "LOW", "attack_type": "None", "reasoning": "Balanced bidirectional flow with very low packet rate and normal packet sizes — typical HTTP browsing."}


Return ONLY a valid JSON object:
{
  "classification": "ATTACK" | "BENIGN",
  "severity": "LOW" | "MEDIUM" | "HIGH" | "CRITICAL",
  "attack_type": "DoS" | "DDoS" | "PortScan" | "BruteForce" | "None",
  "reasoning": "One concise sentence referencing the observed flow characteristics."
}"""

# ─── FUNCTIONS ────────────────────────────────────────────────────────────────

def call_ollama(record: dict, mitre_context: str) -> dict:
    user_message = f"Analyze this network flow record:\n{json.dumps(record, indent=2)}"

    if mitre_context:
        user_message += f"\n\n{mitre_context}"

    headers = {
        "Authorization": f"Bearer {TOKEN}",
        "Content-Type": "application/json"
    }

    payload = {
        "model": MODEL,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user",   "content": user_message}
        ],
        "stream": False,
        "options": {"temperature": 0}
    }

    response = requests.post(
        f"{OLLAMA_URL}/api/chat",
        json=payload,
        headers=headers,
        timeout=60
    )
    response.raise_for_status()

    raw_text = response.json()["message"]["content"].strip()

    if raw_text.startswith("```"):
        raw_text = raw_text.split("```")[1]
        if raw_text.startswith("json"):
            raw_text = raw_text[4:]

    return json.loads(raw_text)


def run_pipeline(input_file: str, output_file: str):
    with open(input_file, "r") as f:
        records = json.load(f)

    print(f"[*] Loaded {len(records)} records from {input_file}")
    print(f"[*] Sending to model: {MODEL} at {OLLAMA_URL}")
    print(f"[*] RAG enabled: MITRE ATT&CK context will be injected\n")

    results = []
    errors  = 0

    for i, record in enumerate(records):
        print(f"[{i+1}/{len(records)}] Processing (label: {record.get('label', '?')})...", end=" ")

        try:
            # Query MITRE ATT&CK for relevant techniques
            mitre_context = query_mitre(record, n_results=2)

            llm_output = call_ollama(record, mitre_context)
            result = {
                "record_id":      i,
                "ground_truth":   record.get("label", "UNKNOWN"),
                "classification": llm_output.get("classification", "UNKNOWN"),
                "severity":       llm_output.get("severity", "UNKNOWN"),
                "attack_type":    llm_output.get("attack_type", "UNKNOWN"),
                "reasoning":      llm_output.get("reasoning", ""),
                "mitre_context":  mitre_context,
                "input_record":   record
            }
            results.append(result)
            print(f"→ {llm_output.get('classification')} ({llm_output.get('attack_type')})")

        except Exception as e:
            print(f"→ ERROR: {e}")
            errors += 1
            results.append({
                "record_id":      i,
                "ground_truth":   record.get("label", "UNKNOWN"),
                "classification": "ERROR",
                "error":          str(e),
                "input_record":   record
            })

        time.sleep(0.5)

    with open(output_file, "w") as f:
        json.dump(results, f, indent=2)

    print(f"\n[+] Done! {len(results) - errors} successful, {errors} errors")
    print(f"[+] Results saved to: {output_file}")


# ─── MAIN ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    run_pipeline(INPUT_FILE, OUTPUT_FILE)
