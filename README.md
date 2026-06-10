# LLM-Powered Network Intrusion Detection

A proof-of-concept pipeline for LLM-based network intrusion detection using the CICIDS-2017 dataset, MITRE ATT&CK RAG, and few-shot prompting. Achieves **F1 = 0.920** without any task-specific fine-tuning.

> Course Project — LLM Applications in Cybersecurity | June 2026

---

## Results

| Configuration | Precision | Recall | F1 |
|---|---|---|---|
| Prompt 1 — Baseline (8 features) | 1.000 | 0.380 | 0.551 |
| Prompt 2 — Attack-Biased | 0.500 | 1.000 | 0.667 |
| Prompt 3 + RAG (8 features) | 0.833 | 0.400 | 0.541 |
| Prompt 3 + RAG (20 features) | 1.000 | 0.480 | 0.649 |
| **Prompt 3 + RAG + Few-Shot (20 features)** | **0.920** | **0.920** | **0.920** |

Per attack type (final configuration):

| Attack Type | Precision | Recall | F1 |
|---|---|---|---|
| DoS slowloris | 1.000 | 1.000 | 1.000 |
| DoS GoldenEye | 1.000 | 1.000 | 1.000 |
| DoS Hulk | 1.000 | 0.905 | 0.950 |

---

## System Architecture

```
CICIDS-2017 CSV
      ↓ parser.py       — feature selection, normalization, balanced sampling
parsed_logs.json
      ↓ agent.py        — RAG context retrieval + LLM inference via Ollama
agent_results.json
      ↓ eval.py         — precision / recall / F1 evaluation
eval_summary.json
      ↓ visualize.py    — bar chart generation
evaluation_results.png
```

---

## Requirements

- Python 3.10+
- [Ollama](https://ollama.ai/) with `gpt-oss:20b` (or any compatible model)
- [CICIDS-2017 Dataset](https://www.unb.ca/cic/datasets/ids-2017.html) — download `MachineLearningCSV.zip`
- GPU instance recommended (tested on NVIDIA RTX 4090 via [glow.ai](https://glows.ai))

```bash
pip install pandas chromadb sentence-transformers requests matplotlib
```

---

## Usage

### 1. Build MITRE ATT&CK vector database (run once)
```bash
python rag.py
```

### 2. Parse CICIDS logs
```bash
python parser.py Wednesday-workingHours.pcap_ISCX.csv 50
```

### 3. Run LLM classification
Edit `OLLAMA_URL` and `TOKEN` in `agent.py` to match your Ollama instance, then:
```bash
python agent.py
```

### 4. Evaluate results
```bash
python eval.py
python visualize.py
```

---

## Configuration

In `agent.py`:

```python
OLLAMA_URL = "https://your-ollama-instance:port"
TOKEN      = "your-token"
MODEL      = "gpt-oss:20b"
```

In `parser.py`, change `random_state` to sample different records:

```python
df_attacks = df_attacks.sample(n=25, random_state=42)
df_benign  = df_benign.sample(n=25, random_state=42)
```

---

## File Structure

```
├── parser.py           # Log preprocessing and feature selection
├── rag.py              # MITRE ATT&CK vector database (ChromaDB)
├── agent.py            # LLM classification pipeline
├── eval.py             # Evaluation metrics
├── visualize.py        # Results visualization
├── parsed_logs.json    # Parser output (generated)
├── agent_results.json  # Agent output (generated)
├── eval_summary.json   # Evaluation summary (generated)
└── evaluation_results.png  # Chart (generated)
```

---

## References

- Akhtar, S., Khan, S., & Parkinson, S. (2025). LLM-based event log analysis techniques: A survey. arXiv:2502.00677.
- Kong, W. et al. (2026). Large language models as explainable cyberattack detectors for energy industrial control systems. ACM EnergySP 2026. arXiv:2604.26079.
- Jelodar, H. et al. (2026). Large language model (LLM) for software security. Journal of Information Security and Applications.
- Canadian Institute for Cybersecurity. (2017). CICIDS-2017 Dataset. https://www.unb.ca/cic/datasets/ids-2017.html
- MITRE Corporation. (2024). ATT&CK. https://attack.mitre.org/
