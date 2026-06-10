import json
import requests
import chromadb
from sentence_transformers import SentenceTransformer

# ─── CONFIG ───────────────────────────────────────────────────────────────────
MITRE_URL   = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
DB_PATH     = "./mitre_chroma_db"
COLLECTION  = "mitre_attack"
MODEL_NAME  = "all-MiniLM-L6-v2"  # Small, fast embedding model

# ─── SETUP ────────────────────────────────────────────────────────────────────

def download_mitre_techniques() -> list:
    """Download MITRE ATT&CK enterprise techniques from GitHub."""
    print("[*] Downloading MITRE ATT&CK data...")
    response = requests.get(MITRE_URL, timeout=60)
    response.raise_for_status()
    data = response.json()

    techniques = []
    for obj in data.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        # Get technique ID (e.g. T1498)
        technique_id = ""
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                technique_id = ref.get("external_id", "")
                break

        name        = obj.get("name", "")
        description = obj.get("description", "")[:500]  # Truncate long descriptions
        tactics     = [p.get("phase_name", "") for p in obj.get("kill_chain_phases", [])]

        if technique_id and name and description:
            techniques.append({
                "id":          technique_id,
                "name":        name,
                "description": description,
                "tactics":     ", ".join(tactics)
            })

    print(f"[*] Found {len(techniques)} techniques")
    return techniques


def build_vector_db(techniques: list):
    """Build ChromaDB vector database from MITRE techniques."""
    print("[*] Building vector database...")

    model  = SentenceTransformer(MODEL_NAME)
    client = chromadb.PersistentClient(path=DB_PATH)

    # Delete existing collection if it exists
    try:
        client.delete_collection(COLLECTION)
    except:
        pass

    collection = client.create_collection(COLLECTION)

    # Build documents, embeddings and metadata
    documents = []
    embeddings = []
    metadatas  = []
    ids        = []

    for i, tech in enumerate(techniques):
        doc = f"{tech['id']} - {tech['name']}: {tech['description']}"
        documents.append(doc)
        embeddings.append(model.encode(doc).tolist())
        metadatas.append({
            "technique_id": tech["id"],
            "name":         tech["name"],
            "tactics":      tech["tactics"]
        })
        ids.append(f"tech_{i}")

    collection.add(
        documents=documents,
        embeddings=embeddings,
        metadatas=metadatas,
        ids=ids
    )

    print(f"[+] Vector database built with {len(documents)} entries at: {DB_PATH}")


def setup():
    """Download MITRE data and build vector DB. Run once."""
    techniques = download_mitre_techniques()
    build_vector_db(techniques)
    print("[+] RAG setup complete!")


# ─── QUERY ────────────────────────────────────────────────────────────────────

def query_mitre(record: dict, n_results: int = 3) -> str:
    """
    Query MITRE ATT&CK database for techniques relevant to a flow record.
    Returns a formatted string to inject into the LLM prompt.
    """
    model  = SentenceTransformer(MODEL_NAME)
    client = chromadb.PersistentClient(path=DB_PATH)

    try:
        collection = client.get_collection(COLLECTION)
    except:
        print("[!] Vector DB not found. Run rag.py first to build it.")
        return ""

    # Build query from record features
    query = (
        f"network intrusion attack "
        f"destination port {record.get('destination_port', '')} "
        f"packets per second {record.get('flow_packets_per_sec', '')} "
        f"SYN flags {record.get('SYN Flag Count', record.get('syn_flag_count', ''))} "
        f"flow duration {record.get('flow_duration_ms', '')}"
    )

    embedding = model.encode(query).tolist()
    results   = collection.query(query_embeddings=[embedding], n_results=n_results)

    # Format results for prompt injection
    context_lines = []
    for doc, meta in zip(results["documents"][0], results["metadatas"][0]):
        context_lines.append(
            f"- {meta['technique_id']} ({meta['name']}, tactics: {meta['tactics']})"
        )

    if not context_lines:
        return ""

    return "Potentially relevant MITRE ATT&CK techniques:\n" + "\n".join(context_lines)


# ─── MAIN ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    setup()
