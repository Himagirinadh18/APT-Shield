import hashlib, json
from pathlib import Path

PATH = Path(__file__).resolve().parents[3] / "datasets" / "sample_threat_intelligence" / "threat_intel.json"


def load_intel() -> dict:
    d = json.loads(PATH.read_text())
    for ioc in d["iocs"]:
        if ioc["type"] == "sha256":  # deterministic placeholder hashes of labels, NOT real malware hashes
            ioc["value"] = hashlib.sha256(ioc["value"].encode()).hexdigest()
    d["source"] = "SAMPLE data shipped with the project (no external feed configured)"
    return d
