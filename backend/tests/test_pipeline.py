"""Smoke test: python -m pytest backend/tests  (run from backend/)"""
from app.ml.api_preprocessing import parse_log, detect_combos
from app.ml.malware_classifier import classify
from app.ml.apt_attribution import attribute

INJ = "OpenProcess VirtualAllocEx WriteProcessMemory CreateRemoteThread InternetOpenA HttpSendRequestA RegSetValueExW"
BEN = "CreateFileW ReadFile WriteFile CloseHandle RegQueryValueExW GetSystemInfo"


def test_injection_flagged():
    calls = parse_log(INJ)
    assert detect_combos(calls)
    assert classify(calls)["label"] in ("malicious", "suspicious")
    assert attribute(calls)[0]["similarity"] > 0


def test_benign_low():
    assert classify(parse_log(BEN))["malicious_probability"] < 0.65
