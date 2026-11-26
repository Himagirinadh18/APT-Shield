"""Windows API knowledge base + log parsing/normalisation."""
import json, re
from collections import Counter

CATEGORIES = ["process", "file", "registry", "memory", "network", "crypto", "evasion", "system"]

# name: (category, description, MITRE technique id or None, risk weight 0-5)
API_DB = {
    "CreateProcess": ("process", "Spawns a new process; common for launching payloads.", "T1106", 2),
    "CreateRemoteThread": ("process", "Starts a thread inside another process; classic code-injection primitive.", "T1055", 5),
    "OpenProcess": ("process", "Obtains a handle to another process.", "T1055", 2),
    "TerminateProcess": ("process", "Terminates a process (e.g. security tools).", None, 1),
    "ShellExecute": ("process", "Executes a file/command through the shell.", "T1106", 2),
    "WinExec": ("process", "Legacy command execution API.", "T1106", 2),
    "WriteProcessMemory": ("memory", "Writes into another process' memory; used for injection.", "T1055", 5),
    "VirtualAlloc": ("memory", "Allocates memory; may hold unpacked shellcode.", "T1055", 2),
    "VirtualAllocEx": ("memory", "Allocates memory inside a remote process.", "T1055", 4),
    "VirtualProtect": ("memory", "Changes page protections (e.g. to RWX).", "T1055", 3),
    "HeapAlloc": ("memory", "Normal heap allocation.", None, 0),
    "CreateFile": ("file", "Opens/creates a file or device.", None, 0),
    "ReadFile": ("file", "Reads data from a file.", None, 0),
    "WriteFile": ("file", "Writes data to a file.", None, 1),
    "DeleteFile": ("file", "Deletes a file (possible artefact removal).", "T1070.004", 2),
    "FindFirstFile": ("file", "Enumerates files; used in discovery and ransomware.", "T1083", 1),
    "CopyFile": ("file", "Copies a file (e.g. self-replication to persistence path).", None, 1),
    "CloseHandle": ("file", "Closes a handle.", None, 0),
    "RegOpenKey": ("registry", "Opens a registry key.", None, 0),
    "RegQueryValue": ("registry", "Reads a registry value.", None, 0),
    "RegSetValue": ("registry", "Writes a registry value; used for Run-key persistence.", "T1547.001", 3),
    "RegCreateKey": ("registry", "Creates a registry key.", "T1112", 2),
    "RegDeleteKey": ("registry", "Deletes a registry key.", "T1112", 2),
    "InternetOpen": ("network", "Initialises WinINet; precedes C2/download traffic.", "T1071.001", 2),
    "InternetConnect": ("network", "Connects to a remote server.", "T1071.001", 2),
    "HttpSendRequest": ("network", "Sends an HTTP request.", "T1071.001", 2),
    "InternetReadFile": ("network", "Reads data from an internet resource.", "T1105", 2),
    "URLDownloadToFile": ("network", "Downloads a remote file to disk.", "T1105", 4),
    "socket": ("network", "Creates a network socket.", "T1095", 2),
    "connect": ("network", "Connects a socket.", "T1095", 2),
    "send": ("network", "Sends data on a socket.", None, 1),
    "recv": ("network", "Receives data on a socket.", None, 1),
    "CryptEncrypt": ("crypto", "Encrypts data; ransomware indicator when paired with file loops.", "T1486", 4),
    "CryptAcquireContext": ("crypto", "Acquires a crypto provider.", None, 1),
    "CryptGenKey": ("crypto", "Generates a crypto key.", None, 1),
    "IsDebuggerPresent": ("evasion", "Anti-debugging check.", "T1622", 3),
    "Sleep": ("evasion", "Delay; may be used for sandbox evasion.", "T1497", 1),
    "GetTickCount": ("evasion", "Timing check; may detect analysis.", "T1497", 1),
    "AdjustTokenPrivileges": ("system", "Enables privileges (e.g. SeDebugPrivilege).", "T1134", 4),
    "OpenProcessToken": ("system", "Opens a process access token.", "T1134", 2),
    "CreateService": ("system", "Creates a Windows service (persistence).", "T1543.003", 4),
    "StartService": ("system", "Starts a Windows service.", "T1543.003", 2),
    "LoadLibrary": ("system", "Loads a DLL.", "T1129", 1),
    "GetProcAddress": ("system", "Resolves an API address dynamically.", "T1106", 1),
    "GetModuleHandle": ("system", "Gets a loaded module handle.", None, 0),
    "GetSystemInfo": ("system", "Reads system information.", "T1082", 0),
    "GetComputerName": ("system", "Reads the host name.", "T1082", 1),
    "SetWindowsHookEx": ("system", "Installs a hook (keylogging).", "T1056.001", 4),
    "GetAsyncKeyState": ("system", "Polls key state (keylogging).", "T1056.001", 3),
}

TECH_NAMES = {
    "T1055": "Process Injection", "T1106": "Native API", "T1547.001": "Registry Run Keys / Startup Folder",
    "T1071.001": "Web Protocols (C2)", "T1105": "Ingress Tool Transfer", "T1095": "Non-Application Layer Protocol",
    "T1486": "Data Encrypted for Impact", "T1622": "Debugger Evasion", "T1497": "Virtualization/Sandbox Evasion",
    "T1134": "Access Token Manipulation", "T1543.003": "Windows Service", "T1070.004": "File Deletion",
    "T1083": "File and Directory Discovery", "T1082": "System Information Discovery", "T1112": "Modify Registry",
    "T1056.001": "Keylogging", "T1129": "Shared Modules",
}

COMBOS = [
    ("Remote process injection", {"OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"}, "high", "T1055",
     "Allocates memory in another process, writes into it and starts a thread there."),
    ("Injection (partial)", {"WriteProcessMemory", "CreateRemoteThread"}, "high", "T1055", "Write + remote thread creation."),
    ("Registry persistence", {"RegSetValue", "CopyFile", "CreateProcess"}, "medium", "T1547.001",
     "Copies itself, sets a registry value and launches a process."),
    ("Service persistence", {"CreateService", "StartService"}, "medium", "T1543.003", "Installs and starts a service."),
    ("Downloader / dropper", {"URLDownloadToFile", "CreateProcess"}, "high", "T1105", "Downloads a file then executes a process."),
    ("C2 beaconing pattern", {"InternetOpen", "InternetConnect", "HttpSendRequest"}, "medium", "T1071.001", "Full HTTP client sequence."),
    ("Ransomware-like encryption", {"FindFirstFile", "ReadFile", "CryptEncrypt", "WriteFile", "DeleteFile"}, "high", "T1486",
     "Enumerates files, encrypts content, rewrites and deletes originals."),
    ("Anti-analysis + privilege escalation", {"IsDebuggerPresent", "AdjustTokenPrivileges"}, "medium", "T1622",
     "Checks for debuggers and enables privileges."),
    ("Keylogging + exfiltration", {"SetWindowsHookEx", "GetAsyncKeyState", "HttpSendRequest"}, "high", "T1056.001",
     "Captures keystrokes and sends HTTP data."),
]

_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{1,60}$")


def normalize(name: str) -> str:
    n = str(name).strip()
    for cand in (n, n[:-1] if n[-1:] in ("A", "W") else n):
        if cand in API_DB:
            return cand
    return n


def info(name: str) -> dict:
    cat, desc, tech, w = API_DB.get(name, ("system", "Unrecognised API (not in knowledge base).", None, 0))
    return {"category": cat, "description": desc, "technique": tech, "weight": w}


def parse_log(text: str, limit: int = 5000) -> list:
    """Accepts JSON list/dict, or text with one API per line / comma separated."""
    names = []
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            obj = obj.get("api_calls") or obj.get("calls") or []
        for it in obj:
            if isinstance(it, dict):
                it = it.get("api") or it.get("name") or it.get("function")
            if isinstance(it, str):
                names.append(it)
    except (ValueError, TypeError):
        for line in text.splitlines():
            if line.strip().startswith("#"):
                continue
            names += [t for t in re.split(r"[\s,;]+", line) if t]
    out = [normalize(n) for n in names if _NAME.match(str(n).strip())]
    return out[:limit]


def summarize(calls: list) -> dict:
    counts = Counter(calls)
    seq = [{"index": i, "api": a, **info(a)} for i, a in enumerate(calls[:300])]
    cats = Counter(info(a)["category"] for a in calls)
    return {"total": len(calls), "unique": len(counts), "sequence": seq,
            "counts": dict(counts.most_common()), "categories": dict(cats)}


def detect_combos(calls: list) -> list:
    present = set(calls)
    return [{"name": n, "apis": sorted(s), "severity": sev, "technique": t, "technique_name": TECH_NAMES.get(t, t),
             "description": d} for n, s, sev, t, d in COMBOS if s <= present]
