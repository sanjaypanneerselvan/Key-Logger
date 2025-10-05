
import psutil, os, time, json, hashlib
from datetime import datetime
HERE = os.path.dirname(__file__)
SIG_FILE = os.path.join(HERE, "signatures.json")
with open(SIG_FILE, 'r') as f:
    sig = json.load(f)

KEYWORDS = sig.get("suspicious_name_keywords", [])
TEMP_PATHS = sig.get("temp_paths", [])
YARA_PATTERNS = sig.get("yara_like_patterns", [])
KNOWN_HASHES = set(sig.get("known_bad_hashes", []))
RECENT_SECONDS = sig.get("recent_seconds_threshold", 7*24*3600)

def sha256_of_file(path):
    try:
        h = hashlib.sha256()
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(8192), b''):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None

def score_process(pinfo):
    score = 0
    reasons = []
    name = (pinfo.get('name') or "").lower()
    exe = (pinfo.get('exe') or "") or ""
    exe_l = exe.lower()
    cmdline = " ".join(pinfo.get('cmdline') or []).lower()

    for kw in KEYWORDS:
        if kw in name or kw in exe_l or kw in cmdline:
            score += 3
            reasons.append(f"contains keyword '{kw}'")
            break

    for pat in YARA_PATTERNS:
        pat_l = pat.lower()
        if pat_l in cmdline or pat_l in exe_l:
            score += 2
            reasons.append(f"matches pattern '{pat}'")
            break

    for t in TEMP_PATHS:
        if t.lower() in exe_l:
            score += 1
            reasons.append(f"executable in temp path '{t}'")
            break

    if len(name) <= 3 and name.isalnum():
        score += 1
        reasons.append("short process name")

    ctime = pinfo.get('create_time')
    if ctime:
        age = time.time() - ctime
        if age <= RECENT_SECONDS:
            score += 1
            reasons.append(f"recent process (created {int(age)}s ago)")

    if not pinfo.get('cmdline') and not pinfo.get('exe'):
        score += 1
        reasons.append("no cmdline & no exe path")

    exe_path = pinfo.get('exe') or ''
    if exe_path and os.path.isfile(exe_path):
        h = sha256_of_file(exe_path)
        if h and h in KNOWN_HASHES:
            score += 5
            reasons.append(f"known-bad hash {h[:12]}...")

    return score, reasons

def scan_processes(limit=None):
    results = []
    for proc in psutil.process_iter(attrs=['pid','name','exe','cmdline','username','create_time']):
        try:
            info = proc.info
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        pid = info.get('pid')
        score, reasons = score_process(info)
        entry = {
            'pid': pid,
            'name': info.get('name'),
            'exe': info.get('exe'),
            'cmdline': info.get('cmdline'),
            'username': info.get('username'),
            'create_time': info.get('create_time'),
            'score': score,
            'reasons': reasons
        }
        results.append(entry)
    results.sort(key=lambda r: r['score'], reverse=True)
    if limit:
        return results[:limit]
    return results

def human_time(ts):
    if not ts:
        return 'N/A'
    return datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S')

if __name__ == '__main__':
    r = scan_processes(50)
    for e in r:
        print(e)
