"""
Download patch files for every unique commit hash found by scan_linux_cves.py.

Reads:  cve_patch_index.json
Writes: downloaded_patches/<hash>.patch  (one file per unique commit)
        download_manifest.json           (status of every hash + per-CVE rollup)

Idempotent: re-running skips hashes that already have a valid patch file on disk.
"""
import json
import sys
import time
import urllib.request
import urllib.error
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

INDEX_FILE = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(r"G:\CVE_automation\cve_patch_index.json")
PATCH_DIR = Path(r"G:\CVE_automation\downloaded_patches")
MANIFEST_FILE = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(r"G:\CVE_automation\download_manifest.json")

MAX_WORKERS = 20
TIMEOUT = 15
MAX_RETRIES = 2
USER_AGENT = "cve-patch-fetcher/1.0 (+linux-5.4 CVE automation)"

GITHUB_FALLBACK = "https://github.com/torvalds/linux/commit/{hash}.patch"


def looks_like_patch(content: bytes) -> bool:
    if not content:
        return False
    head = content[:4000]
    return b"diff --git" in head or b"\ndiff -" in head or head.startswith(b"From ")


def fetch(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return resp.status, resp.read()


def download_one(h: str, primary_url: str, source: str):
    """Try primary URL, then github fallback if not already github. Returns result dict."""
    dest = PATCH_DIR / f"{h}.patch"
    if dest.exists() and dest.stat().st_size > 0:
        return {"hash": h, "status": "already_downloaded", "file": str(dest)}

    attempts = []
    urls_to_try = [(primary_url, source)]
    if source != "github.com":
        urls_to_try.append((GITHUB_FALLBACK.format(hash=h), "github.com_fallback"))

    for url, src in urls_to_try:
        last_err = None
        for attempt in range(1, MAX_RETRIES + 1):
            try:
                status, content = fetch(url)
                if status == 200 and looks_like_patch(content):
                    dest.write_bytes(content)
                    return {"hash": h, "status": "downloaded", "source_used": src,
                             "url": url, "file": str(dest), "bytes": len(content)}
                else:
                    last_err = f"http {status}, not a valid patch body"
                    break
            except urllib.error.HTTPError as e:
                last_err = f"HTTPError {e.code}"
                if e.code in (404, 400):
                    break
                time.sleep(1.5 * attempt)
            except Exception as e:
                last_err = str(e)
                time.sleep(1.5 * attempt)
        attempts.append({"url": url, "source": src, "error": last_err})

    return {"hash": h, "status": "failed", "attempts": attempts}


def main():
    data = json.loads(INDEX_FILE.read_text(encoding="utf-8"))
    PATCH_DIR.mkdir(parents=True, exist_ok=True)

    # Build a global, deduped map of hash -> best candidate (prefer git.kernel.org)
    hash_map = {}
    hash_to_cves = {}
    for cve in data["cves"]:
        for cand in cve["patch_candidates"]:
            h = cand["hash"]
            hash_to_cves.setdefault(h, []).append(cve["cve_id"])
            if h not in hash_map or (hash_map[h]["source"] != "git.kernel.org" and cand["source"] == "git.kernel.org"):
                hash_map[h] = cand

    total = len(hash_map)
    print(f"{total} unique commit hashes to fetch (worker pool={MAX_WORKERS})")

    results = {}
    done = 0
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        futures = {
            pool.submit(download_one, h, cand["patch_url"], cand["source"]): h
            for h, cand in hash_map.items()
        }
        for fut in as_completed(futures):
            r = fut.result()
            results[r["hash"]] = r
            done += 1
            if done % 500 == 0:
                print(f"  {done}/{total} processed...")

    status_counts = {}
    for r in results.values():
        status_counts[r["status"]] = status_counts.get(r["status"], 0) + 1
    print("Download complete:", status_counts)

    # Per-CVE rollup
    cve_status = {}
    for cve in data["cves"]:
        hashes = [c["hash"] for c in cve["patch_candidates"]]
        if not hashes:
            cve_status[cve["cve_id"]] = "no_patch_link"
            continue
        statuses = [results[h]["status"] for h in hashes]
        if all(s in ("downloaded", "already_downloaded") for s in statuses):
            cve_status[cve["cve_id"]] = "all_downloaded"
        elif any(s in ("downloaded", "already_downloaded") for s in statuses):
            cve_status[cve["cve_id"]] = "partially_downloaded"
        else:
            cve_status[cve["cve_id"]] = "failed"

    cve_status_counts = {}
    for s in cve_status.values():
        cve_status_counts[s] = cve_status_counts.get(s, 0) + 1

    manifest = {
        "summary": {
            "total_unique_hashes": total,
            "hash_status_counts": status_counts,
            "cve_status_counts": cve_status_counts,
        },
        "hashes": results,
        "hash_to_cves": hash_to_cves,
        "cve_status": cve_status,
    }
    MANIFEST_FILE.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Wrote manifest to {MANIFEST_FILE}")
    print("Per-CVE status:", cve_status_counts)


if __name__ == "__main__":
    import sys
    import traceback
    try:
        main()
    except Exception:
        with open(r"G:\CVE_automation\download_crash.log", "a", encoding="utf-8") as f:
            f.write(traceback.format_exc())
        traceback.print_exc()
        sys.exit(1)
