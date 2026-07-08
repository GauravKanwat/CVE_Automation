"""
Scan cvelistV5 for Linux-kernel CVEs and extract candidate patch/commit links.

Output: cve_patch_index.json — one record per Linux-kernel CVE with every
reference URL, plus the subset of those URLs recognized as downloadable
commit/patch links (git.kernel.org, github.com/torvalds/linux).
"""
import json
import re
from pathlib import Path

CVES_DIR = Path(r"G:\CVE_automation\cvelistV5-main\cvelistV5-main\cves")
OUTPUT_FILE = Path(r"G:\CVE_automation\cve_patch_index.json")

LINUX_CNA_ORG_ID = "416baaa9-dc9f-4396-8d5f-8c081fb06d67"
LINUX_CNA_SHORTNAME = "Linux"

KERNEL_ORG_COMMIT_RE = re.compile(
    r"https?://git\.kernel\.org/(?:cgit/|pub/scm/)?(?P<repo>[^ ]*?)/commit/\?id=(?P<hash>[0-9a-f]{7,40})",
    re.IGNORECASE,
)
KERNEL_ORG_STABLE_C_RE = re.compile(
    r"https?://git\.kernel\.org/stable/c/(?P<hash>[0-9a-f]{7,40})",
    re.IGNORECASE,
)
GITHUB_TORVALDS_RE = re.compile(
    r"https?://github\.com/torvalds/linux/commit/(?P<hash>[0-9a-f]{7,40})",
    re.IGNORECASE,
)

HEX40 = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)


def classify_patch_links(urls):
    """Return list of {hash, source_url, patch_url, source} for recognized commit links, deduped by hash."""
    candidates = {}

    for url in urls:
        m = KERNEL_ORG_STABLE_C_RE.search(url)
        if m:
            h = m.group("hash").lower()
            patch_url = f"https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/patch/?id={h}"
            candidates.setdefault(h, {"hash": h, "source_url": url, "patch_url": patch_url, "source": "git.kernel.org"})
            continue

        m = KERNEL_ORG_COMMIT_RE.search(url)
        if m:
            h = m.group("hash").lower()
            repo = m.group("repo")
            patch_url = f"https://git.kernel.org/pub/scm/{repo}/patch/?id={h}"
            candidates.setdefault(h, {"hash": h, "source_url": url, "patch_url": patch_url, "source": "git.kernel.org"})
            continue

        m = GITHUB_TORVALDS_RE.search(url)
        if m:
            h = m.group("hash").lower()
            patch_url = f"https://github.com/torvalds/linux/commit/{h}.patch"
            candidates.setdefault(h, {"hash": h, "source_url": url, "patch_url": patch_url, "source": "github.com"})
            continue

    return list(candidates.values())


def collect_reference_urls(record):
    urls = []
    containers = record.get("containers", {})

    cna = containers.get("cna", {})
    for ref in cna.get("references", []) or []:
        u = ref.get("url")
        if u:
            urls.append(u)

    for adp in containers.get("adp", []) or []:
        for ref in adp.get("references", []) or []:
            u = ref.get("url")
            if u:
                urls.append(u)

    # dedupe, preserve order
    seen = set()
    out = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def get_descriptions_text(record):
    cna = record.get("containers", {}).get("cna", {})
    texts = [d.get("value", "") for d in cna.get("descriptions", []) or []]
    return " ".join(texts)


def is_linux_kernel_cve(record):
    """Return (is_match: bool, signal: str)."""
    meta = record.get("cveMetadata", {})
    if meta.get("assignerShortName") == LINUX_CNA_SHORTNAME and meta.get("assignerOrgId") == LINUX_CNA_ORG_ID:
        return True, "linux_cna"

    desc = get_descriptions_text(record)
    if "linux kernel" in desc.lower():
        return True, "description_match"

    return False, None


def main():
    json_files = sorted(CVES_DIR.glob("*/*/CVE-*.json"))
    total = len(json_files)
    print(f"Found {total} CVE files to scan under {CVES_DIR}")

    results = []
    parse_errors = []
    linux_count = 0
    with_patch_count = 0

    for i, path in enumerate(json_files):
        if i and i % 20000 == 0:
            print(f"  scanned {i}/{total}...")
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except Exception as e:
            parse_errors.append({"file": str(path), "error": str(e)})
            continue

        matched, signal = is_linux_kernel_cve(record)
        if not matched:
            continue

        linux_count += 1
        cve_id = record.get("cveMetadata", {}).get("cveId", path.stem)
        ref_urls = collect_reference_urls(record)
        patch_candidates = classify_patch_links(ref_urls)
        if patch_candidates:
            with_patch_count += 1

        results.append({
            "cve_id": cve_id,
            "file": str(path.relative_to(CVES_DIR)),
            "match_signal": signal,
            "state": record.get("cveMetadata", {}).get("state"),
            "date_published": record.get("cveMetadata", {}).get("datePublished"),
            "date_updated": record.get("cveMetadata", {}).get("dateUpdated"),
            "reference_urls": ref_urls,
            "patch_candidates": patch_candidates,
        })

    print(f"Scan complete. Total files: {total}, Linux kernel CVEs: {linux_count}, "
          f"with patch candidates: {with_patch_count}, parse errors: {len(parse_errors)}")

    output = {
        "summary": {
            "total_cve_files": total,
            "linux_kernel_cves": linux_count,
            "linux_kernel_cves_with_patch_links": with_patch_count,
            "linux_kernel_cves_without_patch_links": linux_count - with_patch_count,
            "parse_errors": len(parse_errors),
        },
        "parse_errors": parse_errors,
        "cves": results,
    }

    OUTPUT_FILE.write_text(json.dumps(output, indent=2), encoding="utf-8")
    print(f"Wrote index to {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
