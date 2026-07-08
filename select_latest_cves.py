"""
Select the N most recently published Linux kernel CVEs from cve_patch_index.json
and write them to a smaller index file, for a scoped test run of the pipeline.

Usage: python select_latest_cves.py [N] [output_file]
"""
import json
import sys
from pathlib import Path

INDEX_FILE = Path(r"G:\CVE_automation\cve_patch_index.json")

N = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
OUTPUT_FILE = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(rf"G:\CVE_automation\cve_patch_index_top{N}.json")


def main():
    data = json.loads(INDEX_FILE.read_text(encoding="utf-8"))
    cves = data["cves"]

    # Sort by date_published descending; records missing a date sort last.
    dated = [c for c in cves if c.get("date_published")]
    undated = [c for c in cves if not c.get("date_published")]
    dated.sort(key=lambda c: c["date_published"], reverse=True)

    subset = (dated + undated)[:N]

    with_patch = sum(1 for c in subset if c["patch_candidates"])
    hashes = {p["hash"] for c in subset for p in c["patch_candidates"]}

    output = {
        "summary": {
            "total_cves_in_subset": len(subset),
            "with_patch_links": with_patch,
            "without_patch_links": len(subset) - with_patch,
            "unique_hashes": len(hashes),
            "date_range": {
                "newest": subset[0].get("date_published") if subset else None,
                "oldest": subset[-1].get("date_published") if subset else None,
            },
        },
        "cves": subset,
    }
    OUTPUT_FILE.write_text(json.dumps(output, indent=2), encoding="utf-8")
    print(f"Selected {len(subset)} latest CVEs ({with_patch} with patch links, "
          f"{len(hashes)} unique commit hashes) -> {OUTPUT_FILE}")
    print(f"Date range: {output['summary']['date_range']}")


if __name__ == "__main__":
    main()
