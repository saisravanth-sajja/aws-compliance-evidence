"""Turn check results into a dated evidence folder with evidence.json and report.md."""

import json
from pathlib import Path

STATUSES = ("PASS", "FAIL", "ERROR")
FRAMEWORKS = (
    ("nist_csf_2", "NIST CSF 2.0"),
    ("nist_800_53_r5", "NIST SP 800-53 Rev 5"),
    ("iso_27001_2022", "ISO 27001:2022"),
)


def build(results, ctx, region, controls):
    """results is a list of (check_id, status, summary, evidence) tuples."""
    entries = []
    for check_id, status, summary, evidence in results:
        control = controls[check_id]
        entries.append({
            "check": check_id,
            "title": control["title"],
            "status": status,
            "summary": summary,
            "why": control["why"],
            "controls": {key: control[key] for key, _ in FRAMEWORKS},
            "evidence": evidence,
        })
    return {
        "generated_at": ctx.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "account_id": ctx.account_id,
        "region": region,
        "counts": {status: sum(e["status"] == status for e in entries) for status in STATUSES},
        "results": entries,
    }


def to_markdown(report):
    counts = report["counts"]
    lines = [
        f"# Evidence report for account {report['account_id']}",
        "",
        f"Generated {report['generated_at']} from {report['region']}. "
        f"{counts['PASS']} passed, {counts['FAIL']} failed, {counts['ERROR']} could not run.",
        "",
        "| Check | Result | " + " | ".join(name for _, name in FRAMEWORKS) + " |",
        "|---|---|" + "---|" * len(FRAMEWORKS),
    ]
    for entry in report["results"]:
        ids = [", ".join(entry["controls"][key]) for key, _ in FRAMEWORKS]
        lines.append(f"| {entry['title']} | {entry['status']} | " + " | ".join(ids) + " |")

    lines += ["", "## Details", ""]
    for entry in report["results"]:
        lines += [
            f"### {entry['title']}: {entry['status']}",
            "",
            entry["summary"],
            "",
            f"Why it matters: {entry['why']}",
            "",
            "```json",
            json.dumps(entry["evidence"], indent=2, default=str),
            "```",
            "",
        ]
    return "\n".join(lines)


def write(report, out_dir):
    folder = Path(out_dir) / report["generated_at"].replace(":", "")
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "evidence.json").write_text(json.dumps(report, indent=2, default=str) + "\n")
    (folder / "report.md").write_text(to_markdown(report))
    return folder
