"""
core/report_generator.py

From each finding (one with an appropriate confidence that you have
confirmed manually after review), creates a Markdown file in the standard
style of HackerOne/Bugcrowd reports: Summary, Steps to Reproduce, Impact,
Suggested Fix.

⚠️ This report is only a **draft**. Never submit it directly without reading
and editing it manually. Check the evidence information against the
program's policy to make sure everything complies with their rules (some
programs want the proof-of-concept to be minimal, some have their own
specific format).
"""

from __future__ import annotations
import json
import re
from pathlib import Path
from datetime import datetime, timezone

# Only these characters are allowed in a file name. Anything else
# (including / \ .. and control characters) is replaced with _. This
# prevents path traversal even if vuln_type comes from a semi-trusted source
# (e.g. the title field that template_forge_hunter builds from AI output,
# which in turn is influenced by signals from the scanned target -- i.e.
# theoretically prompt-injectable). This function is applied regardless of
# which hunter the finding came from, because this layer must not rely on
# any hunter being "trustworthy".
_SAFE_FILENAME_CHARS = re.compile(r"[^A-Za-z0-9_-]+")


def _safe_filename_component(raw: str, max_len: int = 80) -> str:
    cleaned = _SAFE_FILENAME_CHARS.sub("_", raw).strip("_")
    if not cleaned:
        cleaned = "finding"
    return cleaned[:max_len]


TEMPLATE = """# Draft report: {vuln_type}

**Target:** `{target}`
**Suggested severity:** {severity}
**Automatic confidence level:** {confidence}
**Discovery date:** {created_at}

---

## ⚠️ Check before submitting
- [ ] I tested this finding manually and it is actually reproducible
- [ ] I did not read/store any other user's real data beyond what was necessary to prove the vulnerability
- [ ] This test was done strictly within the program's scope and rules of engagement
- [ ] I adapted the report format to this program's specific requirements (if any)

---

## Summary
<!-- One or two sentences: what is this vulnerability and where was it found -->
A finding of type {vuln_type} was identified at `{target}`.

## Steps to Reproduce
<!-- Write step by step and precisely so the triager can reproduce it exactly -->
1. ...
2. ...
3. ...

## Evidence (automatically collected — review and sanitize)
```json
{evidence_json}
```

## Impact
<!-- What harm can this vulnerability cause? What access/data is exposed? -->
...

## Suggested Fix
<!-- Optional, but it usually earns extra credit -->
...
"""


def generate_report(finding: dict, output_dir: str = "reports") -> str:
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    content = TEMPLATE.format(
        vuln_type=finding["vuln_type"],
        target=finding["target"],
        severity=finding["severity"],
        confidence=finding["confidence"],
        created_at=finding["created_at"],
        evidence_json=json.dumps(json.loads(finding["evidence"]), ensure_ascii=False, indent=2),
    )

    filename = f"{finding['id'][:8]}_{_safe_filename_component(finding['vuln_type'])}.md"
    file_path = out_path / filename

    # Second-layer defense: even after the sanitization above, we make sure
    # the final path really remains a child of out_path before writing
    # (belt-and-braces against any other unknown path that might have been
    # missed).
    resolved_out = out_path.resolve()
    resolved_file = file_path.resolve()
    if resolved_out not in resolved_file.parents and resolved_file != resolved_out:
        raise ValueError(f"Invalid report path (possible path traversal): {file_path}")

    file_path.write_text(content, encoding="utf-8")
    return str(file_path)


def generate_all_reports(findings: list[dict], output_dir: str = "reports") -> list[tuple[str, str]]:
    """Returns a list of (finding_id, report file path)."""
    return [(f["id"], generate_report(f, output_dir)) for f in findings]
