# SPDX-License-Identifier: MPL-2.0
"""Offline, aggregate-only CodeGuard reports. Never embed the raw scan payload."""
from collections import Counter
from datetime import datetime, timezone
from itertools import groupby

LEVELS = ("critical", "high", "medium", "low", "informational", "unknown")
GUIDANCE = {
    "KLY-GIT-001": "Review tracked artifacts and remove private files from version control.",
    "KLY-GIT-002": "Check ignore rules for environment files.",
    "KLY-GIT-003": "Check staged credentials and rotate any exposed keys.",
    "KLY-DEP-001": "Review affected versions and update dependencies.",
    "KLY-DEP-002": "Check the offline advisory snapshot before relying on dependency results.",
    "KLY-DEP-003": "Use the ecosystem audit tool for unsupported manifests.",
    "KLY-TLS-001": "Restore certificate verification and configure trusted certificates.",
    "KLY-CORS-001": "Limit credentialed requests to approved origins.",
    "KLY-DESER-001": "Use a safe data parser for untrusted input.",
    "KLY-CRYPTO-001": "Review token generation and password storage.",
    "KLY-ORM-001": "Use parameter binding for database queries.",
}


def advisory_note(now):
    from codeguard.scanners.dependency_inventory import load_advisory_bundle
    bundle = load_advisory_bundle(now=now)
    if bundle.status not in ("ok", "stale") or not bundle.generated_at or not bundle.advisories:
        return "Advisory data unavailable. Check the local bundle."
    generated = datetime.fromisoformat(bundle.generated_at)
    age = (now - generated).days
    if age < 0:
        return "Check the advisory timestamp and system clock."
    message = f"Offline advisories &middot; {generated.date()} &middot; {age} days old."
    if bundle.status == "stale":
        return message + " Expired. Refresh the bundle before relying on these results."
    if age >= 30:
        return message + " Check for a newer snapshot."
    return message


def render_dashboard(report):
    """Use only trusted labels and numeric totals, including for custom scanners."""
    counts = Counter()
    for finding in report["findings"]:
        level = finding["severity"]
        rule = finding["rule_id"]
        counts[level if level in LEVELS else "unknown", rule if rule in GUIDANCE else "Other"] += 1
    total = sum(counts.values())
    rows = []
    for level, items in groupby(sorted(counts, key=lambda k: (LEVELS.index(k[0]), -counts[k], k[1])),
                                key=lambda k: k[0]):
        for key in items:
            rule = key[1]
            action = GUIDANCE.get(rule, "Review the detailed local report.")
            rows.append(f'<tr><td class="{level}">{level.title()}</td><td>{rule}</td>'
                        f'<td>{counts[key]}</td><td>{action}</td></tr>')
    mode = {"scan": "Project scan", "ci": "CI scan", "staged": "Staged changes"}.get(report["mode"], "Scan")
    scanners = report["scanners"]
    note = advisory_note(datetime.now(timezone.utc)) if "dependency-inventory" in scanners else "Dependency inventory was not run."
    git_notice = "" if report.get("git_repository") else (
        "<p><strong>Git metadata unavailable.</strong> Tracked files and Git ignore coverage "
        "could not be checked.</p>"
    )
    priority = sum(n for (level, _), n in counts.items() if level in ("critical", "high"))
    body = "".join(rows) or '<tr><td colspan="4">No findings from the scanners run.</td></tr>'
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Klyvex Security | {mode}</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;background:#f3f6fa;color:#14233c;font:16px/1.55 system-ui,sans-serif}}
main{{max-width:1080px;margin:auto;padding:5vw 4vw}}header{{border-top:5px solid #087568;padding:22px 0}}
header strong{{letter-spacing:.13em;color:#066358;font-size:14px}}h1{{font-size:clamp(28px,5vw,46px);margin:.3em 0 0}}
section{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}}article,div{{background:white;border:1px solid #d4dfeb;border-radius:14px}}
article{{padding:20px}}b{{display:block;font-size:36px}}div{{overflow:auto}}table{{border-collapse:collapse;width:100%;text-align:left}}
th,td{{padding:14px;border-bottom:1px solid #e3eaf1}}th{{background:#172b44;color:white}}td:first-child,td:nth-child(2){{white-space:nowrap;font-weight:600}}
.critical,.high{{color:#ab2539}}.medium{{color:#8a5000}}p,footer{{color:#41536d}}footer{{margin-top:22px}}
@media(max-width:580px){{section{{grid-template-columns:1fr}}article{{padding:10px 16px}}b{{display:inline;margin-right:12px;font-size:24px}}}}
</style></head><body><main><header><strong>KLYVEX SECURITY / CODEGUARD</strong><h1>{mode}</h1></header>
<section><article><b>{total}</b>Findings</article><article><b class="high">{priority}</b>Critical or high</article>
<article><b>{len(scanners)}</b>Scanners run</article></section>
{git_notice}<h2>Review by rule</h2><div><table><thead><tr><th>Severity</th><th>Rule</th><th>Count</th><th>Next step</th></tr></thead>
<tbody>{body}</tbody></table></div><p>{note}</p>
<footer>Coverage is limited to the rules run. Use local JSON output for locations and remediation.
This summary excludes project paths, source text and evidence.</footer></main></body></html>"""
