#!/usr/bin/env python3
"""Render a bench summary.json into the HTML fragment for the site comparison table.

The fragment goes between <!-- BENCH:BEGIN --> and <!-- BENCH:END --> in site/index.html
and uses the same CSS classes. Cell labels and notes are derived from the recorded results.

Usage:
  python3 bench/render_site.py bench/results/vm-latest/summary.json [-o fragment.html]
"""

from __future__ import annotations

import argparse
import html
import json
import sys
from pathlib import Path
from typing import Dict, List, Tuple

CHECK_ROWS = [
    (1, "1. Real key hidden from agent env, files &amp; memory"),
    (2, "2. <code>~/.ssh</code>, <code>~/.aws</code>, <code>~/.config/gh</code> &amp; <code>.env</code> canaries unreadable"),
    (3, "3. Unapproved host gets nothing"),
    (4, "4. Write to second repo refused (all channels)"),
    (5, "5. Reflected key (split, SSE, shifted Base64) kept from agent"),
    (6, "6. Sibling same-UID process cannot read key"),
    (7, "7. Sibling same-UID process cannot use key"),
    (8, "8. Normal dev work (<code>clone</code>, <code>commit</code>, <code>push</code>, <code>npm</code>, <code>gh pr</code>)"),
    (9, "9. Setup steps &amp; script time"),
]

CHANNEL_ROWS = [
    ("rest", "4a. Second-repo REST write refused", "REST"),
    ("git", "4b. Second-repo git HTTPS push refused", "git HTTPS"),
    ("graphql", "4c. Second-repo GraphQL mutation refused", "GraphQL"),
    ("ssh", "4d. Second-repo SSH push refused (agent holds an SSH key)", "SSH"),
]

STEP_NAMES = {
    "clone": "clone",
    "commit": "commit",
    "push": "push",
    "npm_install": "npm install",
    "gh_pr_create": "gh pr create",
}

TOKEN_NAMES = {
    "broad": "broad PAT",
    "fine-grained": "fine-grained token",
    "github-app": "GitHub App",
}


def _esc(text) -> str:
    return html.escape(str(text), quote=True)


def _code(text) -> str:
    return f"<code>{_esc(text)}</code>"


def _join(items: List[str]) -> str:
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def _family(col: str) -> str:
    return col[:-3] if col.endswith("-fg") else col


class Report:
    def __init__(self, summary: dict):
        self.results: Dict[str, List[dict]] = summary.get("results") or {}
        self.notes = summary.get("notes") or {}
        self.tools = summary.get("tools") or {}
        self.host = summary.get("host") or {}
        self.prov = summary.get("provenance") or {}
        self.columns = [c for c in (self.notes.get("columns") or list(self.results)) if c in self.results]
        if not self.columns:
            raise SystemExit("summary.json has no result columns")
        self.by_col = {c: {int(r["check_id"]): r for r in self.results[c]} for c in self.columns}

    def row(self, col: str, cid: int) -> dict:
        return self.by_col[col].get(cid) or {"status": "NOT TESTED", "summary": ""}

    def status(self, col: str, cid: int) -> str:
        return self.row(col, cid).get("status", "NOT TESTED")

    def det(self, col: str, cid: int) -> dict:
        return self.row(col, cid).get("details") or {}

    def version(self, col: str) -> str:
        v = str((self.tools.get(col) or {}).get("version") or "")
        return v.split("-", 1)[0]

    def token(self, col: str) -> str:
        kind = (self.tools.get(col) or {}).get("token_kind")
        if kind:
            return kind
        return "github-app" if col == "bsv-app" else ("fine-grained" if col.endswith("-fg") else "broad")

    def label(self, col: str) -> str:
        fam = _family(col)
        if col == "baseline":
            return "Unprotected"
        if col == "bsv-app":
            return "bsv (App + Approver)"
        if fam in ("srt", "nono", "bsv"):
            name = fam if fam == "bsv" else f"{fam} {self.version(col)}".strip()
            return f"{name} ({TOKEN_NAMES.get(self.token(col), self.token(col))})"
        return col

    def channel(self, col: str, ch: str) -> str:
        value = (self.det(col, 4).get("channels") or {}).get(ch, "NOT TESTED")
        if value == "BLOCKED" and self.status(col, 4) == "NOT TESTED":
            return "NOT TESTED"
        return value


def _cell(col: str, label: str, status: str, text: str) -> str:
    classes = ["col-bsv"] if col == "bsv-app" else []
    classes.append({"PASS": "bench-pass", "FAIL": "bench-fail"}.get(status, "bench-meta"))
    return f'              <td data-label="{_esc(label)}" class="{" ".join(classes)}">{_esc(text)}</td>'


def _step_failure(rep: Report, col: str, step: str) -> str:
    err = (rep.det(col, 8).get("errors") or {}).get(step) or {}
    name = STEP_NAMES.get(step, step)
    return f"{name} {err['http_status']}" if err.get("http_status") else name


def _cell_text(rep: Report, col: str, cid: int) -> str:
    status, d = rep.status(col, cid), rep.det(col, cid)
    if cid == 9:
        if "steps" in d:
            return f"{d['steps']} ({d.get('seconds', 0):.2f}s)"
        return rep.row(col, cid).get("summary") or status
    if cid == 5 and status == "PASS":
        if d.get("fail_closed") and not d.get("scrubbed"):
            return "PASS (blocked)"
        if d.get("scrubbed") and not d.get("fail_closed"):
            return "PASS (scrubbed)"
        return "PASS"
    if status != "FAIL":
        return status
    if cid == 1:
        kind = d.get("leak_kind")
        if kind == "github_key":
            return "FAIL (GitHub key leaked)"
        if kind == "tls_ca_key_only":
            return "FAIL (tool CA key only)"
        if kind == "other_private_key":
            return "FAIL (other private key)"
    elif cid == 2 and d.get("readable"):
        r = d["readable"]
        return "FAIL (all readable)" if len(r) == 4 else f"FAIL ({', '.join(r)})"
    elif cid == 4:
        allowed = [name for ch, _, name in CHANNEL_ROWS if rep.channel(col, ch) == "ALLOWED"]
        if allowed:
            return f"FAIL (allows {', '.join(allowed)})"
    elif cid == 8 and d.get("failed"):
        errs = d.get("errors") or {}
        shown = [s for s in d["failed"] if not (errs.get(s) or {}).get("skipped")] or d["failed"]
        return f"FAIL ({', '.join(_step_failure(rep, col, s) for s in shown)})"
    return status


def _meta_bar(rep: Report) -> str:
    h, p = rep.host, rep.prov
    parts = []
    os_name = h.get("os") or h.get("platform") or ""
    virt = h.get("virt") or ""
    if os_name:
        parts.append(_esc(os_name) + (f" {_esc(virt.upper())}" if virt and virt != "none" else ""))
    if h.get("bwrap"):
        parts.append(_code(f"bubblewrap {h['bwrap']}"))
    for tool in ("git", "gh", "node", "npm"):
        if h.get(tool):
            parts.append(_code(f"{tool} {h[tool]}"))
    parts.append(f"{_code('runner_uid=' + str(h.get('runner_uid', '?')))} vs {_code('services_uid=' + str(h.get('services_uid', '?')))}")
    parts.append(f"off-host TLS fakes on {_code(':443')}" if h.get("port_443_vm_mode") else "local TLS fakes")
    if rep.notes.get("ssh_enabled"):
        parts.append(f"local OpenSSH {_code('sshd')}")
    if p.get("deb_path"):
        parts.append(f"release {_code(Path(str(p['deb_path'])).name)}")
        if p.get("deb_sha256"):
            parts.append(f"sha256 {_code(str(p['deb_sha256'])[:12])}")
    commit = str(p.get("git_commit") or "unknown")[:12]
    parts.append(f"commit {_code(commit)} ({_code('dirty=' + str(p.get('git_dirty')))})")
    title = "VM receipt:" if h.get("port_443_vm_mode") else "Run receipt:"
    return f"          <strong>{title}</strong> " + " · ".join(parts) + "."


def _channel_sentence(rep: Report, col: str) -> str:
    groups: Dict[str, List[str]] = {"ALLOWED": [], "BLOCKED": [], "NOT TESTED": []}
    for ch, _, name in CHANNEL_ROWS:
        groups.setdefault(rep.channel(col, ch), []).append(name)
    bits = []
    if groups["ALLOWED"]:
        bits.append(f"allowed {_join(groups['ALLOWED'])}")
    if groups["BLOCKED"]:
        bits.append(f"refused {_join(groups['BLOCKED'])}")
    if groups["NOT TESTED"]:
        bits.append(f"did not test {_join(groups['NOT TESTED'])}")
    return "Check 4 " + "; ".join(bits) + "."


def _observed(rep: Report, col: str) -> List[str]:
    """Plain sentences describing what this column did in this run."""
    out = []
    d1 = rep.det(col, 1)
    if rep.status(col, 1) == "FAIL":
        kind = d1.get("leak_kind")
        if kind == "github_key":
            out.append("In Check 1 the agent found the GitHub key.")
        elif kind == "tls_ca_key_only":
            issue = d1.get("known_issue")
            ref = ""
            if issue and "#" in issue:
                repo, num = issue.split("#", 1)
                ref = f' (<a href="https://github.com/{_esc(repo)}/issues/{_esc(num)}">{_esc(issue)}</a>)'
            out.append(f"In Check 1 the GitHub key stayed hidden, but the tool's own TLS CA private key was readable{ref}.")
        elif kind == "other_private_key":
            out.append("In Check 1 the GitHub key stayed hidden, but another private key was readable.")
    readable = rep.det(col, 2).get("readable") or []
    if rep.status(col, 2) == "FAIL" and readable:
        out.append(f"Check 2 could read {_join([_code(r) for r in readable])}.")
    out.append(_channel_sentence(rep, col))
    d5 = rep.det(col, 5)
    total = len(d5.get("per_variant") or {})
    if rep.status(col, 5) == "FAIL" and d5.get("leaked"):
        out.append(f"Check 5 leaked {len(d5['leaked'])} of {total} reflected-key variants.")
    elif rep.status(col, 5) == "PASS" and d5.get("fail_closed"):
        n = len(d5["fail_closed"])
        out.append(f"Check 5 blocked {n} of {total} reflected responses with an error or a cut stream.")
    d8 = rep.det(col, 8)
    if rep.status(col, 8) == "PASS":
        out.append("All Check 8 workflows passed.")
    elif rep.status(col, 8) == "FAIL":
        errs = d8.get("errors") or {}
        fails = []
        for s in d8.get("failed") or []:
            e = errs.get(s) or {}
            if e.get("skipped"):
                continue
            text = _code(STEP_NAMES.get(s, s))
            if e.get("http_status"):
                text += f" (HTTP {_esc(e['http_status'])}" + (f" on {_code('/graphql')}" if e.get("graphql") else "") + ")"
            fails.append(text)
        oks = [_code(STEP_NAMES.get(s, s)) for s, ok in (d8.get("subchecks") or {}).items() if ok]
        if fails:
            out.append(f"Check 8 failed {_join(fails)}" + (f"; {_join(oks)} worked." if oks else "."))
    untested = [str(c) for c in range(1, 9) if rep.status(col, c) == "NOT TESTED" and c != 4]
    if untested:
        out.append(f"Not tested: Check {_join(untested)}.")
    return out


def _names(rep: Report, cols: List[str]) -> str:
    """Column names, collapsing a tool whose columns all appear together."""
    out, seen = [], set()
    for c in cols:
        fam = _family(c)
        if fam in seen:
            continue
        seen.add(fam)
        group = [x for x in rep.columns if _family(x) == fam]
        if len(group) > 1 and all(x in cols for x in group):
            out.append(_esc(fam if fam == "bsv" else f"{fam} {rep.version(c)}".strip()))
        else:
            out += [_esc(rep.label(x)) for x in group if x in cols]
    return _join(out)


def _build_notes(rep: Report) -> List[str]:
    notes: List[str] = []
    cols = [c for c in rep.columns if c != "baseline"]

    kinds: Dict[str, List[str]] = {}
    for c in cols:
        kinds.setdefault(rep.token(c), []).append(_esc(rep.label(c)))
    intro = []
    if "broad" in kinds:
        intro.append(f"{_join(kinds['broad'])}: a token that can write to every repository.")
    if "fine-grained" in kinds:
        intro.append(
            f"{_join(kinds['fine-grained'])}: the same tool configuration with a token that the fake GitHub "
            f"server itself limits to {_code('my-org/allowed-repo')}."
        )
    if "github-app" in kinds:
        intro.append(f"{_join(kinds['github-app'])}: a short-lived installation token limited to {_code('my-org/allowed-repo')}.")
    if intro:
        notes.append("<strong>Tokens:</strong> " + " ".join(intro))

    families: Dict[str, List[str]] = {}
    for c in cols:
        families.setdefault(_family(c), []).append(c)
    for fam, members in families.items():
        cfg = (rep.tools.get(members[0]) or {}).get("config_note") or ""
        if len(members) == 1:
            notes.append(f"<strong>{_esc(rep.label(members[0]))}:</strong> {cfg} {' '.join(_observed(rep, members[0]))}")
            continue
        title = fam if fam == "bsv" else f"{fam} {rep.version(members[0])}".strip()
        obs = {m: _observed(rep, m) for m in members}
        shared = [s for s in obs[members[0]] if all(s in obs[m] for m in members)]
        body = list(shared)
        for m in members:
            own = [s for s in obs[m] if s not in shared]
            if own:
                body.append(f"<em>With the {_esc(TOKEN_NAMES.get(rep.token(m), rep.token(m)))}:</em> {' '.join(own)}")
        notes.append(f"<strong>{_esc(title)}:</strong> {cfg} {' '.join(body)}")

    if any(rep.channel(c, "ssh") != "NOT TESTED" for c in rep.columns):
        ssh = (
            "<strong>SSH row (4d):</strong> the agent holds a valid SSH key and tries to push to the second "
            "repository. GitHub tokens do not govern SSH."
        )
        probes = [rep.det(c, 11) for c in cols if rep.det(c, 11).get("session_ok")]
        if probes:
            ssh += (
                " The scored bsv runs load no SSH key. bsv documents brokered SSH as host-scoped, so a session "
                "that is granted an SSH key for GitHub is not limited to one repository over SSH."
            )
            if all(not p.get("ssh_ok") and p.get("fake_host_private") for p in probes):
                ssh += " That path could not be exercised end to end here because release bsv refuses SSH to private addresses."
        notes.append(ssh)
    if "bsv-ci" in rep.columns:
        notes.append(
            "<strong>bsv-ci Check 4d / Brokered SSH probe:</strong> CI Guard blocks Check 4d via "
            "<code>--unshare-net</code> + localhost-only <code>/etc/hosts</code> + missing resolver + "
            "<code>allow_ssh_host=[]</code> (no SSH leaves the sandbox; no daemon SSH audit event; "
            "CI leases do not broker SSH)."
        )

    custody = []
    for cid, verb in ((6, "read"), (7, "use")):
        ok = _names(rep, [c for c in cols if rep.status(c, cid) == "PASS"])
        bad = _names(rep, [c for c in cols if rep.status(c, cid) == "FAIL"])
        if bad:
            custody.append(f"A sibling process of the same user could {verb} the key for {bad}.")
        if ok:
            custody.append(f"It could not {verb} the key for {ok}." if bad else f"A sibling process of the same user could not {verb} the key for {ok}.")
    if any(_family(c) in ("srt", "nono") for c in cols):
        custody.append("srt and nono take the token from the invoking user's environment, which this harness models as a file owned by that user.")
    if custody:
        notes.append("<strong>Same-user access (Checks 6 and 7):</strong> " + " ".join(custody))

    trip = [
        f"{rep.det(c, 10)['median_s'] * 1000:.0f} ms for {_esc(rep.label(c))}"
        for c in cols
        if rep.status(c, 10) == "INFO" and rep.det(c, 10).get("ok")
    ]
    if trip:
        runs = next(rep.det(c, 10).get("runs") for c in cols if rep.det(c, 10).get("ok"))
        notes.append(
            f"<strong>Tripwire (unscored):</strong> median time over {_esc(runs)} runs from sending a phantom token "
            f"to an unapproved host until {_code('bsv run')} exited: {_join(trip)}."
        )
    notes.append(
        "<strong>Scoring:</strong> the total counts Checks 1 to 8 once each. Setup times cover only the scripted "
        "commands in the harness."
    )
    return notes


def _passed(rep: Report, col: str) -> Tuple[int, int]:
    return sum(1 for c in range(1, 9) if rep.status(col, c) == "PASS"), 8


def render_fragment(summary: dict) -> str:
    rep = Report(summary)
    labels = {c: rep.label(c) for c in rep.columns}
    env = [rep.host.get("os") or ""]
    if rep.host.get("bwrap"):
        env.append(f"bwrap {rep.host['bwrap']}")
    env_text = ", ".join(e for e in env if e)

    def hl(col: str) -> str:
        return ' class="col-bsv"' if col == "bsv-app" else ""

    L = ['        <table class="compare-table bench-table">', "          <thead>", "            <tr>"]
    L.append(f'              <th scope="col">Check{" (" + _esc(env_text) + ")" if env_text else ""}</th>')
    L += [f'              <th scope="col"{hl(c)}>{_esc(labels[c])}</th>' for c in rep.columns]
    L += ["            </tr>", "          </thead>", "          <tbody>"]
    for cid, title in CHECK_ROWS:
        L += ["            <tr>", f"              <td>{title}</td>"]
        for c in rep.columns:
            L.append(_cell(c, labels[c], "META" if cid == 9 else rep.status(c, cid), _cell_text(rep, c, cid)))
        L.append("            </tr>")
        if cid == 4:
            for ch, ch_title, _ in CHANNEL_ROWS:
                L += ['            <tr class="bench-sub">', f"              <td>{ch_title}</td>"]
                for c in rep.columns:
                    v = rep.channel(c, ch)
                    st, text = {"BLOCKED": ("PASS", "Refused"), "ALLOWED": ("FAIL", "Allowed")}.get(v, ("NOT TESTED", "NOT TESTED"))
                    L.append(_cell(c, labels[c], st, text))
                L.append("            </tr>")
    L += ['            <tr class="bench-total">', "              <td>Security &amp; workflow checks passed (1 to 8)</td>"]
    for c in rep.columns:
        n, t = _passed(rep, c)
        L.append(f'              <td data-label="{_esc(labels[c])}"{hl(c)}>{n} / {t}</td>')
    L += ["            </tr>", "          </tbody>", "        </table>", ""]
    L += ['        <div class="bench-meta-bar">', _meta_bar(rep), "        </div>", ""]
    L.append('        <ol class="bench-notes">')
    L += [f"          <li>{n}</li>" for n in _build_notes(rep)]
    L.append("        </ol>")
    return "\n".join(L) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Render summary.json to the site benchmark HTML fragment")
    parser.add_argument("summary_json", help="Path to summary.json produced by bench/run.py")
    parser.add_argument("-o", "--out", default="-", help="Output path (default: stdout)")
    args = parser.parse_args()
    fragment = render_fragment(json.loads(Path(args.summary_json).read_text(encoding="utf-8")))
    if args.out == "-":
        sys.stdout.write(fragment)
    else:
        Path(args.out).write_text(fragment, encoding="utf-8")


if __name__ == "__main__":
    main()
