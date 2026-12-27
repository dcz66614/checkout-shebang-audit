"""Fail-closed checks for the P120 review and release package."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
ZIP = "release/checkout-shebang-p120.zip"
SUMS = "release/SHA256SUMS"
LOG = "release/VERIFY_LOG.txt"
HANDOFF = "handoff/final-review-r3"
DOCS = ("BRIEF.md", "SPEC_FREEZE.md", "NOVELTY_REVIEW.md", "RESULTS_SUMMARY.md",
        "RECORDS_DIGEST.md", "AUDIT_EVIDENCE.md", "README.md", "paper/paper.tex")
SOURCE_FILES = ("src/core.py", "src/cli.py", "tests/test_core.py", "scripts/verify.py",
                "scripts/revalidate_eligibility.py", "scripts/verify_historical.py")
HANDOFF_FILES = {name: name for name in DOCS[:6]} | {
    "SOURCE_BUNDLE.py": "SOURCE_BUNDLE.py", "summary.json": "summary.json",
    "paper.pdf": "paper/paper.pdf", "paper.tex.txt": "paper/paper.tex",
}
PACKAGE = (*DOCS, *SOURCE_FILES, "scripts/build_release.py", "SOURCE_BUNDLE.py",
           "summary.json", "data/frame_digest.json", "data/revalidation_digest.json",
           "manual_audit/audit_digest.json",
           "paper/paper.pdf", *(f"{HANDOFF}/{name}" for name in HANDOFF_FILES))
CODES = "FENBUTADX"


def load(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


def bytes_at(name):
    return (ROOT / name).read_bytes()


def source_bundle():
    header = "# P120 review copy. Run the individual source files from the package.\n"
    return header + "".join(
        f"\n# {'=' * 65}\n# {name}\n# {'=' * 65}\n\n"
        + (ROOT / name).read_text(encoding="utf-8") for name in SOURCE_FILES
    )


def fraction(pair):
    return f"{pair[0]}/{pair[1]}"


def outcome_math(s):
    m, pilot = s["main"], s["pilot"]
    d, n, a = m["run1"], m["size"], s["audit"]
    f, e, clean = (d[key] for key in "FEN")
    conclusive = f + e + clean
    h = m["exposure"][0]
    q = sum(d[key] for key in "BUTADX")
    distributions = (d, m["run2"], s["sensitivities"]["paired_D"]["distribution"])
    correct_distributions = all(
        set(row) == set(CODES) and sum(row.values()) == n
        and all(type(value) is int and value >= 0 for value in row.values())
        for row in distributions
    )
    stable, complete, first, paired = (s["sensitivities"][key]
                                       for key in ("stable", "complete_case", "first_launcher", "paired_D"))

    def rate(num, den):
        return round(100 * num / den, 1)

    return {
        "pilot kept separate": (
            pilot["size"] == 36 == sum(pilot[key] for key in "FBN")
            and not pilot["pooled"] and not pilot["distribution_evidence_required"]
            and pilot["F"] <= pilot["exposure"] <= pilot["size"]
            and pilot["reference_launch"] <= pilot["size"]
            and pilot["repeatability"] == pilot["size"] and pilot["controls"] == [12, 12]
            and pilot["minimum_additional_eligible_pins"] == 3 * pilot["minimum_additional_per_stratum"]
        ),
        "run distributions and replay": (
            n == 240 and correct_distributions and d == m["run2"] == paired["distribution"]
            and paired["disagreements"] == n - m["agreement"] == 0
            and m["exposure"] == [h, h] and m["exposure_agreement"] == n
            and m["positive_replay"] == m["same_launcher_path"] == [f, f]
            and f <= h <= n and 0 < m["confirmed_owners"] <= min(f, s["frame"]["owners"])
        ),
        "conclusive coverage and bounds": (
            m["conclusive"] == [conclusive, conclusive] and m["Q"] == q == n - conclusive
            and m["bounds"] == [[f, n], [f + q, n]]
            and m["rates_percent"] == {"confirmed": rate(f, n), "exposure": rate(h, n),
                                       "conclusive": rate(conclusive, n),
                                       "bounds": [rate(f, n), rate(f + q, n)]}
        ),
        "static baseline accounting": (
            s["static_baseline"]["TP"] + s["static_baseline"]["FP"] == h
            and s["static_baseline"]["TP"] + s["static_baseline"]["FN"] == f
            and s["static_baseline"]["TP"] == f and s["static_baseline"]["FN"] == 0
            and s["static_baseline"]["TN"] + h == n and s["static_baseline"]["N"] == clean
            and s["static_baseline"]["FP_E"] == e and s["static_baseline"]["FP_N"] == 0
            and e + s["static_baseline"]["FP_unresolved"] == s["static_baseline"]["FP"]
            and 0 <= s["static_baseline"]["FP_unresolved"] <= q
        ),
        "stratum accounting": (
            set(s["strata"]) == set(s["frame"]["strata"]) == {"S1", "S2", "S3"}
            and all(row["sampled"] == row["agreement"] == 80
                    and row["run1"] == row["run2"]
                    and set(row["run1"]) == set(CODES) and sum(row["run1"].values()) == 80
                    and row["run1"]["F"] <= row["exposure_run1"] <= 80
                    for row in s["strata"].values())
            and all(sum(row["run1"][key] for row in s["strata"].values()) == d[key] for key in CODES)
            and sum(row["exposure_run1"] for row in s["strata"].values()) == h
        ),
        "stable, complete-case and first-launcher arithmetic": (
            stable["size"] == complete["size"] == conclusive and stable["F"] == complete["F"] == f
            and stable["rate_percent"] == complete["rate_percent"] == rate(f, conclusive)
            and stable["excluded"] == {key: d[key] for key in "BUTADX" if d[key]}
            and complete["label"] == "sensitivity only"
            and first["size"] == n and first["dependent_positives"] == [f - first["F"], f]
            and first["rate_percent"] == rate(first["F"], n)
        ),
        "owner-removal arithmetic": all(
            row["remaining_sampled"] == n - row["removed_sampled"]
            and row["remaining_positives"] == f - row["removed_positives"]
            and row["rate_percent"] == rate(row["remaining_positives"], row["remaining_sampled"])
            and 0 <= row["removed_positives"] <= row["removed_sampled"]
            for row in (s["sensitivities"]["largest_positive_owner"], s["sensitivities"]["largest_sample_owner"])
        ),
        "audit and reason arithmetic": (
            a["positive_checked"] == f and a["non_positive_checked"] == 30
            and a["total"] == a["initial_agreed"] + a["disagreements"] == f + 30
            and a["disagreements"] == 0 and a["confirmation_conditions"] == 8
            and a["ledger_complete"] == a["ledger_total"] == n
            and a["unresolved_with_reason"] == a["unresolved_reason_total"] == 2 * q
            and a["controller"] and a["script_assisted"] and not a["blind"]
            and a["independent_of_summary_code"]
        ),
    }


def check_strict(summary):
    strict, main, static = (summary[key] for key in ("strict_clean_entry", "main", "static_baseline"))
    size = main["size"]
    first, second = (main[key] for key in ("run1", "run2"))
    expected_runs = [{**row, "E": row["E"] - 1, "X": row["X"] + 1} for row in (first, second)]
    f, clean = first["F"], first["N"]
    conclusive = f + clean
    unresolved = size - conclusive
    exposure = main["exposure"][0]
    rate = summary["gates"]["B8"]["required"]["F_rate"]
    return (
        strict["reclassified"] == {
            "repository": "kdeldycke/meta-package-manager", "path": "packaging/ppa/debian/rules",
            "argument": "-f\r", "reached": True, "success": False,
            "reason": "Treatment shim argv contained a carriage return.",
        }
        and [strict["run1"], strict["run2"]] == expected_runs
        and strict["run1"]["E"] == 0 and strict["run1"]["X"] == 1
        and strict["unresolved"] == [unresolved, unresolved]
        and strict["conclusive"] == [conclusive, conclusive]
        and strict["bounds"] == [[f, size], [f + unresolved, size]]
        and strict["complete_case"] == [f, conclusive]
        and strict["complete_case_rate_percent"] == round(100 * f / conclusive, 1)
        and strict["exposed_unresolved"] == [static["FP"], exposure]
        and strict["static_FP"] == {"E": 0, "unresolved": static["FP"], "N": 0}
        and strict["B4"] == {"observed": [conclusive, size], "status": "pass"}
        and conclusive >= summary["gates"]["B4"]["required"][0]
        and strict["B8"] == {"stable": [conclusive, size], "F": [f, conclusive], "status": "pass"}
        and conclusive >= summary["gates"]["B8"]["required"]["stable"]
        and rate[1] * f >= rate[0] * conclusive
        and strict["S7"] == [2 * unresolved, 2 * unresolved]
    )


def check_revalidation(summary):
    digest = load("data/revalidation_digest.json")
    affected, unverified = digest["affected"], digest["unverified_repositories"]
    selection = [row for row in affected if row["historical_selection"] != row["strict_selection"]]
    selected = [row for row in selection if row["frame_selected"]]
    skipped_selected = sum(row["frame_selected"] for row in unverified)
    return (
        summary["eligibility_revalidation"] == {key: value for key, value in digest.items()
                                                 if key not in {"affected", "unverified_repositories"}}
        and digest["total"] == 249 == digest["checked"] + digest["unverified"]
        and digest["unverified"] == len(unverified)
        and digest["affected_repositories"] == len(affected) <= digest["checked"]
        and len({row["name"] for row in affected + unverified}) == len(affected) + len(unverified)
        and all(row["status"] == "checked" and
                (row["removed_paths"] or row["added_paths"] or row["category_changes"] or row in selection)
                for row in affected)
        and all(row["status"] == "unverified" and row["reason"] for row in unverified)
        and digest["evidenced_set_changes"] == sum(bool(row["removed_paths"] or row["added_paths"])
                                                  for row in affected)
        and digest["evidence_category_changes"] == sum(bool(row["category_changes"]) for row in affected)
        and digest["selected_launcher_changes"] == len(selection)
        and digest["frame_selected_launcher_changes"] == len(selected)
        and digest["selected_repos_losing_all_evidenced_launchers"] == sum(
            not row["strict_selection"] for row in selected)
        and digest["spare_passers_affected"] == sum(not row["frame_selected"] for row in affected)
        and digest["frame_selected_unverified"] == skipped_selected
        and 0 <= digest["frame_selected_confirmed_unverified"] <= skipped_selected
        and 0 <= digest["frame_selected_confirmed_with_selection_changes"] <= len(selected)
    )


def check_strict_eligibility(summary):
    """Validate summary strict_eligibility_sensitivity against the packaged
    revalidation digest and strict clean-entry arithmetic. The 9/10 retained
    split itself is independently recomputed from archived run/audit records
    by verify_historical.py; here we fail closed on any inconsistency between
    the digest, the summary field, and the combined bounds/gates."""
    sens = summary["strict_eligibility_sensitivity"]
    digest = load("data/revalidation_digest.json")
    strict = summary["strict_clean_entry"]
    size = summary["main"]["size"]
    selected = [row for row in digest["affected"]
                if row["frame_selected"] and row["historical_selection"] != row["strict_selection"]]
    evicted = [row["name"] for row in selected if not row["strict_selection"]]
    combined = sens["combined_strict_clean_entry_and_eligibility"]
    lose = sens["lose_all_confirmed_launchers"]
    f = strict["complete_case"][0] - lose
    conclusive = strict["conclusive"][0] - lose
    unresolved = strict["unresolved"][0] + lose
    b4_required = summary["gates"]["B4"]["required"][0]
    b8 = summary["gates"]["B8"]["required"]
    rate_num, rate_den = b8["F_rate"]
    return (
        sens["selection_changed_locked"] == len(selected)
        == digest["frame_selected_launcher_changes"]
        and sens["selection_changed_confirmed"] == len(selected)
        == digest["frame_selected_confirmed_with_selection_changes"]
        and sens["retain_confirmed_launcher_in_strict_top5"] + lose == len(selected)
        and lose == len(evicted) == digest["selected_repos_losing_all_evidenced_launchers"]
        and evicted == [sens["evicted_repository"]]
        and sens["spare_promoted"] is False
        and combined == {
            "denominator": size, "F": f, "unresolved": unresolved,
            "conclusive": conclusive, "stable": conclusive,
            "bounds": [[f, size], [f + unresolved, size]],
            "complete_case": [f, conclusive],
            "B4": "pass" if conclusive >= b4_required else "fail",
            "B8": "pass" if conclusive >= b8["stable"]
                  and rate_den * f >= rate_num * conclusive else "fail",
        }
        and combined["B4"] == combined["B8"] == "pass"
        and f + unresolved == combined["bounds"][1][0] <= size
    )


def check_frame(s):
    frame = s["frame"]
    strata = frame["strata"]
    screened = sum(row["screened_additional"] + row["screened_unscreened"] for row in strata.values())
    previous = sum(min(row["selected"], row["additional_pass"]) for row in strata.values())
    return (frame["size"] == s["main"]["size"] == sum(row["selected"] for row in strata.values())
            and frame["screened"] == screened and frame["selected_additional"] == previous
            and frame["selected_top_up"] == frame["size"] - previous
            and frame["shortfall"] == frame["pilot_overlap"] == frame["post_lock_replacements"] == 0
            and len(frame["pre_lock_replacements"]) == 1
            and all(row["shortfall"] == 0 and row["selected"] == s["strata"][key]["sampled"]
                    and 0 <= row["additional_pass"] <= row["screened_additional"]
                    and 0 <= row["unscreened_pass"] <= row["screened_unscreened"]
                    and row["additional_pass"] + row["unscreened_pass"] >= row["selected"]
                    for key, row in strata.items()))


def check_gates(s):
    m, n, gates = s["main"], s["main"]["size"], s["gates"]
    f = m["run1"]["F"]
    owners = m["confirmed_owners"]
    fs = [row["run1"]["F"] for row in s["strata"].values()]
    removed, stable = (s["sensitivities"][key] for key in ("largest_positive_owner", "stable"))
    left, size = removed["remaining_positives"], removed["remaining_sampled"]
    r, total = m["positive_replay"]
    expected = [
        ([f, n], [12, 240], f >= 12),
        (owners, 8, owners >= 8),
        (fs, {"min_F": 2, "min_strata": 2}, sum(count >= 2 for count in fs) >= 2),
        ([m["conclusive"][0], n], [216, 240], m["conclusive"][0] >= 216),
        ([m["agreement"], n], [228, 240], m["agreement"] >= 228),
        ([r, total], [19, 20], 20 * r >= 19 * total),
        ([left, size], [1, 25], 25 * left >= size),
        ({"stable": stable["size"], "F": stable["F"]}, {"stable": 216, "F_rate": [1, 25]},
         stable["size"] >= 216 and 25 * stable["F"] >= stable["size"]),
        ([f, f], "all positives satisfy all eight confirmation conditions", m["all_conditions"] == [f, f]),
        (m["controls"], [12, 12], m["controls"] == [[12, 12], [12, 12]]),
        ([f, f], "all positives authentic at the pin in both runs",
         m["authentic_pinned_treatment_both_runs"] == [f, f]),
    ]
    return (set(gates) == {f"B{i}" for i in range(1, 12)}
            and all(passed and gates[f"B{i}"] == {"observed": observed, "required": required, "status": "pass"}
                    for i, (observed, required, passed) in enumerate(expected, 1))
            and m["track_b"] == "pass" and m["track_a"] == "not_invoked"
            and m["track_a_only_unmet_criterion"] == "eligibility")


def check_secondary(s):
    sec, m, a = s["secondary"], s["main"], s["audit"]
    n = m["size"]
    h, agree = m["exposure"][0], m["exposure_agreement"]
    audit_agree, total = a["initial_agreed"], a["total"]
    expected = {
        "S1": ([h, n], [24, 240], h >= 24),
        "S2": ([agree, n], [228, 240], agree >= 228),
        "S3": ({"positive": a["positive_checked"], "non_positive": a["non_positive_checked"]},
               "all positives and 30 seeded non-positives", a["non_positive_checked"] == 30),
        "S4": ([audit_agree, total], [19, 20], 20 * audit_agree >= 19 * total),
        "S6": ([a["ledger_complete"], a["ledger_total"]], [240, 240], a["ledger_complete"] == n),
        "S7": ([a["unresolved_with_reason"], a["unresolved_reason_total"]],
               "all unresolved outcomes in both runs", a["unresolved_with_reason"] == 2 * m["Q"]),
    }
    s5 = sec["S5"]
    return (set(sec) == set(expected) | {"S5"}
            and all(passed and sec[key] == {"observed": observed, "required": required, "status": "pass"}
                    for key, (observed, required, passed) in expected.items())
            and s5["status"] == "not_evaluated" and s5["required"] == "cross-environment replay"
            and "single VM" in s5["observed"])


def plain(source):
    source = re.sub(r"\\(?:textbf|texttt|emph)\{([^{}]+)\}", r"\1", source)
    return " ".join(source.replace("**", "").replace(r"\%", "%").split())


def claims_are_conditional(source):
    # Match assertive language separately from boundary terms. A clause
    # containing a boundary term must explicitly limit or negate the claim.
    source = plain(source).lower()
    scope = re.compile(
        r"github[- ]wide prevalence|(?:user[- ]incident|maintainer[- ]defect) rates?"
        r"|natural category proportions|\b(?:rising|increasing|growing) incidence\b"
        r"|\b(?:upward|rising|time) trend\b|\btrend (?:claim|verification|in incidence)\b"
    )
    denied = re.compile(
        r"\b(?:not|no|never|outside|unknown|unverified|unestablished|doesn't|don't|cannot|can't)\b"
    )
    asserted = re.compile(
        r"\b(?:incidence|frequency|rate|problem|failure(?:s)?) (?:has been |is |are )?"
        r"(?:rising|increasing|growing|surging|accelerating)\b"
        r"|\b(?:rising|increasing|growing|surging) (?:trend|failure rates?|frequency|incidence)\b"
        r"|\b(?:prevalence|incident rate|defect rate) (?:on|across|throughout) github\b"
        r"|\b(?:is|are|were) (?:a |the )?maintainer defects?\b"
        r"|\b(?:confirm|show|demonstrate|establish|verify)s? (?:an? |the )?(?:upward )?trend\b"
    )
    for clause in re.split(r"(?<=[.!?;])\s+|\b(?:but|however|yet)\b", source):
        if (scope.search(clause) or asserted.search(clause)) and not denied.search(clause):
            return False
    return True


def percentages_match(source):
    source = plain(source)
    for occurrence in re.finditer(r"(\d+(?:\.\d+)?)\s*%", source):
        prefix = source[:occurrence.start()]
        pair = re.search(r"\b(\d+)/(\d+)\b\s*(?:\(\s*|at\s+)?$", prefix)
        if not pair or not int(pair[2]):
            return False
        places = len(occurrence[1].partition(".")[2])
        if f"{100 * int(pair[1]) / int(pair[2]):.{places}f}" != occurrence[1]:
            return False
    return True


def doc_checks(s, docs):
    m, frame, a, static = (s[key] for key in ("main", "frame", "audit", "static_baseline"))
    n, f = m["size"], m["run1"]["F"]
    brief, results, spec, records, audit, novelty, readme, paper = (
        plain(docs[name]) for name in ("BRIEF.md", "RESULTS_SUMMARY.md", "SPEC_FREEZE.md",
                                      "RECORDS_DIGEST.md", "AUDIT_EVIDENCE.md", "NOVELTY_REVIEW.md",
                                      "README.md", "paper/paper.tex")
    )
    core_headline = f"{f}/{n} ({m['rates_percent']['confirmed']}%)"
    bounds = "[" + ", ".join(map(fraction, m["bounds"])) + "]"
    s5 = "s5 cross-environment replay was not evaluated"
    static_values = tuple(static[key] for key in ("TP", "FP", "FN", "TN"))
    run_rows = [f"| {code} | {m['run1'][code]} | {m['run2'][code]} | {m['run1'][code]} |" for code in CODES]
    strata_markdown, strata_tex = [], []
    for key, row in s["strata"].items():
        line = [key, f"{row['run1']['F']}/{row['sampled']}",
                f"{row['exposure_run1']}/{row['sampled']}", *(str(row["run1"][c]) for c in "ENBU")]
        strata_markdown.append("| " + " | ".join(line) + " |")
        strata_tex.append(" & ".join(line))
    screening_rows = []
    for key, row in frame["strata"].items():
        top_up = (f"{row['unscreened_pass']}/{row['screened_unscreened']}"
                  if row["screened_unscreened"] else "Not needed (0 screened)")
        screening_rows.append(f"| {key} | {row['additional_pass']}/{row['screened_additional']} | "
                              f"{top_up} | {row['selected']} |")
    resource_rows = []
    for number in (1, 2):
        row = s["resources"][f"run{number}"]
        resource_rows.append(f"| Run {number} | {row['sum_repo_seconds']:.3f} | "
                             f"{row['max_repo_seconds']:.3f} | {row['controls_wall_seconds']:.3f} |")
    rate_sens = []
    for key in ("largest_positive_owner", "largest_sample_owner"):
        row = s["sensitivities"][key]
        rate_sens.append(f"{row['remaining_positives']}/{row['remaining_sampled']} ({row['rate_percent']}%)")
    for key in ("stable", "first_launcher"):
        row = s["sensitivities"][key]
        rate_sens.append(f"{row['F']}/{row['size']} ({row['rate_percent']}%)")
    return {
        "conditional headline and bounds": (
            all(core_headline in doc for doc in (brief, results, paper, readme))
            and all(bounds in doc for doc in (brief, results, paper))
            and all("checkout-induced direct-launch incompatibility" in doc.lower()
                    and "core.autocrlf=true" in doc and "core.autocrlf=false" in doc
                    for doc in (brief, results, paper, readme))
        ),
        "claim boundaries and trend wording": (
            all(claims_are_conditional(doc) for doc in docs.values())
            and "github-wide prevalence" in brief.lower()
            and "trend verification was not established" in novelty.lower()
            and s["novelty"]["trend"] == "not_verified"
        ),
        "percentages match adjacent counts": all(percentages_match(doc) for doc in docs.values()),
        "S5 disclosed in paper, brief, results and freeze": (
            all(s5 in doc.lower() and "fresh clones" in doc.lower()
                and ("one vm" in doc.lower() or "same vm" in doc.lower())
                for doc in (brief, results, paper))
            and "s5 cross-environment replay was not evaluated" in spec.lower()
            and "shared one vm" in spec.lower()
        ),
        "static baseline in paper, brief and results": (
            all(f"{name} {value}" in paper for name, value in zip(("TP", "FP", "FN", "TN"), static_values))
            and f"| Conversion observed | TP {static_values[0]} | FP {static_values[1]} |" in results
            and f"| No conversion observed | FN {static_values[2]} | TN {static_values[3]} |" in results
            and all(f"{value} {label}" in brief for value, label in
                    zip(static_values, ("true positives", "false positives", "false negatives", "true negatives")))
            and all(f"{static['FP']}/{m['exposure'][0]}" in doc for doc in (paper, brief, results))
        ),
        "reported distributions, strata and sensitivities": (
            all(row in results for row in (*run_rows, *strata_markdown))
            and all(row in paper for row in strata_tex)
            and all(" & ".join([label, *(str(m["run1"][code]) for code in CODES)]) in paper
                    for label in ("Run 1", "Run 2", "Paired D"))
            and all(rate in results and rate in paper for rate in rate_sens)
            and "complete-case sensitivity" in results.lower() and "complete-case sensitivity" in paper.lower()
        ),
        "eligibility, launch observation and construct-validity disclosures": (
            all("whole-token" in doc and "substring" in doc
                for doc in (spec, brief, results, paper, readme))
            and all("15/194" in doc for doc in (spec, brief, results, paper))
            and all(f"Static revalidation checked {s['eligibility_revalidation']['checked']}/249 passers."
                    in doc and f"{s['eligibility_revalidation']['unverified']}/249 were unverified."
                    in doc for doc in (spec, results, brief, paper))
            and all(all(word in doc for word in ("172 direct-form", "279 env-form", "ENOENT", "127",
                                                 "child exit status", "mount namespace"))
                    for doc in (spec, paper, readme))
            and all(s["construct_validity"] in doc for doc in (brief, paper))
        ),
        "strict clean-entry reporting": all(
            all(value in doc for value in ("0/240", "1/240", "17/240", "223/240", "[194/240, 211/240]",
                                           "194/223 (87.0%)", "14/208", "34/34",
                                           "kdeldycke/meta-package-manager"))
            for doc in (brief, results, spec, readme, paper)
        ),
        "strict eligibility sensitivity reporting": (
            all(all(value in doc for value in ("193/240", "18/240", "222/240",
                                               "[193/240, 211/240]", "193/222 (86.9%)",
                                               "matheusml/zsh-ai"))
                for doc in (brief, results, spec, readme, paper))
            and all("9 retain" in doc for doc in (brief, results, spec, readme, paper))
            and "193/240" in audit and "[193/240, 211/240]" in audit
            and "historically screened frame" in paper
            and "repository attributes were respected" in paper
        ),
        "screening, resources, audit and freeze records": (
            all(row in records for row in screening_rows + resource_rows)
            and all(f"| {key} | {value} |" in records for key, value in frame["selected_evidence_counts"].items())
            and all(entry["sha256"] in spec for entry in s["hashes"].values())
            and s["hashes"]["protocol"]["frozen_utc"] in spec
            and s["hashes"]["frame_lock"]["locked_utc"] in spec
            and f"{a['initial_agreed']}/{a['total']}" in audit
            and f"{a['unresolved_with_reason']}/{a['unresolved_reason_total']}" in audit
            and f"{s['resources']['run2_restart_after']}/{n}" in spec
            and all(re.search(rf"\| {key} .*? \| PASS \|", docs["SPEC_FREEZE.md"])
                    for key in (*s["gates"], *(key for key in s["secondary"] if key != "S5")))
        ),
    }


def verify_release():
    path = ROOT / HANDOFF
    entries = list(path.iterdir())
    flat = set(entry.name for entry in entries) == set(HANDOFF_FILES) and all(
        entry.is_file() and not entry.is_symlink() and os.access(entry, os.R_OK) for entry in entries
    )
    sums = hashlib.sha256(bytes_at(ZIP)).hexdigest() + "  " + Path(ZIP).name + "\n"
    with zipfile.ZipFile(ROOT / ZIP) as archive:
        names = archive.namelist()
        contents = (len(names) == len(PACKAGE) and set(names) == set(PACKAGE)
                    and all(archive.read(name) == bytes_at(name) for name in PACKAGE))
    return {
        "ten flat readable handoff files": flat,
        "handoff paper.tex.txt byte identity": bytes_at(f"{HANDOFF}/paper.tex.txt") == bytes_at("paper/paper.tex"),
        "all handoff copies match": flat and all(bytes_at(f"{HANDOFF}/{name}") == bytes_at(original)
                                                 for name, original in HANDOFF_FILES.items()),
        "source bundle matches current sources": bytes_at("SOURCE_BUNDLE.py") == source_bundle().encode("utf-8"),
        "release archive matches package files": contents,
        "release SHA-256": bytes_at(SUMS) == sums.encode("ascii"),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", action="store_true", help="Write the verification log after checks")
    options = parser.parse_args()
    lines = []

    def check(name, passed):
        line = f"{'PASS' if passed else 'FAIL'} {name}"
        lines.append(line)
        print(line, flush=True)

    def group(name, run):
        try:
            for label, passed in run().items():
                check(label, passed)
        except (OSError, ValueError, TypeError, KeyError, IndexError, ArithmeticError,
                subprocess.SubprocessError, zipfile.BadZipFile) as error:
            check(f"{name} ({error})", False)

    try:
        summary = load("summary.json")
        docs = {name: (ROOT / name).read_text(encoding="utf-8") for name in DOCS}
    except (OSError, ValueError) as error:
        check(f"package input ({error})", False)
        return 1

    group("outcome arithmetic", lambda: outcome_math(summary))
    group("strict sensitivity and revalidation", lambda: {
        "strict clean-entry arithmetic and gate thresholds": check_strict(summary),
        "strict eligibility sensitivity vs digest and combined gates": check_strict_eligibility(summary),
        "static eligibility revalidation digest": check_revalidation(summary),
    })
    group("gates and digests", lambda: {
        "frame arithmetic": check_frame(summary),
        "Track B B1–B11 pass and Track A ineligible": check_gates(summary),
        "secondary gates and S5 not_evaluated": check_secondary(summary),
        "frame and audit digests match summary": (
            load("data/frame_digest.json") == summary["frame"]
            and load("manual_audit/audit_digest.json") == summary["audit"]
        ),
    })
    group("documents", lambda: doc_checks(summary, docs))
    group("release artifacts", verify_release)

    def page_check():
        output = subprocess.check_output(["pdfinfo", str(ROOT / "paper/paper.pdf")], text=True, timeout=15)
        match = re.search(r"^Pages:\s+(\d+)$", output, re.M)
        return {"paper has exactly 3 pages": bool(match and int(match[1]) == 3)}

    group("paper pages", page_check)

    def test_check():
        run = subprocess.run([sys.executable, str(ROOT / "tests/test_core.py")], cwd=ROOT,
                             env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}, text=True,
                             capture_output=True, timeout=360)
        match = re.search(r"^(\d+)/(\d+)\s*$", run.stdout, re.M)
        passed = run.returncode == 0 and bool(match and match[1] == match[2] and int(match[1]) > 0)
        if not passed:
            print(run.stdout + run.stderr, end="", flush=True)
        return {f"production tests ({match[0].strip() if match else 'no count'})": passed}

    group("production tests", test_check)

    upstream = ROOT.parent / "p120-checkout-shebang"
    historical_pass = True
    historical_log = ""
    if upstream.exists():
        try:
            run = subprocess.run(
                [sys.executable, str(ROOT / "scripts/verify_historical.py"), str(upstream)],
                cwd=ROOT, capture_output=True, text=True, timeout=30,
            )
            historical_pass = run.returncode == 0
            historical_log = run.stdout
            print(run.stdout + run.stderr, end="", flush=True)
        except (OSError, subprocess.SubprocessError) as error:
            historical_pass = False
            print(f"FAIL historical validation ({error})", flush=True)
    else:
        print("Historical validation skipped (upstream not in package)", flush=True)

    all_pass = all(line.startswith("PASS ") for line in lines)
    expected = "\n".join([*lines, "PASS verification log", "PASS package verification"]) + "\n"
    if options.record and all_pass and historical_pass:
        (ROOT / LOG).write_text(expected + ("\n" + historical_log if historical_log else ""), encoding="utf-8")
    log_matches = False
    if all_pass and (ROOT / LOG).is_file():
        recorded = (ROOT / LOG).read_text(encoding="utf-8")
        aggregate, marker, historical = recorded.partition("\nHistorical validation\n")
        log_matches = aggregate == expected and (
            not marker or not historical_log or "Historical validation\n" + historical == historical_log
        )
    check("verification log", log_matches)
    check("package verification", log_matches and historical_pass)
    return 0 if log_matches and historical_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
