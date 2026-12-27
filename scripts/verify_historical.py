"""Validate historical P120 accounting from read-only archived JSON records."""

import argparse
from collections import Counter
import errno
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
CODES = "FENBUTADX"
PRECEDENCE = "FDTAUBXEN"
DOC_LOADER = {"E-DOC", "E-LOADER"}
LOCATION = {"E-BINPATH", "E-ROOT", "E-PLUGIN", "E-SCRIPTS"}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def require(condition, label):
    if not condition:
        raise ValueError(label)


def distribution(codes):
    counts = Counter(codes)
    return {code: counts[code] for code in CODES}


def clean_entry(call, suffix):
    argv = call.get("argv")
    return (call.get("reached") is True and call.get("success") is True
            and call.get("exit_code") == 0 and call.get("timeout") is False
            and call.get("exec_errno") is None and bool(call.get("shim"))
            and isinstance(argv, list) and len(argv) in {2, 3}
            and all(isinstance(arg, str) and "\r" not in arg for arg in argv)
            and argv[-1].startswith("/") and argv[-1].endswith(suffix))


def treatment_fields(line):
    return re.split(rb"[ \t]+", line.removesuffix(b"\n")[2:].strip(b" \t"), maxsplit=1)


def confirm(raw, launcher, categories):
    path = launcher["path"]
    ref = bytes.fromhex(launcher["ref_shebang_hex"])
    treat = bytes.fromhex(launcher["treat_shebang_hex"])
    require(bool(categories) and path in raw["evidenced"]
            and clean_entry(launcher["reference"], f"/reference/{path}")
            and ref.startswith(b"#!") and treat.startswith(b"#!")
            and treat.endswith(b"\r\n") and treat[:-2] + b"\n" == ref
            and launcher["exposure"] is True and launcher["intended_interpreter_exists"] is True
            and clean_entry(launcher["reversal"], "/reversed-launcher")
            and not (raw.get("reason") or launcher.get("reason")),
            f"confirmation prerequisites for {raw['full_name']}:{path}")

    form = launcher["form"]
    call, additional = launcher["treatment"], launcher["unshimmed"]
    fields = treatment_fields(treat)
    require(launcher["treatment_prediction"] == form and bool(call["shim"])
            and call["timeout"] is False and call["exec_errno"] is None
            and additional["shim"] is None and additional["reached"] is False
            and additional["timeout"] is False and additional["success"] is False,
            f"treatment and additional attempt for {raw['full_name']}:{path}")
    if form == "direct":
        failure = (fields[0].endswith(b"\r") and call["reached"] is False
                   and call["exit_code"] == 127 and additional["exec_errno"] == errno.ENOENT
                   and additional["exit_code"] is None)
    elif form == "env":
        argv = call["argv"]
        failure = (len(fields) == 2 and fields[0] == b"/usr/bin/env" and b"\r" in fields[1]
                   and call["reached"] is True and call["exit_code"] == 0 and len(argv) == 3
                   and argv[1].encode() == fields[1] and argv[-1].startswith("/")
                   and argv[-1].endswith(f"/treatment/{path}")
                   and additional["exit_code"] == 127 and additional["exec_errno"] is None)
    else:
        failure = False
    require(failure, f"interpreter-resolution failure for {raw['full_name']}:{path}")
    return form


def read_run(main, number, frame):
    paths = sorted((main / f"run{number}").glob("*.json"))
    require(len(paths) == len(frame), f"run {number} checkpoint count")
    records, positives, strict, reclassified = {}, {}, {}, {}
    attempts = Counter()
    for path in paths:
        raw = read(path)
        name = raw["full_name"]
        require(name in frame and name not in records, f"run {number} unique frame identity: {name}")
        locked = frame[name]
        require(raw["run"] == number and all(raw[key] == locked[key]
                for key in ("index", "owner", "stratum", "spdx", "sha")),
                f"run {number} pinned identity: {name}")
        for role, autocrlf in (("reference", "false"), ("treatment", "true")):
            check = raw["checkout"][role]
            require(check["head"] == locked["sha"] and check["core.autocrlf"] == autocrlf,
                    f"run {number} {role} checkout pin and mode: {name}")

        launchers = raw["launchers"]
        selected = locked["selected_launchers"]
        categories = {row["path"]: row["categories"] for row in locked["evidenced"]}
        require([row["path"] for row in launchers] == selected
                and raw["evidenced"] == categories,
                f"run {number} frozen selection: {name}")
        codes, strict_codes, paths_f = [], [], {}
        for launcher in launchers:
            code, launcher_path = launcher["code"], launcher["path"]
            require(code in CODES and len(code) == 1 and launcher["confirmed"] is (code == "F"),
                    f"run {number} launcher code: {name}:{launcher_path}")
            codes.append(code)
            if code == "F":
                attempts[confirm(raw, launcher, categories[launcher_path])] += 1
                paths_f[launcher_path] = categories[launcher_path]
            if code == "E" and not clean_entry(launcher["treatment"], f"/treatment/{launcher_path}"):
                call = launcher["treatment"]
                if raw["code"] == "E":
                    reclassified[name] = {"path": launcher_path, "argument": call["argv"][1],
                                          "reached": call["reached"], "success": call["success"],
                                          "reason": "Treatment shim argv contained a carriage return."}
                code = "X"
            strict_codes.append(code)
        require(raw["code"] == min(codes, key=PRECEDENCE.index)
                and raw["exposure"] is any(row["exposure"] for row in launchers)
                and raw["confirmed"] is bool(paths_f), f"run {number} repository aggregation: {name}")
        records[name] = raw
        strict[name] = min(strict_codes, key=PRECEDENCE.index)
        if paths_f:
            positives[name] = paths_f
    return records, positives, strict, reclassified, dict(attempts)


def strict_summary(main, runs, ledger, reclassified, historical_summary):
    first, second = runs
    records, _, codes, _, _ = first
    strict_distributions = [distribution(run[2].values()) for run in runs]
    size, f = main["size"], strict_distributions[0]["F"]
    conclusive = [sum(row[code] for code in "FEN") for row in strict_distributions]
    stable = sum(code in "FEN" and code == second[2][name] for name, code in codes.items())
    unresolved = [size - count for count in conclusive]
    exposed_unresolved = sum(raw["exposure"] and codes[name] not in "FEN" for name, raw in records.items())
    reasons = [
        sum(code not in "FEN" and
            bool(run[3][name]["reason"] if name in run[3] else ledger[name]["reason"][f"run{number}"])
            for name, code in run[2].items())
        for number, run in enumerate(runs, 1)
    ]
    b4 = historical_summary["gates"]["B4"]["required"][0]
    b8 = historical_summary["gates"]["B8"]["required"]
    rate_num, rate_den = b8["F_rate"]
    return {
        "reclassified": {"repository": next(iter(reclassified)), **next(iter(reclassified.values()))},
        "run1": strict_distributions[0], "run2": strict_distributions[1],
        "unresolved": unresolved, "conclusive": conclusive,
        "bounds": [[f, size], [f + unresolved[0], size]],
        "complete_case": [f, conclusive[0]],
        "complete_case_rate_percent": round(100 * f / conclusive[0], 1),
        "exposed_unresolved": [exposed_unresolved, main["exposure"][0]],
        "static_FP": {"E": strict_distributions[0]["E"], "unresolved": exposed_unresolved, "N": 0},
        "B4": {"observed": [conclusive[0], size], "status": "pass" if conclusive[0] >= b4 else "fail"},
        "B8": {"stable": [stable, size], "F": [f, stable],
               "status": "pass" if stable >= b8["stable"] and rate_den * f >= rate_num * stable else "fail"},
        "S7": [sum(reasons), sum(unresolved)],
    }


def verify(main, summary):
    for filename, key in (("MAIN_PROTOCOL.md", "protocol"), ("frame_lock.json", "frame_lock")):
        require(hashlib.sha256((main / filename).read_bytes()).hexdigest()
                == summary["hashes"][key]["sha256"], f"archived {filename} SHA-256")
    repositories = read(main / "frame_lock.json")["repositories"]
    frame = {repo["full_name"]: repo for repo in repositories}
    m = summary["main"]
    require(len(frame) == len(repositories) == m["size"]
            and len({row["owner"] for row in repositories}) == summary["frame"]["owners"],
            "unique frame repositories and owners")
    runs = [read_run(main, number, frame) for number in (1, 2)]
    (one, f_one, strict_one, reclassified, _), (two, f_two, strict_two, replay_reclassified, _) = runs
    require(len(reclassified) == 1 and reclassified == replay_reclassified
            and all(one[name]["code"] == two[name]["code"] == "E"
                    and strict_one[name] == strict_two[name] == "X" for name in reclassified),
            "sole historical E reclassification in both runs")
    agreement = sum(one[name]["code"] == two[name]["code"] for name in frame)
    exposure_agreement = sum(one[name]["exposure"] == two[name]["exposure"] for name in frame)
    same_path = {name for name in f_one.keys() & f_two.keys() if f_one[name].keys() & f_two[name].keys()}
    agreeing_codes = [one[name]["code"] if one[name]["code"] == two[name]["code"] else "D"
                      for name in frame]
    require(distribution(agreeing_codes) == summary["sensitivities"]["paired_D"]["distribution"],
            "paired-D distribution")
    require(m["agreement"] == agreement and m["exposure_agreement"] == exposure_agreement
            and m["positive_replay"] == [len(f_one.keys() & f_two.keys()), len(f_one)]
            and m["same_launcher_path"] == m["all_conditions"]
            == m["authentic_pinned_treatment_both_runs"] == [len(same_path), len(f_one)]
            and m["confirmed_owners"] == len({frame[name]["owner"] for name in f_one}),
            "outcome and exposure agreement; positive and same-launcher replay")

    baseline = summary["static_baseline"]
    confusion = Counter((row["exposure"], row["code"] == "F") for row in one.values())
    require([baseline[key] for key in ("TP", "FP", "FN", "TN")]
            == [confusion[key] for key in ((True, True), (True, False), (False, True), (False, False))],
            "static baseline confusion counts")
    for stratum, expected in summary["strata"].items():
        require(sum(row["stratum"] == stratum and row["code"] == two[name]["code"]
                    for name, row in one.items()) == expected["agreement"],
                f"stratum {stratum} outcome agreement")

    for index, (records, positives, _, _, attempts) in enumerate(runs):
        number = index + 1
        observed = distribution(row["code"] for row in records.values())
        exposure = sum(row["exposure"] for row in records.values())
        require(m[f"run{number}"] == observed and m["exposure"][index] == exposure
                and m["conclusive"][index] == sum(observed[code] for code in "FEN"),
                f"run {number} distribution, exposure and conclusive coverage")
        confirmation = summary["historical_observations"][f"run{number}"]
        require(confirmation == {"confirming_launchers": sum(attempts.values()),
                                 "additional_attempts": attempts},
                f"run {number} confirming launchers and additional attempts")
        for stratum, expected in summary["strata"].items():
            subset = [row for row in records.values() if row["stratum"] == stratum]
            require(len(subset) == expected["sampled"] and
                    distribution(row["code"] for row in subset) == expected[f"run{number}"]
                    and sum(row["exposure"] for row in subset) == expected["exposure_run1"],
                    f"run {number} stratum {stratum} accounting")
        for allowed, key in ((DOC_LOADER, "doc_loader_only"), (LOCATION, "location_only")):
            count = sum(all(set(categories) <= allowed for categories in paths.values())
                        for paths in positives.values())
            require(summary["historical_observations"][key] == [count, len(positives)],
                    f"run {number} {key} positive repositories")

    audit = read(main / "audit.json")
    audited = audit["rows"]
    audited_f = {row["full_name"]: row for row in audited if row["kind"] == "positive"}
    audited_other = {row["full_name"]: row for row in audited if row["kind"] == "nonpositive_sample"}
    details = summary["audit"]
    require(audited_f.keys() == f_one.keys() and audited_other.keys() == set(audit["nonpositive_sample"])
            and not (audited_f.keys() & audited_other.keys())
            and len(audited_f) == details["positive_checked"]
            and len(audited_other) == details["non_positive_checked"]
            and len(audited) == audit["audited"] == details["total"] == len(audited_f) + len(audited_other)
            and sum(row["audit_confirms"] is True for row in audited)
            == audit["audit_confirmed"] == details["initial_agreed"], "controller audit coverage and agreement")
    for name, row in audited_f.items():
        require(row["recorded_code"] == one[name]["code"]
                and set(row["confirmed_paths"]) == set(f_one[name]) == set(f_two[name])
                and row["evidence_categories"] == f_one[name]
                and row["checks"]["authentic_checkout"] is True
                and all(len(row["checks"][path]) == details["confirmation_conditions"]
                        and all(value is True for value in row["checks"][path].values())
                        for path in row["confirmed_paths"]), f"audited confirmation paths: {name}")
    for name, row in audited_other.items():
        require(row["recorded_code"] == row["recomputed_code"] == one[name]["code"]
                and row["exposure_recorded"] == row["exposure_recomputed"] == one[name]["exposure"]
                and row["reason_present_if_unresolved"] is True, f"seeded audit record: {name}")
    entries = read(main / "ledger.json")
    ledger = {row["full_name"]: row for row in entries}
    require(ledger.keys() == frame.keys() and len(entries) == len(ledger) == details["ledger_complete"]
            == details["ledger_total"], "ledger completeness")
    historical_reasons = []
    for name, entry in ledger.items():
        require(all(entry[key] == frame[name][key] for key in ("index", "owner", "stratum", "sha", "spdx")),
                f"ledger matches frame identity: {name}")
        for number, records in enumerate((one, two), 1):
            raw = records[name]
            require(entry[f"run{number}"] == raw["code"]
                    and entry[f"exposure_run{number}"] is raw["exposure"],
                    f"ledger matches run {number}: {name}")
            if raw["code"] not in "FEN":
                historical_reasons.append(bool(entry["reason"].get(f"run{number}")))
    require(sum(historical_reasons) == details["unresolved_with_reason"]
            and len(historical_reasons) == details["unresolved_reason_total"], "historical unresolved reasons")

    revalidation = read(ROOT / "data/revalidation_digest.json")
    affected, unverified = (revalidation[key] for key in ("affected", "unverified_repositories"))
    require(all(row["frame_selected"] == (row["name"] in frame)
                and (row["name"] not in frame or row["sha"] == frame[row["name"]]["sha"])
                for row in affected + unverified), "revalidation names and pins vs frame")
    require(sum(row["name"] in f_one and row["historical_selection"] != row["strict_selection"]
                for row in affected) == revalidation["frame_selected_confirmed_with_selection_changes"]
            and sum(row["name"] in f_one for row in unverified)
            == revalidation["frame_selected_confirmed_unverified"], "possible F effect of revalidation")
    require(strict_summary(m, runs, ledger, reclassified, summary) == summary["strict_clean_entry"],
            "strict clean-entry sensitivity")

    # Strict-eligibility sensitivity, recomputed from archived records:
    # selection-changed locked repos from the revalidation digest, confirmed
    # launcher paths from both runs (cross-checked against audit above).
    sens = summary["strict_eligibility_sensitivity"]
    changed = [row for row in affected if row["frame_selected"]
               and row["historical_selection"] != row["strict_selection"]]
    require(all(row["name"] in f_one and row["name"] in f_two for row in changed),
            "selection-changed locked repositories are confirmed in both runs")
    retained = [row["name"] for row in changed
                if set(f_one[row["name"]]) & set(row["strict_selection"])
                and set(f_two[row["name"]]) & set(row["strict_selection"])]
    evicted = [row["name"] for row in changed if row["name"] not in retained]
    require(len(changed) == sens["selection_changed_locked"]
            == sens["selection_changed_confirmed"]
            and len(retained) == sens["retain_confirmed_launcher_in_strict_top5"]
            and len(evicted) == sens["lose_all_confirmed_launchers"]
            and evicted == [sens["evicted_repository"]]
            and sens["spare_promoted"] is False
            and all(not row["strict_selection"] for row in changed
                    if row["name"] in evicted),
            "strict-eligibility 9/10 retained vs evicted split")
    # Combined strict clean-entry + strict eligibility: evicted repo counts
    # as unresolved in the retained 240 denominator (no spare promoted).
    size = m["size"]
    combined_codes = {name: ("X" if name in evicted else code)
                      for name, code in strict_one.items()}
    combined_codes2 = {name: ("X" if name in evicted else code)
                       for name, code in strict_two.items()}
    c_f = sum(code == "F" for code in combined_codes.values())
    c_conclusive = sum(code in "FEN" for code in combined_codes.values())
    c_stable = sum(code in "FEN" and code == combined_codes2[name]
                   for name, code in combined_codes.items())
    c_unresolved = size - c_conclusive
    b4_required = summary["gates"]["B4"]["required"][0]
    b8_required = summary["gates"]["B8"]["required"]
    rate_num, rate_den = b8_required["F_rate"]
    require(sens["combined_strict_clean_entry_and_eligibility"] == {
        "denominator": size, "F": c_f, "unresolved": c_unresolved,
        "conclusive": c_conclusive, "stable": c_stable,
        "bounds": [[c_f, size], [c_f + c_unresolved, size]],
        "complete_case": [c_f, c_conclusive],
        "B4": "pass" if c_conclusive >= b4_required else "fail",
        "B8": "pass" if c_stable >= b8_required["stable"]
              and rate_den * c_f >= rate_num * c_stable else "fail",
    }, "combined strict clean-entry + eligibility bounds and B4/B8")
    print(f"Strict eligibility: {len(retained)}/{len(changed)} retain a confirmed "
          f"launcher in strict top-5; evicted {evicted}. Combined F {c_f}/{size}, "
          f"conclusive/stable {c_conclusive}/{size}, bounds "
          f"[{c_f}/{size}, {c_f + c_unresolved}/{size}].")
    for number, run in enumerate(runs, 1):
        attempts = run[4]
        print(f"Run {number}: {len(run[1])}/{m['size']} positives; "
              f"{attempts['direct']} direct and {attempts['env']} env additional attempts.")
    doc, total = summary["historical_observations"]["doc_loader_only"]
    location, _ = summary["historical_observations"]["location_only"]
    strict_f, strict_total = summary["strict_clean_entry"]["complete_case"]
    print(f"Doc/loader-only evidence: {doc}/{total}. Location-only evidence: {location}/{total}. "
          f"Strict complete case: {strict_f}/{strict_total}.")
    print(f"Compared {len(frame)} frame pins and both run ledgers. "
          f"Same-path replay: {len(same_path)}/{len(f_one)}. Audit: {details['initial_agreed']}/{len(audited)}.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", nargs="?", type=Path, default=ROOT.parent / "p120-checkout-shebang")
    options = parser.parse_args()
    print("Historical validation", flush=True)
    try:
        verify(options.upstream.resolve() / "main", read(ROOT / "summary.json"))
    except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
        print(f"FAIL historical validation ({error})")
        return 1
    print("PASS historical validation")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
