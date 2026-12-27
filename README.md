# P120 CheckoutShebang

The study confirmed checkout-induced direct-launch incompatibility in 194/240 (80.8%) repositories in a frozen, balanced, historically screened frame. It compared authentic `core.autocrlf=true` and `core.autocrlf=false` checkouts of each pinned commit. Git applied repository attributes in both settings. Exposure was 208/240 (86.7%). Track B passed. S5 cross-environment replay was not evaluated. Both runs used fresh clones on one VM.

The frozen eligibility rule required whole-token documentation and loader mentions. Historical screening also accepted path substrings and basenames followed by a slash. The packaged CLI applies the frozen rule. The [freeze record](SPEC_FREEZE.md) describes the deviation and the static revalidation.

Both runs coded `kdeldycke/meta-package-manager` as E. Its treatment shim reached entry with `-f\r` in argv and recorded `success=false`. Applying the frozen clean-entry requirement gives E 0/240, X 1/240, 17/240 unresolved and 223/240 conclusive per run. The strict bounds are [194/240, 211/240]. The strict complete-case sensitivity is 194/223 (87.0%). The static rule still yields TP 194, FP 14, FN 0 and TN 32. Zero false positives meet E and all 14/208 exposed cases without confirmation are unresolved. B4 and B8 pass under strict counts and S7 records reasons for 34/34 unresolved outcomes. Strict-eligibility revalidation: of 10 locked selection-changed positives, 9 retain a confirmed launcher in the strict top-5 selection; only `matheusml/zsh-ai` loses all confirmed launchers and evidence (no spare promoted). Combined strict clean-entry plus strict-eligibility sensitivity: F 193/240, 18/240 unresolved, 222/240 conclusive and stable, bounds [193/240, 211/240], complete-case 193/222 (86.9%); B4 and B8 still pass.

The estimate applies to the sampled frame. Population prevalence and user impact remain unknown.

## Local auditor

```sh
python3 src/cli.py audit /path/to/repo
python3 src/cli.py audit file:///path/to/repo --ref SHA --json
python3 src/cli.py --help
```

The auditor requires Linux, Python 3.10+, Git, util-linux `unshare` and `mount`, and working user and mount namespaces. It defaults to the cloned HEAD. A named pin must resolve in the clone. It deletes its scratch clones on exit. Local paths and `file://` URLs work offline.

The CLI reports launcher evidence and observations, plus a repository code. Exit 0 means N or E. Exit 1 means F. Exit 2 covers unresolved results, ineligibility and errors. A namespace setup failure reports `namespace_unavailable`.

The historical study measured the launchers in its frame lock. Each run recorded 172 direct-form and 279 env-form confirming launchers, each with an additional attempt. Direct attempts returned ENOENT with no child exit status, consistent with failure before entry. The records give no evidence that a launcher body ran. Env lookups exited 127. The packaged CLI records direct ENOENT inside its mount namespace and repeats only the guarded env lookup outside it. Its shim records argv and exits at entry.

## Verify and review

Run `python3 scripts/verify.py` with working mount namespaces for the synthetic tests. If the upstream archive is available, the verifier also compares the raw historical records with the summary. Run `python3 scripts/build_release.py` after compiling the paper to regenerate the handoff, source bundle, archive, checksum and verification log.

[Brief](BRIEF.md) · [Results](RESULTS_SUMMARY.md) · [Freeze record](SPEC_FREEZE.md) · [Paper](paper/paper.pdf) · [Summary data](summary.json) · [Release](release/checkout-shebang-p120.zip)
