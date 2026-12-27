# Protocol freeze

The confirmatory protocol froze on **2026-12-27T01:01:10Z**, before main screening and before main outcomes. Its SHA-256 was `8735725425d04e14c66d876e9a93375a55b519bb0b1f68ac959e114ce40ef749`. The frame locked on **2026-12-27T01:43:23Z** with SHA-256 `a2048d3fdcaa0e504c239f33661037e5a7dd8ddd5ccc4d4b6ca99287b55a323c`.

**S5 cross-environment replay was not evaluated.** Run 1 and the fresh-clone replay shared one VM. S5 neither rescues nor sinks Track B.

## Frame and estimand

The estimand is confirmed-failure discovery for checkout-induced direct-launch incompatibility in this frozen, balanced, historically screened frame. It compares `core.autocrlf=true` treatment with `core.autocrlf=false` reference at the same pinned commit. Git applies repository attributes normally. The strata had 80 repositories each by design.

| Stratum | Frozen search topics and minimum stars |
| --- | --- |
| S1 CLI | cli 100 |
| S2 Install/setup/environment | dotfiles 100, installer 50, package-manager 100 |
| S3 Plugins/automation | vim-plugin 100, tmux-plugin 50, zsh-plugin 50, github-action 100, automation 100 |

The queries required pushes since 2024-01-01 and excluded archived repositories and forks. Discovery required size at most 102400 KB and an SPDX license other than `NOASSERTION`. Repositories were deduplicated in query order and shuffled per stratum with seed 20261227. Screening used the first 80 passers in the frozen order after re-screening 100 additional pilot pins per stratum and topping up from previously unscreened candidates where needed. Pilot cases were excluded. The [records digest](RECORDS_DIGEST.md) gives counts.

## Eligibility and selection

Base eligibility requires pinned mode `100755` and `#!` on line one. Paths containing `test`, `tests`, `fixture`, `fixtures`, `example`, `examples`, `vendor`, `third_party` or `node_modules` are excluded. The first 200 executable paths are considered in sorted order. Distribution evidence is required.

- E-BIN uses a root `package.json` bin value. E-ACTION uses a path occurrence in root `action.yml` or `action.yaml`.
- E-DOC uses a path, `./` plus path or basename as a whole token in root README, `pyproject.toml`, `setup.py` or `setup.cfg`. Neither edge may be flanked by `[A-Za-z0-9_.\-/]`. E-LOADER uses equivalent mentions in root tmux or zsh loaders or `plugin/*.vim`.
- E-BINPATH, E-ROOT and E-PLUGIN cover the top-level `bin` directory, repository root and top-level `plugin`, `plugins` or `after` directories. E-SCRIPTS covers a file directly under `script` or `scripts`.
- Weak evidence excludes dot-prefixed or CI segments and delimited test, tests or CI basenames. E-BIN and E-ACTION remain valid on those paths.

The recorded instrument read pinned blob prefixes of up to 256 KiB from up to 24 metadata files, sorted by path. Select at most five launchers, ranked by strongest evidence in the order explicit bin/action, docs/loader, bin path/root, plugin, scripts. Break ties with repository-name stem match, preferred directory (root, bin, scripts), path depth and SHA-256 of the full repository name, NUL and path.

## Launch and accounting

A private user and mount namespace bind-mounts a trusted shim over the intended interpreter. The shim records argv and exits at entry. The packaged CLI records direct ENOENT inside the mounted namespace via `execve`. The guarded env case also checks the real `/usr/bin/env` lookup, which exits 127 before launching anything. The launcher body remains opaque. Reversal strips CR from the shebang of a diagnostic copy only. Launch timeout is 5 s, with process-group termination. The repository budget is 600 s.

Supported forms are direct absolute interpreter paths with an optional single argument and `/usr/bin/env <prog>` without flags. Lines at least 256 bytes long or containing NUL are unsupported. F is confirmed failure, E requires conversion and clean treatment shim entry, N is no conversion with both entries clean, B is missing or unsuccessful reference interpreter, U is unsupported, T is timeout, A is unavailable source, D is replay disagreement and X is other unresolved. Aggregate in order F > D > T > A > U > B > X > E > N. Preserve exposure separately. Run 1 is primary. Bounds are F/240 through (F+Q)/240, where Q is unresolved. Complete-case is a sensitivity.

## Frozen gates and outcomes

| Gate | Required | Observed | Status |
| --- | --- | --- | --- |
| B1 Confirmed | ≥12/240 | 194/240 | PASS |
| B2 Confirmed owners | ≥8 | 186 | PASS |
| B3 Strata | ≥2 F in ≥2 strata | 61, 67, 66 | PASS |
| B4 Conclusive | ≥216/240 | 224/240 | PASS |
| B5 Code agreement | ≥228/240 | 240/240 | PASS |
| B6 Positive replay | ≥19/20 (95%) | 194/194 | PASS |
| B7 Remove largest positive owner | ≥1/25 (4%) | 192/238 | PASS |
| B8 Stable subset | ≥216 stable and ≥1/25 (4%) F | 224 stable and 194 F | PASS |
| B9 Confirmation conditions | All eight for every F | 194/194 against the historically screened lock (condition 1 deviation disclosed below; strict sensitivity closes it) | PASS |
| B10 Controls | 12/12 both runs | 12/12 both runs | PASS |
| B11 Authentic treatment pin | Every F both runs | 194/194 | PASS |
| S1 Exposure | ≥24/240 | 208/240 | PASS |
| S2 Exposure agreement | ≥228/240 | 240/240 | PASS |
| S3 Evidence audit | Every F and 30 seeded non-positives | 194 and 30 | PASS |
| S4 Initial audit agreement | ≥19/20 (95%) | 224/224 | PASS |
| S5 Cross-environment replay | Second environment | Single VM | NOT EVALUATED |
| S6 Ledger completeness | 240/240 | 240/240 | PASS |
| S7 Unresolved reasons | All both runs | 32/32 | PASS |

Track B passed. Track A was not invoked because Track B passed. Eligibility was the only unmet Track A criterion.

## Changes and deviations

Pilot eligibility lacked distribution evidence. That prompted the main rule before protocol freeze. During main screening, after 31 checkpoints, the instrument moved from a partial clone with lazy fetches to a full depth-one clone of the same pins. The clone change preserved the tree reads and the historical screening and selection implementation. Q00/ouroboros was replaced before lock after a clone timeout under the protocol rule. There were no replacements after lock.

Run 2 resumed from checkpoints after a runtime restart at 129/240. No repository was re-measured or replaced. Both runs used the same environment, so S5 was not evaluated. The controller audit was script-assisted and non-blind.

Frozen section 3 requires whole-token matching for documentation and loader evidence. Historical screening accepted unrestricted path substrings and accepted a trailing slash after a basename. The packaged classifier applies the frozen boundary. All confirming launchers relied exclusively on documentation or loader evidence in 15/194 positive repositories.

The static pass fetched the pinned commits for all 249 historical passers, including nine spares. It read tracked modes, shebang prefixes and bounded metadata from bare scratch repositories and deleted them after inspection. Clone or read failures were recorded as unverified.

Static revalidation checked 249/249 passers. 0/249 were unverified. It found changes in 35/249 passers. The evidenced launcher set changed in 4/249 and evidence categories on retained paths changed in 31/249. Ordered selections changed in 11/249, including 10/240 locked repositories. All launcher evidence was lost in 1/240 locked repositories, `matheusml/zsh-ai`. The selection changed in 1/9 spare passers, `darrenhinde/OpenAgentsControl`.

Historical measurements used the original launcher selections. Screened-out repositories cannot gain eligibility under the stricter token rule. Of the 10 locked repositories with ordered-selection changes, all historical positives, 9 retain at least one already-confirmed launcher in the strict top-5 selection, so their F survives without re-measurement; only `matheusml/zsh-ai` loses all confirmed launchers and all distribution evidence and would exit the frame under the frozen rule (no spare was promoted or measured). Combined strict clean-entry plus strict-eligibility sensitivity, retaining the 240 denominator and treating that repository as unresolved rather than confirmed: F 193/240, 18/240 unresolved, 222/240 conclusive and stable, bounds [193/240, 211/240], complete-case 193/222 (86.9%). B4 still clears 216/240 and B8 still clears 216 stable and 1/25 confirmed among stable. [Revalidation digest](data/revalidation_digest.json)

The historical runs recorded 172 direct-form and 279 env-form confirming launchers per run, each with an additional attempt. The direct attempts recorded ENOENT with no child exit status. That is consistent with pre-entry failure and gives no evidence that a launcher body ran. The env attempts exited 127. The packaged tool observes direct ENOENT in its mount namespace and repeats only the guarded env lookup outside it.

## Strict clean-entry sensitivity

The historical ledger codes `kdeldycke/meta-package-manager` as E in both runs. In both treatment observations the shim reached entry with `-f\r` in argv and recorded `success=false`. Frozen E requires clean entry. Strict accounting assigns X and gives E 0/240, X 1/240, 17/240 unresolved and 223/240 conclusive per run. The strict bounds are [194/240, 211/240] and the complete-case sensitivity is 194/223 (87.0%). The static confusion matrix remains TP 194, FP 14, FN 0, TN 32. Strict false positives split into 0 E and 14 unresolved, or 14/208 exposed repositories. B4 clears 216/240 with 223/240 conclusive. B8 clears 216/240 stable and 1/25 confirmed among stable with 223/240 stable and 194/223 confirmed. S7 covers reasons for 34/34 unresolved outcomes.
