# P120 CheckoutShebang

The confirmed-failure discovery rate was **194/240 (80.8%)** in the frozen, balanced, historically screened frame. The condition was checkout-induced direct-launch incompatibility. The comparison used authentic Git checkouts with `core.autocrlf=true` and `core.autocrlf=false` at the same pinned commit. Repository attributes governed both checkouts. With 16 unresolved repositories, the partial-identification bounds were **[194/240, 210/240]** (194/240 at 80.8% and 210/240 at 87.5%).

**S5 cross-environment replay was not evaluated.** Both runs used fresh clones on the same VM. Track B passed all 11 gates. S5 neither rescues nor sinks Track B. Track A was ineligible because Track B passed.

The frame used 80 repositories in each of three GitHub topic-search strata and contained 229 owners. Exposure occurred in 208/240 (86.7%). Run codes agreed for 240/240, and the same launcher path confirmed all 194/194 positives in the replay. The 194 positives came from 186 owners. The controller's script-assisted, non-blind audit initially agreed for 224/224 cases, including all positives and 30 seeded non-positives.

The static rule predicts failure from conversion. Against confirmed F it yielded 194 true positives, 14 false positives, 0 false negatives and 32 true negatives. The sole historical E, `kdeldycke/meta-package-manager`, reached the treatment shim with `-f\r` in argv and `success=false` in both runs. Frozen E requires clean entry. The strict sensitivity gives E 0/240, X 1/240, 17/240 unresolved, 223/240 conclusive and bounds [194/240, 211/240]. The complete-case sensitivity is 194/223 (87.0%). The static confusion counts stay the same. Zero false positives qualify for E and 14/208 exposed repositories are unresolved. B4 and B8 still pass. Strict S7 is 34/34.

Frozen screening required whole-token documentation and loader mentions. Historical screening accepted unrestricted path substrings and basenames followed by a slash. Sole documentation or loader evidence supported all confirming launchers in 15/194 positives.

Static revalidation checked 249/249 passers. 0/249 were unverified. It found changes in 35/249 passers. The evidenced launcher set changed in 4/249 and evidence categories on retained paths changed in 31/249. Ordered selections changed in 11/249, including 10/240 locked repositories. All launcher evidence was lost in 1/240 locked repositories. The selection changed in 1/9 spare passers.

Historical measurements used the original launcher selections. Screened-out repositories cannot gain eligibility under the stricter token rule. Of the 10 locked repositories with ordered-selection changes, all historical positives, 9 retain at least one already-confirmed launcher in the strict top-5 selection, so their F survives without re-measurement; only `matheusml/zsh-ai` loses all confirmed launchers and all distribution evidence and would exit the frame under the frozen rule (no spare was promoted or measured). Combined strict clean-entry plus strict-eligibility sensitivity, retaining the 240 denominator and treating that repository as unresolved rather than confirmed: F 193/240, 18/240 unresolved, 222/240 conclusive and stable, bounds [193/240, 211/240], complete-case 193/222 (86.9%). B4 still clears 216/240 and B8 still clears 216 stable and 1/25 confirmed among stable. [Revalidation digest](data/revalidation_digest.json)

Distribution evidence is an operational eligibility proxy. Location-only evidence supported all confirming launchers in 64/194 positive repositories. Actual distribution, downstream invocation and user impact were not established.

The mechanism is known, and Git attributes such as `*.sh text eol=lf` provide a standard fix. The size of the effect outside this frame remains unknown. These counts do not estimate GitHub-wide prevalence, natural category proportions, user incidents, maintainer defects or a time trend. The pilot used a broader executable-file eligibility rule and is reported separately.

See [results](RESULTS_SUMMARY.md), [freeze record](SPEC_FREEZE.md) and [paper](paper/paper.pdf).
