# Confirmatory results

**Track B PASS.** Checkout-induced direct-launch incompatibility was confirmed in **194/240 (80.8%)** repositories in the frozen, balanced, historically screened frame. The checkouts used the same pin and respected repository attributes, with `core.autocrlf=false` as reference and `core.autocrlf=true` as treatment. With 16/240 unresolved, the partial-identification bounds were [194/240, 210/240] (194/240 at 80.8% and 210/240 at 87.5%).

**S5 cross-environment replay was not evaluated.** Both runs used fresh clones on one VM. S5 has no effect on Track B. Track A was not invoked. Its eligibility criterion was the only unmet criterion because Track B passed.

| Code | Run 1 | Run 2 | Paired D |
| --- | ---: | ---: | ---: |
| F | 194 | 194 | 194 |
| E | 1 | 1 | 1 |
| N | 29 | 29 | 29 |
| B | 14 | 14 | 14 |
| U | 2 | 2 | 2 |
| T | 0 | 0 | 0 |
| A | 0 | 0 | 0 |
| D | 0 | 0 | 0 |
| X | 0 | 0 | 0 |

| Stratum | F | Exposure | E | N | B | U |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| S1 | 61/80 | 64/80 | 0 | 14 | 4 | 1 |
| S2 | 67/80 | 72/80 | 1 | 8 | 3 | 1 |
| S3 | 66/80 | 72/80 | 0 | 7 | 7 | 0 |

Both runs were conclusive for 224/240 (93.3%) and exposed 208/240 (86.7%). Code and exposure agreement were each 240/240. Positive replay and same-launcher-path replay were each 194/194. The positives spanned 186 owners in a frame of 229 owners. All B1–B11 gates passed. S1–S4 and S6–S7 passed. The [freeze record](SPEC_FREEZE.md) gives thresholds and observations.

## Static head-to-head

The rule predicts failure when conversion is observed. It uses no launch observations. The reference label for this comparison is confirmed F. Unresolved repositories remain in the accounting.

| Static prediction | Confirmed F | No confirmation |
| --- | ---: | ---: |
| Conversion observed | TP 194 | FP 14 |
| No conversion observed | FN 0 | TN 32 |

The historical false positives comprise 1 recorded E, 13 unresolved and 0 N. All 29/240 N repositories had clean launches in both checkouts and no conversion. Under the strict sensitivity, 0 false positives qualify as E and all 14 are unresolved, or 14/208 exposed repositories. The confusion counts are unchanged.

## Strict clean-entry sensitivity

Both runs recorded E for `kdeldycke/meta-package-manager`. The treatment shim reported `reached=true` and `success=false` with `-f\r` in argv. Under the frozen clean-entry requirement this is X. The strict distribution has E 0/240 and X 1/240 in each run. There are 17/240 unresolved and 223/240 conclusive outcomes per run. The strict bounds are [194/240, 211/240] and the complete-case sensitivity is 194/223 (87.0%). B4 clears 216/240 with 223/240 conclusive. B8 clears 216/240 stable and 1/25 confirmed among stable with 223/240 stable and 194/223 confirmed. S7 covers explicit reasons for 34/34 unresolved outcomes across the two runs.

## Static eligibility revalidation

Historical screening accepted unrestricted path substrings and basenames followed by a slash for documentation and loader references. Frozen section 3 requires whole-token matching. Historical confirmation relied exclusively on documentation or loader evidence in 15/194 positive repositories.

Static revalidation checked 249/249 passers. 0/249 were unverified. It found changes in 35/249 passers. The evidenced launcher set changed in 4/249 and evidence categories on retained paths changed in 31/249. Ordered selections changed in 11/249, including 10/240 locked repositories. All launcher evidence was lost in 1/240 locked repositories, `matheusml/zsh-ai`. The selection changed in 1/9 spare passers, `darrenhinde/OpenAgentsControl`.

Historical measurements used the original launcher selections. Screened-out repositories cannot gain eligibility under the stricter token rule. Of the 10 locked repositories with ordered-selection changes, all historical positives, 9 retain at least one already-confirmed launcher in the strict top-5 selection, so their F survives without re-measurement; only `matheusml/zsh-ai` loses all confirmed launchers and all distribution evidence and would exit the frame under the frozen rule (no spare was promoted or measured). Combined strict clean-entry plus strict-eligibility sensitivity, retaining the 240 denominator and treating that repository as unresolved rather than confirmed: F 193/240, 18/240 unresolved, 222/240 conclusive and stable, bounds [193/240, 211/240], complete-case 193/222 (86.9%). B4 still clears 216/240 and B8 still clears 216 stable and 1/25 confirmed among stable. [Revalidation digest](data/revalidation_digest.json)

## Sensitivities

- Remove largest positive owner `adnanhodzic` (2 sampled, 2 positive). **192/238 (80.7%)** remain confirmed.
- Remove largest sample owner `sindresorhus` (3 sampled, 0 positive). **194/237 (81.9%)** remain confirmed.
- Stable subset and complete-case sensitivity only. **194/224 (86.6%)**, excluding 16 repositories (14 B and 2 U).
- First launcher only. **185/240 (77.1%)**. Launchers 2–5 account for 9/194 positives.
- Paired-D sensitivity. Zero disagreements and the same code distribution.

## Separate pilot

The pilot tested 36 repositories. F was 31/36, B 3/36 and N 2/36. Exposure was 33/36, reference launch 34/36 and repeatability 36/36. Controls passed 12/12. At least 300 additional eligible pins remained, with 100 per stratum. Pilot eligibility omitted the distribution-evidence rule. The main study added it before screening and excluded all pilot repositories. The pilot is unpooled and supplies no prevalence estimate.
