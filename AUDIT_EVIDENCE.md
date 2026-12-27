# Audit evidence

The controller audited all 194 positives and 30 seeded non-positives. The audit was script-assisted and non-blind. It used raw run fields and the frame lock, independently of the summary code. Initial agreement was 224/224 with zero disagreements.

Each positive was checked for eight conditions.

1. Selected launcher with distribution evidence, verified against the historically screened frame lock, not frozen section 3 whole-token rules. Historical screening accepted unrestricted path substrings and a basename followed by a slash; this condition-1 deviation is disclosed here and in SPEC_FREEZE.md. Strict revalidation: of 10 locked selection-changed positives, 9 retain a confirmed launcher in the strict top 5; only `matheusml/zsh-ai` loses all evidence. Combined strict sensitivity: F 193/240, 222/240 conclusive/stable, bounds [193/240, 211/240]; B4/B8 still pass.
2. Clean reference shim argv including the launcher path.
3. Treatment gained a carriage return in its shebang.
4. Treatment failed interpreter resolution in the predicted way.
5. Intended interpreter existed.
6. Removing carriage returns from the copied treatment shebang restored clean shim entry.
7. A fresh run confirmed the same launcher path.
8. The reason fields contained no unresolved competing explanation.

The non-positive sample used seed 20261227. Its checks covered aggregate code precedence, exposure flags, path evidence plausibility and unresolved reason codes. The ledger was complete for 240/240 repositories. Both runs together had explicit reasons for 32/32 unresolved outcomes (16 per run). All 194/194 positives had authentic pinned treatment checkouts in both runs. Controls passed 12/12 in each run.

The controller independently re-cloned two pilot positives at their pins, `hwdsl2/openvpn-install` (direct form) and `erikw/tmux-dark-notify` (env form). Both reproduced the pilot diagnostic exit status 127. These historical checks are separate from the confirmatory audit and from the packaged CLI.

[Machine-readable audit digest](manual_audit/audit_digest.json)

The historical ledger used E for `kdeldycke/meta-package-manager`. Both runs reached the treatment shim with `-f\r` and recorded `success=false`. The strict clean-entry sensitivity assigns X with an explicit reason in both runs, yielding 34/34 unresolved outcomes with reasons for S7.
