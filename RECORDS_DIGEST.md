# Records digest

The original records are the frozen protocol, frame lock, screening checkpoints, two run ledgers, control results and controller audit. This package carries aggregate digests for review.

| Frame stratum | Additional passed/screened | Top-up passed/screened | Selected |
| --- | ---: | ---: | ---: |
| S1 | 70/100 | 12/24 | 80 |
| S2 | 81/100 | Not needed (0 screened) | 80 |
| S3 | 75/100 | 11/24 | 80 |

The frame locked at 240 repositories and 229 owners after 348 screens. It had zero shortfall and zero pilot overlap. It selected 225 additional-pool repositories and 15 previously unscreened ones. Screening replaced Q00/ouroboros before lock after a clone timeout. Post-lock replacements were zero.

| Selected-launcher evidence | Count |
| --- | ---: |
| E-DOC | 263 |
| E-SCRIPTS | 193 |
| E-ROOT | 192 |
| E-BINPATH | 102 |
| E-BIN | 33 |
| E-LOADER | 17 |
| E-PLUGIN | 15 |
| E-ACTION | 6 |

One launcher can carry several evidence categories.

| Run | Repo-seconds | Max repo seconds | Controls wall seconds |
| --- | ---: | ---: | ---: |
| Run 1 | 3619.836 | 202.217 | 19.902 |
| Run 2 | 5046.552 | 216.846 | 77.846 |

Concurrency was 3. Paid spend was $0. Run 2 restarted at 129/240 checkpoints. It re-measured and replaced zero repositories. Repository bodies never executed past interpreter entry. Scratch clones were deleted.

See [frame digest](data/frame_digest.json), [audit digest](manual_audit/audit_digest.json) and [summary](summary.json).
