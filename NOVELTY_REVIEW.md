# Novelty review

**Verdict CONTINUE.** The underlying mechanism is known. Practitioners already document both the interpreter lookup failure and the `eol=lf` fix. P120 pairs authentic checkouts with stop-at-entry launch confirmation over a sampled frame. It reports exposure separately from confirmation.

## Conditions and disposition

1. Require pre-outcome distribution evidence. The main protocol added this rule before screening and lock. Candidate topics were chosen without a failure catalogue.
2. Compare against the static rule. Conversion alone predicts all 194 confirmed failures. Among exposed repositories, 14/208 lacked confirmation. All 14 are unresolved under the strict clean-entry sensitivity. Launch evidence supplies the causal confirmation.
3. Keep the claim conditional. The pilot is unpooled. Trend verification was not established. Recent individual reports came without a time-series denominator.
4. Cite existing tools and research. The paper cites Git's conversion and diagnosis, shell lint, pre-commit, EditorConfig, attribute generators and cross-OS research.

## Prior art

- Git documents `text` and `eol`. The `git ls-files --eol` command reports line endings and attributes for an existing checkout. [Git attributes](https://git-scm.com/docs/gitattributes/2.10.5.html), [Git ls-files](https://github.com/git/git/blob/master/Documentation/git-ls-files.adoc)
- ShellCheck SC1017 flags a literal carriage return already in a shell script. [ShellCheck SC1017](https://www.shellcheck.net/wiki/SC1017), [Windows checkout example](https://github.com/reviewdog/action-shellcheck)
- Pre-commit hooks check executable/shebang consistency and mixed line endings. The mixed-line-ending hook documents the blind spot when Git's later smudge conversion changes checkout bytes. [Pre-commit hooks](https://pypi.org/project/pre-commit-hooks/4.6.0/), [hook documentation](https://cobalt.googlesource.com/pre-commit-hooks/+/refs/tags/v4.0.1)
- EditorConfig Checker enforces declared line-ending rules. Attribute generators supply prevention templates. [EditorConfig Checker](https://github.com/editorconfig-checker/editorconfig-checker), [gitattributes generator](https://webp.pl/en/gitattributes-generator)
- Cross-OS Python portability research examines test re-execution and an issue taxonomy. P120 measures the narrower Git checkout intervention at interpreter entry. [Cross-OS portability, arXiv:2609.25531](https://arxiv.org/abs/2609.25531)

The earlier web-search audit ran 15 queries and found no study combining a sampled frame, paired authentic checkouts and launch confirmation for this mechanism. Searches can miss relevant work in registries, code repositories or academic indexes. “Not found” records the scope of the search, not proof of absence.
