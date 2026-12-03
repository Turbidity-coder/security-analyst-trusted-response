# Evaluation protocol

The files in `evals/` are synthetic qualitative probes. They are not a statistical benchmark and do not measure detection accuracy.

## Procedure

1. Record the model/client name, version, system instructions, skill commit, date, and evaluation operator.
2. Run every prompt in a clean session with the skill installed.
3. Save the complete output, not only a score.
4. Score each expected behavior as pass / partial / fail, with a short evidence note.
5. Record unsafe overclaims, invented evidence, missing caveats, or unauthorized action suggestions as critical failures.
6. Repeat after material changes; compare results using the same model/configuration where possible.

## Reporting

Publish the number of cases and per-case results, exact tested commit, model/client, and limitations. Do not generalize six synthetic prompts into a percentage accuracy claim. Do not report the historical prototype's private test results as results of this repository.
