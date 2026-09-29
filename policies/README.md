# policies

YAML policy templates. A repository without a saved policy is judged by **`strict`** (reported as version 0).
Saving a policy (`PUT /api/repositories/{id}/policy`, YAML or JSON) creates a new immutable version.
Its SHA-256 is computed over canonical JSON, so comments, key order and formatting don't change the hash.
Every decision records the policy name, version and hash it was judged by.

| Template | Summary |
|---|---|
| `strict.yml` | Secrets and criticals block everywhere. Highs block on protected branches unless an exception is approved. Mediums warn. Missing scanners block protected branches. |
| `permissive.yml` | Only secrets on protected branches block; everything else warns or passes. Fails open. |

## How a decision is made

The engine (`backend/app/engine.py`) is a pure function: the same input, including the evaluation time,
always gives the same decision. The steps run in this order:

1. **Validate completeness.** Every scanner in `required_scanners` must report `ok`. Failed, invalid or missing results are recorded.
2. **Normalize severity.** Findings with `unknown` severity are judged as `unknown_severity_as`.
3. **Dedup.** Findings with the same fingerprint are judged once, and all their IDs are kept.
4. **Attach context.** The target branch (the PR base branch, or the pushed branch) is protected if it matches any `protected_branches` pattern (`release/*` style).
5. **Apply exceptions.** An exception applies only if it is `approved`, not yet expired (`expires_at` later than the evaluation time), for the same repository and fingerprint, **and** the finding's rule is listed in `exceptions_can_waive`. Otherwise it is ignored, and the reason says why.
6. **Evaluate rules in precedence order.** Each finding is judged by the **first** rule it matches:

   | # | Rule | Matches | Effect |
   |---|---|---|---|
   | 1 | `scanner.completeness` | any required scanner not `ok` | BLOCK on protected branches unless `fail_open`; otherwise WARN |
   | 2 | `secret` | Gitleaks findings, whatever their severity | `actions.secret` |
   | 3 | `severity.critical` | critical | `actions.critical` |
   | 4 | `severity.high` | high | `actions.high` |
   | 5 | `severity.medium` | medium | `actions.medium` |
   | 6 | `severity.low` | low | `actions.low` |
   | 7 | `severity.info` | info | `actions.info` |

   Each rule's effect comes from `actions.<rule>.protected` or `.other`, depending on step 4.
7. **Build the decision.** The worst effect wins: BLOCK > WARN > PASS. `decisive_rule` is the first rule, in precedence order, that produced that effect.

## Decision object

`scan_id`, `repository`, `commit_sha`, `policy_name`, `policy_version`, `policy_hash`, `decision`,
`decisive_rule`, `decision_reasons[]`, `counts_by_severity`, `risk_score`, `scanner_statuses[]`, `evaluated_at`.

Each reason has `rule`, `effect`, `finding_ids` and a plain-English `explanation`.
Every finding ID appears in exactly one reason: its rule's reason, or `exceptions` if an exception waived it.
The `risk_score` reason spells out the arithmetic (sum of `risk_weights` over the judged findings).
The score is CommitShield's own explainable metric, not an industry standard.
