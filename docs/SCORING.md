# Risk scoring

Every incident carries a 0–100 score. The score exists to order the queue, not to
make a decision — an analyst still has to look. That is why it is fully
explainable and why the factors are rendered under each incident in the UI.

## Factors

| Factor | Max points | What drives it |
|---|---|---|
| Severity | 35 | the alert's own severity, INFO 0 → CRITICAL 35 |
| Tactic | 20 | how far along the kill chain: Impact and Exfiltration 20, Discovery 6 |
| Asset | 15 | host name matching `dc`, `db`, `prod`, `sql`, `admin`, `vpn`, `jump`, `core` |
| Repetition | 15 | number of similar events in the incident, saturating at 10 |
| Source | 10 | reliability of the feed: EDR 9, CloudTrail 8.5, Suricata 8, unknown 4 |
| Anomaly | 5 | Isolation Forest score over event shape |

They sum to 100. An incident's score is the **highest-scoring event** in it, not
an average — averaging lets one critical alert be diluted by nine informational
ones, which is exactly the failure mode a queue must avoid.

## Why these weights

**Severity dominates** because it is the only factor the detection author
actually asserted. Everything else is inference.

**Tactic is the second-largest** because it is the cheapest way to distinguish a
scan from an exfiltration. Two alerts of equal severity are not equal incidents
if one is Discovery and the other is Impact.

**Asset criticality is coarse on purpose.** A hostname heuristic is crude, but
`dc-01` genuinely matters more than `ws-3042`, and a full CMDB integration is not
what this tool is.

**Repetition saturates at 10.** The tenth identical failure adds nothing to the
tenth-and-first. Unbounded repetition would let volume drown severity.

**Anomaly is capped at 5.** It is the least trustworthy input: it compares an
event to the rest of the batch, not to history. A model that can swing the score
by 40 points would be a model that decides triage, and this one is not allowed to.

## The anomaly model

Isolation Forest, 60 trees, sample size 128, fixed seed.

Features (5):

| Feature | Why |
|---|---|
| `sin(hour)`, `cos(hour)` | time-of-day, cyclic so 23:00 and 00:00 are adjacent |
| severity | the numeric severity |
| has destination | whether a `dst_ip` was present |
| technique mapped | whether ATT&CK resolution succeeded |

It answers "is this event shaped differently from the others in this batch". It
does **not** know whether the event is bad — severity already encodes that.

Fitting per batch is a real limitation: a batch of 12 near-identical brute-force
events makes every one of them look normal. That is documented in the README
roadmap as historical baselining.

## Worked example

```
severity HIGH +30
tactic Credential Access +15
critical asset dc-01 +15
11 similar events +15
source edr +9
unusual event shape +2
                     ──
                      86
```

Twelve failed logins against a domain controller from one external address. The
score is high because of *what* and *where*, not because of volume alone — the
same twelve events against `ws-3042` score 74, because the asset factor drops
from +15 to +4. That 12-point gap is the whole point of the asset factor: same
alert, same volume, materially different risk.

## What the score is not

- Not a probability of compromise.
- Not comparable across deployments — the weights are a starting point, not a
  calibrated model.
- Not a substitute for the factors. If the number and the factors disagree, trust
  the factors.
