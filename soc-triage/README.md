# SOC Triage

This section is reserved for short-form SOC alert investigations. It complements the longer DFIR reports in `htb-incidents/` by focusing on timely, defensible alert decisions.

The first cases will be added when Hack The Box releases its SOC triage content. Until then, the [SOC triage template](../templates/soc-triage.md) defines the reporting standard.

## Quality Bar

Every published triage must include:

- Alert source, timestamp, affected entities, and initial severity
- Final verdict: true positive, false positive, or benign positive
- Evidence and queries used to reach the decision
- Confidence and remaining uncertainty
- Escalation or containment decision
- Detection-tuning recommendation where applicable
- Time to decision, when supplied by the platform

The goal is not to turn every alert into a full incident report. A triage should show that the available evidence was checked efficiently and that the resulting decision is proportionate and reproducible.
