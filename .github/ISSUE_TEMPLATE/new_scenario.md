---
name: New scenario
about: Propose a new synthetic protocol or traffic scenario
title: "scenario: "
labels: scenario
---

## Signal

Which protocol or traffic shape should the corpus grow, and which measurement separates the benign baseline from the anomalous twin?

## Benign baseline

Describe the seeded benign fixture. State the range a correct rule must stay under so this case produces zero false positives.

## Anomalous twin

What changes, and what stays the same (5-tuple, timing, payload) so the contrast is one signal?

## Rule

Proposed file under `rules/`, plus `id`, `family`, `detector`, and thresholds. Where does each threshold sit relative to both distributions?

## Determinism and scope

- Draws only from `random.Random(seed)` inside `build_corpus`
- Inert payload, generated in process, no sockets and no live capture
- Python version:
