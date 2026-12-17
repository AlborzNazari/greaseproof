## Summary

## Test plan

- [ ] `python3 -m pytest` passes
- [ ] `python3 -m greaseproof demo` reports F1 1.0000 for seed 42, with zero false positives on the benign baselines
- [ ] No runtime dependency added (`dependencies` in `pyproject.toml` stays empty)

## Notes

New scenario bytes, if any, come from `random.Random(seed)` and stay inert. The matching benign case does not alert.
