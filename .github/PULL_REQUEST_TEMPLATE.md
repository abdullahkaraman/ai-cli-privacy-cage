## Summary

Briefly describe what this PR adds or fixes.

## Security & Privacy Checklist

- [ ] Ran `python3 tests/test_agent_cage.py -v` locally on macOS (or explained non-macOS testing)
- [ ] Added a canary / unit test for any new sandbox, proxy, or secret-guard rule
- [ ] Confirmed no raw secret values or request bodies are written to logs
- [ ] Verified legitimate AI inference endpoints are not broken
- [ ] Kept dependencies minimal (stdlib-only for `bin/agent-cage`)
