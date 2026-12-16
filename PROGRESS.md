# TrapNet — Project Progress

## Day 1 — Detection Engine Foundation

### Completed
- [x] Created the detection package structure.
- [x] Created the shared `NormalizedEvent` data model.
- [x] Implemented the Cowrie JSONL parser.
- [x] Implemented event normalisation.
- [x] Added UTC timestamp validation.
- [x] Added source IP validation.
- [x] Prevented password fields from being stored in normalised event data.
- [x] Added handling for malformed, invalid, blank, and incomplete JSON records.
- [x] Created synthetic Cowrie JSONL test data.
- [x] Implemented the replay runner.
- [x] Added duplicate event detection during replay.
- [x] Created parser and replay tests.
- [x] Verified all tests pass: 22 passed.
- [x] Verified code quality with Ruff: all checks passed.

### Pending
- [ ] Coordinate and agree on the shared event/database interface with Sibi.
- [ ] Integrate the detection engine with the Cowrie ingestion and database components.

### Verification
- `ruff check .` — Passed.
- `python -m pytest -q` — 22 passed.
- Synthetic replay — 6 valid events, 1 malformed record, 1 incomplete record.

---

*Update this file as work is completed. Keep the main project plan in TRAPNET.md.*
