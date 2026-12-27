# Domain Specification — BatchPulse Automation

## 1. Business Purpose
Scheduled intraday Python batch runner ingesting external market/webhook feeds and writing reconciliation summaries.

## 2. Non-Negotiable Business Rules
- Zero missed scheduled execution windows between 09:00 and 15:30 UTC.
- Downstream spreadsheet report columns are frozen (`allow_schema_changes: false`).

## 3. RUNTIME_CONSTRAINTS
- Single Linux systemd VPS daemon (`Restart=always`, unbounded log append).
- Zero paid SaaS dependencies (`budget: free-only`).
