# Domain Specification — MetricsBoard SPA

## 1. Business Purpose
B2B customer-facing dashboard displaying real-time SLA metrics and downloadable CSV reports.

## 2. Non-Negotiable Business Rules
- Visual design system and layout must remain unchanged (`allow_ui_redesign: false`).
- REST JSON API contract with backend cannot change (`allow_schema_changes: false`).

## 3. RUNTIME_CONSTRAINTS
- Static bundle served via CDN; target initial bundle under 250 KB gzipped.
- Supports evergreen Chrome/Safari/Edge browsers.
