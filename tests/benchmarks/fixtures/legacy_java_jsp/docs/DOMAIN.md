# Domain Specification — ClaimsPortal Legacy

## 1. Business Purpose
Internal policy claims intake portal serving 400 regional adjusters on an internal corporate intranet.

## 2. Non-Negotiable Business Rules
- Zero breaking changes to JSP form URLs or SOAP XML claim payloads.
- Zero database table renames or schema changes (`allow_schema_changes: false`).
- Legacy UI layout is frozen for compliance training (`allow_ui_redesign: false`).

## 3. RUNTIME_CONSTRAINTS
- Runs on on-prem Tomcat 9 with Java 8 (JDK 1.8) inside a restricted VLAN (synthetic DB IP `10.99.10.25`).
- Free open-source upgrades only (`budget: free-only`).
