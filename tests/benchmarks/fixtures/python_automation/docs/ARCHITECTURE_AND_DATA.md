# Architecture & Data — BatchPulse Automation

## 1. Detected Tech Stack
- Python 3.10 with unpinned `requirements.txt` (`>=` ranges)
- Local `.xlsx` workbook used as live shared state across 3 worker scripts
- `systemd` daemon without `MemoryMax` or `StartLimitBurst`

## 2. Key Dependencies (`requirements.txt`)
- `requests>=2.28.0`
- `openpyxl>=3.1.0`
- `websocket-client>=1.5.0`

## 3. CI/CD
- No GitHub Actions workflow; manual SSH script deployments.
