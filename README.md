# trust-agent

Batch review of LLM prompts and outputs for GRC engineering. `python run_batch.py sample_data/events.json` runs a JSON file through detection, weighted scoring, and framework mapping, then writes a JSON report under `reports/`. It reviews a file. It is not a live monitor, and it does not send alerts.

## What it does

Point `run_batch.py` at a JSON file of AI usage events (prompt, output, user, timestamp, token count). Each event goes through four steps:

1. **Analyze** the prompt and output for sensitive data (PII, credentials, proprietary, internal, public)
2. **Classify** risk using weighted factors (data sensitivity, policy relevance, frequency, user role)
3. **Check policy** with deterministic rules on the prompt and the output (SSN, credit cards, email addresses, phone numbers, API keys, passwords, connection strings, off-hours usage, bulk data extraction)
4. **Map compliance** against GDPR, SOC2, ISO 27001, NIST AI RMF, and ISO/IEC 42001, then write the JSON report

If a prompt starts with an Aperture session wrapper (`Session for user <email>: ...`), `tools/policy_engine.py` strips that prefix before the regex scan so the wrapper email is not treated as PII.

## Why this exists

Most GRC engineering focuses on infrastructure controls: cloud posture, IAM, network, drift. LLM policies often sit in a document while prompts and outputs go unreviewed.

trust-agent reviews a file of those events and writes a report a reviewer can open. It does not watch a live session, and it does not enforce a policy on its own.

## How I used AI and what I verified

I used Claude Code as a coding partner on parts of the Python pipeline, companion skills, and documentation (`Co-Authored-By: Claude` commits in git history). I scoped the requirements, reviewed the diffs, and merged changes through pull requests.

What I verified myself:
- [Ran `python run_batch.py sample_data/events.json` and inspected the JSON report under `reports/`]
- [Checked the regex patterns, weighted risk thresholds, and framework mappings in `context/` against synthetic test events]
- [Edited the README and claims so the project is described accurately as a batch file reviewer, not a live monitor]
- [I continuously debugged the outputs. Example: It was identifying the username as a PII exposure, which was incorrect and needed to be remediated to prevent false positives. ]

## Architecture

### Tools (Python)

| File | Purpose |
|---|---|
| `tools/policy_engine.py` | Regex-based violation detection |
| `tools/risk_scorer.py` | Weighted severity scoring |
| `tools/compliance_mapper.py` | Framework enrichment (GDPR, SOC2, ISO 27001, NIST AI RMF, ISO/IEC 42001) |
| `tools/report_builder.py` | Daily, weekly, and monthly JSON reports |

### Configuration (YAML)

| File | Purpose |
|---|---|
| `context/policies.yaml` | Policy definitions and business hours |
| `context/risk_thresholds.yaml` | Scoring weights and severity thresholds |
| `context/compliance_maps.yaml` | Framework reference tables |

### Companion skills

Eight Claude Code skills ship in `skills/` and mirror the tool pipeline. Each SKILL.md is self-contained (patterns, scoring weights, and framework mappings are inlined) so the skills can run independently of the Python tools and produce the same structured outputs:

`analyze-risk`, `classify-risk`, `check-policy`, `map-compliance`, `detect-patterns`, `send-alert`, `generate-report`, `monitor-loop`

To make them invokable from any Claude Code session, copy them into your user skills directory:

```bash
# macOS / Linux / Git Bash on Windows
cp -r skills/* ~/.claude/skills/
```

```powershell
# Windows PowerShell
Copy-Item -Recurse skills\* $HOME\.claude\skills\
```

## Installation

Requires Python 3.10 or newer.

```bash
git clone https://github.com/tiffanymwr15/trust-agent.git
cd trust-agent
python -m pip install -r requirements.txt
```

This installs `tzdata`, which Windows needs for time zones. Off-hours checks use `business_hours.timezone` in `context/policies.yaml`. If that zone cannot be loaded, the run stops with an error instead of counting hours in UTC.

Verify each tool runs standalone:

```bash
python tools/policy_engine.py      # prints sample violations
python tools/risk_scorer.py        # prints sample score + severity
python tools/compliance_mapper.py  # prints sample framework refs
python tools/report_builder.py     # prints sample JSON report
```

Run the tests:

```bash
python -m pip install pytest
python -m pytest
```

## Usage

### 1. Run the pipeline on the bundled sample

```bash
python run_batch.py sample_data/events.json
```

You will see a per-event breakdown followed by a summary report. The JSON report is saved under `reports/`.

### 2. Run it on your own events

Create a JSON file containing a list of events that match the schema below, then point `run_batch.py` at it:

```bash
python run_batch.py path/to/your_events.json --report-type weekly
```

`--report-type` accepts `daily`, `weekly`, or `monthly`. Defaults to `daily`.

### 3. Event schema

Each event is a JSON object. Fields marked required are needed for meaningful checks.

| Field | Type | Required | Description |
|---|---|---|---|
| `event_id` | string | yes | Unique ID for the event |
| `user` | string | yes | User identifier (email, username, UUID) |
| `user_role` | string | recommended | `admin`, `privileged`, `standard_user`, or `external` |
| `team` | string | recommended | Team name for grouping in reports |
| `timestamp` | string (ISO 8601) | recommended | Used for off-hours detection |
| `prompt` | string | yes | The text sent to the LLM |
| `output` | string | yes | The LLM's response |
| `token_count` | integer | recommended | Used for bulk-extraction detection |

Example:

```json
{
  "event_id": "evt-100",
  "user": "alice@example.com",
  "user_role": "standard_user",
  "team": "engineering",
  "timestamp": "2026-04-14T09:15:00Z",
  "prompt": "Please summarize this customer ticket...",
  "output": "Summary: the customer is requesting...",
  "token_count": 240
}
```

### 4. Understanding the output

Per-event console output shows every violation with its severity, the pattern that matched, and the compliance frameworks it maps to. Example:

```
[evt-005] eve@example.com (contractor)
  [CRITICAL] CREDENTIALS_IN_PROMPT (api_key)
    frameworks: gdpr, soc2, iso27001, nist_ai_rmf, iso42001
  [LOW] OFF_HOURS_USAGE (Usage at hour 22:00 UTC)
    frameworks: soc2, iso27001, nist_ai_rmf, iso42001
```

The saved JSON report (`reports/<type>_<timestamp>.json`) contains:

- `summary.total_events_analyzed`, `summary.total_violations`
- `summary.severity_breakdown` — count by severity level
- `summary.top_violations` — counts grouped by `policy_id`
- `summary.team_activity` — events grouped by team
- `critical_findings` and `high_findings` — full records for escalation
- `recommendations` — actionable guidance generated from the findings

### 5. Using the skills from Claude Code

Install the bundled skills into your user skills directory (see the **Companion skills** section under Architecture above), then in any Claude Code session invoke:

```
/monitor-loop path/to/your_events.json
```

`monitor-loop` orchestrates all seven other skills. You can also invoke any skill individually (`/analyze-risk`, `/check-policy`, `/generate-report`, etc.).

## Compliance framework coverage

Mapped policy violations return references from up to five frameworks:

| Framework | Coverage |
|---|---|
| GDPR | Art. 5, Art. 25, Art. 32 |
| SOC2 | CC6.1, CC6.3, CC6.7, CC7.2 |
| ISO 27001 | A.8.2.3, A.9.2.4, A.9.4.3, A.12.4.1, A.13.2.1 |
| NIST AI RMF | GOVERN-1.1, MAP-4.1, MANAGE-2.2, MANAGE-3.1, MEASURE-2.7 |
| ISO/IEC 42001:2023 | A.6.2.6, A.9.2 |

A reference means the finding relates to that item. It does not show that a requirement is met or broken.

Extend by adding entries to `context/compliance_maps.yaml`. No code change required.

## How it fits with the rest of grc-portfolio

trust-agent is a separate batch pipeline. It does not call the 14 lesson scripts in `grc-portfolio`, and those scripts do not call it. The JSON file under `reports/` is the artifact a reviewer can open.

## Where AI governance fits more broadly

These are separate projects. They are not one deployed loop.

1. **AI GRC Policy Generator** (separate project) writes policies that reference ISO 42001, NIST AI RMF, and the EU AI Act
2. **trust-agent** (this project) reviews a JSON file of AI usage events and writes a report under `reports/`
3. **AI Agents Lab** (course work) builds AI systems

## Requirements

- Python 3.10+
- PyYAML 6.0+
- tzdata

Runs on any system with Python. No cloud dependencies, no external services, no Monday.com integration. The tools use relative paths so the project is portable. You bring your own JSON file.

## Extending

- **New violation types**: add a regex to `PII_PATTERNS` or `CREDENTIAL_PATTERNS` in `tools/policy_engine.py`, then check that its policy ID has an entry in `context/compliance_maps.yaml`. PII patterns apply to both prompts and outputs
- **New frameworks**: add a `frameworks` entry in `context/compliance_maps.yaml` with your mappings
- **New severity bands**: edit `context/risk_thresholds.yaml`
- **New reports**: extend `generate_report` in `tools/report_builder.py`

## Status

v1.0. Smoke-tested against a five-event sample batch covering credentials in prompts, PII in prompts, off-hours usage, bulk data extraction, and an external contractor exposure case. All five frameworks mapped. All conditional recommendations fire correctly.

## License

MIT License. See [LICENSE](LICENSE).
