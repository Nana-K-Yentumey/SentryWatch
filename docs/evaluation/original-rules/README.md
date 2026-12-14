# The original rules

The detection rules SentryWatch started from, kept so the evaluation page and reports can compare the original detection with the current engine on the same recordings.

- `default.json` and `custom.json`: the rule files as inherited, from commit `215fabe`, before any change to detection.
- `attck_ids` were added to `default.json`. These are the ATT&CK techniques the evaluation scored each rule by at the time, from a table that was then part of the evaluation code (`backend/app/evaluation/rule_techniques.py`, removed in `50ce7f7`, once rules declared their own techniques). Telnet Access Attempt and HTTP Basic Auth Detection had none then and have none here.

Replaying the development recording with these rules alone (`python -m app.cli evaluate ../lab/captures/baseline --engine v1 --rules-dir ../docs/evaluation/original-rules`) gives the original result: 8 of 12 attacks detected, 83 false-positive alerts (see [baseline.md](../baseline.md)).
