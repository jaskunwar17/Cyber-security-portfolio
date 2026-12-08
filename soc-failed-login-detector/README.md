# SOC failed-login detector

A small Python detection and triage project built and verified on Kali Linux. It reads normalized Windows-style sign-in records from CSV and flags repeated failures for the same source IP and account.

## Detection rule

**Five failed sign-ins within an inclusive five-minute window, grouped by source IP and username.** Windows event 4625 represents a failed sign-in. Successful sign-ins (4624 in the sample) do not add to the count or reset it.

Events are sorted by timestamp. A moving window removes failures older than five minutes. An alert is emitted when the current window contains exactly five failures; subsequent failures above five do not generate additional alerts. As old events expire, a later window can reach five and alert again. This is a teaching implementation, with no persistence or production alert deduplication.

## Run on Kali

Python 3.10 or newer is required. There are no third-party dependencies.

```bash
python3 detector.py sample_logins.csv --output reports/alerts.json
python3 -m unittest -v
```

Optional tuning:

```bash
python3 detector.py sample_logins.csv --threshold 6 --window-seconds 300 --output reports/tuned-alerts.json
```

## Input

CSV columns: `timestamp,event_id,username,source_ip`. Timestamps must include a timezone. Event IDs must be integers and source addresses must be valid IP addresses. Invalid rows produce an error rather than silently disappearing.

All included data is synthetic. Usernames are invented and IP addresses use documentation ranges. This program reads a normalized CSV, not native Windows EVTX files or Kali authentication logs. It does not collect events, generate login attempts or connect to the addresses in the data.

## Verified result

The included 13-event sample produces one alert. The synthetic account `casey` reaches five failures in 80 seconds. A sixth failure continues the burst but does not change the already emitted alert. A normal mistyped login followed by a success and failures spaced six minutes apart do not meet the rule.

- [Generated alert](reports/alerts.json)
- [Analyst triage report](reports/analyst-report.md)
- [Kali validation output](reports/validation.txt)

Eight automated tests cover the sample, threshold crossing, inclusive time boundary, unordered input, account/source separation, successful events, a second burst and invalid timestamps.

## Analyst workflow

1. Confirm timestamps, event source and logging completeness.
2. Check whether the address belongs to a known device, shared gateway or application.
3. Correlate successful sign-ins, MFA activity, account changes and endpoint evidence.
4. Consider benign explanations such as stale saved credentials or a user retrying a password.
5. Record evidence and escalate according to the organisation's response process. Avoid automatic blocking based only on this simple rule.

## Limits

This is a batch-processing demonstration, not a deployed SIEM rule or proof of a real incident. It does not detect distributed attempts, password spraying across many accounts, or attempts below the chosen threshold. It assumes normalized, nonduplicated input; repeated copies of one event can inflate counts. The full input is held in memory. It does not correlate failures with later successes or enrich addresses with asset context.

## Provenance

Created with AI assistance as an educational portfolio project. Execution and test results were obtained on Kali Linux with Python 3.14.8. The dataset and incident scenario were authored for this demonstration.

Reference: [Microsoft documentation for failed-sign-in event 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625).
