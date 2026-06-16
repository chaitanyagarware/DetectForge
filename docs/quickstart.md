# Quickstart

## Generate a Local Dry-Run Rule

```bash
detectforge generate --ttp T1059.001 --output sigma --dry-run
```

## Translate Sigma to Splunk

```bash
detectforge translate --input rule.yml --to splunk
```

## Score a Rule

```bash
detectforge score --input rule.yml
```
