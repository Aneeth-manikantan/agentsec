# vulnapp

A deliberately vulnerable Python app used to test the dependency module. Never deploy it.

Expected results:

| Package | Pinned | Used how | Expected |
| --- | --- | --- | --- |
| PyYAML | 5.3.1 | `yaml.load(..., Loader=yaml.FullLoader)` in `app/config.py` | Reachable, vulnerable symbol used (CVE-2020-14343) |
| requests | 2.25.0 | `requests.get` in `app/client.py` | Reachable (imported), patch available |
| Jinja2 | 2.11.2 | Never imported | Not reachable, document only |
