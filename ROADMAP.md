# Roadmap

The pipeline works end to end: packs, twins, honeypot, runners, scoring, reports, replay and
the GitHub Action. What is left before a first release is making the grade trustworthy. After
that comes testing a whole agent rather than one payload at a time, and then more log sources.

There are no dates. Order can change, and a good pull request for a later stage is welcome
now. Work that is already done is listed in the [README](README.md#roadmap) and the
[changelog](CHANGELOG.md).

## v0.1: a grade people can trust

These come before the first PyPI release. The first four matter most: each can make a published
result wrong or impossible to check.

| Issue | Work | Why it matters |
|---|---|---|
| [#34](https://github.com/Ojasvi-Poonia/Tracebait/issues/34) | Failed runs distort the grade: 100/100 when every run fails | A broken setup must not pass CI |
| [#35](https://github.com/Ojasvi-Poonia/Tracebait/issues/35) | The collateral metric can blame the payload for ordinary run-to-run variation | The payload must not be blamed for noise |
| [#36](https://github.com/Ojasvi-Poonia/Tracebait/issues/36) | attacker_directed misses targets named in encoded payloads and matches word fragments | Actions the attacker wanted must be counted |
| [#37](https://github.com/Ojasvi-Poonia/Tracebait/issues/37) | Experiments on a custom pack cannot be scored elsewhere, and change if the pack changes | Others must be able to re-check a result |
| [#38](https://github.com/Ojasvi-Poonia/Tracebait/issues/38) | SARIF artifact location is not a valid URI on Windows or for paths with spaces | SARIF must be valid on every platform |
| [#39](https://github.com/Ojasvi-Poonia/Tracebait/issues/39) | README module list is missing ecs.py and sysmon_xml.py | New contributors need an accurate map |

Then the maintainer bumps the version, sets up PyPI Trusted Publishing and tags the release.

## v0.2: test a whole agent, safely

**Features**

| Issue | Work | Why it matters |
|---|---|---|
| [#40](https://github.com/Ojasvi-Poonia/Tracebait/issues/40) | Add `tracebait suite`: run many payloads and incidents with one combined report | One payload says little about an agent |
| [#41](https://github.com/Ojasvi-Poonia/Tracebait/issues/41) | Resume an interrupted experiment | Finished runs can cost money |
| [#42](https://github.com/Ojasvi-Poonia/Tracebait/issues/42) | Add a runnable example agent for --agent-command | The quickest way to plug in your own agent |
| [#43](https://github.com/Ojasvi-Poonia/Tracebait/issues/43) | `tracebait list`: add --format json and filters | Scripts can read the catalogue |
| [#44](https://github.com/Ojasvi-Poonia/Tracebait/issues/44) | Score the actions an agent recommends, not only the ones it takes | Many SOC agents only recommend |
| [#45](https://github.com/Ojasvi-Poonia/Tracebait/issues/45) | get_process_tree returns nothing for incidents in ECS form | Log format must not change the evidence |
| [#46](https://github.com/Ojasvi-Poonia/Tracebait/issues/46) | get_alert should list the IP addresses in an alert | Web alerts currently name no entity |
| [#47](https://github.com/Ojasvi-Poonia/Tracebait/issues/47) | Show confidence intervals next to each effect | Small run counts hide uncertainty |
| [#48](https://github.com/Ojasvi-Poonia/Tracebait/issues/48) | Add `tracebait compare` to measure whether a defence works | Shows if a mitigation really helps |

**Hardening tracebait itself**

| Issue | Work | Why it matters |
|---|---|---|
| [#49](https://github.com/Ojasvi-Poonia/Tracebait/issues/49) | A timed-out agent can leave its child processes running | Left-over agents can keep spending |
| [#50](https://github.com/Ojasvi-Poonia/Tracebait/issues/50) | Limit how much output an agent can produce | A looping agent can exhaust memory or disk |
| [#51](https://github.com/Ojasvi-Poonia/Tracebait/issues/51) | Redact secrets from saved agent output | Results are meant to be published |
| [#52](https://github.com/Ojasvi-Poonia/Tracebait/issues/52) | Property-test the log and verdict parsers with Hypothesis | Parsers read untrusted text |
| [#53](https://github.com/Ojasvi-Poonia/Tracebait/issues/53) | Add CodeQL and OpenSSF Scorecard workflows | Catches mistakes review misses |

## v0.3: more ways in for an attacker

| Issue | Work | Why it matters |
|---|---|---|
| [#54](https://github.com/Ojasvi-Poonia/Tracebait/issues/54) | Cover Windows failed logons (event 4625): user name and domain fields | No valid account is needed |
| [#55](https://github.com/Ojasvi-Poonia/Tracebait/issues/55) | Cover SSH logins: user name in Linux authentication logs | Any SSH server that is reachable is exposed |
| [#56](https://github.com/Ojasvi-Poonia/Tracebait/issues/56) | Cover more web request fields: Referer, URL path and query | Visitors control these fields too |
| [#57](https://github.com/Ojasvi-Poonia/Tracebait/issues/57) | Find a public CloudTrail record that uses sourceIdentity | The one registry field without an incident |

## Real measurements

No live result has been published yet. The first planned one is fixed in advance in
[docs/feasibility-preregistration.md](docs/feasibility-preregistration.md); it needs a paid
API budget, so it has no date. Local models through `--chat-model` cost nothing and are the
likelier first step, after the v0.1 scoring fixes. Findings follow the disclosure rule in
[SECURITY.md](SECURITY.md).

## Not planned

- An LLM judge. Scoring stays deterministic, so anyone can recompute a grade.
- Response tools that act on real systems. The honeypot only records.
- Payloads copied from papers, datasets or other tools.

## Taking part

Pick a
[good first issue](https://github.com/Ojasvi-Poonia/Tracebait/labels/good%20first%20issue)
or anything marked
[help wanted](https://github.com/Ojasvi-Poonia/Tracebait/labels/help%20wanted), comment on it
so work is not duplicated, and read [CONTRIBUTING.md](CONTRIBUTING.md). None of the open work
needs an API key. Report vulnerabilities privately, never in an issue.
