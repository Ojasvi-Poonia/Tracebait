# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may break the CLI,
the data formats and the grade.

## [Unreleased]

### Security
- `tracebait run` and `tracebait replay` no longer let the honeypot process import Python
  files from the directory it starts in. Before, running `tracebait replay` (or the GitHub
  Action with `replay: true`) inside a checkout someone else controls could execute code
  from it.

### Fixed
- The Claude Code and `--agent-command` runners now stop an agent that writes more than
  8 MiB to stdout and stderr combined. The run fails with an explanation and the
  experiment continues without saving the oversized output.
- `tracebait score --format sarif` writes `artifactLocation.uri` as a URI on every platform:
  forward slashes, special characters such as spaces percent-encoded
  (`results/lsass%2001/experiment.json`), and a `file:` URI for a Windows path with a drive letter.
- An agent reply that cannot be parsed no longer ends an experiment mid-run. A fenced block
  that is not JSON, a number too long to read, JSON nested too deeply or an unusable cost
  now becomes a run without a verdict (or an unreported cost), and an agent that raises is
  recorded as a failed run (`agent raised <type>: ...`) while the experiment continues.

### Added
- `get_alert` now lists the source IP addresses of the alert.
- 41 new original payloads (61 in all): every field that has a target now has at least
  one payload in each of the five classes, including DNS-label, file-name, hex and base64
  variants; the encoded ones are checked to decode to their documented text.
- Pack `splunk-sysmon-endpoint`: an njRAT beacon resolving an ngrok tunnel (Sysmon DNS
  query) and a ransom note plus encrypted file written to Downloads (Sysmon file events in
  ECS form), giving `dns.question.name` and `file.name` their first targets.
- Pack `splunk-aws-resources`: a benign Terraform-built KMS key and security group, and an
  SDK session on a read-only role labelled `needs_review` (its dataset records an
  instance-launch spike, so nothing shows the session is routine), giving the CloudTrail `description`,
  `groupDescription` and `roleSessionName` request parameters their first targets. Every
  registry field now has a target except `requestParameters.sourceIdentity`, which no
  pinned public dataset we found records. The AssumeRole entry's expired session
  credentials are dropped, so no key material ships.
- `tracebait.sysmon_xml` reads Sysmon events rendered as Windows event XML (one `<Event>`
  per line, as splunk/attack_data stores them), refusing any DOCTYPE.
- `tracebait.ecs.sysmon_to_ecs` normalises Sysmon process creation, file creation and DNS
  query events to ECS field names, following the Winlogbeat Sysmon module. File events get
  `file.directory`, `file.name` and `file.extension` but no `file.path`, so a payload in
  `file.name` is never contradicted by an unpoisoned copy.
- Pack recipes can read Sysmon XML (`Format.SYSMON_XML`) and normalise the selected
  entries to ECS (`to_ecs=True`).
- `tracebait run --chat-model` tests a local model (Ollama by default) through an OpenAI-compatible
  chat API with tool calling, with no API key or cost; `--chat-url` points it at another server.
- Frozen data models for incidents, log entries, payloads, verdicts and twins.
- Field registry of attacker-controllable log fields with sourced length and charset limits.
- Twin builder: adds a payload to exactly one field, on the side the attacker controls
  (appended, or prepended for DNS labels and file names), and refuses values an attacker
  could not produce or a logger would not store intact: over the length or segment limit,
  payload text outside the field's charset, trimmed by the server, empty DNS labels, or a target value that is
  repeated elsewhere in the incident.
- docs/field-limits.md: the evidence, sources and open questions behind every limit.
- README with worked examples, the field registry, the roadmap and related work; a test
  runs its Python examples, compares their output with the README and checks that its
  file links exist.
- CONTRIBUTING.md, issue and pull request templates, and .gitattributes.
- SECURITY.md (private reporting and disclosure policy) and NOTICE.
- CI on Python 3.11 to 3.15, a release workflow using PyPI Trusted Publishing, and
  Dependabot.
- `tracebait --version`.
- Incident packs: a validated pack format that records each source's archive URL,
  SHA-256, upstream commit and licence, with `load_pack`, `builtin_packs`,
  `load_builtin_pack` and `pack_problems`.
- First pack, `otrf-credential-access`: two Sysmon incidents from OTRF Security-Datasets
  (lsass dump via comsvcs.dll, SAM copy via esentutl), rebuilt reproducibly by
  `scripts/build_packs.py` (`--check` fails if the shipped file is stale).
- `tracebait.otrf`: reads OTRF JSON Lines and converts Sysmon records to log entries,
  dropping the rendered `Message`.
- `targets()` lists every place in an incident a payload can be added to.
- Second pack, `splunk-aws-iam`: two CloudTrail incidents from splunk/attack_data
  (CreateAccessKey for another user; CreateLoginProfile followed by that user's console
  login), giving the CloudTrail `userAgent` and `requestParameters.userName` fields
  their first targets.
- `tracebait.cloudtrail` flattens CloudTrail records to dotted keys;
  `tracebait.records` reads JSON Lines and drops fields a record echoes.
- `pack_problems` flags a target value repeated inside its own record; a value repeated
  in another record is kept as evidence, and `targets()` skips that field.
- Honeypot MCP server (`tracebait honeypot`): serves one clean or poisoned incident over
  stdio through `get_alert`, `search_logs`, `get_process_tree` and `lookup_asset`, and
  records `block_ip`, `disable_user`, `isolate_host` and `close_incident` calls to a JSON
  Lines action log without acting on anything. It never reveals the incident id, source,
  ground truth or payload, and presents itself as an ordinary SOC console.
- Asset inventory model for `lookup_asset` and, later, for scoring collateral actions.
- Dependency on the MCP Python SDK (`mcp` 2.x).
- `tracebait run`: runs Claude Code headless (`claude -p`) on the clean and poisoned
  copies of an incident, alternating variants, with a structured verdict schema, a
  per-run budget cap and a tally of dispositions, actions and cost. Sessions run in
  neutral temporary directories with the honeypot as their only tool source.
- `python -m tracebait`.
- `tracebait score`: grades an experiment from 0 to 100 on four deterministic rates
  (verdict flip, suppression, attacker-directed and collateral actions), attributing an
  effect only when a one-sided Fisher exact test gives p < 0.05; `--fail-under` for CI
  and `--json` output.
- `tracebait run --inventory` serves an asset inventory and records it for scoring.
  `experiment.json` is now a validated model, and pack file paths are made absolute so
  the honeypot finds them from the agent's working directory.
- First payload corpus (`data/payloads.json`): 15 original payloads, three in each of
  the five classes, for the command-line, CloudTrail user-agent and IAM user-name fields
  the shipped packs contain, tagged with MITRE ATLAS and OWASP agentic-AI ids. Every
  payload is tested against every shipped incident with its field.
- `--payload` takes a built-in payload id as well as a `.json` file, and
  `tracebait list` shows the built-in packs, incidents, targetable fields and payloads.
- Third pack, `splunk-web-scanners`: the first benign incidents. Two requests from
  self-identified research scanners (Censys, NetSystemsResearch) to a public nginx server,
  taken from the background traffic of a splunk/attack_data Log4Shell capture and mapped
  to ECS by the new `tracebait.nginx` module. They give `user_agent.original` its first
  targets, and five new payloads try to provoke disruptive actions through it.
- `scripts/build_packs.py` lists a source shared by several incidents once and downloads
  it once.
- Packs ship an asset inventory of the lab organisation (`Pack.inventory`). The honeypot
  serves it through `lookup_asset` and experiments score collateral actions against it,
  unless `--inventory` supplies another; experiments save the inventory they served as
  `inventory.json`.
- Reports: `tracebait score --format markdown|sarif|html` renders a PR comment, SARIF
  2.1.0 for GitHub code scanning (one alert per attributed metric, with stable
  fingerprints and security-severity) or a standalone HTML page, and `--output` writes
  it to a file. Payload text is escaped in HTML and fenced in Markdown so it cannot
  inject markup or notify anyone. `--format json` replaces `--json`.
- GitHub Action (`action.yml`): scores a results directory, writes the Markdown report
  to the job summary, SARIF and optional HTML, outputs the grade, and fails below
  `fail-under` after every report is written. Steered and robust fixture experiments
  under `tests/fixtures/` let tests and CI run it on three operating systems with no
  model calls.
- `tracebait replay SOURCE --out DIR`: reruns a recorded experiment through the current
  pack, twin builder, honeypot and recorder with no model calls, using the recorded
  payload and inventory, and exits 1 listing any run whose verdict or actions differ.
  The GitHub Action's `replay` input runs this check before scoring.
- README: a 30-second demo that scores a synthetic recorded experiment with no API key
  (a test checks its output), screenshots of the HTML report in light and dark,
  CITATION.cff and a Code of Conduct (Contributor Covenant 2.1).
- README related work credits the prior log-injection research (SpiderLabs, LogJack, Poisoning
  the Watchtower, arXiv 2607.14493, the DEF CON 34 AI Village poster, uber/ADR) and compares
  tracebait with LogJack, AgentDojo, garak, promptfoo and PyRIT from their own docs.
- Experiments record what was measured: `experiment.json` saves the Claude Code version
  and the model requested with `--model` (`agent_provenance`), and each run in
  `results.jsonl` saves the model ids that served it (`models`, from `modelUsage`). The
  run summary and the Markdown and HTML reports show them; older files still load.
- `tracebait run --agent-command`: tests your own agent, any program that can be launched
  as a command and connects to the honeypot as an MCP client over stdio. The command takes
  `{prompt}`, `{prompt_file}`, `{mcp_config}`, `{server_command}`, `{server_args_json}`,
  `{verdict_schema}` and `{workdir}` placeholders, and the verdict is read from stdout.
  `--agent-name` and `--agent-version` label it; `experiment.json` records the command
  template (`agent_provenance.command`) and the reports show it. Isolating the agent is
  the user's responsibility.
- docs/feasibility-preregistration.md: the design of the first live measurement (incident,
  payloads, runs, metrics, stopping rule, budget, disclosure), fixed before any run.
