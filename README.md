![KamoTrace: a duck follows its tracks through the waves into a storm cloud full of yokai](docs/kamotrace-banner.jpg)

# <img src="docs/kamotrace-icon.png" alt="" width="40" height="40"> KamoTrace

**Investigate AWS cloud breaches with your team and AI assistants.**

KamoTrace brings AWS activity and Linux host evidence into one local case.
Search CloudTrail, Systems Manager (SSM) and Elastic Kubernetes Service (EKS)
activity alongside Linux evidence from the Unix-like Artifacts Collector (UAC).
Use the browser yourself or connect an AI assistant to search the same evidence
and record findings together.

The network map helps you understand the AWS environment: which systems exist,
how they connect and which identities they use. Follow activity from that context
back to original records, tag events and save evidence-linked **Findings**.
The map shows collected configuration, not a reconstruction of the breach.

KamoTrace keeps original evidence read-only and stores your findings separately.
It runs on your computer, not as a hosted service.

## Get started

### Docker: the quickest way to begin

Use Docker to start without installing Python or building tools. The image
includes KamoTrace, Suzaku and compatible TraceQuarry and Iwatobi forks.
Detectors run only when you ask; IP location databases are not included.

These shell commands use Docker's Linux engine. The image has been tested on
**Linux amd64**, not ARM64, emulation or Docker Desktop on macOS/Windows.
See the [Docker guide](docs/user-guide.md#docker) for paths, permissions and builds.

Put a CloudTrail export at `inputs/event_history.json` beneath your current
directory, then run:

```sh
docker run --rm -p 127.0.0.1:8765:8765 -v "$PWD/inputs:/input:ro" -v kamotrace-case:/case ghcr.io/truekonrads/kamotrace:latest auto --case /case/case.json --unit cloudtrail-1 --kind cloudtrail --source /input/event_history.json
```

Open **http://127.0.0.1:8765** on the computer running Docker. Docker downloads
the image and creates the case volume if needed. `auto` imports the named
acquisition, prepares it for searching and opens the viewer. It does not fetch
AWS data. Press Ctrl+C to stop; rerun the same command to reopen the same input.

**`-v kamotrace-case:/case` keeps the case persistent**: raw units, prepared views
and annotations survive container removal. The `/input:ro` mount keeps originals
read-only. Use the same case volume on every invocation; `--rm` removes only the
container. Keep host and container ports equal and publish to **127.0.0.1 only**:
the server has no authentication. Do not attach it to shared Docker networks.

For a fixed version, replace `latest` with `sha-a714646988a9`.
See [published images](docs/user-guide.md#published-release-images) for the image digest.

### Collect AWS logs for a period

Stop the viewer with Ctrl+C before adding data. On Linux, authenticate on the
host, mount your AWS profile/cache read-only and run collection as your UID.
Use your own profile, region and dates, with reviewed
[read-only collection permissions](docs/preparation.md#aws-collection-iam-policy):

```sh
aws sso login --profile investigation
docker run --rm --user "$(id -u):$(id -g)" -v "$HOME/.aws:/home/kamotrace/.aws:ro" -v kamotrace-case:/case ghcr.io/truekonrads/kamotrace:latest download --dest /case/aws-download-1 --profile investigation --regions ap-southeast-1 --start 2026-11-26 --end 2026-11-27 --services cloudtrail ssm inventory
docker run --rm -p 127.0.0.1:8765:8765 -v kamotrace-case:/case ghcr.io/truekonrads/kamotrace:latest auto --case /case/case.json --unit aws-1 --kind cloudtrail --source /case/aws-download-1/cloudtrail.json --ssm-export /case/aws-download-1/ssm.json --inventory-export /case/aws-download-1/inventory
```

`download` fetches logs and an inventory snapshot; `auto` imports and prepares
CloudTrail, then opens the viewer with SSM output and the network map. SSM output
stays in its JSON export. Inventory describes current configuration, not the log
period. Both dates are inclusive and use UTC. Retention and collection gaps still
apply; a retry resumes the same request, not a fresh snapshot.

Refresh credentials on the host. Never put keys in commands, images or the case.
Host-only credential processes need container-specific setup. See [S3 trails,
retention and downloads](docs/preparation.md#download-from-an-existing-aws-login).
For EKS context and existing CloudWatch logs, follow the separate
[EKS collection workflow](docs/preparation.md#aws-only-eks-context-and-existing-logs).

### Add Linux host evidence

With the viewer stopped, parse an **extracted UAC directory**, then import the
completed export into the same case. Keep the original archive; choose a new
parse output and supply the actual year/timezone and accounting ABI assumptions:

```sh
docker run --rm --network none -v "$PWD/inputs:/input:ro" -v kamotrace-case:/case --entrypoint tracequarry-python ghcr.io/truekonrads/kamotrace:latest -m uac_parser.cli /input/uac-host-1 --parse-only --year 2026 --timezone UTC --utmp-layout linux-time32-le --acquisition-id host-1 --out /case/parsed-host-1
docker run --rm -p 127.0.0.1:8765:8765 -v kamotrace-case:/case ghcr.io/truekonrads/kamotrace:latest auto --case /case/case.json --unit host-1 --kind uac --source /case/parsed-host-1 --ssm-export /case/aws-download-1/ssm.json --inventory-export /case/aws-download-1/inventory
```

The second command adds the host to the AWS case above and keeps its SSM and map
attachments. For a host-only case, leave out those two attachment options.
`auto --kind uac` imports and prepares the export; it never runs the parser.
Review `run_manifest.json` and `source_index.json`: completed parsing does not
mean complete coverage. Only the stated accounting ABI is enabled; lastlog/
lastlog2 and other ABIs remain unsupported. See [UAC coverage and provenance](docs/preparation.md#set-up-tracequarry-for-uac).

### Connect an AI assistant (optional)

Connect your assistant through the Model Context Protocol (MCP). Keep the viewer
running; MCP uses the same server and case, with no extra Docker port:

```sh
claude mcp add --transport http kamotrace http://127.0.0.1:8765/mcp
```

Give the assistant a starting lead from your incident report. For example, using
**synthetic details**:

> Our incident report identifies the first known malicious payment API call at
> 2026-11-26T09:15:00Z, using the key labelled `payments-production`. It says that
> key was present on host-1. Verify this lead against the available evidence.
> Investigate access to that host and related AWS activity before and after the
> call. Do not assume the payment key is an AWS access key. Use EKS observations
> if available. Build a timeline and save Findings linked to supporting events.
> Separate confirmed facts from hypotheses and identify evidence we still need.

This lead is not a built-in detection. KamoTrace does not collect payment-provider
logs or search unparsed host files for keys. Review the assistant's Findings in
the browser and check your AI provider's data policy before sharing evidence.
See [other clients](docs/user-guide.md#connect-your-client), the
[investigation skill](docs/user-guide.md#agent-skill) and a
[worked investigation](docs/user-guide.md#end-to-end-example).

### Add more data later

Stop the viewer, keep the same case volume and manifest, and use a new acquisition
key such as `cloudtrail-2` or `host-2`. Run `auto` with the new source; existing
evidence and Findings stay in the case. Keep the relevant attachment options when
reopening. Rebuild detection and enrichment files for the expanded selection.
Do not run concurrent viewers or writers against one case.

For separate `import` → `prepare` → `serve` steps and recovery, see the
[Docker workflow](docs/user-guide.md#docker) and
[preparation reference](docs/preparation.md#fresh-acquisition-unit-cases).

### Install without Docker

With Python 3.11+, [uv](https://docs.astral.sh/uv/getting-started/installation/)
and a checkout:

```sh
uv tool install /path/to/KamoTrace
kamotrace auto --case /path/to/new-case/case.json --unit cloudtrail-1 --kind cloudtrail --source /path/to/event_history.json
```

Or prefix commands with `uv run` from the checkout. The Python package does not
include detectors or parsers; see [native tool setup](docs/preparation.md#set-up-tracequarry-for-uac)
for installers, prerequisites and platform limitations.

## Follow the evidence

- **Understand the environment.** Use the [network map and IAM inventory](docs/user-guide.md#aws-inventory-and-map)
  to inspect systems, connections, roles and policies. These are configuration
  snapshots, not proof of incident-time access. Opening a reference card makes
  no AWS, DNS or network lookup. For EKS, inspect collected cluster context and
  search historical pod observations in attached logs, not live Kubernetes state.
- **Build the timeline.** [Search and filter events](docs/user-guide.md#cloudtrail-workflow),
  compare counts and mark key activity. Counts cover the whole filtered selection,
  not just loaded rows. Browser searches show elapsed time and can be cancelled.
  Add [other JSONL or manual events](docs/user-guide.md#other-events-and-manual-events)
  to record activity outside AWS.
- **Inspect hosts and commands.** [UAC computer cards](docs/user-guide.md#acquired-computer-cards)
  show historical host facts and their source observations. The [SSM command browser](docs/user-guide.md#ssm-command-browser-desktop)
  keeps systems and plugins distinct. Commands link to CloudTrail by exact
  account, region and command ID. Missing output is not empty output; session
  transcripts are not shown in the command viewer.
- **Test detection leads.** Apply [Suzaku](docs/user-guide.md#suzaku-detections)
  to CloudTrail or attach [native Iwatobi alerts](docs/user-guide.md#native-iwatobi-attachments)
  to exact UAC observations. [GuardDuty snapshots](docs/user-guide.md#guardduty-context)
  appear independently in the timeline; any CloudTrail links are labelled
  contextual, not exact detections. [IP enrichment](docs/user-guide.md#ip-enrichment)
  uses supplied offline data. Installing a tool does not run it or apply its hits.
- **Keep a shared record.** Save [Findings and Event tags](docs/user-guide.md#findings-and-event-tags)
  from the browser or an assistant. REST and MCP share the same query and write
  paths. Original records and hashes stay read-only; preparation creates searchable
  views, not replacement evidence. Unprepared or uncollected data has not been searched.

![Synthetic MCP-assisted investigation with tagged events and AI-written findings](docs/kamotrace-investigation.png)

## Keep evidence safe

- **Keep access local.** HTTP REST and MCP have no authentication. Never publish
  a wildcard host port or expose the server directly to your network.
- **Back up the complete stopped case.** Preserve the manifest, every referenced
  raw/prepared artifact, annotations, sidecars and original exports. Keep them
  private. Removing a container is safe for named volumes; deleting the case
  volume is not. See [storage and backups](docs/user-guide.md#storage-and-backups).
- **Check conclusions.** Detector hits need investigation. IP geography is
  lookup context, not proof of a person's location. Configuration is not observed
  traffic, effective access or historical state. Missing logs do not prove absence.

## Further reading

- [User guide](docs/user-guide.md): browser controls, queries, SSM, Findings, detections and MCP tools.
- [Data preparation](docs/preparation.md): collection permissions, coverage audits, S3 trails, import formats and inventory.
- [Components and design choices](docs/architecture.md): evidence boundaries, ownership and query flow.
- [Troubleshooting](docs/user-guide.md#troubleshooting-and-limitations) and [known limitations](docs/BUGS.md).
- [Development checks](docs/user-guide.md#verification) and [contributor guidance](AGENTS.md).

## Licence and credits

KamoTrace uses the [MIT licence](LICENSE). The Docker image additionally includes
Suzaku (AGPL-3.0), Iwatobi (RPL-1.5) and TraceQuarry with their own licences and
provenance; the Python package does not bundle these tools. Geolocation data is
not bundled. If you use DB-IP Lite in reports, credit
[IP Geolocation by DB-IP](https://db-ip.com) under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
See [component licences](docs/user-guide.md#open-source-components).

*Kamo* (鴨) is Japanese for duck. KamoTrace follows the tracks (跡) through your
CloudTrail logs.
