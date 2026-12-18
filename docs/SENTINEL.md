# Deploying the detections to Microsoft Sentinel

Jackal's 13 Entra ID detections ship as Microsoft Sentinel scheduled analytics rules, ready to
deploy into a workspace. They're in [`deploy/sentinel/`](../deploy/sentinel/):

- `azuredeploy.json` is one ARM template holding all 13 rules.
- `rules/<detection>.json` holds one template per rule, for teams that review rules one at a time.
- `rules.json` lists each rule with its severity and look-back, and says why any rule ships
  disabled.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fdanielguillaumont%2Fjackal%2Fmain%2Fdeploy%2Fsentinel%2Fazuredeploy.json)

From the command line:

```bash
az deployment group create -g <resource group> \
  --template-file deploy/sentinel/azuredeploy.json --parameters workspace=<workspace name>
```

Redeploying updates the rules in place, because each rule's id is derived from its detection id.

## What each rule does

| Setting | Value |
| --- | --- |
| Schedule | Every hour. |
| Look-back | The widest `ago()` window in the query, capped at Sentinel's 14-day maximum. A 30-day baseline is shortened to 14 days, and the rule's description says so. |
| Entities | Account (UPN) and IP columns are mapped, so incidents link to the user and the address. |
| Incidents | One incident per entity set. Repeat alerts from overlapping windows are grouped for up to 7 days. |
| ATT&CK | Tactics and techniques come from the chains each detection catches. SIM swap (T1451) belongs to the Mobile matrix, so it's left off. |

## Before you enable everything

- **Hosting-ASN watchlist.** `det-hosting-asn` needs your list of hosting and VPS ASNs. The
  committed template has none, so that rule ships disabled. Set `JACKAL_HOSTING_ASNS` and download
  the detection pack from Jackal (`GET /bianca/sigma-pack.zip`, folder `sentinel/`), or run
  `python scripts/export_sentinel.py`. Either way the rule comes out enabled with your list.
- **Prove the logs first.** Run [the Test Fire](TEST_FIRE.md) on an export from the same
  workspace. A rule graded *blind* there will never fire, whatever Sentinel says about it.

## How the rules are checked

CI checks every template two ways, both with Microsoft's own tooling:

- [arm-ttk](https://github.com/Azure/arm-ttk), the ARM template test toolkit, checks each template.
- `Kusto.Language`, the KQL parser behind Sentinel's query editor, parses every query.

The unit tests also pin the following:

- the Sentinel limits (frequency, look-back, grouping window, tactic names);
- that every mapped entity column is one the query outputs;
- that the committed files match the detections.

After changing a detection, run `make sentinel` and commit `deploy/sentinel/`.
