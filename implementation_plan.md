# Implementation Plan - Phase 0: Discovery & Audit

This plan outlines the steps to perform a complete security logging audit of the Wazuh environment. The discovery covers Windows Active Directory, Checkpoint, FortiGate, and Microsoft Exchange log sources, along with a complete inventory of Wazuh rules, OpenSearch health, field mapping, and gaps.

## Proposed Auditing Strategy

We will establish a secure, interactive SSH connection to the Wazuh Manager at `10.200.131.63` using the provided credentials (`wazuhadmin` / `fWGGuwQSf0mFaTQmfglF`). Since this is a Windows client environment without `sshpass`, we will use the `run_command` tool to spawn an SSH shell in powershell and interactively authenticate using `send_command_input` to execute commands.

---

## Audit Areas & Proposed Commands

### Audit Area 1 — Log Source Verification
We will verify that the four core log sources are actively sending logs, check their raw formats, and confirm agent status.

1. **Windows Active Directory**:
   - Query AD audit policies from Wazuh alerts/logs (or if possible via the manager's agent configurations).
   - Check Wazuh agent status using `/var/ossec/bin/agent_control -l` on the Wazuh Manager.
2. **Checkpoint Firewall**:
   - Inspect raw logs arriving in `archives.log` using:
     ```bash
     grep "CP-FW-EDGE" /var/ossec/logs/archives/archives.log | tail -50
     ```
   - Analyze if the log format is native or CEF, and verify decoder parsing.
3. **FortiGate Firewall**:
   - Inspect raw logs arriving in `archives.log` using:
     ```bash
     grep "FG-CORE-01" /var/ossec/logs/archives/archives.log | tail -50
     ```
   - Check syslog settings if CLI config is accessible, or verify via log properties.
4. **Microsoft Exchange**:
   - Verify agent configuration on `EXCH01-PROD` (Message Tracking log path, localfile settings in `ossec.conf`).
   - Query configuration or security events related to Exchange audit logging.

### Audit Area 2 — Wazuh Rule Inventory
We will perform a full inventory of active and custom rules on the Wazuh Manager:
- Count active rules: `grep -r "<rule id" /var/ossec/ruleset/rules/ | wc -l`
- List custom rules: `ls -la /var/ossec/etc/rules/`
- List custom decoders: `ls -la /var/ossec/etc/decoders/`
- Run OpenSearch queries to find the top 20 rules by alert count in the last 30 days and the overall severity distribution.
  - Queries will be executed using `curl` against the local OpenSearch endpoint on the Wazuh Manager:
    ```bash
    curl -k -u admin:<password> -XGET "https://localhost:9200/wazuh-alerts-*/_search" -H 'Content-Type: application/json' -d'...'
    ```

### Audit Area 3 — OpenSearch Health Check
We will verify the storage, index setup, and health of the indexing backend:
- Cluster health: `curl -k -u admin:<password> https://localhost:9200/_cluster/health?pretty`
- Index sizes and doc counts: `curl -k -u admin:<password> https://localhost:9200/_cat/indices/wazuh-alerts-*?v&h=index,docs.count,store.size&s=store.size:desc`
- Alert counts: `curl -k -u admin:<password> https://localhost:9200/wazuh-alerts-*/_count`
- Mapping verify for IP fields: `curl -k -u admin:<password> https://localhost:9200/wazuh-alerts-*/_mapping | grep -A2 '"srcip"'`

### Audit Area 4 — Field Mapping per Source
For each source (`DC01-PROD`, `CP-FW-EDGE`, `FG-CORE-01`, `EXCH01-PROD`), we will retrieve sample logs from OpenSearch and document the specific fields holding:
- Source IP
- Username
- Destination IP
- Action (allow/deny/block)

### Audit Area 5 — Gap Analysis
Identify and detail:
- Coverage gaps (missing servers, agents).
- Log type gaps (DNS, DHCP, PowerShell 4104, command-line logging).
- Parsing gaps (unparsed logs showing "Could not extract" or "Unknown decoder" in `/var/ossec/logs/ossec.log`).

---

## Proposed Artifacts to Create

1. **Audit Report**: `C:\Users\adrian.manole\.gemini\antigravity-ide\scratch\wazuh_audit\wazuh_audit_report.md`
   This file will contain:
   - **Section 1: Agent Inventory** — Table of all agents, status, IPs, and configurations.
   - **Section 2: Field Map per Source** — Cross-reference of field names (username, srcip, dstip, action) for all 4 sources.
   - **Section 3: Active Rule List** — Top 20 rules, rule descriptions, and counts.
   - **Section 4: Severity Distribution** — Breakdown of alerts from Level 0 to 15.
   - **Section 5: OpenSearch State** — Cluster health, storage, daily ingest volume, mapping type verification.
   - **Section 6: Confirmed Gaps** — Summary of parsing errors, logging deficiencies, and GPO recommendations.

---

## Verification & Execution Plan

1. **Secure SSH Access**:
   - Establish SSH connection to `10.200.131.63` using `run_command` in powershell.
   - Wait for the password prompt and send the password using `send_command_input`.
2. **Retrieve OpenSearch Password**:
   - Find the OpenSearch admin credentials on the Wazuh Manager (often in `/etc/opensearch/opensearch.yml` or using local installation scripts, or using the credentials provided in the script or prompt).
   - *Note: We will check standard configuration locations for the OpenSearch admin credentials if the default `admin:admin` or similar does not work.*
3. **Execute Commands & Gather Output**:
   - Run the specified logs grep, OpenSearch curl, and file configuration commands.
   - Capture clean logs and store them temporarily in a local scratch directory inside `wazuh_audit`.
4. **Compile Report**:
   - Format everything into a comprehensive markdown document.
   - Check for any red flags and note recommendations for Phase 1.
