// normalize.js — Translates raw Wazuh alert fields to a common normalized format

/**
 * Takes a raw Wazuh alert and returns it with a `_n` (normalized) object appended.
 * All downstream code reads from alert._n instead of guessing between
 * alert.data.srcip vs alert.data.win.eventData.IpAddress.
 */
function normalizeAlert(alert) {
  const s = alert._source || alert;
  const data = s.data || {};
  const winEventData = data.win?.eventdata || {};
  const winSystem = data.win?.system || {};

  // Extract fields using priority order — first non-null wins
  const source_ip = 
    data.srcip ||                                    // FortiGate, Checkpoint
    winEventData.IpAddress ||                        // AD logon events
    s.location || null;                             // Fallback to Wazuh agent location

  const dest_ip =
    data.dstip ||                                    // FortiGate, Checkpoint
    null;

  const user =
    data.user ||                                     // FortiGate user field
    winEventData.TargetUserName ||                   // AD events
    winEventData.SubjectUserName ||                  // AD subject (who performed action)
    null;

  const host =
    data.hostname ||                                 // FortiGate hostname field
    winSystem.computer ||                            // Windows computer name
    alert.agent?.name ||                             // Wazuh agent name
    null;

  const domain = 
    data.hostname ||                                 // FortiGate destination hostname
    data.url ||                                      // FortiGate URL
    null;

  const action =
    data.action ||                                   // FortiGate: blocked/allowed
    null;

  const event_id =
    winSystem.eventID ||                             // Windows Event ID (4624, 4625, 4634, etc.)
    null;

  const rule_id = s.rule?.id || null;
  const rule_desc = s.rule?.description || null;
  const rule_level = s.rule?.level || 0;
  const source = s.agent?.name || s.location || "unknown";
  const timestamp = s.timestamp || alert["@timestamp"] || new Date().toISOString();

  // Determine MITRE tactic from rule description or groups
  const mitre_tactic = mapMitre(rule_id, s.rule?.groups || []);

  // Classify IP as internal or external
  const is_internal_source = isInternalIp(source_ip);

  alert._n = {
    source_ip,
    dest_ip,
    user,
    host,
    domain,
    action,
    event_id,
    rule_id,
    rule_desc,
    rule_level,
    source,
    timestamp,
    mitre_tactic,
    is_internal_source,
  };

  return alert;
}

/**
 * Map Wazuh rule ID to MITRE ATT&CK tactic ID.
 * Extend this as you add more rules.
 */
function mapMitre(ruleId, groups) {
  const MAP = {
    // Brute force / credential access
    "5710": "T1110",  // Wazuh default: multiple failed logins
    "5712": "T1110",  // Wazuh default: brute force detected
    "6010": "T1110",  // Windows: multiple failed logons
    // Privilege escalation
    "5800": "T1068",  // Exploit detected
    // Lateral movement
    "6005": "T1021",  // Remote service creation
    // Discovery
    "5102": "T1046",  // Network service scan
    "5106": "T1046",  // Port scan
  };

  // Check direct rule ID map
  if (MAP[ruleId]) return MAP[ruleId];

  // Check rule groups for hints
  if (groups.includes("authentication_failed") || groups.includes("authentication_failures")) return "T1110";
  if (groups.includes("scan") || groups.includes("recon")) return "T1046";
  if (groups.includes("policy_changed") || groups.includes("privilege")) return "T1068";

  return null;
}

/**
 * Returns true if the IP is in an internal/private range.
 */
function isInternalIp(ip) {
  if (!ip) return false;
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4) return false;
  
  // RFC 1918 private ranges
  if (parts[0] === 10) return true;                              // 10.0.0.0/8
  if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true; // 172.16.0.0/12
  if (parts[0] === 192 && parts[1] === 168) return true;          // 192.168.0.0/16
  
  return false;
}

module.exports = { normalizeAlert, isInternalIp, mapMitre };
