// noise-filter.js — Exclude known noise IPs, domains, and services from merge keys
// while keeping them in display arrays for context.

// Common public DNS / CDN / cloud endpoints that should never be merge anchors
const IGNORED_DOMAINS = new Set([
  // DNS servers
  '8.8.8.8', '8.8.4.4',                          // Google DNS
  '1.1.1.1', '1.0.0.1',                          // Cloudflare
  '208.67.222.222', '208.67.220.220',            // OpenDNS
  '9.9.9.9', '149.112.112.112',                  // Quad9
  // Microsoft / Office 365
  'outlook.office365.com', 'office365.com',
  'microsoft.com', 'windowsupdate.com',
  'login.microsoftonline.com', 'graph.microsoft.com',
  // Google services
  'google.com', 'googleapis.com', 'googleusercontent.com',
  'gstatic.com', 'youtube.com', 'ytimg.com',
  // CDNs and cloud
  'akamai.net', 'akamaiedge.net', 'akamaitechnologies.com',
  'cloudfront.net', 'amazonaws.com', 'aws.amazon.com',
  'fastly.net', 'cloudflare.com',
  // TeamViewer / remote access
  'teamviewer.com',
  // Windows / system services
  'windows.com', 'microsoftonline.com',
  'live.com', 'msn.com',
  // Antivirus / EDR update servers
  'symantec.com', 'broadcom.com',
  'mcafee.com', 'kaspersky.com',
  'avast.com', 'avg.com',
  // Generic
  'time.windows.com',                           // NTP
  'ctldl.windowsupdate.com',
  // Telemetry / SaaS (NEW)
  'grammarly.io', 'grammarly.com', 'grammarly.net',
  'femetrics.grammarly.io', 'inkwell.grammarly.io',
  // Error tracking
  'sentry.io', 'bugsnag.com',
  // Monitoring
  'datadoghq.com', 'newrelic.com',
  // Analytics
  'segment.io', 'mixpanel.com', 'amplitude.com',
  // Support widgets
  'zendesk.com', 'intercom.io',
  // Consumer apps
  'spotify.com', 'apple.com', 'icloud.com',
  // SaaS
  'dropbox.com', 'slack.com', 'zoom.us',
  'linkedin.com', 'facebook.com', 'twitter.com',
  'instagram.com', 'tiktok.com',
]);

// CDN/cloud suffix patterns — any domain ending with these is noise
const NOISE_SUFFIXES = [
  '.cloudfront.net', '.amazonaws.com', '.akamaiedge.net',
  '.akamai.net', '.akamaitechnologies.com', '.fastly.net',
  '.cloudflare.com', '.grammarly.io', '.grammarly.com',
  '.grammarly.net', '.sentry.io', '.bugsnag.com',
  '.datadoghq.com', '.newrelic.com', '.segment.io',
  '.mixpanel.com', '.amplitude.com',
];

// IP ranges (CIDR-style, currently exact-match for simplicity)
const IGNORED_IP_EXACT = new Set([
  '8.8.8.8', '8.8.4.4',
  '1.1.1.1', '1.0.0.1',
  '208.67.222.222', '208.67.220.220',
  '9.9.9.9', '149.112.112.112',
]);

/**
 * Returns true if the given domain/IP should be excluded from merge anchors
 * (source_ips / source_users). It should still be kept in display arrays.
 */
function isNoiseDomainOrIp(domain, ip) {
  if (domain) {
    const lower = domain.toLowerCase().trim();
    // Check exact match and suffix match
    if (IGNORED_DOMAINS.has(lower)) return true;
    for (const d of IGNORED_DOMAINS) {
      if (lower.endsWith('.' + d) || lower === d) return true;
    }
    // Check CDN/cloud suffix patterns
    for (const suffix of NOISE_SUFFIXES) {
      if (lower.endsWith(suffix) || lower === suffix.slice(1)) return true;
    }
  }
  if (ip) {
    const trimmed = ip.trim();
    if (IGNORED_IP_EXACT.has(trimmed)) return true;
  }
  return false;
}

/**
 * Returns true if the IP is a well-known external cloud/CDN IP.
 * These IPs should appear in entities.ips for display but NEVER be used as merge anchors.
 * Detects: AWS (54.x, 52.x, 13.x, 18.x, 35.x, 99.x), Azure (13.107.x, 20.x, 40.x, 52.x),
 * GCP (34.x, 35.x), Cloudflare (104.x, 172.6x.x, 162.x), Akamai (104.x, 23.x, 184.x).
 */
function isExternalCloudIP(ip) {
  if (!ip) return false;
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some(isNaN)) return false;
  const [a, b] = parts;
  // AWS ranges
  if (a === 54 || a === 52 || a === 13 || a === 18 || a === 35 || a === 99) return true;
  // Azure (partial)
  if (a === 20 || a === 40) return true;
  if (a === 13 && b === 107) return true;
  // GCP
  if (a === 34 || (a === 35 && (b === 184 || b === 190 || b === 192 || b === 200 || b === 204 || b === 208 || b === 216 || b === 220 || b === 224 || b === 228 || b === 232 || b === 236 || b === 240 || b === 244 || b === 248 || b === 252))) return true;
  // Cloudflare
  if (a === 104 || a === 162) return true;
  if (a === 172 && b >= 64 && b <= 71) return true;
  // Akamai
  if (a === 23 || a === 184) return true;
  // FortiGuard / Fortinet SaaS
  if (a === 208 && b === 91) return true;
  // Generic: any external (non-RFC1918) IP is likely cloud/CDN for most SOC alerts
  // We don't mark ALL external IPs as cloud, but common patterns
  return false;
}

/**
 * Returns true if the user/service account should not be a merge anchor.
 */
function isNoiseUser(user) {
  if (!user) return true;
  const lower = user.toLowerCase().trim();
  const noiseUsers = new Set([
    'system', 'network service', 'local service', 'anonymous logon',
    'iusr', 'iusr_computer', 'iusr_machinename',
    'nt authority\\system', 'nt authority\\network service',
    'nt authority\\local service', 'nt service\\',
    '-', 'n/a', '', 'unknown'
  ]);
  if (noiseUsers.has(lower)) return true;
  // Windows machine accounts (e.g., DESKTOP-ABC$)
  if (lower.endsWith('$')) return true;
  return false;
}

module.exports = { isNoiseDomainOrIp, isNoiseUser, isExternalCloudIP };
