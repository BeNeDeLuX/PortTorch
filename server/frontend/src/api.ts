import { joinFilterList } from "./lib/filterList";

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const res = await fetch(path, {
    credentials: "include",
    headers: { "Content-Type": "application/json", ...options.headers },
    ...options,
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    const message =
      typeof body.error === "string" ? body.error : body.error ? JSON.stringify(body.error) : `Request failed: ${res.status}`;
    throw new Error(message);
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return res.json() as Promise<T>;
}

export interface UserPreferences {
  theme: "dark" | "light" | null;
  hostsPageSize: number | null;
  showActiveScansBanner: boolean;
  defaultScannerAgentId: string | null;
  // IANA zone name (e.g. "Europe/Berlin"); null = use the browser's own
  // local timezone. timeFormat null = locale default hour cycle (e.g.
  // en-US defaults to 12h, de-DE to 24h) - see lib/formatDate.ts.
  timezone: string | null;
  timeFormat: "h12" | "h24" | null;
  // Which --accent CSS custom property value to use (styles.css); null =
  // "orange", the default color.
  accentColor: "green" | "orange" | "blue" | "lila" | "pink" | "evening" | null;
  // How wide a page may get (--layout-max-width, styles.css); null =
  // "standard", the 1600px cap. Seeds a browser that has never had a
  // choice made on it - the live value is per browser, since the screen
  // is a property of the workstation rather than the account.
  layoutWidth: "standard" | "wide" | null;
}

export interface Me {
  username: string;
  role: string;
  version: string;
  preferences: UserPreferences;
  // True when an admin account has no 2FA enabled while the Settings
  // page's "require 2FA for all admins" toggle is on (see
  // App.tsx's route gating and Account.tsx's banner) - always false for
  // non-admin roles, since that toggle only ever governs admin accounts.
  totpSetupRequired: boolean;
  // "oidc" for an account that signs in through single sign-on, which has
  // no local password or 2FA of its own.
  authSource?: "local" | "oidc";
}

export interface StorageUsage {
  databaseBytes: number;
  tables: Array<{ table: string; bytes: number; rows: number }>;
  // Counted from the directory itself rather than the screenshots tables,
  // so far more files than rows is visible as exactly what it is - files
  // left behind by deletes that never unlinked them.
  screenshots: { files: number; bytes: number };
}

export interface BackupEstimate {
  databaseBytes: number;
  screenshotBytes: number;
  certBytes: number;
  /** Uncompressed total - the archive itself comes out smaller. */
  totalBytes: number;
  freeBytes: number;
  requiredBytes: number;
  enoughSpace: boolean;
}

// The manifest.txt inside the archive - the same key set
// scripts/backup.sh writes, so an archive from either source reads the
// same way here.
export interface BackupManifest {
  created_at?: string;
  host?: string;
  checkout_version?: string;
  webserver_image?: string;
  git_commit?: string;
  schema_migration?: string;
  created_by?: string;
  source?: string;
}

export interface RestoreResult {
  ok: boolean;
  manifest: BackupManifest;
  screenshotsRestored: number;
  /** Set when the database restore succeeded but the screenshots did not fully. */
  warning?: string;
  restarting: boolean;
}

export interface ProxySettings {
  httpUrl: string | null;
  httpsUrl: string | null;
  noProxy: string | null;
}

export interface AppSettings {
  requireAdminTotp: boolean;
  scannerAutoUpdate: boolean;
  unconfirmedPortDays: number;
  scannerMetricsRawDays: number;
  scannerMetricsHourlyDays: number;
  // Load alert lines: scanner.resource_pressure (CPU/memory), and
  // scanner.disk_low / webserver.disk_low (percent free).
  cpuAlertPercent: number;
  memAlertPercent: number;
  diskLowPercent: number;
  hostRetentionDays: number;
  staleScanThresholdMinutes: number;
  scanQueueWarningThreshold: number;
  scanLogRetentionDays: number;
  digestEmailHourUtc: number;
  epssAlertThreshold: number;
  queueBacklogThresholdMinutes: number;
  scannerOfflineThresholdMinutes: number;
  hostDisappearedThresholdDays: number;
  networkCoverageStaleDays: number;
  smtp: SmtpSettingsView;
  hec: HecSettingsView;
  proxy: ProxySettings;
}

// Same shape of promise as SmtpSettingsView: the token itself is never
// returned, only whether one is stored.
export interface HecSettingsView {
  url: string | null;
  auditEnabled: boolean;
  scanLogEnabled: boolean;
  observationsEnabled: boolean;
  findingsEnabled: boolean;
  hostsEnabled: boolean;
  certificatesEnabled: boolean;
  index: string | null;
  sourcetype: string | null;
  verifyTls: boolean;
  tokenSet: boolean;
}

export interface HecSettingsInput {
  url: string | null;
  auditEnabled: boolean;
  scanLogEnabled: boolean;
  observationsEnabled: boolean;
  findingsEnabled: boolean;
  hostsEnabled: boolean;
  certificatesEnabled: boolean;
  index: string | null;
  sourcetype: string | null;
  verifyTls: boolean;
  // Omitted keeps the stored token; an explicit null clears it.
  token?: string | null;
}

// A CA this webserver trusts for its *outbound* connections (mail relay,
// HEC collector) - unrelated to the webserver's own listener certificate.
export interface TrustedCaCertificate {
  id: string;
  name: string;
  subject: string | null;
  issuer: string | null;
  not_before: string | null;
  not_after: string | null;
  fingerprint_sha256: string;
  uploaded_by?: string | null;
  created_at: string;
}

export interface HecStatus {
  auditCursor: string | null;
  scanLogCursorAt: string | null;
  lastSuccessAt: string | null;
  lastAttemptAt: string | null;
  lastError: string | null;
  eventsForwarded: number;
}

// What the server actually returns for SMTP: never the password itself,
// only whether one is stored - which is what the form needs in order to
// know whether a blank password field means "keep" or "none".
export interface SmtpSettingsView {
  host: string | null;
  port: number;
  secure: boolean;
  user: string | null;
  from: string | null;
  passwordSet: boolean;
  // Off lets an internal relay present a self-signed certificate.
  verifyTls: boolean;
}

// What the form sends back. An omitted password keeps the stored one;
// an explicit null clears it.
export interface SmtpSettingsInput {
  host: string | null;
  port: number;
  secure: boolean;
  user: string | null;
  from: string | null;
  password?: string | null;
  // Omitted keeps the stored value, like password.
  verifyTls?: boolean;
}

export interface DashboardUser {
  id: number;
  username: string;
  role: string;
  created_at: string;
  last_login_at: string | null;
  totp_enabled: boolean;
  auth_source: "local" | "oidc";
  // Which scanner agents' results this user may see - empty means
  // unrestricted (sees everything), always empty for role "admin".
  scannerAgentIds: string[];
  // Unexpired sessions currently signed in as this account.
  activeSessions: number;
  // Rewritten from the user's SSO groups at every sign-in, so not
  // editable here.
  scannerAccessFromSso: boolean;
}

export type LoginResult = Me | { requiresTotp: true };

export interface TwoFactorSetup {
  secret: string;
  otpauthUrl: string;
  qrCodeDataUrl: string;
}

export interface AuditEntry {
  id: string;
  event: string;
  actor: string | null;
  source_ip: string | null;
  details: Record<string, unknown> | null;
  created_at: string;
  // Every id-shaped key in `details` (scanner_agent_id, host_id, ...)
  // resolved to a human name, e.g. {scanner_agent_id: "scanner-office-1"}
  // - "(deleted)" if that entity's row no longer exists. Empty object
  // when details has nothing resolvable, never null.
  resolvedNames: Record<string, string>;
}

export interface AuditListResult {
  items: AuditEntry[];
  total: number;
  page: number;
  pageSize: number;
}

export interface HostSummary {
  id: string;
  ip: string;
  hostname: string | null;
  last_seen_at: string;
  open_port_count: number;
  thumbnail_id: string | null;
  thumbnail_kind: "http" | "rdp" | null;
  os_family: string | null;
  device_type: string | null;
  // What the scan worked out for itself when the fields above had
  // nothing: an RDP certificate's subject, or what the machine reports
  // over SMB/NetBIOS. Never merged into hostname/mac_address - a PTR
  // record and a machine's own claim are different kinds of fact, and the
  // two can disagree. *_source says which piece of evidence it was.
  derived_hostname: string | null;
  derived_hostname_source: string | null;
  derived_mac_address: string | null;
  derived_mac_vendor: string | null;
  derived_mac_source: string | null;
  // The exact Windows build from an NTLM message, e.g. "10.0.17763", and
  // which nmap script produced it. What it is called and whether it is
  // supported is derived on read - see lib/windowsBuilds.ts.
  windows_build: string | null;
  windows_build_source: string | null;
  // When the device last booted, from SNMP; null without SNMP data.
  boot_time: string | null;
  uptime_source: string | null;
  mac_address: string | null;
  mac_vendor: string | null;
  retired_at: string | null;
  // A host's identity is (ip, scanner_agent_id), not ip alone - two
  // different scanners (different, non-interconnected networks) can each
  // have a real device at the same ip, so this is shown to tell those
  // rows apart rather than looking like a single duplicated entry.
  scanner_agent_name: string | null;
  scanner_agent_id: string | null;
  // Risk indicator, computed per host from the same cve_cache/kev_cache
  // join the Vulnerabilities page and host detail use - see
  // search/routes.ts's GET /api/hosts.
  cve_count: number;
  max_cvss_score: number | null;
  has_kev: boolean;
  // Open ports this host's own most recent scan did not re-confirm.
  // masscan only reports ports it currently sees open, so one that
  // quietly stops answering leaves its last "open" observation standing
  // - these are counted as open everywhere but may no longer be.
  stale_port_count: number;
}

export interface HostFilters {
  q?: string;
  ports?: number[];
  services?: string[];
  tags?: string[];
  // Negated counterparts - "exclude hosts that have this". Sent to the
  // server inside the same query parameter with a "-" prefix
  // (?port=443,-53), not as parameters of their own, so a filter reads
  // the same way in a URL, a saved search and the chips below.
  excludePorts?: number[];
  excludeServices?: string[];
  excludeTags?: string[];
  // service_product ("Unbound"), not service_name ("domain") - see the
  // server-side HostFilterParams for why this is its own dimension.
  products?: string[];
  excludeProducts?: string[];
  // hosts.mac_vendor. Only populated for hosts on a scanner's own L2
  // segment, since nmap resolves a MAC via ARP.
  macVendors?: string[];
  excludeMacVendors?: string[];
  osFamily?: string;
  deviceType?: string;
  hideEmpty?: boolean;
  // Retired hosts stay in the list unless this is set - see the server
  // side's own note on why hiding them by default would be wrong.
  hideRetired?: boolean;
  hasScreenshot?: boolean;
  hasStalePorts?: boolean;
  // Up at least this many days, by SNMP uptime.
  minUptimeDays?: number;
  // yyyy-mm-dd, matching <input type="date">
  lastSeenAfter?: string;
  lastSeenBefore?: string;
  scannerAgentIds?: string[];
}

export interface HostListResult {
  items: HostSummary[];
  total: number;
  page: number;
  pageSize: number;
}

// One row per (product, version) - the unit you actually patch. See
// src/software/routes.ts for why the version is part of the identity.
// Where a row was seen. "service" is nmap's service probe (the only one
// carrying a CPE, and so the only one with CVEs); "web" is gowitness's
// technology fingerprint; "title" is the page's own <title>, which is not
// an identifier but is the only place many self-hosted apps appear;
// "snmp" is the device's own sysDescr firmware string.
export type SoftwareSource = "service" | "web" | "title" | "snmp";

export interface SoftwareRow {
  product: string;
  /** Null when the version could not be determined. */
  version: string | null;
  sources: SoftwareSource[];
  hosts: number;
  ports: number;
  scanners: string[];
  firstSeen: string;
  lastSeen: string;
  cveCount: number;
  maxCvssScore: number | null;
  hasKev: boolean;
  // The newest version of the same product elsewhere in the fleet, when
  // this one is older; null otherwise.
  newerInFleet: string | null;
}

// One host on the Patch Priority page: the raw signals, ranked by
// lib/patchPriority.ts.
export interface PatchPriorityHost {
  id: string;
  ip: string;
  hostname: string | null;
  scanner: string | null;
  bootTime: string | null;
  uptimeSource: string | null;
  uptimeObservedAt: string | null;
  cveCount: number;
  maxCvss: number | null;
  kevIds: string[];
  software: Array<{ product: string; version: string | null; source: "service" | "snmp"; newerInFleet: string | null }>;
}

type CompareList<T> = { items: T[]; total: number };
type CompareHost = { hostId: string; ip: string; hostname: string | null };

export interface RunComparison {
  current: { id: string; startedAt: string };
  previous: { id: string; startedAt: string; finishedAt: string | null } | null;
  newHosts: CompareList<CompareHost>;
  goneHosts: CompareList<CompareHost>;
  opened: CompareList<CompareHost & { port: string; service: string | null }>;
  closed: CompareList<CompareHost & { port: string; service: string | null }>;
}

export interface Facets {
  ports: Array<{ port: number; count: number }>;
  services: Array<{ service: string; count: number }>;
  tags: Array<{ tag: string; count: number }>;
  osFamilies: Array<{ osFamily: string; count: number }>;
  deviceTypes: Array<{ deviceType: string; count: number }>;
  products: Array<{ product: string; count: number }>;
  macVendors: Array<{ macVendor: string; count: number }>;
}

export interface HostDetail {
  host: {
    id: string;
    ip: string;
    hostname: string | null;
    first_seen_at: string;
    last_seen_at: string;
    os_name: string | null;
    os_family: string | null;
    os_vendor: string | null;
    device_type: string | null;
    os_accuracy: number | null;
    // Only ever set when nmap resolved the host via ARP (same local L2
    // segment as the scanner) - null for anything reached over a routed
    // hop, which is most targets in a typical internal network scan.
    mac_address: string | null;
    mac_vendor: string | null;
    // What the scan worked out for itself when the fields above had
    // nothing: an RDP certificate's subject, or what the machine reports
    // over SMB/NetBIOS. Never merged into hostname/mac_address - a PTR
    // record and a machine's own claim are different kinds of fact, and the
    // two can disagree. *_source says which piece of evidence it was.
    derived_hostname: string | null;
    derived_hostname_source: string | null;
    derived_mac_address: string | null;
    derived_mac_vendor: string | null;
    derived_mac_source: string | null;
    // The exact Windows build from an NTLM message, e.g. "10.0.17763",
    // and which nmap script produced it. What it is called and whether it
    // is supported is derived on read - see lib/windowsBuilds.ts.
    windows_build: string | null;
    windows_build_source: string | null;
    // When the device last booted, from SNMP; null without SNMP data.
    boot_time: string | null;
    uptime_source: string | null;
    // When that SNMP reading was taken - the uptime is extrapolated from it.
    uptime_observed_at: string | null;
    retired_at: string | null;
    scanner_agent_name: string | null;
    // Manual override - see api.setHostProbeHostname. Used by the scanner
    // instead of the bare IP for TLS SNI and the gowitness screenshot URL.
    probe_hostname: string | null;
  };
  ports: Array<{
    port: number;
    protocol: string;
    state: string;
    service_name: string | null;
    service_product: string | null;
    service_version: string | null;
    extra_info: string | null;
    os_type: string | null;
    cpes: string[] | null;
    banner: string | null;
    ftp_anon_listing: string | null;
    smb_shares: string | null;
    nse_extra: Array<{ id: string; output: string }> | null;
    observed_at: string;
    vulnerabilities: CveEntry[];
  }>;
  history: HostPortObservation[];
  screenshots: Array<{
    id: string;
    port: number;
    url: string;
    image_path: string;
    http_status: number | null;
    page_title: string | null;
    captured_at: string;
    tls_protocol: string | null;
    tls_cipher: string | null;
    tls_subject: string | null;
    tls_issuer: string | null;
    tls_valid_from: string | null;
    tls_valid_to: string | null;
    technologies: string[] | null;
    headers: Record<string, string> | null;
    ocr_text: string | null;
  }>;
  rdpScreenshots: Array<{
    id: string;
    port: number;
    image_path: string;
    captured_at: string;
    ocr_text: string | null;
  }>;
  tlsCertificates: TLSCertificate[];
  sshHostKeys: SSHHostKey[];
  nucleiFindings: NucleiFinding[];
  tags: string[];
  comments: HostComment[];
  lastScanRequest: ScanRequest | null;
  // Days an open port may go without re-confirmation before it is shown
  // as unconfirmed - app_settings.unconfirmed_port_days.
  unconfirmedPortDays: number;
}

export interface HostComment {
  id: string;
  author: string;
  body: string;
  created_at: string;
}

export interface ScanExclude {
  id: string;
  kind: "ip" | "port" | "ip_port" | "ip_pattern";
  value: string;
  // ip_pattern only: how many addresses the pattern covers in its range.
  address_count?: number;
  // null = applies to every scanner (the inherited default)
  scanner_agent_id: string | null;
  scanner_agent_name: string | null;
  created_by: string | null;
  created_at: string;
}

// What a saved search currently matches, from the checker's own record
// rather than a fresh query - so a host listed here is one the next
// saved_search.match alert will NOT fire for, which is the useful thing
// to know. See the /matches route.
export interface SavedSearchMatches {
  savedSearchId: string;
  matchCount: number;
  hosts: Array<{ id: string; ip: string; hostname: string | null; lastSeenAt: string }>;
}

export interface SavedSearch {
  id: string;
  name: string;
  filters: Record<string, string>;
  created_by: string | null;
  created_at: string;
}

// A plain string, not a union of the known names: the list is served by
// the API (GET /api/webhooks/events) precisely so it cannot drift, and a
// closed union here would reintroduce the same problem one layer up - a
// newly added event would fail to typecheck rather than simply appearing.
export type WebhookEvent = string;

export type WebhookChannelType = "webhook" | "email" | "teams";

export interface Webhook {
  id: string;
  name: string;
  channel_type: WebhookChannelType;
  url: string | null;
  email_to: string | null;
  enabled: boolean;
  events: WebhookEvent[];
  created_at: string;
  // Empty arrays / null mean "everything" - a channel with no filters
  // receives exactly what it did before filters existed.
  filter_scanner_agent_ids: string[];
  filter_tags: string[];
  min_severity: string | null;
  // Off is the blunt fallback for an internal endpoint whose CA can't be
  // uploaded - see Trusted CA Certificates on the Settings page.
  verify_tls: boolean;
  // Minutes to collect per-host events before sending them as one
  // message; 0 sends each as it happens.
  bundle_minutes: number;
}

export interface WebhookDelivery {
  id: string;
  event: string;
  success: boolean;
  status_code: number | null;
  error: string | null;
  created_at: string;
}

export interface DigestResult {
  from: string;
  to: string;
  newHosts: Array<{ id: string; ip: string; hostname: string | null; observedAt: string; scannerAgentName: string | null }>;
  changedHosts: Array<{
    id: string;
    ip: string;
    hostname: string | null;
    observedAt: string;
    scannerAgentName: string | null;
    newlyOpen: Array<{ port: number; service_name: string | null }>;
    newlyClosed: Array<{ port: number; service_name: string | null }>;
  }>;
  generatedAt: string;
}

export interface TrendsResult {
  days: number;
  since: string;
  series: Array<{
    date: string;
    newHosts: number;
    totalHosts: number;
    scans: number;
    hostsScanned: number;
    openPorts: number;
    cveMatches: number;
    highCveMatches: number;
    kevMatches: number;
  }>;
}

export interface StatSlice {
  label: string;
  value: number;
}

// Current-state composition of the fleet (GET /api/scan-stats) - the
// counterpart to TrendsResult's time series. Every field except totals/
// perScanner is a slice list ready to hand straight to DonutChart.
export interface ScanStatsResult {
  hideRetired: boolean;
  // Null unless compareDays was asked for - see the route's own note on
  // why the "as of" figures are opt-in.
  comparison: { days: number; since: string; hosts: number; openPorts: number; certificates: number } | null;
  totals: {
    hosts: number;
    openPorts: number;
    distinctPorts: number;
    distinctServices: number;
    certificates: number;
    selfSigned: number;
    expiringSoon: number;
    unconfirmedPorts: number;
    hostsWithUnconfirmedPorts: number;
  };
  perScanner: Array<{
    id: string | null;
    name: string;
    hosts: number;
    openPorts: number;
    certificates: number;
  }>;
  topPorts: StatSlice[];
  portCategories: StatSlice[];
  protocols: StatSlice[];
  services: StatSlice[];
  osFamilies: StatSlice[];
  deviceTypes: StatSlice[];
  tags: StatSlice[];
  software: StatSlice[];
  softwareVersions: StatSlice[];
  macVendors: StatSlice[];
  performanceWindowDays: number;
  scanPerformance: Array<{
    id: string | null;
    name: string;
    scans: number;
    completed: number;
    failed: number;
    cancelled: number;
    avgDurationMs: number | null;
    medianDurationMs: number | null;
    maxDurationMs: number | null;
  }>;
  topHostsByPorts: Array<{ hostId: string; ip: string; hostname: string | null; openPorts: number }>;
  topSubnets: Array<{ subnet: string; hosts: number; openPorts: number }>;
  certIssuers: StatSlice[];
  weakCertKeys: number;
  sshKeyTypes: StatSlice[];
  sshKeys: { total: number; weak: number; sharedFingerprints: number };
  screenshotCoverage: { webPorts: number; captured: number };
  networkCoverage: {
    tracked: number;
    fullyCovered: number;
    neverCovered: number;
    stale: number;
    staleDays: number;
    averageCoverage: number | null;
  };
  certIssuance: StatSlice[];
  certExpiry: StatSlice[];
  tlsVersions: StatSlice[];
  certKeys: StatSlice[];
}

// How bad the fleet's currently open findings are (GET
// /api/scan-stats/security) - its own request rather than part of
// ScanStatsResult because the query behind it is much heavier, so the
// composition charts don't wait on it.
export interface SecurityStatsResult {
  totals: {
    cveFindings: number;
    affectedHosts: number;
    kevFindings: number;
    kevHosts: number;
    ransomwareCves: number;
    webFindings: number;
  };
  cveSeverities: StatSlice[];
  epssBuckets: StatSlice[];
  nucleiSeverities: StatSlice[];
  topHosts: Array<{
    hostId: string;
    ip: string;
    hostname: string | null;
    cveCount: number;
    maxCvss: number | null;
    kevCount: number;
    webFindings: number;
  }>;
}

// Triage state for a security finding - null/absent means untriaged
// ("open"). See the finding_triage migration for why only deliberate
// exceptions are stored server-side.
export type TriageState = "false_positive" | "accepted_risk" | "fixed";

// A fleet-wide triage decision: it applies to a finding on every host,
// including hosts nobody has looked at and hosts discovered later. A
// per-host decision still overrides it.
export interface FindingTriageRule {
  id: string;
  kind: "cve" | "nuclei";
  cve_id: string | null;
  template_id: string | null;
  state: TriageState;
  note: string | null;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export const TRIAGE_LABEL: Record<TriageState, string> = {
  false_positive: "False positive",
  accepted_risk: "Accepted risk",
  fixed: "Fixed",
};

// The identity each finding kind is triaged by - matches what the server
// already treats as that kind's identity (see findingTriage/routes.ts).
export type TriageTarget =
  | { kind: "cve"; hostId: string; cveId: string }
  | { kind: "nuclei"; hostId: string; templateId: string; matchedAt: string };

// The fleet-wide finding endpoints return their whole result set with a
// hard ceiling rather than pages - their filtering and sorting are
// client-side by design. `truncated` says the ceiling was hit, so the
// page can tell you it is showing part of the picture instead of looking
// complete. See server/src/lib/findingLimit.ts.
export interface LimitedResult<T> {
  items: T[];
  total: number;
  truncated: boolean;
  limit: number;
}

export interface FleetVulnerability {
  host_id: string;
  host_ip: string;
  host_hostname: string | null;
  port: number;
  cve_id: string;
  cvss_score: number | null;
  cvss_severity: string | null;
  description: string;
  epss_score: number | null;
  epss_percentile: number | null;
  // CISA Known Exploited Vulnerabilities catalog membership - see
  // cve/kevSync.ts. Non-null date_added means this CVE is confirmed
  // actively exploited, a stronger signal than EPSS's predicted
  // probability.
  kev_date_added: string | null;
  kev_known_ransomware_campaign_use: string | null;
  triage_state: TriageState | null;
  triage_note: string | null;
  triage_review_at: string | null;
  // Server-computed (the client's clock isn't authoritative): the
  // decision's review date has passed, so it no longer suppresses the
  // finding anywhere.
  triage_expired: boolean | null;
  // The state came from a fleet-wide rule rather than a decision about
  // this host.
  triage_from_rule: boolean | null;
}

export interface ExpiringCertificate {
  id: string;
  host_id: string;
  host_ip: string;
  host_hostname: string | null;
  port: number;
  subject_cn: string | null;
  issuer_cn: string | null;
  not_before: string | null;
  not_after: string | null;
  self_signed: boolean;
  fingerprint_sha256: string;
}

export interface NmapImportResult {
  scanJobId: string;
  hostsImported: number;
  openPortsFound: number;
  hostsDown: number;
  targetSpec: string;
  portSpec: string | null;
  nmapArgs: string | null;
}

export interface ScreenshotQuery {
  page: number;
  pageSize: number;
  q: string;
  kind: "all" | "web" | "rdp" | "changed";
  exclude: string[];
  tags: string[];
  excludeTags: string[];
}

export interface ScreenshotPage {
  items: FleetScreenshot[];
  total: number;
  page: number;
  pageSize: number;
  // Per kind, among what the other filters left - what each chip shows.
  counts: { all: number; web: number; rdp: number; changed: number };
  // Tiles hidden by the keyword and tag exclusions.
  excluded: number;
  // Tags present on any tile, with how many carry each.
  tags: Array<{ tag: string; count: number }>;
}

export interface FleetScreenshot {
  id: string;
  host_id: string;
  host_ip: string;
  host_hostname: string | null;
  port: number;
  url: string | null;
  page_title: string | null;
  http_status: number | null;
  captured_at: string;
  kind: "web" | "rdp";
  // The capture before this one for the same host and port, if there is
  // one. null on a first-ever capture.
  previous: {
    id: string;
    captured_at: string;
    page_title: string | null;
    http_status: number | null;
  } | null;
  // Whether the page title or HTTP status differs from that previous
  // capture - decided on stored metadata, never on the images, which are
  // essentially never byte-identical between two scans.
  changed: boolean;
  // The host's tags, for display on the tile.
  tags: string[];
}

export interface MonitoredNetwork {
  id: string;
  label: string;
  cidr: string;
  scanner_agent_id: string | null;
  scanner_agent_name: string | null;
  created_by: string;
  created_at: string;
}

export interface NetworkCoverage extends MonitoredNetwork {
  // Full address span of the CIDR, network/broadcast included.
  address_count: number;
  host_count: number;
  recent_host_count: number;
  last_covered_at: string | null;
  // Share of the range swept within the configured window, 0-1.
  covered_fraction: number;
  // Completed scans whose target the webserver cannot resolve to
  // addresses (a DNS hostname, an IPv6 target) - excluded from
  // covered_fraction rather than guessed at.
  opaque_scan_count: number;
}

export interface NetworkCoverageResult {
  staleDays: number;
  networks: NetworkCoverage[];
}

export interface FleetSshHostKey {
  id: string;
  host_id: string;
  host_ip: string;
  host_hostname: string | null;
  port: number;
  key_type: string;
  bits: number | null;
  fingerprint_sha256: string;
  fingerprint_md5: string | null;
  captured_at: string;
  // Distinct addresses this exact fingerprint was seen on - 1 means the
  // key is unique to this host, anything higher is the finding.
  shared_ip_count: number;
}

export interface TLSCertificate {
  id: string;
  port: number;
  subject_cn: string | null;
  issuer_cn: string | null;
  san_list: string[] | null;
  not_before: string | null;
  not_after: string | null;
  fingerprint_sha256: string;
  signature_algorithm: string | null;
  self_signed: boolean;
  tls_version: string | null;
  cipher_suite: string | null;
  key_algorithm: string | null;
  key_bits: number | null;
  captured_at: string;
}

export interface SSHHostKey {
  id: string;
  port: number;
  key_type: string;
  bits: number | null;
  fingerprint_md5: string | null;
  fingerprint_sha256: string;
  captured_at: string;
}

// One row of a host's own scan history. The server has always returned
// protocol and the service product/version here; the client type simply
// hadn't listed them, so nothing could use them - the scan comparison
// needs both to tell "the service changed" from "the port moved".
export interface HostPortObservation {
  port: number;
  protocol: string;
  state: string;
  service_name: string | null;
  service_product: string | null;
  service_version: string | null;
  observed_at: string;
  scan_job_id: string;
  scanner_agent_name: string | null;
  // The port spec of the run this row came from - what that scan asked
  // about at all.
  scan_port_spec?: string | null;
}

export interface CveEntry {
  id: string;
  description: string;
  cvssScore: number | null;
  cvssSeverity: string | null;
  published: string | null;
  // EPSS (exploit prediction) - synced/cached separately from the CVSS
  // fields above, see cve/epssSync.ts; null until the sync catches up or
  // if FIRST has no scored entry for this CVE.
  epssScore: number | null;
  epssPercentile: number | null;
  // Same CISA KEV membership as FleetVulnerability above, for this CVE on
  // this host's port.
  kevDateAdded: string | null;
  kevKnownRansomwareCampaignUse: string | null;
  // Triage state for this CVE on this host - null = untriaged. Host
  // Detail marks these rather than hiding them (unlike the fleet-wide
  // Vulnerabilities page), since a host's own page is its full record.
  triageState: TriageState | null;
  triageNote: string | null;
}

export interface ScanRequest {
  id: string;
  status: "pending" | "claimed" | "completed" | "failed";
  target_spec: string;
  port_spec: string;
  created_at: string;
  claimed_at: string | null;
  completed_at: string | null;
  // True once "pending"/"claimed" has sat unchanged for longer than the
  // server's STALE_SCAN_THRESHOLD_MINUTES - usually means the target
  // scanner is offline or died mid-scan. Always false for "completed"/
  // "failed". Not present in the rescan-trigger response (only the host
  // detail response computes it).
  is_stale?: boolean;
}

export interface ScannerAgent {
  id: string;
  name: string;
  last_seen_at: string | null;
  last_seen_ip: string | null;
  version: string | null;
  created_at: string;
  revoked_at: string | null;
  // Self-update (see the "Update" button on the Scanner Agents page) -
  // update_requested_at set means an update is outstanding;
  // update_request_status is null except while pending or after
  // exhausting its retries ('failed', with update_failure_reason set).
  update_requested_at: string | null;
  update_request_status: "pending" | "failed" | null;
  update_failure_reason: string | null;
  // Auto-update override: null follows the Settings page's fleet default.
  auto_update: boolean | null;
  // Takes a new release first when auto-updates are staggered.
  update_canary: boolean;
  // internal/submitqueue's current backlog size on this scanner, reported
  // on every request - null until a scanner build with this support has
  // made at least one request (see apiKeyAuth.ts).
  submit_queue_pending: number | null;
  // Reported by a serve-mode scanner on every request. null = unknown
  // (older build, or a one-shot process that has no slots).
  scan_slots_running: number | null;
  scan_slots_max: number | null;
  // What this scanner's own config.yaml says, as reported by the scanner.
  // null = unknown (older build, or it hasn't reported yet).
  base_config: Record<string, number> | null;
  // When this scanner last updated its nuclei templates. null = unknown
  // (nuclei not installed, or a scanner build that doesn't report it).
  nuclei_templates_updated_at: string | null;
  // When this scanner last finished a scan (completed status).
  last_completed_scan_at: string | null;
  // Admin-triggered nuclei template refresh (the "Update templates"
  // button), independent of the binary self-update above - both can be
  // outstanding at once. Unlike update_requested_at, this one stays set
  // after a give-up, so 'pending' vs 'failed' is what distinguishes
  // "still being attempted" from "gave up"; see ingest/routes.ts.
  template_update_requested_at: string | null;
  template_update_status: "pending" | "failed" | null;
  template_update_failure_reason: string | null;
  // Dashboard-managed overrides for part of this scanner's config.yaml.
  // null means it runs its file exactly as written. Applied by the
  // scanner in memory on its next poll - never written to its disk.
  config_overrides: Record<string, number> | null;
}

// One entry of the server's own allowlist of remotely-settable scanner
// settings (GET /api/agents/config/tunables). Fetched rather than
// duplicated here so the form and the validation can't drift on bounds.
export interface ScannerTunable {
  key: string;
  label: string;
  min: number;
  max: number;
  help: string;
  // The value a fresh install uses (from the scanner's own defaults),
  // not necessarily what this scanner's config.yaml says.
  defaultValue: number;
}

// Whether a newer webserver image than the running one is published
// (GET /api/settings/webserver-release). updateAvailable is null when
// the check has never succeeded - deliberately distinct from false, so
// "we don't know" is never shown as "you're current".
// What a scan would cost before starting it (POST /api/scan-estimate) -
// the dashboard's counterpart to the scanner's own `--dry-run`. A null
// count means "not countable", not zero: a hostname target is only
// resolvable by the scanner's own DNS at scan time.
export interface ScanEstimate {
  addresses: number | null;
  ports: number | null;
  probes: number | null;
  rate: number;
  rateSource: "override" | "scanner" | "default";
  masscanSeconds: number | null;
  // Per scanner, when the scan is split - it takes as long as its
  // slowest part. splitError says why a split is not possible.
  parts?: Array<Omit<ScanEstimate, "parts" | "splitError" | "expandedFrom"> & { scannerAgentId: string; targetSpec: string }>;
  splitError?: string;
  // Set when the target was a pattern: the estimate is for its expansion.
  expandedFrom?: string;
  // The scanner's fixed UDP probes this port spec includes.
  udpProbes?: Array<{ port: number; label: string }>;
  // The excludes the scanner will apply (global plus scanner-scoped);
  // the excluded ports themselves only for an admin.
  excludes?: { ips: number; ipPatterns: number; ipPorts: number; ports: number; portValues?: string[] };
  // Enrichment projected from this scanner's past scans; null when there
  // is too little history, absent when the target cannot be counted.
  enrichment?: { basedOnScans: number; hitRate: number; secondsPerHost: number; expectedHosts: number; enrichmentSeconds: number } | null;
}

// The webserver host's own disk and database (admin-only).
export interface WebserverStorage {
  measuredAt: string;
  path: string;
  diskFreeBytes: number | null;
  diskTotalBytes: number | null;
  diskFreePercent: number | null;
  diskLowPercent: number;
  diskLow: boolean;
  dbBytes: number;
  // Average daily loss of free space / growth of the database over the
  // last two weeks; null with less than two days of history.
  freeLossPerDay: number | null;
  dbGrowthPerDay: number | null;
  daysUntilFull: number | null;
  history: Array<{ day: string; dbBytes: number; diskFreeBytes: number | null }>;
}

export interface WebserverReleaseStatus {
  runningVersion: string;
  latestVersion: string | null;
  imageTag: string | null;
  publishedAt: string | null;
  syncedAt: string | null;
  lastError: string | null;
  updateAvailable: boolean | null;
}

export interface ScannerReleaseInfo {
  latestVersion: string | null;
  latestTag: string | null;
  releaseUrl: string | null;
}

export interface ActiveScanJob {
  id: string;
  scanner_agent_id: string;
  target_spec: string;
  port_spec: string;
  started_at: string;
  scanner_agent_name: string | null;
  // True once "running" has lasted longer than the server's
  // STALE_SCAN_THRESHOLD_MINUTES - usually means the scanner process died
  // mid-scan without ever reporting completed/failed.
  is_stale: boolean;
  // Excludes (global + scoped to this job's scanner) that narrow down
  // what's actually scanned within target_spec/port_spec - applied
  // scanner-side before masscan runs, so the requested range shown above
  // isn't necessarily what's really being probed. Admin-only (excludes
  // management itself is admin-only) - undefined for other roles.
  applicable_excludes?: Array<{ kind: "ip" | "port" | "ip_port"; value: string }>;
  // Host counts for an inline progress bar - see ScanJobProgress.counts.
  counts: ScanProgressCounts | null;
  // Set once the scanner has linked this job to its queued request
  // (scanner 0.28.0+): which share of a split scan it is, and the pattern
  // its target was expanded from.
  scan_group_id: string | null;
  group_part: number | null;
  group_parts: number | null;
  target_pattern: string | null;
  // True only for jobs from a long-running "serve" process - see
  // ScanJobsTable.cancellable (server/src/db/types.ts) for why only those
  // can actually be stopped.
  cancellable: boolean;
  // True once an operator has clicked "Stop" - the job stays "running"
  // (and this stays true) until the scanner itself reports back via its
  // own completion call, since cancellation is only a request the
  // scanner's watcher notices on its next check, not immediate.
  cancel_requested: boolean;
}

export interface ScanJobProgress {
  // null until the scanner's first push after the job starts - a normal,
  // common state, not an error (see server/src/scanJobs/routes.ts).
  currentStage: string | null;
  stageDetail: string | null;
  logs: Array<{ time: string; stage: string; message: string }>;
  // true once the scanner's one-time complete-log upload (at scan
  // completion) has landed, meaning `logs` is the full log rather than
  // just the last ~100 lines of the periodic live snapshot. Always false
  // for a still-running scan.
  logsComplete: boolean;
  updatedAt: string | null;
  // Host counts for the progress bar, or null when the scanner sent none
  // (a build older than the bar, or discovery not yet planned).
  counts: ScanProgressCounts | null;
}

export interface ScanProgressCounts {
  // Discovery passes: 1 normally, more when a large target is discovered
  // in blocks - hostsDiscovered then keeps growing until the last one.
  discoveryBlocks: number;
  discoveryBlocksDone: number;
  hostsDiscovered: number;
  // Completed, or given up on because nmap failed for them.
  hostsProcessed: number;
}

// Where a scan request lands in its scanner's claim order. See the
// server's src/scanPriority.ts - lower-priority work never starves,
// created_at still breaks ties within a level.
export type ScanPriority = "high" | "normal" | "low";

// Which ports a rescan covers - see server/src/rescan.ts.
export type RescanPorts = { mode: "known" } | { mode: "last_scan" } | { mode: "all" } | { mode: "custom"; spec: string };

export interface RescanOptions {
  profile?: NSEProfileSelection;
  nucleiProfile?: NucleiProfileSelection;
  priority?: ScanPriority;
  ports?: RescanPorts;
  masscanRate?: number;
  tags?: string[];
  // Omitted: each host's own scanner, the one that last scanned it.
  scannerAgentId?: string;
}

export interface RescanPreview {
  requested: number;
  planned: number;
  skipped: Array<{ hostId: string; ip: string | null; reason: string }>;
  scanners: Array<{
    scannerAgentId: string;
    name: string | null;
    hosts: number;
    probes: number;
    rate: number;
    rateSource: "override" | "scanner" | "default";
    seconds: number;
  }>;
  seconds: number;
  portSpec: string | null;
}

export interface QueuedScanRequest {
  id: string;
  scanner_agent_id: string | null;
  scanner_agent_name: string | null;
  target_spec: string;
  port_spec: string;
  requested_by: string | null;
  created_at: string;
  host_ip: string | null;
  host_hostname: string | null;
  priority: ScanPriority;
  // Set when this request is one scanner's share of a split scan.
  group_part: number | null;
  group_parts: number | null;
  target_pattern: string | null;
}

export interface ScannerAgentWithKey extends ScannerAgent {
  apiKey: string;
}

export interface ApiToken {
  id: string;
  name: string;
  last_used_at: string | null;
  created_at: string;
  revoked_at: string | null;
  expires_at: string | null;
  // "read" or "read_write" - a read token cannot trigger or cancel scans.
  scope: string;
  // Empty = every scanner's results.
  scanner_agent_ids: string[];
}

export interface ApiTokenWithSecret extends ApiToken {
  token: string;
}

// The webserver's own TLS listener certificate (Settings page) - not to
// be confused with TLSCertificate above, which is a *scanned host's*
// certificate captured during a scan.
export interface TlsCertificateInfo {
  subjectCN: string | null;
  issuerCN: string | null;
  validFrom: string;
  validTo: string;
  fingerprint256: string;
  selfSigned: boolean;
  expired: boolean;
}

// A scan-profile pick - which NSE scripts a scan actually runs. "default"
// is today's unchanged hardcoded list, "all_safe" is a broader,
// still-safe nmap category (both resolved entirely scanner-side, see
// CLAUDE.md's Scan Profiles section - the webserver never needs to know
// their contents), "custom" points at a named, admin-managed ScanProfile.
export type NSEProfileSelection = { kind: "default" } | { kind: "all_safe" } | { kind: "custom"; profileId: string };

export interface ScanProfile {
  id: string;
  name: string;
  nse_scripts: string[];
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

// A nuclei-profile pick - which web-vulnerability-scanning templates a
// scan actually runs against its discovered HTTP(S) ports. "off" (default)
// means nuclei never runs; "safe" excludes nuclei's own dos/fuzz/intrusive
// tag conventions rather than naming an allowlist (see CLAUDE.md's nuclei
// section for why); "custom" points at a named, admin-managed
// NucleiProfile. Independent of NSEProfileSelection above - a scan can mix
// any NSE profile with any nuclei profile.
export type NucleiProfileSelection = { kind: "off" } | { kind: "safe" } | { kind: "custom"; profileId: string };

export interface NucleiProfile {
  id: string;
  name: string;
  tags: string[];
  severities: string[];
  excluded_tags: string[];
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface NucleiFinding {
  id: string;
  port: number;
  template_id: string;
  name: string;
  severity: string;
  matched_at: string;
  description: string | null;
  reference: string[] | null;
  tags: string[] | null;
  curl_command: string | null;
  observed_at: string;
}

export interface FleetNucleiFinding extends NucleiFinding {
  host_id: string;
  host_ip: string;
  host_hostname: string | null;
  triage_state: TriageState | null;
  triage_note: string | null;
  triage_review_at: string | null;
  // Server-computed (the client's clock isn't authoritative): the
  // decision's review date has passed, so it no longer suppresses the
  // finding anywhere.
  triage_expired: boolean | null;
  // The state came from a fleet-wide rule rather than a decision about
  // this host.
  triage_from_rule: boolean | null;
}

export interface Schedule {
  id: string;
  scanner_agent_id: string;
  // Every scanner the schedule uses (one element unless it is split),
  // and their names in the same order.
  scanner_agent_ids: string[];
  scanner_agent_names: string[];
  masscan_rate_split: boolean;
  target_spec: string;
  port_spec: string;
  schedule_type: "interval" | "cron" | "once";
  interval_minutes: number | null;
  cron_expression: string | null;
  run_at: string | null;
  enabled: boolean;
  next_run_at: string;
  last_run_at: string | null;
  created_by: string | null;
  created_at: string;
  scanner_agent_name: string | null;
  nse_profile: "default" | "all_safe" | "custom";
  nse_scripts: string[] | null;
  nse_profile_label: string | null;
  nuclei_profile: "off" | "safe" | "custom";
  nuclei_tags: string[] | null;
  nuclei_profile_label: string | null;
  // null = the target scanner uses its own configured masscanRate.
  masscan_rate: number | null;
  priority: ScanPriority;
  // Allowed run window. All null = unrestricted, which is what every
  // schedule created before windows existed carries. Minutes since local
  // midnight in window_timezone (null = UTC); window_days uses
  // getDay() numbering, 0 = Sunday.
  window_start_minute: number | null;
  window_end_minute: number | null;
  window_days: number[] | null;
  window_timezone: string | null;
  // Server-computed, not stored: this schedule is due right now but its
  // window won't let it run yet. The server's answer, not the browser's -
  // the window lives in its own timezone.
  window_blocked: boolean;
  // How many due runs were skipped because the previous one was still
  // queued - almost always a scanner that stopped polling.
  skipped_runs: number;
  last_skipped_at: string | null;
  // Applied to every host this schedule's runs actually touch - see
  // lib/scanTags.ts. null = none requested.
  tags: string[] | null;
}

export interface AdhocScanResult {
  id: string;
  created_at: string;
  nse_profile_label: string | null;
  nuclei_profile_label: string | null;
  priority: ScanPriority;
  scannerAgentName: string;
  tags: string[] | null;
  // Set when the scan was split across several scanners.
  scanGroupId?: string | null;
  parts?: Array<{ id: string; scannerAgentId: string; scannerAgentName?: string; targetSpec: string; addresses: number | null; masscanRate: number | null; part: number | null }>;
}

export interface ScanHistoryEntry {
  id: string;
  target_spec: string;
  port_spec: string;
  status: "completed" | "failed" | "cancelled";
  started_at: string;
  finished_at: string | null;
  duration_ms: number | null;
  scanner_agent_id: string | null;
  scanner_agent_name: string | null;
  hosts_scanned: number;
  open_ports_found: number;
  screenshots: number;
  rdp_screenshots: number;
  tls_certificates: number;
  // The peak load this scan put on its scanner's host; null without
  // metrics (an older scanner, or a scan before metrics existed).
  host_peak: { cpuMax: number; memMaxPercent: number | null; txMax: number; rxMax: number; source: "minute" | "hourly" } | null;
  // What the scanner's discovery stage turned up before enrichment.
  // null for a scan run by a scanner too old to report it - deliberately
  // not 0, which would claim discovery found nothing.
  discovered_hosts: number | null;
  // Scan-quality findings, computed at completion. null means the scan
  // predates the check or never completed; [] means it was checked and
  // looked fine.
  anomalies: ScanAnomaly[] | null;
  // What a cancelled or failed scan never finished, as reported by the
  // scanner. null when there is nothing to resume - a finished scan, one
  // from a scanner too old to report it, or one that stopped before
  // covering anything.
  remaining_target_spec: string | null;
  resumed_at: string | null;
  // The pattern the target was expanded from ("10.46.*.125"), or null.
  target_pattern: string | null;
  // One scanner's share of a split scan: which part of how many, and
  // the target of the scan as a whole.
  // Set for a scheduled run, which can be compared with the run before.
  schedule_id: string | null;
  scan_group_id: string | null;
  group_part: number | null;
  group_parts: number | null;
  group_target_spec: string | null;
  group_scanner_agent_ids: string[] | null;
}

// One subnet that holds at least one known host - see the webserver's
// subnets/routes.ts. IPv4 at the requested prefix, IPv6 always per /64.
export interface SubnetEntry {
  subnet: string;
  family: number;
  hosts: number;
  openPorts: number;
  hostsWithCves: number;
  criticalHosts: number;
  kevHosts: number;
  maxCvss: number | null;
  lastSeenAt: string | null;
  // Hosts first seen within the result's newDays.
  newHosts: number;
}

export interface PortPolicy {
  id: string;
  name: string;
  network: string;
  scanner_agent_id: string | null;
  scanner_agent_name: string | null;
  // allow: only these ports may be open. deny: these may never be.
  mode: "allow" | "deny";
  ports: string;
  note: string | null;
  enabled: boolean;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface PortPolicySummary extends PortPolicy {
  violations: number;
  violatingHosts: number;
  truncated: boolean;
}

export interface PortPolicyViolation {
  hostId: string;
  ip: string;
  hostname: string | null;
  scannerAgentName: string | null;
  port: number;
  protocol: string;
  serviceName: string | null;
  serviceProduct: string | null;
  observedAt: string;
}

export interface PortPolicyInput {
  name: string;
  network: string;
  scannerAgentId: string | null;
  mode: "allow" | "deny";
  ports: string;
  note: string | null;
  enabled?: boolean;
}

export interface BackupSchedule {
  enabled: boolean;
  hourUtc: number;
  keep: number;
  target: "directory" | "s3";
  directory: string | null;
  s3: {
    endpoint: string | null;
    region: string;
    bucket: string | null;
    prefix: string;
    accessKey: string | null;
    secretKeySet: boolean;
    pathStyle: boolean;
  };
  last: {
    runAt: string | null;
    status: "succeeded" | "failed" | null;
    error: string | null;
    location: string | null;
    bytes: number | null;
    successAt: string | null;
  };
  missing: string[];
}

export type BackupScheduleInput = Omit<BackupSchedule, "last" | "missing" | "s3"> & {
  s3: Omit<BackupSchedule["s3"], "secretKeySet"> & { secretKey?: string | null };
};

export interface NetworkBaseline {
  id: string;
  network: string;
  scanner_agent_id: string | null;
  scanner_agent_name: string | null;
  note: string | null;
  approved_at: string;
  approved_by: string | null;
  created_at: string;
}

export interface NetworkBaselineSummary extends NetworkBaseline {
  deviations: {
    newHosts: number;
    openedPorts: number;
    closedPorts: number;
    unseenHosts: number;
    truncated: boolean;
    // The deviations that alert: new hosts and opened or closed ports.
    alerting: number;
  };
  scansSinceApproval: number;
}

export interface OidcSettings {
  enabled: boolean;
  issuerUrl: string | null;
  clientId: string | null;
  clientSecretSet: boolean;
  redirectUri: string | null;
  scopes: string;
  usernameClaim: string;
  groupsClaim: string;
  adminGroups: string[];
  operatorGroups: string[];
  userGroups: string[];
  defaultRole: "user" | "operator" | null;
  buttonLabel: string;
  scannerGroups: { group: string; scannerAgentIds: string[] }[];
  scannerUnmatched: "all" | "deny";
  // What still has to be filled in before it can be turned on.
  missing: string[];
}

export type OidcSettingsInput = Omit<OidcSettings, "clientSecretSet" | "missing"> & { clientSecret?: string | null };

export interface ScannerMetricsPoint {
  t: string;
  cpu: number;
  cpuMax: number;
  memUsed: number;
  memMax: number;
  memTotal: number;
  rx: number;
  rxMax: number;
  tx: number;
  txMax: number;
  load1: number;
  scans: number;
  // Null where the scanner did not report disk space (before 0.31.0).
  diskFree: number | null;
  diskTotal: number | null;
}

export type ScannerMetricsRange = "24h" | "7d" | "14d" | "30d" | "90d" | "365d";

export interface ScannerMetrics {
  agent: { id: string; name: string; version: string | null };
  range: ScannerMetricsRange;
  from: string;
  to: string;
  bucketSeconds: number;
  // Minute samples for short ranges, the hourly roll-up for long ones.
  source: "minute" | "hourly";
  points: ScannerMetricsPoint[];
  scans: Array<{ id: string; targetSpec: string; portSpec: string; status: string; startedAt: string; finishedAt: string | null }>;
  latest: {
    at: string;
    cpuPercent: number;
    memUsedBytes: number;
    memTotalBytes: number;
    netRxBytesPerSec: number;
    netTxBytesPerSec: number;
    load1: number;
    scansRunning: number;
    diskFreeBytes: number | null;
    diskTotalBytes: number | null;
  } | null;
}

// Per scanner id: the latest sample when recent, a 24-hour sparkline, and
// whether the webserver currently has a load or disk alert open for it.
export interface ScannerMetricsSummary {
  latest: { at: string; cpuPercent: number; memPercent: number | null; netBytesPerSec: number; diskFreePercent: number | null } | null;
  spark: Array<{ t: string; cpu: number; net: number }>;
  pressure: boolean;
  diskLow: boolean;
}

export interface AutoUpdateStatus {
  fleetDefault: boolean;
  latestVersion: string | null;
  // none: no canary marked, everyone updates at once. open: a canary
  // completed a scan on the latest release. waiting: canaries exist and
  // none has proven it yet, so only they are auto-updated.
  gate: "none" | "open" | "waiting";
  canaries: { id: string; name: string; version: string | null; onLatest: boolean; provenOnLatest: boolean }[];
}

export interface SubnetsResult {
  prefix: number;
  newDays: number;
  subnets: SubnetEntry[];
}

export interface SubnetChangeHost {
  hostId: string;
  ip: string;
  hostname: string | null;
  scannerAgentName: string | null;
  firstSeenAt: string;
  lastSeenAt: string | null;
  openPorts: string[];
}

export interface SubnetChangePort {
  hostId: string;
  ip: string;
  hostname: string | null;
  port: number;
  protocol: string;
  serviceName: string | null;
  observedAt: string;
}

export interface SubnetChangeList<T> {
  items: T[];
  truncated: boolean;
}

export interface SubnetChangesResult {
  network: string;
  from: string;
  to: string;
  hostsBefore: number;
  hostsAfter: number;
  scansInPeriod: number;
  limit: number;
  newHosts: SubnetChangeList<SubnetChangeHost>;
  unseenHosts: SubnetChangeList<SubnetChangeHost>;
  openedPorts: SubnetChangeList<SubnetChangePort>;
  closedPorts: SubnetChangeList<SubnetChangePort>;
}

export type ScanAnomaly =
  | {
      kind: "dominant_service";
      port: number;
      protocol: string;
      product: string | null;
      serviceName: string | null;
      hosts: number;
      totalHosts: number;
    }
  | { kind: "unconfirmed_discovery"; discovered: number; confirmed: number }
  | { kind: "host_saturated"; share: number; samples: number; peakCpu: number; peakMemPercent: number | null };

export interface DuplicateHolder {
  scanner: string;
  lastSeen: string;
  // True when this holder is at least two weeks behind the freshest one
  // for the same address - the difference between "both scanners still
  // scan this" and "one scanner's rows are simply old".
  stale: boolean;
}

export interface ScannerOverlap {
  hostRows: number;
  distinctAddresses: number;
  duplicatedAddresses: number;
  staleDuplicates: number;
  duplicates: Array<{ ip: string; holders: DuplicateHolder[] }>;
  truncated: boolean;
  acknowledgement: {
    until: string;
    by: string | null;
    acceptedCount: number | null;
    // Whether it currently suppresses the warning - false once expired,
    // or once more addresses are duplicated than were accepted.
    active: boolean;
  } | null;
}

export interface ScanHistoryResult {
  items: ScanHistoryEntry[];
  total: number;
  page: number;
  pageSize: number;
}

function hostsQueryString(filters: HostFilters, page?: number, pageSize?: number): string {
  const params = new URLSearchParams();
  if (filters.q) params.set("q", filters.q);
  // Included and excluded values share one parameter, minus-prefixed.
  const withNegated = (include: (string | number)[] = [], exclude: (string | number)[] = []) =>
    joinFilterList([...include.map(String), ...exclude.map((v) => `-${v}`)]);
  const portParam = withNegated(filters.ports, filters.excludePorts);
  const serviceParam = withNegated(filters.services, filters.excludeServices);
  const tagParam = withNegated(filters.tags, filters.excludeTags);
  const productParam = withNegated(filters.products, filters.excludeProducts);
  const macVendorParam = withNegated(filters.macVendors, filters.excludeMacVendors);
  if (portParam) params.set("port", portParam);
  if (serviceParam) params.set("service", serviceParam);
  if (tagParam) params.set("tag", tagParam);
  if (productParam) params.set("product", productParam);
  if (macVendorParam) params.set("macVendor", macVendorParam);
  if (filters.osFamily) params.set("osFamily", filters.osFamily);
  if (filters.deviceType) params.set("deviceType", filters.deviceType);
  if (filters.hideEmpty) params.set("hideEmpty", "true");
  if (filters.hideRetired) params.set("hideRetired", "true");
  if (filters.hasScreenshot) params.set("hasScreenshot", "true");
  if (filters.hasStalePorts) params.set("hasStalePorts", "true");
  if (filters.minUptimeDays) params.set("minUptimeDays", String(filters.minUptimeDays));
  if (filters.lastSeenAfter) params.set("lastSeenAfter", filters.lastSeenAfter);
  if (filters.lastSeenBefore) params.set("lastSeenBefore", filters.lastSeenBefore);
  if (filters.scannerAgentIds?.length) params.set("scannerAgentId", filters.scannerAgentIds.join(","));
  if (page && page > 1) params.set("page", String(page));
  if (pageSize) params.set("pageSize", String(pageSize));
  const qs = params.toString();
  return qs ? `?${qs}` : "";
}

export type HostsExportDetail = "host" | "port";

// selectedIds, when non-empty, scopes the export to exactly those hosts
// (still AND'd with allowedScannerAgentIds server-side, see
// search/routes.ts's HostFilterParams.ids) rather than every host the
// current filters match - the Dashboard's "export selected" option.
// Same "plain <a href download>" export pattern as hostsExportUrl below -
// exports every entry matching the current q/from/until filters, not
// just the current page (no page/pageSize passed).
export function auditExportUrl(
  q: string,
  from: string,
  until: string,
  events: string[] = [],
  actors: string[] = []
): string {
  const params = new URLSearchParams();
  if (q) params.set("q", q);
  if (from) params.set("from", from);
  if (until) params.set("until", until);
  if (events.length) params.set("events", events.join(","));
  if (actors.length) params.set("actors", actors.join(","));
  const qs = params.toString();
  return `/api/audit/export.csv${qs ? `?${qs}` : ""}`;
}

export function hostsExportUrl(filters: HostFilters, detail: HostsExportDetail = "host", selectedIds?: string[]): string {
  const qs = hostsQueryString(filters);
  let url = `/api/hosts/export.csv${qs}${qs ? "&" : "?"}detail=${detail}`;
  if (selectedIds?.length) url += `&ids=${selectedIds.join(",")}`;
  return url;
}

export function hostsExportJsonUrl(filters: HostFilters, selectedIds?: string[]): string {
  const qs = hostsQueryString(filters);
  let url = `/api/hosts/export.json${qs}`;
  if (selectedIds?.length) url += `${qs ? "&" : "?"}ids=${selectedIds.join(",")}`;
  return url;
}

export const api = {
  login: (username: string, password: string) =>
    request<LoginResult>("/auth/login", { method: "POST", body: JSON.stringify({ username, password }) }),
  verifyTotp: (code: string) =>
    request<Me>("/auth/login/verify-totp", { method: "POST", body: JSON.stringify({ code }) }),
  logout: () => request<void>("/auth/logout", { method: "POST" }),
  me: () => request<Me>("/auth/me"),
  updatePreferences: (patch: Partial<UserPreferences>) =>
    request<UserPreferences>("/auth/preferences", { method: "PATCH", body: JSON.stringify(patch) }),
  twoFactorStatus: () => request<{ enabled: boolean }>("/auth/2fa/status"),
  revokeOtherSessions: () => request<{ revoked: number }>("/auth/sessions/revoke-others", { method: "POST" }),
  changePassword: (currentPassword: string, newPassword: string) =>
    request<void>("/auth/password", { method: "POST", body: JSON.stringify({ currentPassword, newPassword }) }),
  twoFactorSetup: () => request<TwoFactorSetup>("/auth/2fa/setup", { method: "POST" }),
  twoFactorConfirm: (code: string) =>
    request<{ recoveryCodes: string[] }>("/auth/2fa/confirm", { method: "POST", body: JSON.stringify({ code }) }),
  twoFactorDisable: (password: string) =>
    request<void>("/auth/2fa/disable", { method: "POST", body: JSON.stringify({ password }) }),
  regenerateRecoveryCodes: (code: string) =>
    request<{ recoveryCodes: string[] }>("/auth/2fa/recovery-codes/regenerate", {
      method: "POST",
      body: JSON.stringify({ code }),
    }),
  resetUserTwoFactor: (id: number) => request<void>(`/api/users/${id}/reset-2fa`, { method: "POST" }),
  hosts: (filters: HostFilters, page?: number, pageSize?: number) =>
    request<HostListResult>(`/api/hosts${hostsQueryString(filters, page, pageSize)}`),
  // Scoped to the current filters server-side (e.g. a keyword search
  // narrows the Ports/Services/... counts down to matching hosts) - same
  // query-string builder as the host list itself, so the two can't drift.
  facets: (filters: HostFilters = {}) => request<Facets>(`/api/hosts/facets${hostsQueryString(filters)}`),
  allPortFacets: (filters: HostFilters = {}) => request<Facets["ports"]>(`/api/hosts/facets/ports${hostsQueryString(filters)}`),
  host: (id: string) => request<HostDetail>(`/api/hosts/${id}`),
  rescan: (id: string, options: RescanOptions = {}) =>
    request<ScanRequest>(`/api/hosts/${id}/rescan`, { method: "POST", body: JSON.stringify(options) }),
  rescanPreview: (body: { hostIds: string[]; ports?: RescanPorts; masscanRate?: number; scannerAgentId?: string }) =>
    request<RescanPreview>("/api/hosts/rescan-preview", { method: "POST", body: JSON.stringify(body) }),
  dismissRescan: (id: string) => request<void>(`/api/hosts/${id}/rescan/dismiss`, { method: "POST" }),
  addHostTag: (id: string, tag: string) =>
    request<{ tag: string }>(`/api/hosts/${id}/tags`, { method: "POST", body: JSON.stringify({ tag }) }),
  removeHostTag: (id: string, tag: string) =>
    request<void>(`/api/hosts/${id}/tags/${encodeURIComponent(tag)}`, { method: "DELETE" }),
  setHostRetired: (id: string, retired: boolean) =>
    request<{ retired_at: string | null }>(`/api/hosts/${id}/retired`, {
      method: "PATCH",
      body: JSON.stringify({ retired }),
    }),
  setHostProbeHostname: (id: string, hostname: string | null) =>
    request<{ probe_hostname: string | null }>(`/api/hosts/${id}/probe-hostname`, {
      method: "PATCH",
      body: JSON.stringify({ hostname }),
    }),
  addHostComment: (id: string, body: string) =>
    request<HostComment>(`/api/hosts/${id}/comments`, { method: "POST", body: JSON.stringify({ body }) }),
  deleteHostComment: (id: string, commentId: string) =>
    request<void>(`/api/hosts/${id}/comments/${commentId}`, { method: "DELETE" }),
  deleteHost: (id: string) => request<void>(`/api/hosts/${id}`, { method: "DELETE" }),

  expiringCertificates: () => request<LimitedResult<ExpiringCertificate>>("/api/certificates"),
  sshHostKeys: () => request<LimitedResult<FleetSshHostKey>>("/api/ssh-keys"),
  software: () => request<LimitedResult<SoftwareRow>>("/api/software"),
  compareWithPreviousRun: (jobId: string) => request<RunComparison>(`/api/scan-jobs/${jobId}/compare-previous`),
  weeklyReport: () => request<{ report: unknown; text: string }>("/api/digest/weekly-report"),
  patchPriority: () => request<{ items: PatchPriorityHost[] }>("/api/patch-priority"),
  screenshots: (query: ScreenshotQuery) => {
    const params = new URLSearchParams({ page: String(query.page), pageSize: String(query.pageSize) });
    if (query.q) params.set("q", query.q);
    if (query.kind !== "all") params.set("kind", query.kind);
    if (query.exclude.length) params.set("exclude", query.exclude.join(","));
    if (query.tags.length) params.set("tags", query.tags.join(","));
    if (query.excludeTags.length) params.set("excludeTags", query.excludeTags.join(","));
    return request<ScreenshotPage>(`/api/screenshots?${params.toString()}`);
  },
  networkCoverage: () => request<NetworkCoverageResult>("/api/networks"),
  createNetwork: (label: string, cidr: string, scannerAgentId: string | null) =>
    request<MonitoredNetwork>("/api/networks", {
      method: "POST",
      body: JSON.stringify({ label, cidr, scannerAgentId }),
    }),
  deleteNetwork: (id: string) => request<void>(`/api/networks/${id}`, { method: "DELETE" }),
  vulnerabilities: () => request<LimitedResult<FleetVulnerability>>("/api/vulnerabilities"),
  digest: (from: string, to: string) =>
    request<DigestResult>(`/api/digest?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`),
  subnets: (prefix: number, scannerAgentIds: string[] = [], hideRetired = false, newDays = 7) =>
    request<SubnetsResult>(
      `/api/subnets?${new URLSearchParams({
        prefix: String(prefix),
        newDays: String(newDays),
        ...(scannerAgentIds.length ? { scannerAgentId: scannerAgentIds.join(",") } : {}),
        ...(hideRetired ? { hideRetired: "1" } : {}),
      }).toString()}`
    ),
  subnetChanges: (network: string, from: string, to: string, scannerAgentIds: string[] = [], hideRetired = false) =>
    request<SubnetChangesResult>(
      `/api/subnets/changes?${new URLSearchParams({
        network,
        from,
        to,
        ...(scannerAgentIds.length ? { scannerAgentId: scannerAgentIds.join(",") } : {}),
        ...(hideRetired ? { hideRetired: "1" } : {}),
      }).toString()}`
    ),
  scanStats: (scannerAgentIds: string[] = [], hideRetired = false, compareDays: number | null = null) =>
    request<ScanStatsResult>(
      `/api/scan-stats?${new URLSearchParams({
        ...(scannerAgentIds.length ? { scannerAgentId: scannerAgentIds.join(",") } : {}),
        ...(hideRetired ? { hideRetired: "1" } : {}),
        ...(compareDays ? { compareDays: String(compareDays) } : {}),
      }).toString()}`
    ),

  scanStatsSecurity: (scannerAgentIds: string[] = [], hideRetired = false) =>
    request<SecurityStatsResult>(
      `/api/scan-stats/security?${new URLSearchParams({
        ...(scannerAgentIds.length ? { scannerAgentId: scannerAgentIds.join(",") } : {}),
        ...(hideRetired ? { hideRetired: "1" } : {}),
      }).toString()}`
    ),

  trends: (days: number, scannerAgentIds: string[] = []) =>
    request<TrendsResult>(
      `/api/trends?days=${days}${scannerAgentIds.length ? `&scannerAgentId=${scannerAgentIds.join(",")}` : ""}`
    ),
  audit: (
    page = 1,
    pageSize = 50,
    q = "",
    from = "",
    until = "",
    events: string[] = [],
    actors: string[] = []
  ) =>
    request<AuditListResult>(
      `/api/audit?page=${page}&pageSize=${pageSize}${q ? `&q=${encodeURIComponent(q)}` : ""}${
        from ? `&from=${from}` : ""
      }${until ? `&until=${until}` : ""}${events.length ? `&events=${events.join(",")}` : ""}${
        actors.length ? `&actors=${actors.join(",")}` : ""
      }`
    ),
  auditEvents: () => request<string[]>("/api/audit/events"),
  auditActors: () => request<string[]>("/api/audit/actors"),

  agents: () => request<ScannerAgent[]>("/api/agents"),
  latestScannerRelease: () => request<ScannerReleaseInfo>("/api/agents/latest-release"),
  refreshScannerRelease: () => request<ScannerReleaseInfo>("/api/agents/latest-release/refresh", { method: "POST" }),
  requestScannerUpdate: (id: string) => request<void>(`/api/agents/${id}/request-update`, { method: "POST" }),
  setScannerAutoUpdate: (id: string, change: { autoUpdate?: boolean | null; canary?: boolean }) =>
    request<void>(`/api/agents/${id}/auto-update`, { method: "PUT", body: JSON.stringify(change) }),
  autoUpdateStatus: () => request<AutoUpdateStatus>("/api/agents/auto-update-status"),
  scannerMetricsSummary: () => request<Record<string, ScannerMetricsSummary>>("/api/agents/metrics-summary"),
  scannerMetrics: (id: string, range: ScannerMetricsRange) =>
    request<ScannerMetrics>(`/api/agents/${id}/metrics?range=${range}`),
  baselines: () => request<NetworkBaselineSummary[]>("/api/baselines"),
  portPolicies: () => request<PortPolicySummary[]>("/api/port-policies"),
  portPolicy: (id: string) =>
    request<{ policy: PortPolicy; violations: { items: PortPolicyViolation[]; truncated: boolean } }>(`/api/port-policies/${id}`),
  createPortPolicy: (input: PortPolicyInput) =>
    request<{ id: string; network: string }>("/api/port-policies", { method: "POST", body: JSON.stringify(input) }),
  updatePortPolicy: (id: string, change: Partial<PortPolicyInput>) =>
    request<void>(`/api/port-policies/${id}`, { method: "PATCH", body: JSON.stringify(change) }),
  deletePortPolicy: (id: string) => request<void>(`/api/port-policies/${id}`, { method: "DELETE" }),
  oidcLoginInfo: () => request<{ enabled: boolean; label: string }>("/auth/oidc"),
  oidcSettings: () => request<OidcSettings>("/api/settings/oidc"),
  updateOidcSettings: (input: OidcSettingsInput) =>
    request<OidcSettings>("/api/settings/oidc", { method: "PUT", body: JSON.stringify(input) }),
  testOidc: () =>
    request<{ ok: boolean; error?: string; issuer?: string; authorizationEndpoint?: string | null; tokenEndpoint?: string | null }>(
      "/api/settings/oidc/test",
      { method: "POST" }
    ),
  baseline: (id: string) =>
    request<{ baseline: NetworkBaseline; changes: SubnetChangesResult }>(`/api/baselines/${id}`),
  createBaseline: (network: string, scannerAgentId: string | null, note: string | null) =>
    request<{ id: string; network: string }>("/api/baselines", {
      method: "POST",
      body: JSON.stringify({ network, scannerAgentId, note }),
    }),
  approveBaseline: (id: string) =>
    request<void>(`/api/baselines/${id}/approve`, { method: "POST", body: JSON.stringify({}) }),
  deleteBaseline: (id: string) => request<void>(`/api/baselines/${id}`, { method: "DELETE" }),
  requestTemplateUpdate: (id: string) =>
    request<void>(`/api/agents/${id}/request-template-update`, { method: "POST" }),
  scannerTunables: () => request<ScannerTunable[]>("/api/agents/config/tunables"),
  // An empty object clears every override, restoring config.yaml.
  setScannerConfig: (id: string, settings: Record<string, number>) =>
    request<{ config_overrides: Record<string, number> | null }>(`/api/agents/${id}/config`, {
      method: "PUT",
      body: JSON.stringify(settings),
    }),
  activeScanJobs: () => request<ActiveScanJob[]>("/api/scan-jobs/active"),
  scanJobProgress: (id: string) => request<ScanJobProgress>(`/api/scan-jobs/${id}/progress`),
  scanQueue: () => request<QueuedScanRequest[]>("/api/scan-jobs/queue"),
  // Not admin-gated, unlike appSettings()/updateAppSettings() below - see
  // GET /api/scan-jobs/queue-threshold's own comment.
  scanQueueThreshold: () => request<{ warningThreshold: number }>("/api/scan-jobs/queue-threshold"),
  dismissScanJob: (id: string) => request<void>(`/api/scan-jobs/${id}/dismiss`, { method: "POST" }),
  cancelScanJob: (id: string) => request<void>(`/api/scan-jobs/${id}/cancel`, { method: "POST" }),
  scanGroup: (id: string) => request<ScanGroupView>(`/api/scan-groups/${id}`),
  resumeScanGroup: (id: string) =>
    request<{ results: Array<{ part: number; ok: boolean; scanRequestId?: string; error?: string }> }>(`/api/scan-groups/${id}/resume`, { method: "POST" }),
  resumeScanJob: (id: string) =>
    request<{ scanRequestId: string; targetSpec: string; portSpec: string }>(`/api/scan-jobs/${id}/resume`, { method: "POST" }),
  cancelQueuedScanRequest: (id: string) => request<void>(`/api/scan-jobs/queue/${id}/cancel`, { method: "POST" }),
  scanHistory: (
    q: string,
    statuses: string[],
    page: number,
    pageSize: number,
    sortKey: string,
    sortDir: "asc" | "desc"
  ) => {
    const params = new URLSearchParams();
    if (q) params.set("q", q);
    if (statuses.length) params.set("status", statuses.join(","));
    if (page > 1) params.set("page", String(page));
    params.set("pageSize", String(pageSize));
    params.set("sortKey", sortKey);
    params.set("sortDir", sortDir);
    return request<ScanHistoryResult>(`/api/scan-jobs/history?${params.toString()}`);
  },
  createAgent: (name: string) =>
    request<ScannerAgentWithKey>("/api/agents", { method: "POST", body: JSON.stringify({ name }) }),
  revokeAgent: (id: string) => request<void>(`/api/agents/${id}/revoke`, { method: "POST" }),
  deleteAgent: (id: string) => request<void>(`/api/agents/${id}`, { method: "DELETE" }),

  apiTokens: () => request<ApiToken[]>("/api/api-tokens"),
  createApiToken: (
    name: string,
    expiresAt: string | null = null,
    scope: "read" | "read_write" = "read",
    scannerAgentIds: string[] = []
  ) =>
    request<ApiTokenWithSecret>("/api/api-tokens", {
      method: "POST",
      body: JSON.stringify({ name, expiresAt, scope, scannerAgentIds }),
    }),
  updateApiToken: (id: string, scope: "read" | "read_write", scannerAgentIds: string[]) =>
    request<{ id: string; scope: string; scanner_agent_ids: string[] }>(`/api/api-tokens/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ scope, scannerAgentIds }),
    }),

  revokeApiToken: (id: string) => request<void>(`/api/api-tokens/${id}/revoke`, { method: "POST" }),

  schedules: () => request<Schedule[]>("/api/schedules"),
  createSchedule: (
    input: (
      | { scheduleType: "interval"; scannerAgentId?: string; targetSpec: string; portSpec: string; intervalMinutes: number }
      | { scheduleType: "cron"; scannerAgentId?: string; targetSpec: string; portSpec: string; cronExpression: string }
      | { scheduleType: "once"; scannerAgentId?: string; targetSpec: string; portSpec: string; runAt: string }
    ) & {
      profile?: NSEProfileSelection;
      nucleiProfile?: NucleiProfileSelection;
      masscanRate?: number;
      priority?: ScanPriority;
      windowStartMinute?: number | null;
      windowEndMinute?: number | null;
      windowDays?: number[] | null;
      windowTimezone?: string | null;
      tags?: string[];
      // Several scanners split each run's target between them; the
      // scanner set may be given here instead of scannerAgentId.
      scannerAgentIds?: string[];
      masscanRateSplit?: boolean;
    }
  ) => request<{ id: string }>("/api/schedules", { method: "POST", body: JSON.stringify(input) }),
  setScheduleEnabled: (id: string, enabled: boolean) =>
    request<void>(`/api/schedules/${id}`, { method: "PATCH", body: JSON.stringify({ enabled }) }),
  updateSchedule: (
    id: string,
    patch: {
      targetSpec?: string;
      portSpec?: string;
      scannerAgentId?: string;
      scannerAgentIds?: string[];
      masscanRateSplit?: boolean;
      intervalMinutes?: number;
      cronExpression?: string;
      runAt?: string;
      profile?: NSEProfileSelection;
      nucleiProfile?: NucleiProfileSelection;
      masscanRate?: number;
      priority?: ScanPriority;
      windowStartMinute?: number | null;
      windowEndMinute?: number | null;
      windowDays?: number[] | null;
      windowTimezone?: string | null;
      // Nullable here (unlike creation) so it can be explicitly cleared.
      tags?: string[] | null;
    }
  ) => request<void>(`/api/schedules/${id}`, { method: "PATCH", body: JSON.stringify(patch) }),
  deleteSchedule: (id: string) => request<void>(`/api/schedules/${id}`, { method: "DELETE" }),

  createAdhocScan: (input: {
    // One scanner, or several to split the target between them.
    scannerAgentId?: string;
    scannerAgentIds?: string[];
    // With several scanners: masscanRate is the total, divided between them.
    masscanRateSplit?: boolean;
    targetSpec: string;
    portSpec: string;
    profile?: NSEProfileSelection;
    nucleiProfile?: NucleiProfileSelection;
    // Omitted = the target scanner keeps using its own configured rate.
    masscanRate?: number;
    priority?: ScanPriority;
    tags?: string[];
  }) => request<AdhocScanResult>("/api/adhoc-scans", { method: "POST", body: JSON.stringify(input) }),

  scanProfiles: () => request<ScanProfile[]>("/api/scan-profiles"),
  createScanProfile: (name: string, nseScripts: string[]) =>
    request<ScanProfile>("/api/scan-profiles", { method: "POST", body: JSON.stringify({ name, nseScripts }) }),
  updateScanProfile: (id: string, patch: { name?: string; nseScripts?: string[] }) =>
    request<ScanProfile>(`/api/scan-profiles/${id}`, { method: "PATCH", body: JSON.stringify(patch) }),
  deleteScanProfile: (id: string) => request<void>(`/api/scan-profiles/${id}`, { method: "DELETE" }),

  nucleiProfiles: () => request<NucleiProfile[]>("/api/nuclei-profiles"),
  createNucleiProfile: (name: string, tags: string[], severities: string[], excludedTags: string[]) =>
    request<NucleiProfile>("/api/nuclei-profiles", {
      method: "POST",
      body: JSON.stringify({ name, tags, severities, excludedTags }),
    }),
  updateNucleiProfile: (
    id: string,
    patch: { name?: string; tags?: string[]; severities?: string[]; excludedTags?: string[] }
  ) => request<NucleiProfile>(`/api/nuclei-profiles/${id}`, { method: "PATCH", body: JSON.stringify(patch) }),
  deleteNucleiProfile: (id: string) => request<void>(`/api/nuclei-profiles/${id}`, { method: "DELETE" }),
  nucleiFindings: () => request<LimitedResult<FleetNucleiFinding>>("/api/nuclei-findings"),
  setFindingTriage: (target: TriageTarget, state: TriageState, note?: string, reviewAt?: string | null) =>
    request<{ id: string; state: TriageState; note: string | null; review_at: string | null }>("/api/finding-triage", {
      method: "PUT",
      body: JSON.stringify({ ...target, state, note, reviewAt }),
    }),
  findingTriageRules: () => request<FindingTriageRule[]>("/api/finding-triage/rules"),
  // Creating a rule directly, without triaging a host first. The
  // TriageControl's own "apply fleet-wide" button goes through
  // setFindingTriageRule below, which needs an existing finding to point
  // at; this one only needs the identifier, which is what makes
  // suppressing a noisy template a single step.
  createFindingTriageRule: (
    identity: { kind: "cve"; cveId: string } | { kind: "nuclei"; templateId: string },
    state: TriageState,
    note?: string
  ) =>
    request<FindingTriageRule>("/api/finding-triage/rules", {
      method: "PUT",
      body: JSON.stringify({ ...identity, state, note }),
    }),
  deleteFindingTriageRule: (id: string) =>
    request<void>(`/api/finding-triage/rules/${id}`, { method: "DELETE" }),
  setFindingTriageRule: (target: TriageTarget, state: TriageState, note?: string) =>
    request<unknown>("/api/finding-triage/rules", {
      method: "PUT",
      // The rule is keyed on the finding itself, never on a host - the
      // host id in the target is deliberately dropped here.
      body: JSON.stringify(
        target.kind === "cve"
          ? { kind: "cve", cveId: target.cveId, state, note }
          : { kind: "nuclei", templateId: target.templateId, state, note }
      ),
    }),
  clearFindingTriage: (target: TriageTarget) =>
    request<void>("/api/finding-triage", { method: "DELETE", body: JSON.stringify(target) }),

  // Same multipart caveat as uploadTlsCertificate below: the browser has
  // to set its own Content-Type boundary, so this bypasses request().
  importNmapXml: async (file: File, scannerAgentId: string, targetSpec: string) => {
    const formData = new FormData();
    formData.append("file", file);
    formData.append("scannerAgentId", scannerAgentId);
    if (targetSpec) formData.append("targetSpec", targetSpec);
    const res = await fetch("/api/imports/nmap", { method: "POST", credentials: "include", body: formData });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      const message =
        typeof body.error === "string" ? body.error : body.error ? JSON.stringify(body.error) : `Request failed: ${res.status}`;
      throw new Error(message);
    }
    return res.json() as Promise<NmapImportResult>;
  },

  caCertificates: () => request<TrustedCaCertificate[]>("/api/settings/ca-certificates"),
  uploadCaCertificate: (name: string, pem: string) =>
    request<TrustedCaCertificate>("/api/settings/ca-certificates", {
      method: "POST",
      body: JSON.stringify({ name, pem }),
    }),
  deleteCaCertificate: (id: string) =>
    request<void>(`/api/settings/ca-certificates/${id}`, { method: "DELETE" }),

  tlsCertificate: () => request<TlsCertificateInfo>("/api/settings/tls-certificate"),

  estimateScan: (body: {
    targetSpec: string;
    portSpec: string;
    scannerAgentId?: string;
    scannerAgentIds?: string[];
    masscanRate?: number;
    masscanRateSplit?: boolean;
  }) =>
    request<ScanEstimate>("/api/scan-estimate", { method: "POST", body: JSON.stringify(body) }),

  webserverRelease: () => request<WebserverReleaseStatus>("/api/settings/webserver-release"),
  webserverStorage: () => request<WebserverStorage>("/api/settings/webserver-storage"),

  refreshWebserverRelease: () =>
    request<WebserverReleaseStatus>("/api/settings/webserver-release/refresh", { method: "POST" }),
  // Bypasses request()'s JSON-only helper - a multipart body needs the
  // browser to set its own Content-Type with a boundary, which it only
  // does when Content-Type is left unset entirely.
  uploadTlsCertificate: async (certificateFile: File, privateKeyFile: File) => {
    const formData = new FormData();
    formData.append("certificate", certificateFile);
    formData.append("privateKey", privateKeyFile);
    const res = await fetch("/api/settings/tls-certificate", {
      method: "POST",
      credentials: "include",
      body: formData,
    });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      const message =
        typeof body.error === "string" ? body.error : body.error ? JSON.stringify(body.error) : `Request failed: ${res.status}`;
      throw new Error(message);
    }
    return res.json() as Promise<TlsCertificateInfo>;
  },
  appSettings: () => request<AppSettings>("/api/settings/app"),
  // Two scanners covering one range record the same machine twice - see
  // the endpoint's own comment. Its own call rather than a field on the
  // host list, because it is a fleet-wide fact, not a property of a page.
  hostsOverlap: () => request<ScannerOverlap>("/api/hosts/overlap"),
  acknowledgeOverlap: (until: string) =>
    request<ScannerOverlap>("/api/hosts/overlap/acknowledge", {
      method: "POST",
      body: JSON.stringify({ until }),
    }),
  clearOverlapAcknowledgement: () =>
    request<ScannerOverlap>("/api/hosts/overlap/acknowledge", { method: "DELETE" }),
  hecStatus: () => request<HecStatus>("/api/settings/hec/status"),
  testHec: () => request<{ ok: boolean; error?: string }>("/api/settings/hec/test", { method: "POST" }),
  forwardHecNow: () =>
    request<{
      audit: number;
      scanLog: number;
      observations: number;
      findings: number;
      hosts: number;
      certificates: number;
    }>("/api/settings/hec/forward-now", { method: "POST" }),
  updateAppSettings: (
    patch: Partial<Omit<AppSettings, "smtp" | "hec">> & { smtp?: SmtpSettingsInput; hec?: HecSettingsInput }
  ) =>
    request<AppSettings>("/api/settings/app", { method: "PATCH", body: JSON.stringify(patch) }),
  testProxy: () =>
    request<{ ok: boolean; status?: number; error?: string; viaProxy: string | null; durationMs: number }>(
      "/api/settings/proxy/test",
      { method: "POST" }
    ),
  testSmtp: (to: string) =>
    request<{ ok: boolean; error?: string }>("/api/settings/smtp/test", {
      method: "POST",
      body: JSON.stringify({ to }),
    }),
  storageUsage: () => request<StorageUsage>("/api/settings/storage"),
  backupEstimate: () => request<BackupEstimate>("/api/settings/backup/estimate"),
  backupSchedule: () => request<BackupSchedule>("/api/settings/backup/schedule"),
  updateBackupSchedule: (input: BackupScheduleInput) =>
    request<BackupSchedule>("/api/settings/backup/schedule", { method: "PUT", body: JSON.stringify(input) }),
  runBackupNow: () =>
    request<{ ok: boolean; location?: string; bytes?: number; pruned?: number; error?: string; schedule: BackupSchedule }>(
      "/api/settings/backup/schedule/run-now",
      { method: "POST" }
    ),
  // Deliberately not a fetch() returning a Blob: the browser streams a
  // plain navigation straight to disk, while a Blob would hold the whole
  // archive in memory first - fine for a small fleet, not for one with
  // gigabytes of screenshots.
  backupDownloadUrl: "/api/settings/backup/download",
  restoreBackup: async (archive: File) => {
    const formData = new FormData();
    formData.append("archive", archive);
    const res = await fetch("/api/settings/backup/restore", {
      method: "POST",
      credentials: "include",
      body: formData,
    });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      const message =
        typeof body.error === "string" ? body.error : body.error ? JSON.stringify(body.error) : `Request failed: ${res.status}`;
      throw new Error(message);
    }
    return res.json() as Promise<RestoreResult>;
  },
  runRetentionSweepNow: () =>
    request<{
      purgedHosts: number;
      purgedAuditLogEntries: number;
      purgedScanLogs: number;
      purgedScreenshots: number;
    }>("/api/settings/retention/run-now", {
      method: "POST",
    }),

  users: () => request<DashboardUser[]>("/api/users"),
  createUser: (input: { username: string; password: string; role: string; scannerAgentIds?: string[] }) =>
    request<DashboardUser>("/api/users", { method: "POST", body: JSON.stringify(input) }),
  deleteUser: (id: number) => request<void>(`/api/users/${id}`, { method: "DELETE" }),
  revokeUserSessions: (id: number) =>
    request<{ revoked: number }>(`/api/users/${id}/revoke-sessions`, { method: "POST" }),
  setUserPassword: (id: number, password: string) =>
    request<void>(`/api/users/${id}/password`, { method: "POST", body: JSON.stringify({ password }) }),
  setUserScannerAgents: (id: number, scannerAgentIds: string[]) =>
    request<{ scannerAgentIds: string[] }>(`/api/users/${id}/scanner-agents`, {
      method: "PATCH",
      body: JSON.stringify({ scannerAgentIds }),
    }),

  webhooks: () => request<Webhook[]>("/api/webhooks"),
  webhookEvents: () => request<WebhookEvent[]>("/api/webhooks/events"),
  createWebhook: (input: {
    name: string;
    channelType: WebhookChannelType;
    url?: string;
    emailTo?: string;
    events: WebhookEvent[];
    filterScannerAgentIds?: string[];
    filterTags?: string[];
    minSeverity?: string | null;
    verifyTls?: boolean;
    bundleMinutes?: number;
  }) =>
    request<Webhook>("/api/webhooks", { method: "POST", body: JSON.stringify(input) }),
  // Partial update: only the fields present are written. minSeverity sent
  // as null clears the floor; omitted leaves it alone.
  updateWebhook: (
    id: string,
    patch: {
      name?: string;
      url?: string;
      emailTo?: string;
      events?: WebhookEvent[];
      filterScannerAgentIds?: string[];
      filterTags?: string[];
      minSeverity?: string | null;
      verifyTls?: boolean;
      bundleMinutes?: number;
      enabled?: boolean;
    }
  ) => request<Webhook>(`/api/webhooks/${id}`, { method: "PATCH", body: JSON.stringify(patch) }),
  setWebhookEnabled: (id: string, enabled: boolean) =>
    request<Webhook>(`/api/webhooks/${id}`, { method: "PATCH", body: JSON.stringify({ enabled }) }),
  deleteWebhook: (id: string) => request<void>(`/api/webhooks/${id}`, { method: "DELETE" }),
  testWebhook: (id: string) => request<{ ok: boolean; status?: number; error?: string }>(`/api/webhooks/${id}/test`, { method: "POST" }),
  webhookDeliveries: (id: string) => request<WebhookDelivery[]>(`/api/webhooks/${id}/deliveries`),

  excludes: () => request<ScanExclude[]>("/api/excludes"),
  createExclude: (kind: ScanExclude["kind"], value: string, scannerAgentId: string | null) =>
    request<ScanExclude>("/api/excludes", { method: "POST", body: JSON.stringify({ kind, value, scannerAgentId }) }),
  deleteExclude: (id: string) => request<void>(`/api/excludes/${id}`, { method: "DELETE" }),
  previewExcludePattern: (value: string) =>
    request<{ ok: true; addressCount: number; sample: string[]; entries: number } | { ok: false; error: string }>(
      `/api/excludes/pattern-preview?${new URLSearchParams({ value }).toString()}`
    ),

  savedSearchMatches: () => request<SavedSearchMatches[]>("/api/saved-searches/matches"),

  savedSearches: () => request<SavedSearch[]>("/api/saved-searches"),
  createSavedSearch: (name: string, filters: Record<string, string>) =>
    request<SavedSearch>("/api/saved-searches", { method: "POST", body: JSON.stringify({ name, filters }) }),
  deleteSavedSearch: (id: string) => request<void>(`/api/saved-searches/${id}`, { method: "DELETE" }),
};

// A split scan as a whole - see the webserver's scanGroups/routes.ts.
export type ScanAttemptState = "queued" | "running" | "completed" | "failed" | "cancelled";

export interface ScanGroupView {
  id: string;
  targetSpec: string;
  portSpec: string;
  parts: number;
  masscanRateSplit: boolean;
  requestedBy: string | null;
  scheduleId: string | null;
  createdAt: string;
  status: "running" | "completed" | "incomplete";
  counts: { queued: number; running: number; completed: number; failed: number; cancelled: number; resumable: number };
  partViews: Array<{
    part: number;
    scannerAgentId: string | null;
    scannerAgentName: string | null;
    state: ScanAttemptState;
    resumable: boolean;
    // The original share first, then any resume of it.
    attempts: Array<{
      scanRequestId: string;
      scanJobId: string | null;
      targetSpec: string;
      state: ScanAttemptState;
      createdAt: string;
      completedAt: string | null;
      remainingTargetSpec: string | null;
      hostsScanned: number | null;
      openPortsFound: number | null;
    }>;
  }>;
}
