import { sql } from "kysely";
import { z } from "zod";
import { db } from "./db";
import { NSEProfileSelection, ScanProfileNotFoundError, resolveNSEProfile } from "./scanProfiles/resolve";
import { NucleiProfileSelection, NucleiProfileNotFoundError, resolveNucleiProfile } from "./nucleiProfiles/resolve";
import { DEFAULT_SCAN_PRIORITY, ScanPriority } from "./scanPriority";
import { parsePortSpec } from "./lib/portSpec";
import { normalizeScanTags } from "./lib/scanTags";

export type RescanOutcome =
  | {
      ok: true;
      request: {
        id: string;
        status: string;
        created_at: Date | string;
        nse_profile_label: string | null;
        nuclei_profile_label: string | null;
        priority: string;
        port_spec: string;
        scanner_agent_id: string | null;
      };
    }
  | { ok: false; status: number; error: string };

// Which ports a rescan covers. "known" is what a rescan always did and
// stays the default: quick, but it can only ever confirm what is already
// on record. The other three exist because of exactly that limit - a
// rescan of the known ports never finds a new one, and never looks at a
// host that has none.
export type RescanPorts =
  | { mode: "known" }
  | { mode: "last_scan" }
  | { mode: "all" }
  | { mode: "custom"; spec: string };

export const ALL_TCP_PORTS = "1-65535";

export const rescanPortsSchema = z.discriminatedUnion("mode", [
  z.object({ mode: z.literal("known") }),
  z.object({ mode: z.literal("last_scan") }),
  z.object({ mode: z.literal("all") }),
  z.object({
    mode: z.literal("custom"),
    // Checked with the same parser the port.closed inference reads a
    // scan's spec with, so a spec accepted here is one the webserver can
    // also reason about afterwards.
    spec: z
      .string()
      .trim()
      .min(1)
      .max(2000)
      .refine((s) => parsePortSpec(s) !== null, { message: "not a valid port list (e.g. 80,443,8000-8010,U:53)" }),
  }),
]);

export interface RescanOptions {
  profile?: NSEProfileSelection;
  nucleiProfile?: NucleiProfileSelection;
  priority?: ScanPriority;
  ports?: RescanPorts;
  // Per-scan override of the scanner's configured rate, as on Ad-hoc Scans.
  masscanRate?: number;
  tags?: string[];
  // Omitted: the scanner that last scanned this host, as before.
  scannerAgentId?: string;
}

export type RescanPlan =
  | { ok: true; host: { id: string; ip: string }; portSpec: string; scannerAgentId: string }
  | { ok: false; status: number; error: string };

// "U:" is how masscan and nmap both mark a UDP port; a bare port is TCP.
// The protocol has to survive into the spec: a rescan built from port
// numbers alone probes an open UDP/161 as TCP/161, finds nothing, and
// never re-checks the port it was asked about.
async function knownOpenPortSpec(hostId: string): Promise<string | null> {
  const rows = await db
    .selectFrom("current_host_ports")
    .select(["port", "protocol"])
    .distinct()
    .where("host_id", "=", hostId)
    .where("state", "=", "open")
    .orderBy("port")
    .execute();
  if (rows.length === 0) return null;
  const isUdp = (p: string | null) => (p ?? "").toLowerCase() === "udp";
  const tcp = rows.filter((r) => !isUdp(r.protocol)).map((r) => String(r.port));
  const udp = rows.filter((r) => isUdp(r.protocol)).map((r) => `U:${r.port}`);
  return [...tcp, ...udp].join(",");
}

// The port spec of the most recent scan that covered this host as part of
// a range - a schedule, an ad-hoc scan or a CLI run - skipping earlier
// rescans of the host itself. Without that, "same as the last scan" right
// after a known-ports rescan would just be the known ports again, which
// is the option above it.
async function lastRangeScanPortSpec(hostId: string): Promise<string | null> {
  const row = await db
    .selectFrom("scan_jobs")
    .select(["scan_jobs.port_spec"])
    .where((eb) =>
      eb.exists(
        eb
          .selectFrom("host_port_observations")
          .select(sql`1`.as("one"))
          .whereRef("host_port_observations.scan_job_id", "=", "scan_jobs.id")
          .where("host_port_observations.host_id", "=", hostId)
      )
    )
    .where((eb) =>
      eb.not(
        eb.exists(
          eb
            .selectFrom("scan_requests")
            .select(sql`1`.as("one"))
            .whereRef("scan_requests.scan_job_id", "=", "scan_jobs.id")
            .where("scan_requests.host_id", "is not", null)
        )
      )
    )
    .orderBy("scan_jobs.started_at", "desc")
    .limit(1)
    .executeTakeFirst();
  return row?.port_spec?.trim() || null;
}

// Works out what a rescan of this host would queue, without queueing it.
// Shared by the request itself and by the preview/estimate, so the
// estimate is for the scan that would actually be queued.
export async function planRescan(hostId: string, ports: RescanPorts = { mode: "known" }, scannerAgentId?: string): Promise<RescanPlan> {
  const host = await db.selectFrom("hosts").select(["id", "ip"]).where("id", "=", hostId).executeTakeFirst();
  if (!host) {
    return { ok: false, status: 404, error: "host not found" };
  }

  let portSpec: string | null;
  switch (ports.mode) {
    case "known":
      portSpec = await knownOpenPortSpec(hostId);
      if (!portSpec) {
        return {
          ok: false,
          status: 400,
          error: "no known open ports to rescan for this host - choose a wider port scope to look for new ones",
        };
      }
      break;
    case "last_scan":
      portSpec = await lastRangeScanPortSpec(hostId);
      if (!portSpec) {
        return { ok: false, status: 400, error: "no earlier range scan of this host to take the ports from" };
      }
      break;
    case "all":
      portSpec = ALL_TCP_PORTS;
      break;
    case "custom":
      portSpec = ports.spec.trim();
      break;
  }

  let agentId = scannerAgentId;
  if (agentId) {
    const agent = await db.selectFrom("scanner_agents").select(["id", "revoked_at"]).where("id", "=", agentId).executeTakeFirst();
    if (!agent) {
      return { ok: false, status: 400, error: "unknown scanner agent" };
    }
    if (agent.revoked_at) {
      return { ok: false, status: 400, error: "that scanner is revoked and would never pick the rescan up" };
    }
  } else {
    const lastScan = await db
      .selectFrom("host_port_observations")
      .innerJoin("scan_jobs", "scan_jobs.id", "host_port_observations.scan_job_id")
      .select(["scan_jobs.scanner_agent_id"])
      .where("host_port_observations.host_id", "=", hostId)
      .orderBy("host_port_observations.observed_at", "desc")
      .executeTakeFirst();
    if (!lastScan) {
      return { ok: false, status: 400, error: "no scanner history found for this host" };
    }
    if (!lastScan.scanner_agent_id) {
      // The scanner that last scanned this host has since been deleted
      // (scan_jobs.scanner_agent_id is preserved as NULL rather than
      // deleting the historical job - see the scanner_agent_delete
      // migration). A scan_request with no scanner_agent_id would never be
      // polled by anyone, so fail clearly instead of creating a dead entry.
      return { ok: false, status: 400, error: "the scanner that last scanned this host no longer exists - pick a scanner" };
    }
    agentId = lastScan.scanner_agent_id;
  }

  return { ok: true, host, portSpec, scannerAgentId: agentId };
}

// Shared by the dashboard's rescan button (search/routes.ts) and the
// external API's rescan trigger (integrations/routes.ts), so the two
// cannot drift apart on how a rescan is built.
//
// Every option defaults to what a rescan did before the option existed:
// the known open ports, on the scanner that last scanned the host, with
// the default NSE set, no nuclei, normal priority, the scanner's own rate
// and no tags. The External API sends only a profile and a priority and
// keeps behaving exactly as it did.
export async function requestRescan(hostId: string, requestedBy: string | null, options: RescanOptions = {}): Promise<RescanOutcome> {
  const plan = await planRescan(hostId, options.ports, options.scannerAgentId);
  if (!plan.ok) return plan;

  let resolvedProfile;
  try {
    resolvedProfile = await resolveNSEProfile(options.profile ?? { kind: "default" });
  } catch (err) {
    if (err instanceof ScanProfileNotFoundError) {
      return { ok: false, status: 400, error: err.message };
    }
    throw err;
  }

  let resolvedNucleiProfile;
  try {
    resolvedNucleiProfile = await resolveNucleiProfile(options.nucleiProfile ?? { kind: "off" });
  } catch (err) {
    if (err instanceof NucleiProfileNotFoundError) {
      return { ok: false, status: 400, error: err.message };
    }
    throw err;
  }

  const request = await db
    .insertInto("scan_requests")
    .values({
      scanner_agent_id: plan.scannerAgentId,
      host_id: plan.host.id,
      target_spec: plan.host.ip,
      port_spec: plan.portSpec,
      requested_by: requestedBy,
      nse_profile: resolvedProfile.nseProfile,
      nse_scripts: resolvedProfile.nseScripts,
      nse_profile_label: resolvedProfile.nseProfileLabel,
      nuclei_profile: resolvedNucleiProfile.nucleiProfile,
      nuclei_tags: resolvedNucleiProfile.nucleiTags,
      nuclei_profile_label: resolvedNucleiProfile.nucleiProfileLabel,
      priority: options.priority ?? DEFAULT_SCAN_PRIORITY,
      masscan_rate: options.masscanRate ?? null,
      tags: normalizeScanTags(options.tags),
    })
    .returning(["id", "status", "created_at", "nse_profile_label", "nuclei_profile_label", "priority", "port_spec", "scanner_agent_id"])
    .executeTakeFirstOrThrow();

  return { ok: true, request };
}
