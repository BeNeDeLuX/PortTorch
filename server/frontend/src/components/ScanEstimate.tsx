import { useState } from "react";
import { api, ScanEstimate as Estimate, ScannerAgent } from "../api";
import { IconInfo } from "./icons";

// Answers "how long will this take?" before the scan is queued - the same
// question the scanner's own `porttorch scan --dry-run` answers on the
// host, for the person who never touches the host. A /16 across every
// port and a /24 across ten look equally reasonable typed into a form;
// they are four seconds and seven weeks apart.
//
// On demand rather than live as you type: it is a real request, and a
// half-typed target spec produces a number that changes under you, which
// is worse than no number.
export default function ScanEstimateButton({
  targetSpec,
  portSpec,
  scannerAgentIds = [],
  masscanRate,
  rateSplit = false,
  agents = [],
  choices = [],
}: {
  targetSpec: string;
  portSpec: string;
  // Several scanners: the estimate is per scanner, and the scan as a
  // whole takes as long as its slowest part.
  scannerAgentIds?: string[];
  masscanRate?: string;
  rateSplit?: boolean;
  // For naming the parts.
  agents?: ScannerAgent[];
  // What else the form has chosen (scan profile, nuclei), shown with the
  // estimate so it reads as a full preview of the scan.
  choices?: string[];
}) {
  const [estimate, setEstimate] = useState<Estimate | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const ready = targetSpec.trim() !== "" && portSpec.trim() !== "";

  async function handleEstimate() {
    setBusy(true);
    setError(null);
    setEstimate(null);
    try {
      const rate = masscanRate?.trim() ? Number(masscanRate) : undefined;
      setEstimate(
        await api.estimateScan({
          targetSpec: targetSpec.trim(),
          portSpec: portSpec.trim(),
          ...(scannerAgentIds.length === 1 ? { scannerAgentId: scannerAgentIds[0] } : {}),
          ...(scannerAgentIds.length > 1 ? { scannerAgentIds, masscanRateSplit: rateSplit } : {}),
          ...(rate && Number.isFinite(rate) && rate > 0 ? { masscanRate: rate } : {}),
        })
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not estimate this scan.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <button type="button" className="btn-icon-label" onClick={handleEstimate} disabled={!ready || busy}>
        <IconInfo /> {busy ? "Calculating..." : "Estimate time"}
      </button>
      {error && <p className="error">{error}</p>}
      {estimate && <EstimateResult estimate={estimate} agents={agents} choices={choices} />}
    </>
  );
}

function EstimateResult({ estimate, agents, choices }: { estimate: Estimate; agents: ScannerAgent[]; choices: string[] }) {
  // A target this cannot count is a hostname, which is a perfectly valid
  // thing to scan - so it says which half is unknown and why, rather than
  // failing or showing a zero.
  if (estimate.addresses === null || estimate.probes === null) {
    return (
      <div className="callout">
        <p>
          {estimate.addresses === null
            ? "This target is a hostname, so only the scanner's own DNS can say how many addresses it covers - the estimate needs that number."
            : "This port spec could not be read, so there is nothing to count."}
          {estimate.ports !== null && ` The port spec covers ${estimate.ports.toLocaleString()} port(s) per address.`}
        </p>
        <ScanPreview estimate={estimate} choices={choices} />
      </div>
    );
  }

  return (
    <div className="callout">
      <dl className="settings-facts">
        <dt>Addresses</dt>
        <dd>{estimate.addresses.toLocaleString()}</dd>
        <dt>Ports</dt>
        <dd>{estimate.ports?.toLocaleString()} per address</dd>
        <dt>Probes</dt>
        <dd>{estimate.probes.toLocaleString()}</dd>
        <dt>Rate</dt>
        <dd>
          {estimate.rate.toLocaleString()} packets/second{" "}
          <span className="empty">
            {estimate.rateSource === "override"
              ? "(the rate you entered)"
              : estimate.rateSource === "scanner"
                ? "(this scanner's own configured rate)"
                : "(masscan's default - this scanner hasn't reported its config)"}
          </span>
        </dd>
        <dt>Discovery</dt>
        <dd>
          <strong>{formatDuration(estimate.masscanSeconds ?? 0)}</strong>
        </dd>
      </dl>
      {estimate.expandedFrom && (
        <p>
          The pattern <code>{estimate.expandedFrom}</code> expands to <strong>{estimate.addresses?.toLocaleString() ?? "?"}</strong>{" "}
          address{estimate.addresses === 1 ? "" : "es"}.
        </p>
      )}
      <ScanPreview estimate={estimate} choices={choices} />
      {estimate.splitError && <p className="callout-warning">{estimate.splitError}</p>}
      {estimate.parts && estimate.parts.length > 1 && <SplitEstimate estimate={estimate} agents={agents} />}
      {estimate.enrichment ? (
        <p>
          After discovery, going by this scanner's last {estimate.enrichment.basedOnScans} scans (
          {(estimate.enrichment.hitRate * 100).toFixed(1)}% of addresses turned out to be hosts, about{" "}
          {Math.round(estimate.enrichment.secondsPerHost)} s each): expect around{" "}
          <strong>{Math.round(estimate.enrichment.expectedHosts).toLocaleString()} hosts</strong> and{" "}
          <strong>{formatDuration(estimate.enrichment.enrichmentSeconds)}</strong> more, so roughly{" "}
          <strong>{formatDuration((estimate.masscanSeconds ?? 0) + estimate.enrichment.enrichmentSeconds)}</strong> in all.{" "}
          <span className="empty">
            A projection, not a promise: a range of servers and a range of printers are found at very different rates,
            and nuclei makes every host slower.
          </span>
        </p>
      ) : (
        <p className="empty">
          That is masscan's discovery pass only. What follows it - nmap service detection, screenshots, nuclei - depends
          on how many hosts are found, and this scanner has too few completed scans in the last 30 days to project that
          from.
        </p>
      )}
    </div>
  );
}

// The point of splitting a scan, made concrete: what each scanner gets,
// how long its pass takes at its own rate, and the wall-clock time of the
// whole scan - which is its slowest part, not the sum.
function SplitEstimate({ estimate, agents }: { estimate: Estimate; agents: ScannerAgent[] }) {
  const parts = estimate.parts ?? [];
  const slowest = Math.max(...parts.map((p) => p.masscanSeconds ?? 0));
  const countable = parts.every((p) => p.masscanSeconds !== null);
  return (
    <>
      <table className="scan-split-table">
        <thead>
          <tr>
            <th>Scanner</th>
            <th>Addresses</th>
            <th>Rate</th>
            <th>Discovery</th>
          </tr>
        </thead>
        <tbody>
          {parts.map((p) => (
            <tr key={p.scannerAgentId}>
              <td>{agents.find((a) => a.id === p.scannerAgentId)?.name ?? "?"}</td>
              <td>{p.addresses !== null ? p.addresses.toLocaleString() : "-"}</td>
              <td>{p.rate.toLocaleString()} pps</td>
              <td>{p.masscanSeconds !== null ? formatDuration(p.masscanSeconds) : "-"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {countable && (
        <p>
          Split across {parts.length} scanners, discovery takes <strong>{formatDuration(slowest)}</strong> - the slowest
          part - instead of {formatDuration(estimate.masscanSeconds ?? 0)} on one scanner.
        </p>
      )}
    </>
  );
}

// What the scan does besides discovery - the questions the scanner's
// own --dry-run answers on the host: which UDP probes go out, which
// excludes it will honour, and what the form chose for scripts and nuclei.
function ScanPreview({ estimate, choices }: { estimate: Estimate; choices: string[] }) {
  const ex = estimate.excludes;
  const exParts = ex
    ? [
        ex.ips > 0 && `${ex.ips} address/range`,
        ex.ipPatterns > 0 && `${ex.ipPatterns} address pattern`,
        ex.ports > 0 && `${ex.ports} port${ex.portValues ? ` (${ex.portValues.join(", ")})` : ""}`,
        ex.ipPorts > 0 && `${ex.ipPorts} address:port`,
      ].filter(Boolean)
    : [];
  return (
    <dl className="settings-facts">
      {estimate.udpProbes && (
        <>
          <dt>UDP probes</dt>
          <dd>
            {estimate.udpProbes.length > 0
              ? estimate.udpProbes.map((p) => `${p.label} (${p.port})`).join(", ")
              : "none - SNMP, IPMI, DNS recursion and UPnP only run when their port is in the spec"}
          </dd>
        </>
      )}
      {ex && (
        <>
          <dt>Excludes</dt>
          <dd>{exParts.length > 0 ? exParts.join(", ") : "none apply to this scanner"}</dd>
        </>
      )}
      {choices.length > 0 && (
        <>
          <dt>Runs</dt>
          <dd>{choices.join(" · ")}</dd>
        </>
      )}
    </dl>
  );
}

// Minutes and hours are what this is read in; seconds below a minute and
// a bare second count above an hour are both noise.
export function formatDuration(seconds: number): string {
  if (seconds < 90) {
    const n = Math.max(1, Math.round(seconds));
    return `about ${n} second${n === 1 ? "" : "s"}`;
  }
  if (seconds < 5400) return `about ${Math.round(seconds / 60)} minutes`;
  if (seconds < 172800) return `about ${(seconds / 3600).toFixed(1)} hours`;
  return `about ${(seconds / 86400).toFixed(1)} days`;
}
