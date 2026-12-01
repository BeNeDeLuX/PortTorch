import { useEffect, useState } from "react";
import { api, NSEProfileSelection, NucleiProfileSelection, RescanOptions, RescanPorts, RescanPreview, ScanPriority, ScannerAgent } from "../api";
import { parseTagList } from "../lib/scanTags";
import { IconInfo, IconRefresh, IconX } from "./icons";
import Modal from "./Modal";
import ScanProfilePicker from "./ScanProfilePicker";
import NucleiProfilePicker from "./NucleiProfilePicker";
import ScanPriorityPicker from "./ScanPriorityPicker";
import PortSpecHint from "./PortSpecHint";
import ScanRateSupportNote from "./ScanRateSupportNote";
import { formatDuration } from "./ScanEstimate";

const LAST_PROFILE_KEY = "porttorch.rescan.lastProfile";
const LAST_NUCLEI_PROFILE_KEY = "porttorch.rescan.lastNucleiProfile";
const LAST_PRIORITY_KEY = "porttorch.rescan.lastPriority";

function loadLastProfile(): NSEProfileSelection {
  try {
    const raw = localStorage.getItem(LAST_PROFILE_KEY);
    if (!raw) return { kind: "default" };
    const parsed = JSON.parse(raw);
    if (parsed && (parsed.kind === "default" || parsed.kind === "all_safe" || parsed.kind === "custom")) {
      return parsed as NSEProfileSelection;
    }
  } catch {
    // ignore malformed/foreign localStorage value, fall through to default
  }
  return { kind: "default" };
}

function loadLastNucleiProfile(): NucleiProfileSelection {
  try {
    const raw = localStorage.getItem(LAST_NUCLEI_PROFILE_KEY);
    if (!raw) return { kind: "off" };
    const parsed = JSON.parse(raw);
    if (parsed && (parsed.kind === "off" || parsed.kind === "safe" || parsed.kind === "custom")) {
      return parsed as NucleiProfileSelection;
    }
  } catch {
    // ignore malformed/foreign localStorage value, fall through to off
  }
  return { kind: "off" };
}

function loadLastPriority(): ScanPriority {
  const raw = localStorage.getItem(LAST_PRIORITY_KEY);
  return raw === "high" || raw === "low" ? raw : "normal";
}

type PortMode = RescanPorts["mode"];

const PORT_MODE_HELP: Record<PortMode, string> = {
  known: "Re-checks the ports already recorded as open, TCP and UDP. Quick, but it cannot find a port that opened since.",
  last_scan:
    "Uses the port list of the last schedule, ad-hoc or command-line scan that covered each host. Finds new ports in that range and notices ones that closed.",
  all: "Every TCP port. Finds anything listening, and takes far longer per host than the other choices - estimate it first.",
  custom: "Your own list, in the same form as Ad-hoc Scans.",
};

// Confirmation popup opened by every "Rescan" trigger (Dashboard single +
// bulk, Host Detail single) instead of firing immediately - a rescan's
// scope/intrusiveness can vary a lot by its choices, so this always shows
// rather than silently reusing the last pick. The profiles and priority
// pre-select that last pick (remembered per-browser, same convention as
// Dashboard.tsx's own porttorch.dashboard.tablePrefs), so confirming is
// normally a single click.
//
// Port scope, scanner, rate and tags are deliberately *not* remembered:
// each starts at what a rescan has always done. A remembered "all ports"
// would turn the next casual rescan of fifty hosts into hours of scanning
// behind one click on a familiar button.
export default function RescanModal({
  hostIds,
  onConfirm,
  onClose,
}: {
  hostIds: string[];
  onConfirm: (options: RescanOptions) => void;
  onClose: () => void;
}) {
  const hostCount = hostIds.length;
  const [profile, setProfile] = useState<NSEProfileSelection>(loadLastProfile);
  const [nucleiProfile, setNucleiProfile] = useState<NucleiProfileSelection>(loadLastNucleiProfile);
  const [priority, setPriority] = useState<ScanPriority>(loadLastPriority);
  const [portMode, setPortMode] = useState<PortMode>("known");
  const [customPorts, setCustomPorts] = useState("");
  const [scannerAgentId, setScannerAgentId] = useState("");
  const [masscanRate, setMasscanRate] = useState("");
  const [tags, setTags] = useState("");
  const [agents, setAgents] = useState<ScannerAgent[]>([]);
  const [preview, setPreview] = useState<RescanPreview | null>(null);
  const [previewBusy, setPreviewBusy] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    api
      .agents()
      .then((list) => !cancelled && setAgents(list.filter((a) => !a.revoked_at)))
      // The picker then offers only "each host's own scanner", which is
      // the default anyway.
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, []);

  // An estimate describes the choices it was made for; once they change
  // it describes a different scan.
  useEffect(() => {
    setPreview(null);
    setPreviewError(null);
  }, [portMode, customPorts, scannerAgentId, masscanRate]);

  const ports: RescanPorts = portMode === "custom" ? { mode: "custom", spec: customPorts.trim() } : { mode: portMode };
  const rate = masscanRate.trim() ? Number(masscanRate) : undefined;
  const rateValid = rate === undefined || (Number.isInteger(rate) && rate > 0);
  const ready = hostCount > 0 && (portMode !== "custom" || customPorts.trim() !== "") && rateValid;

  function scopeOptions() {
    return {
      ports,
      ...(rate !== undefined ? { masscanRate: rate } : {}),
      ...(scannerAgentId ? { scannerAgentId } : {}),
    };
  }

  async function handleEstimate() {
    setPreviewBusy(true);
    setPreviewError(null);
    setPreview(null);
    try {
      setPreview(await api.rescanPreview({ hostIds, ...scopeOptions() }));
    } catch (err) {
      setPreviewError(err instanceof Error ? err.message : "Could not estimate this rescan.");
    } finally {
      setPreviewBusy(false);
    }
  }

  function handleConfirm() {
    localStorage.setItem(LAST_PROFILE_KEY, JSON.stringify(profile));
    localStorage.setItem(LAST_NUCLEI_PROFILE_KEY, JSON.stringify(nucleiProfile));
    localStorage.setItem(LAST_PRIORITY_KEY, priority);
    onConfirm({
      profile,
      nucleiProfile,
      priority,
      ...scopeOptions(),
      ...(tags.trim() ? { tags: parseTagList(tags) } : {}),
    });
  }

  const chosenAgent = agents.find((a) => a.id === scannerAgentId);

  return (
    <Modal title="Rescan" onClose={onClose}>
      <p className="host-meta">{hostCount === 1 ? "Rescan this host" : `Rescan ${hostCount} selected hosts`}</p>
      <div className="settings-form">
      <label>
        Ports
        <select value={portMode} onChange={(e) => setPortMode(e.target.value as PortMode)} aria-label="Port scope">
          <option value="known">Known open ports</option>
          <option value="last_scan">Same ports as the last range scan</option>
          <option value="all">All TCP ports (1-65535)</option>
          <option value="custom">Custom port list</option>
        </select>
      </label>
      {portMode === "custom" && (
        <>
          <label>
            Port list
            <input
              placeholder="e.g. 80,443,8000-8010,U:53"
              value={customPorts}
              onChange={(e) => setCustomPorts(e.target.value)}
              aria-label="Custom port list"
            />
          </label>
          <PortSpecHint portSpec={customPorts} />
        </>
      )}
      <p className="empty">{PORT_MODE_HELP[portMode]}</p>
      <label>
        Scanner
        <select value={scannerAgentId} onChange={(e) => setScannerAgentId(e.target.value)} aria-label="Scanner">
          <option value="">{hostCount === 1 ? "The scanner that last scanned it" : "Each host's own scanner"}</option>
          {agents.map((a) => (
            <option key={a.id} value={a.id}>
              {a.name}
            </option>
          ))}
        </select>
      </label>
      {scannerAgentId && (
        <p className="empty">
          A host belongs to the scanner that found it. If {chosenAgent?.name ?? "this scanner"} has not scanned{" "}
          {hostCount === 1 ? "this address" : "one of these addresses"} before, what it finds appears as a separate
          host entry under that scanner rather than updating this one.
        </p>
      )}
      <label>
        Scan profile
        <ScanProfilePicker value={profile} onChange={setProfile} />
      </label>
      <label>
        Nuclei profile
        <NucleiProfilePicker value={nucleiProfile} onChange={setNucleiProfile} />
      </label>
      <label>
        Queue priority
        <ScanPriorityPicker value={priority} onChange={setPriority} />
      </label>
      {/* Collapsed: most rescans set neither, and the dialog should fit a
          screen with its buttons in view. */}
      <details className="rescan-more">
        <summary>Scan rate and tags</summary>
      <label>
        Scan rate (optional)
        <input
          type="number"
          min={1}
          placeholder="scanner default"
          value={masscanRate}
          onChange={(e) => setMasscanRate(e.target.value)}
          aria-label="Scan rate"
        />
      </label>
      <ScanRateSupportNote agents={scannerAgentId ? [chosenAgent] : agents} rate={masscanRate} />
      <p className="empty">
        Packets per second for discovery. Leave blank to use each scanner's own setting; lower it for fragile devices.
      </p>
      <label>
        Tags (optional)
        <input placeholder="recheck-2026-11, after-patch" value={tags} onChange={(e) => setTags(e.target.value)} aria-label="Tags" />
      </label>
      <p className="empty">Comma-separated. Added to every host this rescan finds.</p>
      </details>
      </div>
      {previewError && <p className="error">{previewError}</p>}
      {preview && <PreviewResult preview={preview} />}
      <div className="inline-form" style={{ marginTop: "1rem" }}>
        <button type="button" className="btn-icon-label" onClick={handleConfirm} disabled={!ready}>
          <IconRefresh /> Rescan
        </button>
        <button type="button" className="btn-icon-label" onClick={handleEstimate} disabled={!ready || previewBusy}>
          <IconInfo /> {previewBusy ? "Calculating..." : "Estimate time"}
        </button>
        <button type="button" className="link-button btn-icon-label" onClick={onClose}>
          <IconX /> Cancel
        </button>
      </div>
    </Modal>
  );
}

function PreviewResult({ preview }: { preview: RescanPreview }) {
  // The same reason usually applies to every skipped host, so it is said
  // once with a count rather than once per host.
  const reasons = new Map<string, number>();
  for (const s of preview.skipped) reasons.set(s.reason, (reasons.get(s.reason) ?? 0) + 1);

  return (
    <div className="callout">
      {preview.planned > 0 ? (
        <dl className="settings-facts">
          <dt>Discovery</dt>
          <dd>
            <strong>{formatDuration(preview.seconds)}</strong>
            {preview.scanners.length > 1 && <span className="empty"> (the scanners work in parallel)</span>}
          </dd>
          {preview.portSpec && (
            <>
              <dt>Ports</dt>
              <dd>
                <code>{preview.portSpec.length > 120 ? `${preview.portSpec.slice(0, 120)}...` : preview.portSpec}</code>
              </dd>
            </>
          )}
          {preview.scanners.map((s) => (
            <div key={s.scannerAgentId} style={{ display: "contents" }}>
              <dt>{s.name ?? "Scanner"}</dt>
              <dd>
                {s.hosts.toLocaleString()} host{s.hosts === 1 ? "" : "s"}, {s.probes.toLocaleString()} probe
                {s.probes === 1 ? "" : "s"} at {s.rate.toLocaleString()}/s
                {preview.scanners.length > 1 && `, ${formatDuration(s.seconds)}`}
              </dd>
            </div>
          ))}
        </dl>
      ) : (
        <p>None of {preview.requested === 1 ? "this host" : "these hosts"} can be rescanned with these choices.</p>
      )}
      {[...reasons].map(([reason, count]) => (
        <p key={reason} className="empty">
          {preview.requested === 1 ? "" : `${count} host${count === 1 ? "" : "s"} skipped: `}
          {reason}
        </p>
      ))}
      {preview.planned > 0 && (
        <p className="empty">
          Discovery only, including the roughly ten seconds masscan waits for late replies per host. Service detection,
          screenshots and nuclei come on top, and each scanner works through its queue one host at a time.
        </p>
      )}
    </div>
  );
}
