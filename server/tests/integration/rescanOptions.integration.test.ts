import { afterAll, beforeAll, describe, expect, it } from "vitest";
import request from "supertest";
import { db } from "../../src/db";
import {
  closeDb,
  createTestAgent,
  createTestUser,
  deleteTestAgent,
  deleteTestUser,
  getApp,
  loginAs,
  type SessionClient,
  type TestAgent,
  type TestUser,
} from "./helpers";

// Class E (240.0.0.0/4) - reserved, never a real target.
const IP = "240.7.9.1";
const IP_EMPTY = "240.7.9.2";
const RANGE_SPEC = "1-1000,U:161";

type Port = { port: number; protocol: string; state: string };

async function ingest(agent: TestAgent, ip: string, portSpec: string, ports: Port[], scanRequestId?: string): Promise<void> {
  const jobRes = await request(getApp())
    .post("/api/ingest/scan-jobs")
    .set("Authorization", `Bearer ${agent.apiKey}`)
    .send({ targetSpec: ip, portSpec, ...(scanRequestId ? { scanRequestId } : {}) });
  expect(jobRes.status).toBe(201);
  const res = await request(getApp())
    .post("/api/ingest/hosts")
    .set("Authorization", `Bearer ${agent.apiKey}`)
    .send({ scanJobId: jobRes.body.id, hosts: [{ ip, ports }] });
  expect(res.status).toBeLessThan(300);
}

describe("rescan options", () => {
  let agent: TestAgent;
  let other: TestAgent;
  let revoked: TestAgent;
  let operator: TestUser;
  let restricted: TestUser;
  let viewer: TestUser;
  let client: SessionClient;
  let hostId: string;
  let emptyHostId: string;

  async function requestRow(id: string) {
    return db
      .selectFrom("scan_requests")
      .select(["port_spec", "scanner_agent_id", "masscan_rate", "tags", "priority", "host_id", "target_spec"])
      .where("id", "=", id)
      .executeTakeFirstOrThrow();
  }

  beforeAll(async () => {
    agent = await createTestAgent("it-rescan-opt-a");
    other = await createTestAgent("it-rescan-opt-b");
    revoked = await createTestAgent("it-rescan-opt-revoked");
    await db.updateTable("scanner_agents").set({ revoked_at: new Date() }).where("id", "=", revoked.id).execute();
    operator = await createTestUser("operator");
    restricted = await createTestUser("operator");
    viewer = await createTestUser("user");
    await db.insertInto("user_scanner_agents").values({ user_id: restricted.id, scanner_agent_id: agent.id }).execute();
    client = await loginAs(operator.username, operator.password);

    // A range scan that found TCP/22 and UDP/161.
    await ingest(agent, IP, RANGE_SPEC, [
      { port: 22, protocol: "tcp", state: "open" },
      { port: 161, protocol: "udp", state: "open" },
    ]);
    hostId = (await db.selectFrom("hosts").select(["id"]).where("ip", "=", IP).executeTakeFirstOrThrow()).id;

    // A host whose only port has since been recorded closed.
    await ingest(agent, IP_EMPTY, "80", [{ port: 80, protocol: "tcp", state: "open" }]);
    emptyHostId = (await db.selectFrom("hosts").select(["id"]).where("ip", "=", IP_EMPTY).executeTakeFirstOrThrow()).id;
    await ingest(agent, IP_EMPTY, "80", []);
  });

  afterAll(async () => {
    await db.deleteFrom("scan_requests").where("host_id", "in", [hostId, emptyHostId]).execute();
    await db.deleteFrom("hosts").where("ip", "in", [IP, IP_EMPTY]).execute();
    for (const a of [agent, other, revoked]) await deleteTestAgent(a.id);
    for (const u of [operator, restricted, viewer]) await deleteTestUser(u.id);
    await closeDb();
  });

  it("keeps a UDP port UDP in the default known-ports rescan", async () => {
    const res = await client.post(`/api/hosts/${hostId}/rescan`).send({});
    expect(res.status).toBe(201);
    const row = await requestRow(res.body.id);
    expect(row.port_spec).toBe("22,U:161");
    expect(row.scanner_agent_id).toBe(agent.id);
    expect(row.masscan_rate).toBeNull();
    expect(row.tags).toBeNull();
    expect(row.priority).toBe("normal");
  });

  it("takes the ports of the last range scan, not of an earlier rescan of the host", async () => {
    // Run a known-ports rescan to completion, linked to its request the
    // way a queue-driven scanner does.
    const queued = await client.post(`/api/hosts/${hostId}/rescan`).send({});
    await db.updateTable("scan_requests").set({ status: "claimed", claimed_at: new Date() }).where("id", "=", queued.body.id).execute();
    await ingest(agent, IP, "22,U:161", [{ port: 22, protocol: "tcp", state: "open" }, { port: 161, protocol: "udp", state: "open" }], queued.body.id);
    const linked = await db.selectFrom("scan_requests").select(["scan_job_id"]).where("id", "=", queued.body.id).executeTakeFirstOrThrow();
    expect(linked.scan_job_id).not.toBeNull();

    const res = await client.post(`/api/hosts/${hostId}/rescan`).send({ ports: { mode: "last_scan" } });
    expect(res.status).toBe(201);
    expect((await requestRow(res.body.id)).port_spec).toBe(RANGE_SPEC);
  });

  it("scans all TCP ports or a custom list when asked", async () => {
    const all = await client.post(`/api/hosts/${hostId}/rescan`).send({ ports: { mode: "all" } });
    expect((await requestRow(all.body.id)).port_spec).toBe("1-65535");

    const custom = await client.post(`/api/hosts/${hostId}/rescan`).send({ ports: { mode: "custom", spec: " 80,443,U:53 " } });
    expect(custom.status).toBe(201);
    expect((await requestRow(custom.body.id)).port_spec).toBe("80,443,U:53");

    const bad = await client.post(`/api/hosts/${hostId}/rescan`).send({ ports: { mode: "custom", spec: "80,http" } });
    expect(bad.status).toBe(400);
  });

  it("refuses known ports for a host with none, and accepts a wider scope for it", async () => {
    const known = await client.post(`/api/hosts/${emptyHostId}/rescan`).send({});
    expect(known.status).toBe(400);
    expect(known.body.error).toContain("wider port scope");

    const all = await client.post(`/api/hosts/${emptyHostId}/rescan`).send({ ports: { mode: "all" } });
    expect(all.status).toBe(201);
    const row = await requestRow(all.body.id);
    expect(row.target_spec).toBe(IP_EMPTY);
    expect(row.host_id).toBe(emptyHostId);
  });

  it("carries rate, tags and priority onto the request", async () => {
    const res = await client
      .post(`/api/hosts/${hostId}/rescan`)
      .send({ masscanRate: 50, tags: ["recheck", "recheck", "after-patch"], priority: "high" });
    expect(res.status).toBe(201);
    const row = await requestRow(res.body.id);
    expect(row.masscan_rate).toBe(50);
    expect(row.tags).toEqual(["recheck", "after-patch"]);
    expect(row.priority).toBe("high");
  });

  it("queues on a chosen scanner, and refuses an unknown or revoked one", async () => {
    const res = await client.post(`/api/hosts/${hostId}/rescan`).send({ scannerAgentId: other.id });
    expect(res.status).toBe(201);
    expect((await requestRow(res.body.id)).scanner_agent_id).toBe(other.id);

    const gone = await client.post(`/api/hosts/${hostId}/rescan`).send({ scannerAgentId: "00000000-0000-4000-8000-000000000000" });
    expect(gone.status).toBe(400);
    const rev = await client.post(`/api/hosts/${hostId}/rescan`).send({ scannerAgentId: revoked.id });
    expect(rev.status).toBe(400);
    expect(rev.body.error).toContain("revoked");
  });

  it("does not let a restricted session reach a scanner outside its assignment", async () => {
    const r = await loginAs(restricted.username, restricted.password);
    const denied = await r.post(`/api/hosts/${hostId}/rescan`).send({ scannerAgentId: other.id });
    expect(denied.status).toBe(403);
    const deniedPreview = await r.post("/api/hosts/rescan-preview").send({ hostIds: [hostId], scannerAgentId: other.id });
    expect(deniedPreview.status).toBe(403);
    const own = await r.post(`/api/hosts/${hostId}/rescan`).send({ scannerAgentId: agent.id });
    expect(own.status).toBe(201);
  });

  it("previews what would be queued and estimates it, without queueing", async () => {
    const before = await db.selectFrom("scan_requests").select(db.fn.countAll().as("n")).where("host_id", "in", [hostId, emptyHostId]).executeTakeFirstOrThrow();

    const one = await client.post("/api/hosts/rescan-preview").send({ hostIds: [hostId], masscanRate: 10 });
    expect(one.status).toBe(200);
    expect(one.body.planned).toBe(1);
    expect(one.body.portSpec).toBe("22,U:161");
    expect(one.body.scanners).toHaveLength(1);
    expect(one.body.scanners[0]).toMatchObject({ scannerAgentId: agent.id, hosts: 1, probes: 2, rate: 10, rateSource: "override" });
    // Two probes at ten a second, plus masscan's ten-second wait.
    expect(one.body.seconds).toBeCloseTo(10.2, 5);

    // Two hosts with known ports: one has none and is skipped with the reason.
    const both = await client.post("/api/hosts/rescan-preview").send({ hostIds: [hostId, emptyHostId] });
    expect(both.body.requested).toBe(2);
    expect(both.body.planned).toBe(1);
    expect(both.body.portSpec).toBe("22,U:161");
    expect(both.body.skipped).toHaveLength(1);
    expect(both.body.skipped[0]).toMatchObject({ hostId: emptyHostId, ip: IP_EMPTY });

    // All ports on both, at 1000/s: 2 x 65535 probes on one scanner, in sequence.
    const all = await client.post("/api/hosts/rescan-preview").send({ hostIds: [hostId, emptyHostId], ports: { mode: "all" }, masscanRate: 1000 });
    expect(all.body.planned).toBe(2);
    expect(all.body.portSpec).toBeNull();
    expect(all.body.scanners[0].probes).toBe(131070);
    expect(all.body.seconds).toBeCloseTo(131.07 + 20, 5);

    const after = await db.selectFrom("scan_requests").select(db.fn.countAll().as("n")).where("host_id", "in", [hostId, emptyHostId]).executeTakeFirstOrThrow();
    expect(Number(after.n)).toBe(Number(before.n));
  });

  it("lets a read-only user preview but not rescan, and hides out-of-scope hosts in a preview", async () => {
    const v = await loginAs(viewer.username, viewer.password);
    expect((await v.post("/api/hosts/rescan-preview").send({ hostIds: [hostId] })).status).toBe(200);
    expect((await v.post(`/api/hosts/${hostId}/rescan`).send({})).status).toBe(403);

    // A host held by a scanner the restricted session is not assigned to.
    await db.updateTable("hosts").set({ scanner_agent_id: other.id }).where("id", "=", emptyHostId).execute();
    const r = await loginAs(restricted.username, restricted.password);
    const res = await r.post("/api/hosts/rescan-preview").send({ hostIds: [hostId, emptyHostId], ports: { mode: "all" } });
    expect(res.body.planned).toBe(1);
    expect(res.body.skipped).toEqual([{ hostId: emptyHostId, ip: null, reason: "host not found" }]);
    await db.updateTable("hosts").set({ scanner_agent_id: agent.id }).where("id", "=", emptyHostId).execute();
  });
});
