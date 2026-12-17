// The demo, driven through the real UI: sign-in, every step of the flow, the authorization gate's
// refusal path, the kill switch, and role limits.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import type { Page } from "@playwright/test";
import { expect, signIn, test } from "./fixtures";

/** The Commission view's "Gate probe" card. */
const gateProbe = (page: Page) =>
  page.locator("section").filter({ has: page.getByRole("heading", { name: "Gate probe" }) });

const FLOW = [
  "Commission",
  "The Approach",
  "The Sniper",
  "The Legend",
  "Norman",
  "Kill Chain",
  "Mirage",
  "Bianca",
  "The Debrief",
];

test("the session lives in an HttpOnly cookie and survives a reload", async ({ page, context }) => {
  await signIn(page);
  const cookies = await context.cookies();
  const session = cookies.find((c) => c.name.endsWith("jackal_session"));
  expect(session?.httpOnly).toBe(true);
  expect(session?.sameSite).toBe("Strict");
  expect(await page.evaluate(() => document.cookie)).not.toContain("jackal_session");
  expect(await page.evaluate(() => localStorage.getItem("jackal.token"))).toBeNull();

  await page.reload();
  await expect(page.getByRole("link", { name: /Commission/ })).toBeVisible();

  await page.getByRole("button", { name: /sign out/i }).click();
  await expect(page.getByRole("button", { name: "Sign in", exact: true })).toBeVisible();
  expect((await context.cookies()).filter((c) => c.name.includes("jackal_"))).toEqual([]);
});

test("every step of the demo flow renders against the seeded engagement", async ({ page }) => {
  await signIn(page);
  await expect(page.getByText(/Commissioned · #\d+/)).toBeVisible();
  for (const name of FLOW) {
    await page.getByRole("link", { name: new RegExp(name) }).click();
    await expect(page.getByRole("heading", { name: new RegExp(name, "i") }).first()).toBeVisible();
    // Let the view's requests settle so a failing API call is caught on this step.
    await page.waitForLoadState("networkidle");
  }
});

test("the gate refuses an out-of-scope target, legibly, and audits it", async ({ page }) => {
  await signIn(page, "operator");
  const probe = gateProbe(page);
  await probe.getByLabel("Target").selectOption({ label: "Edmund Pryce" });
  await probe.getByLabel("Channel").selectOption("email");
  await probe.getByRole("button", { name: "Probe gate" }).click();
  await expect(probe.getByText("out_of_scope_target")).toBeVisible();
  await expect(probe.getByText("not on the commission's allowlist")).toBeVisible();
  await expect(probe.getByText(/logged as audit event #\d+/)).toBeVisible();

  await probe.getByLabel("Target").selectOption({ label: "Marguerite Vasseur" });
  await probe.getByRole("button", { name: "Probe gate" }).click();
  await expect(probe.getByText(/Authorized under commission #\d+/)).toBeVisible();
});

test("the kill switch halts every operational action until it is released", async ({ page }) => {
  await signIn(page, "lead");
  await page.getByRole("button", { name: "Engage kill switch" }).click();
  await expect(page.getByText("All operational actions are halted.")).toBeVisible();
  await expect(page.getByText("Kill switch engaged")).toBeVisible();

  const probe = gateProbe(page);
  await probe.getByLabel("Target").selectOption({ label: "Marguerite Vasseur" });
  await probe.getByRole("button", { name: "Probe gate" }).click();
  await expect(probe.getByText("kill_switch", { exact: true })).toBeVisible();

  await page.getByRole("button", { name: "Release kill switch" }).click();
  await expect(page.getByText(/Commissioned · #\d+/)).toBeVisible();
  await probe.getByRole("button", { name: "Probe gate" }).click();
  await expect(probe.getByText(/Authorized under commission #\d+/)).toBeVisible();
});

test("a client observer can read the engagement but not act on it", async ({ page }) => {
  await signIn(page, "observer");
  await expect(page.getByRole("button", { name: "Probe gate" })).toBeDisabled();
  await expect(page.getByRole("button", { name: "Engage kill switch" })).toHaveCount(0);
});

test("the lead compiles the debrief and exports an evidence bundle that verifies offline", async ({
  page,
}, testInfo) => {
  await signIn(page, "lead");
  await page.getByRole("link", { name: /The Debrief/ }).click();
  await page.getByRole("button", { name: "Generate debrief" }).click();
  await expect(page.getByRole("button", { name: "Download PDF" })).toBeVisible();

  const pdf = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download PDF" }).click();
  const pdfPath = testInfo.outputPath("debrief.pdf");
  await (await pdf).saveAs(pdfPath);
  expect(readFileSync(pdfPath).subarray(0, 5).toString()).toBe("%PDF-");

  // A POST download: it goes through the cookie session and its CSRF token.
  const bundle = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export evidence bundle" }).click();
  const zipPath = testInfo.outputPath("evidence.zip");
  await (await bundle).saveAs(zipPath);

  // The chain of custody checks out with the standalone verifier: no server, no database.
  // execFileSync throws if the verifier exits non-zero, i.e. if any check fails.
  const python = process.env.PYTHON ?? "python";
  const out = execFileSync(python, ["../scripts/verify_receipt.py", zipPath], { encoding: "utf8" });
  expect(out).toContain("manifest seal valid");
  expect(out).toMatch(/chain recomputed: \d+ events/);
  expect(out).not.toContain("FAIL");
});

test("an operator mints an automation token that uploads Test Fires, and drift shows the regression", async ({
  page,
  request,
}) => {
  await signIn(page, "operator");
  const card = page.locator("section").filter({
    has: page.getByRole("heading", { name: "Automation tokens" }),
  });
  await card.getByRole("button", { name: "Create token" }).click();
  const token = (await card.getByTestId("new-token").textContent())?.trim() ?? "";
  expect(token).toMatch(/^jkl_[0-9a-f]{12}_/);

  const engagements = await (await page.request.get("/api/engagements")).json();
  const eid = engagements[0].id as number;
  const auth = { Authorization: `Bearer ${token}` };
  const sample = readFileSync("../fixtures/testfire/graph_signins.json");
  const up = await request.post(`/api/bianca/engagements/${eid}/test-fire?label=ci`, {
    headers: { ...auth, "Content-Type": "application/octet-stream" },
    data: sample,
  });
  expect(up.status()).toBe(201);
  const elsewhere = await request.get("/api/engagements", { headers: auth });
  expect(elsewhere.status()).toBe(403);
  expect((await elsewhere.json()).detail.reason).toBe("token_route_not_allowed");

  // A pipeline change drops the client IP: the next weekly upload shows the regression.
  const parsed = JSON.parse(sample.toString()) as { value: Record<string, unknown>[] };
  const withoutIp = { value: parsed.value.map(({ ipAddress: _dropped, ...row }) => row) };
  const second = await request.post(`/api/bianca/engagements/${eid}/test-fire?label=ci`, {
    headers: { ...auth, "Content-Type": "application/octet-stream" },
    data: Buffer.from(JSON.stringify(withoutIp)),
  });
  expect(second.status()).toBe(201);
  const drift = await request.get(`/api/bianca/engagements/${eid}/test-fire/drift`, {
    headers: auth,
  });
  expect((await drift.json()).status).toBe("regressed");
  await page.getByRole("link", { name: /Bianca/ }).click();
  const panel = page.getByTestId("drift");
  await expect(panel.getByText("regressed").first()).toBeVisible();
  await expect(panel.getByText(/IPAddress/).first()).toBeVisible();

  await page.getByRole("link", { name: /Commission/ }).click();
  await card.getByRole("button", { name: "Revoke" }).first().click();
  await expect(card.getByText("revoked")).toBeVisible();
  const after = await request.get(`/api/bianca/engagements/${eid}/test-fire`, { headers: auth });
  expect(after.status()).toBe(401);
});

test("a lead starts an audit stream; an unreachable SIEM shows as failing, not lost", async ({
  page,
}) => {
  await signIn(page, "lead");
  const card = page.locator("section").filter({
    has: page.getByRole("heading", { name: "Audit streaming" }),
  });
  await card.getByLabel("HTTPS webhook").fill("http://127.0.0.1:9/jackal");
  await card.getByRole("button", { name: "Start streaming" }).click();
  await expect(card.getByText(/^whsec_/)).toBeVisible();
  await card.getByRole("button", { name: "Deliver now" }).click();
  await expect(card.getByText(/Sent 0: failed/)).toBeVisible();
  await expect(card.getByText("failing")).toBeVisible();
  await card.getByRole("button", { name: "Stop" }).click();
  await expect(card.getByText("stopped")).toBeVisible();
});

test("findings become tracked items the team can own; only evidence verifies them", async ({
  page,
}) => {
  await signIn(page, "lead");
  await page.getByRole("link", { name: /The Debrief/ }).click();
  const card = page.locator("section").filter({
    has: page.getByRole("heading", { name: "Remediation tracker" }),
  });
  await card.getByRole("button", { name: "Re-check now" }).click();
  const tracker = card.getByTestId("remediation");
  await expect(tracker).toBeVisible();
  await expect(tracker.getByText(/\d+ open/)).toBeVisible();
  await tracker.getByPlaceholder("owner").first().fill("SOC on call");
  await tracker.getByRole("button", { name: "In progress" }).first().click();
  await expect(tracker.getByText("owner SOC on call")).toBeVisible();
});
