import { existsSync, readFileSync } from "node:fs";
import { expect, request, test as setup } from "@playwright/test";
import { authFile, stack } from "./env";
import { watch } from "./helpers";

/** The session secret the console page kept in its storage (sent as X-Kestiro-Session). */
function savedSecret(address: string): string | undefined {
  const state = JSON.parse(readFileSync(authFile, "utf8")) as { origins?: { origin: string; localStorage: { name: string; value: string }[] }[] };
  return state.origins?.find((o) => o.origin === address)?.localStorage.find((e) => e.name === "kestiro.session")?.value;
}

/** True when the session saved by an earlier run against this same console still works. */
async function savedSessionWorks(address: string): Promise<boolean> {
  if (!existsSync(authFile)) return false;
  const secret = savedSecret(address);
  if (!secret) return false;
  const ctx = await request.newContext({ baseURL: address, storageState: authFile, extraHTTPHeaders: { "X-Kestiro-Session": secret } });
  try {
    const r = await ctx.get("/api/v1/findings?limit=1");
    return r.status() === 200;
  } finally {
    await ctx.dispose();
  }
}

// Signs in the way a person does: opens the one-time link `kestiro ui` printed. The session cookie is
// saved for the other tests. The link must not work a second time.
setup("sign in through the one-time link from kestiro ui", async ({ page, browser }) => {
  const s = stack();
  if (await savedSessionWorks(s.address)) {
    setup.info().annotations.push({ type: "note", description: "The link was used by an earlier run against this console; reusing its session." });
  } else {
    const w = watch(page);
    await page.goto(s.signInUrl);
    // The link lands on Findings, the default view of the workspace.
    await expect(page).toHaveURL(`${s.address}/findings`);
    await expect(page.getByRole("heading", { level: 1, name: "Findings" })).toBeVisible();
    // The token is removed from the address bar.
    expect(page.url()).not.toContain("token=");
    const cookies = await page.context().cookies();
    const session = cookies.find((c) => c.httpOnly && c.sameSite === "Strict");
    expect(session, "an HttpOnly, SameSite=Strict session cookie").toBeTruthy();
    // The cookie name carries the port, so two consoles do not replace each other's session.
    expect(session?.name).toBe(`kestiro_session_${new URL(s.address).port}`);
    await page.context().storageState({ path: authFile });
    // The cookie alone (what another program on 127.0.0.1 would receive) does not open the API.
    const cookieOnly = await request.newContext({ baseURL: s.address, storageState: authFile });
    expect((await cookieOnly.get("/api/v1/findings?limit=1")).status()).toBe(401);
    await cookieOnly.dispose();
    expect(w.problems()).toEqual([]);
    await page.context().storageState({ path: authFile });
  }

  // A second browser cannot reuse the link.
  const other = await browser.newContext();
  const p2 = await other.newPage();
  const w2 = watch(p2, ["POST /api/v1/auth/session", "GET /api/v1/"]);
  await p2.goto(s.signInUrl);
  await expect(p2.getByRole("heading", { name: "Open the link from kestiro ui" })).toBeVisible();
  await expect(p2.getByText(/expired or was already used/)).toBeVisible();
  // Without the cookie no page shows data.
  await p2.goto(`${s.address}/findings`);
  await expect(p2.getByRole("heading", { name: "Open the link from kestiro ui" })).toBeVisible();
  expect(w2.problems()).toEqual([]);
  await other.close();
});
