import { afterEach, describe, expect, it, vi } from "vitest";
import { configure, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderApp, warmPages } from "../../../test/render";
import { fakeApi, type Handler } from "../../../test/server";
import { protectRoutes } from "../../../test/protect.fixtures";
import { assetFixture, findingDetail } from "../../../test/find-fixtures";
import { isAccountFinding } from "./AccountFinding";
import { configFrom } from "./ConnectPage";
import type { ExposureMap, PostureAccount, PostureAccountDetail, PostureData, PostureIdentity, PostureIssue, PostureSetup, PostureSuppliers, SupplierGrant } from "./types";

configure({ asyncUtilTimeout: 8000 });
afterEach(() => vi.unstubAllGlobals());
await warmPages("accounts", "findings", "assets");

const at = "2026-12-25T08:00:00Z";

const account = (over: Partial<PostureAccount> = {}): PostureAccount => ({
  id: "acc_1",
  provider: "aws",
  name: "Shop production",
  ref: "123456789012",
  config: { role_arn: "arn:aws:iam::123456789012:role/kestiro-read-only", agent_hosts: { "deploy-agent": ["10.0.0.0/8"] } },
  owner: "platform@example.com",
  code: "",
  project_id: "prj_1",
  every_hours: 24,
  created_at: at,
  last_check_at: at,
  status: "ok",
  last_error: "",
  open: 2,
  checking: false,
  target: "aws:123456789012",
  owned: true,
  ...over,
});

const issue = (over: Partial<PostureIssue> = {}): PostureIssue => ({
  check: "storage-public",
  rule: "cloud.aws.storage-public",
  title: "Storage is open to everyone",
  severity: "high",
  cwe: "CWE-732",
  on: "arn:aws:s3:::shop-exports",
  name: "shop-exports",
  why: "Anyone who finds the address can read what is in it.",
  facts: ["The bucket policy allows everyone to read"],
  fix: ["Turn on Block all public access", "Remove the statement from the policy"],
  owner: "data@example.com",
  area: "storage",
  finding: "KST-4",
  finding_uid: "fnd_4",
  ...over,
});

const detail = (over: Partial<PostureAccountDetail> = {}): PostureAccountDetail => ({
  account: account(),
  taken_at: at,
  resources: 41,
  identities: 12,
  supplier_rights: 3,
  reads: 96,
  issues: [issue(), issue({ check: "key-old", rule: "identity.aws.key-old", title: "Access key is old", severity: "medium", name: "ci-user", on: "arn:ci", why: "Old keys leak.", facts: ["The key is 412 days old"], fix: ["Replace the key"], finding: "KST-5", finding_uid: "fnd_5" })],
  not_read: [{ what: "clusters in eu-west-1", why: "Access was denied" }],
  checks: [{ id: "chk_1", account_id: "acc_1", started_at: at, finished_at: at, status: "ok", calls: 96, found: 2, created: 2, fixed: 0, note: "" }],
  can_try: ["fnd_4"],
  ...over,
});

const setup = (over: Partial<PostureSetup> = {}): PostureSetup => ({
  provider: "aws",
  label: "AWS",
  summary: "Make a role that may only read settings.",
  reads: ["Settings of storage, networks and servers"],
  permissions: ["s3:GetBucketPolicy"],
  steps: [{ text: "Make the role.", copy: [{ label: "AWS command line", text: "aws iam create-role --role-name kestiro-read-only" }] }],
  fields: [
    { name: "account", label: "Account ID", help: "", example: "123456789012", required: true },
    { name: "role_arn", label: "Role", help: "The role you made.", example: "", required: false },
    { name: "external_id", label: "External ID", help: "Must be the same as in the role.", example: "", required: false },
    { name: "regions", label: "Regions", help: "", example: "", required: false },
  ],
  secret: { name: "secret", label: "Access key", help: "Only when you use no profile.", example: "", required: false },
  prove: "To let Kestiro try findings from outside, put the tag kestiro-verify on the role.",
  limits: [],
  external_id: "kst-abc",
  ...over,
});

const person = (over: Partial<PostureIdentity> = {}): PostureIdentity => ({
  id: "u1",
  account_id: "acc_2",
  account_name: "example.com",
  provider: "entra",
  kind: "person",
  name: "Sam Admin",
  email: "sam@example.com",
  active: true,
  admin: true,
  standing: true,
  admin_via: ["Global Administrator"],
  mfa: "none",
  last_active: null,
  unused: true,
  keys: 0,
  oldest_key: null,
  owner: "",
  agent: false,
  issues: [issue({ title: "Administrator without a second sign-in step", name: "Sam Admin", severity: "critical", finding: "KST-9", finding_uid: "fnd_9" })],
  ...over,
});

const grant = (over: Partial<SupplierGrant> = {}): SupplierGrant => ({
  key: "app:1",
  supplier: "Old Vendor",
  app: "Old Vendor Sync",
  kind: "consent",
  scopes: ["Mail.Read", "Files.Read.All"],
  level: "read",
  who: ["sam@example.com"],
  can_expire: true,
  verified: false,
  revoke: "Enterprise applications, Old Vendor Sync, Delete",
  account_id: "acc_2",
  account_name: "example.com",
  provider: "entra",
  first_seen: at,
  last_seen: at,
  broad: "it may read the mail of everybody",
  ...over,
});

const suppliers = (over: Partial<PostureSuppliers> = {}): PostureSuppliers => ({
  suppliers: [
    { name: "Old Vendor", level: "read", accounts: 2, grants: [grant(), grant({ key: "token", app: "Old Vendor token", account_id: "acc_1", account_name: "Shop production", provider: "aws", broad: "", revoke: "Delete the role old-vendor" })], breaches: [{ id: "brc_1", supplier: "Old Vendor", domain: "", title: "Break-in at Old Vendor", source: "you", url: "", detail: "Their notice of 20 December.", added_at: at, added_by: "owner", closed_by: "" }] },
    { name: "Good Vendor", level: "admin", accounts: 1, grants: [grant({ key: "g", supplier: "Good Vendor", app: "Good App", level: "admin" })], breaches: [] },
  ],
  changes: [{ at, account_id: "acc_2", supplier: "Old Vendor", app: "Old Vendor Sync", kind: "added", detail: "may Mail.Read" }],
  breaches: [],
  news_on: true,
  news_source: "Have I Been Pwned (haveibeenpwned.com), CC BY 4.0",
  ...over,
});

const data: PostureData = {
  places: [
    {
      account_id: "acc_1",
      account_name: "Shop production",
      provider: "aws",
      resource: "arn:aws:s3:::shop-exports",
      name: "shop-exports",
      kind: "bucket",
      public: true,
      owner: "",
      hits: [{ resource: "arn:aws:s3:::shop-exports", kind: "email", place: "customers.csv", matches: 48, sampled: 50, example: "a***@example.com", checked_at: at }],
      readers: [{ id: "arn:agent", name: "deploy-agent", kind: "role", level: "read", agent: true, via: "through ReadExports" }],
    },
  ],
  not_searched: [
    { account_id: "acc_3", provider: "gcp", name: "Analytics", ref: "analytics-1", why: "" },
    { account_id: "acc_4", provider: "azure", name: "Archive", ref: "archive-1", why: "no permission to read this" },
  ],
};

const map: ExposureMap = {
  accounts: 2,
  nodes: 9,
  steps: 11,
  kinds: { entries: 1, assets: 4, identities: 3, software: 1, findings: 2, controls: 1, data: 1, critical: 1 },
  paths: [
    { label: "evidence_backed", start: "Internet", target: "orders-db", controls: [], steps: [{ from: "internet", from_name: "Internet", to: "web", to_name: "web-1", text: "Anyone can connect to web-1", proven: true, finding: "KST-4", finding_uid: "fnd_4" }, { from: "web", from_name: "web-1", to: "db", to_name: "orders-db", text: "web-1 can read orders-db", proven: true }] },
    { label: "possible", start: "A stolen password", target: "orders-db", controls: ["Second sign-in step"], steps: [{ from: "pw", from_name: "A stolen password", to: "db", to_name: "orders-db", text: "Sam Admin can read orders-db", proven: false }] },
  ],
  chokes: [{ paths: 2, step: { from: "web", from_name: "web-1", to: "db", to_name: "orders-db", text: "web-1 can read orders-db", proven: true, finding: "KST-6", finding_uid: "fnd_6" } }],
  complete: true,
  assumed: ["orders-db"],
  unknown: [],
  unread: [],
  oldest_at: at,
};

const page = <T,>(items: T[]) => ({ items, next_cursor: null, total: items.length });

const routes = (over: Record<string, Handler | object> = {}) =>
  fakeApi({
    ...protectRoutes(),
    "GET posture/accounts": page([account(), account({ id: "acc_2", provider: "entra", name: "example.com", ref: "9f0e", status: "partial", open: 1, target: "", owned: false })]),
    "GET posture/accounts/acc_1": detail(),
    "GET posture/identities": { ...page([person(), person({ id: "a1", name: "deploy-agent", email: "", kind: "service", agent: true, admin: false, standing: false, mfa: "", unused: false, issues: [] })]), counts: { all: 2, admins: 1, agents: 1 } },
    "GET posture/suppliers": suppliers(),
    "GET posture/data": data,
    "GET posture/map": map,
    "GET posture/setup/aws": setup(),
    ...over,
  });

describe("accounts", () => {
  it("lists the accounts and starts a check with the keyboard", async () => {
    const user = userEvent.setup();
    const api = routes({ "POST posture/accounts/acc_1/check": { status: 202, body: { id: "job_1", kind: "scan", status: "queued", created_at: at } } });
    renderApp("/accounts");
    const table = await screen.findByRole("grid", { name: "Accounts" }).catch(() => screen.findByRole("table", { name: "Accounts" }));
    expect(within(table).getByRole("link", { name: "Shop production" })).toHaveAttribute("href", "/accounts/acc_1");
    expect(within(table).getByText("Partly checked")).toBeInTheDocument();
    const check = within(table).getByRole("button", { name: "Check Shop production now" });
    check.focus();
    await user.keyboard("{Enter}");
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST" && c.path === "posture/accounts/acc_1/check")).toBe(true));
    expect(await screen.findByText("Checking Shop production")).toBeInTheDocument();
    await expectNoAxeViolations();
  });

  it("says what to do when nothing is connected", async () => {
    routes({ "GET posture/accounts": page([]) });
    renderApp("/accounts");
    expect(await screen.findByText("No accounts connected")).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Connect an account" })).toHaveLength(1);
    expect(screen.queryByRole("tab")).not.toBeInTheDocument();
    await expectNoAxeViolations();
  });

  it("shows an error with a way to try again", async () => {
    routes({ "GET posture/accounts": { status: 500, body: { title: "It broke", status: 500, code: "internal" } } });
    renderApp("/accounts");
    expect(await screen.findByText("Could not load the accounts")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /try again|retry/i })).toBeInTheDocument();
  });

  it("says when the person may not see it", async () => {
    routes({ "GET posture/accounts": { status: 403, body: { title: "Not allowed", status: 403, code: "forbidden" } } });
    renderApp("/accounts");
    expect(await screen.findByText("You do not have access to the accounts")).toBeInTheDocument();
  });
});

describe("one account", () => {
  it("shows findings with what was seen and how to repair, and what could not be read", async () => {
    const user = userEvent.setup();
    routes();
    renderApp("/accounts/acc_1");
    const list = await screen.findByRole("list", { name: "Findings of the last check" });
    await user.click(within(list).getByText("Storage is open to everyone"));
    expect(within(list).getByText("The bucket policy allows everyone to read")).toBeVisible();
    expect(within(list).getByRole("link", { name: "Open KST-4" })).toHaveAttribute("href", "/findings/fnd_4");
    expect(screen.getByText("clusters in eu-west-1")).toBeInTheDocument();
    expect(within(list).getAllByRole("button", { name: "Try from outside…", hidden: true })).toHaveLength(1);
    await expectNoAxeViolations();
  });

  it("tries a finding from outside only after the person confirms a production system", async () => {
    const user = userEvent.setup();
    const api = routes({
      "POST posture/findings/fnd_4/prove": (c) =>
        (c.body as { i_own_this_production_system: boolean }).i_own_this_production_system
          ? { body: { finding: "KST-4", confirmed: true, message: "Confirmed: it works from outside, without signing in.", tried: [{ address: "https://shop-exports.s3.amazonaws.com/", open: true, result: "lists the files" }] } }
          : { status: 409, body: { title: "Not now", detail: "This account is in production. Confirm that you own it, then Kestiro tries this from outside.", status: 409, code: "conflict" } },
    });
    renderApp("/accounts/acc_1");
    await user.click(await screen.findByText("Storage is open to everyone"));
    await user.click(screen.getByRole("button", { name: "Try from outside…" }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Try it" }));
    expect(await within(dialog).findByText(/This account is in production/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("checkbox", { name: /This is a production system and I own it/ }));
    await user.click(within(dialog).getByRole("button", { name: "Try it" }));
    expect(await within(dialog).findByText("Confirmed")).toBeInTheDocument();
    expect(within(dialog).getByText("https://shop-exports.s3.amazonaws.com/")).toBeInTheDocument();
    expect(api.calls.filter((c) => c.path.endsWith("/prove")).map((c) => c.body)).toEqual([{ i_own_this_production_system: false }, { i_own_this_production_system: true }]);
    await expectNoAxeViolations();
  });

  it("does not try anything while ownership is not proven", async () => {
    const user = userEvent.setup();
    const api = routes({ "GET posture/accounts/acc_1": detail({ account: account({ owned: false }) }) });
    renderApp("/accounts/acc_1");
    await user.click(await screen.findByText("Storage is open to everyone"));
    await user.click(screen.getByRole("button", { name: "Try from outside…" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Prove first that the account is yours")).toBeInTheDocument();
    const button = within(dialog).getByRole("button", { name: "Try it" });
    expect(button).toHaveAttribute("aria-disabled", "true");
    await user.click(button);
    expect(api.calls.some((c) => c.method === "POST")).toBe(false);
  });

  it("changes settings without losing the ones the form does not show", async () => {
    const user = userEvent.setup();
    const api = routes({ "PUT posture/accounts/acc_1": account() });
    renderApp("/accounts/acc_1");
    await user.click(await screen.findByRole("button", { name: "Settings" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByRole("textbox", { name: /Systems that matter most/ }), "orders-db, billing");
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "PUT")).toBe(true));
    const body = api.calls.find((c) => c.method === "PUT")!.body as { config: object; secret: string };
    expect(body.config).toMatchObject({ role_arn: account().config.role_arn, agent_hosts: account().config.agent_hosts, critical: ["orders-db", "billing"] });
    expect(body.secret).toBe("");
  });

  it("disconnects after a question", async () => {
    const user = userEvent.setup();
    const api = routes({ "DELETE posture/accounts/acc_1": { status: 204 } });
    renderApp("/accounts/acc_1");
    await user.click(await screen.findByRole("button", { name: "Disconnect" }));
    await user.click(await screen.findByRole("button", { name: "Disconnect the account" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "DELETE")).toBe(true));
  });
});

describe("connect", () => {
  it("offers every kind of account", async () => {
    routes();
    renderApp("/accounts/connect");
    const list = await screen.findByRole("list", { name: "Kinds of account" });
    expect(within(list).getAllByRole("link")).toHaveLength(8);
    await expectNoAxeViolations();
  });

  it("shows the texts to copy, keeps one external ID and connects", async () => {
    const user = userEvent.setup();
    const api = routes({
      "POST posture/accounts": { status: 201, body: account({ status: "never" }) },
      "POST posture/accounts/acc_1/check": { status: 202, body: { id: "job_1", kind: "scan", status: "queued", created_at: at } },
    });
    renderApp("/accounts/connect/aws");
    expect(await screen.findByText("aws iam create-role --role-name kestiro-read-only")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("textbox", { name: /External ID/ })).toHaveValue("kst-abc"));
    await user.click(screen.getByRole("button", { name: "Connect" }));
    expect(await screen.findByText("Enter this: account id.")).toBeInTheDocument();
    expect(api.calls.some((c) => c.method === "POST")).toBe(false);
    await expectNoAxeViolations();
    await user.type(screen.getByRole("textbox", { name: /Account ID/ }), "123456789012");
    await waitFor(() => {
      const asked = api.calls.filter((c) => c.path === "posture/setup/aws" && c.query.get("ref") === "123456789012");
      expect(asked.at(-1)?.query.get("external_id")).toBe("kst-abc");
    });
    await user.type(screen.getByRole("textbox", { name: /Regions/ }), "eu-central-1, us-east-1");
    await user.click(screen.getByRole("button", { name: "Connect" }));
    await waitFor(() => expect(api.calls.some((c) => c.path === "posture/accounts/acc_1/check")).toBe(true));
    const body = api.calls.find((c) => c.method === "POST" && c.path === "posture/accounts")!.body;
    expect(body).toMatchObject({ provider: "aws", ref: "123456789012", every_hours: 24, config: { external_id: "kst-abc", regions: ["eu-central-1", "us-east-1"] } });
  });

  it("hides the secret and shows why the vendor refused", async () => {
    const user = userEvent.setup();
    routes({ "POST posture/accounts": { status: 422, body: { title: "Check the form", status: 422, code: "invalid", errors: [{ field: "secret", message: "AWS does not know this key." }] } } });
    renderApp("/accounts/connect/aws");
    const secret = await screen.findByLabelText(/Access key/);
    expect(secret).toHaveAttribute("type", "password");
    await user.type(screen.getByRole("textbox", { name: /Account ID/ }), "123456789012");
    await user.type(secret, "one|two");
    await user.click(screen.getByRole("button", { name: "Connect" }));
    expect(await screen.findByText("AWS does not know this key.")).toBeInTheDocument();
  });

  it("turns the form into settings", () => {
    const f = (name: string) => ({ name, label: name, help: "", example: "", required: false });
    expect(configFrom([f("account"), f("regions"), f("use_cli"), f("client_id")], { account: "x", regions: "a b,c", use_cli: "true", client_id: " id " }, true)).toEqual({ regions: ["a", "b", "c"], use_cli: true, client_id: "id", sample_data: true });
  });
});

describe("the views across accounts", () => {
  it("shows people and programs, filters them and opens one", async () => {
    const user = userEvent.setup();
    const api = routes();
    renderApp("/accounts?tab=people");
    await user.click(await screen.findByRole("button", { name: "Sam Admin" }));
    const sheet = await screen.findByRole("dialog", { name: "Sam Admin" });
    expect(within(sheet).getByText("Global Administrator")).toBeInTheDocument();
    expect(within(sheet).getByText("Administrator without a second sign-in step")).toBeInTheDocument();
    await expectNoAxeViolations();
    await user.keyboard("{Escape}");
    await user.type(screen.getByRole("textbox", { name: /Find by name/ }), "sam");
    await waitFor(() => expect(api.calls.some((c) => c.path === "posture/identities" && c.query.get("q") === "sam")).toBe(true));
  });

  it("lists every right of a company that was broken into, with how to take it away", async () => {
    const user = userEvent.setup();
    const api = routes({ "POST posture/breaches/brc_1/close": { status: 204 }, "POST posture/breaches": { status: 201, body: { id: "brc_2", supplier: "Good Vendor", title: "Break-in at Good Vendor", domain: "", source: "", url: "", detail: "", added_at: at, added_by: "", closed_by: "" } } });
    renderApp("/accounts?tab=companies");
    const rights = await screen.findByRole("list", { name: "Rights of Old Vendor to take away" });
    expect(within(rights).getAllByRole("listitem")).toHaveLength(2);
    expect(within(rights).getByText(/Enterprise applications, Old Vendor Sync, Delete/)).toBeInTheDocument();
    expect(within(rights).getByText(/Delete the role old-vendor/)).toBeInTheDocument();
    await expectNoAxeViolations();
    await user.click(screen.getByRole("button", { name: "Add a break-in" }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Add it" }));
    expect(within(dialog).getByText("Enter the name of the company.")).toBeInTheDocument();
    await user.type(within(dialog).getByLabelText(/^Company/), "Good Vendor");
    await user.click(within(dialog).getByRole("button", { name: "Add it" }));
    await waitFor(() => expect(api.calls.find((c) => c.method === "POST" && c.path === "posture/breaches")?.body).toEqual({ supplier: "Good Vendor" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    await user.click(screen.getByRole("button", { name: "Close" }));
    await user.click(await screen.findByRole("button", { name: "Close the entry" }));
    await waitFor(() => expect(api.calls.some((c) => c.path === "posture/breaches/brc_1/close")).toBe(true));
  });

  it("shows where personal data is and which agents reach it, masked", async () => {
    routes();
    renderApp("/accounts?tab=data");
    const places = await screen.findByRole("list", { name: "Places with sensitive data" });
    expect(within(places).getByText("Open to everyone")).toBeInTheDocument();
    expect(within(places).getByText("1 AI agent can reach it")).toBeInTheDocument();
    expect(within(places).getByText("a***@example.com")).toBeInTheDocument();
    expect(within(places).getByText("E-mail addresses")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Analytics" })).toHaveAttribute("href", "/accounts/acc_3");
    await expectNoAxeViolations();
  });

  it("shows the paths in plain words and says which are proven", async () => {
    routes();
    renderApp("/accounts?tab=paths", "light");
    const paths = await screen.findByRole("list", { name: "Attack paths" });
    expect(within(paths).getByText("Proven")).toBeInTheDocument();
    expect(within(paths).getByText("Possible")).toBeInTheDocument();
    expect(within(paths).getByText("Anyone can connect to web-1")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "KST-6" })).toHaveAttribute("href", "/findings/fnd_6");
    expect(screen.getByText(/Kestiro took orders-db/)).toBeInTheDocument();
    await expectNoAxeViolations();
  });
});

describe("a search that did not see everything", () => {
  it("never says that nothing is there", async () => {
    routes({ "GET posture/data": { body: { places: [], not_searched: [{ account_id: "acc_4", provider: "azure", name: "Archive", ref: "archive-1", why: "no permission to read this" }] } } });
    renderApp("/accounts?tab=data");
    expect(within(await screen.findByRole("list", { name: "Not searched completely" })).getByText(/no permission to read this/)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Nothing found in what could be searched" })).toBeInTheDocument();
    expect(screen.queryByText("No sensitive data found")).not.toBeInTheDocument();
    await expectNoAxeViolations();
  });
});

describe("a finding about a connected account", () => {
  const finding = (over = {}) => findingDetail({ uid: "fnd_4", id: "KST-4", rule_id: "cloud.aws.storage-public", title: "Storage is open to everyone", label: "likely", proof: null, evidence: null, evidence_ref: undefined, data_flow: [], ...over });
  const about = (over: Record<string, unknown> = {}) => routes({ "GET findings/fnd_4": { body: finding() }, "GET posture/findings/fnd_4": { body: { account: account(), issue: issue(), can_try: true } }, ...over });

  it("knows these findings by their rule", () => {
    expect(isAccountFinding("cloud.aws.storage-public")).toBe(true);
    expect(isAccountFinding("signal.okta.mfa-fatigue")).toBe(true);
    expect(isAccountFinding("cloud.terraform.open-bucket")).toBe(false);
    expect(isAccountFinding("js.sql-injection")).toBe(false);
  });

  it("shows the account and what was seen, and is tried from outside instead of run", async () => {
    const user = userEvent.setup();
    const api = about({ "POST posture/findings/fnd_4/prove": { body: { finding: "KST-4", confirmed: false, tried: [{ address: "https://shop-uploads.example.com/", open: false, result: "access was refused" }], message: "It did not work from this computer." } } });
    renderApp("/findings/fnd_4");
    expect(await screen.findByRole("link", { name: "Shop production" })).toHaveAttribute("href", "/accounts/acc_1");
    expect(within(screen.getByRole("list", { name: "What Kestiro saw" })).getByText("The bucket policy allows everyone to read")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Verify" })).not.toBeInTheDocument();
    await expectNoAxeViolations();
    await user.click(screen.getByRole("button", { name: "Try from outside…" }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("checkbox"));
    await user.click(within(dialog).getByRole("button", { name: /^Try/ }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST" && c.path === "posture/findings/fnd_4/prove")).toBe(true));
    expect(await within(dialog).findByText("Not reproduced")).toBeInTheDocument();
    expect(within(dialog).getByRole("list", { name: "What was tried" })).toHaveTextContent("https://shop-uploads.example.com/: access was refused");
  });

  it("says when the account is gone", async () => {
    about({ "GET posture/findings/fnd_4": { status: 404, body: { title: "Not found", status: 404 } } });
    renderApp("/findings/fnd_4");
    expect(await screen.findByText(/no longer connected/)).toBeInTheDocument();
  });
});

describe("a cloud account under Assets", () => {
  it("explains the proof by cloud role and checks it", async () => {
    const user = userEvent.setup();
    const a = assetFixture({ kind: "cloud_account", value: "aws:123456789012", dns_names: [], verify_file_url: undefined });
    const api = routes({ "GET assets/ast_1": { body: a }, "POST assets/ast_1/verify": { body: { asset: a, verified: false, tried: ["Cloud role"], problems: ["The mark was not found."] } } });
    renderApp("/assets/ast_1");
    expect(await screen.findByText(setup().prove!)).toBeInTheDocument();
    expect(screen.getByText("kestiro assets verify aws:123456789012 --method cloud")).toBeInTheDocument();
    await expectNoAxeViolations();
    await user.click(screen.getByRole("button", { name: "Verify" }));
    await waitFor(() => expect(api.calls.find((c) => c.path === "assets/ast_1/verify")?.body).toEqual({ method: "cloud" }));
    expect(await screen.findByText("The mark was not found.")).toBeInTheDocument();
  });
});
