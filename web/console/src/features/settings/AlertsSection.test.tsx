import { describe, expect, it } from "vitest";
import { configure, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderApp } from "../../../test/render";
import { fakeApi, type Call } from "../../../test/server";
import { approvalFixture, protectRoutes } from "../../../test/protect.fixtures";
import type { AlertChannel, Alerts, AlertSent } from "./alertsApi";

configure({ asyncUtilTimeout: 5000 });

// Test values for the fake API only; the page never invents data.
const categories = [
  { id: "approvals", label: "Approvals", about: "An agent or Kestiro waits for your answer.", default: true },
  { id: "jobs", label: "Scheduled jobs", about: "A scheduled job failed or was paused.", default: true },
  { id: "fixes", label: "Fixes", about: "A fix pull request was opened.", default: false },
];
const slack: AlertChannel = {
  id: "slack",
  kind: "slack",
  kind_label: "Slack",
  name: "Slack",
  enabled: true,
  categories: ["approvals"],
  ignore_quiet: false,
  settings: {},
  from_file: false,
  last_delivery: { event_type: "guard.approval_requested", ok: false, error: "Slack answered 404: channel_not_found", at: "2026-12-24T10:00:00Z" },
};
const base: Alerts = {
  channels: [slack],
  rules: {
    quiet: { enabled: false, from: "22:00", to: "07:00", hold_urgent: false },
    group_seconds: 60,
    max_per_minute: 6,
    reminder_minutes: 5,
    due_days: { critical: 7, high: 30, medium: 90, low: 0 },
  },
  categories,
  people: [{ name: "Dana", email: "dana@example.com", slack_team: "T012AB3CD", slack_user: "U012AB3CD", roles: ["dba"] }],
  waiting: 0,
};
const sent: AlertSent[] = [
  { channel: "slack", channel_name: "Slack", event_type: "guard.approval_requested", title: "Approve or deny: Refund", ok: true, waiting: false, attempts: 1, at: "2026-12-24T10:00:00Z" },
  { channel: "email", channel_name: "Email", event_type: "approval.reminder", ok: false, waiting: false, attempts: 5, error: "the mail server refused the message", at: "2026-12-24T10:05:00Z" },
];

function routes(over: Record<string, unknown> = {}) {
  return protectRoutes({ "GET alerts": { body: base }, "GET alerts/sent": { items: sent }, ...over });
}

describe("Settings: alerts", () => {
  it.each(["dark", "light"] as const)("shows channels, people, rules and what was sent, in words (%s)", async (theme) => {
    fakeApi(routes());
    renderApp("/settings?section=alerts", theme);
    const list = await screen.findByRole("list", { name: "Alert channels" });
    expect(within(list).getByRole("switch", { name: "Send alerts to Slack" })).toBeChecked();
    expect(within(list).getByText(/Last message failed.*Approval needed\. Slack answered 404/)).toBeInTheDocument();
    expect(within(screen.getByRole("list", { name: "People who may answer" })).getByText(/answers for dba/)).toBeInTheDocument();
    const last = await screen.findByRole("list", { name: "Last messages" });
    expect(within(last).getByText(/\. The mail server refused the message\./)).toBeInTheDocument();
    await expectNoAxeViolations();
  });

  it("says plainly that nobody is told while there is no channel", async () => {
    fakeApi(routes({ "GET alerts": { body: { ...base, channels: [], people: [] } }, "GET alerts/sent": { items: [] } }));
    renderApp("/settings?section=alerts");
    expect(await screen.findByRole("heading", { name: "Nobody is told yet" })).toBeInTheDocument();
    expect(screen.getByText("kestiro alerts add slack")).toBeInTheDocument();
    expect(await screen.findByText("No message was sent yet.")).toBeInTheDocument();
  });

  it("adds a webhook, shows its signing secret once, and never shows a pasted secret", async () => {
    const hook = { ...slack, id: "webhook", kind: "webhook", kind_label: "Webhook", name: "Webhook", last_delivery: undefined };
    const api = fakeApi(routes({ "POST alerts/channels": { status: 201, body: { channel: hook, signing_secret: "whsec_shown_once" } } }));
    renderApp("/settings?section=alerts");
    await userEvent.click(await screen.findByRole("button", { name: "Add a channel" }));
    const sheet = await screen.findByRole("dialog");
    expect(within(sheet).getByLabelText(/^Webhook address/)).toHaveAttribute("type", "password");
    await userEvent.click(within(sheet).getByRole("combobox", { name: /Kind/ }));
    await userEvent.click(await screen.findByRole("option", { name: /^Webhook/ }));
    await userEvent.type(within(sheet).getByLabelText(/^Address/), "https://example.com/kestiro");
    await userEvent.click(within(sheet).getByRole("checkbox", { name: /^Scheduled jobs/ }));
    await userEvent.click(within(sheet).getByRole("button", { name: "Add channel" }));
    expect(await screen.findByText(/whsec_shown_once/)).toBeInTheDocument();
    const body = api.calls.find((c) => c.method === "POST" && c.path === "alerts/channels")!.body;
    expect(body).toEqual({ kind: "webhook", categories: ["approvals"], ignore_quiet: false, settings: { url: "https://example.com/kestiro" } });
  });

  it("asks for what each kind needs, and keeps the server's reason on the form", async () => {
    fakeApi(routes({ "POST alerts/channels": { status: 422, body: { title: "Some values need attention", status: 422, code: "invalid", detail: "Give the address of the mail server." } } }));
    renderApp("/settings?section=alerts");
    await userEvent.click(await screen.findByRole("button", { name: "Add a channel" }));
    const sheet = await screen.findByRole("dialog");
    const kind = async (name: RegExp) => {
      await userEvent.click(within(sheet).getByRole("combobox", { name: /Kind/ }));
      await userEvent.click(await screen.findByRole("option", { name }));
      await waitFor(() => expect(screen.queryByRole("option")).toBeNull());
    };
    await kind(/^Slack with buttons/);
    expect(within(sheet).getByLabelText(/^Bot token/)).toBeInTheDocument();
    expect(within(sheet).getByLabelText(/^App-level token/)).toBeInTheDocument();
    expect(within(sheet).getByText(/approved only here/)).toBeInTheDocument();
    await kind(/^PagerDuty/);
    expect(within(sheet).getByLabelText(/^Integration key/)).toBeInTheDocument();
    await kind(/^Email/);
    expect(within(sheet).getByLabelText(/^Mail server/)).toBeInTheDocument();
    await expectNoAxeViolations();
    await userEvent.click(within(sheet).getByRole("button", { name: "Add channel" }));
    expect(await within(sheet).findByText("Give the address of the mail server.")).toBeInTheDocument();
  });

  it("sends a test and says when it did not arrive", async () => {
    fakeApi(routes({ "POST alerts/channels/slack/test": { body: { ok: false, message: "The test alert was not accepted: channel_not_found" } } }));
    renderApp("/settings?section=alerts");
    await userEvent.click(await screen.findByRole("button", { name: "Send a test to Slack" }));
    expect(await screen.findByText("The test to Slack failed")).toBeInTheDocument();
    expect(screen.getByText(/^The test alert was not accepted/)).toBeInTheDocument();
  });

  it("saves quiet hours and warns what holding urgent alerts back means", async () => {
    const api = fakeApi(routes({ "PUT alerts/rules": (c: Call) => ({ body: c.body }) }));
    renderApp("/settings?section=alerts");
    const form = await screen.findByRole("form", { name: "When alerts are sent" });
    expect(within(form).getByRole("button", { name: "Save" })).toHaveAttribute("aria-disabled", "true");
    await userEvent.click(within(form).getByRole("switch", { name: "Quiet hours" }));
    expect(within(form).getByText(/denied before anyone hears of it/)).toBeInTheDocument();
    await userEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "PUT" && c.path === "alerts/rules")).toBe(true));
    expect(api.calls.find((c) => c.method === "PUT")!.body).toEqual({ ...base.rules, quiet: { ...base.rules.quiet, enabled: true } });
  });

  it("adds a person who may answer", async () => {
    const api = fakeApi(routes({ "PUT alerts/people/Sam": (c: Call) => ({ body: { name: "Sam", ...(c.body as object) } }) }));
    renderApp("/settings?section=alerts");
    await userEvent.click(await screen.findByRole("button", { name: "Add a person" }));
    const sheet = await screen.findByRole("dialog");
    await userEvent.type(within(sheet).getByLabelText(/^Name/), "Sam");
    await userEvent.type(within(sheet).getByLabelText(/^Email/), "sam@example.com");
    await userEvent.type(within(sheet).getByLabelText(/^Roles/), "dba, sre");
    await userEvent.click(within(sheet).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.calls.some((c) => c.path === "alerts/people/Sam")).toBe(true));
    expect(api.calls.find((c) => c.path === "alerts/people/Sam")!.body).toEqual({ email: "sam@example.com", roles: ["dba", "sre"] });
  });

  it("shows who was told about an approval, and says so when nobody was", async () => {
    const api = fakeApi(routes({ "GET approvals/apr_1": approvalFixture() }));
    const r = renderApp("/approvals/apr_1");
    const list = await screen.findByRole("list", { name: "Alerts about this approval" });
    expect(within(list).getByText("Approval needed")).toBeInTheDocument();
    expect(within(list).getByText("Reminder before the time ran out")).toBeInTheDocument();
    expect(api.calls.find((c) => c.path === "alerts/sent")!.query.get("approval_id")).toBe("apr_1");
    await expectNoAxeViolations();
    r.unmount();
    fakeApi(routes({ "GET approvals/apr_1": approvalFixture(), "GET alerts/sent": { items: [] } }));
    renderApp("/approvals/apr_1");
    expect(await screen.findByRole("link", { name: "Choose where alerts go" })).toHaveAttribute("href", "/settings?section=alerts");
  });
});
