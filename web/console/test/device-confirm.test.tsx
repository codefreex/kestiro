import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { confirmWithDevice, thisBrowser } from "../src/api/deviceConfirm";
import { api } from "../src/api";
import type { ApprovalConfirmation, ConfirmDevice } from "../src/api/types";
import { expectNoAxeViolations, renderApp, renderWithProviders } from "./render";
import { fakeApi, type Handler } from "./server";
import { killOff, page, prefsFixture, statusFixture } from "./fixtures";

// GAP-077 in the console: lifting a stop, a recovery and the other important approvals wait for the
// person's fingerprint, face or PIN. The browser's passkey calls are faked here; the Go tests check
// real signatures and the browser run uses a real (virtual) authenticator.

const laptop: ConfirmDevice = { id: "AQID", kind: "passkey", label: "Chrome on Windows", added_at: "2026-12-20T09:00:00Z" };
const buf = (...n: number[]) => new Uint8Array(n).buffer;

function confirmation(over: Partial<ApprovalConfirmation> = {}): ApprovalConfirmation {
  return {
    approval_id: "apr_1",
    title: "Let agent billing-bot run again",
    state: "pending",
    needed: true,
    command: "kestiro guard approvals approve apr_1",
    challenge: btoa("the exact action"),
    site_id: "localhost",
    address: "http://localhost:7420",
    devices: [laptop],
    expires_at: "2099-01-01T00:00:00Z",
    ...over,
  };
}

const refused = { status: 403, body: { title: "Confirm this on your device", status: 403, code: "device_confirmation", approval_id: "apr_1" } };
const create = vi.fn();
const get = vi.fn();

beforeEach(() => {
  vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
  Object.defineProperty(navigator, "credentials", { configurable: true, value: { create, get } });
  get.mockResolvedValue({ id: "AQID", response: { clientDataJSON: buf(1), authenticatorData: buf(2), signature: buf(251, 255) } });
  create.mockResolvedValue({ id: "AQID", response: { clientDataJSON: buf(3), attestationObject: buf(4) } });
});
afterEach(() => {
  create.mockReset();
  get.mockReset();
});

/** A page with one action that needs the device. */
function setup(routes: Record<string, Handler | object>) {
  const outcome = { value: undefined as unknown, error: undefined as unknown };
  const calls = fakeApi({
    "POST thing": (c: { body: unknown }) => ((c.body as { approval_id?: string }).approval_id === "apr_1" ? { body: { ok: true } } : refused),
    "GET approvals/apr_1/confirmation": confirmation(),
    "POST approvals/apr_1/decide": { body: { id: "apr_1", state: "approved" } },
    ...routes,
  }).calls;
  renderWithProviders(
    <button
      type="button"
      onClick={() =>
        void confirmWithDevice((approval_id) => api.post("thing", { approval_id })).then(
          (v) => (outcome.value = v),
          (e) => (outcome.error = e),
        )
      }
    >
      Do it
    </button>,
  );
  return { calls, outcome };
}

describe("REQ_GAP077 device confirmation in the console", () => {
  it("asks for the device, signs this request and then does the action", async () => {
    const { calls, outcome } = setup({});
    await userEvent.click(screen.getByRole("button", { name: "Do it" }));
    const dialog = await screen.findByRole("dialog", { name: "Confirm it is you" });
    expect(await within(dialog).findByText("Let agent billing-bot run again")).toBeInTheDocument();
    expect(calls.filter((c) => c.path === "thing")).toHaveLength(1);
    await expectNoAxeViolations();
    await userEvent.click(within(dialog).getByRole("button", { name: "Confirm" }));
    await waitFor(() => expect(outcome.value).toEqual({ ok: true }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    const asked = get.mock.calls[0]![0].publicKey;
    expect(new TextDecoder().decode(asked.challenge)).toBe("the exact action");
    expect(asked).toMatchObject({ rpId: "localhost", userVerification: "required" });
    expect(calls.find((c) => c.path === "approvals/apr_1/decide")!.body).toEqual({
      decision: "approve",
      confirmation: { device_id: "AQID", client_data: "AQ==", authenticator_data: "Ag==", signature: "+/8=" },
    });
  });

  it("sets up the first device in the same window", async () => {
    let devices: ConfirmDevice[] = [];
    const { outcome, calls } = setup({
      "GET approvals/apr_1/confirmation": () => ({ body: confirmation({ devices }) }),
      "POST confirm-devices/start": { challenge: btoa("new"), site_id: "localhost", person_id: btoa("kestiro:pat"), person: "pat", exclude: [] },
      "POST confirm-devices": () => {
        devices = [laptop];
        return { status: 201, body: laptop };
      },
    });
    await userEvent.click(screen.getByRole("button", { name: "Do it" }));
    await userEvent.click(await screen.findByRole("button", { name: "Set up this device" }));
    expect(await screen.findByText("This device is set up. Now confirm the action.")).toBeInTheDocument();
    expect(create.mock.calls[0]![0].publicKey).toMatchObject({ rp: { id: "localhost" }, attestation: "none", authenticatorSelection: { userVerification: "required" } });
    expect(calls.find((c) => c.method === "POST" && c.path === "confirm-devices")!.body).toMatchObject({ challenge: btoa("new"), attestation: "BA==", client_data: "Aw==" });
    await userEvent.click(screen.getByRole("button", { name: "Confirm" }));
    await waitFor(() => expect(outcome.value).toEqual({ ok: true }));
  });

  it("closing it changes nothing and withdraws the request", async () => {
    const { calls, outcome } = setup({});
    await userEvent.click(screen.getByRole("button", { name: "Do it" }));
    await screen.findByText("Let agent billing-bot run again");
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(outcome.error).toMatchObject({ problem: { title: "Not confirmed" } }));
    expect(calls.filter((c) => c.path === "thing")).toHaveLength(1);
    expect(calls.find((c) => c.path === "approvals/apr_1/decide")!.body).toEqual({ decision: "deny", reason: "Not confirmed" });
  });

  it("stays open when the device gives no answer, and says so", async () => {
    get.mockRejectedValueOnce(new DOMException("timed out", "NotAllowedError"));
    const { outcome } = setup({});
    await userEvent.click(screen.getByRole("button", { name: "Do it" }));
    await userEvent.click(await screen.findByRole("button", { name: "Confirm" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The browser got no answer from your device. Try again.");
    await userEvent.click(screen.getByRole("button", { name: "Confirm" }));
    await waitFor(() => expect(outcome.value).toEqual({ ok: true }));
  });

  it("finishes when a trusted phone or a terminal answered", async () => {
    let state: ApprovalConfirmation["state"] = "pending";
    const { outcome } = setup({ "GET approvals/apr_1/confirmation": () => ({ body: confirmation({ state }) }) });
    await userEvent.click(screen.getByRole("button", { name: "Do it" }));
    await screen.findByText("Let agent billing-bot run again");
    expect(screen.getByText("kestiro guard approvals approve apr_1")).toBeInTheDocument();
    state = "approved";
    await waitFor(() => expect(outcome.value).toEqual({ ok: true }), { timeout: 5_000 });
    expect(get).not.toHaveBeenCalled();
  });

  it("says where to go when the browser cannot ask here", async () => {
    vi.stubGlobal("PublicKeyCredential", undefined);
    setup({});
    await userEvent.click(screen.getByRole("button", { name: "Do it" }));
    expect(await screen.findByText("http://localhost:7420")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Confirm" })).not.toBeInTheDocument();
    expect(screen.getByText("kestiro guard approvals approve apr_1")).toBeInTheDocument();
  });

  it("explains that a device added after a reset works later", async () => {
    setup({ "GET approvals/apr_1/confirmation": confirmation({ devices: [{ ...laptop, works_from: "2099-01-01T00:00:00Z" }] }) });
    await userEvent.click(screen.getByRole("button", { name: "Do it" }));
    expect(await screen.findByText("Your new device does not work yet")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Confirm" })).not.toBeInTheDocument();
  });

  it("lists devices in Settings, warns about a single one and removes with a confirmation", async () => {
    let devices = [laptop];
    const base = { "GET status": statusFixture(), "GET guard/kill": killOff, "GET events": page([]), "GET settings/preferences": prefsFixture };
    const { calls } = fakeApi({
      ...base,
      "GET confirm-devices": () => ({ body: { items: devices, address: "http://localhost:7420" } }),
      "DELETE confirm-devices/AQID": (c: { query: URLSearchParams }) => {
        if (c.query.get("approval_id") !== "apr_1") return refused;
        devices = [];
        return { status: 204 };
      },
      "GET approvals/apr_1/confirmation": confirmation({ title: "Remove Chrome on Windows" }),
      "POST approvals/apr_1/decide": { body: { id: "apr_1", state: "approved" } },
    });
    renderApp("/settings?section=confirming");
    const list = await screen.findByRole("list", { name: "Devices that can confirm" });
    expect(within(list).getByText("Chrome on Windows")).toBeInTheDocument();
    expect(screen.getByText("Only one device can confirm for you")).toBeInTheDocument();
    await expectNoAxeViolations();
    await userEvent.click(within(list).getByRole("button", { name: "Remove Chrome on Windows" }));
    await userEvent.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Remove" }));
    await userEvent.click(await screen.findByRole("button", { name: "Confirm" }));
    expect(await screen.findByText("No device set up")).toBeInTheDocument();
    expect(calls.filter((c) => c.method === "DELETE")).toHaveLength(2);
  });

  it("names this browser", () => {
    expect(thisBrowser("Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/149.0 Safari/537.36")).toBe("Chrome on Windows");
    expect(thisBrowser("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605 Version/18 Safari/605")).toBe("Safari on macOS");
  });
});
