import * as React from "react";
import { api, ApiError, isApiError } from "./client";
import type { Approval, ApprovalConfirmation, ConfirmDevice, ConfirmDevices, ConfirmDeviceStart, DeviceConfirmation } from "./types";

/**
 * Device confirmation (docs/api/fragments/devices.openapi.yaml). Recoveries, money, raises, new
 * devices and lifting a stop need the person's fingerprint, face or PIN. The local API answers
 * those calls with 403 `device_confirmation` and the request to confirm; `confirmWithDevice` asks
 * the person (DeviceConfirmHost shows the dialog) and sends the call again.
 */

const enc = encodeURIComponent;

export const confirmDevices = {
  list: (signal?: AbortSignal) => api.get<ConfirmDevices>("confirm-devices", undefined, { signal }),
  start: () => api.post<ConfirmDeviceStart>("confirm-devices/start", {}),
  add: (body: NewDevice, approvalId?: string) => api.post<ConfirmDevice>("confirm-devices", { ...body, approval_id: approvalId }),
  remove: (id: string, approvalId?: string) => api.del(`confirm-devices/${enc(id)}`, { query: { approval_id: approvalId } }),
  request: (approvalId: string, signal?: AbortSignal) => api.get<ApprovalConfirmation>(`approvals/${enc(approvalId)}/confirmation`, undefined, { signal }),
  approve: (approvalId: string, confirmation: DeviceConfirmation, reason?: string) =>
    api.post<Approval>(`approvals/${enc(approvalId)}/decide`, { decision: "approve", reason, confirmation }),
  drop: (approvalId: string) => api.post<Approval>(`approvals/${enc(approvalId)}/decide`, { decision: "deny", reason: "Not confirmed" }),
};

export interface NewDevice {
  label: string;
  challenge: string;
  attestation: string;
  client_data: string;
}

/* ------------------------------------------------------------------ asking the person */

export interface DeviceAsk {
  approvalId: string;
  reason?: string;
  done: () => void;
  cancel: (why?: { title: string; detail?: string }) => void;
}

let current: DeviceAsk | null = null;
let hosts = 0;
const listeners = new Set<() => void>();
const set = (a: DeviceAsk | null) => {
  current = a;
  listeners.forEach((l) => l());
};
const subscribe = (l: () => void) => {
  listeners.add(l);
  return () => listeners.delete(l);
};

/** The open question, for DeviceConfirmHost. */
export function useDeviceAsk(): DeviceAsk | null {
  React.useEffect(() => {
    hosts++;
    return () => {
      if (--hosts === 0) current?.cancel();
    };
  }, []);
  return React.useSyncExternalStore(subscribe, () => current);
}

function needsDevice(e: unknown): e is ApiError & { problem: { approval_id: string } } {
  return isApiError(e) && e.problem.code === "device_confirmation" && !!e.problem.approval_id;
}

function ask(e: ApiError & { problem: { approval_id: string } }, reason?: string): Promise<void> {
  if (hosts === 0) return Promise.reject(e);
  current?.cancel();
  return new Promise((resolve, reject) => {
    const a: DeviceAsk = {
      approvalId: e.problem.approval_id,
      reason,
      done: () => {
        if (current === a) set(null);
        resolve();
      },
      cancel: (why = { title: "Not confirmed", detail: "Nothing was changed." }) => {
        if (current === a) set(null);
        reject(new ApiError("aborted", { ...why, status: 0, code: "not_confirmed" }));
      },
    };
    set(a);
  });
}

/** Runs a call that may need the person's device, and runs it again once they confirmed. */
export async function confirmWithDevice<T>(run: (approvalId?: string) => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (e) {
    if (!needsDevice(e)) throw e;
    const id = e.problem.approval_id;
    try {
      await ask(e);
    } catch (no) {
      // The request was made for this call only. It would end by itself; this clears it now.
      if (no !== e) await confirmDevices.drop(id).catch(() => undefined);
      throw no;
    }
    return run(id);
  }
}

/** Approves a request, with the person's device when it needs one. */
export async function approveWithDevice(id: string, decide: () => Promise<Approval>, reason?: string): Promise<Approval> {
  try {
    return await decide();
  } catch (e) {
    if (!needsDevice(e)) throw e;
    await ask(e, reason);
    return api.get<Approval>(`approvals/${enc(id)}`);
  }
}

/* ------------------------------------------------------------------ the browser's passkeys */

const bytes = (b64: string): Uint8Array<ArrayBuffer> => Uint8Array.from(atob(b64.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const base64 = (b: ArrayBuffer) => {
  let s = "";
  for (const x of new Uint8Array(b)) s += String.fromCharCode(x);
  return btoa(s);
};

/** Browsers offer passkeys on localhost only, not on 127.0.0.1. */
export function passkeysHere(): boolean {
  return typeof window.PublicKeyCredential === "function" && window.location.hostname === "localhost";
}

/** "Chrome on Windows", to tell devices apart in the list. */
export function thisBrowser(ua = navigator.userAgent): string {
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "This browser";
  const os = /Windows/.test(ua) ? "Windows" : /Mac OS X/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
  return os ? `${browser} on ${os}` : browser;
}

const WAIT_MS = 2 * 60_000;

/** Asks the browser for a new passkey and gives it to Kestiro. */
export async function addThisDevice(): Promise<ConfirmDevice> {
  const s = await confirmDevices.start();
  const cred = (await navigator.credentials.create({
    publicKey: {
      challenge: bytes(s.challenge),
      rp: { id: s.site_id, name: "Kestiro" },
      user: { id: bytes(s.person_id), name: s.person, displayName: s.person },
      pubKeyCredParams: [-7, -8, -257].map((alg) => ({ type: "public-key" as const, alg })),
      authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
      excludeCredentials: s.exclude.map((id) => ({ type: "public-key" as const, id: bytes(id) })),
      attestation: "none",
      timeout: WAIT_MS,
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new DOMException("no answer", "NotAllowedError");
  const r = cred.response as AuthenticatorAttestationResponse;
  const body: NewDevice = { label: thisBrowser(), challenge: s.challenge, attestation: base64(r.attestationObject), client_data: base64(r.clientDataJSON) };
  return confirmWithDevice((approvalId) => confirmDevices.add(body, approvalId));
}

/** Asks for the person's fingerprint, face or PIN and approves exactly this request. */
export async function confirmRequest(c: ApprovalConfirmation, reason?: string): Promise<Approval> {
  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: bytes(c.challenge),
      rpId: c.site_id,
      allowCredentials: c.devices.filter((d) => d.kind === "passkey").map((d) => ({ type: "public-key" as const, id: bytes(d.id) })),
      userVerification: "required",
      timeout: WAIT_MS,
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new DOMException("no answer", "NotAllowedError");
  const r = cred.response as AuthenticatorAssertionResponse;
  return confirmDevices.approve(
    c.approval_id,
    { device_id: cred.id, client_data: base64(r.clientDataJSON), authenticator_data: base64(r.authenticatorData), signature: base64(r.signature) },
    reason,
  );
}

/** Plain words for what went wrong between the browser and the person's device. */
export function deviceProblem(e: unknown): string {
  if (isApiError(e)) return e.problem.detail ? `${e.problem.title}. ${e.problem.detail}` : e.problem.title;
  const name = e instanceof DOMException ? e.name : "";
  if (name === "InvalidStateError") return "This device is already set up. Confirm with it.";
  if (name === "NotAllowedError") return "The browser got no answer from your device. Try again.";
  if (name === "NotSupportedError" || name === "ConstraintError") return "This device has no fingerprint, face or PIN set up. Set one up in its settings, or use another way below.";
  return "The browser could not ask your device. Try another way below.";
}
