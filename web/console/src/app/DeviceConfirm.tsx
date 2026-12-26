import * as React from "react";
import { Banner, Button, CodeBlock, Dialog, LoadingState } from "@kestiro/ui";
import { useQuery } from "@tanstack/react-query";
import { Fingerprint, ShieldCheck } from "lucide-react";
import { describeError } from "../api";
import { addThisDevice, confirmDevices, confirmRequest, deviceProblem, passkeysHere, useDeviceAsk, type DeviceAsk } from "../api/deviceConfirm";
import type { ConfirmDevice } from "../api/types";
import { absoluteTime } from "../lib/format";

const ready = (d: ConfirmDevice) => !d.works_from || Date.parse(d.works_from) <= Date.now();

/** Shows "Confirm it is you" when a call needs the person's device. Mounted once, by AppProviders. */
export function DeviceConfirmHost() {
  const ask = useDeviceAsk();
  return ask ? <DeviceConfirmDialog key={ask.approvalId} ask={ask} /> : null;
}

function DeviceConfirmDialog({ ask }: { ask: DeviceAsk }) {
  const [busy, setBusy] = React.useState<"add" | "confirm" | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [added, setAdded] = React.useState(false);
  // Polled, so an answer from a trusted phone or a terminal finishes this too.
  const q = useQuery({
    queryKey: ["confirm-devices", "request", ask.approvalId],
    queryFn: ({ signal }) => confirmDevices.request(ask.approvalId, signal),
    refetchInterval: 2_000,
    gcTime: 0,
  });
  const c = q.data;
  const { done, cancel } = ask;
  React.useEffect(() => {
    if (c?.state === "approved") done();
    else if (c && c.state !== "pending") cancel({ title: c.state === "expired" ? "Time ran out" : "Not confirmed", detail: "Nothing was changed." });
  }, [c, done, cancel]);

  const here = passkeysHere();
  const passkeys = c?.devices.filter((d) => d.kind === "passkey") ?? [];
  const waiting = c && c.devices.length > 0 && !c.devices.some(ready) ? c.devices[0] : undefined;
  const first = c?.devices.length === 0;

  const run = async (what: "add" | "confirm", f: () => Promise<unknown>) => {
    setBusy(what);
    setError(null);
    try {
      await f();
    } catch (e) {
      setError(deviceProblem(e));
    } finally {
      setBusy(null);
    }
  };
  const confirm = () => run("confirm", async () => {
    await confirmRequest(c!, ask.reason);
    done();
  });
  const add = () => run("add", async () => {
    await addThisDevice();
    setAdded(true);
    await q.refetch();
  });

  let action: React.ReactNode = null;
  if (c && here && !waiting) {
    if (first)
      action = (
        <Button variant="primary" icon={<Fingerprint aria-hidden />} loading={busy === "add"} loadingLabel="Waiting for your device" onClick={add}>
          Set up this device
        </Button>
      );
    else if (passkeys.some(ready))
      action = (
        <Button variant="primary" icon={<ShieldCheck aria-hidden />} loading={busy === "confirm"} loadingLabel="Waiting for your device" onClick={confirm}>
          Confirm
        </Button>
      );
  }

  return (
    <Dialog
      open
      onOpenChange={(o) => {
        if (!o) cancel();
      }}
      title="Confirm it is you"
      description="This needs your fingerprint, face or PIN, so that no program can do it in your name."
      disablePointerDismissal
      footer={
        <>
          <Button variant="ghost" onClick={() => cancel()}>
            Cancel
          </Button>
          {action}
        </>
      }
    >
      {!c ? (
        q.isError ? (
          <Banner tone="danger" title={describeError(q.error).title}>
            {describeError(q.error).detail}
          </Banner>
        ) : (
          <LoadingState loading label="Loading what to confirm" variant="skeleton" />
        )
      ) : (
        <div className="flex flex-col gap-4 pb-2">
          <div className="rounded-control border border-border-1 bg-surface-2 px-3 py-2.5">
            <p className="text-body font-semibold break-words text-text">{c.title}</p>
            {c.summary && !c.title.includes(c.summary) ? <p className="mt-1 text-body-sm break-words text-text-2">{c.summary}</p> : null}
          </div>
          {error ? (
            <Banner tone="danger" role="alert" title="Not confirmed yet">
              {error}
            </Banner>
          ) : null}
          {waiting ? (
            <Banner tone="warn" title="Your new device does not work yet">
              Your devices were reset, so {waiting.label} can confirm from {absoluteTime(waiting.works_from!)}.
            </Banner>
          ) : added && passkeys.length > 0 ? (
            <p role="status" className="text-body-sm text-text-2">
              This device is set up. Now confirm the action.
            </p>
          ) : here && first ? (
            <p className="text-body-sm text-text-2">
              Set up this device once. Your browser asks for your fingerprint, face or PIN; Kestiro never sees it. After that, you confirm with one touch.
            </p>
          ) : null}
          {!here && c.address ? (
            <p className="text-body-sm text-text-2">
              Your browser offers this on <strong className="font-semibold text-text">{c.address}</strong> only. Open the console with the link that <code>kestiro ui</code> prints.
            </p>
          ) : null}
          <div className="flex flex-col gap-2">
            <p className="text-label text-text-2">{action ? "Or another way" : "Confirm in a terminal"}</p>
            <CodeBlock compact language="shell" code={c.command} label="Confirm in a terminal" />
            <p className="text-body-sm text-text-2">The terminal asks for your passphrase. A phone that this computer trusts can also approve it. This window closes by itself.</p>
          </div>
        </div>
      )}
    </Dialog>
  );
}
