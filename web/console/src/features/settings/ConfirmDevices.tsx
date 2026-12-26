import * as React from "react";
import { Banner, Button, Card, CardHeader, CodeBlock, ConfirmDialog, EmptyState, useToast } from "@kestiro/ui";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Fingerprint, KeyRound, Trash2 } from "lucide-react";
import { describeError } from "../../api";
import { addThisDevice, confirmDevices, confirmWithDevice, deviceProblem, passkeysHere } from "../../api/deviceConfirm";
import type { ConfirmDevice } from "../../api/types";
import { QueryState } from "../../components/States";
import { absoluteTime } from "../../lib/format";

const key = ["confirm-devices", "list"];

/** Settings, "Confirming": what the person proves it is them with. */
export function ConfirmDevicesSection() {
  const qc = useQueryClient();
  const toast = useToast();
  const [removing, setRemoving] = React.useState<ConfirmDevice | null>(null);
  const q = useQuery({ queryKey: key, queryFn: ({ signal }) => confirmDevices.list(signal) });
  const refresh = () => qc.invalidateQueries({ queryKey: key });
  const add = useMutation({
    mutationFn: addThisDevice,
    onSuccess: (d) => {
      toast.show({ tone: "success", title: "This device can confirm for you", description: d.works_from ? `From ${absoluteTime(d.works_from)}.` : undefined });
      void refresh();
    },
    onError: (e) => toast.show({ tone: "error", title: "The device was not added", description: deviceProblem(e) }),
  });
  const remove = useMutation({
    mutationFn: (d: ConfirmDevice) => confirmWithDevice((approvalId) => confirmDevices.remove(d.id, approvalId)),
    onSuccess: (_x, d) => {
      toast.show({ tone: "success", title: `${d.label} was removed` });
      void refresh();
    },
    onError: (e) => toast.show({ tone: "error", title: "The device was not removed", description: describeError(e).title }),
  });
  const here = passkeysHere();
  return (
    <Card as="section">
      <CardHeader
        title={<span id="settings-confirming">Confirming it is you</span>}
        level={2}
        description="Some actions need more than a click: your fingerprint, face or PIN, or a passphrase in the terminal. An AI agent on this computer cannot give any of them."
      />
      <p className="mb-4 text-body-sm text-text-2">
        This covers recoveries, moving money, key changes, merged fixes, raising automation and letting stopped agents run again.
      </p>
      <QueryState query={q} loadingLabel="Loading your devices" errorTitle="Could not load your devices" what="your devices">
        {(d) => (
          <div className="flex flex-col gap-4">
            {d.items.length === 0 ? (
              <EmptyState title="No device set up" description="The first action that needs one asks you to set it up. You can also do it now." />
            ) : (
              <ul aria-label="Devices that can confirm" className="flex flex-col divide-y divide-border-1 rounded-control border border-border-1">
                {d.items.map((x) => (
                  <li key={x.id} className="flex flex-wrap items-center gap-3 px-3 py-2.5">
                    {x.kind === "passkey" ? <Fingerprint aria-hidden className="size-4 text-text-2" /> : <KeyRound aria-hidden className="size-4 text-text-2" />}
                    <div className="min-w-0 flex-1">
                      <p className="text-body break-words text-text">{x.label}</p>
                      <p className="text-body-sm text-text-2">
                        {x.kind === "passkey" ? "Fingerprint, face or PIN" : "Passphrase in the terminal"}, added {absoluteTime(x.added_at)}
                        {x.works_from && Date.parse(x.works_from) > Date.now() ? `. Works from ${absoluteTime(x.works_from)}` : ""}
                      </p>
                    </div>
                    <Button variant="ghost" size="sm" icon={<Trash2 aria-hidden />} aria-label={`Remove ${x.label}`} loading={remove.isPending && remove.variables?.id === x.id} onClick={() => setRemoving(x)}>
                      Remove
                    </Button>
                  </li>
                ))}
              </ul>
            )}
            {here ? (
              <Button
                className="self-start"
                variant={d.items.length ? "secondary" : "primary"}
                icon={<Fingerprint aria-hidden />}
                loading={add.isPending}
                loadingLabel="Waiting for your device"
                onClick={() => add.mutate()}
              >
                Add this device
              </Button>
            ) : null}
            {d.items.length === 1 ? (
              <Banner tone="warn" title="Only one device can confirm for you">
                If you lose it, you wait 24 hours before a new one works. Add a second: another computer&apos;s browser, a security key, or a passphrase in the terminal.
              </Banner>
            ) : null}
            {!here && d.address ? (
              <p className="text-body-sm text-text-2">
                Browsers offer fingerprint, face and PIN on {d.address} only. Open the console with the link that <code>kestiro ui</code> prints to add this device.
              </p>
            ) : null}
            <CodeBlock compact language="shell" code="kestiro guard devices add" label="Set a passphrase for the terminal" />
          </div>
        )}
      </QueryState>
      <ConfirmDialog
        open={!!removing}
        onOpenChange={(o) => {
          if (!o) setRemoving(null);
        }}
        title={removing ? `Remove ${removing.label}?` : "Remove this device?"}
        description="It can no longer confirm for you. You confirm this with a device that you still have."
        confirmLabel="Remove"
        onConfirm={() => {
          if (removing) remove.mutate(removing);
          setRemoving(null);
        }}
      />
    </Card>
  );
}
