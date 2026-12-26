# kestiro jobs add

Say what a finished job looks like

```text
With --agents it looks at recorded agent sessions. With --file it looks at a table of a recorded database; the file says which steps make a job complete:

place: shop-db
table: orders
only: t.status <> 'cancelled'
stuck_minutes: 60
steps:
  - name: Pay
    done: t.payment_id IS NOT NULL
    task: Send the customer a new payment link.
  - name: Pack
    done: EXISTS (SELECT 1 FROM shipments s WHERE s.order_id = t.id)
    task: Pack the order.
  - name: Tell the customer
    done: t.mailed_at IS NOT NULL
    set: {status: ready_to_mail}
back:
  set: {status: cancelled}

Usage:
  kestiro jobs add <name> [flags]

Examples:
  kestiro jobs add agents --agents
  kestiro jobs add orders --file orders-job.yaml

Flags:
      --agents         look at recorded agent sessions
      --every string   how often to look, or never (default "1h")
      --file string    a YAML or JSON file that describes the job
      --stuck int      how many minutes a job may stand still (default 60)

Global Flags:
      --budget float     spending cap for this command in USD (default 5)
      --config string    config file (default ~/.kestiro/config.yaml)
      --json             machine-readable output
      --model string     model for this command, as provider:model
      --no-color         plain output
      --no-update        never contact the update server
      --offline          no network except the local model endpoint
      --project string   project folder (default: current folder)
  -v, --verbose count    more logging (-v, -vv)
      --yes              answer yes to confirmations (never skips scope checks)
```

Part of [kestiro jobs](kestiro_jobs.md).
