# kestiro rollout

Put a new version live in steps, and take it back by itself when it does worse

```text
Put a new version live step by step: first for 10% of the traffic, then for
50%, then for all of it. At each step Kestiro sends requests to the old and the
new version and compares them. It takes the new version back by itself when

  - it fails more often than allowed, or stops answering,
  - it is clearly slower than the old version,
  - the platform says that it crashed or does not start,
  - your own check or a number from your metrics server is not in order.

The old version stays ready until the end, so going back takes seconds.
Pressing Ctrl-C also goes back.

Usage:
  kestiro rollout [command]

Examples:
  kestiro rollout kubernetes shop --image registry.example.com/shop:1.5 --path /health
  kestiro rollout servers --server deploy@web1 --server deploy@web2 --folder /srv/shop --from ./dist --restart "sudo systemctl restart shop" --url http://{host}:8080
  kestiro rollout undo

Available Commands:
  cloud-run   Put a new revision of a Google Cloud Run service live in steps
  cloudflare  Put a new version of a Cloudflare Worker live in steps
  heroku      Release a slug or image on Heroku and watch it
  kubernetes  Put a new image of a Kubernetes deployment live
  lambda      Put a new version of an AWS Lambda function live in steps
  list        List rollouts, newest first
  netlify     Publish a Netlify deploy
  render      Deploy a commit or image on Render and watch it
  servers     Put a new release on your own servers, a part of them at a time
  show        Show what happened in a rollout
  undo        Make the old version live again
  vercel      Put a Vercel deployment live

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

Use "kestiro rollout [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro rollout cloud-run](kestiro_rollout_cloud-run.md): Put a new revision of a Google Cloud Run service live in steps
- [kestiro rollout cloudflare](kestiro_rollout_cloudflare.md): Put a new version of a Cloudflare Worker live in steps
- [kestiro rollout heroku](kestiro_rollout_heroku.md): Release a slug or image on Heroku and watch it
- [kestiro rollout kubernetes](kestiro_rollout_kubernetes.md): Put a new image of a Kubernetes deployment live
- [kestiro rollout lambda](kestiro_rollout_lambda.md): Put a new version of an AWS Lambda function live in steps
- [kestiro rollout list](kestiro_rollout_list.md): List rollouts, newest first
- [kestiro rollout netlify](kestiro_rollout_netlify.md): Publish a Netlify deploy
- [kestiro rollout render](kestiro_rollout_render.md): Deploy a commit or image on Render and watch it
- [kestiro rollout servers](kestiro_rollout_servers.md): Put a new release on your own servers, a part of them at a time
- [kestiro rollout show](kestiro_rollout_show.md): Show what happened in a rollout
- [kestiro rollout undo](kestiro_rollout_undo.md): Make the old version live again
- [kestiro rollout vercel](kestiro_rollout_vercel.md): Put a Vercel deployment live
