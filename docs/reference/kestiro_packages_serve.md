# kestiro packages serve

Run the package firewall for npm and pip

```text
Run the registry proxy. Point npm and pip at it:

  npm config set registry http://127.0.0.1:8792/
  pip config set global.index-url http://127.0.0.1:8792/pypi/simple/

or for one install: npm install --registry http://127.0.0.1:8792/ and
pip install --index-url http://127.0.0.1:8792/pypi/simple/. uv and Poetry use the same index
address. Publishing is not proxied; publish directly to your registry.

Usage:
  kestiro packages serve [flags]

Examples:
  kestiro packages serve
  kestiro packages serve --min-age 72h --block-install-scripts --allow-scripts esbuild,sharp
  kestiro packages serve --listen 0.0.0.0:8792 --public-url https://pkgfw.ci.internal

Flags:
      --allow string                 comma-separated name or name@version entries exempt from the age, script and look-alike checks
      --allow-scripts string         with --block-install-scripts, comma-separated packages allowed to run scripts
      --block-install-scripts        refuse npm releases that run a script when installed
      --block-look-alikes            refuse names that imitate a popular package (otherwise a warning)
      --fail-closed                  refuse a release when its release date cannot be found
      --listen string                address to listen on (default "127.0.0.1:8792")
      --min-age duration             hold back releases younger than this (0 turns it off) (default 48h0m0s)
      --npm-upstream string          npm registry to protect (default "https://registry.npmjs.org")
      --osv strings                  extra OSV advisory files or folders, e.g. a copy of the OSSF malicious-packages list
      --public-url string            address clients use to reach the firewall (default: from each request)
      --pypi-files-upstream string   host that serves the index's package files (default "https://files.pythonhosted.org")
      --pypi-upstream string         Python package index to protect (default "https://pypi.org")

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

Part of [kestiro packages](kestiro_packages.md).
