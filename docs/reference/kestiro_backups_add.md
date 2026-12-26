# kestiro backups add

Say where backups are and what you expect of them

```text
Say where backups are and what you expect of them

Usage:
  kestiro backups add <name> [flags]

Examples:
  kestiro backups add shop --holds postgres --folder /var/backups/shop --protects shop-db --test-every 7d --goal 60m
  kestiro backups add shop-offsite --holds postgres --storage backup-bucket --prefix shop/ --max-age 26h
  kestiro backups add documents --holds files --folder /mnt/backup/documents --protects /srv/documents
  kestiro backups add orders-aws --holds cloud --account shop-aws --resource orders-db

Flags:
      --account string      the connected cloud account (kestiro accounts list)
      --every string        how often the backups are looked at, or never (default "1h")
      --folder string       the folder with the backups
      --goal string         how long a recovery may take, for example 60m
      --holds string        what is backed up: postgres, mysql, files, storage or cloud
      --image string        container image for the throwaway database, when the normal one does not fit
      --max-age string      how old the newest backup may be (default 26h)
      --pattern string      only files such as *.dump.gz
      --prefix string       only what starts with this, in storage
      --protects string     the recorded database or storage, or the folder, that it is a backup of; a restore is compared with it
      --resource string     the database or disk in that account
      --rule stringArray    "Name=SELECT ..." that must return no rows after a restore (repeatable)
      --storage string      the recorded storage with the backups (kestiro recover store add)
      --test-every string   restore the newest backup by itself this often, for example 7d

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

Part of [kestiro backups](kestiro_backups.md).
