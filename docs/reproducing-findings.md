# How Kestiro reproduces findings

A finding is **Confirmed** only when Kestiro made the flaw happen and saved a
signed proof. Everything else stays Likely or Unconfirmed. This page says what
runs, where it runs, what it may reach, and where the limits are.

## What a scan does by default

After its checks, `kestiro scan` tries to reproduce the critical and high
findings, at most 10 and for at most 30 minutes, inside the scan's own budget.
**This runs your project's code**, in an isolated container and never directly
on your computer. It needs Docker or Podman and a connected model.

- Without Docker, a model or budget the scan still finishes. It says what is
  missing and how to continue.
- `kestiro scan --verify=false` skips it. So do `--no-review` and `--artifact`.
- A flaw that did not show this way is not proof that there is none, so the
  finding stays open.
- A GitHub Actions or GitLab CI script that puts a stranger's text, such as the
  title of a pull request, into its commands is run in a container without a
  network, once with an ordinary text and once with a hostile one. It becomes
  Confirmed when the hostile text runs as a command. This needs no model.
- Other findings in settings and CI files stay Likely. Whether a cloud account
  or a pipeline is really open to others cannot be shown on a copy of the
  project; `kestiro verify` only tells you whether the setting is still there.
  When it is gone, the finding is marked Fixed. If the setting comes back, the
  next scan lists the finding again.
- Leaked keys are not part of it. Use `kestiro verify <finding> --live`.

## Two separate steps

1. **Install the packages.** The container has no network of its own. Its only
   way out is Kestiro's download proxy, which lets through the registries that
   your package manager needs and nothing else: no other site, no address
   inside your network, no cloud metadata address. The result is kept until
   your lock file changes, for each branch separately: installing can run code
   of the branch, and that must not touch a later proof on another one.
2. **Run the test.** A new container starts from that result with no network at
   all, no way to gain rights, and limits on memory, processes, time and what
   it may write to the disk (10 GB). It is deleted afterwards.

When a test shows the flaw, Kestiro runs it once more on a copy in which the
program ends just before the reported line. For a line in the middle of a
statement that is the start of the statement, and for the first line of a
function it is the inside of the function.

- The program ends there and the flaw no longer shows: the test goes through the
  line, and the finding is Confirmed.
- The flaw still shows: the test proved something else. The finding is not
  confirmed.
- The run does not tell, for example because the changed copy does not build:
  the finding stays Likely, and the reason says so.

A test that passes gets the same second run. If it also passes when the program
ends before the line, it never tried the reported code, so it says nothing and
the finding stays open.

Two limits. Templates and other files that are not code cannot be stopped, and
the proof then says that Kestiro cannot check the line. And a line that runs as
soon as its file is loaded, such as a setting at the top of a file, only shows
that the test uses that file.

The tested copy is your last commit plus your changes, including new files that
Git does not know yet. Files that Git ignores are left out.
If your tests run a build of the project (a `dist` folder, for example), name its
command with `kestiro verify settings --build-command`, so that each test runs
the current code.

`kestiro verify check` does both with your project's own tests. It needs no
model and costs nothing, so start there.

If your project needs something else:

```sh
kestiro verify registry add npm.example.com --token-env NPM_TOKEN   # a private registry
kestiro verify settings --system-package libpq-dev                  # a system library
kestiro verify settings --install-command "npm ci --legacy-peer-deps"
```

These settings are kept on your computer, not in the project, so a repository
cannot open the network for itself.

## Isolation

Kestiro uses the strongest isolation it finds, and each proof records which one
that was.

| Isolation | Needs | Install step |
| --- | --- | --- |
| Virtual machine (Firecracker) | Linux with KVM, Firecracker and a guest kernel, plus Docker or Podman | Yes, in a container |
| Container with a kernel of its own (gVisor) | Docker 24 or later with the `runsc` runtime | Yes |
| Container | Docker or Podman on Windows, macOS or Linux | Yes |

`kestiro tools doctor` shows which of them are ready on your computer. For one
that is not, it lists everything that is missing and how to get it.

### Virtual machines

Each proof and each fix then runs in a small Linux machine of its own, which has
no network card and is gone afterwards. Kestiro makes the machine's disk from the
same container image that the other two use, so every language works the same way.

Installing packages still happens in a container before that, in gVisor when you
have it. The machine starts from the result. The proof records both: where the
test ran, and how the packages were installed.

To set it up on Linux:

1. Check that `/dev/kvm` exists. On a rented server that means a dedicated
   machine, or one that allows nested virtualization.
2. Download a release from
   [Firecracker](https://github.com/firecracker-microvm/firecracker/releases).
   Put its two programs on the `PATH` under the names `firecracker` and `jailer`,
   or name them with `KESTIRO_FC_BIN` and `KESTIRO_FC_JAILER`.
3. Get an uncompressed Linux kernel for guests, version 5.10 or later: the file
   `vmlinux`, or on an ARM computer the file `Image`. Firecracker's getting
   started guide has ready ones. Set `KESTIRO_FC_KERNEL` to its path.
4. Run Kestiro as root. Firecracker's jailer needs that to lock the machine in,
   and gives the rights up before the machine starts.

Root has a home folder and Kestiro settings of its own, and `sudo` does not pass
your `KESTIRO_` settings on. So open a root shell with `sudo -i`, set them there,
connect your model there, and work from that shell. Scan there too: findings that
you made as another user are not in root's list.

A fix is a new branch. When the project belongs to another user, the git files
that Kestiro adds as root are given to that user, who can use, change and delete
the branch as usual.

A kernel you build yourself needs these parts built in, not as modules: an
initial RAM disk, virtio block devices, ext4, overlayfs, control groups version 2
and, for runs that may reach a list of hosts, virtio sockets.

Disks are kept in `/srv/jailer/kestiro-disks`, so only the first run of an image
takes time to make one. Set `KESTIRO_FC_CHROOT` to use another folder than
`/srv/jailer`. The eight used last stay, 24 GB at most, and
`kestiro verify packages clear`, run as root, removes them together with the
packages. One run can write up to 10 GB, or less when the computer has less room.

Without Docker or Podman, set `KESTIRO_FC_ROOTFS` to an ext4 disk of your own.
Such a disk must have everything your tests need, because no packages can be
installed then.

## Languages

| Language | Package managers | Version read from |
| --- | --- | --- |
| JavaScript, TypeScript | npm, pnpm, Yarn, Bun | `.nvmrc`, `.node-version`, `package.json` |
| Python | pip, Poetry, uv, Pipenv | `.python-version`, `runtime.txt`, `pyproject.toml`, `Pipfile` |
| Java, Kotlin | Maven, Gradle | `.java-version`, `.sdkmanrc`, `pom.xml`, Gradle files and wrapper |
| C# and other .NET | NuGet | `global.json`, project files |
| Go | Go modules | `go.mod`, `go.work` |
| PHP | Composer | `composer.json` |
| Ruby | Bundler | `.ruby-version`, `Gemfile` |
| Rust | Cargo | `rust-toolchain.toml` |
| C, C++ | CMake, Make | - |

Limits:

- **C and C++** have no common package registry. Name the system libraries a
  project needs with `--system-package`.
- **Yarn 2 and 3** do not download reliably on Node.js 22, so Node.js 20 is used
  unless the project names a version.
- **Maven**: licence and code style checks are switched off while a test runs,
  because they reject the test file that Kestiro adds. Tests are not.
- **.NET**: package signatures are checked, but not whether a signing
  certificate was withdrawn since, because that needs other hosts.
- **Windows-only and mobile projects** (.NET Framework, Xcode, Android) do not
  build in a Linux container and cannot be reproduced this way.
- Tests that need a database, a browser or the internet do not run here.
- A company proxy between your computer and the registries is not supported yet.

## When something stops

`kestiro verify --resume`, `kestiro scan --resume <scan ID>` and
`kestiro fuzz run --resume <run ID>` continue where the work ended, also after a
crash or a power cut. `kestiro model-test run --resume` does the same for a test
of a model that was stopped less than 24 hours ago. A `kestiro fix` that was
stopped continues when you run the same command again on the same commit. What a
model already wrote is used again and not paid for twice. Stop agents ends all
of them at once.
