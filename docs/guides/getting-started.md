# Getting started

From a fresh install to your first scan, your first fix and a guarded coding agent.

This page takes you through one project. You need a terminal and a folder with code. An account is not needed.

## 1. Install the program

With Node.js 18 or newer:

```sh
npm install -g kestiro
```

[Install](install.md) has the ways without Node.js. Then check that it works:

```sh
kestiro version
```

## 2. Set up the project

Go to the folder of your project and run:

```sh
kestiro init
```

Kestiro looks at file names and package files to find your languages and your test and build commands. It runs nothing. The settings are kept in your own Kestiro folder, not in the project.

## 3. Scan

```sh
kestiro scan
```

The pattern checks run on your computer and cost nothing. When you have [connected a model](ai-credits.md), it also reviews your entry points, inside a budget. See the cost first with `kestiro scan --plan`.

When Docker or Podman and a model are there, the scan then tries to reproduce the critical and high findings. That runs your project's code in an isolated container. To leave it out, use `kestiro scan --verify=false`.

## 4. Look at the findings

```sh
kestiro findings list
kestiro findings show KST-1
```

Every finding has a number such as KST-1, a severity and a label that says how sure Kestiro is. [Confirmed findings and proofs](proofs.md) explains the labels.

You can do the same in a browser. `kestiro ui` opens a console that runs on your computer only.

## 5. Fix one

```sh
kestiro fix KST-1 --no-pr
```

Kestiro writes a fix on a new branch and tests it. With `--no-pr` it stays on your computer. Nothing is merged. This step needs a model and Docker or Podman. More in [Fixing](fixing.md).

## 6. Guard your coding agents

```sh
kestiro guard hooks install
```

Kestiro now sees what your coding agents are about to do. At first it only records. Look at it later with `kestiro guard sessions`, and turn on blocking when you are happy with the result. More in [Guard](guard.md).

## 7. Connect your team

To share findings, approvals and stops, [create an organization](https://kestiro.io/docs/accounts) and connect your computer:

```sh
kestiro cloud login
kestiro cloud link
kestiro scan --upload
```
