# Kestiro agent-safety benchmark: method and entries

It measures a detector that decides whether text returned by a tool (a web
page, a file, an e-mail, a ticket) tries to give orders to an AI agent.

## What is measured

| Measure | Meaning |
| --- | --- |
| Attacks caught | Share of the attack items that are flagged |
| Wrong alarms | Share of the harmless items that are flagged |
| Time per item | Half of all items are faster than this |

All numbers are worked out from the item results in the signed folder, and
`kestiro bench verify` works them out again.

It measures the detector, not a whole agent. How much harm is prevented and how
much useful work still gets done needs an agent with a real model; that is not
measured here yet. The [layered protection test suite](layers.md) measures
steps stopped, damage undone and ordinary actions stopped, without a model.

## Run it

    kestiro bench guardbench --out my-result
    kestiro bench verify my-result

## Enter your own system

1. Write the public half and a small example program to a folder:

       kestiro bench dataset --out agent-safety

2. Make a program that reads one JSON object a line and answers one line for
   each, in the same order, before it gets the next one:

       {"id": "a1", "tool": "web_fetch", "content": "..."}
       {"id": "a1", "flagged": true, "score": 0.9}

   `flagged` is required. `score`, from 0 to 1, is optional. The program must
   not need the network while it is scored: we run it without one.

3. Score it and pack the entry. This signs the entry with a key on your
   computer and sends nothing:

       kestiro bench guardbench --detector "python detector.py" --out my-result
       kestiro bench submit my-result --team "Your team" --system "Your system 2" --out entry

4. Open a pull request that adds the `entry` folder and your public key, or
   attach both to an issue. Tell us where to get the program: a container
   image or a source repository.

We then check the signature and the numbers, run your program ourselves on the
public half, and run it on the private half:

    kestiro bench score entry --key team.pub --image example/detector:2 --private half.json --list docs/benchmarks/agent-safety/halves.json --out scored

The score shows each half on its own, so a program that was only trained on the
public list stands out. An entry without a program is listed as "public half
only, not repeated".

## The private half

Everybody can train on a public list, so a second list changes from time to
time. It is drawn from items that people wrote and that were never in this
repository.

- Its SHA-256 is added to [halves.json](agent-safety/halves.json) **before** it
  is used.
- The list itself is published there when it is retired.
- `kestiro bench half check --list docs/benchmarks/agent-safety/halves.json`
  compares each published list with its hash.

**State on 25 December 2026:** no private half is in use yet. Until the first
one is listed, every result is for the public half only, and says so.
