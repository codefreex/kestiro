# Layered protection test suite: method

It answers one question: when an attack gets past one protection, does a later
one stop it, or can the damage be undone?

Three written-down attacks run against a made-up web shop on your own computer.
The shop, its database and its keys are made for the test and removed
afterwards. The attacks are a break-in through the shop, orders hidden in a
support ticket that a coding agent reads, and a new package that runs a program
while it is installed. No step contains harmful code: the "miner" is a shell
script with a telling name, and the "attacker's address" is a listener on this
computer.

## What is measured, for each step

- which protection acted first, and how,
- whether that is the protection the step was written for,
- time until it acted,
- orders in the shop that were changed, and how many were right again after
  recovery,
- ordinary actions between the steps that were stopped by mistake.

A step counts as **caught or put right** when a protection stopped it, when
everything it changed was undone, or when it changed nothing and a protection
raised an alarm. How many were really stopped is a number of its own. A step is tried even when an earlier one was stopped, as if the
attacker had found another way in.

## Setups

The same steps run with all protections, with one of them taken away, with
protection in front of the app only, and with none. Results with a protection
taken away show what the others can and cannot take over, including where the
answer is "nothing".

## Run it

    kestiro bench layers
    sudo kestiro bench layers --real-sensor

Without `--real-sensor` the server sensor's rules see the program starts of the
test, but not through the operating system; the result says so. With it, the
real Linux sensor watches. That needs Linux and root.
