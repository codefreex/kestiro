# Support

Where to get help, how to report a security problem, and what to send us.

## Try this first

```sh
kestiro config doctor
kestiro <command> --help
```

The first command checks your setup and says what is missing. The [command reference](../reference/README.md) has every option.

## Ask for help

- **In Kestiro Cloud**, open **Help and docs** and then the tickets. You see the answers there.
- **Without an account**, use the [contact page](https://kestiro.io/contact).
- **For the open-source program**, open an issue at [github.com/codefreex/kestiro](https://github.com/codefreex/kestiro/issues). Issues are public.

Write what you did, what you expected and what happened. Add the version from `kestiro version`, and the `request_id` when an error shows one.

**Never send passwords, keys or customer data**, not in a ticket and not in an issue.

## An agent is doing damage right now

You do not need us for this:

```sh
kestiro guard kill --all
```

Then see [Approvals and Stop agents](approvals.md) and [Recovery](recovery.md).

## Report a flaw in Kestiro

Please do not open a public issue. The page [Report a vulnerability](https://kestiro.io/responsible-disclosure) says how to reach us.

## Is Kestiro Cloud working?

The service checks itself every minute: the app and its data, emails, and work in the background. The status page says what works now, and shows the problems of the last 7 days apart from it. The page **Help and docs** links to it.
