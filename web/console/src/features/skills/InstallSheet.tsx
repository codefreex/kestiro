import * as React from "react";
import { Banner, Button, Field, Input, Sheet, Tabs } from "@kestiro/ui";
import { describeError } from "../../api/client";
import type { InstallSource } from "./api";

export interface InstallSheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** "skill" or "extension". */
  what: string;
  /** What the folder must hold: "a SKILL.md file". */
  holds: string;
  onInstall: (src: InstallSource) => Promise<void>;
}

const commitRe = /^([0-9a-f]{40}|[0-9a-f]{64})$/;

/**
 * Add a skill or an extension from a git repository pinned to a full commit, or from a folder on
 * this computer. Whatever is added starts turned off; nothing in it runs when it is added.
 */
/** "an extension", "a skill". */
export function article(noun: string): "a" | "an" {
  return /^[aeiou]/i.test(noun) ? "an" : "a";
}

export function InstallSheet({ open, onOpenChange, what, holds, onInstall }: InstallSheetProps) {
  const [from, setFrom] = React.useState<"git" | "path">("git");
  const [git, setGit] = React.useState("");
  const [commit, setCommit] = React.useState("");
  const [subdir, setSubdir] = React.useState("");
  const [path, setPath] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<{ title: string; detail?: string } | null>(null);
  const [tried, setTried] = React.useState(false);

  React.useEffect(() => {
    if (!open) {
      setError(null);
      setTried(false);
    }
  }, [open]);

  const gitInvalid = from === "git" && tried && !/^https:\/\/\S+$/.test(git.trim());
  const commitInvalid = from === "git" && tried && !commitRe.test(commit.trim().toLowerCase());
  const pathInvalid = from === "path" && tried && path.trim() === "";

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (from === "git" && (!/^https:\/\/\S+$/.test(git.trim()) || !commitRe.test(commit.trim().toLowerCase()))) return;
    if (from === "path" && path.trim() === "") return;
    setBusy(true);
    setError(null);
    try {
      await onInstall(
        from === "git" ? { git: git.trim(), commit: commit.trim().toLowerCase(), subdir: subdir.trim() || undefined } : { path: path.trim() },
      );
      setGit("");
      setCommit("");
      setSubdir("");
      setPath("");
      onOpenChange(false);
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Sheet
      open={open}
      onOpenChange={onOpenChange}
      title={`Add ${article(what)} ${what}`}
      description={`It starts turned off. Nothing in it runs when you add it.`}
      width={480}
    >
      <form className="flex flex-col gap-4" onSubmit={submit} noValidate aria-label={`Add ${article(what)} ${what}`}>
        <Tabs
          variant="segmented"
          aria-label="Where it comes from"
          value={from}
          onValueChange={(v) => setFrom(v as "git" | "path")}
          items={[
            { value: "git", label: "From a git repository" },
            { value: "path", label: "From a folder" },
          ]}
        />
        {from === "git" ? (
          <>
            <Field label="Repository address" description={`An https address, for example ${what === "extension" ? "https://github.com/acme/agent-extensions" : "https://github.com/acme/agent-skills"}`} error={gitInvalid ? "Give an https address." : undefined}>
              <Input value={git} onChange={(e) => setGit(e.target.value)} placeholder="https://github.com/…" invalid={gitInvalid} autoComplete="off" spellCheck={false} />
            </Field>
            <Field
              label="Commit"
              description="The full commit you looked at, 40 or 64 characters. A branch or tag can change after you review it, so they are not accepted."
              error={commitInvalid ? "Give the full commit, 40 or 64 characters." : undefined}
            >
              <Input value={commit} onChange={(e) => setCommit(e.target.value)} mono invalid={commitInvalid} autoComplete="off" spellCheck={false} maxLength={64} />
            </Field>
            <Field label="Folder inside the repository" optional>
              <Input value={subdir} onChange={(e) => setSubdir(e.target.value)} mono autoComplete="off" spellCheck={false} />
            </Field>
          </>
        ) : (
          <Field label="Folder on this computer" description={`The folder must hold ${holds} at its top.`} error={pathInvalid ? "Give a folder." : undefined}>
            <Input value={path} onChange={(e) => setPath(e.target.value)} mono invalid={pathInvalid} autoComplete="off" spellCheck={false} />
          </Field>
        )}
        {error ? (
          <Banner tone="danger" title={error.title} role="alert">
            {error.detail}
          </Banner>
        ) : null}
        <div className="flex justify-end gap-2">
          <Button variant="ghost" type="button" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button variant="primary" type="submit" loading={busy} loadingLabel="Adding">
            Add {what}
          </Button>
        </div>
      </form>
    </Sheet>
  );
}
