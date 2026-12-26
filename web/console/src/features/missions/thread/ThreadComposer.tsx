import * as React from "react";
import { ArrowUp, BookOpen, Bug, Check, ChevronDown, CircleCheck, Cloud, FileCode, Folder, GitBranch, Gauge, Laptop, Plug, Plus, Square, AtSign, Slash, Sparkles, X } from "lucide-react";
import { DropdownMenu, Tooltip, cn } from "@kestiro/ui";
import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "react-router";
import { endpoints, useAutomation, useModelSettings, type Project } from "../../../api";
import { automationLevels, environmentLabels, levelLabel } from "../../../lib/automation";
import { placeLabel } from "../../../app/workspace/place";
import { useConnectors, useProjectFiles } from "../api/hooks";
import { skillEndpoints, skillKeys } from "../../skills/api";
import { ConnectModel, modelReady } from "./ConnectModel";
import { ConnectorLogo } from "../../extensions/Connectors";
import type { AutomationLevel, Connector, RunLocation, RunsOn, ThreadContextItem } from "../api/types";
import { DEFAULT_MODEL, modelName, modelOptions } from "../components/Composer";
import { findingTitle } from "../../../lib/findingTitle";

const focusRing = "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus";
const chip = cn(
  "inline-flex h-7 max-w-full min-w-0 cursor-pointer items-center gap-1.5 rounded-control px-2 text-label text-text-2 hover:bg-hover hover:text-text aria-disabled:cursor-default aria-disabled:hover:bg-transparent [&_svg]:size-3.5 [&_svg]:shrink-0",
  focusRing,
);

const placeIcon: Record<RunsOn, React.ReactNode> = { this_computer: <Laptop aria-hidden />, kestiro_cloud: <Cloud aria-hidden />, repository: <GitBranch aria-hidden /> };

/** How full the thread's context is, as a small ring (an estimate the engine reports). */
export function ContextRing({ pct }: { pct: number | undefined }) {
  const v = Math.max(0, Math.min(100, pct ?? 0));
  const r = 6;
  const c = 2 * Math.PI * r;
  const label = pct === undefined ? "Context used: nothing yet" : `Context used: about ${Math.round(v)} percent`;
  return (
    <Tooltip content={label}>
      <span role="img" aria-label={label} className="inline-flex h-7 items-center gap-1 px-1">
        <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden>
          <circle cx="8" cy="8" r={r} fill="none" stroke="var(--k-border-3)" strokeWidth="2" />
          <circle
            cx="8"
            cy="8"
            r={r}
            fill="none"
            stroke={v > 85 ? "var(--k-medium)" : "var(--k-link)"}
            strokeWidth="2"
            strokeDasharray={`${(v / 100) * c} ${c}`}
            strokeLinecap="round"
            transform="rotate(-90 8 8)"
          />
        </svg>
        {pct !== undefined ? (
          <span aria-hidden className="font-mono text-[11px] tabular-nums text-text-3">
            {`${Math.max(1, Math.round(v))}%`}
          </span>
        ) : null}
      </span>
    </Tooltip>
  );
}

export interface ThreadComposerValue {
  text: string;
  model: string;
  level: AutomationLevel;
  /** Connector ids attached to a new thread (github, jira…). */
  connectors: string[];
  /** Files, findings and skills picked from the @ menu, sent as structured context. */
  context: ThreadContextItem[];
}

/** A file, finding or skill picked in the composer, shown as a chip above the text. */
export interface PickedContext extends ThreadContextItem {
  label: string;
  /** More about it, for the chip's tooltip (a folder, a finding's title, a skill's description). */
  hint?: string;
}

const pickedIcon: Record<ThreadContextItem["kind"], React.ReactNode> = { file: <FileCode aria-hidden />, finding: <Bug aria-hidden />, skill: <BookOpen aria-hidden /> };
const kindWord: Record<ThreadContextItem["kind"], string> = { file: "file", finding: "finding", skill: "skill" };

/** Said for an attached connector whose tools threads cannot call yet. */
export const CONNECTOR_NOTE = "Attached to the thread. Kestiro has no tools for this connector yet, so the thread cannot call it.";
/** Said for an attached connector the thread can call. */
export const CONNECTOR_CALLABLE = "The thread can use this connector. Reads run on their own; anything that writes asks you first, as your automation level says.";

export interface ThreadComposerProps {
  state: "new" | "idle" | "running";
  onSubmit: (v: ThreadComposerValue) => Promise<unknown> | void;
  onStop?: () => void;
  busy?: boolean;
  stopping?: boolean;
  /** Blocks sending, with the reason shown under the composer. */
  blockedReason?: string;
  /** The page already shows the reason in a banner: keep it for screen readers only. */
  quietBlocked?: boolean;
  initialText?: string;
  inputRef?: React.Ref<HTMLTextAreaElement>;
  autoFocus?: boolean;
  // Context chips under the composer.
  place: RunsOn;
  locations?: ReadonlyArray<RunLocation>;
  /** Present on a new thread: choose where it runs. */
  onPlaceChange?: (p: RunsOn) => void;
  project?: Pick<Project, "id" | "name" | "path">;
  projects?: ReadonlyArray<Pick<Project, "id" | "name" | "path">>;
  onProjectChange?: (id: string) => void;
  contextPct?: number;
  /** The thread's model (read-only once it started). */
  fixedModel?: string;
  /** The thread's automation level (read-only once it started). */
  fixedLevel?: AutomationLevel;
  /** Connectors attached when the thread started (read-only once it started). */
  fixedConnectors?: string[];
  /** The environment whose automation level caps the thread (threads without one run under production rules). */
  environment?: "lab" | "staging" | "production";
}

interface Suggestion {
  key: string;
  label: string;
  hint?: string;
  insert: string;
  /** A connector to attach instead of text to insert. */
  connector?: Connector;
  /** A file, finding or skill to add as a chip instead of text to insert. */
  pick?: PickedContext;
  /** The @ menu's group. */
  group?: "Files" | "Findings" | "Skills" | "Connectors";
}

const groupOrder = ["Files", "Findings", "Skills", "Connectors"] as const;

const slashCommands: Suggestion[] = [
  { key: "scan", label: "/scan", hint: "Scan the project, then list what is new", insert: "Scan the project and list what is new, most serious first." },
  { key: "verify", label: "/reproduce", hint: "Reproduce a finding safely, away from your system", insert: "Reproduce @" },
  { key: "fix", label: "/fix", hint: "Propose a fix on a local branch, with a test", insert: "Propose a fix with a test for @" },
  { key: "explain", label: "/explain", hint: "Explain a finding and its impact", insert: "Explain the impact of @" },
];

/** The thread composer: auto-growing, Enter sends, steers while running, stop while running. */
export function ThreadComposer(p: ThreadComposerProps) {
  const models = useModelSettings();
  const navigate = useNavigate();
  const [text, setText] = React.useState(p.initialText ?? "");
  const [model, setModel] = React.useState(DEFAULT_MODEL);
  const automation = useAutomation();
  const env = p.environment ?? "production";
  // The most a thread can do is the level set for its environment in Settings; the engine lowers any higher choice.
  const envLevel = automation.data?.environments.find((e) => e.environment === env)?.level;
  const [pickedLevel, setPickedLevel] = React.useState<AutomationLevel | null>(null);
  const level: AutomationLevel = pickedLevel !== null && (envLevel === undefined || pickedLevel <= envLevel) ? pickedLevel : (envLevel ?? 1);
  const setLevel = setPickedLevel;
  const [active, setActive] = React.useState(0);
  const [dismissed, setDismissed] = React.useState<string | null>(null);
  const [attached, setAttached] = React.useState<string[]>([]);
  const [picked, setPicked] = React.useState<PickedContext[]>([]);
  const [connectedNote, setConnectedNote] = React.useState<string | null>(null);
  const connectorsQ = useConnectors();
  const ready = models.isSuccess ? modelReady(models.data) : undefined;
  const connected = (connectorsQ.data?.items ?? []).filter((c) => c.connected);
  const canAttach = p.state === "new";
  const id = React.useId();
  const innerRef = React.useRef<HTMLTextAreaElement>(null);
  React.useImperativeHandle(p.inputRef, () => innerRef.current!, []);
  React.useEffect(() => {
    if (p.initialText) setText(p.initialText);
  }, [p.initialText]);

  // Grow with the text, up to 12 lines.
  React.useLayoutEffect(() => {
    const el = innerRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, 12 * 22 + 16)}px`;
  }, [text]);

  // "/" at the start offers commands; "@" offers findings for context.
  const at = /(^|\s)@([\w-]*)$/.exec(text);
  // "/" opens the commands at the start or after a space; "@" works the same way.
  const slash = /(^|\s)\/(\w*)$/.exec(text);
  const mention = at?.[2] ?? null;
  const projectId = p.project?.id;
  const findings = useQuery({
    queryKey: ["composer", "mention", projectId ?? "", mention],
    queryFn: ({ signal }) => endpoints.findings.list({ q: mention || undefined, project: projectId, status: ["open", "fixing"], limit: 6, sort: "priority" }, { signal }),
    enabled: mention !== null,
    staleTime: 15_000,
    placeholderData: (prev) => prev,
  });
  const files = useProjectFiles(projectId, mention);
  const skillsQ = useQuery({
    queryKey: [...skillKeys.list(), "composer"],
    queryFn: ({ signal }) => skillEndpoints.list({ limit: 200 }, { signal }),
    enabled: mention !== null,
    staleTime: 60_000,
  });
  const has = (kind: ThreadContextItem["kind"], ref: string) => picked.some((x) => x.kind === kind && x.ref === ref);
  let suggestions: Suggestion[] = [];
  if (slash) suggestions = slashCommands.filter((c) => c.label.slice(1).startsWith(slash[2]!.toLowerCase()));
  else if (at) {
    const q = (at[2] ?? "").toLowerCase();
    const conns: Suggestion[] = canAttach
      ? connected
          .filter((c) => !attached.includes(c.id) && (c.name.toLowerCase().startsWith(q) || c.id.startsWith(q)))
          .map((c) => ({ key: `c:${c.id}`, group: "Connectors" as const, label: c.name, hint: `Connector${c.account ? ` · ${c.account}` : ""}${c.callable === false ? " · cannot be called yet" : ""}`, insert: "", connector: c }))
      : [];
    // With nothing typed after @ each group stays short, so all of them fit in the menu at once.
    const cap = q ? { files: 6, findings: 6, skills: 5 } : { files: 4, findings: 3, skills: 3 };
    const fileSugs: Suggestion[] = (files.data?.items ?? [])
      .filter((f) => !has("file", f.path))
      .slice(0, cap.files)
      .map((f) => {
        const i = f.path.lastIndexOf("/");
        const name = f.path.slice(i + 1);
        const dir = i > 0 ? f.path.slice(0, i) : "";
        return { key: `f:${f.path}`, group: "Files" as const, label: name, hint: dir, insert: "", pick: { kind: "file" as const, ref: f.path, label: name, hint: f.path } };
      });
    const findingSugs: Suggestion[] = (findings.data?.items ?? [])
      .filter((f) => !has("finding", f.uid))
      .slice(0, cap.findings)
      .map((f) => {
        const title = findingTitle(f.title, f.rule_id);
        return { key: `k:${f.uid}`, group: "Findings" as const, label: f.id, hint: title, insert: "", pick: { kind: "finding" as const, ref: f.uid, label: f.id, hint: title } };
      });
    const skillSugs: Suggestion[] = (skillsQ.data?.items ?? [])
      .filter((sk) => sk.enabled && !has("skill", sk.id) && (!q || sk.name.toLowerCase().includes(q) || sk.id.includes(q) || (sk.description ?? "").toLowerCase().includes(q)))
      .slice(0, cap.skills)
      .map((sk) => ({ key: `s:${sk.id}`, group: "Skills" as const, label: sk.name, hint: sk.description, insert: "", pick: { kind: "skill" as const, ref: sk.id, label: sk.name, hint: sk.description } }));
    suggestions = [...fileSugs, ...findingSugs, ...skillSugs, ...conns];
  }
  const sugKey = slash ? `/${slash[2]}` : at ? `@${at[2]}` : null;
  const showSug = suggestions.length > 0 && sugKey !== dismissed;
  const searching = !!at && (findings.isFetching || files.isFetching || skillsQ.isFetching);
  // "@" with nothing that matches says so, instead of a menu that silently does not open.
  const showNone = !!at && !slash && suggestions.length === 0 && !searching && sugKey !== dismissed;

  const apply = (s: Suggestion) => {
    if ((s.connector || s.pick) && at) {
      if (s.connector) setAttached((a) => [...a, s.connector!.id]);
      if (s.pick) setPicked((xs) => [...xs, s.pick!]);
      setText(text.slice(0, text.length - (at[2]?.length ?? 0) - 1).replace(/\s$/, ""));
    } else if (slash) setText(s.insert);
    else if (at) setText(text.slice(0, text.length - (at[2]?.length ?? 0) - 1) + "@" + s.insert);
    setActive(0);
    requestAnimationFrame(() => innerRef.current?.focus());
  };

  const running = p.state === "running";
  const blocked = !!p.blockedReason;
  // No model yet: the inline "Connect a model" panel shows, and nothing can be sent until it is done.
  const needsModel = ready === false;
  const canSend = !!text.trim() && !p.busy && !blocked && !needsModel;
  const submit = async () => {
    if (!canSend) return;
    const value: ThreadComposerValue = { text: text.trim(), model: model === DEFAULT_MODEL ? "" : model, level, connectors: attached, context: picked.map(({ kind, ref }) => ({ kind, ref })) };
    try {
      await p.onSubmit(value);
      setText("");
      setAttached([]);
      setPicked([]);
    } catch {
      /* the caller shows why; the text stays so nothing typed is lost */
    }
  };

  const placeholder = running ? "Add a message…" : "Ask anything, / for commands, @ for context";
  const modelOpts = modelOptions(models.data);
  const modelLabel = p.fixedModel ? (modelOpts.find((o) => o.value === p.fixedModel)?.label ?? (modelName(p.fixedModel, models.data) || "Default")) : (modelOpts.find((o) => o.value === model)?.label ?? "Default");
  const levelNow = p.fixedLevel ?? level;
  const loc = p.locations?.find((l) => l.id === p.place);
  const listId = `${id}-sug`;
  const removePicked = (x: PickedContext) => {
    setPicked((xs) => xs.filter((y) => !(y.kind === x.kind && y.ref === x.ref)));
    requestAnimationFrame(() => innerRef.current?.focus());
  };
  const chipCount = picked.length + (p.fixedConnectors ? 0 : attached.length);

  return (
    <div className="flex flex-col gap-1">
      {needsModel && models.data ? (
        <ConnectModel
          models={models.data}
          onConnected={(label) => {
            setConnectedNote(`Connected ${label}. Threads use it from now on.`);
            requestAnimationFrame(() => innerRef.current?.focus());
          }}
        />
      ) : null}
      {connectedNote && !needsModel ? (
        <p role="status" className="ws-fade flex items-center gap-1.5 px-2 text-label text-text-2" data-testid="model-connected">
          <CircleCheck aria-hidden className="size-3.5 text-link" />
          {connectedNote}
        </p>
      ) : null}
      <form
        aria-label={p.state === "new" ? "New thread" : running ? "Steer the running thread" : "Reply in this thread"}
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
        className={cn(
          "relative rounded-composer border border-border-2 bg-[var(--ws-surface)] shadow-[0_8px_24px_-12px_rgba(0,0,0,0.5)] has-[textarea:focus]:border-[var(--k-focus)] has-[textarea:focus]:shadow-[0_0_0_3px_var(--k-focus-ring)]",
          blocked && "border-medium-border",
        )}
      >
        <label htmlFor={id} className="sr-only">
          {p.state === "new" ? "What should Kestiro do?" : running ? "Guidance for the running thread" : "Your next message"}
        </label>
        {chipCount ? (
          <ul aria-label="Attached to this message" className="flex flex-wrap gap-1 px-3 pt-2.5" data-testid="context-chips">
            {picked.map((x) => (
              <li key={`${x.kind}:${x.ref}`} className="ws-fade inline-flex h-7 max-w-[16rem] min-w-0 items-center gap-1 rounded-control border border-border-1 bg-[var(--ws-surface-2)] pr-0.5 pl-2 text-label text-text-2 [&_svg]:size-3.5 [&_svg]:shrink-0" title={x.hint} data-testid="context-chip">
                {pickedIcon[x.kind]}
                <span className={cn("truncate", x.kind !== "skill" && "font-mono text-[12px]")}>{x.label}</span>
                <span className="sr-only">{`, ${kindWord[x.kind]}`}</span>
                <button type="button" aria-label={`Remove ${x.label}`} onClick={() => removePicked(x)} className={cn("grid size-6 shrink-0 cursor-pointer place-items-center rounded-[6px] hover:bg-hover", focusRing)}>
                  <X aria-hidden className="size-3" />
                </button>
              </li>
            ))}
            {p.fixedConnectors
              ? null
              : attached.map((cid) => {
                  const c = (connectorsQ.data?.items ?? []).find((x) => x.id === cid);
                  const name = c?.name ?? cid;
                  return (
                    <li key={`c:${cid}`} className="ws-fade inline-flex h-7 items-center gap-1 rounded-control border border-border-1 bg-[var(--ws-surface-2)] pr-0.5 pl-2 text-label text-text-2" title={c?.callable ? CONNECTOR_CALLABLE : CONNECTOR_NOTE} data-testid="connector-chip">
                      {c ? <ConnectorLogo c={c} size={14} /> : <Plug aria-hidden className="size-3.5" />}
                      <span className="truncate">{name}</span>
                      <button type="button" aria-label={`Detach ${name}`} onClick={() => setAttached((a) => a.filter((x) => x !== cid))} className={cn("grid size-6 cursor-pointer place-items-center rounded-[6px] hover:bg-hover", focusRing)}>
                        <X aria-hidden className="size-3" />
                      </button>
                    </li>
                  );
                })}
          </ul>
        ) : null}
        <textarea
          id={id}
          ref={innerRef}
          value={text}
          rows={p.state === "new" ? 3 : 2}
          autoFocus={p.autoFocus}
          placeholder={placeholder}
          aria-controls={showSug ? listId : undefined}
          aria-activedescendant={showSug ? `${listId}-${active}` : undefined}
          aria-autocomplete="list"
          aria-describedby={p.blockedReason ? `${id}-blocked` : undefined}
          onChange={(e) => {
            setText(e.target.value);
            setActive(0);
            setDismissed(null);
          }}
          onKeyDown={(e) => {
            if (showSug) {
              if (e.key === "ArrowDown" || e.key === "ArrowUp") {
                e.preventDefault();
                setActive((i) => (i + (e.key === "ArrowDown" ? 1 : suggestions.length - 1)) % suggestions.length);
                return;
              }
              if (e.key === "Enter" || e.key === "Tab") {
                e.preventDefault();
                apply(suggestions[active] ?? suggestions[0]!);
                return;
              }
              if (e.key === "Escape") {
                e.preventDefault();
                setDismissed(sugKey);
                return;
              }
            }
            if (showNone && e.key === "Escape") {
              e.preventDefault();
              setDismissed(sugKey);
              return;
            }
            // Backspace in an empty box takes off the last thing attached.
            if (e.key === "Backspace" && !text && e.currentTarget.selectionStart === 0) {
              if (picked.length) {
                e.preventDefault();
                setPicked((xs) => xs.slice(0, -1));
                return;
              }
              if (!p.fixedConnectors && attached.length) {
                e.preventDefault();
                setAttached((a) => a.slice(0, -1));
                return;
              }
            }
            if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
              e.preventDefault();
              void submit();
            }
          }}
          className="block w-full resize-none bg-transparent px-4 pt-3 pb-1 text-body text-text outline-none placeholder:text-text-3 k-focus-plain focus-visible:outline-none"
        />
        {showSug ? (
          slash ? (
            <ul id={listId} role="listbox" aria-label="Commands" className="mx-2 mb-1 max-h-56 overflow-y-auto rounded-menu border border-border-2 bg-glass-overlay p-1 shadow-popover k-glass-overlay">
              {suggestions.map((s, i) => (
                <li
                  key={s.key}
                  id={`${listId}-${i}`}
                  role="option"
                  aria-selected={i === active}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    apply(s);
                  }}
                  className="flex cursor-pointer items-center gap-2 rounded-[6px] px-2 py-1 text-body-sm aria-selected:bg-hover"
                >
                  <Slash aria-hidden className="size-3.5 text-text-3" />
                  <span className="font-mono text-[12px] text-text">{s.label}</span>
                  {s.hint ? <span className="min-w-0 flex-1 truncate text-text-2">{s.hint}</span> : null}
                </li>
              ))}
            </ul>
          ) : (
            <div
              id={listId}
              role="listbox"
              aria-label="Add context"
              aria-busy={searching || undefined}
              className="mx-2 mb-1 max-h-[22rem] overflow-y-auto rounded-menu border border-border-2 bg-glass-overlay p-1 shadow-popover k-glass-overlay"
              data-testid="mention-menu"
            >
              {groupOrder.map((g) => {
                const rows = suggestions.map((s, i) => ({ s, i })).filter((x) => x.s.group === g);
                if (!rows.length) return null;
                return (
                  <div key={g} role="group" aria-labelledby={`${listId}-g-${g}`} className="py-0.5">
                    <div id={`${listId}-g-${g}`} role="presentation" className="px-2 pt-1 pb-0.5 text-[11px] font-semibold tracking-wide text-text-3 uppercase">
                      {g}
                    </div>
                    {rows.map(({ s, i }) => (
                      <div
                        key={s.key}
                        id={`${listId}-${i}`}
                        role="option"
                        aria-selected={i === active}
                        onMouseDown={(e) => {
                          e.preventDefault();
                          apply(s);
                        }}
                        onMouseEnter={() => setActive(i)}
                        className="flex cursor-pointer items-center gap-2 rounded-[6px] px-2 py-1 text-body-sm aria-selected:bg-hover [&_svg]:size-3.5 [&_svg]:shrink-0 [&_svg]:text-text-3"
                      >
                        {s.connector ? <ConnectorLogo c={s.connector} size={16} /> : s.pick ? pickedIcon[s.pick.kind] : <AtSign aria-hidden />}
                        <span className={cn("shrink-0 text-text", s.pick?.kind === "skill" || s.connector ? "text-body-sm" : "font-mono text-[12px]")}>{s.label}</span>
                        {s.hint ? <span className="min-w-0 flex-1 truncate text-text-3">{s.hint}</span> : null}
                      </div>
                    ))}
                  </div>
                );
              })}
            </div>
          )
        ) : showNone ? (
          <p role="status" className="mx-2 mb-1 rounded-menu border border-border-2 bg-glass-overlay px-3 py-2 text-body-sm text-text-2 k-glass-overlay" data-testid="mention-none">
            {at && at[2] ? `No files, findings or skills match “${at[2]}”.` : "No files, findings or skills to add yet."}
          </p>
        ) : null}
        <div className="flex flex-wrap items-center gap-1 px-2 pb-2">
          <DropdownMenu
            align="start"
            width={260}
            trigger={
              <button type="button" aria-label="Add context" title="Add context" className={cn(chip, "w-7 shrink-0 justify-center px-0")}>
                <Plus aria-hidden />
              </button>
            }
            items={[
              ...(canAttach
                ? connected
                    .filter((c) => !attached.includes(c.id))
                    .map((c) => ({ key: `c:${c.id}`, label: `Attach ${c.name}`, description: c.account ? `Connector · ${c.account}` : "Connector", icon: <ConnectorLogo c={c} size={16} />, onSelect: () => setAttached((a) => [...a, c.id]) }))
                : []),
              { key: "mention", label: "Add a file, finding or skill", description: "Type @ and part of its name, for example @login", icon: <AtSign />, onSelect: () => (setText((t) => `${t}${t && !t.endsWith(" ") ? " " : ""}@`), setDismissed(null), requestAnimationFrame(() => innerRef.current?.focus())) },
              { key: "commands", label: "Commands", description: "Type /: scan, reproduce, fix, explain", icon: <Slash />, onSelect: () => (setText((t) => `${t}${t && !t.endsWith(" ") ? " " : ""}/`), requestAnimationFrame(() => innerRef.current?.focus())) },
            ]}
          />
          {p.fixedModel !== undefined ? (
            <span className={cn(chip, "cursor-default hover:bg-transparent hover:text-text-2")} title="The model this thread uses">
              <Sparkles aria-hidden />
              <span className="truncate">{modelLabel}</span>
            </span>
          ) : (
            <DropdownMenu
              align="start"
              width={320}
              trigger={
                <button type="button" aria-label={`Model: ${modelLabel}. Change`} className={chip}>
                  <Sparkles aria-hidden />
                  <span className="truncate">{modelLabel}</span>
                  <ChevronDown aria-hidden />
                </button>
              }
              items={modelOpts.map((o) => ({
                key: o.value,
                label: o.label,
                description: [o.group, o.description].filter(Boolean).join(" · ") || undefined,
                icon: o.value === model ? <Check /> : undefined,
                onSelect: () => setModel(o.value),
              }))}
            />
          )}
          {p.fixedLevel !== undefined ? (
            <span className={cn(chip, "cursor-default hover:bg-transparent hover:text-text-2")} title="The most this thread can do on its own">
              <Gauge aria-hidden />
              <span className="whitespace-nowrap">{levelLabel(levelNow)}</span>
            </span>
          ) : (
            <DropdownMenu
              align="start"
              width={340}
              trigger={
                <button type="button" aria-label={`Most it can do here: ${levelLabel(levelNow)}. Change`} className={chip}>
                  <Gauge aria-hidden />
                  <span className="whitespace-nowrap">{levelLabel(levelNow)}</span>
                  <ChevronDown aria-hidden />
                </button>
              }
              items={[
                { type: "label", label: "Most it can do here" },
                ...automationLevels.map((l) => {
                  const locked = envLevel !== undefined && l.level > envLevel;
                  return {
                    key: String(l.level),
                    label: l.label,
                    description: l.description,
                    icon: l.level === level ? <Check /> : undefined,
                    disabled: locked,
                    disabledReason: locked ? `${environmentLabels[env]} allows at most ${levelLabel(envLevel!)}. Change it in Settings › Automation levels.` : undefined,
                    onSelect: () => setLevel(l.level as AutomationLevel),
                  };
                }),
                { type: "separator" },
                { key: "settings", label: "Change what is allowed", description: `Settings › Automation levels (${environmentLabels[env].toLowerCase()})`, onSelect: () => navigate("/settings?section=automation") },
              ]}
            />
          )}
          <span className="flex-1" />
          {running ? (
            text.trim() ? (
              <button type="submit" aria-label="Send to the running thread" disabled={!canSend} className={cn("grid size-8 cursor-pointer place-items-center rounded-pill bg-primary text-on-primary hover:bg-primary-hover disabled:cursor-not-allowed disabled:opacity-50", focusRing)}>
                <ArrowUp aria-hidden className="size-4" />
              </button>
            ) : (
              <button type="button" aria-label="Stop this thread" onClick={p.onStop} disabled={p.stopping} className={cn("grid size-8 cursor-pointer place-items-center rounded-pill bg-text text-[var(--ws-surface)] hover:opacity-90 disabled:opacity-60", focusRing)}>
                <Square aria-hidden className="size-3 fill-current" />
              </button>
            )
          ) : (
            <button
              type="submit"
              aria-label={p.state === "new" ? "Start the thread" : "Send"}
              aria-disabled={!canSend || undefined}
              title={needsModel ? "Connect a model first, just above." : blocked ? p.blockedReason : !text.trim() ? "Write a message first." : undefined}
              className={cn("grid size-8 cursor-pointer place-items-center rounded-pill bg-primary text-on-primary hover:bg-primary-hover aria-disabled:cursor-not-allowed aria-disabled:bg-hover aria-disabled:text-text-3", focusRing)}
            >
              <ArrowUp aria-hidden className="size-4" />
            </button>
          )}
        </div>
      </form>
      <div className="flex min-w-0 items-center gap-1 px-1">
        {p.onPlaceChange ? (
          <DropdownMenu
            align="start"
            side="top"
            width={340}
            trigger={
              <button type="button" aria-label={`Runs on ${placeLabel(p.place, p.locations)}. Change`} className={chip}>
                {placeIcon[p.place]}
                <span className="truncate">{placeLabel(p.place, p.locations)}</span>
                <ChevronDown aria-hidden />
              </button>
            }
            items={[
              { type: "label", label: "Where this thread runs" },
              ...(p.locations ?? []).map((l) => ({
                key: l.id,
                label: l.id === "repository" ? placeLabel("repository", p.locations) : l.label,
                icon: l.id === p.place ? <Check /> : placeIcon[l.id],
                description: l.available ? l.code_goes : undefined,
                disabled: !l.available,
                disabledReason: l.reason,
                onSelect: () => p.onPlaceChange!(l.id),
              })),
            ]}
          />
        ) : (
          <span className={cn(chip, "cursor-default hover:bg-transparent hover:text-text-2")}>
            {placeIcon[p.place]}
            <span className="truncate">{placeLabel(p.place, p.locations)}</span>
          </span>
        )}
        {p.project ? (
          p.onProjectChange && (p.projects?.length ?? 0) > 1 ? (
            <DropdownMenu
              align="start"
              side="top"
              width={300}
              trigger={
                <button type="button" aria-label={`Project: ${p.project.name}. Change`} className={chip}>
                  <Folder aria-hidden />
                  <span className="truncate">{p.project.name}</span>
                  <ChevronDown aria-hidden />
                </button>
              }
              items={(p.projects ?? []).map((x) => ({ key: x.id, label: x.name, description: x.path, icon: x.id === p.project!.id ? <Check /> : <Folder />, onSelect: () => p.onProjectChange!(x.id) }))}
            />
          ) : (
            <span className={cn(chip, "cursor-default hover:bg-transparent hover:text-text-2")} title={p.project.path}>
              <Folder aria-hidden />
              <span className="truncate">{p.project.name}</span>
            </span>
          )
        ) : null}
        {(p.fixedConnectors ?? []).map((cid) => {
          const c = (connectorsQ.data?.items ?? []).find((x) => x.id === cid);
          const name = c?.name ?? cid;
          return (
            <span key={cid} className={cn(chip, "cursor-default hover:bg-transparent hover:text-text-2")} title={c?.callable ? CONNECTOR_CALLABLE : CONNECTOR_NOTE} data-testid="connector-chip">
              {c ? <ConnectorLogo c={c} size={14} /> : <Plug aria-hidden />}
              <span className="truncate">{name}</span>
            </span>
          );
        })}
        <span className="flex-1" />
        <ContextRing pct={p.contextPct} />
      </div>
      {p.state === "new" && attached.length
        ? (() => {
            const items = connectorsQ.data?.items ?? [];
            const notYet = attached.filter((id) => !items.find((c) => c.id === id)?.callable);
            return (
              <p className="px-2 text-label text-text-3">
                {notYet.length ? `${notYet.map((id) => items.find((c) => c.id === id)?.name ?? id).join(", ")}: ${CONNECTOR_NOTE}` : CONNECTOR_CALLABLE}
              </p>
            );
          })()
        : null}
      {p.state === "new" && loc ? (
        <p id={blocked ? `${id}-blocked` : undefined} className={cn("px-2 text-label", blocked && !p.quietBlocked ? "text-medium" : "text-text-3")} data-testid="where-code-goes">
          {blocked && !p.quietBlocked ? p.blockedReason : `${loc.code_goes} ${loc.result}`}
          {blocked && p.quietBlocked ? <span className="sr-only">{` ${p.blockedReason}`}</span> : null}
        </p>
      ) : p.blockedReason ? (
        <p id={`${id}-blocked`} className="px-2 text-label text-medium">
          {p.blockedReason}
        </p>
      ) : null}
    </div>
  );
}
