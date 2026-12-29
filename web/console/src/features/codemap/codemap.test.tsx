import * as React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderWithProviders } from "./testRender";
import { fakeApi } from "../../../test/server";
import { page, prefsFixture, statusFixture } from "../../../test/fixtures";
import { findingSummary } from "../../../test/find-fixtures";
import { buildTree, computeMap, indexTree } from "./buildTree";
import CodeMapPage, { noThreeDReason } from "./CodeMapPage";
import { FindingFlowPanel } from "./FindingFlowPanel";
import { FileLocator } from "./FileLocator";
import { GuardrailFunnel, funnelGroups } from "./GuardrailFunnel";
import { RepoMap2D } from "./RepoMap2D";
import { NO_FLOW_TEXT, TaintFlow } from "./TaintFlow";
import { TreeView } from "./TreeView";
import { counts, flowFixture, largeFiles, smallMap } from "./testFixtures";
import type { CodeMapFile } from "./types";
import type { RepoMap3DProps } from "./RepoMap3D";
import type { GuardSession } from "../../api";

// The real 3D scene needs WebGL; the page test uses this stand-in and RepoMap3D.test.tsx covers
// the scene itself with a stand-in renderer.
const scene: { last?: RepoMap3DProps } = {};
vi.mock("./RepoMap3D", () => ({
  default: (p: RepoMap3DProps) => {
    scene.last = p;
    return <div data-testid="scene-3d" role="img" aria-label={p.summary} />;
  },
}));

/** matchMedia that answers min-width / max-width queries for a given viewport width. */
function setViewport(width: number) {
  vi.stubGlobal("matchMedia", (query: string) => {
    const min = /min-width:\s*(\d+)px/.exec(query);
    const max = /max-width:\s*(\d+)px/.exec(query);
    const matches = (min ? width >= Number(min[1]) : true) && (max ? width <= Number(max[1]) : true) && !query.includes("prefers-reduced");
    return { matches, media: query, onchange: null, addListener() {}, removeListener() {}, addEventListener() {}, removeEventListener() {}, dispatchEvent: () => false };
  });
  window.matchMedia = globalThis.matchMedia;
}

function setWebGL2(on: boolean) {
  if (on) {
    vi.stubGlobal("WebGL2RenderingContext", function WebGL2RenderingContext() {});
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockImplementation(((kind: string) => (kind === "webgl2" ? ({} as RenderingContext) : null)) as never);
  }
}

beforeEach(() => {
  // jsdom has no layout: give every element a desktop-sized box so the map lays out.
  vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockReturnValue({ x: 0, y: 0, top: 0, left: 0, right: 800, bottom: 480, width: 800, height: 480, toJSON: () => ({}) } as DOMRect);
  setViewport(1440);
  scene.last = undefined;
});
afterEach(() => vi.restoreAllMocks());

function routes(over: Record<string, unknown> = {}) {
  const f1 = findingSummary(1, { uid: "fnd_login", id: "KST-1", title: "SQL query built from request input", severity: "critical", label: "verified", location: { file: "src/auth/login.py", start_line: 12 } });
  const f2 = findingSummary(2, { uid: "fnd_login2", id: "KST-2", title: "Weak password hash", severity: "critical", label: "likely", location: { file: "src/auth/login.py", start_line: 40 } });
  return fakeApi({
    "GET status": statusFixture({ project: { id: "prj_1", name: "shop-api" } as never }),
    "GET projects": page([{ id: "prj_1", name: "shop-api", path: "/w/shop-api", created_at: "2026-12-01T00:00:00Z" }]),
    "GET settings/preferences": prefsFixture,
    "GET projects/prj_1/codemap": smallMap(),
    "GET findings": (c: { query: URLSearchParams }) => ({ body: page(c.query.get("file")?.startsWith("src/auth") ? [f1, f2] : []) }),
    "GET findings/fnd_login/flow": { body: flowFixture({ finding_uid: "fnd_login", finding_id: "KST-1" }) },
    ...over,
  });
}

describe("noThreeDReason", () => {
  it("offers 3D only with WebGL 2 on a graphics card, quality on and a wide screen", () => {
    expect(noThreeDReason({ webgl2: true, quality: "low", narrow: false })).toBeNull();
    expect(noThreeDReason({ webgl2: false, quality: "high", narrow: false })).toMatch(/WebGL 2/);
    expect(noThreeDReason({ webgl2: true, quality: "off", narrow: false })).toMatch(/turned off in Settings/);
    expect(noThreeDReason({ webgl2: true, quality: "high", narrow: true })).toMatch(/Phones show the flat map/);
    expect(noThreeDReason({ webgl2: true, software: true, quality: "high", narrow: false })).toMatch(/without the graphics card/);
  });
});

describe("Code map page", () => {
  it("says what it shows, draws the flat map without WebGL 2, and lists the files in a tree", async () => {
    routes();
    renderWithProviders(<CodeMapPage />, { path: "/findings/map" });
    expect(await screen.findByTestId("codemap-title")).toHaveTextContent("6 files with open findings, out of 7 files in the project");
    expect(screen.getByTestId("codemap-canvas")).toHaveAttribute("data-view", "2d");
    expect(screen.getByRole("tab", { name: "3D" })).toHaveAttribute("aria-disabled", "true");
    expect(screen.getByText(/needs WebGL 2/)).toBeInTheDocument();
    expect(await screen.findByRole("group", { name: /Map of 6 files with open findings\. Most serious: src\/auth, 1 confirmed critical\./ })).toBeInTheDocument();
    expect(screen.getByRole("tree", { name: "Files with open findings" })).toBeInTheDocument();
    expect(scene.last).toBeUndefined();
  });

  it("opens the 3D view where WebGL 2 is available, and falls back to flat when quality is Off", async () => {
    setWebGL2(true);
    routes();
    const r = renderWithProviders(<CodeMapPage />);
    await screen.findByTestId("scene-3d");
    expect(screen.getByTestId("codemap-canvas")).toHaveAttribute("data-view", "3d");
    expect(scene.last?.quality).toBe("low");
    r.unmount();

    routes({ "GET settings/preferences": { ...prefsFixture, quality_3d: "off" } });
    renderWithProviders(<CodeMapPage />);
    await waitFor(() => expect(screen.getByText(/turned off in Settings/)).toBeInTheDocument());
    expect(screen.getByTestId("codemap-canvas")).toHaveAttribute("data-view", "2d");
  });

  it("phones get the flat map and the tree below it", async () => {
    setWebGL2(true);
    setViewport(390);
    routes();
    renderWithProviders(<CodeMapPage />);
    await screen.findByTestId("codemap-title");
    await waitFor(() => expect(screen.getByTestId("codemap-canvas")).toHaveAttribute("data-view", "2d"));
    expect(screen.queryByTestId("scene-3d")).toBeNull();
    const tree = screen.getByRole("tree");
    expect(screen.getByTestId("codemap-canvas").compareDocumentPosition(tree) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it("keeps the map and the tree in step, both ways, and opens the block's findings and data flow", async () => {
    const user = userEvent.setup();
    routes();
    renderWithProviders(<CodeMapPage />);
    await screen.findByTestId("codemap-title");
    const map = await screen.findByRole("group", { name: /Map of 6 files/ });

    // Map → tree
    const block = within(map).getByRole("button", { name: /^src\/auth\/session\.py\./ });
    await user.click(block);
    await waitFor(() => expect(block).toHaveAttribute("aria-pressed", "true"));
    const item = await screen.findByRole("treeitem", { name: /^session\.py,/ });
    expect(item).toHaveAttribute("aria-selected", "true");
    expect(screen.getByTestId("codemap-selection")).toHaveTextContent("src/auth/session.py");

    // Tree → map
    await user.click(within(screen.getByRole("treeitem", { name: /^login\.py,/ })).getByText("login.py"));
    await waitFor(() => expect(within(map).getByRole("button", { name: /^src\/auth\/login\.py\./ })).toHaveAttribute("aria-pressed", "true"));
    expect(within(map).getByRole("button", { name: /^src\/auth\/session\.py\./ })).toHaveAttribute("aria-pressed", "false");

    // Findings of the file, then how the input travels.
    const panel = screen.getByTestId("codemap-selection");
    expect(within(panel).getByRole("link", { name: "Open in list" })).toHaveAttribute("href", `/findings?q=${encodeURIComponent("status:open file~src/auth/login.py")}`);
    await user.click(await within(panel).findByRole("button", { name: /KST-1/ }));
    expect(await within(panel).findByRole("list", { name: "How the input travels" })).toBeInTheDocument();
    expect(within(panel).getByRole("link", { name: /Open finding/ })).toHaveAttribute("href", "/findings/KST-1");
  });

  it("sized by file size, draws every file, files without findings in grey", async () => {
    routes();
    renderWithProviders(<CodeMapPage />, { path: "/?size=bytes" });
    await screen.findByTestId("codemap-title");
    const map = await screen.findByRole("group", { name: /Map of/ });
    // Every file with a size is drawn; the deleted file has no size, so it is listed in the tree only.
    expect(within(map).getAllByRole("button")).toHaveLength(7);
    expect(within(map).getByRole("button", { name: /^README\.md\. No open findings/ })).toBeInTheDocument();
    expect(screen.getByRole("treeitem", { name: /^removed\.py,\s?1\s?open finding.*no longer in the project folder/ })).toBeInTheDocument();
    expect(screen.getByText(/files without open findings are grey/)).toBeInTheDocument();
  });

  it("says when there is nothing open, and offers every file by size", async () => {
    const user = userEvent.setup();
    const files = smallMap().files.map((f) => ({ ...f, findings: undefined }));
    routes({ "GET projects/prj_1/codemap": smallMap({ files, open_findings: 0, files_with_findings: 0 }) });
    renderWithProviders(<CodeMapPage />);
    expect(await screen.findByRole("heading", { name: "No open findings" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Show every file by size" }));
    expect(await screen.findByRole("group", { name: /Map of 8 files\. None has open findings\./ })).toBeInTheDocument();
  });

  it("when the folder cannot be read, draws only files with findings and says so", async () => {
    routes({ "GET projects/prj_1/codemap": smallMap({ inventory: "unavailable", files_total: undefined }) });
    renderWithProviders(<CodeMapPage />);
    expect(await screen.findByTestId("codemap-title")).toHaveTextContent(/^6 files with open findings$/);
    expect(screen.getByText(/Only files with open findings are drawn/)).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Size by file size" })).toHaveAttribute("aria-disabled", "true");
  });

  it("shows the empty state when there is no project", async () => {
    fakeApi({ "GET status": statusFixture(), "GET projects": page([]), "GET settings/preferences": prefsFixture });
    renderWithProviders(<CodeMapPage />);
    expect(await screen.findByRole("heading", { name: "No project yet" })).toBeInTheDocument();
    expect(screen.getByText("kestiro init")).toBeInTheDocument();
  });

  it.each(["dark", "light"] as const)("has no axe violations (%s), with a file selected", async (theme) => {
    routes();
    renderWithProviders(<CodeMapPage />, { path: "/?file=src%2Fauth%2Flogin.py&finding=fnd_login", theme });
    await screen.findByRole("list", { name: "How the input travels" });
    await expectNoAxeViolations();
  });
});

describe("TreeView", () => {
  function setup() {
    const root = buildTree(smallMap().files, { sizeBy: "findings" });
    const index = indexTree(root);
    const onSelect = vi.fn();
    const onOpen = vi.fn();
    function Harness() {
      const [sel, setSel] = React.useState<string | null>(null);
      return (
        <TreeView
          root={root}
          index={index}
          selectedId={sel}
          onSelect={(id) => {
            setSel(id);
            onSelect(id);
          }}
          onOpen={onOpen}
          sizeBy="findings"
        />
      );
    }
    renderWithProviders(<Harness />);
    return { onSelect, onOpen };
  }
  const item = (name: RegExp) => screen.getByRole("treeitem", { name });

  it("moves with the arrow keys, opens and closes folders, and jumps with Home and End", async () => {
    const user = userEvent.setup();
    setup();
    // Top level: src/, config/, old/ (largest first); small trees start open.
    const src = item(/^src\/,/);
    expect(src).toHaveAttribute("aria-expanded", "true");
    expect(src).toHaveAttribute("tabindex", "0");
    src.focus();
    await user.keyboard("{ArrowLeft}");
    expect(src).toHaveAttribute("aria-expanded", "false");
    await user.keyboard("{ArrowRight}");
    expect(src).toHaveAttribute("aria-expanded", "true");
    await user.keyboard("{ArrowRight}");
    expect(item(/^auth\/,/)).toHaveFocus();
    await user.keyboard("{ArrowDown}");
    expect(item(/^api\/,/)).toHaveFocus();
    await user.keyboard("{ArrowUp}");
    expect(item(/^auth\/,/)).toHaveFocus();
    await user.keyboard("{ArrowLeft}{ArrowLeft}");
    expect(src).toHaveFocus();
    await user.keyboard("{End}");
    // config/ and old/ start open (a small top level), so the last item is old/removed.py.
    expect(item(/^removed\.py,/)).toHaveFocus();
    await user.keyboard("{Home}");
    expect(src).toHaveFocus();
  });

  it("moves to a name as you type it, and Enter shows that file's findings", async () => {
    const user = userEvent.setup();
    const { onSelect, onOpen } = setup();
    item(/^src\/,/).focus();
    await user.keyboard("c");
    expect(item(/^config\/,/)).toHaveFocus();
    await user.keyboard("{ArrowRight}{ArrowRight}");
    expect(item(/^settings\.py,/)).toHaveFocus();
    await user.keyboard("{Enter}");
    expect(onSelect).toHaveBeenLastCalledWith("config/settings.py");
    expect(onOpen).toHaveBeenLastCalledWith("config/settings.py");
    expect(item(/^settings\.py,/)).toHaveAttribute("aria-selected", "true");
  });

  it("names each item with its counts in words, not colour", () => {
    setup();
    expect(item(/^auth\/,/)).toHaveAccessibleName(/^auth\/,\s?3\s?open findings: 2 critical, 1 high · 2 confirmed, 1 likely$/);
    expect(item(/^old\/,/)).toHaveAttribute("aria-level", "1");
    expect(item(/^README|^removed/)).toHaveAttribute("aria-level", "2");
  });
});

describe("RepoMap2D", () => {
  it("moves between blocks with the arrow keys; Enter opens the block", async () => {
    const user = userEvent.setup();
    const map = computeMap(smallMap().files, { sizeBy: "findings" }, 800, 480);
    const index = indexTree(map.root);
    const onSelect = vi.fn();
    const onOpen = vi.fn();
    renderWithProviders(<RepoMap2D map={map} index={index} selectedId={null} onSelect={onSelect} onOpen={onOpen} summary="Map" />);
    const blocks = screen.getAllByRole("button");
    expect(blocks).toHaveLength(6);
    expect(blocks.filter((b) => b.getAttribute("tabindex") === "0")).toHaveLength(1);
    blocks[0]!.focus();
    await user.keyboard("{ArrowRight}");
    expect(blocks[1]).toHaveFocus();
    await user.keyboard("{End}");
    expect(blocks[5]).toHaveFocus();
    await user.keyboard("{Enter}");
    expect(onOpen).toHaveBeenCalledWith(blocks[5]!.getAttribute("data-node-id"));
    expect(onSelect).toHaveBeenCalled();
  });

  it("uses a canvas above 1,500 blocks, with the summary as its name", async () => {
    const { largeFiles } = await import("./testFixtures");
    const map = computeMap(largeFiles(2500, 1), { sizeBy: "findings" }, 1200, 700);
    expect(map.blocks).toBeGreaterThan(1500);
    renderWithProviders(<RepoMap2D map={map} index={indexTree(map.root)} selectedId={null} summary="Map of many files" />);
    expect(screen.getByRole("img", { name: "Map of many files" }).tagName).toBe("CANVAS");
    expect(screen.queryAllByRole("button")).toHaveLength(0);
  });
});

describe("TaintFlow", () => {
  it("shows source, steps and sink with their role words, and selects a step", async () => {
    const user = userEvent.setup();
    const onSelect = vi.fn();
    renderWithProviders(
      <TaintFlow
        steps={[
          { index: 2, location: { file: "a.py", start_line: 9 }, role: "sink" },
          { index: 0, location: { file: "a.py", start_line: 3 }, role: "source", symbol: "name" },
          { index: 1, location: { file: "lib/q.py", start_line: 20 }, role: "step", symbol: "build_query" },
        ]}
        selected={2}
        onSelect={onSelect}
      />,
    );
    const nodes = within(screen.getByRole("list", { name: "How the input travels" })).getAllByRole("button");
    expect(nodes.map((n) => n.getAttribute("data-role"))).toEqual(["source", "step", "sink"]);
    expect(nodes[0]).toHaveTextContent("Input enters");
    expect(nodes[0]).toHaveTextContent("a.py:3");
    expect(nodes[1]).toHaveTextContent("Passes through");
    expect(nodes[1]).toHaveTextContent("build_query");
    expect(nodes[2]).toHaveTextContent("Reaches");
    expect(nodes[2]).toHaveAttribute("aria-pressed", "true");
    await user.click(nodes[1]!);
    expect(onSelect).toHaveBeenCalledWith(1);
  });

  it("shows a step that has no place in the code without an empty file name", () => {
    renderWithProviders(
      <TaintFlow
        steps={[
          { index: 0, location: { file: "", start_line: 0 }, role: "source", note: "id from the address" },
          { index: 1, location: { file: "routes/orders.js", start_line: 12 }, role: "sink" },
        ]}
      />,
    );
    const nodes = within(screen.getByRole("list", { name: "How the input travels" })).getAllByRole("button");
    expect(nodes[0]).toHaveTextContent("id from the address");
    expect(nodes[0]!.textContent).not.toContain(":0");
    expect(nodes[1]).toHaveTextContent("routes/orders.js:12");
  });

  it("says so when there is no flow", () => {
    renderWithProviders(<TaintFlow steps={[{ index: 0, location: { file: "a.py", start_line: 3 } }]} />);
    expect(screen.getByText(NO_FLOW_TEXT)).toBeInTheDocument();
    expect(screen.queryByRole("list")).toBeNull();
  });
});

describe("FindingFlowPanel", () => {
  it("draws the flow and the selected step's lines with the line highlighted", async () => {
    const user = userEvent.setup();
    fakeApi({ "GET findings/KST-3/flow": { body: flowFixture() } });
    renderWithProviders(<FindingFlowPanel findingId="KST-3" />);
    const list = await screen.findByRole("list", { name: "How the input travels" });
    // The sink is shown first.
    expect(document.querySelector("[data-highlight]")).toHaveAttribute("data-line", "11");
    await user.click(within(list).getAllByRole("button")[0]!);
    expect(document.querySelector("[data-highlight]")).toHaveAttribute("data-line", "8");
    expect(screen.getByText(/Worked out from the code in the project folder/)).toBeInTheDocument();
  });

  it.each([
    ["single_place", NO_FLOW_TEXT],
    ["not_found", /no longer has this problem/],
    ["unsupported", /no data flow to show/],
    ["unreadable", /could not be read/],
  ] as const)("explains the %s answer", async (status, text) => {
    fakeApi({ "GET findings/KST-3/flow": { body: flowFixture({ status, steps: status === "single_place" ? flowFixture().steps.slice(1) : [] }) } });
    renderWithProviders(<FindingFlowPanel findingId="KST-3" />);
    expect(await screen.findByText(text)).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "How the input travels" })).toBeNull();
  });

  it.each(["dark", "light"] as const)("has no axe violations (%s)", async (theme) => {
    fakeApi({ "GET findings/KST-3/flow": { body: flowFixture() } });
    renderWithProviders(<FindingFlowPanel findingId="KST-3" />, { theme });
    await screen.findByRole("list", { name: "How the input travels" });
    await expectNoAxeViolations();
  });
});

describe("FileLocator", () => {
  it("outlines the file and says where it sits", async () => {
    fakeApi({ "GET projects/prj_1/codemap": smallMap({ inventory: "skipped", files_total: undefined }) });
    renderWithProviders(<FileLocator projectId="prj_1" file="src/auth/login.py" mapHref="/findings/map?file=src%2Fauth%2Flogin.py" />);
    expect(await screen.findByText("src/auth/login.py has 2 open findings; it is one of 6 files with open findings, 2 of them in src/auth/.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open the map" })).toHaveAttribute("href", "/findings/map?file=src%2Fauth%2Flogin.py");
    // Quiet: no severity colours or stripes, only the file in the selected tint.
    const rects = [...document.querySelectorAll("figure svg rect")] as SVGRectElement[];
    expect(rects.some((r) => (r.getAttribute("style") ?? "").includes("hatch"))).toBe(false);
    expect(rects.some((r) => /--k-(critical|high|medium|lead)/.test(r.getAttribute("style") ?? ""))).toBe(false);
    expect(rects.filter((r) => (r.getAttribute("style") ?? "").includes("--k-selected"))).toHaveLength(1);
    await expectNoAxeViolations();
  });
});

describe("FileLocator sizes", () => {
  const one = (path: string, n = 1) => ({ path, bytes: 100, findings: counts({ medium: n, likely: n }) });
  async function render(files: CodeMapFile[], file: string) {
    fakeApi({ "GET projects/prj_1/codemap": smallMap({ inventory: "skipped", files_total: undefined, files, files_with_findings: files.length, open_findings: files.length }) });
    renderWithProviders(<FileLocator projectId="prj_1" file={file} />);
    await screen.findByText(new RegExp(`^${file.replace(/[.]/g, "\\.")} has`));
    return document.querySelector("figure > div") as HTMLElement;
  }

  it("one file: a short box, the file named inside", async () => {
    const box = await render([one("api/app.py", 2)], "api/app.py");
    expect(box.style.height).toBe("48px");
    expect(screen.getByTestId("locator-label")).toHaveTextContent("app.py · 2 open");
  });

  it("three files: every block named with its count, box sized to them", async () => {
    const box = await render([one("api/app.py", 3), one("api/users.py", 2), one("settings.py", 2)], "api/app.py");
    expect(box.style.height).toBe("64px");
    const texts = [...box.querySelectorAll("text")].map((t) => t.textContent);
    expect(texts).toContain("app.py · 3 open");
    expect(texts.some((t) => t?.startsWith("users.py"))).toBe(true);
    expect(texts.some((t) => t?.startsWith("settings.py"))).toBe(true);
  });

  it("prints no other label under the name of the finding's file", () => {
    const files = [one("api/orders.py", 2), one("api/settings.py", 2), one("api/app.py"), one("api/admin.py"), one("package-lock.json", 8), one("deploy/shop.yaml", 5), one("deploy/main.tf"), one("web/search.js", 2), one("requirements.txt", 2)];
    let folders = 0;
    for (const width of [260, 408, 560, 800]) {
      const map = computeMap(files, { sizeBy: "findings" }, width, 112);
      for (const f of files) {
        const { container, unmount } = renderWithProviders(<RepoMap2D map={map} index={indexTree(map.root)} selectedId={f.path} summary="Map" compact labelAll />);
        const box = (t: Element) => {
          const lines = [t.firstChild?.textContent ?? "", t.querySelector("tspan")?.textContent ?? ""];
          const [x, y] = [Number(t.getAttribute("x")), Number(t.getAttribute("y"))];
          return { x, right: x + Math.max(...lines.map((l) => l.length)) * 6, top: y - 9, bottom: lines[1] ? y + 17 : y + 2 };
        };
        const name = box(within(container).getByTestId("locator-label"));
        const others = [...container.querySelectorAll("text:not([data-testid])")];
        folders += others.filter((t) => t.textContent?.endsWith("/")).length;
        const under = others.filter((t) => {
          const o = box(t);
          return o.x < name.right && o.right > name.x && o.top < name.bottom && o.bottom > name.top;
        });
        expect(under.map((t) => t.textContent), `${f.path} at ${width}`).toEqual([]);
        unmount();
      }
    }
    expect(folders).toBeGreaterThan(0); // the other folders keep their names
  });

  it("many files: the full box, only the finding's file named", async () => {
    const files = [...largeFiles(250, 1).filter((f) => f.findings), one("api/app.py", 1)];
    expect(files.length).toBeGreaterThan(200);
    const box = await render(files, "api/app.py");
    expect(box.style.height).toBe("132px");
    const texts = [...box.querySelectorAll("text")];
    expect(texts).toHaveLength(1);
    expect(texts[0]).toHaveTextContent("app.py · 1 open");
    await expectNoAxeViolations();
  });
});

describe("GuardrailFunnel", () => {
  const session = (over: Partial<GuardSession>): GuardSession => ({
    id: "s",
    agent_id: "a",
    agent_name: "billing-bot",
    started_at: "2026-12-20T09:00:00Z",
    calls: 0,
    cost_usd: 0,
    hash_head: "h",
    decisions: { allowed: 0, denied: 0, approved: 0, denied_by_person: 0, timed_out: 0, quarantined: 0, stopped: 0 },
    ...over,
  });

  it("groups decisions into allowed, held for a person and blocked", () => {
    const g = funnelGroups({ sessions: 1, calls: 12, partial: false, since: "", decisions: { allowed: 6, denied: 2, approved: 1, denied_by_person: 1, timed_out: 1, quarantined: 0, stopped: 0 } });
    expect(g.map((x) => [x.key, x.n])).toEqual([
      ["allowed", 6],
      ["held", 3],
      ["blocked", 2],
      ["waiting", 1],
    ]);
  });

  it("adds up every session since 24 hours ago, page by page", async () => {
    const api = fakeApi({
      "GET guard/sessions": (c: { query: URLSearchParams }) =>
        c.query.get("cursor")
          ? { body: page([session({ id: "s2", calls: 3, decisions: { allowed: 1, denied: 2, approved: 0, denied_by_person: 0, timed_out: 0, quarantined: 0, stopped: 0 } })]) }
          : { body: page([session({ id: "s1", calls: 4, decisions: { allowed: 2, denied: 0, approved: 1, denied_by_person: 0, timed_out: 1, quarantined: 0, stopped: 0 } })], "next") },
    });
    renderWithProviders(<GuardrailFunnel />);
    expect(await screen.findByText(/calls? from/)).toHaveTextContent("7 calls from 2 agent sessions in the last 24 hours.");
    const since = api.calls.find((c) => c.path === "guard/sessions")!.query.get("since")!;
    expect(Math.abs(Date.now() - 24 * 3600_000 - new Date(since).getTime())).toBeLessThan(60_000);
    const allowed = screen.getByText("Allowed by a rule").closest("li")!;
    expect(allowed).toHaveTextContent("3");
    const held = screen.getByText("Held for a person").closest("li")!;
    expect(held).toHaveTextContent("Approved1");
    expect(held).toHaveTextContent("No answer in time, denied1");
    await expectNoAxeViolations();
  });

  it("says when there were no calls", async () => {
    fakeApi({ "GET guard/sessions": page([]) });
    renderWithProviders(<GuardrailFunnel />);
    expect(await screen.findByText("No agent calls in the last 24 hours.")).toBeInTheDocument();
  });
});
