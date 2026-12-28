import * as React from "react";
import { describe, expect, it, vi } from "vitest";
import { configure, act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderApp } from "./render";
import { fakeApi } from "./server";
import { prefsFixture, statusFixture } from "./fixtures";
import { coverageFixture, protectRoutes } from "./protect.fixtures";
import { headline, mapModules, moduleForDomain, moduleViews } from "../src/features/coverage/protection-map/mapping";
import { sound, SoundPlayer } from "../src/lib/sound";
import type { CoverageDomainKey } from "../src/api/types";
import type { SceneProps } from "../src/features/coverage/protection-map/ProtectionMapScene";

// Pages are lazy chunks; the first render of a file can take over a second when every file runs at once.
configure({ asyncUtilTimeout: 5000 });

// The real scene needs WebGL, which jsdom does not have. This stand-in reports progress and a first
// frame like the real one, so the 3D view's controls, hotspots and inspector can be tested.
const sceneProps: { last?: SceneProps } = {};
vi.mock("../src/features/coverage/protection-map/ProtectionMapScene", () => ({
  default: (p: SceneProps) => {
    sceneProps.last = p;
    React.useEffect(() => {
      p.onProgress?.({ loaded: 4_000_000, total: 9_300_000 });
      const t = setTimeout(() => p.onReady?.({ firstFrameMs: 900 }), 10);
      return () => clearTimeout(t);
      // eslint-disable-next-line react-hooks/exhaustive-deps
    }, []);
    return <div data-testid="scene" />;
  },
}));

const allKeys: CoverageDomainKey[] = [
  "code_supply_chain",
  "ci_cd",
  "apps_apis",
  "ai_agents",
  "identity",
  "cloud_kubernetes",
  "endpoints_servers",
  "network_edge",
  "data_saas",
  "email_domains",
  "backups_recovery",
  "third_parties",
];

function enableWebGL() {
  // The list is the default view; these tests open the 3D view, as a person who chose it before.
  localStorage.setItem("kestiro.protection-map.view", "3d");
  vi.stubGlobal("WebGL2RenderingContext", class {});
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockImplementation((() => ({})) as unknown as HTMLCanvasElement["getContext"]);
}

describe("protection map: mapping (24 section 3)", () => {
  it("puts each of the twelve areas in exactly one module, and keys modules 1 to 7", () => {
    for (const k of allKeys) expect(mapModules.filter((m) => m.domains.includes(k))).toHaveLength(1);
    expect(mapModules.flatMap((m) => m.domains).sort()).toEqual([...allKeys].sort());
    expect(mapModules.map((m) => m.key)).toEqual(["1", "2", "3", "4", "5", "6", "7"]);
    expect(moduleForDomain("apps_apis").name).toBe("Edge, apps and APIs");
    expect(moduleForDomain("ai_agents").name).toBe("Code, CI/CD and AI agents");
  });

  it("derives each module's status from the API only", () => {
    const v = moduleViews(coverageFixture);
    const by = Object.fromEntries(v.map((x) => [x.id, x]));
    expect(by.edge!.status).toBe("critical");
    expect(by.edge!.openCritical).toBe(1);
    expect(by.code_ai!.status).toBe("needs_work");
    expect(by.external!.status).toBe("needs_work"); // not covered
    expect(by.servers!.status).toBe("holding");
    expect(by.validation!.status).toBe("unknown");
    expect(headline(v)).toBe("One confirmed critical in Edge, apps and APIs. 2 other modules need work.");
  });
});

describe("protection map: views", () => {
  it("falls back to the list with one sentence when the browser has no WebGL, every value from the API", async () => {
    fakeApi(protectRoutes());
    renderApp("/coverage?tab=map");
    expect(await screen.findByText("This browser cannot draw 3D graphics, so the map shows as a list.")).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: /Protection map as a list/ });
    expect(document.querySelector("main img")).toBeNull();
    for (const d of coverageFixture.domains) {
      const row = within(table).getByRole("link", { name: d.name }).closest("tr")!;
      expect(row).toHaveTextContent(String(d.controls));
      expect(row).toHaveTextContent(String(d.open_findings));
    }
    expect(within(table).getByRole("link", { name: "Applications and APIs" }).closest("tr")).toHaveTextContent("Protected");
    const moduleRow = [...table.querySelectorAll("tr")].find((tr) => tr.textContent?.includes("Edge, apps and APIs"))!;
    expect(moduleRow).toHaveTextContent("Confirmed critical");
    expect(screen.queryByTestId("scene")).not.toBeInTheDocument();
  });

  it("shows the list with a Settings link when 3D quality is off", async () => {
    enableWebGL();
    fakeApi(protectRoutes({ "GET settings/preferences": { ...prefsFixture, quality_3d: "off" } }));
    renderApp("/coverage?tab=map");
    expect(await screen.findByText(/3D is turned off in Settings/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Change it in Settings" })).toHaveAttribute("href", "/settings?section=appearance");
    expect(screen.queryByTestId("scene")).not.toBeInTheDocument();
  });

  it("opens as a list by default, with the 3D view one click away and nothing 3D loaded", async () => {
    vi.stubGlobal("WebGL2RenderingContext", class {});
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockImplementation((() => ({})) as unknown as HTMLCanvasElement["getContext"]);
    localStorage.removeItem("kestiro.protection-map.view");
    fakeApi(protectRoutes());
    renderApp("/coverage?tab=map");
    expect(await screen.findByRole("table", { name: /Protection map as a list/ })).toBeInTheDocument();
    expect(screen.queryByRole("progressbar", { name: "Loading the 3D models" })).not.toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "3D view" })).toHaveAttribute("aria-selected", "false");
  });

  it("loads the 3D view lazily with a byte progress bar, then real buttons for each module", async () => {
    enableWebGL();
    fakeApi(protectRoutes());
    renderApp("/coverage?tab=map");
    const bar = await screen.findByRole("progressbar", { name: "Loading the 3D models" });
    // While the models load: a still skeleton stage, never a picture (redesign spec 5.1).
    expect(screen.getByTestId("map-skeleton")).toBeInTheDocument();
    expect(document.querySelector("main img")).toBeNull();
    await waitFor(() => expect(bar).toHaveAttribute("aria-valuetext", "4.0 of 9.3 MB"));
    expect(bar).toHaveAttribute("aria-valuenow", "43");
    const edge = await screen.findByRole("button", { name: /Edge, apps and APIs: Confirmed critical/ });
    expect(screen.getByRole("button", { name: /Endpoints and servers: No open issues/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Continuous validation: No status reported/ })).toBeInTheDocument();
    expect(screen.getByText("One confirmed critical in Edge, apps and APIs. 2 other modules need work.")).toBeInTheDocument();
    await userEvent.click(edge);
    expect(edge).toHaveAttribute("aria-pressed", "true");
    const inspector = screen.getByRole("region", { name: "Edge, apps and APIs" });
    expect(within(inspector).getByRole("link", { name: "Applications and APIs" })).toHaveAttribute("href", "/coverage/apps_apis");
    expect(inspector).toHaveTextContent("2 controls · 3 open findings · 1 confirmed critical");
    expect(sceneProps.last?.selected).toBe("edge");
  });

  it("selects modules with keys 1 to 7, Escape goes back, and Pause motion stops the animation", async () => {
    enableWebGL();
    fakeApi(protectRoutes());
    renderApp("/coverage?tab=map");
    const edge = await screen.findByRole("button", { name: /Edge, apps and APIs/ });
    fireEvent.keyDown(edge, { key: "6" });
    expect(screen.getByRole("region", { name: "External surface and vendors" })).toHaveTextContent("kestiro assets add domain example.com");
    fireEvent.keyDown(edge, { key: "Escape" });
    expect(screen.getByRole("heading", { name: "Pick a module" })).toBeInTheDocument();
    expect(sceneProps.last?.motion).toBe(true);
    await userEvent.click(screen.getByRole("button", { name: "Pause motion" }));
    expect(sceneProps.last?.motion).toBe(false);
  });

  it("dims everything when agents are stopped", async () => {
    enableWebGL();
    fakeApi(protectRoutes({ "GET status": statusFixture({ kill: { global_engaged: true, switches: [] } }) }));
    renderApp("/coverage?tab=map");
    expect(await screen.findByText(/Every agent is stopped, so the map is dimmed/)).toBeInTheDocument();
    await waitFor(() => expect(sceneProps.last?.killEngaged).toBe(true));
  });

  it("switches to the list view and remembers it", async () => {
    enableWebGL();
    fakeApi(protectRoutes());
    renderApp("/coverage?tab=map");
    await screen.findByRole("button", { name: /Edge, apps and APIs/ });
    await userEvent.click(screen.getByRole("tab", { name: "List view" }));
    expect(await screen.findByRole("table", { name: /Protection map as a list/ })).toBeInTheDocument();
    expect(localStorage.getItem("kestiro.protection-map.view")).toBe("list");
  });

  it("plays the ambient loop only while the 3D view is drawn and sound is on, and stops it after", async () => {
    enableWebGL();
    // The saved preference wins over the local copy once it loads, so it says "on" here.
    fakeApi(protectRoutes({ "GET settings/preferences": { ...prefsFixture, sound_enabled: true } }));
    sound.setEnabled(true);
    sound.unlock();
    const stop = vi.fn();
    const start = vi.spyOn(sound, "start").mockReturnValue({ stop });
    const r = renderApp("/coverage?tab=map");
    await screen.findByRole("button", { name: /Edge, apps and APIs/ });
    await waitFor(() => expect(start).toHaveBeenCalledWith("dome-ambient-loop", { loop: true }));
    r.unmount();
    expect(stop).toHaveBeenCalled();
  });

  it("is accessible in both themes, 3D and list", async () => {
    for (const theme of ["dark", "light"] as const) {
      enableWebGL();
      fakeApi(protectRoutes());
      let r = renderApp("/coverage?tab=map", theme);
      await screen.findByRole("button", { name: /Edge, apps and APIs/ });
      await expectNoAxeViolations();
      r.unmount();
      vi.unstubAllGlobals();
      vi.restoreAllMocks();
      fakeApi(protectRoutes());
      r = renderApp("/coverage?tab=map", theme);
      await screen.findByRole("table", { name: /Protection map as a list/ });
      await expectNoAxeViolations();
      r.unmount();
    }
  });
});

describe("sound handles", () => {
  it("starts a sound the caller stops, only when on and unlocked; turning sound off stops it", () => {
    const made: { src: string; loop?: boolean; paused: boolean; volume: number }[] = [];
    const p = new SoundPlayer(
      (src) => {
        const a = { src, volume: 1, paused: false, loop: false as boolean | undefined, play: () => {}, pause: () => void (a.paused = true), currentTime: 3 };
        made.push(a);
        return a;
      },
      () => 0,
      () => "http://127.0.0.1:7420/",
    );
    expect(p.start("kill-switch-hold")).toBeNull();
    p.setEnabled(true);
    expect(p.start("kill-switch-hold")).toBeNull(); // no gesture yet
    p.unlock();
    const hold = p.start("kill-switch-hold")!;
    hold.stop();
    expect(made[0]!.paused).toBe(true);
    const loop = p.start("dome-ambient-loop", { loop: true })!;
    expect(made[1]!.loop).toBe(true);
    expect(made[1]!.volume).toBe(0.22);
    act(() => p.setEnabled(false));
    expect(made[1]!.paused).toBe(true);
    loop.stop();
  });
});
