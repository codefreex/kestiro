import * as THREE from "three";
import { describe, expect, it, vi } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { computeMap, indexTree } from "./buildTree";
import RepoMap3D, { sceneStats, type RendererLike } from "./RepoMap3D";
import { buildScene, fitDistance, geometryBytes } from "./scene";
import { HotSpots, hotSpots } from "./HotSpots";
import { largeFiles, smallMap } from "./testFixtures";
import { expectNoAxeViolations, renderWithProviders } from "./testRender";

/** A renderer that draws nothing: jsdom has no WebGL. Counts calls and disposal. */
function fakeRenderer() {
  const canvas = document.createElement("canvas");
  const r = {
    domElement: canvas,
    setPixelRatio: vi.fn(),
    setSize: vi.fn(),
    setClearColor: vi.fn(),
    render: vi.fn(),
    dispose: vi.fn(),
    info: { render: { calls: 3, triangles: 0 } },
  } satisfies RendererLike;
  return r;
}

describe("3D scene", () => {
  it.each([0.5, 0.8, 1.4, 2.5])("shows the whole map on a canvas of shape %s", (aspect) => {
    const box = new THREE.Box3(new THREE.Vector3(-10, 0, -7), new THREE.Vector3(10, 3, 7));
    const camera = new THREE.PerspectiveCamera(45, aspect, 0.05, 400);
    const v = THREE.MathUtils.degToRad(45) / 2;
    const dist = fitDistance(box, 0.9, 0.5, v, Math.atan(Math.tan(v) * aspect));
    camera.position.setFromSphericalCoords(dist, 0.9, 0.5);
    camera.lookAt(0, 0, 0);
    camera.updateMatrixWorld();
    const edge = Math.max(...[-10, 10].flatMap((x) => [0, 3].flatMap((y) => [-7, 7].flatMap((z) => { const p = new THREE.Vector3(x, y, z).project(camera); return [Math.abs(p.x), Math.abs(p.y)]; }))));
    // Every corner is inside, and one of them touches the edge: no closer and no farther than needed.
    expect(edge).toBeCloseTo(1, 5);
  });

  it("builds one instance per drawn block (caps on their top face) and a plinth per folder", () => {
    const map = computeMap(smallMap().files, { sizeBy: "findings" }, 800, 480);
    const index = indexTree(map.root);
    const s = buildScene(map, index, "dark");
    expect(s.blocks.count).toBe(6);
    expect(s.ids).toHaveLength(6);
    expect(s.plinths.count).toBe(map.items.filter((i) => !i.leaf).length);
    const kinds = Array.from((s.blocks.geometry.getAttribute("capKind") as { array: Float32Array }).array);
    expect(kinds.slice(0, 6).sort()).toEqual([0, 0, 1, 2, 2, 2]);
    // The tallest block is the file with the most finding weight.
    const tallest = s.ids[[...Array(s.ids.length).keys()].sort((a, b) => s.boxes[b * 6 + 5]! - s.boxes[a * 6 + 5]!)[0]!];
    expect(tallest).toBe("src/auth/login.py");
    s.dispose();
  });

  it("keeps 20,000 blocks under 2 MB of geometry", () => {
    const map = computeMap(largeFiles(20000, 1), { sizeBy: "findings" }, 1440, 760);
    const s = buildScene(map, indexTree(map.root), "light");
    expect(s.blocks.count).toBe(map.blocks);
    const bytes = geometryBytes(s);
    console.info(`[perf] 3D geometry for ${map.blocks} blocks: ${(bytes / 1024 / 1024).toFixed(2)} MB`);
    expect(bytes).toBeLessThan(2 * 1024 * 1024);
    s.dispose();
  });

  it("renders with a stand-in renderer, reports the first frame and disposes everything on unmount", async () => {
    const map = computeMap(smallMap().files, { sizeBy: "findings" }, 800, 480);
    const index = indexTree(map.root);
    const r = fakeRenderer();
    const onReady = vi.fn();
    const onSelect = vi.fn();
    const view = renderWithProviders(
      <RepoMap3D map={map} index={index} selectedId="src/auth/login.py" onSelect={onSelect} theme="dark" motion={false} quality="low" resetSignal={0} summary="Map of 6 files" onReady={onReady} createRenderer={() => r} />,
    );
    const host = screen.getByRole("img", { name: "Map of 6 files" });
    expect(host.querySelector("canvas")).toBe(r.domElement);
    expect(r.domElement).toHaveAttribute("aria-hidden", "true");
    await waitFor(() => expect(onReady).toHaveBeenCalled());
    expect(onReady.mock.calls[0]![0]).toMatchObject({ instances: 6 });
    expect(host).toHaveAttribute("data-instances", "6");
    expect(sceneStats.instances).toBe(6);
    expect(r.render).toHaveBeenCalled();
    // Pixel ratio 1 at Low quality.
    expect(r.setPixelRatio).toHaveBeenCalledWith(1);
    await expectNoAxeViolations();
    view.unmount();
    expect(r.dispose).toHaveBeenCalledTimes(1);
    expect(r.domElement.isConnected).toBe(false);
  });

  it("caps the pixel ratio at 1.5 at High quality", () => {
    const map = computeMap(smallMap().files, { sizeBy: "findings" }, 800, 480);
    const r = fakeRenderer();
    const dpr = window.devicePixelRatio;
    Object.defineProperty(window, "devicePixelRatio", { configurable: true, value: 3 });
    renderWithProviders(<RepoMap3D map={map} index={indexTree(map.root)} selectedId={null} onSelect={() => {}} theme="light" motion quality="high" resetSignal={0} summary="Map" createRenderer={() => r} />);
    expect(r.setPixelRatio).toHaveBeenCalledWith(1.5);
    Object.defineProperty(window, "devicePixelRatio", { configurable: true, value: dpr });
  });

  it("says so when 3D cannot start", () => {
    const map = computeMap(smallMap().files, { sizeBy: "findings" }, 800, 480);
    const onError = vi.fn();
    renderWithProviders(
      <RepoMap3D
        map={map}
        index={indexTree(map.root)}
        selectedId={null}
        onSelect={() => {}}
        theme="dark"
        motion
        quality="low"
        resetSignal={0}
        summary="Map"
        onError={onError}
        createRenderer={() => {
          throw new Error("no context");
        }}
      />,
    );
    expect(onError).toHaveBeenCalledWith("This browser could not start 3D graphics.");
  });
});

describe("Where to look first", () => {
  it("lists the most serious folders and files, and selects one", async () => {
    const user = userEvent.setup();
    const map = computeMap(smallMap().files, { sizeBy: "findings" }, 800, 480);
    expect(hotSpots(map.root, "dir").map((n) => n.id)).toEqual(["src/auth", "src/api", "config", "old"]);
    expect(hotSpots(map.root, "file")[0]!.id).toBe("src/auth/login.py");
    const onSelect = vi.fn();
    renderWithProviders(<HotSpots root={map.root} onSelect={onSelect} />);
    await user.click(screen.getByRole("button", { name: /^src\/auth\/\s*Confirmed critical/ }));
    expect(onSelect).toHaveBeenCalledWith("src/auth");
    await expectNoAxeViolations();
  });
});
