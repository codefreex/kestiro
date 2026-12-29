// The 3D repo map (redesign spec 6.4). Its own lazy chunk with three.js, loaded only when the 3D
// view opens. It renders on demand: while the camera moves, a fly-to runs or hover changes, and
// never while off screen, in a hidden tab or behind the 2D view. Everything it shows is also in
// the tree view and the 2D map.
import * as React from "react";
import * as THREE from "three";
import { OrbitControls } from "three/examples/jsm/controls/OrbitControls.js";
import type { ComputedMap, TreeNode } from "./buildTree";
import { MapTooltip } from "./MapTooltip";
import { buildScene, fitDistance, geometryBytes, palette, type SceneContent } from "./scene";

export interface RendererLike {
  domElement: HTMLCanvasElement;
  setPixelRatio(r: number): void;
  setSize(w: number, h: number, style?: boolean): void;
  setClearColor(c: number, a: number): void;
  render(scene: THREE.Scene, camera: THREE.Camera): void;
  dispose(): void;
  info?: { render: { calls: number; triangles: number } };
  toneMapping?: THREE.ToneMapping;
  outputColorSpace?: string;
}

export interface RepoMap3DProps {
  map: ComputedMap;
  index: Map<string, TreeNode>;
  selectedId: string | null;
  onSelect: (id: string) => void;
  onOpen?: (id: string) => void;
  theme: "dark" | "light";
  /** False under Reduce Motion: camera moves are instant, no damping. */
  motion: boolean;
  quality: "low" | "high";
  /** Changes to this number put the camera back where it started. */
  resetSignal: number;
  summary: string;
  onReady?: (info: { firstFrameMs: number; instances: number; geometryBytes: number }) => void;
  onError?: (reason: string) => void;
  /** Tests pass a stand-in renderer; the app uses WebGL. */
  createRenderer?: (opts: { antialias: boolean }) => RendererLike;
}

const FOV = 35;
const START_POLAR = THREE.MathUtils.degToRad(55);
const START_AZIMUTH = THREE.MathUtils.degToRad(-30);
const MIN_POLAR = THREE.MathUtils.degToRad(20);
const MAX_POLAR = THREE.MathUtils.degToRad(80);
const FLY_MS = 400;

/** Numbers the performance check reads (frame cost and first frame). */
export const sceneStats = { firstFrameMs: 0, contextMs: 0, buildMs: 0, builds: 0, renders: 0, lastRenderMs: 0, renderMs: [] as number[], instances: 0, geometryBytes: 0, drawCalls: 0 };
// Readable from the browser for the performance check (frame cost, renders at rest).
if (typeof window !== "undefined") (window as unknown as { __kestiroCodemap?: typeof sceneStats }).__kestiroCodemap = sceneStats;

function webglRenderer({ antialias }: { antialias: boolean }): RendererLike {
  return new THREE.WebGLRenderer({ antialias, alpha: true, powerPreference: "high-performance" });
}

function easeInOut(t: number): number {
  return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;
}

export default function RepoMap3D(props: RepoMap3DProps) {
  const host = React.useRef<HTMLDivElement>(null);
  const labelLayer = React.useRef<HTMLDivElement>(null);
  const live = React.useRef(props);
  live.current = props;
  const [hover, setHover] = React.useState<{ id: string; x: number; y: number } | null>(null);
  const api = React.useRef<{ setContent: () => void; select: () => void; theme: () => void; reset: () => void; motion: () => void } | null>(null);

  React.useEffect(() => {
    const el = host.current;
    if (!el) return;
    const started = performance.now();
    let disposed = false;
    let renderer: RendererLike;
    try {
      renderer = (live.current.createRenderer ?? webglRenderer)({ antialias: live.current.quality === "high" });
    } catch {
      live.current.onError?.("This browser could not start 3D graphics.");
      return;
    }
    sceneStats.contextMs = performance.now() - started;
    renderer.setPixelRatio(live.current.quality === "high" ? Math.min(window.devicePixelRatio || 1, 1.5) : 1);
    if ("toneMapping" in renderer) renderer.toneMapping = THREE.NeutralToneMapping;
    renderer.setClearColor(0x000000, 0);
    renderer.domElement.setAttribute("aria-hidden", "true");
    renderer.domElement.className = "block h-full w-full";
    renderer.domElement.style.touchAction = "none";
    el.prepend(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(FOV, 1, 0.05, 400);
    const controls = new OrbitControls(camera, renderer.domElement);
    controls.minPolarAngle = MIN_POLAR;
    controls.maxPolarAngle = MAX_POLAR;
    controls.enableDamping = live.current.motion;
    controls.dampingFactor = 0.1;
    controls.screenSpacePanning = false;

    const hemi = new THREE.HemisphereLight(0xdfe6ff, 0x0b0e15, 1.1);
    const key = new THREE.DirectionalLight(0xffffff, 2.0);
    key.position.set(10, 18, 8);
    const rim = new THREE.DirectionalLight(0x7146ff, 0.9);
    rim.position.set(-12, 6, -10);
    scene.add(hemi, key, rim);

    const selection = new THREE.LineSegments(new THREE.EdgesGeometry(new THREE.BoxGeometry(1, 1, 1).translate(0, 0.5, 0)), new THREE.LineBasicMaterial({ color: 0xa996ff, depthTest: false, transparent: true }));
    selection.renderOrder = 10;
    selection.visible = false;
    scene.add(selection);

    let content: SceneContent | null = null;
    let builtFor: ComputedMap | null = null;
    let home = { pos: new THREE.Vector3(), target: new THREE.Vector3() };
    let labelEls: { el: HTMLSpanElement; v: THREE.Vector3; widthPx: number; w: number }[] = [];

    /* ---------------- rendering ---------------- */
    let raf = 0;
    let visible = true;
    let fly: { from: THREE.Vector3; to: THREE.Vector3; fromT: THREE.Vector3; toT: THREE.Vector3; t0: number } | null = null;
    let firstDone = false;
    const v = new THREE.Vector3();

    const placed: { x: number; y: number; w: number }[] = [];
    const placeLabels = () => {
      const layer = labelLayer.current;
      if (!layer) return;
      const w = el.clientWidth;
      const h = el.clientHeight;
      placed.length = 0;
      // Biggest folders first; a label that would overlap one already shown is hidden.
      for (const l of labelEls) {
        v.copy(l.v).project(camera);
        const behind = v.z > 1 || v.z < -1;
        const x = (v.x * 0.5 + 0.5) * w;
        const y = (-v.y * 0.5 + 0.5) * h;
        const lw = l.w;
        let off = behind || x < 0 || x + lw > w || y < 0 || y + 16 > h;
        if (!off && placed.some((p) => x < p.x + p.w + 4 && x + lw + 4 > p.x && Math.abs(y - p.y) < 18)) off = true;
        if (!off) placed.push({ x, y, w: lw });
        l.el.style.visibility = off ? "hidden" : "visible";
        l.el.style.transform = `translate(${Math.round(x)}px, ${Math.round(y)}px)`;
      }
    };
    const renderNow = () => {
      const t0 = performance.now();
      renderer.render(scene, camera);
      const ms = performance.now() - t0;
      sceneStats.renders++;
      sceneStats.lastRenderMs = ms;
      sceneStats.renderMs.push(ms);
      if (sceneStats.renderMs.length > 240) sceneStats.renderMs.shift();
      sceneStats.drawCalls = renderer.info?.render.calls ?? 0;
      placeLabels();
      if (!firstDone && content) {
        firstDone = true;
        sceneStats.firstFrameMs = performance.now() - started;
        el.dataset.firstFrameMs = sceneStats.firstFrameMs.toFixed(1);
        el.dataset.instances = String(content.ids.length);
        live.current.onReady?.({ firstFrameMs: sceneStats.firstFrameMs, instances: content.ids.length, geometryBytes: sceneStats.geometryBytes });
      }
    };
    const frame = (now: number) => {
      raf = 0;
      if (disposed || !visible || document.hidden) return;
      let again = false;
      if (fly) {
        const t = Math.min(1, (now - fly.t0) / FLY_MS);
        const k = easeInOut(t);
        camera.position.lerpVectors(fly.from, fly.to, k);
        controls.target.lerpVectors(fly.fromT, fly.toT, k);
        if (t < 1) again = true;
        else fly = null;
      }
      if (controls.update()) again = true;
      renderNow();
      if (again) request();
    };
    const request = () => {
      if (!raf && !disposed && visible && !document.hidden) raf = requestAnimationFrame(frame);
    };

    /* ---------------- camera bounds ---------------- */
    const clampTarget = () => {
      if (!content) return;
      const hw = content.size.w / 2;
      const hd = content.size.d / 2;
      controls.target.x = THREE.MathUtils.clamp(controls.target.x, -hw, hw);
      controls.target.z = THREE.MathUtils.clamp(controls.target.z, -hd, hd);
      controls.target.y = THREE.MathUtils.clamp(controls.target.y, 0, 2);
    };
    const onChange = () => {
      clampTarget();
      request();
    };
    controls.addEventListener("change", onChange);

    const frameCamera = () => {
      if (!content) return;
      const r = Math.hypot(content.size.w, content.size.d) / 2;
      const aspect = Math.max(0.3, camera.aspect);
      const vfov = THREE.MathUtils.degToRad(FOV) / 2;
      const hfov = Math.atan(Math.tan(vfov) * aspect);
      // Close on a wide canvas; on a narrow one as far as it takes to show the whole map.
      const whole = fitDistance(new THREE.Box3().setFromObject(content.group), START_POLAR, START_AZIMUTH, vfov, hfov) * 1.04;
      const dist = Math.max((r / Math.sin(Math.min(vfov, hfov))) * 0.74, whole);
      const pos = new THREE.Vector3().setFromSphericalCoords(dist, START_POLAR, START_AZIMUTH);
      home = { pos, target: new THREE.Vector3(0, 0, 0) };
      controls.minDistance = Math.max(1.2, r * 0.12);
      controls.maxDistance = dist * 1.8;
    };
    const goHome = (animate: boolean) => {
      if (animate && live.current.motion) {
        fly = { from: camera.position.clone(), to: home.pos.clone(), fromT: controls.target.clone(), toT: home.target.clone(), t0: performance.now() };
      } else {
        fly = null;
        camera.position.copy(home.pos);
        controls.target.copy(home.target);
        controls.update();
      }
      request();
    };

    /* ---------------- content ---------------- */
    const setContent = () => {
      const p = live.current;
      if (content && builtFor === p.map) return;
      builtFor = p.map;
      if (content) {
        scene.remove(content.group);
        content.dispose();
      }
      const b0 = performance.now();
      content = buildScene(p.map, p.index, p.theme);
      sceneStats.buildMs = performance.now() - b0;
      sceneStats.builds++;
      scene.add(content.group);
      sceneStats.instances = content.ids.length;
      sceneStats.geometryBytes = geometryBytes(content);
      // Folder labels: HTML over the canvas, top two levels, only where the name fits.
      const layer = labelLayer.current;
      if (layer) {
        layer.replaceChildren();
        labelEls = [];
        for (const l of [...content.labels].sort((a, b) => b.widthPx - a.widthPx)) {
          if (l.text.length * 6.6 + 10 > l.widthPx) continue;
          const span = document.createElement("span");
          span.textContent = l.text;
          // A flat fill, not glass: a backdrop blur over a moving 3D scene costs a GPU pass per label per frame.
          span.className = "absolute left-0 top-0 whitespace-nowrap rounded-[4px] px-1 font-mono text-[10px] leading-4 text-text-2";
          span.style.background = "var(--k-popover)";
          layer.appendChild(span);
          labelEls.push({ el: span, v: new THREE.Vector3(l.x, l.y, l.z), widthPx: l.widthPx, w: 0 });
        }
        // Measure once; the per-frame placement only writes transforms (no layout reads).
        for (const l of labelEls) l.w = l.el.offsetWidth || (l.el.textContent?.length ?? 0) * 6.6 + 8;
      }
      frameCamera();
      select();
      goHome(false);
    };
    const select = () => {
      const id = live.current.selectedId;
      const i = id && content ? content.slot.get(id) : undefined;
      content?.setSelected(i === undefined ? null : id);
      if (!content || i === undefined) {
        selection.visible = false;
      } else {
        const b = Array.from(content.boxes.subarray(i * 6, i * 6 + 6)) as [number, number, number, number, number, number];
        selection.position.set(b[0], b[4], b[1]);
        selection.scale.set(b[2] + 0.04, b[5] + 0.04, b[3] + 0.04);
        selection.visible = true;
      }
      request();
    };
    const flyTo = (id: string) => {
      const i = content?.slot.get(id);
      if (!content || i === undefined) return;
      const b = Array.from(content.boxes.subarray(i * 6, i * 6 + 6)) as [number, number, number, number, number, number];
      const target = new THREE.Vector3(b[0], b[4] + b[5] / 2, b[1]);
      const span = Math.max(b[2], b[3], b[5]);
      const dist = THREE.MathUtils.clamp(span * 5, controls.minDistance * 1.2, controls.maxDistance * 0.5);
      const dir = camera.position.clone().sub(controls.target).normalize();
      const to = target.clone().addScaledVector(dir, dist);
      if (live.current.motion) {
        fly = { from: camera.position.clone(), to, fromT: controls.target.clone(), toT: target, t0: performance.now() };
      } else {
        camera.position.copy(to);
        controls.target.copy(target);
        controls.update();
      }
      request();
    };

    /* ---------------- pointer ---------------- */
    const ray = new THREE.Raycaster();
    const box3 = new THREE.Box3();
    const hitPoint = new THREE.Vector3();
    const ndc = new THREE.Vector2();
    let down: { x: number; y: number } | null = null;
    let pending: PointerEvent | null = null;
    let hoverRaf = 0;
    const pick = (e: { clientX: number; clientY: number }): string | null => {
      if (!content) return null;
      const r = renderer.domElement.getBoundingClientRect();
      ndc.set(((e.clientX - r.left) / r.width) * 2 - 1, -((e.clientY - r.top) / r.height) * 2 + 1);
      ray.setFromCamera(ndc, camera);
      // Blocks are axis-aligned boxes: test the ray against their bounds (fast for 20,000 blocks).
      const b = content.boxes;
      let best = Infinity;
      let bestI = -1;
      for (let i = 0; i < content.ids.length; i++) {
        const o = i * 6;
        box3.min.set(b[o]! - b[o + 2]! / 2, b[o + 4]!, b[o + 1]! - b[o + 3]! / 2);
        box3.max.set(b[o]! + b[o + 2]! / 2, b[o + 4]! + b[o + 5]!, b[o + 1]! + b[o + 3]! / 2);
        if (ray.ray.intersectBox(box3, hitPoint)) {
          const d = hitPoint.distanceToSquared(ray.ray.origin);
          if (d < best) {
            best = d;
            bestI = i;
          }
        }
      }
      return bestI >= 0 ? (content.ids[bestI] ?? null) : null;
    };
    const onMove = (e: PointerEvent) => {
      pending = e;
      if (hoverRaf) return;
      hoverRaf = requestAnimationFrame(() => {
        hoverRaf = 0;
        const ev = pending;
        if (!ev || !content || down) return;
        const id = pick(ev);
        content.setHover(id);
        const r = el.getBoundingClientRect();
        setHover(id ? { id, x: ev.clientX - r.left, y: ev.clientY - r.top } : null);
        el.style.cursor = id ? "pointer" : "grab";
        request();
      });
    };
    const onLeave = () => {
      content?.setHover(null);
      setHover(null);
      request();
    };
    const onDown = (e: PointerEvent) => {
      down = { x: e.clientX, y: e.clientY };
    };
    const onUp = (e: PointerEvent) => {
      const d = down;
      down = null;
      if (!d || Math.hypot(e.clientX - d.x, e.clientY - d.y) > 4) return;
      const id = pick(e);
      if (id) live.current.onSelect(id);
    };
    const onDbl = (e: MouseEvent) => {
      const id = pick(e);
      if (!id) return;
      flyTo(id);
      live.current.onOpen?.(id);
    };
    renderer.domElement.addEventListener("pointermove", onMove);
    renderer.domElement.addEventListener("pointerleave", onLeave);
    renderer.domElement.addEventListener("pointerdown", onDown);
    renderer.domElement.addEventListener("pointerup", onUp);
    renderer.domElement.addEventListener("dblclick", onDbl);

    /* ---------------- size and visibility ---------------- */
    const resize = () => {
      const w = Math.max(1, el.clientWidth);
      const h = Math.max(1, el.clientHeight);
      renderer.setSize(w, h, false);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      request();
    };
    const ro = typeof ResizeObserver !== "undefined" ? new ResizeObserver(resize) : null;
    ro?.observe(el);
    const io =
      typeof IntersectionObserver !== "undefined"
        ? new IntersectionObserver((entries) => {
            visible = entries.some((x) => x.isIntersecting);
            if (visible) request();
          })
        : null;
    io?.observe(el);
    const onVis = () => {
      if (!document.hidden) request();
    };
    document.addEventListener("visibilitychange", onVis);
    const onLost = (e: Event) => {
      e.preventDefault();
      live.current.onError?.("The 3D view stopped (the graphics card was reset).");
    };
    renderer.domElement.addEventListener("webglcontextlost", onLost);

    const applyTheme = () => {
      const p = palette(live.current.theme);
      content?.setTheme(p);
      (selection.material as THREE.LineBasicMaterial).color.copy(p.select);
      hemi.groundColor.set(live.current.theme === "dark" ? 0x0b0e15 : 0xf4f5f8);
      request();
    };

    api.current = {
      setContent,
      select,
      theme: applyTheme,
      reset: () => goHome(true),
      motion: () => {
        controls.enableDamping = live.current.motion;
      },
    };
    resize();
    setContent();
    applyTheme();
    renderNow();

    return () => {
      disposed = true;
      api.current = null;
      if (raf) cancelAnimationFrame(raf);
      if (hoverRaf) cancelAnimationFrame(hoverRaf);
      ro?.disconnect();
      io?.disconnect();
      document.removeEventListener("visibilitychange", onVis);
      renderer.domElement.removeEventListener("pointermove", onMove);
      renderer.domElement.removeEventListener("pointerleave", onLeave);
      renderer.domElement.removeEventListener("pointerdown", onDown);
      renderer.domElement.removeEventListener("pointerup", onUp);
      renderer.domElement.removeEventListener("dblclick", onDbl);
      renderer.domElement.removeEventListener("webglcontextlost", onLost);
      controls.removeEventListener("change", onChange);
      controls.dispose();
      if (content) {
        scene.remove(content.group);
        content.dispose();
      }
      selection.geometry.dispose();
      (selection.material as THREE.Material).dispose();
      renderer.dispose();
      renderer.domElement.remove();
      labelLayer.current?.replaceChildren();
    };
    // Built once; later prop changes go through the effects below.
  }, []);

  React.useEffect(() => api.current?.setContent(), [props.map, props.index]);
  React.useEffect(() => api.current?.select(), [props.selectedId]);
  React.useEffect(() => api.current?.theme(), [props.theme]);
  React.useEffect(() => api.current?.motion(), [props.motion]);
  const firstReset = React.useRef(props.resetSignal);
  React.useEffect(() => {
    if (props.resetSignal !== firstReset.current) api.current?.reset();
  }, [props.resetSignal]);

  return (
    <div ref={host} role="img" aria-label={props.summary} className="relative h-full w-full cursor-grab overflow-hidden" data-testid="repo-map-3d">
      <div ref={labelLayer} aria-hidden className="pointer-events-none absolute inset-0" />
      {hover ? <MapTooltip node={props.index.get(hover.id)} x={hover.x} y={hover.y} bounds={host.current} /> : null}
    </div>
  );
}
