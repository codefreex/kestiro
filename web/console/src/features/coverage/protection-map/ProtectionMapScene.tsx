// The 3D stage of the Protection map (docs/prd/24 section 4). Loaded as its own lazy chunk with
// three.js, only when the 3D view is shown. Everything it shows is also in the list view.
import * as React from "react";
import * as THREE from "three";
import { GLTFLoader, type GLTF } from "three/examples/jsm/loaders/GLTFLoader.js";
import { MeshoptDecoder } from "three/examples/jsm/libs/meshopt_decoder.module.js";
import { OrbitControls } from "three/examples/jsm/controls/OrbitControls.js";
import { RoomEnvironment } from "three/examples/jsm/environments/RoomEnvironment.js";
import { EffectComposer } from "three/examples/jsm/postprocessing/EffectComposer.js";
import { RenderPass } from "three/examples/jsm/postprocessing/RenderPass.js";
import { UnrealBloomPass } from "three/examples/jsm/postprocessing/UnrealBloomPass.js";
import { OutputPass } from "three/examples/jsm/postprocessing/OutputPass.js";
import type { ModuleId, ModuleView } from "./mapping";

export interface SceneProps {
  modules: ModuleView[];
  selected: ModuleId | null;
  theme: "dark" | "light";
  /** False under Reduce Motion or Pause motion: no animation, positions jump, static pose. */
  motion: boolean;
  quality: "low" | "high";
  killEngaged: boolean;
  /** Hotspot buttons (rendered by the caller) that the scene positions every frame. */
  hotspots: React.RefObject<Map<ModuleId, HTMLElement>>;
  onProgress?: (p: { loaded: number; total: number }) => void;
  onReady?: (info: { firstFrameMs: number }) => void;
  onError?: (reason: string) => void;
}

// Meshopt-compressed copies (assets/3d/web/README.md): same nodes, materials and clips, about 58% smaller.
export const MODEL_URLS = {
  infrastructure: "models/Kestiro-Infrastructure.meshopt.glb",
  falcon: "models/Kestiro-Falcon-Mobile.meshopt.glb",
} as const;

const CRITICAL = new THREE.Color("#FF5C6C");
const OVERVIEW_POS = new THREE.Vector3(15, 12.5, 17);
const OVERVIEW_TARGET = new THREE.Vector3(0, 1, 0);
/** Infrastructure is scaled so its footprint radius is this many units (camera numbers in 24 §4.3 assume it). */
const SCENE_RADIUS = 6.2;

function url(path: string): string {
  return new URL(path, document.baseURI).toString();
}

interface MaterialState {
  mat: THREE.MeshStandardMaterial;
  emissive: THREE.Color;
  intensity: number;
}

interface ModuleRuntime {
  node: THREE.Object3D;
  materials: MaterialState[];
  ring: THREE.Mesh<THREE.RingGeometry, THREE.MeshBasicMaterial>;
  top: number;
  center: THREE.Vector3;
}

function easeInOut(t: number): number {
  return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;
}

function radialTexture(): THREE.CanvasTexture {
  const c = document.createElement("canvas");
  c.width = c.height = 256;
  const g = c.getContext("2d")!;
  const grad = g.createRadialGradient(128, 128, 0, 128, 128, 128);
  grad.addColorStop(0, "rgba(255,255,255,1)");
  grad.addColorStop(0.6, "rgba(255,255,255,0.55)");
  grad.addColorStop(1, "rgba(255,255,255,0)");
  g.fillStyle = grad;
  g.fillRect(0, 0, 256, 256);
  return new THREE.CanvasTexture(c);
}

export default function ProtectionMapScene(props: SceneProps) {
  const host = React.useRef<HTMLDivElement>(null);
  const live = React.useRef(props);
  live.current = props;
  // Imperative hooks the effects below call into the running scene.
  const api = React.useRef<{
    applyTheme: () => void;
    applyStatus: () => void;
    applyMotion: () => void;
    focus: (id: ModuleId | null) => void;
  } | null>(null);

  React.useEffect(() => {
    const el = host.current;
    if (!el) return;
    const started = performance.now();
    let disposed = false;
    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: live.current.quality === "high", alpha: true, powerPreference: "high-performance" });
    } catch {
      live.current.onError?.("This browser could not start 3D graphics.");
      return;
    }
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.75));
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.setClearColor(0x000000, 0);
    renderer.domElement.setAttribute("aria-hidden", "true");
    renderer.domElement.className = "block h-full w-full";
    el.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(30, 1, 0.1, 200);
    camera.position.copy(OVERVIEW_POS);
    const controls = new OrbitControls(camera, renderer.domElement);
    controls.target.copy(OVERVIEW_TARGET);
    controls.enablePan = false;
    controls.minDistance = 9;
    controls.maxDistance = 36;
    controls.maxPolarAngle = Math.PI * 0.46;
    controls.enableDamping = live.current.motion;
    controls.dampingFactor = 0.08;
    controls.update();

    const pmrem = new THREE.PMREMGenerator(renderer);
    const envTex = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
    scene.environment = envTex;

    const hemi = new THREE.HemisphereLight(0xdfe6ff, 0x0b0e15, 0.6);
    const key = new THREE.DirectionalLight(0xffffff, 2.2);
    key.position.set(8, 14, 6);
    const rim = new THREE.DirectionalLight(0x3b4bff, 1.3);
    rim.position.set(-10, 6, -8);
    scene.add(hemi, key, rim);

    const groundTex = radialTexture();
    const ground = new THREE.Mesh(new THREE.CircleGeometry(SCENE_RADIUS * 1.6, 64), new THREE.MeshBasicMaterial({ color: 0x1d2331, alphaMap: groundTex, transparent: true, depthWrite: false }));
    ground.rotation.x = -Math.PI / 2;
    ground.position.y = -0.01;
    scene.add(ground);

    const composer = new EffectComposer(renderer);
    composer.addPass(new RenderPass(scene, camera));
    const bloom = new UnrealBloomPass(new THREE.Vector2(256, 256), 0.38, 0.4, 0.92);
    composer.addPass(bloom);
    composer.addPass(new OutputPass());

    const modules = new Map<ModuleId, ModuleRuntime>();
    let infraMixer: THREE.AnimationMixer | null = null;
    let falconMixer: THREE.AnimationMixer | null = null;
    let falcon: THREE.Object3D | null = null;
    let hover: THREE.AnimationAction | null = null;
    let perch: THREE.AnimationAction | null = null;
    let domeTop = 2;
    let ready = false;
    // THREE.Timer replaces the deprecated THREE.Clock.
    const timer = new THREE.Timer();
    let elapsed = 0;
    let tween: { from: THREE.Vector3; to: THREE.Vector3; fromT: THREE.Vector3; toT: THREE.Vector3; start: number; ms: number } | null = null;

    /* ---------------- theme, status, motion ---------------- */

    const applyTheme = () => {
      const dark = live.current.theme === "dark";
      scene.environmentIntensity = dark ? 0.55 : 0.9;
      hemi.intensity = dark ? 0.6 : 1.15;
      bloom.strength = dark ? 0.38 : 0.14;
      (ground.material as THREE.MeshBasicMaterial).color.set(dark ? 0x1d2331 : 0xd5dae3);
      invalidate();
    };

    const applyStatus = () => {
      const kill = live.current.killEngaged;
      for (const v of live.current.modules) {
        const m = modules.get(v.id);
        if (!m) continue;
        const crit = v.status === "critical" && !kill;
        for (const s of m.materials) {
          s.mat.emissive.copy(s.emissive);
          if (crit) s.mat.emissive.lerp(CRITICAL, 0.85);
          s.mat.emissiveIntensity = s.intensity * (kill ? 0.25 : 1);
        }
        m.ring.visible = crit;
      }
      applyMotion();
      invalidate();
    };

    const applyMotion = () => {
      const { motion, killEngaged } = live.current;
      controls.enableDamping = motion;
      if (infraMixer) infraMixer.timeScale = motion && !killEngaged ? 1 : 0;
      if (falconMixer && hover && perch && falcon) {
        if (killEngaged) {
          hover.stop();
          perch.reset().play();
          perch.paused = false;
          falcon.position.set(0, domeTop + 0.05, 0);
          if (!motion) {
            perch.time = 2.15;
            perch.paused = true;
            falconMixer.update(0);
          }
        } else {
          perch.stop();
          falcon.position.set(0, domeTop + 1.6, 0);
          hover.reset().play();
          if (!motion) {
            hover.time = 0;
            falconMixer.update(0);
            hover.paused = true;
          }
        }
      }
      invalidate();
      loop();
    };

    const focusPose = (id: ModuleId | null): { pos: THREE.Vector3; target: THREE.Vector3 } => {
      const m = id ? modules.get(id) : undefined;
      if (!m || m.center.lengthSq() < 0.01) return { pos: OVERVIEW_POS.clone(), target: OVERVIEW_TARGET.clone() };
      const dir = new THREE.Vector3(m.center.x, 0, m.center.z).normalize();
      const side = new THREE.Vector3(-dir.z, 0, dir.x);
      const pos = m.center.clone().add(dir.multiplyScalar(14)).add(side.multiplyScalar(6));
      pos.y = 12.5;
      return { pos, target: new THREE.Vector3(m.center.x, 1, m.center.z) };
    };

    const focus = (id: ModuleId | null) => {
      const { pos, target } = focusPose(id);
      if (!live.current.motion) {
        camera.position.copy(pos);
        controls.target.copy(target);
        controls.update();
        invalidate();
        return;
      }
      tween = { from: camera.position.clone(), to: pos, fromT: controls.target.clone(), toT: target, start: performance.now(), ms: 1100 };
      loop();
    };

    api.current = { applyTheme, applyStatus, applyMotion, focus };

    /* ---------------- render loop (stops when hidden) ---------------- */

    let visible = true;
    let raf = 0;
    const projected = new THREE.Vector3();
    const size = { w: 1, h: 1 };

    const placed: { btn: HTMLElement; x: number; y: number; w: number; h: number; behind: boolean }[] = [];
    const placeHotspots = () => {
      const map = live.current.hotspots.current;
      if (!map) return;
      for (const [id, m] of modules) {
        const btn = map.get(id);
        if (!btn) continue;
        projected.set(m.center.x, m.top + 0.4, m.center.z).project(camera);
        const behind = projected.z > 1;
        const x = ((projected.x + 1) / 2) * size.w;
        const y = ((1 - projected.y) / 2) * size.h;
        placed.push({ btn, x, y, w: btn.offsetWidth || 120, h: btn.offsetHeight || 26, behind });
      }
      // Labels never overlap: a label that collides with one above it moves down below it.
      placed.sort((a, b) => a.y - b.y);
      for (let i = 0; i < placed.length; i++) {
        const a = placed[i]!;
        for (let j = 0; j < i; j++) {
          const b = placed[j]!;
          if (a.behind || b.behind) continue;
          const overlapX = Math.abs(a.x - b.x) < (a.w + b.w) / 2 + 4;
          const overlapY = Math.abs(a.y - b.y) < (a.h + b.h) / 2 + 2;
          if (overlapX && overlapY) a.y = b.y + b.h + 4;
        }
      }
      for (const p of placed) {
        p.btn.style.transform = `translate(-50%, -100%) translate(${p.x.toFixed(1)}px, ${p.y.toFixed(1)}px)`;
        // Fade under the headline band and hide when behind the camera.
        p.btn.style.opacity = p.behind ? "0" : p.y < 72 ? "0.35" : "1";
        p.btn.style.visibility = p.behind ? "hidden" : "visible";
      }
      placed.length = 0;
    };

    const renderNow = () => {
      if (live.current.quality === "high") composer.render();
      else renderer.render(scene, camera);
      placeHotspots();
    };

    const frame = (now: number) => {
      raf = 0;
      if (disposed || !visible || document.hidden) return;
      timer.update(now);
      const dt = Math.min(timer.getDelta(), 0.1);
      const { motion, killEngaged } = live.current;
      let busy = false;
      if (tween) {
        const t = Math.min(1, (now - tween.start) / tween.ms);
        const k = easeInOut(t);
        camera.position.lerpVectors(tween.from, tween.to, k);
        controls.target.lerpVectors(tween.fromT, tween.toT, k);
        if (t >= 1) tween = null;
        busy = true;
      }
      const moved = controls.update();
      if (motion) {
        elapsed += dt;
        infraMixer?.update(dt);
        if (falconMixer) {
          falconMixer.update(dt);
          if (killEngaged && perch && perch.time >= 2.15) perch.paused = true;
        }
        // Confirmed critical: pulse about 0.7 Hz.
        const pulse = 0.75 + 0.25 * Math.sin(elapsed * Math.PI * 2 * 0.7);
        for (const v of live.current.modules) {
          const m = modules.get(v.id);
          if (!m || v.status !== "critical" || killEngaged) continue;
          for (const s of m.materials) s.mat.emissiveIntensity = s.intensity * pulse;
          m.ring.material.opacity = 0.35 + 0.35 * pulse;
        }
        busy = true;
      }
      renderNow();
      if (busy || moved) raf = requestAnimationFrame(frame);
    };

    function invalidate() {
      if (!raf && !disposed && visible && !document.hidden) raf = requestAnimationFrame(frame);
    }
    function loop() {
      timer.update(performance.now());
      invalidate();
    }

    const onChange = () => invalidate();
    controls.addEventListener("change", onChange);

    const resize = () => {
      const w = Math.max(1, el.clientWidth);
      const h = Math.max(1, el.clientHeight);
      size.w = w;
      size.h = h;
      renderer.setSize(w, h, false);
      composer.setSize(w, h);
      camera.aspect = w / h;
      // Keep the whole map in view on narrow (phone) stages: hold the horizontal field of view.
      const minAspect = 1.4;
      camera.fov = camera.aspect >= minAspect ? 30 : THREE.MathUtils.radToDeg(2 * Math.atan((Math.tan(THREE.MathUtils.degToRad(15)) * minAspect) / camera.aspect));
      camera.updateProjectionMatrix();
      invalidate();
    };
    const ro = typeof ResizeObserver !== "undefined" ? new ResizeObserver(resize) : null;
    ro?.observe(el);
    resize();

    const io =
      typeof IntersectionObserver !== "undefined"
        ? new IntersectionObserver((entries) => {
            visible = entries.some((e) => e.isIntersecting);
            if (visible) loop();
          })
        : null;
    io?.observe(el);
    const onVis = () => {
      if (!document.hidden) loop();
    };
    document.addEventListener("visibilitychange", onVis);
    const onLost = (e: Event) => {
      e.preventDefault();
      live.current.onError?.("The graphics card stopped drawing the map.");
    };
    renderer.domElement.addEventListener("webglcontextlost", onLost);

    /* ---------------- models ---------------- */

    const loader = new GLTFLoader();
    loader.setMeshoptDecoder(MeshoptDecoder);
    const progress = { infra: { loaded: 0, total: 0 }, falcon: { loaded: 0, total: 0 } };
    const report = () => live.current.onProgress?.({ loaded: progress.infra.loaded + progress.falcon.loaded, total: progress.infra.total + progress.falcon.total });

    const load = (path: string, slot: "infra" | "falcon") =>
      new Promise<GLTF>((resolve, reject) =>
        loader.load(
          url(path),
          resolve,
          (e) => {
            progress[slot] = { loaded: e.loaded, total: e.total || progress[slot].total };
            report();
          },
          reject,
        ),
      );

    const setupInfra = (gltf: GLTF) => {
      const root = gltf.scene;
      const box = new THREE.Box3().setFromObject(root);
      const sz = box.getSize(new THREE.Vector3());
      const radius = Math.max(sz.x, sz.z) / 2 || 1;
      root.scale.setScalar(SCENE_RADIUS / radius);
      root.updateMatrixWorld(true);
      scene.add(root);
      // Module nodes are the children of the model's root that are not links ("Link 00 ..."). The
      // center module is the one at the origin.
      const moduleNodes = (root.children[0]?.children ?? []).filter((n) => !/^Link_/.test(n.name));
      const center = moduleNodes.reduce<THREE.Object3D | undefined>((best, n) => (!best || n.position.lengthSq() < best.position.lengthSq() ? n : best), undefined);
      for (const v of live.current.modules) {
        const node = v.node === null ? center : root.getObjectByName(THREE.PropertyBinding.sanitizeNodeName(v.node));
        if (!node) continue;
        const materials: MaterialState[] = [];
        node.traverse((o) => {
          const mesh = o as THREE.Mesh;
          if (!mesh.isMesh) return;
          const list = Array.isArray(mesh.material) ? mesh.material : [mesh.material];
          const cloned = list.map((mat) => {
            const c = (mat as THREE.Material).clone() as THREE.MeshStandardMaterial;
            if (c.emissive) materials.push({ mat: c, emissive: c.emissive.clone(), intensity: c.emissiveIntensity ?? 1 });
            return c;
          });
          mesh.material = Array.isArray(mesh.material) ? cloned : cloned[0]!;
        });
        const nb = new THREE.Box3().setFromObject(node);
        const mid = nb.getCenter(new THREE.Vector3());
        const ringR = Math.max(nb.max.x - nb.min.x, nb.max.z - nb.min.z) * 0.62;
        const ring = new THREE.Mesh(new THREE.RingGeometry(ringR, ringR * 1.12, 64), new THREE.MeshBasicMaterial({ color: CRITICAL, transparent: true, opacity: 0.6, side: THREE.DoubleSide, depthWrite: false }));
        ring.rotation.x = -Math.PI / 2;
        ring.position.set(mid.x, 0.02, mid.z);
        ring.visible = false;
        scene.add(ring);
        modules.set(v.id, { node, materials, ring, top: nb.max.y, center: mid });
        if (v.id === "identity_cloud") domeTop = nb.max.y;
      }
      const online = gltf.animations.find((a) => a.name === "Online") ?? gltf.animations[0];
      if (online) {
        infraMixer = new THREE.AnimationMixer(root);
        infraMixer.clipAction(online).play();
      }
    };

    const setupFalcon = (gltf: GLTF) => {
      const root = gltf.scene;
      const box = new THREE.Box3().setFromObject(root);
      const len = Math.max(...box.getSize(new THREE.Vector3()).toArray()) || 1;
      root.scale.setScalar(1.7 / len);
      falcon = root;
      scene.add(root);
      falconMixer = new THREE.AnimationMixer(root);
      const clip = (name: string) => gltf.animations.find((a) => a.name === name);
      const h = clip("Hover");
      const p = clip("Land and perch");
      if (h) hover = falconMixer.clipAction(h);
      if (p) {
        perch = falconMixer.clipAction(p);
        perch.setLoop(THREE.LoopOnce, 1);
        perch.clampWhenFinished = true;
      }
    };

    load(MODEL_URLS.infrastructure, "infra")
      .then((gltf) => {
        if (disposed) return;
        setupInfra(gltf);
        applyTheme();
        applyStatus();
        renderNow();
        ready = true;
        const firstFrameMs = Math.round(performance.now() - started);
        try {
          performance.measure("kestiro:protection-map:first-frame", { start: started, duration: firstFrameMs });
        } catch {
          /* older browsers: the number still goes to onReady */
        }
        live.current.onReady?.({ firstFrameMs });
        // The hotspot buttons mount after onReady; place them once even if no animation frame runs
        // (hidden tab, reduced motion).
        window.setTimeout(placeHotspots, 0);
        window.setTimeout(placeHotspots, 120);
        if (live.current.selected) focus(live.current.selected);
        loop();
        // The falcon is not needed for the first frame; it follows.
        return load(MODEL_URLS.falcon, "falcon").then((f) => {
          if (disposed) return;
          setupFalcon(f);
          applyMotion();
        });
      })
      .catch(() => {
        if (!disposed && !ready) live.current.onError?.("The 3D models could not be loaded.");
      });

    return () => {
      disposed = true;
      api.current = null;
      if (raf) cancelAnimationFrame(raf);
      ro?.disconnect();
      io?.disconnect();
      document.removeEventListener("visibilitychange", onVis);
      renderer.domElement.removeEventListener("webglcontextlost", onLost);
      controls.removeEventListener("change", onChange);
      controls.dispose();
      infraMixer?.stopAllAction();
      falconMixer?.stopAllAction();
      scene.traverse((o) => {
        const mesh = o as THREE.Mesh;
        if (mesh.isMesh) {
          mesh.geometry?.dispose();
          const mats = Array.isArray(mesh.material) ? mesh.material : [mesh.material];
          for (const m of mats) m?.dispose();
        }
      });
      groundTex.dispose();
      envTex.dispose();
      pmrem.dispose();
      composer.dispose();
      renderer.dispose();
      renderer.domElement.remove();
    };
    // The scene is built once; later prop changes go through the effects below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  React.useEffect(() => api.current?.applyTheme(), [props.theme]);
  React.useEffect(() => api.current?.applyStatus(), [props.modules, props.killEngaged]);
  React.useEffect(() => api.current?.applyMotion(), [props.motion]);
  React.useEffect(() => api.current?.focus(props.selected), [props.selected]);

  return <div ref={host} className="absolute inset-0" />;
}
