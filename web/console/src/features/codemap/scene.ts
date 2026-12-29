// Builds the 3D repo map's meshes from the shared treemap layout (redesign spec 6.4): one
// InstancedMesh of unit boxes for every drawn block (one draw call), one for folder plinths; the proof
// caps (solid, striped, outline) are drawn on each block's top face by its shader. No textures. Kept apart from the React
// component so tests can build it without a GPU.
import * as THREE from "three";
import type { Cap, ComputedMap, Tone, TreeNode } from "./buildTree";

export const WORLD = 20;
export const PLINTH = 0.07;
const MAX_HEIGHT = 3.4;
const MIN_HEIGHT = 0.12;
const FLAT_HEIGHT = 0.05;

export interface Palette {
  tones: Record<Tone, THREE.Color>;
  body: Record<Tone, THREE.Color>;
  base: THREE.Color;
  bodyMix: number;
  plinth: THREE.Color;
  plinthOpacity: number;
  select: THREE.Color;
  hoverLift: number;
}

export function palette(theme: "dark" | "light"): Palette {
  const dark = theme === "dark";
  const tones: Record<Tone, THREE.Color> = dark
    ? { critical: new THREE.Color("#FF5C6C"), high: new THREE.Color("#FF9A4D"), medium: new THREE.Color("#F2C94C"), lead: new THREE.Color("#A1A9BC"), none: new THREE.Color("#5A6378") }
    : { critical: new THREE.Color("#C8102E"), high: new THREE.Color("#B4570F"), medium: new THREE.Color("#8A6100"), lead: new THREE.Color("#565C6B"), none: new THREE.Color("#C9CEDA") };
  const base = new THREE.Color(dark ? "#161A26" : "#F4F5F8");
  const body = {} as Record<Tone, THREE.Color>;
  for (const k of Object.keys(tones) as Tone[]) body[k] = k === "none" ? tones[k].clone() : tones[k].clone().lerp(base, dark ? 0.45 : 0.35);
  return {
    tones,
    body,
    base,
    bodyMix: dark ? 0.58 : 0.42,
    plinth: new THREE.Color(dark ? "#232A3B" : "#DADEE8"),
    plinthOpacity: 0.6,
    select: new THREE.Color(dark ? "#A996FF" : "#5A2FD6"),
    hoverLift: dark ? 0.18 : 0.12,
  };
}

/**
 * How far a camera in direction (`polar`, `azimuth`) must stand from the origin so that every
 * corner of `box` is in the picture, whatever its shape. Angles are half the field of view.
 */
export function fitDistance(box: THREE.Box3, polar: number, azimuth: number, vfov: number, hfov: number): number {
  const back = new THREE.Vector3().setFromSphericalCoords(1, polar, azimuth);
  const right = new THREE.Vector3(0, 1, 0).cross(back).normalize();
  const up = back.clone().cross(right);
  let dist = 0;
  for (const x of [box.min.x, box.max.x])
    for (const y of [box.min.y, box.max.y])
      for (const z of [box.min.z, box.max.z]) {
        const p = new THREE.Vector3(x, y, z);
        dist = Math.max(dist, p.dot(back) + Math.abs(p.dot(right)) / Math.tan(hfov), p.dot(back) + Math.abs(p.dot(up)) / Math.tan(vfov));
      }
  return dist;
}

export interface SceneContent {
  group: THREE.Group;
  blocks: THREE.InstancedMesh;
  plinths: THREE.InstancedMesh;
  /** Node id of each block instance. */
  ids: string[];
  /** Instance index by node id. */
  slot: Map<string, number>;
  /** World-space box of each block: [cx, cz, w, d, base, height]. */
  boxes: Float32Array;
  /** Folder name labels to place over the plinths (top two levels, wide enough). */
  labels: { id: string; text: string; x: number; z: number; y: number; widthPx: number }[];
  size: { w: number; d: number; scale: number };
  setTheme: (p: Palette) => void;
  setHover: (id: string | null) => void;
  setSelected: (id: string | null) => void;
  dispose: () => void;
}

const capIndex: Record<Cap, number> = { solid: 0, hatched: 1, outline: 2, none: -1 };

/**
 * The block material. Each instance's colour is its tone; the sides and the plain part of the top
 * are that tone mixed toward the canvas, and the top face carries the proof cap in the full tone:
 * solid (confirmed), stripes (likely) or an outline (unconfirmed). One mesh, one draw call.
 */
function blockMaterial(base: THREE.Color, bodyMix: number): THREE.MeshLambertMaterial {
  // Lambert: matte blocks need no specular, and its shader compiles much faster (first frame).
  const m = new THREE.MeshLambertMaterial();
  const uniforms = { uBase: { value: base.clone() }, uBodyMix: { value: bodyMix } };
  m.userData.uniforms = uniforms;
  m.onBeforeCompile = (shader) => {
    Object.assign(shader.uniforms, uniforms);
    shader.vertexShader = shader.vertexShader
      .replace(
        "#include <common>",
        "#include <common>\nattribute float capKind;\nvarying float vCapKind;\nvarying float vTop;\nvarying vec2 vCapUv;\nvarying vec2 vCapSize;\nvarying vec3 vCapWorld;",
      )
      .replace(
        "#include <begin_vertex>",
        `#include <begin_vertex>
vCapKind = capKind;
vTop = normal.y > 0.5 ? 1.0 : 0.0;
vCapUv = uv;
vCapSize = vec2(length(instanceMatrix[0].xyz), length(instanceMatrix[2].xyz));
vCapWorld = (modelMatrix * instanceMatrix * vec4(position, 1.0)).xyz;`,
      );
    shader.fragmentShader = shader.fragmentShader
      .replace(
        "#include <common>",
        "#include <common>\nuniform vec3 uBase;\nuniform float uBodyMix;\nvarying float vCapKind;\nvarying float vTop;\nvarying vec2 vCapUv;\nvarying vec2 vCapSize;\nvarying vec3 vCapWorld;",
      )
      .replace(
        "#include <color_fragment>",
        `#include <color_fragment>
vec3 toneCol = diffuseColor.rgb;
float useTone = 0.0;
if (vTop > 0.5 && vCapKind > -0.5) {
  if (vCapKind < 0.5) useTone = 1.0;
  else if (vCapKind < 1.5) useTone = step(fract((vCapWorld.x + vCapWorld.z) * 2.6), 0.5);
  else {
    vec2 edge = 0.07 / max(vCapSize, vec2(0.0001));
    vec2 d = min(vCapUv, 1.0 - vCapUv);
    useTone = (d.x < edge.x || d.y < edge.y) ? 1.0 : 0.0;
  }
}
diffuseColor.rgb = mix(mix(toneCol, uBase, uBodyMix), toneCol, useTone);`,
      );
  };
  return m;
}

/** Builds the meshes for a laid-out map. */
export function buildScene(map: ComputedMap, index: Map<string, TreeNode>, theme: "dark" | "light"): SceneContent {
  const scale = WORLD / Math.max(map.width, map.height, 1);
  const w = map.width * scale;
  const d = map.height * scale;
  const toX = (x: number) => x * scale - w / 2;
  const toZ = (y: number) => y * scale - d / 2;

  const leaves = map.items.filter((i) => i.leaf);
  const frames = map.items.filter((i) => !i.leaf);
  let maxWeight = 0;
  for (const it of leaves) maxWeight = Math.max(maxWeight, index.get(it.id)?.weight ?? 0);
  const heightOf = (n: TreeNode) => (n.weight > 0 ? MIN_HEIGHT + Math.sqrt(n.weight / Math.max(maxWeight, 1)) * (MAX_HEIGHT - MIN_HEIGHT) : FLAT_HEIGHT);

  const unit = new THREE.BoxGeometry(1, 1, 1);
  unit.translate(0, 0.5, 0);
  const pal0 = palette(theme);
  const blockMat = blockMaterial(pal0.base, pal0.bodyMix);
  const blocks = new THREE.InstancedMesh(unit, blockMat, Math.max(1, leaves.length));
  blocks.count = leaves.length;
  blocks.name = "blocks";

  const plinthGeo = new THREE.BoxGeometry(1, PLINTH, 1);
  plinthGeo.translate(0, PLINTH / 2, 0);
  const plinthMat = new THREE.MeshLambertMaterial({ transparent: true, opacity: 0.6, depthWrite: true });
  const plinths = new THREE.InstancedMesh(plinthGeo, plinthMat, Math.max(1, frames.length));
  plinths.count = frames.length;
  plinths.name = "plinths";

  const capKind = new Float32Array(Math.max(1, leaves.length));

  const m = new THREE.Matrix4();
  const q = new THREE.Quaternion();
  const ids: string[] = [];
  const slot = new Map<string, number>();
  const boxes = new Float32Array(leaves.length * 6);
  const gap = Math.min(0.06, scale * 1.2);

  frames.forEach((it, i) => {
    const fw = Math.max(0.001, it.w * scale - gap);
    const fd = Math.max(0.001, it.h * scale - gap);
    m.compose(new THREE.Vector3(toX(it.x + it.w / 2), (it.depth - 1) * PLINTH, toZ(it.y + it.h / 2)), q, new THREE.Vector3(fw, 1, fd));
    plinths.setMatrixAt(i, m);
  });

  leaves.forEach((it, i) => {
    const n = index.get(it.id)!;
    const bw = Math.max(0.002, it.w * scale - gap * 1.6);
    const bd = Math.max(0.002, it.h * scale - gap * 1.6);
    const base = Math.max(0, it.depth - 1) * PLINTH;
    const h = heightOf(n);
    const cx = toX(it.x + it.w / 2);
    const cz = toZ(it.y + it.h / 2);
    m.compose(new THREE.Vector3(cx, base, cz), q, new THREE.Vector3(bw, h, bd));
    blocks.setMatrixAt(i, m);
    ids.push(it.id);
    slot.set(it.id, i);
    boxes.set([cx, cz, bw, bd, base, h], i * 6);
    capKind[i] = capIndex[n.cap];
  });
  unit.setAttribute("capKind", new THREE.InstancedBufferAttribute(capKind, 1));

  const labels: SceneContent["labels"] = [];
  for (const it of frames) {
    if (it.depth > 2 || !it.band) continue;
    const n = index.get(it.id);
    if (!n) continue;
    labels.push({ id: it.id, text: `${n.name}/`, x: toX(it.x + 4), z: toZ(it.y + 7), y: it.depth * PLINTH + 0.01, widthPx: it.w });
  }

  const group = new THREE.Group();
  group.add(plinths, blocks);

  let pal = palette(theme);
  let hovered: string | null = null;
  let selected: string | null = null;
  const tmp = new THREE.Color();
  const colorBlock = (i: number, id: string) => {
    const n = index.get(id)!;
    tmp.copy(n.tone === "none" ? pal.body.none : pal.tones[n.tone]);
    if (id === selected) tmp.lerp(pal.select, 0.55);
    if (id === hovered) tmp.lerp(new THREE.Color(0xffffff), pal.hoverLift);
    blocks.setColorAt(i, tmp);
  };
  const setTheme = (p: Palette) => {
    pal = p;
    ids.forEach((id, i) => colorBlock(i, id));
    if (blocks.instanceColor) blocks.instanceColor.needsUpdate = true;
    for (let i = 0; i < frames.length; i++) plinths.setColorAt(i, pal.plinth);
    if (plinths.instanceColor) plinths.instanceColor.needsUpdate = true;
    plinthMat.opacity = pal.plinthOpacity;
    const u = blockMat.userData.uniforms as { uBase: { value: THREE.Color }; uBodyMix: { value: number } };
    u.uBase.value.copy(pal.base);
    u.uBodyMix.value = pal.bodyMix;
  };
  setTheme(pal);
  for (const mesh of [blocks, plinths]) {
    mesh.instanceMatrix.needsUpdate = true;
    mesh.computeBoundingSphere();
    mesh.computeBoundingBox();
  }

  return {
    group,
    blocks,
    plinths,
    ids,
    slot,
    boxes,
    labels,
    size: { w, d, scale },
    setTheme,
    setHover: (id) => {
      if (id === hovered) return;
      const prev = hovered;
      hovered = id;
      for (const x of [prev, id]) {
        if (x === null) continue;
        const i = slot.get(x);
        if (i !== undefined) colorBlock(i, x);
      }
      if (blocks.instanceColor) blocks.instanceColor.needsUpdate = true;
    },
    setSelected: (id) => {
      if (id === selected) return;
      const prev = selected;
      selected = id;
      for (const x of [prev, id]) {
        if (x === null) continue;
        const i = slot.get(x);
        if (i !== undefined) colorBlock(i, x);
      }
      if (blocks.instanceColor) blocks.instanceColor.needsUpdate = true;
    },
    dispose: () => {
      unit.dispose();
      plinthGeo.dispose();
      blockMat.dispose();
      plinthMat.dispose();
      blocks.dispose();
      plinths.dispose();
    },
  };
}

/** Rough GPU bytes of the scene's geometry and instance buffers. */
export function geometryBytes(s: SceneContent): number {
  let total = 0;
  for (const mesh of [s.blocks, s.plinths]) {
    for (const a of Object.values(mesh.geometry.attributes)) total += (a as THREE.BufferAttribute).array.byteLength;
    if (mesh.geometry.index) total += mesh.geometry.index.array.byteLength;
    total += mesh.instanceMatrix.array.byteLength;
    if (mesh.instanceColor) total += mesh.instanceColor.array.byteLength;
  }
  return total;
}
