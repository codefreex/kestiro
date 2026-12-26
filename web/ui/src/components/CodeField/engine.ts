import { codeGrid } from "./sample";

/**
 * Draws the code background on the graphics card: one triangle, one small program, two small
 * textures. Every character on the page is looked up per pixel, so a large screen full of tiny code
 * costs about as much as a plain picture.
 *
 * Movement: the columns of code scroll slowly and come to rest five seconds after the last sign of
 * life (pointer, key, touch), and then nothing is drawn any more. The lens follows the pointer.
 */

/** Size of one character at rest, in CSS pixels. */
const CELL = [2.7, 6.4] as const;
const GLYPH = [32, 64] as const;
/** Seconds of drift after the last pointer move, key or touch. */
export const DRIFT_SECONDS = 5;
const LENS_RADIUS = 150;
/** How much the lens enlarges: the code under it becomes easy to read. */
const LENS_ZOOM = 3.4;
const SWEEP_SECONDS = 3.2;
/** Leaving one page of the frame for another keeps the picture; after this time it is thrown away. */
const KEEP_MS = 1500;

const VERTEX = `#version 300 es
void main(){vec2 p=vec2((gl_VertexID<<1)&2,gl_VertexID&2);gl_Position=vec4(p*2.0-1.0,0.0,1.0);}`;

const FRAGMENT = `#version 300 es
precision highp float;
precision highp int;
uniform vec2 uSize;
uniform float uScale;
uniform vec2 uCell;
uniform ivec2 uGrid;
uniform float uScroll;
uniform vec4 uLens;
uniform vec4 uClear;
uniform float uZoom;
uniform float uFade;
uniform float uSweep;
uniform vec4 uPlain;
uniform vec4 uKeyword;
uniform vec4 uFlaw;
uniform vec4 uFixed;
uniform sampler2D uCode;
uniform sampler2D uGlyphs;
out vec4 color;

float hash(float n){return fract(sin(n*91.3458+3.7)*47453.5453);}

void main(){
  vec2 p=vec2(gl_FragCoord.x,uSize.y*uScale-gl_FragCoord.y)/uScale;

  // The lens: a round magnifier that opens and closes with its power.
  vec2 off=p-uLens.xy;
  float radius=max(1.0,uLens.z*uLens.w);
  float r=length(off)/radius;
  float inside=step(r,1.0);
  float zoom=mix(1.0,uZoom,inside);
  vec2 q=uLens.xy+off/zoom;

  // Which character of which file is under this pixel.
  float column=floor(q.x/(uCell.x*float(uGrid.x)));
  float drift=uScroll*(0.55+0.9*hash(column));
  vec2 g=vec2(q.x/uCell.x,(q.y+drift)/uCell.y+floor(hash(column+17.0)*float(uGrid.y)));
  ivec2 cell=ivec2(int(mod(floor(g.x),float(uGrid.x))),int(mod(floor(g.y),float(uGrid.y))));
  vec2 code=texelFetch(uCode,cell,0).rg*255.0;
  float glyph=floor(code.r+0.5);
  float kind=floor(code.g+0.5);

  // The glyph, at the detail that fits its size on the screen.
  float level=clamp(log2(${GLYPH[0]}.0/(uCell.x*uScale*zoom))-0.35,0.0,5.0);
  vec2 edge=0.5*exp2(ceil(level))/vec2(${GLYPH[0]}.0,${GLYPH[1]}.0);
  vec2 at=(vec2(mod(glyph,16.0),floor(glyph/16.0))+clamp(fract(g),edge,1.0-edge))/vec2(16.0,8.0);
  float ink=textureLod(uGlyphs,at,level).r;
  ink=min(1.0,ink*mix(2.2,1.1,inside));

  // Around the lens the code steps back; inside, it is clear up to the rim.
  float rim=smoothstep(0.0,14.0,abs(1.0-r)*radius);
  float halo=uLens.w*(1.0-inside)*(1.0-smoothstep(1.0,2.6,r));
  float near=uLens.w*inside;
  float core=near*(1.0-smoothstep(0.5,0.62,r));
  float band=p.x+p.y*0.35-uSweep*(uSize.x+uSize.y*0.35+240.0)+120.0;
  float sweep=uSweep<1.0?exp(-band*band/9000.0):0.0;

  vec4 tint=uPlain;
  float fill=0.0;
  if(kind==1.0)tint=uKeyword;
  if(kind==2.0)tint.a*=0.6;
  if(kind==3.0){tint=mix(uFlaw,uFixed,core);fill=0.15*near;}
  float a=ink*mix(tint.a,1.0,clamp(near*0.94+halo*0.22+sweep*0.55,0.0,1.0));
  a=max(a,fill)*mix(1.0,rim,uLens.w);
  float ring=uLens.w*0.5*(1.0-smoothstep(0.5,1.4,abs(1.0-r)*radius));
  if(ring>a){tint=uKeyword;a=ring;}

  // Quiet behind the form, and behind the lines at the top and the bottom of the page.
  vec2 box=abs(p-uClear.xy)-uClear.zw+28.0;
  float away=length(max(box,0.0))+min(max(box.x,box.y),0.0)-28.0;
  a*=smoothstep(12.0,12.0+uFade,away);
  a*=smoothstep(30.0,130.0,p.y)*smoothstep(26.0,110.0,uSize.y-p.y);

  color=vec4(tint.rgb*a,a);
}`;

export interface Box {
  x: number;
  y: number;
  width: number;
  height: number;
}

type Rgb = [number, number, number];

/** Any CSS colour as red, green and blue from 0 to 1. The canvas does the parsing. */
function toRgb(ctx: CanvasRenderingContext2D, value: string): Rgb {
  ctx.fillStyle = "#808080";
  ctx.fillStyle = value.trim() || "#808080";
  const v = String(ctx.fillStyle);
  if (v.startsWith("#")) return [1, 3, 5].map((i) => parseInt(v.slice(i, i + 2), 16) / 255) as Rgb;
  const n = v.match(/[\d.]+/g)?.map(Number) ?? [128, 128, 128];
  return [n[0]! / 255, n[1]! / 255, n[2]! / 255];
}

function glyphSheet(): HTMLCanvasElement | null {
  const sheet = document.createElement("canvas");
  sheet.width = GLYPH[0] * 16;
  sheet.height = GLYPH[1] * 8;
  const ctx = sheet.getContext("2d");
  if (!ctx) return null;
  ctx.fillStyle = "#000";
  ctx.fillRect(0, 0, sheet.width, sheet.height);
  ctx.fillStyle = "#fff";
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.font = `500 50px ${getComputedStyle(document.documentElement).getPropertyValue("--font-mono") || '"JetBrains Mono Variable", "JetBrains Mono", ui-monospace, monospace'}`;
  for (let i = 1; i < 95; i++) ctx.fillText(String.fromCharCode(i + 32), ((i % 16) + 0.5) * GLYPH[0], (Math.floor(i / 16) + 0.52) * GLYPH[1]);
  return sheet;
}

export interface Engine {
  canvas: HTMLCanvasElement;
  /** Keep the code away from this box (the form), in canvas pixels. */
  setClear(box: Box): void;
  setSize(width: number, height: number): void;
  /** Reads the theme's colours again. */
  readColors(): void;
  pointer(x: number, y: number): void;
  pointerGone(): void;
  /** Any sign of life: the drift goes on for a while. */
  wake(): void;
  dispose(): void;
}

/** Starts the background, or returns null where the browser cannot draw it (the page stays plain). */
export function createEngine({ still }: { still: boolean }): Engine | null {
  if (typeof WebGL2RenderingContext === "undefined") return null;
  const canvas = document.createElement("canvas");
  const maybe = canvas.getContext("webgl2", { alpha: true, antialias: false, depth: false, stencil: false, powerPreference: "low-power" });
  if (!maybe) return null;
  const gl: WebGL2RenderingContext = maybe;
  const reader = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
  const sheet = glyphSheet();
  if (!reader || !sheet) return null;

  const program = gl.createProgram()!;
  for (const [type, source] of [
    [gl.VERTEX_SHADER, VERTEX],
    [gl.FRAGMENT_SHADER, FRAGMENT],
  ] as const) {
    const shader = gl.createShader(type)!;
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    gl.attachShader(program, shader);
  }
  gl.linkProgram(program);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) return null;
  gl.useProgram(program);
  gl.bindVertexArray(gl.createVertexArray());

  const grid = codeGrid();
  gl.pixelStorei(gl.UNPACK_ALIGNMENT, 1);
  gl.activeTexture(gl.TEXTURE0);
  gl.bindTexture(gl.TEXTURE_2D, gl.createTexture());
  gl.texImage2D(gl.TEXTURE_2D, 0, gl.RG8, grid.columns, grid.lines, 0, gl.RG, gl.UNSIGNED_BYTE, grid.cells);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST);

  gl.activeTexture(gl.TEXTURE1);
  gl.bindTexture(gl.TEXTURE_2D, gl.createTexture());
  const putGlyphs = (from: HTMLCanvasElement) => {
    gl.activeTexture(gl.TEXTURE1);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, from);
    gl.generateMipmap(gl.TEXTURE_2D);
  };
  putGlyphs(sheet);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);

  const at = (name: string) => gl.getUniformLocation(program, name);
  const u = Object.fromEntries(["uSize", "uScale", "uCell", "uGrid", "uScroll", "uLens", "uClear", "uZoom", "uFade", "uSweep", "uPlain", "uKeyword", "uFlaw", "uFixed", "uCode", "uGlyphs"].map((n) => [n, at(n)]));
  gl.uniform1i(u.uCode!, 0);
  gl.uniform1i(u.uGlyphs!, 1);
  gl.uniform2f(u.uCell!, CELL[0], CELL[1]);
  gl.uniform2i(u.uGrid!, grid.columns, grid.lines);
  gl.uniform1f(u.uZoom!, LENS_ZOOM);

  let frame = 0;
  let last = 0;
  let scroll = 0;
  let speed = still ? 0 : 1;
  let awakeUntil = performance.now() + DRIFT_SECONDS * 1000;
  let sweep = still ? 1 : 0;
  let gone = false;
  const lens = { x: 0, y: 0, power: 0 };
  const target = { x: 0, y: 0, on: false };
  let clear: Box = { x: 0, y: 0, width: 0, height: 0 };
  let size = { width: 0, height: 0, scale: 1 };

  function draw(now: number) {
    frame = 0;
    if (gone || size.width === 0) return;
    const dt = last ? Math.min(0.05, (now - last) / 1000) : 0.016;
    last = now;
    if (!still) {
      // The drift eases out in the last second, so it never stops with a jerk.
      const wanted = Math.min(1, Math.max(0, (awakeUntil - now) / 1000));
      speed += (wanted - speed) * Math.min(1, dt * 4);
      scroll += speed * 9 * dt;
      sweep = Math.min(1, sweep + dt / SWEEP_SECONDS);
      const follow = 1 - Math.exp(-dt * 14);
      lens.x += (target.x - lens.x) * follow;
      lens.y += (target.y - lens.y) * follow;
      lens.power += ((target.on ? 1 : 0) - lens.power) * (1 - Math.exp(-dt * 7));
    }
    gl.uniform1f(u.uScroll!, scroll);
    gl.uniform1f(u.uSweep!, sweep);
    gl.uniform4f(u.uLens!, lens.x, lens.y, LENS_RADIUS, lens.power);
    gl.uniform4f(u.uClear!, clear.x + clear.width / 2, clear.y + clear.height / 2, clear.width / 2, clear.height / 2);
    gl.clearColor(0, 0, 0, 0);
    gl.clear(gl.COLOR_BUFFER_BIT);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    const moving = Math.abs(target.x - lens.x) + Math.abs(target.y - lens.y) > 0.3 && lens.power > 0.01;
    const fading = Math.abs((target.on ? 1 : 0) - lens.power) > 0.005;
    if (!still && (now < awakeUntil || speed > 0.01 || sweep < 1 || moving || fading)) schedule();
    else last = 0;
  }
  function schedule() {
    if (!frame && !gone) frame = requestAnimationFrame(draw);
  }

  const engine: Engine = {
    canvas,
    setClear(box) {
      clear = box;
      schedule();
    },
    setSize(width, height) {
      // Twice the pixels is enough for tiny code; more only costs power.
      const scale = Math.min(2, window.devicePixelRatio || 1);
      if (width === size.width && height === size.height && scale === size.scale) return;
      size = { width, height, scale };
      canvas.width = Math.max(1, Math.round(width * scale));
      canvas.height = Math.max(1, Math.round(height * scale));
      gl.viewport(0, 0, canvas.width, canvas.height);
      gl.uniform2f(u.uSize!, width, height);
      gl.uniform1f(u.uScale!, scale);
      // On a phone there is little room beside the form, so the code comes closer to it.
      gl.uniform1f(u.uFade!, Math.max(50, Math.min(230, width * 0.16)));
      schedule();
    },
    readColors() {
      const css = getComputedStyle(document.documentElement);
      const color = (name: string) => toRgb(reader, css.getPropertyValue(name));
      const [r, g, b] = color("--k-bg");
      const light = r * 0.3 + g * 0.6 + b * 0.1 > 0.5;
      gl.uniform4f(u.uPlain!, ...color("--k-text-3"), light ? 0.34 : 0.28);
      gl.uniform4f(u.uKeyword!, ...color("--k-link"), light ? 0.42 : 0.38);
      gl.uniform4f(u.uFlaw!, ...color("--k-critical"), light ? 0.46 : 0.42);
      gl.uniform4f(u.uFixed!, ...color("--k-success"), 0.9);
      schedule();
    },
    pointer(x, y) {
      if (still) return;
      // Coming back after a pause, the lens opens where the pointer is instead of flying across.
      if (lens.power < 0.02) {
        lens.x = x;
        lens.y = y;
      }
      target.x = x;
      target.y = y;
      target.on = true;
      engine.wake();
    },
    pointerGone() {
      target.on = false;
      schedule();
    },
    wake() {
      if (still) return;
      awakeUntil = performance.now() + DRIFT_SECONDS * 1000;
      schedule();
    },
    dispose() {
      gone = true;
      if (frame) cancelAnimationFrame(frame);
      canvas.remove();
      gl.getExtension("WEBGL_lose_context")?.loseContext();
    },
  };
  canvas.addEventListener("webglcontextlost", () => {
    // The graphics card took the picture back (driver restart, too many tabs): stay plain.
    gone = true;
    canvas.style.display = "none";
  });
  // The first sheet may use a stand-in font; draw it again once JetBrains Mono is here.
  void document.fonts
    ?.load('500 50px "JetBrains Mono Variable"')
    .then(() => {
      const better = gone ? null : glyphSheet();
      if (!better) return;
      putGlyphs(better);
      schedule();
    })
    .catch(() => undefined);
  engine.readColors();
  return engine;
}

let shared: { engine: Engine; still: boolean } | null = null;
let discard = 0;

/** One background for all pages of the frame: going from "Sign in" to "Create account" keeps it. */
export function takeEngine(still: boolean): Engine | null {
  window.clearTimeout(discard);
  if (shared && shared.still !== still) {
    shared.engine.dispose();
    shared = null;
  }
  if (!shared) {
    const engine = createEngine({ still });
    if (engine) shared = { engine, still };
  }
  return shared?.engine ?? null;
}

export function leaveEngine(engine: Engine) {
  engine.pointerGone();
  engine.canvas.remove();
  window.clearTimeout(discard);
  discard = window.setTimeout(() => {
    if (shared?.engine === engine && !engine.canvas.isConnected) {
      engine.dispose();
      shared = null;
    }
  }, KEEP_MS);
}
