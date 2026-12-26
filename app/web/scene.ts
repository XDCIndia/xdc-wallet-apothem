// The live chain in 3D. Blocks are real: signer count and transactions come from the node.
// A payment is a capsule that has to pass one ring per signature.
import * as THREE from "three";
import { RoundedBoxGeometry } from "three/addons/geometries/RoundedBoxGeometry.js";
import { RoomEnvironment } from "three/addons/environments/RoomEnvironment.js";

export interface BlockInfo { number: number; hash: string; miner: string; txs: number; gasUsed: number; time: number }
/** `digest`: the header holds only a digest of the votes and who signed, not the votes. */
export interface Cert { signed: number; total: number; type: string; bytes: number; digest?: boolean }
export interface Flight { signed(i: number): void; pass(block: number): Promise<void>; stop(at: number): Promise<void>; abort(): void }

const SKY = 0x8fd3ff, PINK = 0xff5c8a, SIZE = 1.5, KEEP = 26;
const FONT = '"Hanken Grotesk Variable", sans-serif';
const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
const wait = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));
const START = new THREE.Vector3(-1.9, -0.45, 2.3); // in front of the rings, in clear view
const gateAt = (i: number, n: number): THREE.Vector3 => new THREE.Vector3(-2.75 + (i + (3 - Math.min(n, 3)) / 2) * 1.05, 0.95, 1.6 - i * 0.12);

interface Block {
  info: BlockInfo; cert?: Cert; mine: number; group: THREE.Group; face: THREE.CanvasTexture; ctx: CanvasRenderingContext2D;
  glass: THREE.MeshPhysicalMaterial; edges: THREE.LineBasicMaterial; glow: number;
}
interface Gate { ring: THREE.Mesh<THREE.TorusGeometry, THREE.MeshStandardMaterial>; label: HTMLElement; pulse: number }

export class ChainScene {
  onSelect: (b: BlockInfo) => void = () => {};
  private r: THREE.WebGLRenderer;
  private scene = new THREE.Scene();
  private cam = new THREE.PerspectiveCamera(40, 1, 0.1, 80);
  private blocks = new Map<number, Block>();
  private gates: Gate[] = [];
  private head = 0;
  private headEase = 0;
  private distance = 10;
  private clock = new THREE.Clock();
  private pointer = new THREE.Vector2();
  private look = new THREE.Vector2();
  private box = new RoundedBoxGeometry(SIZE, SIZE, SIZE, 4, 0.12);
  private edgeGeo = new THREE.EdgesGeometry(new THREE.BoxGeometry(SIZE, SIZE, SIZE));
  private cube = new RoundedBoxGeometry(0.22, 0.22, 0.22, 2, 0.04);
  private plane = new THREE.PlaneGeometry(SIZE * 0.86, SIZE * 0.86);
  private sparks: { mesh: THREE.Mesh; v: THREE.Vector3; life: number }[] = [];
  private tickers = new Set<(dt: number) => void>();
  private labels: HTMLElement;
  private host: HTMLElement;

  constructor(host: HTMLElement, labels: HTMLElement) {
    this.host = host;
    this.labels = labels;
    this.r = new THREE.WebGLRenderer({ antialias: true, powerPreference: "high-performance" });
    this.r.setPixelRatio(Math.min(devicePixelRatio, 1.75));
    this.r.toneMapping = THREE.ACESFilmicToneMapping;
    host.append(this.r.domElement);
    this.scene.background = sky();
    this.scene.fog = new THREE.Fog(0x0d3055, 11, 34);
    this.scene.environment = new THREE.PMREMGenerator(this.r).fromScene(new RoomEnvironment(), 0.04).texture;
    this.scene.environmentIntensity = 0.55;
    const sun = new THREE.DirectionalLight(0xdff3ff, 2.2);
    sun.position.set(-4, 9, 6);
    this.scene.add(sun, seabed(this.tickers));
    new ResizeObserver(() => this.resize()).observe(host);
    this.resize();
    const aim = (e: MouseEvent): void => {
      const b = host.getBoundingClientRect();
      this.pointer.set(((e.clientX - b.left) / b.width) * 2 - 1, -(((e.clientY - b.top) / b.height) * 2 - 1));
    };
    host.addEventListener("pointermove", (e) => { aim(e); this.r.domElement.style.cursor = this.hit() ? "pointer" : ""; });
    host.addEventListener("click", (e) => {
      aim(e);
      const x = this.hit();
      if (x) { x.glow = 1; this.onSelect(x.info); }
    });
    this.r.setAnimationLoop(() => this.frame());
  }

  /** One ring per signature, in the order the contract checks them. */
  setGates(names: string[]): void {
    for (const g of this.gates) { this.scene.remove(g.ring); g.ring.geometry.dispose(); g.ring.material.dispose(); g.label.remove(); }
    this.gates = names.map((name, i) => {
      const color = i ? SKY : 0xffffff;
      const mat = new THREE.MeshStandardMaterial({ color, metalness: 0.7, roughness: 0.22, emissive: color, emissiveIntensity: 0.12 });
      const ring = new THREE.Mesh(new THREE.TorusGeometry(0.56, 0.045, 20, 72), mat);
      ring.position.copy(gateAt(i, names.length));
      ring.rotation.y = Math.PI / 2 - 0.5;
      this.scene.add(ring);
      const label = document.createElement("span");
      label.className = "gate";
      label.textContent = name;
      this.labels.append(label);
      return { ring, label, pulse: 0 };
    });
  }

  add(info: BlockInfo): void {
    if (this.blocks.has(info.number)) return;
    const cv = document.createElement("canvas");
    cv.width = cv.height = 256;
    const face = new THREE.CanvasTexture(cv);
    face.colorSpace = THREE.SRGBColorSpace;
    face.anisotropy = 4;
    const glass = new THREE.MeshPhysicalMaterial({
      color: 0x2b7fb8, metalness: 0.05, roughness: 0.12, clearcoat: 1, clearcoatRoughness: 0.1,
      transparent: true, opacity: 0.12, emissive: PINK, emissiveIntensity: 0, depthWrite: false,
    });
    const edges = new THREE.LineBasicMaterial({ color: SKY, transparent: true, opacity: 0.9 });
    const group = new THREE.Group();
    const body = new THREE.Mesh(this.box, glass);
    body.userData.n = info.number;
    const plate = new THREE.Mesh(this.plane, new THREE.MeshBasicMaterial({ map: face, transparent: true, depthWrite: false, toneMapped: false }));
    plate.position.z = SIZE / 2 + 0.012;
    group.add(body, new THREE.LineSegments(this.edgeGeo, edges), plate);
    for (let i = 0; i < Math.min(info.txs, 8); i++) group.add(this.txCube(i, SKY));
    this.scene.add(group);
    const b: Block = { info, mine: 0, group, face, ctx: cv.getContext("2d")!, glass, edges, glow: 0 };
    this.blocks.set(info.number, b);
    this.paint(b);
    if (info.number > this.head) {
      if (!this.head || info.number - this.headEase > 8) this.headEase = info.number - 1;
      this.head = info.number;
    }
    for (const [n, old] of this.blocks) if (n < this.head - KEEP) this.drop(n, old);
  }

  certify(n: number, cert: Cert): void {
    const b = this.blocks.get(n);
    if (!b || b.cert) return;
    b.cert = cert;
    this.paint(b);
  }

  info(n: number): [BlockInfo, Cert | undefined] | undefined {
    const b = this.blocks.get(n);
    return b && [b.info, b.cert];
  }

  /** A payment waiting in front of the rings. */
  launch(): Flight {
    const pod = new THREE.Group();
    const core = new THREE.Mesh(
      new THREE.CapsuleGeometry(0.15, 0.24, 8, 20),
      new THREE.MeshStandardMaterial({ color: PINK, emissive: PINK, emissiveIntensity: 0.9, roughness: 0.3 }),
    );
    core.rotation.z = Math.PI / 2;
    pod.add(core);
    pod.position.copy(START);
    this.scene.add(pod);
    const bands: THREE.Mesh[] = [];
    let t = 0;
    const idle = (dt: number): void => {
      t += dt;
      pod.position.y = START.y + Math.sin(t * 2.2) * 0.05;
      bands.forEach((b, i) => { b.rotation.x += dt * (1.2 + i * 0.5); });
    };
    this.tickers.add(idle);
    const end = (): void => { this.tickers.delete(idle); this.scene.remove(pod); };
    const through = async (i: number): Promise<void> => {
      await this.fly(pod, gateAt(i, this.gates.length), 260);
      const g = this.gates[i];
      if (g) g.pulse = 1;
    };
    return {
      signed: (i) => {
        const band = new THREE.Mesh(new THREE.TorusGeometry(0.27 + i * 0.07, 0.014, 10, 48), new THREE.MeshBasicMaterial({ color: i ? SKY : 0xffffff }));
        band.rotation.y = 0.6 + i * 0.7;
        bands.push(band);
        pod.add(band);
      },
      pass: async (n) => {
        this.tickers.delete(idle);
        for (let i = 0; i < this.gates.length; i++) await through(i);
        for (let k = 0; k < 40 && !this.blocks.has(n); k++) await wait(100);
        const b = this.blocks.get(n);
        if (b) {
          await this.fly(pod, b.group.position, 600, b.group);
          b.mine++;
          b.glow = 1;
          b.group.add(this.txCube(7 + b.mine, PINK));
          this.paint(b);
        }
        end();
      },
      stop: async (at) => {
        this.tickers.delete(idle);
        for (let i = 0; i < at; i++) await through(i);
        await this.fly(pod, gateAt(at, this.gates.length).add(new THREE.Vector3(-0.3, 0, 0.05)), 300);
        const g = this.gates[at];
        if (g) g.pulse = -1;
        this.burst(pod.position);
        end();
      },
      abort: end,
    };
  }

  private txCube(i: number, color: number): THREE.Mesh {
    const m = new THREE.Mesh(this.cube, new THREE.MeshStandardMaterial({ color, emissive: color, emissiveIntensity: color === PINK ? 1.1 : 0.35, roughness: 0.3 }));
    if (color === PINK) { m.scale.setScalar(1.5); m.position.set(0.1 * (i % 5), -0.32, 0.3); }
    else m.position.set(((i % 4) - 1.5) * 0.31, -0.5, -0.1 - Math.floor(i / 4) * 0.35);
    return m;
  }

  private fly(o: THREE.Object3D, to: THREE.Vector3, ms: number, follow?: THREE.Object3D): Promise<void> {
    const from = o.position.clone();
    let t = still ? 1 : 0;
    return new Promise((done) => {
      const step = (dt: number): void => {
        t = Math.min(1, t + (dt * 1000) / ms);
        const e = t < 0.5 ? 2 * t * t : 1 - (-2 * t + 2) ** 2 / 2;
        o.position.lerpVectors(from, follow ? follow.position : to, e);
        if (follow) o.position.y += Math.sin(e * Math.PI) * 0.5;
        if (t >= 1) { this.tickers.delete(step); done(); }
      };
      this.tickers.add(step);
    });
  }

  private burst(at: THREE.Vector3): void {
    if (still) return;
    for (let i = 0; i < 26; i++) {
      const mesh = new THREE.Mesh(this.cube, new THREE.MeshBasicMaterial({ color: PINK, transparent: true }));
      mesh.position.copy(at);
      mesh.scale.setScalar(0.2 + Math.random() * 0.35);
      this.scene.add(mesh);
      this.sparks.push({ mesh, v: new THREE.Vector3(-Math.random() * 2.6, Math.random() * 3 - 0.6, (Math.random() - 0.3) * 3), life: 1 });
    }
  }

  private drop(n: number, b: Block): void {
    this.scene.remove(b.group);
    b.group.traverse((o) => { if (o instanceof THREE.Mesh || o instanceof THREE.LineSegments) (o.material as THREE.Material).dispose(); });
    b.face.dispose();
    this.blocks.delete(n);
  }

  private paint(b: Block): void {
    const c = b.ctx;
    c.clearRect(0, 0, 256, 256);
    c.fillStyle = "#fff";
    c.font = `700 47px ${FONT}`;
    c.fillText(String(b.info.number), 10, 50);
    c.font = `500 23px ${FONT}`;
    c.fillStyle = b.mine ? "#ffc2d3" : "#d6efff";
    c.fillText(b.mine ? "Your payment" : b.cert ? `${b.cert.signed}${b.cert.total ? ` of ${b.cert.total}` : ""} signed` : "Waiting for votes", 11, 84);
    const signed = b.cert?.signed ?? 0, total = Math.max(b.cert?.total ?? 3, signed);
    for (let i = 0; i < Math.min(total, 9); i++) {
      c.beginPath();
      c.arc(22 + i * 26, 110, 8, 0, 7);
      c.lineWidth = 2.5;
      c.strokeStyle = c.fillStyle = "#8fd3ff";
      if (i < signed) c.fill(); else c.stroke();
    }
    b.face.needsUpdate = true;
  }

  private place(b: Block): void {
    const k = this.headEase - b.info.number, a = Math.max(k, 0);
    const t = a * 0.3; // the chain bends right, then back across the sky, so older blocks stay in view
    b.group.position.set(1.7 + Math.sin(Math.min(t, 1.45)) * 3.9 - Math.max(0, t - 1.45) * 6.2, 0.75 + a * 0.2 + a * a * 0.014, 0.9 - (1 - Math.cos(Math.min(t, 1.45))) * 5 - a * 0.42);
    if (k < 0) b.group.position.y += k * 1.6; // the next block rises into place
    b.group.rotation.y = -0.34 + Math.min(a, 12) * 0.04;
  }

  private hit(): Block | undefined {
    const ray = new THREE.Raycaster();
    ray.setFromCamera(this.pointer, this.cam);
    const n = ray.intersectObjects([...this.blocks.values()].map((b) => b.group.children[0]!), false)[0]?.object.userData.n as number | undefined;
    return n === undefined ? undefined : this.blocks.get(n);
  }

  private resize(): void {
    const w = this.host.clientWidth || 1, h = this.host.clientHeight || 1;
    this.r.setSize(w, h);
    this.cam.aspect = w / h;
    // On a narrow screen step back until the rings and the newest block both fit.
    this.distance = Math.max(9.6, 11.2 / Math.min(this.cam.aspect, 1.6) + 1.2);
    this.cam.updateProjectionMatrix();
  }

  private frame(): void {
    const dt = Math.min(this.clock.getDelta(), 0.1);
    this.headEase += (this.head - this.headEase) * (still ? 1 : 1 - Math.exp(-dt * 4));
    for (const b of this.blocks.values()) {
      this.place(b);
      b.glass.opacity += ((b.cert ? 0.9 : 0.12) - b.glass.opacity) * Math.min(1, dt * 3);
      b.glow = Math.max(0, b.glow - dt * 0.6);
      b.glass.emissiveIntensity = (b.mine ? 0.28 : 0) + b.glow * 0.5;
      b.edges.color.set(b.mine ? PINK : SKY);
      b.edges.opacity = b.cert ? 0.35 : 0.95;
    }
    for (const t of [...this.tickers]) t(dt);
    this.sparks = this.sparks.filter((s) => {
      s.life -= dt * 1.1;
      s.v.y -= dt * 4;
      s.mesh.position.addScaledVector(s.v, dt);
      s.mesh.rotation.x += dt * 6;
      const m = s.mesh.material as THREE.MeshBasicMaterial;
      m.opacity = Math.max(s.life, 0);
      if (s.life > 0) return true;
      this.scene.remove(s.mesh);
      m.dispose();
      return false;
    });
    if (!still) this.look.lerp(this.pointer, Math.min(1, dt * 2));
    this.cam.position.set(-0.6 + this.look.x * 0.5, 2.3 + this.look.y * 0.3, this.distance);
    this.cam.lookAt(0.45, 1.75, 0);
    const w = this.host.clientWidth, h = this.host.clientHeight, p = new THREE.Vector3();
    this.gates.forEach((g, i) => {
      g.pulse *= Math.exp(-dt * 1.6);
      const m = g.ring.material;
      m.emissive.set(g.pulse < -0.02 ? PINK : i ? SKY : 0xffffff);
      m.emissiveIntensity = 0.12 + Math.abs(g.pulse) * 1.6;
      g.ring.scale.setScalar(1 + Math.abs(g.pulse) * 0.1);
      p.copy(g.ring.position);
      p.y += i % 2 ? -0.74 : 0.74; // alternate sides so long names never touch
      p.project(this.cam);
      g.label.style.transform = `translate(-50%,-50%) translate(${((p.x + 1) / 2) * w}px,${((1 - p.y) / 2) * h}px)`;
    });
    this.r.render(this.scene, this.cam);
  }
}

function sky(): THREE.Texture {
  const c = document.createElement("canvas");
  c.width = 4;
  c.height = 512;
  const x = c.getContext("2d")!, g = x.createLinearGradient(0, 0, 0, 512);
  for (const [at, col] of [[0, "#1c5d8f"], [0.42, "#0f3a63"], [0.62, "#0a2540"], [1, "#061a2e"]] as const) g.addColorStop(at, col);
  x.fillStyle = g;
  x.fillRect(0, 0, 4, 512);
  const t = new THREE.CanvasTexture(c);
  t.colorSpace = THREE.SRGBColorSpace;
  return t;
}

/** A slow swell of points under the chain. */
function seabed(tickers: Set<(dt: number) => void>): THREE.Points {
  const pts: number[] = [];
  for (let x = -22; x <= 34; x += 0.42) for (let z = -34; z <= 8; z += 0.42) pts.push(x, 0, z);
  const geo = new THREE.BufferGeometry();
  geo.setAttribute("position", new THREE.Float32BufferAttribute(pts, 3));
  const time = { value: 0 };
  const mat = new THREE.ShaderMaterial({
    transparent: true, depthWrite: false, uniforms: { t: time, c: { value: new THREE.Color(SKY) } },
    vertexShader: `uniform float t; varying float a;
      void main(){ vec3 p=position; float h=sin(p.x*.45+t*.6)*.22+sin(p.z*.6-t*.45)*.2+sin((p.x+p.z)*.23+t*.3)*.25; p.y=h-.75;
      vec4 m=modelViewMatrix*vec4(p,1.); gl_Position=projectionMatrix*m; gl_PointSize=min(34./-m.z,4.5); a=(1.-smoothstep(6.,34.,-m.z))*(.28+h*.7); }`,
    fragmentShader: `uniform vec3 c; varying float a; void main(){ float r=length(gl_PointCoord-.5); if(r>.5) discard; gl_FragColor=vec4(c,max(a,0.)*.75); }`,
  });
  if (!still) tickers.add((dt) => { time.value += dt; });
  return new THREE.Points(geo, mat);
}
