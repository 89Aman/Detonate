import { useEffect, useRef, useState } from "react";
import * as THREE from "three";
import { CheckCircle2, ShieldAlert } from "lucide-react";

type ScenarioMode = "safe" | "blocked";

interface StageInfo {
  index: number;
  label: string;
  caption: string;
}

const STAGES: StageInfo[] = [
  {
    index: 0,
    label: "1. Opened",
    caption: "A new pull request arrives from GitHub ready for its check.",
  },
  {
    index: 1,
    label: "2. Code Check",
    caption: "Changed lines are scanned for hidden bugs and risky patterns.",
  },
  {
    index: 2,
    label: "3. Safe Test Box",
    caption: "The code runs inside an isolated box so real secrets stay untouched.",
  },
  {
    index: 3,
    label: "4. Verdict",
    caption: "You get one clear answer: Safe to merge or Blocked with the exact line.",
  },
];

const STATION_X = [-4.2, -1.4, 1.4, 4.2];

export function PrPipeline3D() {
  const containerRef = useRef<HTMLDivElement>(null);
  const canvasHostRef = useRef<HTMLDivElement>(null);

  const [scenario, setScenario] = useState<ScenarioMode>("safe");
  const [activeStage, setActiveStage] = useState<number>(0);
  const [manualStage, setManualStage] = useState<number | null>(null);
  const [webglFailed, setWebglFailed] = useState(false);

  const scenarioRef = useRef<ScenarioMode>(scenario);
  const manualStageRef = useRef<number | null>(manualStage);
  scenarioRef.current = scenario;
  manualStageRef.current = manualStage;

  useEffect(() => {
    const container = containerRef.current;
    const host = canvasHostRef.current;
    if (!container || !host) return;

    const prefersReduced =
      typeof window !== "undefined" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    let renderer: THREE.WebGLRenderer | null = null;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: true,
        alpha: true,
        powerPreference: "high-performance",
      });
    } catch {
      setWebglFailed(true);
      return;
    }

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(38, 16 / 9, 0.1, 100);
    camera.position.set(0, 2.35, 9.6);
    camera.lookAt(0, 0.25, 0);

    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.domElement.style.width = "100%";
    renderer.domElement.style.height = "100%";
    renderer.domElement.style.display = "block";
    host.appendChild(renderer.domElement);

    const handleResize = () => {
      if (!renderer || !host) return;
      const w = Math.max(host.clientWidth, 320);
      const h = Math.max(host.clientHeight, 220);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h, false);
    };
    handleResize();

    // Soft studio lighting
    const ambient = new THREE.AmbientLight(0xffffff, 0.85);
    scene.add(ambient);

    const keyLight = new THREE.DirectionalLight(0xffffff, 1.35);
    keyLight.position.set(4, 7, 6);
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0x94a3b8, 0.65);
    rimLight.position.set(-5, 3, -4);
    scene.add(rimLight);

    const disposables: Array<{ dispose: () => void }> = [];
    const trackDisp = <T extends { dispose: () => void }>(item: T): T => {
      disposables.push(item);
      return item;
    };

    // Subtle track rail connecting the 4 stations
    const railGeo = trackDisp(new THREE.BoxGeometry(9.6, 0.06, 0.16));
    const railMat = trackDisp(
      new THREE.MeshStandardMaterial({ color: 0x2e323d, roughness: 0.6, metalness: 0.3 }),
    );
    const rail = new THREE.Mesh(railGeo, railMat);
    rail.position.set(0, -0.58, 0);
    scene.add(rail);

    // Station pads
    const padGeo = trackDisp(new THREE.CylinderGeometry(0.58, 0.64, 0.12, 24));
    const padMat = trackDisp(
      new THREE.MeshStandardMaterial({ color: 0x23262f, roughness: 0.5, metalness: 0.2 }),
    );
    for (const x of STATION_X) {
      const pad = new THREE.Mesh(padGeo, padMat);
      pad.position.set(x, -0.54, 0);
      scene.add(pad);
    }

    // Station 1: Cute GitHub PR Arrival Dock (small rounded arch)
    const dockGeo = trackDisp(new THREE.TorusGeometry(0.58, 0.08, 12, 28, Math.PI));
    const dockMat = trackDisp(
      new THREE.MeshStandardMaterial({ color: 0xe4e4e7, roughness: 0.35, metalness: 0.4 }),
    );
    const dock = new THREE.Mesh(dockGeo, dockMat);
    dock.position.set(STATION_X[0], -0.46, 0);
    scene.add(dock);

    // Station 2: Rotating Scanner Ring (Code Check)
    const scanRingGeo = trackDisp(new THREE.TorusGeometry(0.72, 0.055, 16, 40));
    const scanRingMat = trackDisp(
      new THREE.MeshStandardMaterial({
        color: 0xf59e0b,
        emissive: 0x78350f,
        emissiveIntensity: 0.5,
        roughness: 0.3,
      }),
    );
    const scanRing = new THREE.Mesh(scanRingGeo, scanRingMat);
    scanRing.position.set(STATION_X[1], 0.22, 0);
    scene.add(scanRing);

    // Station 3: Safe Test Box (translucent cube + wireframe shield)
    const boxGeo = trackDisp(new THREE.BoxGeometry(1.32, 1.32, 1.32));
    const boxMat = trackDisp(
      new THREE.MeshPhysicalMaterial({
        color: 0x38bdf8,
        transparent: true,
        opacity: 0.14,
        roughness: 0.15,
        metalness: 0.1,
      }),
    );
    const testBox = new THREE.Mesh(boxGeo, boxMat);
    testBox.position.set(STATION_X[2], 0.22, 0);
    scene.add(testBox);

    const edgesGeo = trackDisp(new THREE.EdgesGeometry(boxGeo));
    const edgesMat = trackDisp(
      new THREE.LineBasicMaterial({ color: 0x94a3b8, transparent: true, opacity: 0.6 }),
    );
    const testBoxWire = new THREE.LineSegments(edgesGeo, edgesMat);
    testBoxWire.position.copy(testBox.position);
    scene.add(testBoxWire);

    // Escaping threat spark inside Station 3 (active during "blocked" scenario)
    const sparkGeo = trackDisp(new THREE.SphereGeometry(0.14, 16, 16));
    const sparkMat = trackDisp(
      new THREE.MeshStandardMaterial({
        color: 0xef4444,
        emissive: 0xef4444,
        emissiveIntensity: 0.9,
      }),
    );
    const threatSpark = new THREE.Mesh(sparkGeo, sparkMat);
    threatSpark.visible = false;
    scene.add(threatSpark);

    // Station 4: Verdict Beacon
    const beaconGeo = trackDisp(new THREE.OctahedronGeometry(0.46, 0));
    const beaconMat = trackDisp(
      new THREE.MeshStandardMaterial({
        color: 0x22c55e,
        emissive: 0x22c55e,
        emissiveIntensity: 0.55,
        roughness: 0.25,
      }),
    );
    const beacon = new THREE.Mesh(beaconGeo, beaconMat);
    beacon.position.set(STATION_X[3], 0.3, 0);
    scene.add(beacon);

    // Cute PR Packet Bot (rounded body + visor + 2 glowing eyes + antenna)
    const packetGroup = new THREE.Group();
    const bodyGeo = trackDisp(new THREE.BoxGeometry(0.68, 0.56, 0.54));
    const bodyMat = trackDisp(
      new THREE.MeshStandardMaterial({ color: 0xf4f4f6, roughness: 0.25, metalness: 0.15 }),
    );
    const packetBody = new THREE.Mesh(bodyGeo, bodyMat);
    packetGroup.add(packetBody);

    const visorGeo = trackDisp(new THREE.BoxGeometry(0.52, 0.22, 0.04));
    const visorMat = trackDisp(
      new THREE.MeshStandardMaterial({ color: 0x16181f, roughness: 0.2 }),
    );
    const visor = new THREE.Mesh(visorGeo, visorMat);
    visor.position.set(0, 0.04, 0.27);
    packetGroup.add(visor);

    const eyeGeo = trackDisp(new THREE.SphereGeometry(0.05, 12, 12));
    const eyeMat = trackDisp(
      new THREE.MeshStandardMaterial({
        color: 0x22c55e,
        emissive: 0x22c55e,
        emissiveIntensity: 0.9,
      }),
    );
    const leftEye = new THREE.Mesh(eyeGeo, eyeMat);
    leftEye.position.set(-0.12, 0.04, 0.295);
    const rightEye = new THREE.Mesh(eyeGeo, eyeMat);
    rightEye.position.set(0.12, 0.04, 0.295);
    packetGroup.add(leftEye, rightEye);

    const stemGeo = trackDisp(new THREE.CylinderGeometry(0.02, 0.02, 0.18, 8));
    const stem = new THREE.Mesh(stemGeo, bodyMat);
    stem.position.set(0, 0.36, 0);
    const tipGeo = trackDisp(new THREE.SphereGeometry(0.055, 12, 12));
    const tip = new THREE.Mesh(tipGeo, eyeMat);
    tip.position.set(0, 0.46, 0);
    packetGroup.add(stem, tip);

    packetGroup.position.set(STATION_X[0], 0.1, 0);
    scene.add(packetGroup);

    let rafId = 0;
    let paused = false;
    let elapsed = 0;
    let lastTime = performance.now();
    let lastReportedStage = -1;

    const renderFrame = (now: number) => {
      if (paused) return;
      const dt = Math.min((now - lastTime) / 1000, 0.05);
      lastTime = now;

      if (!prefersReduced) {
        elapsed += dt;
      }

      const mode = scenarioRef.current;
      const pinned = manualStageRef.current;

      // Cycle smoothly across the 4 stations every 8 seconds unless user clicked a stage
      const cycleProgress = pinned !== null ? pinned : (elapsed * 0.5) % 4;
      const stageIdx = Math.min(3, Math.floor(cycleProgress));
      if (stageIdx !== lastReportedStage) {
        lastReportedStage = stageIdx;
        setActiveStage(stageIdx);
      }

      let targetX = STATION_X[stageIdx];
      if (pinned === null) {
        const nextIdx = (stageIdx + 1) % 4;
        const frac = cycleProgress - stageIdx;
        if (nextIdx > stageIdx) {
          const smooth = frac < 0.65 ? 0 : (frac - 0.65) / 0.35;
          const eased = smooth * smooth * (3 - 2 * smooth);
          targetX = THREE.MathUtils.lerp(STATION_X[stageIdx], STATION_X[nextIdx], eased);
        }
      }

      packetGroup.position.x = THREE.MathUtils.lerp(packetGroup.position.x, targetX, 0.14);
      packetGroup.position.y = 0.08 + (prefersReduced ? 0 : Math.sin(elapsed * 3.2) * 0.07);
      packetGroup.rotation.y = prefersReduced ? 0 : Math.sin(elapsed * 1.4) * 0.18;

      // Scanner ring rotation
      scanRing.rotation.y = elapsed * 1.6;
      scanRing.rotation.x = Math.sin(elapsed * 0.9) * 0.35;

      // Safe Test Box + threat spark bounce in "blocked" mode
      if (mode === "blocked" && (stageIdx === 2 || stageIdx === 3)) {
        edgesMat.color.setHex(0xef4444);
        boxMat.color.setHex(0xef4444);
        threatSpark.visible = stageIdx === 2;
        if (stageIdx === 2) {
          const bounce = Math.abs(Math.sin(elapsed * 5.2)) * 0.42;
          threatSpark.position.set(
            STATION_X[2] + bounce,
            0.22 + Math.cos(elapsed * 4.1) * 0.18,
            0.22,
          );
        }
      } else {
        edgesMat.color.setHex(0x94a3b8);
        boxMat.color.setHex(0x38bdf8);
        threatSpark.visible = false;
      }

      // Verdict beacon & packet eye color
      const isBlocked = mode === "blocked" && stageIdx >= 2;
      const statusHex = isBlocked ? 0xef4444 : 0x22c55e;
      eyeMat.color.setHex(statusHex);
      eyeMat.emissive.setHex(statusHex);
      beaconMat.color.setHex(statusHex);
      beaconMat.emissive.setHex(statusHex);
      beacon.rotation.y = elapsed * 1.4;
      beacon.position.y = 0.3 + (prefersReduced ? 0 : Math.sin(elapsed * 2.5) * 0.06);

      renderer?.render(scene, camera);
      if (!prefersReduced) {
        rafId = window.requestAnimationFrame(renderFrame);
      }
    };

    const startLoop = () => {
      if (paused) return;
      lastTime = performance.now();
      if (prefersReduced) {
        renderFrame(lastTime);
      } else if (!rafId) {
        rafId = window.requestAnimationFrame(renderFrame);
      }
    };

    const stopLoop = () => {
      if (rafId) {
        window.cancelAnimationFrame(rafId);
        rafId = 0;
      }
    };

    // Pause WebGL loop when off-screen (Modern Web Guidance: efficient-background-processing)
    const onContentVisibility = (event: Event) => {
      const skipped = Boolean((event as Event & { skipped?: boolean }).skipped);
      paused = skipped;
      if (skipped) {
        stopLoop();
      } else {
        startLoop();
      }
    };
    container.addEventListener("contentvisibilityautostatechange", onContentVisibility);

    let observer: IntersectionObserver | null = null;
    if (!("contentVisibility" in document.documentElement.style)) {
      observer = new IntersectionObserver(
        (entries) => {
          for (const entry of entries) {
            paused = !entry.isIntersecting;
            if (paused) stopLoop();
            else startLoop();
          }
        },
        { rootMargin: "150px" },
      );
      observer.observe(container);
    }

    window.addEventListener("resize", handleResize);
    startLoop();

    return () => {
      stopLoop();
      window.removeEventListener("resize", handleResize);
      container.removeEventListener("contentvisibilityautostatechange", onContentVisibility);
      observer?.disconnect();
      for (const item of disposables) {
        item.dispose();
      }
      if (renderer) {
        renderer.dispose();
        if (renderer.domElement.parentNode === host) {
          host.removeChild(renderer.domElement);
        }
      }
    };
  }, []);

  const currentStage = STAGES[manualStage ?? activeStage] ?? STAGES[0];

  return (
    <section
      ref={containerRef}
      aria-label="Interactive pull request check animation"
      className="rounded-[var(--radius-md)] border"
      style={{
        backgroundColor: "var(--surface-base)",
        borderColor: "var(--border-hairline)",
        contentVisibility: "auto",
        containIntrinsicSize: "auto none auto 380px",
      }}
    >
      <div
        className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3 sm:px-5"
        style={{ borderColor: "var(--border-hairline)" }}
      >
        <div className="text-sm font-medium" style={{ color: "var(--ink-primary)" }}>
          How every pull request is checked
        </div>
        <div
          className="inline-flex rounded-[var(--radius-sm)] border p-0.5"
          style={{
            backgroundColor: "var(--surface-canvas)",
            borderColor: "var(--border-hairline)",
          }}
        >
          <button
            type="button"
            onClick={() => setScenario("safe")}
            className="inline-flex min-h-[36px] items-center gap-1.5 rounded-[4px] px-3 text-xs font-medium"
            style={{
              backgroundColor: scenario === "safe" ? "var(--surface-hover)" : "transparent",
              color: scenario === "safe" ? "var(--ink-primary)" : "var(--ink-secondary)",
            }}
          >
            <CheckCircle2 className="h-3.5 w-3.5" style={{ color: "var(--status-safe)" }} />
            Safe Pull Request
          </button>
          <button
            type="button"
            onClick={() => setScenario("blocked")}
            className="inline-flex min-h-[36px] items-center gap-1.5 rounded-[4px] px-3 text-xs font-medium"
            style={{
              backgroundColor: scenario === "blocked" ? "var(--surface-hover)" : "transparent",
              color: scenario === "blocked" ? "var(--ink-primary)" : "var(--ink-secondary)",
            }}
          >
            <ShieldAlert className="h-3.5 w-3.5" style={{ color: "var(--status-block)" }} />
            Blocked Secret Leak
          </button>
        </div>
      </div>

      {webglFailed ? (
        <div className="px-6 py-14 text-center text-sm" style={{ color: "var(--ink-secondary)" }}>
          Pull requests pass through code checks and an isolated test box before returning a clear
          verdict.
        </div>
      ) : (
        <div ref={canvasHostRef} className="h-[270px] w-full sm:h-[320px]" />
      )}

      <div
        className="border-t px-4 py-3.5 sm:px-5"
        style={{ borderColor: "var(--border-hairline)" }}
      >
        <div className="flex flex-wrap items-center gap-2">
          {STAGES.map((stage) => {
            const selected = (manualStage ?? activeStage) === stage.index;
            return (
              <button
                key={stage.index}
                type="button"
                onClick={() =>
                  setManualStage((prev) => (prev === stage.index ? null : stage.index))
                }
                className="min-h-[36px] rounded-[var(--radius-sm)] border px-3 text-xs font-medium transition-colors"
                style={{
                  backgroundColor: selected ? "var(--surface-hover)" : "var(--surface-canvas)",
                  borderColor: selected ? "var(--border-strong)" : "var(--border-hairline)",
                  color: selected ? "var(--ink-primary)" : "var(--ink-secondary)",
                }}
              >
                {stage.label}
              </button>
            );
          })}
          {manualStage !== null && (
            <button
              type="button"
              onClick={() => setManualStage(null)}
              className="ml-auto text-xs underline underline-offset-4"
              style={{ color: "var(--ink-muted)" }}
            >
              Auto-play
            </button>
          )}
        </div>
        <p className="mt-2.5 text-sm" style={{ color: "var(--ink-secondary)" }}>
          {currentStage.caption}
        </p>
      </div>
    </section>
  );
}
