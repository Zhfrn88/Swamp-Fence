/**
 * Swamp Fence — Interactive OMP Cockpit Extension.
 *
 * Loaded automatically by `python -m sf.cli omp` via `omp --extension <path>/omp_ext/swamp_fence.ts`.
 * Gives the Human Pilot minimal-touchpoint control over WordPress.org target intake,
 * Wordfence duplicate checks, per-role model selection, autonomous AST+Oracle hunting,
 * and live token/finding status without leaving OMP.
 */
import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

function sfPython(): string {
  return process.env.SF_PYTHON || (process.platform === "win32" ? "python" : "python3");
}

function sfRoot(): string {
  return process.env.SF_ROOT || process.cwd();
}

async function runSF(
  args: string[],
  timeoutMs = 60_000,
): Promise<{ ok: boolean; out: string }> {
  const cmd = sfPython();
  const argv = ["-m", "sf.cli", ...args];
  try {
    const { stdout, stderr } = await execFileAsync(cmd, argv, {
      cwd: sfRoot(),
      env: process.env,
      timeout: timeoutMs,
      maxBuffer: 8 * 1024 * 1024,
    });
    const text = (stdout || stderr || "(ok)").trim();
    return { ok: true, out: text };
  } catch (err: any) {
    const msg = String(err?.stderr || err?.stdout || err?.message || "sf command failed").trim();
    return { ok: false, out: msg };
  }
}

async function runSFStream(
  args: string[],
  ctx: any,
  timeoutMs = 3 * 60 * 60_000,
): Promise<{ ok: boolean; out: string }> {
  const cmd = sfPython();
  const argv = ["-m", "sf.cli", ...args];
  return new Promise((resolve) => {
    const child = spawn(cmd, argv, {
      cwd: sfRoot(),
      env: process.env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderrBuf = "";
    let lastStatusPush = 0;

    const timer = setTimeout(() => {
      try {
        child.kill();
      } catch {}
    }, timeoutMs);

    child.stdout?.on("data", (chunk: Buffer | string) => {
      stdout += String(chunk);
    });
    child.stderr?.on("data", (chunk: Buffer | string) => {
      const txt = String(chunk);
      stderrBuf += txt;
      const lines = txt.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      const lastLine = lines[lines.length - 1];
      if (lastLine) {
        const now = Date.now();
        ctx?.ui?.setStatus?.("swamp-fence", lastLine.slice(0, 140));
        if (now - lastStatusPush >= 20_000 || lastLine.includes("[CONFIRMED FINDING]") || lastLine.includes("[ROUND ")) {
          lastStatusPush = now;
          ctx?.ui?.notify?.(lines.slice(-4).join("\n").slice(0, 1200), "info");
        }
      }
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      resolve({ ok: false, out: String(err?.message || err) });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      ctx?.ui?.setStatus?.("swamp-fence", "");
      const out = (stdout || stderrBuf || "(done)").trim();
      resolve({ ok: code === 0, out });
    });
  });
}

function splitArgs(raw: string): string[] {
  const matches = (raw || "").match(/(?:[^\s"]+|"[^"]*")+/g) || [];
  return matches.map((s) => s.replace(/^"(.*)"$/, "$1"));
}

function syncProjectFromJson(rawOut: string): void {
  try {
    const parsed = JSON.parse(rawOut);
    const proj = String(parsed?.active_project || parsed?.project_slug || "").trim();
    if (proj) {
      process.env.SF_PROJECT = proj;
    }
  } catch {
    // Non-JSON or multiline output; keep existing env
  }
}

export default async function (pi: any) {
  const register = pi?.registerCommand?.bind(pi);
  if (!register) return;

  register("sf-up", {
    description: "Auto-run-all 1 perintah: nyalakan Docker, lab WP, sync Wordfence, bootstrap role OMP hingga doctor 100% siap",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args);
      ctx?.ui?.notify?.("Swamp Fence memulai auto-up (Docker + Lab + Wordfence Sync + OMP Roles)...", "info");
      const res = await runSF(["up", ...tokens], 10 * 60_000);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("sf-doctor", {
    description: "Periksa kesiapan Docker WP Lab, indeks Wordfence SQLite, dan role model OMP",
    async handler(_args: string, ctx: any) {
      const res = await runSF(["doctor"]);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("sf-models", {
    description: "Lihat katalog model live OMP (opsional: filter query, mis. /sf-models claude)",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args);
      const res = await runSF(["models", ...tokens]);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("sf-roles", {
    description: "Lihat/ubah model per role (orchestrator, analyst, skeptic, verifier, collector)",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args);
      const res = await runSF(["roles", ...tokens]);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("sf-pick", {
    description: "Pemilih model interaktif untuk Orchestrator, Analyst, Independent Skeptic, Verifier, Collector",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args);
      if (tokens.length > 0) {
        const res = await runSF(["roles", ...tokens]);
        ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
        return;
      }

      const mRes = await runSF(["models", "--json"]);
      if (!mRes.ok) {
        ctx?.ui?.notify?.(mRes.out.slice(0, 3500), "error");
        return;
      }

      let models: Array<{ selector: string; contextWindow?: number }> = [];
      try {
        const parsed = JSON.parse(mRes.out);
        models = Array.isArray(parsed) ? parsed : parsed.models || [];
      } catch {
        ctx?.ui?.notify?.("Gagal mem-parse JSON katalog model OMP.", "error");
        return;
      }

      const selectFn = ctx?.ui?.select?.bind(ctx.ui);
      if (!selectFn) {
        const cur = await runSF(["roles"]);
        ctx?.ui?.notify?.(cur.out.slice(0, 3500), "info");
        return;
      }

      const roleChoice = await selectFn("Pilih role Swamp Fence yang ingin diubah modelnya:", [
        "orchestrator",
        "analyst (hunter)",
        "skeptic (independent judge)",
        "verifier",
        "collector",
        "all (semua role + auto-independent skeptic)",
      ]);
      if (!roleChoice) return;
      const roleKey = String(roleChoice).split(" ")[0];

      const labels = models.map((m) => {
        const ctxK = m.contextWindow ? `${Math.round(m.contextWindow / 1000)}K` : "?";
        return `${m.selector} [${ctxK}]`;
      });
      const picked = await selectFn(`Pilih model OMP untuk '${roleKey}':`, labels);
      if (!picked) return;
      const selector = String(picked).split(" ")[0];

      const applyRes = await runSF(["roles", `${roleKey}=${selector}`]);
      ctx?.ui?.notify?.(applyRes.out.slice(0, 3500), applyRes.ok ? "info" : "error");
    },
  });

  register("sf-intake", {
    description: "Cari kandidat plugin WordPress.org sesuai scope aktif (Holiday Slow-Down: >=1,000 installs, sweet spot 2,000–45,000)",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args);
      const res = await runSF(["intake", "search", ...tokens], 45_000);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("sf-target", {
    description: "Pilih target plugin WordPress.org slug atau path zip/folder lokal (/sf-target <slug_or_path>)",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args);
      if (tokens.length === 0) {
        const res = await runSF(["target"]);
        ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
        return;
      }
      const res = await runSF(["target", ...tokens], 45_000);
      if (res.ok) syncProjectFromJson(res.out);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("sf-stage", {
    description: "Stage source plugin, install unmodified ke WP Docker lab, & buat blind attack_surface_atlas.json (/sf-stage <slug_or_zip>)",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args);
      ctx?.ui?.notify?.("Swamp Fence men-stage plugin & menginstal ke Docker WP lab...", "info");
      const res = await runSF(["stage", ...tokens], 180_000);
      if (res.ok) syncProjectFromJson(res.out);
      ctx?.ui?.notify?.(res.out.slice(-3500), res.ok ? "info" : "error");
    },
  });

  register("sf-run", {
    description: "Jalankan pipeline pada 1 target aktif (`deep` multi-turn default, atau tambah `--depth quick`)",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args);
      ctx?.ui?.notify?.("Swamp Fence memulai investigasi target dengan streaming progres...", "info");
      const res = await runSFStream(["run", ...tokens], ctx, 3 * 60 * 60_000);
      ctx?.ui?.notify?.(res.out.slice(-3500), res.ok ? "info" : "error");
    },
  });

  register("sf-deep", {
    description: "Deep Zero-Day Research interaktif (`--2h` untuk audit minimal 2 jam penuh dengan tool read/grep/glob + Docker feedback)",
    async handler(args: string, ctx: any) {
      let tokens = splitArgs(args);
      if (tokens.length === 0) {
        const selectFn = ctx?.ui?.select?.bind(ctx.ui);
        if (selectFn) {
          const picked = await selectFn("Pilih mode Deep Zero-Day Research pada target aktif:", [
            "1. Deep Marathon (>= 2 Jam / full 7 tracks + variant edge probing)",
            "2. Deep Standard (multi-turn tool audit penuh sampai 7 tracks tuntas)",
          ]);
          if (!picked) return;
          tokens = String(picked).startsWith("1.") ? ["--2h", "--auto-up"] : ["--auto-up"];
        }
      }
      ctx?.ui?.notify?.(`Memulai Swamp Fence Deep Zero-Day Research (${tokens.join(" ") || "deep"})...`, "info");
      void runSFStream(["deep", ...tokens], ctx, 4 * 60 * 60_000).then((res) => {
        ctx?.ui?.notify?.(res.out.slice(-3500), res.ok ? "info" : "error");
      });
      ctx?.ui?.notify?.("Deep audit berjalan di background. Gunakan /sf-status, /sf-pause, /sf-steer, atau /sf-stop tanpa memutuskan audit.", "info");
    },
  });

  register("sf-hunt", {
    description: "Menu Auto-Hunt Wordfence Bug Bounty (Deep Multi-Turn / 2-Hour Marathon / Quick)",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args);
      if (tokens.length > 0) {
        ctx?.ui?.notify?.(`Swamp Fence menjalankan Wordfence Auto-Hunt (${tokens.join(" ")})...`, "info");
        void runSFStream(["hunt", ...tokens], ctx, 4 * 60 * 60_000).then((res) => {
          ctx?.ui?.notify?.(res.out.slice(-3500), res.ok ? "info" : "error");
        });
        ctx?.ui?.notify?.("Hunt berjalan di background. Gunakan /sf-status, /sf-pause, /sf-steer, atau /sf-stop.", "info");
        return;
      }

      const selectFn = ctx?.ui?.select?.bind(ctx.ui);
      let huntArgs = [
        "hunt",
        "--targets-file",
        "targets_holiday_queue.txt",
        "--continue-after-hit",
        "--depth",
        "deep",
        "--auto-up",
      ];
      if (selectFn) {
        const tier = await selectFn("Pilih Mode Autonomous Wordfence Bug Bounty Hunting:", [
          "1. Deep Holiday Queue (>=1,000–30,000 installs, targets_holiday_queue.txt, lanjut semua)",
          "2. Deep Marathon 2 Jam x Holiday Queue (targets_holiday_queue.txt, >=120 menit/plugin)",
          "3. Deep Auto-Search WP.org Sweet-Spot 2,000–45,000 Installs (Top 10, berhenti di hit pertama)",
          "4. Deep Hunt 10 Target >=50K (targets_50k_paid.txt, standard tier)",
          "5. Deep Hunt Target Aktif Saat Ini (/sf-target)",
        ]);
        if (!tier) return;
        const choice = String(tier);
        if (choice.startsWith("2.")) {
          huntArgs = ["hunt", "--targets-file", "targets_holiday_queue.txt", "--continue-after-hit", "--2h", "--auto-up"];
        } else if (choice.startsWith("3.")) {
          huntArgs = ["hunt", "--min-installs", "2000", "--max-installs", "45000", "--max-plugins", "10", "--depth", "deep", "--auto-up"];
        } else if (choice.startsWith("4.")) {
          huntArgs = ["hunt", "--targets-file", "targets_50k_paid.txt", "--continue-after-hit", "--depth", "deep", "--auto-up"];
        } else if (choice.startsWith("5.")) {
          huntArgs = ["hunt", "--active", "--depth", "deep", "--auto-up"];
        }
      }

      ctx?.ui?.notify?.(
        "Swamp Fence memulai Deep Wordfence Bug Hunting (live streaming di status & journal)...",
        "info",
      );
      void runSFStream(huntArgs, ctx, 4 * 60 * 60_000).then((res) => {
        ctx?.ui?.notify?.(res.out.slice(-3500), res.ok ? "info" : "error");
      });
      ctx?.ui?.notify?.("Hunt berjalan di background. Gunakan /sf-status, /sf-pause, /sf-steer, atau /sf-stop.", "info");
    },
  });

  register("sf-explain", {
    description: "Lihat reasoning model, <think>, tool calls, dan alasan dismissed/hypothesis (`/sf-explain [filter]`)",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args);
      const cliArgs = ["explain"];
      if (tokens.length > 0 && tokens[0].startsWith("-")) {
        cliArgs.push(...tokens);
      } else if (tokens.length > 0) {
        const proj = process.env.SF_PROJECT || "";
        if (proj) {
          cliArgs.push(proj, ...tokens);
        } else {
          cliArgs.push(...tokens);
        }
      }
      const res = await runSF(cliArgs, 30_000);
      ctx?.ui?.notify?.(res.out.slice(-3500), res.ok ? "info" : "error");
    },
  });

  register("sf-chat-info", {
    description: "Tampilkan perintah resume sesi OMP interaktif untuk tanya-jawab langsung dengan sesi investigator",
    async handler(_args: string, ctx: any) {
      const proj = process.env.SF_PROJECT || "<project_slug>";
      ctx?.ui?.notify?.(
        `Untuk membuka sesi tanya-jawab interaktif yang tersambung ke memori investigasi + kode plugin + Docker lab:\npython -m sf.cli chat ${proj}`,
        "info",
      );
    },
  });

  register("sf-status", {
    description: "Lihat status engagement aktif, penghematan token slicer, dan jumlah CONFIRMED_FINDING",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args);
      const res = await runSF(["status", ...tokens]);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("sf-pause", {
    description: "Pause autonomous audit pada checkpoint aman",
    async handler(_args: string, ctx: any) {
      const res = await runSF(["supervisor", "pause"]);
      ctx?.ui?.notify?.(res.out.slice(0, 2000), res.ok ? "info" : "error");
    },
  });

  register("sf-resume", {
    description: "Resume autonomous audit setelah researcher memberi arahan",
    async handler(_args: string, ctx: any) {
      const res = await runSF(["supervisor", "resume"]);
      ctx?.ui?.notify?.(res.out.slice(0, 2000), res.ok ? "info" : "error");
    },
  });

  register("sf-stop", {
    description: "Stop autonomous audit dengan status yang tercatat",
    async handler(_args: string, ctx: any) {
      const res = await runSF(["supervisor", "stop"]);
      ctx?.ui?.notify?.(res.out.slice(0, 2000), res.ok ? "info" : "error");
    },
  });

  register("sf-steer", {
    description: "Kirim pendapat researcher ke ronde investigasi berikutnya",
    async handler(args: string, ctx: any) {
      const note = (args || "").trim();
      if (!note) {
        ctx?.ui?.notify?.("Gunakan /sf-steer <arahan atau hipotesis yang ingin diperiksa>", "error");
        return;
      }
      const res = await runSF(["supervisor", "steer", "--message", note]);
      ctx?.ui?.notify?.(res.out.slice(0, 2000), res.ok ? "info" : "error");
    },
  });

  register("sf-report", {
    description: "Generate atau tampilkan Wordfence Triage Dossier (strict: 0 temuan = tidak memaksakan report)",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args);
      const subArgs = tokens.length > 0 ? ["report", "show", ...tokens] : ["report", "generate"];
      const res = await runSF(subArgs);
      if (res.ok && tokens.length === 0) {
        try {
          const parsed = JSON.parse(res.out);
          if (Number(parsed?.count || 0) === 0) {
            ctx?.ui?.notify?.(
              `Project '${parsed?.project || "?"}': 0 temuan yang lolos WordfenceEligibilityGate — tidak ada dossier yang dipaksakan.`,
              "info",
            );
            return;
          }
        } catch {
          // Fall through to raw output
        }
      }
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });
}
