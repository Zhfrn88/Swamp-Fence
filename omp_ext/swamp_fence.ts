/**
 * Swamp Fence — Interactive OMP Cockpit Extension.
 *
 * Loaded automatically by `python -m sf.cli omp` via `omp --extension <path>/omp_ext/swamp_fence.ts`.
 * Gives the Human Pilot minimal-touchpoint control over WordPress.org target intake,
 * Wordfence duplicate checks, per-role model selection, autonomous AST+Oracle hunting,
 * and live token/finding status without leaving OMP.
 */
import { execFile } from "node:child_process";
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
      maxBuffer: 32 * 1024 * 1024,
    });
    const text = (stdout || stderr || "(ok)").trim();
    return { ok: true, out: text };
  } catch (err: any) {
    const msg = String(err?.stderr || err?.stdout || err?.message || "sf command failed").trim();
    return { ok: false, out: msg };
  }
}

function splitArgs(raw: string): string[] {
  const matches = (raw || "").match(/(?:[^\s"]+|"[^"]*")+/g) || [];
  return matches.map((s) => s.replace(/^"(.*)"$/, "$1"));
}

export default async function (pi: any) {
  const register = pi?.registerCommand?.bind(pi);
  if (!register) return;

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
    description: "Cari kandidat plugin WordPress.org bernilai bounty (mis. /sf-intake --min-installs 10000 --limit 15)",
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
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("sf-run", {
    description: "Jalankan pipeline otonom pada 1 target aktif (Intake -> PKG/AST Slicer -> @analyst -> @skeptic -> Docker Oracle)",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args);
      ctx?.ui?.notify?.("Swamp Fence memulai eksekusi pipeline otonom...", "info");
      const res = await runSF(["run", ...tokens], 60 * 60_000);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("sf-auto", {
    description: "Fully automated Wordfence Hunt dari OMP (auto-init lab, auto-sync Wordfence, auto-pick model, hunt -> dossier)",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args);
      const baseArgs = ["hunt", "--min-installs", "1000", "--max-installs", "50000", "--max-plugins", "5"];
      const huntArgs = tokens.length > 0 ? [...baseArgs, ...tokens] : baseArgs;
      ctx?.ui?.notify?.("Swamp Fence Auto-Hunt berjalan penuh (preflight lab + Wordfence + roles + hunt + oracle)...", "info");
      const res = await runSF(huntArgs, 6 * 60 * 60_000);
      ctx?.ui?.notify?.(res.out.slice(0, 6000), res.ok ? "info" : "error");
    },
  });

  register("sf-hunt", {
    description: "Menu Auto-Hunt Wordfence Bug Bounty (Step 1 WP.org Search -> Blind PKG/AST -> Skeptic -> Unmodified Docker Proof)",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args);
      if (tokens.length > 0) {
        ctx?.ui?.notify?.(`Swamp Fence menjalankan Wordfence Auto-Hunt (${tokens.join(" ")})...`, "info");
        const res = await runSF(["hunt", ...tokens], 6 * 60 * 60_000);
        ctx?.ui?.notify?.(res.out.slice(0, 6000), res.ok ? "info" : "error");
        return;
      }

      const selectFn = ctx?.ui?.select?.bind(ctx.ui);
      let huntArgs = ["hunt", "--min-installs", "1000", "--max-installs", "50000", "--max-plugins", "5"];
      if (selectFn) {
        const tier = await selectFn("Pilih Mode Autonomous Wordfence Bug Bounty Hunting:", [
          "1. Wordfence Sweet-Spot (1,000 - 50,000 active installs, berhenti di bug novel pertama)",
          "2. High-Install Bounty Tier (10,000+ active installs, berhenti di bug novel pertama)",
          "3. Popular Tier (50,000+ active installs, berhenti di bug novel pertama)",
          "4. Hunt Target Aktif Saat Ini (/sf-target)",
        ]);
        if (!tier) return;
        const choice = String(tier);
        if (choice.startsWith("2.")) {
          huntArgs = ["hunt", "--min-installs", "10000", "--max-installs", "0", "--max-plugins", "5"];
        } else if (choice.startsWith("3.")) {
          huntArgs = ["hunt", "--browse", "popular", "--min-installs", "50000", "--max-installs", "0", "--max-plugins", "5"];
        } else if (choice.startsWith("4.")) {
          huntArgs = ["hunt", "--active"];
        }
      }

      ctx?.ui?.notify?.(
        "Swamp Fence memulai Autonomous Wordfence Bug Hunting (Step 1 s/d terbukti di Docker tanpa ubah kode asli plugin)...",
        "info",
      );
      const res = await runSF(huntArgs, 6 * 60 * 60_000);
      ctx?.ui?.notify?.(res.out.slice(0, 6000), res.ok ? "info" : "error");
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

  register("sf-report", {
    description: "Generate atau tampilkan Wordfence Triage Dossier (CVSS v3.1 + bukti lab) untuk temuan terkonfirmasi",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args);
      const subArgs = tokens.length > 0 ? ["report", "show", ...tokens] : ["report", "generate"];
      const res = await runSF(subArgs);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });
}
