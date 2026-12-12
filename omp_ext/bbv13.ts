/**
 * BB V13 Android — Interactive OMP Extension.
 *
 * Loaded automatically by `bb android -omp` via `omp -e <path>/omp_ext/bbv13.ts`.
 * Lets the operator inspect live models, change per-role model assignments, edit
 * task priorities, inspect/authorize scope, and check autonomous status directly
 * inside the interactive OMP terminal without restarting or hand-editing files.
 */
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

function bbPython(): string {
  return process.env.BBV13_PYTHON || (process.platform === "win32" ? "python" : "python3");
}

function bbEntry(): string {
  return process.env.BBV13_CLI || "bb";
}

async function runV13(args: string[]): Promise<{ ok: boolean; out: string }> {
  const entry = bbEntry();
  const cmd = entry.endsWith(".py") || entry.endsWith("bb") ? bbPython() : entry;
  const argv = cmd === entry ? args : [entry, ...args];
  try {
    const { stdout, stderr } = await execFileAsync(cmd, argv, {
      cwd: process.cwd(),
      env: process.env,
      timeout: 45_000,
      maxBuffer: 2 * 1024 * 1024,
    });
    const text = (stdout || stderr || "(ok)").trim();
    return { ok: true, out: text };
  } catch (err: any) {
    const msg = String(err?.stderr || err?.stdout || err?.message || "command gagal").trim();
    return { ok: false, out: msg };
  }
}

function splitArgs(raw: string): string[] {
  const matches = raw.match(/(?:[^\s"]+|"[^"]*")+/g) || [];
  return matches.map((s) => s.replace(/^"(.*)"$/, "$1"));
}

export default async function (pi: any) {
  const register = pi?.registerCommand?.bind(pi);
  if (!register) return;

  const projectFlag = (): string[] => {
    const slug = process.env.BBV13_PROJECT || "";
    return slug ? ["--project", slug] : [];
  };

  register("bb-models", {
    description: "Lihat katalog model live OMP (opsional: filter query)",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args || "");
      const res = await runV13(["internal", "models", ...tokens]);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("bb-roles", {
    description: "Lihat/ubah model per role (orchestrator, hunter, judge, verifier, collector). Contoh: /bb-roles orchestrator=jono-gateway/deepseek-n hunter=ergo judge=mimo",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args || "");
      const res = await runV13(["internal", "roles", ...projectFlag(), ...tokens]);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("bb-pick", {
    description: "Pemilih model dinamis interaktif di dalam OMP untuk Orchestrator, Hunter, Judge, Verifier, Collector",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args || "");
      if (tokens.length > 0) {
        const res = await runV13(["internal", "roles", ...projectFlag(), ...tokens]);
        ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
        return;
      }
      const mRes = await runV13(["internal", "models", "--json"]);
      if (!mRes.ok) {
        ctx?.ui?.notify?.(mRes.out.slice(0, 3500), "error");
        return;
      }
      let models: Array<{ selector: string; contextWindow?: number }> = [];
      try {
        models = JSON.parse(mRes.out);
      } catch {
        ctx?.ui?.notify?.("Gagal memparse katalog model OMP.", "error");
        return;
      }
      const selectFn = ctx?.ui?.select?.bind(ctx.ui);
      if (!selectFn) {
        const cur = await runV13(["internal", "roles", ...projectFlag()]);
        const listPreview = models.slice(0, 25).map((m, i) => `  [${i + 1}] ${m.selector}`).join("\n");
        ctx?.ui?.notify?.(
          `${cur.out}\n\nGunakan /bb-roles <role>=<model_query> untuk mengganti:\n${listPreview}`.slice(0, 3500),
          "info",
        );
        return;
      }
      const roleChoice = await selectFn("Pilih role BB V13 yang ingin diubah modelnya:", [
        "orchestrator",
        "hunter (analyst/explore)",
        "verifier",
        "judge (skeptic)",
        "collector",
        "all (semua role)",
      ]);
      if (!roleChoice) return;
      const roleKey = String(roleChoice).split(" ")[0];
      const modelLabels = models.map((m) => {
        const ctxK = m.contextWindow ? `${Math.round(m.contextWindow / 1000)}K` : "?";
        return `${m.selector} [${ctxK}]`;
      });
      const picked = await selectFn(`Pilih model OMP untuk role '${roleKey}':`, modelLabels);
      if (!picked) return;
      const selector = String(picked).split(" ")[0];
      const upd = await runV13(["internal", "roles", ...projectFlag(), `${roleKey}=${selector}`]);
      ctx?.ui?.notify?.(upd.out.slice(0, 3500), upd.ok ? "info" : "error");
    },
  });

  register("bb-assign", {
    description: "Lihat/ubah pembagian tugas, track prioritas, atau max worker. Contoh: /bb-assign workers=4 atau /bb-assign tracks=backend_auth_trust,cross_tenant_api",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args || "");
      const res = await runV13(["internal", "assign", ...projectFlag(), ...tokens]);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("bb-scope", {
    description: "Lihat scope proyek & kebijakan pihak ketiga, atau tambah origin in-scope secara eksplisit",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args || "");
      const res = await runV13(["internal", "scope", ...projectFlag(), ...tokens]);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("bb-status", {
    description: "Tampilkan progres checkpoint, antrean hipotesis, verdict, dan laporan proyek aktif",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args || "");
      const res = await runV13(["internal", "status", ...projectFlag(), ...tokens]);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("bb-doctor", {
    description: "Cek kesiapan tooling Android, emulator/device, proxy, dan katalog OMP",
    async handler(_args: string, ctx: any) {
      const res = await runV13(["doctor"]);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("bb-chains", {
    description: "Ekstrak rantai source-to-sink Android (DeepLink -> WebView/API, Intent Redirection, Client Trust) tanpa perlu Auth A/B",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args || "");
      const res = await runV13(["internal", "chains", ...projectFlag(), ...tokens]);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("bb-explore", {
    description: "Jalankan Fase-1 Reactive Explore (kreatif & anti-low-CVSS) untuk menemukan PoC sebelum Prove",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args || "");
      const res = await runV13(["internal", "explore", ...projectFlag(), ...tokens]);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("bb-run", {
    description: "Jalankan loop otonom verifier/orchestrator untuk proyek aktif. Contoh: /bb-run --max-steps 10 --resume",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args || "");
      const res = await runV13(["internal", "orchestrate", ...projectFlag(), ...tokens]);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("bb-pause", {
    description: "Simpan checkpoint PAUSED secara atomik agar sesi aman dilanjutkan lewat --resume",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args || "");
      const noteFlag = tokens.length ? ["--note", tokens.join(" ")] : [];
      const res = await runV13(["internal", "pause", ...projectFlag(), ...noteFlag]);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("bb-probe", {
    description: "Uji koneksi & kuota live model OMP yang sedang dipakai role aktif (opsional: sebutkan selector)",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args || "");
      const res = await runV13(["internal", "probe-models", ...tokens]);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("bb-preflight", {
    description: "Cek 10 detik keterjangkauan origin in-scope (deteksi Akamai/Cloudflare geo-block) & status ENV akun uji",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args || "");
      const res = await runV13(["internal", "preflight", ...projectFlag(), ...tokens]);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("bb-contracts", {
    description: "Bangun contracts.json (header, JSON schema, & urutan flow kronologis) dari file .har. Contoh: /bb-contracts --har ./capture.har",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args || "");
      const res = await runV13(["internal", "contracts", ...projectFlag(), ...tokens]);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });

  register("bb-skeptic", {
    description: "Jalankan audit independen @skeptic (menegakkan skeptic != verifier). Contoh: /bb-skeptic --hypothesis H-001 --live",
    async handler(args: string, ctx: any) {
      const tokens = splitArgs(args || "");
      const res = await runV13(["internal", "skeptic", ...projectFlag(), ...tokens]);
      ctx?.ui?.notify?.(res.out.slice(0, 3500), res.ok ? "info" : "error");
    },
  });
}
