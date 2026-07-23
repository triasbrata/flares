/**
 * Line coverage for the e2e suite.
 *
 * workerd exposes no V8 coverage hook, so the sources are instrumented with
 * istanbul, served by a dedicated `wrangler dev` on its own port and D1 state,
 * driven by the untouched e2e suite, and the counters are drained over HTTP.
 *
 * Usage: pnpm test:coverage        (COVERAGE_PORT overrides the port)
 */
import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";

import libCoverage from "istanbul-lib-coverage";
import { createContext } from "istanbul-lib-report";
import reports from "istanbul-reports";

import {
  BASE_URL,
  BUILD_DIR,
  CONFIG_PATH,
  DEV_LOG,
  PORT,
  REPORT_DIR,
  ROOT,
  STATE_DIR,
} from "./config.mjs";
import { instrument } from "./instrument.mjs";

/** Strips JSONC comments without touching the `//` inside string literals. */
function stripJsonComments(input) {
  let out = "";
  let inString = false;
  let inLine = false;
  let inBlock = false;
  for (let i = 0; i < input.length; i++) {
    const c = input[i];
    const next = input[i + 1];
    if (inLine) {
      if (c === "\n") { inLine = false; out += c; }
      continue;
    }
    if (inBlock) {
      if (c === "*" && next === "/") { inBlock = false; i++; }
      continue;
    }
    if (inString) {
      out += c;
      if (c === "\\") { out += input[++i] ?? ""; continue; }
      if (c === '"') inString = false;
      continue;
    }
    if (c === '"') { inString = true; out += c; continue; }
    if (c === "/" && next === "/") { inLine = true; i++; continue; }
    if (c === "/" && next === "*") { inBlock = true; i++; continue; }
    out += c;
  }
  // Trailing commas are legal in JSONC but not in JSON.
  return out.replace(/,(\s*[}\]])/g, "$1");
}

async function writeCoverageConfig() {
  const base = JSON.parse(stripJsonComments(await fs.readFile(path.join(ROOT, "wrangler.jsonc"), "utf8")));
  const config = {
    ...base,
    main: ".cov-build/cov-entry.js",
    vars: { ...base.vars, GOTRUE_URL: BASE_URL },
  };
  delete config.$schema;
  delete config.observability;
  await fs.writeFile(CONFIG_PATH, `${JSON.stringify(config, null, 2)}\n`);
}

function run(command, args, opts = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd: ROOT, stdio: "inherit", ...opts });
    child.on("error", reject);
    child.on("exit", (code) => resolve(code ?? 1));
  });
}

async function waitForServer(timeoutMs = 90_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${BASE_URL}/health`);
      if (res.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`instrumented worker never came up on ${BASE_URL}`);
}

let devServer;
async function shutdown() {
  devServer?.kill("SIGTERM");
  await fs.rm(CONFIG_PATH, { force: true });
}

const count = await instrument();
console.log(`instrumented ${count} source files`);

await writeCoverageConfig();
await fs.rm(STATE_DIR, { recursive: true, force: true });

const migrated = await run("npx", [
  "wrangler", "d1", "migrations", "apply", "flares-auth",
  "--local", "-c", CONFIG_PATH, "--persist-to", STATE_DIR,
]);
if (migrated !== 0) {
  await shutdown();
  process.exit(migrated);
}

devServer = spawn(
  "npx",
  ["wrangler", "dev", "-c", CONFIG_PATH, "--port", String(PORT), "--persist-to", STATE_DIR],
  { cwd: ROOT, stdio: "ignore" },
);
process.on("exit", () => devServer?.kill("SIGTERM"));
process.on("SIGINT", () => { shutdown().then(() => process.exit(130)); });

try {
  await waitForServer();

  // The suite reads emailed and texted codes out of a log file. The worker
  // buffers its own console output, so mirroring that buffer to disk gives the
  // suite the file it expects.
  await fs.writeFile(DEV_LOG, "");
  const mirror = setInterval(async () => {
    try {
      await fs.writeFile(DEV_LOG, await (await fetch(`${BASE_URL}/__logs__`)).text());
    } catch {}
  }, 150);

  // node expands the globs itself — no shell involved in this spawn. The
  // rest suite provisions its fixture tables via `wrangler d1 execute`, so it
  // gets the coverage server's config + state dir through the env.
  const e2eExit = await run(
    "node",
    ["--test", "--test-concurrency=1", "test/e2e/auth/*.test.ts", "test/e2e/rest/*.test.ts"],
    {
      env: {
        ...process.env,
        FLARES_URL: BASE_URL,
        FLARES_LOG: DEV_LOG,
        FLARES_WRANGLER_CONFIG: CONFIG_PATH,
        FLARES_D1_PERSIST: STATE_DIR,
      },
    },
  );
  clearInterval(mirror);

  const raw = await (await fetch(`${BASE_URL}/__coverage__`)).json();
  if (!Object.keys(raw).length) throw new Error("worker reported no coverage data");

  await fs.rm(REPORT_DIR, { recursive: true, force: true });
  await fs.mkdir(REPORT_DIR, { recursive: true });
  await fs.writeFile(path.join(REPORT_DIR, "coverage-final.json"), JSON.stringify(raw));

  const coverageMap = libCoverage.createCoverageMap(raw);
  const context = createContext({ dir: REPORT_DIR, coverageMap, defaultSummarizer: "nested" });
  reports.create("text", { maxCols: 120 }).execute(context);
  reports.create("html").execute(context);
  console.log(`\nHTML report: ${path.join(REPORT_DIR, "index.html")}`);

  await shutdown();
  process.exit(e2eExit);
} catch (err) {
  await shutdown();
  console.error(err.message ?? err);
  process.exit(1);
}
