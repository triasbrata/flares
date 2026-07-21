import path from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = path.resolve(fileURLToPath(new URL("../..", import.meta.url)));
export const SRC_DIR = path.join(ROOT, "src");
export const BUILD_DIR = path.join(ROOT, ".cov-build");
export const REPORT_DIR = path.join(ROOT, "coverage");
export const CONFIG_PATH = path.join(ROOT, "wrangler.cov.jsonc");
export const STATE_DIR = path.join(ROOT, ".wrangler", "cov-state");
export const DEV_LOG = path.join(BUILD_DIR, "dev.log");
export const PORT = Number(process.env.COVERAGE_PORT ?? 8901);
export const BASE_URL = `http://localhost:${PORT}`;
