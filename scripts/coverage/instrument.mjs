/**
 * Rewrites every source file under src/ into .cov-build/ with istanbul probes.
 *
 * Babel parses the TypeScript directly, so the recorded line numbers point at
 * the original .ts sources rather than at transpiled output.
 */
import { transformAsync } from "@babel/core";
import fs from "node:fs/promises";
import path from "node:path";

import { BUILD_DIR, ROOT, SRC_DIR } from "./config.mjs";

async function walk(dir) {
  const out = [];
  for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
    const p = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...(await walk(p)));
    else if (entry.name.endsWith(".ts")) out.push(p);
  }
  return out;
}

const ENTRY = `import app from "./index.js";

/**
 * The console mailer and SMS backends only emit to the dev server's stdout,
 * which the coverage runner cannot read reliably. Buffering the lines in the
 * isolate and serving them back gives the e2e suite the same codes a real
 * inbox would deliver.
 */
const buffer = [];
const realLog = console.log.bind(console);
console.log = (...args) => {
  buffer.push(args.map((a) => (typeof a === "string" ? a : JSON.stringify(a))).join(" "));
  if (buffer.length > 2000) buffer.shift();
  realLog(...args);
};

app.get("/__logs__", (c) => c.text(buffer.join("\\n")));
app.get("/__coverage__", (c) => c.json(globalThis.__coverage__ ?? {}));

export default app;
`;

export async function instrument() {
  await fs.rm(BUILD_DIR, { recursive: true, force: true });
  const files = await walk(SRC_DIR);

  for (const file of files) {
    const rel = path.relative(SRC_DIR, file);
    const dest = path.join(BUILD_DIR, rel.replace(/\.d\.ts$/, ".ts").replace(/\.ts$/, ".js"));
    await fs.mkdir(path.dirname(dest), { recursive: true });

    // Declaration files carry no runtime code; an empty module keeps imports
    // of them resolvable.
    if (rel.endsWith(".d.ts")) {
      await fs.writeFile(dest, "export {};\n");
      continue;
    }

    const result = await transformAsync(await fs.readFile(file, "utf8"), {
      filename: file,
      babelrc: false,
      configFile: false,
      sourceType: "module",
      presets: ["@babel/preset-typescript"],
      plugins: [
        [
          "babel-plugin-istanbul",
          {
            // workerd forbids eval and new Function, so istanbul cannot use its
            // default probe for locating the global scope.
            coverageGlobalScope: "globalThis",
            coverageGlobalScopeFunc: false,
            cwd: ROOT,
          },
        ],
      ],
    });
    await fs.writeFile(dest, result.code);
  }

  await fs.writeFile(path.join(BUILD_DIR, "cov-entry.js"), ENTRY);
  return files.length;
}
