// Builds the command when npm installs this repository, also for `npm install -g` from GitHub. For that
// one, npm clones the repository and installs the clone, and passes its own `-g` on to that inner
// install. This goes wrong in two ways, which are put right here.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const run = (script, ...args) => {
  const { status } = spawnSync(process.execPath, [script, ...args], { stdio: "inherit" });
  if (status !== 0) process.exit(status ?? 1);
};

process.chdir(fileURLToPath(new URL("..", import.meta.url)));
const compiler = "node_modules/typescript/bin/tsc";
// The development packages are missing, so they are fetched in the versions of package-lock.json.
if (!fs.existsSync(compiler) || !fs.existsSync("node_modules/@types/node")) {
  run(process.env.npm_execpath, "ci", "--global=false", "--include=dev", "--ignore-scripts", "--no-audit", "--no-fund");
}
run(compiler, "-p", "tsconfig.json");

// In the global folder there is now a link to the clone, which npm deletes in the end. With a folder
// in its place, npm puts the finished package there. A link to a working copy is left alone.
const { npm_config_global, npm_config_global_prefix, npm_config_cache, npm_package_name } = process.env;
if (npm_config_global === "true" && npm_config_global_prefix && npm_config_cache && npm_package_name) {
  const here = fs.realpathSync(".");
  const folders = process.platform === "win32" ? ["node_modules"] : ["lib", "node_modules"];
  const installed = path.join(npm_config_global_prefix, ...folders, npm_package_name);
  const isLink = fs.lstatSync(installed, { throwIfNoEntry: false })?.isSymbolicLink();
  if (isLink && here.startsWith(fs.realpathSync(npm_config_cache) + path.sep) && fs.realpathSync(installed) === here) {
    fs.unlinkSync(installed);
    fs.mkdirSync(installed);
  }
}
