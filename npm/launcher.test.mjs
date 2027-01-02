// Runs the launcher with a fake platform package. Needs macOS or Linux.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { constants, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

const source = join(dirname(fileURLToPath(import.meta.url)), "wrapper");
const scratch = mkdtempSync(join(tmpdir(), "kai-launcher-"));
after(() => rmSync(scratch, { recursive: true, force: true }));

let count = 0;
// Installs the wrapper and, unless script is undefined, a platform package whose executable is script.
function install(script, platform = `${process.platform}-${process.arch}`, mode = 0o755) {
  const scope = join(scratch, `${++count}`, "node_modules", "@kaizen-ai-systems");
  mkdirSync(scope, { recursive: true });
  cpSync(source, join(scope, "kai"), { recursive: true });
  const root = dirname(dirname(scope));
  const binary = join(scope, `kai-${platform}`, "bin", platform.startsWith("win32-") ? "kai.exe" : "kai");
  if (script !== undefined) {
    mkdirSync(dirname(binary), { recursive: true });
    writeFileSync(join(scope, `kai-${platform}`, "package.json"), "{}");
    writeFileSync(binary, `#!/bin/sh\n${script}\n`);
    chmodSync(binary, mode);
  }
  return { root, binary, launcher: join(scope, "kai", "bin", "kai.js") };
}

const run = (launcher, args = [], node = []) => spawnSync(process.execPath, [...node, launcher, ...args], { encoding: "utf8" });

// Makes Node report another system before the launcher starts.
// The source of a preload is constant. It reads its values from a JSON file beside it.
function pretend(platform, arch) {
  const path = join(scratch, `pretend-${platform}-${arch}.cjs`);
  writeFileSync(`${path}.json`, JSON.stringify({ platform, arch }));
  writeFileSync(path, 'for (const [key, value] of Object.entries(require(__filename + ".json"))) Object.defineProperty(process, key, { value });\n');
  return ["--require", path];
}

test("each platform runs its own package", () => {
  for (const platform of ["darwin-arm64", "darwin-x64", "linux-arm64", "linux-x64", "win32-arm64", "win32-x64"]) {
    const { launcher } = install(`echo "ran ${platform}"`, platform);
    const result = run(launcher, [], pretend(...platform.split("-")));
    assert.deepEqual([result.status, result.stdout, result.stderr], [0, `ran ${platform}\n`, ""]);
  }
});

test("a missing platform package", () => {
  const result = run(install(undefined).launcher);
  assert.equal(result.status, 1);
  assert.equal(
    result.stderr,
    `The platform package @kaizen-ai-systems/kai-${process.platform}-${process.arch} is not installed. ` +
      "Reinstall without --omit=optional (npm) or --no-optional (pnpm, yarn).\n",
  );
});

test("a system without a package", () => {
  const { launcher } = install("echo no");
  for (const [platform, arch] of [["freebsd", "x64"], ["linux", "ia32"], ["darwin", "ppc64"]]) {
    const result = run(launcher, [], pretend(platform, arch));
    assert.equal(result.status, 1);
    assert.equal(
      result.stderr,
      `kai has no prebuilt binary for ${platform} ${arch}. ` +
        "Install with Go: go install github.com/kaizen-ai-systems/kai-cli/cmd/kai@latest\n",
    );
  }
});

test("arguments reach the executable unchanged", () => {
  const args = ["scan", "two words", "it's", 'say "hi"', "$HOME `id` $(id)", "a;b|c&d>e", "*", "", "back\\slash", "line\nbreak"];
  const result = run(install('for arg in "$@"; do printf "%s\\0" "$arg"; done').launcher, args);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.stdout.split("\0").slice(0, -1), args);
});

test("the exit code of the executable", () => {
  for (const code of [0, 1, 5, 130, 255]) {
    assert.equal(run(install(`exit ${code}`).launcher).status, code);
  }
});

test("a death by signal is 128 plus its number", () => {
  for (const name of ["SIGKILL", "SIGTERM", "SIGABRT"]) {
    // Without the limit, SIGABRT can leave a core file in the current directory, which is the checkout.
    const result = run(install(`ulimit -c 0; kill -${name.slice(3)} $$`).launcher);
    // The launcher exits by itself. It does not send the signal to itself.
    assert.deepEqual([result.status, result.signal], [128 + constants.signals[name], null]);
  }
  assert.equal(128 + constants.signals.SIGKILL, 137);
});

function start(launcher) {
  const child = spawn(process.execPath, [launcher], { detached: true, stdio: ["ignore", "pipe", "inherit"] });
  const ready = new Promise((done) => child.stdout.once("data", done));
  const exit = new Promise((done) => child.once("exit", (...result) => done(result)));
  return { child, ready, exit };
}

const wait = (ms) => new Promise((done) => setTimeout(done, ms));

test("Ctrl-C reaches the executable, and the launcher waits for it", async () => {
  for (const [name, code] of [["SIGINT", 130], ["SIGTERM", 143], ["SIGHUP", 129]]) {
    const { launcher, root } = install(
      // The loop ends by itself after about 20 seconds.
      `trap 'echo signal >>"$0.signals"; sleep 0.3; echo done >"$0.marker"; exit ${code}' ${name.slice(3)}\necho ready\ni=0; while [ $i -lt 200 ]; do sleep 0.1; i=$((i+1)); done`,
    );
    const binary = join(root, "node_modules", "@kaizen-ai-systems", `kai-${process.platform}-${process.arch}`, "bin", "kai");
    const { child, ready, exit } = start(launcher);
    await ready;
    process.kill(-child.pid, name);
    assert.deepEqual(await exit, [code, null], name);
    assert.equal(readFileSync(`${binary}.marker`, "utf8"), "done\n");
    assert.equal(readFileSync(`${binary}.signals`, "utf8"), "signal\n", "the executable got the signal more than once");
  }
});

test("the launcher does not forward a signal that only it received", async () => {
  const { launcher, binary } = install(`trap 'echo signal >"$0.signals"; exit 9' INT\necho ready\nsleep 0.6\nsleep 0.6\nexit 7`);
  const { child, ready, exit } = start(launcher);
  await ready;
  child.kill("SIGINT");
  await wait(100);
  assert.equal(child.exitCode, null, "the launcher ended before the executable");
  assert.deepEqual(await exit, [7, null]);
  assert.equal(existsSync(`${binary}.signals`), false);
});

test("an executable without its mode is repaired once", () => {
  const { launcher, binary } = install('echo "ran $1"; exit 4', undefined, 0o644);
  const result = run(launcher, ["scan"]);
  assert.deepEqual([result.status, result.stdout, result.stderr], [4, "ran scan\n", ""]);
  assert.equal(statSync(binary).mode & 0o777, 0o755);
});

test("an executable that cannot run is reported", () => {
  const { launcher, binary } = install("");
  rmSync(binary);
  mkdirSync(binary);
  // A directory resolves only with an index file, and running it fails with EACCES both times.
  writeFileSync(join(binary, "index.js"), "");
  const preload = join(scratch, "resolve-directory.cjs");
  writeFileSync(`${preload}.json`, JSON.stringify(binary));
  writeFileSync(preload, 'const M = require("module"); const binary = require(__filename + ".json"); const old = M._resolveFilename; M._resolveFilename = (id, ...rest) => id.endsWith("/bin/kai") ? binary : old(id, ...rest);\n');
  const result = run(launcher, [], ["--require", preload]);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /^kai could not run .*EACCES/);
});

test("the launcher reads no environment variable and no file, and opens no connection", () => {
  const text = readFileSync(join(source, "bin", "kai.js"), "utf8");
  assert.deepEqual([...text.matchAll(/require\("([^"]+)"\)/g)].map(([, name]) => name), ["node:child_process", "node:fs", "node:os"]);
  assert.deepEqual([...text.matchAll(/^const \{ (.*) \} = require/gm)].map(([, names]) => names), ["spawnSync", "chmodSync", "constants"]);
  assert.doesNotMatch(text, /process\.env|\bfetch\b|\bimport\b|shell:/);
});
