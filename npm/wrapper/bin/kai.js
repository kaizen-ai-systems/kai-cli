#!/usr/bin/env node
/* eslint-disable @typescript-eslint/no-require-imports -- npm runs this file as CommonJS. */
"use strict";

const { spawnSync } = require("node:child_process");
const { chmodSync } = require("node:fs");
const { constants } = require("node:os");

const platforms = {
  "darwin arm64": "darwin-arm64",
  "darwin x64": "darwin-x64",
  "linux arm64": "linux-arm64",
  "linux x64": "linux-x64",
  "win32 arm64": "win32-arm64",
  "win32 x64": "win32-x64",
};

function fail(message) {
  console.error(message);
  process.exit(1);
}

const name = platforms[`${process.platform} ${process.arch}`];
if (!name) {
  fail(
    `kai has no prebuilt binary for ${process.platform} ${process.arch}. ` +
      "Install with Go: go install github.com/kaizen-ai-systems/kai-cli/cmd/kai@latest",
  );
}

const ext = process.platform === "win32" ? ".exe" : "";
let binary;
try {
  binary = require.resolve(`@kaizen-ai-systems/kai-${name}/bin/kai${ext}`);
} catch {
  fail(
    `The platform package @kaizen-ai-systems/kai-${name} is not installed. ` +
      "Reinstall without --omit=optional (npm) or --no-optional (pnpm, yarn).",
  );
}

// A terminal sends Ctrl-C to the whole foreground process group, so the binary receives it
// directly. These listeners only keep the launcher alive until the binary has ended. Nothing is
// forwarded: a second SIGINT could end the binary before it has restored the terminal.
for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) {
  process.on(signal, () => {});
}

const run = () => spawnSync(binary, process.argv.slice(2), { stdio: "inherit" });
let result = run();
if (result.error && result.error.code === "EACCES") {
  try {
    chmodSync(binary, 0o755);
  } catch {
    // The second attempt reports why the binary cannot run.
  }
  result = run();
}
if (result.error) {
  fail(`kai could not run ${binary}: ${result.error.message}`);
}
// A shell reports a death by signal as 128 plus the signal's number.
process.exit(result.signal ? 128 + constants.signals[result.signal] : result.status);
