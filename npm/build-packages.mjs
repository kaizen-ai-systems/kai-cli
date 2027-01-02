// Writes the seven npm packages of a release: the wrapper and one package for each platform.
//
//   node npm/build-packages.mjs [--allow-snapshot-version <string>] <subjects-dir> <tag> <out-dir>
//
// <subjects-dir> holds the six executables, named kai_<version>_<os>_<arch>[.exe] after the tag,
// and executables.txt with the SHA-256 of each. <out-dir> must be new or empty.
//
// A release needs an executable that prints the tag. Before the tag exists there is none, so
// --allow-snapshot-version accepts a GoReleaser snapshot instead and marks every package private.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const here = dirname(fileURLToPath(import.meta.url));
// The npm name of a platform and the name that Go gives to it.
const platforms = [
  ["darwin-arm64", "darwin_arm64"],
  ["darwin-x64", "darwin_amd64"],
  ["linux-arm64", "linux_arm64"],
  ["linux-x64", "linux_amd64"],
  ["win32-arm64", "windows_arm64"],
  ["win32-x64", "windows_amd64"],
];

function refuse(message) {
  console.error(`build-packages: ${message}`);
  process.exit(1);
}

function readJSON(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

const sameList = (a, b) => JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());

let args;
try {
  args = parseArgs({ allowPositionals: true, options: { "allow-snapshot-version": { type: "string" } } });
} catch (error) {
  refuse(error.message);
}
const snapshot = args.values["allow-snapshot-version"];
if (args.positionals.length !== 3) {
  refuse("usage: build-packages.mjs [--allow-snapshot-version <string>] <subjects-dir> <tag> <out-dir>");
}
const [subjectsDir, tag, outDir] = args.positionals;
if (!/^v[0-9]+\.[0-9]+\.[0-9]+$/.test(tag)) {
  refuse(`the tag must look like v1.2.3, got ${JSON.stringify(tag)}`);
}
const version = tag.slice(1);
if (snapshot !== undefined && !snapshot.includes("-SNAPSHOT-")) {
  refuse(`--allow-snapshot-version needs a version with -SNAPSHOT-, got ${JSON.stringify(snapshot)}`);
}

// The committed manifest must already describe this version.
const wrapper = readJSON(join(here, "wrapper", "package.json"));
if (wrapper.version !== version) {
  refuse(`wrapper/package.json has version ${wrapper.version}, expected ${version}`);
}
const dependencies = wrapper.optionalDependencies ?? {};
if (!sameList(Object.keys(dependencies), platforms.map(([platform]) => `@kaizen-ai-systems/kai-${platform}`))) {
  refuse("wrapper/package.json must name exactly the six platform packages in optionalDependencies");
}
for (const [name, wanted] of Object.entries(dependencies)) {
  if (wanted !== version) {
    refuse(`wrapper/package.json has ${name} at ${wanted}, expected exactly ${version}`);
  }
}

// Every executable must be the file that executables.txt names.
const packages = platforms.map(([platform, target]) => {
  const ext = platform.startsWith("win32-") ? ".exe" : "";
  return { platform, subject: `kai_${version}_${target}${ext}`, executable: `kai${ext}` };
});
const hashes = new Map();
const manifest = readFileSync(join(subjectsDir, "executables.txt"), "utf8");
for (const line of manifest.replace(/\n$/, "").split("\n")) {
  const [, hash, name] = /^([0-9a-f]{64}) {2}([A-Za-z0-9._-]+)$/.exec(line) ?? refuse(`executables.txt has an invalid line: ${JSON.stringify(line)}`);
  if (hashes.has(name)) {
    refuse(`executables.txt names ${name} twice`);
  }
  hashes.set(name, hash);
}
if (!sameList(hashes.keys(), packages.map(({ subject }) => subject))) {
  refuse(`executables.txt must name exactly the six executables of ${version}`);
}
for (const { subject } of packages) {
  const hash = createHash("sha256").update(readFileSync(join(subjectsDir, subject))).digest("hex");
  if (hash !== hashes.get(subject)) {
    refuse(`${subject} has the SHA-256 ${hash}, and executables.txt says ${hashes.get(subject)}`);
  }
}

// The executable of this machine must print the version that the packages will claim.
const host = packages.find(({ platform }) => platform === `${process.platform}-${process.arch}`);
if (!host) {
  refuse(`none of the executables runs on ${process.platform} ${process.arch}`);
}
let printed;
try {
  printed = execFileSync(resolve(subjectsDir, host.subject), ["--version"], { encoding: "utf8" }).trim();
} catch (error) {
  refuse(`${host.subject} --version failed: ${error.message}`);
}
const expected = `kai v${snapshot ?? version}`;
if (printed !== expected) {
  refuse(`${host.subject} --version printed ${JSON.stringify(printed)}, expected ${JSON.stringify(expected)}`);
}

// Everything is checked. Write the packages.
mkdirSync(outDir, { recursive: true });
if (readdirSync(outDir).length > 0) {
  refuse(`${outDir} is not empty`);
}

function writePackage(directory, manifest, executable, source) {
  const root = join(outDir, directory);
  mkdirSync(join(root, "bin"), { recursive: true });
  const contents = snapshot === undefined ? manifest : { ...manifest, private: true };
  writeFileSync(join(root, "package.json"), `${JSON.stringify(contents, null, 2)}\n`);
  copyFileSync(join(here, "..", "LICENSE"), join(root, "LICENSE"));
  copyFileSync(source, join(root, "bin", executable));
  chmodSync(join(root, "bin", executable), 0o755);
}

const template = readJSON(join(here, "platform.package.json"));
for (const { platform, subject, executable } of packages) {
  const [os, cpu] = platform.split("-");
  const filled = { name: `@kaizen-ai-systems/kai-${platform}`, version, os: [os], cpu: [cpu], files: [`bin/${executable}`] };
  writePackage(`kai-${platform}`, { ...template, ...filled }, executable, join(subjectsDir, subject));
}
writePackage("kai", wrapper, "kai.js", join(here, "wrapper", "bin", "kai.js"));
copyFileSync(join(here, "wrapper", "README.md"), join(outDir, "kai", "README.md"));
if (snapshot !== undefined) {
  writeFileSync(join(outDir, "SNAPSHOT"), `${snapshot}\n`);
}
console.log(`Wrote ${packages.length + 1} packages of ${snapshot ?? version} to ${outDir}`);
