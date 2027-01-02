// Runs the generator on six fake executables, packs its output with the real npm, and reads the
// seven .tgz files. Needs macOS or Linux, npm and tar.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const scratch = mkdtempSync(join(tmpdir(), "kai-npm-"));
after(() => rmSync(scratch, { recursive: true, force: true }));

// The version that ships, and two others. A version bump changes only the manifests.
const { version: VERSION } = JSON.parse(readFileSync(join(here, "wrapper", "package.json"), "utf8"));
const TAG = `v${VERSION}`;
const OLDER = "0.0.1";
const NEWER = VERSION.replace(/\d+$/, (patch) => Number(patch) + 1);
const SNAPSHOT = "0.28.1-SNAPSHOT-abc1234";
// The platform, the executable of the release and the members of package.json.
const targets = [
  ["darwin-arm64", "darwin_arm64", "", "darwin", "arm64"],
  ["darwin-x64", "darwin_amd64", "", "darwin", "x64"],
  ["linux-arm64", "linux_arm64", "", "linux", "arm64"],
  ["linux-x64", "linux_amd64", "", "linux", "x64"],
  ["win32-arm64", "windows_arm64", ".exe", "win32", "arm64"],
  ["win32-x64", "windows_amd64", ".exe", "win32", "x64"],
].map(([platform, target, ext, os, cpu]) => ({ platform, subject: `kai_${VERSION}_${target}${ext}`, ext, os, cpu }));
const host = targets.find(({ platform }) => platform === `${process.platform}-${process.arch}`);
const sha256 = (data) => createHash("sha256").update(data).digest("hex");
const readJSON = (path) => JSON.parse(readFileSync(path, "utf8"));
const literal = (text) => new RegExp(text.replaceAll(".", "\\."));

let count = 0;
function fresh(name) {
  const path = join(scratch, `${name}-${++count}`);
  mkdirSync(path);
  return path;
}

function writeManifest(subjects) {
  const lines = targets.map(({ subject }) => `${sha256(readFileSync(join(subjects, subject)))}  ${subject}\n`);
  writeFileSync(join(subjects, "executables.txt"), lines.join(""));
}

// Six small scripts that differ from each other and print the given version.
function makeSubjects(printed = VERSION) {
  const subjects = fresh("subjects");
  for (const { subject } of targets) {
    writeFileSync(join(subjects, subject), `#!/bin/sh\n# ${subject}\necho "kai v${printed}"\n`);
    chmodSync(join(subjects, subject), 0o755);
  }
  writeManifest(subjects);
  return subjects;
}

// A copy of the sources, as they stand in the public repository, that a test can change.
function makeSources() {
  const root = fresh("sources");
  cpSync(join(here, "..", "LICENSE"), join(root, "LICENSE"));
  cpSync(here, join(root, "npm"), { recursive: true });
  return join(root, "npm");
}

function generate({ subjects = makeSubjects(), tag = TAG, flags = [], sources = here, out = join(fresh("out"), "npm") } = {}) {
  const result = spawnSync(process.execPath, [join(sources, "build-packages.mjs"), ...flags, subjects, tag, out], { encoding: "utf8" });
  return { ...result, out, subjects };
}

function refused(options, message) {
  const result = generate(options);
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(result.stderr, message);
  assert.deepEqual(existsSync(result.out) ? readdirSync(result.out) : [], [], "a refused run wrote a package");
}

function pack(directory) {
  const destination = fresh("pack");
  const env = { ...process.env, npm_config_cache: join(scratch, "npm-cache"), npm_config_update_notifier: "false" };
  const json = execFileSync("npm", ["pack", "--json", "--pack-destination", destination, directory], { encoding: "utf8", env, stdio: ["ignore", "pipe", "pipe"] });
  const [{ filename, integrity }] = JSON.parse(json);
  const tarball = join(destination, filename);
  assert.equal(integrity, `sha512-${createHash("sha512").update(readFileSync(tarball)).digest("base64")}`);
  return tarball;
}

// Requires that the real tarball holds exactly the files of its kind, and returns package.json.
function inspect(tarball, name, executable) {
  const expected = ["package/LICENSE", `package/bin/${executable}`, "package/package.json"];
  if (name === "kai") {
    expected.push("package/README.md");
  }
  const entries = execFileSync("tar", ["-tzf", tarball], { encoding: "utf8" }).trim().split("\n");
  assert.deepEqual(entries.sort(), expected.sort());
  const line = execFileSync("tar", ["-tvzf", tarball], { encoding: "utf8" }).split("\n").find((entry) => entry.endsWith(`package/bin/${executable}`));
  assert.match(line, /^-rwxr-xr-x/);
  const root = fresh("extracted");
  execFileSync("tar", ["-xzf", tarball, "-C", root]);
  const manifest = readJSON(join(root, "package", "package.json"));
  assert.equal(manifest.name, `@kaizen-ai-systems/${name}`);
  assert.equal(manifest.version, VERSION);
  assert.equal("scripts" in manifest, false);
  assert.equal(manifest.license, "MIT");
  assert.deepEqual(manifest.repository, { type: "git", url: "git+https://github.com/kaizen-ai-systems/kai-cli.git" });
  assert.deepEqual(manifest.files, [`bin/${executable}`]);
  assert.deepEqual(readFileSync(join(root, "package", "LICENSE")), readFileSync(join(here, "..", "LICENSE")));
  return { manifest, executable: readFileSync(join(root, "package", "bin", executable)), root: join(root, "package") };
}

test("the seven real tarballs of a release", () => {
  const { status, stderr, out, subjects } = generate();
  assert.equal(status, 0, stderr);
  assert.deepEqual(readdirSync(out).sort(), ["kai", ...targets.map(({ platform }) => `kai-${platform}`)].sort());
  const hashes = new Map(readFileSync(join(subjects, "executables.txt"), "utf8").trim().split("\n").map((line) => line.split("  ").reverse()));

  for (const { platform, subject, ext, os, cpu } of targets) {
    const tarball = pack(join(out, `kai-${platform}`));
    assert.ok(tarball.endsWith(`kaizen-ai-systems-kai-${platform}-${VERSION}.tgz`), tarball);
    const { manifest, executable } = inspect(tarball, `kai-${platform}`, `kai${ext}`);
    assert.deepEqual([manifest.os, manifest.cpu], [[os], [cpu]]);
    assert.equal(manifest.preferUnplugged, true);
    assert.equal("bin" in manifest, false);
    assert.equal("private" in manifest, false);
    assert.equal(sha256(executable), hashes.get(subject));
  }

  const tarball = pack(join(out, "kai"));
  assert.ok(tarball.endsWith(`kaizen-ai-systems-kai-${VERSION}.tgz`), tarball);
  const { manifest, executable, root } = inspect(tarball, "kai", "kai.js");
  assert.deepEqual(manifest, readJSON(join(here, "wrapper", "package.json")));
  assert.deepEqual(manifest.bin, { kai: "bin/kai.js" });
  assert.deepEqual(manifest.engines, { node: ">=18" });
  assert.deepEqual(manifest.optionalDependencies, Object.fromEntries(targets.map(({ platform }) => [`@kaizen-ai-systems/kai-${platform}`, VERSION])));
  assert.deepEqual(executable, readFileSync(join(here, "wrapper", "bin", "kai.js")));

  // The README is public before the packages exist, so at 0.29.0 it names no install command.
  const readme = readFileSync(join(root, "README.md"), "utf8");
  for (const early of ["npx", "npm install", "npm i ", "brew", "install.sh"]) {
    assert.equal(readme.includes(early), false, `wrapper/README.md contains ${early}`);
  }
});

test("a wrong file list fails the inspection", () => {
  const { out } = generate();
  rmSync(join(out, "kai", "README.md"));
  const wrapper = pack(join(out, "kai"));
  assert.throws(() => inspect(wrapper, "kai", "kai.js"), /package\/README\.md/);
  writeFileSync(join(out, "kai-linux-x64", "README.md"), "x\n");
  const platform = pack(join(out, "kai-linux-x64"));
  assert.throws(() => inspect(platform, "kai-linux-x64", "kai"), /package\/README\.md/);
});

test("the tag must be vX.Y.Z", () => {
  const subjects = makeSubjects();
  for (const tag of [VERSION, `${TAG}-rc.1`, `${TAG}+1`, TAG.replace(/\.\d+$/, ""), `v${TAG}`, `${TAG}\n`, ` ${TAG}`, ""]) {
    refused({ subjects, tag }, /the tag must look like v1\.2\.3/);
  }
  assert.equal(generate({ subjects, flags: ["--unknown"] }).status, 1);
  assert.equal(generate({ subjects, flags: ["extra"] }).status, 1);
});

test("the wrapper manifest must hold this version everywhere", () => {
  const subjects = makeSubjects();
  const change = (edit) => {
    const sources = makeSources();
    const path = join(sources, "wrapper", "package.json");
    const manifest = readJSON(path);
    edit(manifest);
    writeFileSync(path, JSON.stringify(manifest));
    return { subjects, sources };
  };
  refused(change((manifest) => { manifest.version = OLDER; }), literal(`has version ${OLDER}, expected ${VERSION}`));
  for (const { platform } of targets) {
    for (const wanted of [OLDER, `^${VERSION}`, TAG]) {
      refused(change((manifest) => { manifest.optionalDependencies[`@kaizen-ai-systems/kai-${platform}`] = wanted; }), literal(`expected exactly ${VERSION}`));
    }
    refused(change((manifest) => { delete manifest.optionalDependencies[`@kaizen-ai-systems/kai-${platform}`]; }), /exactly the six platform packages/);
  }
  refused(change((manifest) => { manifest.optionalDependencies["@kaizen-ai-systems/kai-linux-riscv64"] = VERSION; }), /exactly the six platform packages/);
  assert.equal(generate(change(() => {})).status, 0);
});

test("every executable must match executables.txt", () => {
  for (const { subject } of targets) {
    const subjects = makeSubjects();
    writeFileSync(join(subjects, subject), "#!/bin/sh\necho changed\n");
    refused({ subjects }, new RegExp(`${subject.replaceAll(".", "\\.")} has the SHA-256`));
  }
  for (const [edit, message] of [
    [(lines) => lines.slice(1), /exactly the six executables/],
    [(lines) => [...lines, lines[0].replace("kai_", "other_")], /exactly the six executables/],
    [(lines) => [...lines, lines[0]], /twice/],
    [(lines) => [lines[0].toUpperCase(), ...lines.slice(1)], /invalid line/],
    [(lines) => [lines[0].replace("  ", "  ./"), ...lines.slice(1)], /invalid line/],
    [(lines) => [...lines, ""], /invalid line/],
  ]) {
    const subjects = makeSubjects();
    const path = join(subjects, "executables.txt");
    writeFileSync(path, `${edit(readFileSync(path, "utf8").trim().split("\n")).join("\n")}\n`);
    refused({ subjects }, message);
  }
});

test("the executable of this machine must print the tag", () => {
  assert.ok(host, "the test needs one of the six targets");
  for (const body of [`echo kai v${NEWER}`, `echo kai ${VERSION}`, `echo kai ${TAG}; echo more`, `echo kai ${TAG}; exit 3`]) {
    const subjects = makeSubjects();
    writeFileSync(join(subjects, host.subject), `#!/bin/sh\n${body}\n`);
    writeManifest(subjects);
    refused({ subjects }, /--version (printed|failed)/);
  }
});

test("a release and a snapshot never mix", () => {
  const release = makeSubjects();
  const snapshot = makeSubjects(SNAPSHOT);
  const flags = ["--allow-snapshot-version", SNAPSHOT];
  refused({ subjects: snapshot }, literal(`expected "kai ${TAG}"`));
  refused({ subjects: release, flags }, /expected "kai v0\.28\.1-SNAPSHOT-abc1234"/);
  refused({ subjects: release, flags: ["--allow-snapshot-version", VERSION] }, /needs a version with -SNAPSHOT-/);
  refused({ subjects: release, flags: ["--allow-snapshot-version", ""] }, /needs a version with -SNAPSHOT-/);

  const accepted = generate({ subjects: release });
  assert.equal(accepted.status, 0, accepted.stderr);
  assert.equal(existsSync(join(accepted.out, "SNAPSHOT")), false);
  const allowed = generate({ subjects: snapshot, flags });
  assert.equal(allowed.status, 0, allowed.stderr);
  assert.equal(readFileSync(join(allowed.out, "SNAPSHOT"), "utf8"), `${SNAPSHOT}\n`);
  for (const name of ["kai", ...targets.map(({ platform }) => `kai-${platform}`)]) {
    assert.equal("private" in readJSON(join(accepted.out, name, "package.json")), false, name);
    assert.equal(readJSON(join(allowed.out, name, "package.json")).private, true, name);
  }
});

test("the output directory must be empty", () => {
  const out = fresh("out");
  writeFileSync(join(out, "old"), "x");
  const result = generate({ out });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /is not empty/);
  assert.deepEqual(readdirSync(out), ["old"]);
});
