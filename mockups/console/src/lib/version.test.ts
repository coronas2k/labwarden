import assert from "node:assert/strict"
import test from "node:test"
import { clears, compareVersions, resolveUpgrade } from "./version.ts"
import { command, libraryLine, remark } from "./shell.ts"

const lt = (a: string, b: string, type: string) => {
  assert.ok(compareVersions(a, b, type) < 0, `${a} < ${b}`)
  assert.ok(compareVersions(b, a, type) > 0, `${b} > ${a}`)
}

test("orders Debian versions as dpkg does", () => {
  lt("2.36-9+deb12u14", "2.36-9+deb12u15", "deb")
  lt("3.0.15-1~deb12u1", "3.0.15-1", "deb")
  lt("9.9", "1:1.0", "deb")
  lt("1:4.13+dfsg1-1+deb12u2", "1:4.13.1+dfsg1-0+deb12u1", "deb")
  assert.equal(compareVersions("1.02", "1.2", "deb"), 0)
})
test("orders apk, semver, Go and Python versions", () => {
  lt("1.1.1t-r2", "1.1.1u-r0", "apk")
  lt("4.17.4", "4.17.21", "npm")
  lt("1.0.0-rc.1", "1.0.0", "npm")
  lt("1.0.0-beta10", "1.0.0-beta2", "npm")
  lt("1.0.0-beta.2", "1.0.0-beta.10", "npm")
  assert.ok(!clears("1.0.0-beta10", "1.0.0-beta2", "npm"))
  lt("0.58.1-0.20261009181718-2f1f834330b2", "0.58.1", "go-module")
  lt("go1.27.3", "1.27.5", "go-module")
  lt("4.2rc1", "4.2", "python")
})
test("a fix list with one version per release line", () => {
  assert.ok(clears("1.27.5", "1.26.12, 1.27.5", "go-module"))
  assert.ok(!clears("1.27.4", "1.26.12, 1.27.5", "go-module"))
  assert.ok(clears("1.28.0", "1.26.12, 1.27.5", "go-module"))
  assert.ok(!clears("5.1.0", "4.2.24, 5.1.12, 5.2.6", "python"))
})
test("picks the smallest version that clears everything", () => {
  assert.deepEqual(resolveUpgrade("2.14.1", ["2.15.0", "2.16.0", "2.17.1", "2.25.4", "2.25.3"], "java-archive"), { full: "2.25.4" })
  assert.deepEqual(resolveUpgrade("2.36-9+deb12u14", ["2.36-9+deb12u15"], "deb"), { full: "2.36-9+deb12u15" })
  assert.equal(resolveUpgrade("1.0", [], "deb"), null)
})
test("offers to stay on the installed major", () => {
  assert.deepEqual(resolveUpgrade("2.2.0", ["2.2.10", "2.2.28", "4.2.26", "4.2.24, 5.1.12, 5.2.6"], "python"), { full: "4.2.26", stay: "2.2.28" })
})
test("never puts a hostile name into a command", () => {
  assert.equal(command(["curl"], "sudo apt-get install --only-upgrade curl"), "sudo apt-get install --only-upgrade curl")
  for (const bad of ["x; rm -rf ~", "$(id)", "a`id`", "a\nid", "--config=x", "a b", "'"]) assert.match(command([bad], `apt-get install ${bad}`), /^# Skipped/)
  assert.equal(remark("a\nrm -rf /"), "# a rm -rf /")
})
test("installs a library only where that is safe", () => {
  assert.equal(libraryLine("npm", "lodash", "4.18.0", "opt/app/package.json"), "(cd /opt/app && npm install lodash@4.18.0)")
  assert.match(libraryLine("npm", "lodash", "4.18.0", "opt/app/package-lock.json"), /^# Update lodash to 4\.18\.0.*lock file/)
  assert.match(libraryLine("npm", "tar", "7.5.0", "usr/lib/node_modules/npm/node_modules/tar/package.json"), /^# Update tar/)
  assert.equal(libraryLine("python", "jinja2", "3.1.6", "srv/a/venv/lib/python3.11/site-packages/jinja2-2.10.dist-info/METADATA"), "/srv/a/venv/bin/python3 -m pip install jinja2==3.1.6")
  assert.match(libraryLine("python", "jinja2", "3.1.6", "usr/lib/python3/dist-packages/Jinja2.egg-info"), /^# Update jinja2/)
  assert.match(libraryLine("python", "x", "1", "usr/local/lib/python3.12/site-packages/x/METADATA"), /^# Update x/)
  assert.match(libraryLine("npm", "a", "1.0.0", "opt/$(id)/package.json"), /^# Skipped/)
})
