// Package names, versions and paths come out of scanned machines and end up
// in commands people paste into a root shell. Only plain characters pass; a
// value with anything else turns its line into a comment that names no code.
const PLAIN = /^[A-Za-z0-9][A-Za-z0-9@._+~:/-]*$/

export const plain = (s: string) => PLAIN.test(s)
export const absolute = (path: string) => (path.startsWith("/") ? path : `/${path}`)

/** A command, or a comment when one of its values is not safe to paste. */
export function command(values: string[], line: string): string {
  return values.every((v) => plain(v.replace(/^\//, ""))) ? line : "# Skipped: this package has an unusual name or path. Check it by hand."
}
/** Free text for a comment line: one line, printable. */
export const remark = (text: string) => `# ${text.replace(/[^\x20-\x7e]+/g, " ").trim()}`

/** Lines for a library an app brought along. Where it lives decides whether a
 *  command is safe: only a virtual environment or a project's own lock file. */
export function libraryLine(type: string, name: string, version: string, path: string): string {
  const at = absolute(path)
  if (type === "python") {
    if (/requirements[^/]*\.txt$/.test(at)) return remark(`In ${at} set ${name}==${version}, then install it again.`)
    // The system's own Python belongs to its package manager.
    const env = /^(.+)\/lib\/python[^/]*\/site-packages\//.exec(at)?.[1]
    if (env && !/^\/usr(\/local)?$/.test(env)) return command([env, name, version], `${env}/bin/python3 -m pip install ${name}==${version}`)
  }
  if (type === "npm") {
    const lock = /^(.+)\/package-lock\.json$/.exec(at)?.[1]
    if (lock && !lock.includes("/node_modules")) return remark(`Update ${name} to ${version} in ${at} (or its parent dependency) and regenerate the lock file.`)
    const project = /^(.+)\/package\.json$/.exec(at)?.[1]
    if (project && !project.includes("/node_modules")) return command([project, name, version], `(cd ${project} && npm install ${name}@${version})`)
  }
  return remark(`Update ${name} to ${version} in ${at}, through whatever installed it.`)
}
