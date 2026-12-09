import { constants } from "node:fs";
import { access, lstat, open, realpath, stat } from "node:fs/promises";
import path from "node:path";

/** Read an optional .env without following a symlink or trusting an unchecked path. */
export async function readPrivateEnv(filePath) {
  let before;
  try {
    before = await lstat(filePath);
  } catch (error) {
    if (error.code === "ENOENT") return "";
    throw new Error("Cannot inspect .env. Check the file and its permissions.");
  }
  if (before.isSymbolicLink() || !before.isFile()) {
    throw new Error(".env must be a regular file, not a symbolic link.");
  }

  let file;
  try {
    // O_NOFOLLOW rejects a final-component symlink on platforms that support it.
    // O_NONBLOCK prevents a path swapped to a FIFO from blocking the server.
    const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);
    file = await open(filePath, flags);
    const opened = await file.stat();
    const after = await lstat(filePath);
    if (after.isSymbolicLink() || !opened.isFile() || !after.isFile() ||
        before.dev !== opened.dev || before.ino !== opened.ino ||
        after.dev !== opened.dev || after.ino !== opened.ino) {
      throw new Error(".env changed while opening it. Retry with a regular file.");
    }
    if (process.platform !== "win32") {
      if (typeof process.getuid === "function" && opened.uid !== process.getuid()) {
        throw new Error(".env must be owned by the current user.");
      }
      if ((opened.mode & 0o077) !== 0) {
        throw new Error(".env is accessible to other users. Restrict it with chmod 600 .env.");
      }
    }
    return await file.readFile("utf8");
  } catch (error) {
    if (error.code === "ELOOP") {
      throw new Error(".env must be a regular file, not a symbolic link.");
    }
    if (error.code) {
      throw new Error("Cannot read .env securely. Check the file and its permissions.");
    }
    throw error;
  } finally {
    if (file) await file.close();
  }
}

/** Redact configured secrets in JSON string values and property names. */
export function redactSecrets(value, secrets) {
  const keys = [...new Set((secrets ?? []).filter((key) => typeof key === "string" && key.length > 0))]
    .sort((a, b) => b.length - a.length);
  const seen = new WeakSet();

  const redactString = (text) => {
    let result = text;
    for (const key of keys) result = result.split(key).join("[REDACTED]");
    // Never send a value if a marker or overlapping replacement reintroduced a key.
    if (keys.some((key) => result.includes(key))) {
      throw new Error("Unable to safely redact the audit report.");
    }
    return result;
  };

  const walk = (item) => {
    if (typeof item === "string") return redactString(item);
    if (item === null || typeof item !== "object") return item;
    if (seen.has(item)) throw new Error("Unable to safely redact the audit report.");
    seen.add(item);
    try {
      if (Array.isArray(item)) return item.map(walk);
      const output = Object.create(null);
      for (const [name, child] of Object.entries(item)) {
        const redactedName = redactString(name);
        if (Object.hasOwn(output, redactedName)) {
          throw new Error("Unable to safely redact the audit report: property names collide.");
        }
        output[redactedName] = walk(child);
      }
      return output;
    } finally {
      seen.delete(item);
    }
  };
  return walk(value);
}

/** Resolve an executable regular file; return the same absolute path for checks and spawn. */
export async function resolveAgentExecutable(agent, options = {}) {
  if (typeof agent !== "string" || !agent || agent.includes("\0")) return null;
  const cwd = options.cwd ?? process.cwd();
  const pathEnv = options.pathEnv ?? process.env.PATH ?? "";
  const hasPath = path.isAbsolute(agent) || agent.includes(path.sep) ||
    (process.platform === "win32" && agent.includes("/"));
  const names = process.platform === "win32" && !path.extname(agent)
    ? [agent, `${agent}.exe`, `${agent}.com`] : [agent];
  const dirs = hasPath ? [""] : pathEnv.split(path.delimiter).filter(Boolean);
  for (const dir of dirs) {
    for (const name of names) {
      try {
        const candidate = path.resolve(cwd, dir, name);
        const resolved = await realpath(candidate);
        if (!(await stat(resolved)).isFile()) continue;
        await access(resolved, process.platform === "win32" ? constants.F_OK : constants.X_OK);
        return resolved;
      } catch { /* Try the next PATH candidate. */ }
    }
  }
  return null;
}
