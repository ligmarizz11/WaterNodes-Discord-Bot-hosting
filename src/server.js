import { randomBytes, randomUUID, createHash, createCipheriv, createDecipheriv, scryptSync, timingSafeEqual } from "node:crypto";
import { execFile as execFileCallback } from "node:child_process";
import { readFileSync, statSync } from "node:fs";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import path from "node:path";
import fs from "node:fs/promises";
import os from "node:os";
import Database from "better-sqlite3";
import bcrypt from "bcryptjs";
import express from "express";
import { rateLimit } from "express-rate-limit";
import helmet from "helmet";

const execFile = promisify(execFileCallback);
const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const dataDir = path.resolve(process.env.DATA_DIR || path.join(root, "data"));
const botsDir = path.join(dataDir, "bots");
const port = Number(process.env.PORT || 3000);
const appSecret = process.env.APP_SECRET;

if (process.getuid?.() === 0) {
  throw new Error("Run the panel as an unprivileged OS user, not root.");
}
if (!appSecret || Buffer.byteLength(appSecret) < 32) {
  throw new Error("Set APP_SECRET to a random value of at least 32 bytes.");
}
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error("PORT must be a valid TCP port.");
}

await fs.mkdir(dataDir, { recursive: true, mode: 0o700 });
await fs.chmod(dataDir, 0o700);
await fs.mkdir(botsDir, { recursive: true, mode: 0o700 });
const db = new Database(path.join(dataDir, "panel.sqlite"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'user')),
    created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS bots (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    runtime TEXT NOT NULL CHECK (runtime IN ('node', 'python')),
    encrypted_env TEXT NOT NULL,
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS bot_access (
    bot_id TEXT NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (bot_id, user_id)
  );
`);
await fs.chmod(path.join(dataDir, "panel.sqlite"), 0o600).catch((error) => {
  if (error.code !== "ENOENT") throw error;
});

const secretKey = scryptSync(appSecret, "waternodes-bot-panel-v1", 32);
const sessionCookieName = "wn_panel_session";
const sessionDurationMs = 7 * 24 * 60 * 60 * 1000;
const botRuntimeImages = { node: "node:22-bookworm-slim", python: "python:3.12-slim" };
const runningOperations = new Set();
const app = express();

app.disable("x-powered-by");
app.use(helmet());
app.use(express.urlencoded({ extended: false, limit: "20kb" }));
app.use(express.static(path.join(root, "public"), { maxAge: "1h" }));

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[char]);
}

function page(user, title, body, notice = "") {
  const nav = user
    ? `<div class="nav-user">${escapeHtml(user.email)} <span class="role">${escapeHtml(user.role)}</span>
        <form method="post" action="/logout"><input type="hidden" name="csrf" value="${escapeHtml(user.csrfToken)}"><button class="link-button" type="submit">Log out</button></form></div>`
    : `<div class="nav-user"><a href="/login">Log in</a><a href="/signup">Sign up</a></div>`;
  const noticeHtml = notice ? `<p class="notice">${escapeHtml(notice)}</p>` : "";
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>${escapeHtml(title)} · WaterNodes</title>
    <link rel="stylesheet" href="/styles.css">
  </head>
  <body>
    <header class="topbar"><a class="brand" href="/">WaterNodes <span>Bot Panel</span></a>${nav}</header>
    <main class="container">${noticeHtml}${body}</main>
    <footer>Self-hosted bot manager · Docker required</footer>
  </body>
</html>`;
}

function sendPage(res, user, title, body, status = 200, notice = "") {
  res.status(status).type("html").send(page(user, title, body, notice));
}

function hiddenCsrf(user) {
  return `<input type="hidden" name="csrf" value="${escapeHtml(user.csrfToken)}">`;
}

function randomToken() {
  return randomBytes(32).toString("base64url");
}

function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

function setSessionCookie(res, token) {
  const secure = process.env.COOKIE_SECURE === "true" || (
    process.env.COOKIE_SECURE !== "false" && process.env.NODE_ENV === "production"
  );
  const cookie = `${sessionCookieName}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${Math.floor(sessionDurationMs / 1000)}${secure ? "; Secure" : ""}`;
  res.setHeader("Set-Cookie", cookie);
}

function clearSessionCookie(res) {
  const secure = process.env.COOKIE_SECURE === "true" || (
    process.env.COOKIE_SECURE !== "false" && process.env.NODE_ENV === "production"
  );
  res.setHeader("Set-Cookie", `${sessionCookieName}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure ? "; Secure" : ""}`);
}

function getCookie(req, name) {
  const cookies = req.headers.cookie || "";
  for (const pair of cookies.split(";")) {
    const [key, ...value] = pair.trim().split("=");
    if (key === name) return value.join("=");
  }
  return "";
}

function makeSession(userId = null) {
  const token = randomToken();
  const csrfToken = randomToken();
  const expiresAt = Date.now() + sessionDurationMs;
  db.prepare("INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at) VALUES (?, ?, ?, ?)")
    .run(sha256(token), userId, csrfToken, expiresAt);
  return { token, csrfToken, expiresAt };
}

app.use((req, res, next) => {
  const token = getCookie(req, sessionCookieName);
  let session = token
    ? db.prepare(`
        SELECT sessions.token_hash, sessions.csrf_token, sessions.expires_at,
               users.id, users.email, users.role
        FROM sessions LEFT JOIN users ON users.id = sessions.user_id
        WHERE sessions.token_hash = ? AND sessions.expires_at > ?
      `).get(sha256(token), Date.now())
    : null;

  if (!session) {
    if (token) db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(sha256(token));
    const fresh = makeSession();
    setSessionCookie(res, fresh.token);
    session = { token_hash: sha256(fresh.token), csrf_token: fresh.csrfToken, expires_at: fresh.expiresAt };
  }
  req.session = {
    tokenHash: session.token_hash,
    csrfToken: session.csrf_token,
    user: session.id ? { id: session.id, email: session.email, role: session.role, csrfToken: session.csrf_token } : null,
  };
  next();
});

function requireUser(req, res, next) {
  if (!req.session.user) {
    res.redirect("/login");
    return;
  }
  next();
}

function requireAdmin(req, res, next) {
  if (!req.session.user) {
    res.redirect("/login");
    return;
  }
  if (req.session.user.role !== "admin") {
    sendPage(res, req.session.user, "Forbidden", "<h1>Admin access required</h1><p>This action is limited to the panel administrator.</p>", 403);
    return;
  }
  next();
}

function requireCsrf(req, res, next) {
  const submitted = req.body.csrf || "";
  const expected = req.session.csrfToken || "";
  const submittedBuffer = Buffer.from(submitted);
  const expectedBuffer = Buffer.from(expected);
  if (submittedBuffer.length !== expectedBuffer.length || !timingSafeEqual(submittedBuffer, expectedBuffer)) {
    sendPage(res, req.session.user, "Invalid form", "<h1>Form expired</h1><p>Reload the page and try again.</p>", 403);
    return;
  }
  next();
}

function formError(res, user, title, message, backLink, status = 400) {
  sendPage(res, user, title, `<h1>${escapeHtml(title)}</h1><p class="error">${escapeHtml(message)}</p><p><a href="${escapeHtml(backLink)}">Go back</a></p>`, status);
}

function encryptEnv(values) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", secretKey, iv);
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(values), "utf8"), cipher.final()]);
  return JSON.stringify({ iv: iv.toString("base64"), tag: cipher.getAuthTag().toString("base64"), data: encrypted.toString("base64") });
}

function decryptEnv(value) {
  const stored = JSON.parse(value);
  const decipher = createDecipheriv("aes-256-gcm", secretKey, Buffer.from(stored.iv, "base64"));
  decipher.setAuthTag(Buffer.from(stored.tag, "base64"));
  return JSON.parse(Buffer.concat([decipher.update(Buffer.from(stored.data, "base64")), decipher.final()]).toString("utf8"));
}

function parseEnv(text) {
  if (Buffer.byteLength(text) > 16_000) throw new Error("Environment settings must be under 16 KB.");
  const values = {};
  for (const [index, rawLine] of text.split(/\r?\n/).entries()) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const separator = rawLine.indexOf("=");
    if (separator < 1) throw new Error(`Line ${index + 1} must use KEY=value format.`);
    const key = rawLine.slice(0, separator).trim();
    const value = rawLine.slice(separator + 1);
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) throw new Error(`Invalid environment key on line ${index + 1}.`);
    if (["PATH", "HOME", "LD_PRELOAD", "LD_LIBRARY_PATH", "NODE_OPTIONS", "PYTHONPATH", "PYTHONHOME"].includes(key)) {
      throw new Error(`${key} is reserved and cannot be set here.`);
    }
    if (/[\0\r\n]/.test(value)) throw new Error(`Invalid value on line ${index + 1}.`);
    values[key] = value;
    if (Object.keys(values).length > 100) throw new Error("A maximum of 100 environment variables is allowed.");
  }
  return values;
}

function renderEnvForm(user, bot) {
  let names;
  try {
    names = Object.keys(decryptEnv(bot.encrypted_env));
  } catch (error) {
    console.error("Could not decrypt bot environment:", error.message);
    names = null;
  }
  const configured = names === null
    ? `<p class="error">Saved environment settings could not be decrypted. Check that APP_SECRET has not changed.</p>`
    : names.length
      ? `<p class="muted">Configured keys (values are hidden): ${names.map(escapeHtml).join(", ")}</p>`
      : `<p class="muted">No environment variables configured.</p>`;
  return `<details class="settings">
    <summary>Environment settings</summary>
    ${configured}
    <form method="post" action="/bots/${escapeHtml(bot.id)}/environment">
      ${hiddenCsrf(user)}
      <label>KEY=value, one per line<textarea name="environment" rows="4" placeholder="DISCORD_TOKEN=your-token"></textarea></label>
      <label class="inline"><input type="checkbox" name="clear" value="yes"> Replace the saved variables with this list (or clear them if left blank)</label>
      <p class="muted">Secrets are encrypted in the panel database and not shown again. Editing them restarts a running bot.</p>
      <button type="submit">Save environment</button>
    </form>
  </details>`;
}

function botContainerName(id) {
  return `wn-bot-${id.replaceAll("-", "")}`;
}

function botDirectory(id) {
  if (!/^[0-9a-f-]{36}$/i.test(id)) throw new Error("Invalid bot ID.");
  const directory = path.resolve(botsDir, id);
  if (!directory.startsWith(`${botsDir}${path.sep}`)) throw new Error("Invalid bot directory.");
  return directory;
}

async function docker(args, options = {}) {
  try {
    const result = await execFile("docker", args, {
      timeout: options.timeout || 30_000,
      maxBuffer: options.maxBuffer || 2 * 1024 * 1024,
      encoding: "utf8",
    });
    return options.includeStderr
      ? [result.stdout, result.stderr].filter(Boolean).join("\n").trim()
      : result.stdout.trim();
  } catch (error) {
    const detail = (error.stderr || error.stdout || error.message || "unknown Docker error").trim().slice(0, 1800);
    const failure = new Error(detail);
    failure.code = error.code;
    throw failure;
  }
}

function containerSecurityArgs(directory, id) {
  return [
    "--name", botContainerName(id),
    "--label", `waternodes.bot=${id}`,
    "--memory=256m",
    "--cpus=0.50",
    "--pids-limit=128",
    "--read-only",
    "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--user", `${process.getuid()}:${process.getgid()}`,
    "--mount", `type=bind,source=${directory},target=/app`,
    "--workdir", "/app",
    "--network", "bridge",
  ];
}

async function getBotStatus(id) {
  try {
    return await docker(["inspect", "--format={{.State.Status}}", botContainerName(id)]);
  } catch (error) {
    if (/no such object/i.test(String(error.message))) return "not created";
    throw error;
  }
}

function getStartup(runtime, directory) {
  if (runtime === "python") {
    const entry = ["main.py", "bot.py"].find((file) => requireFile(directory, file));
    if (!entry) throw new Error("Python bots need a main.py or bot.py file.");
    return { entry, command: ["python", entry] };
  }
  const packagePath = path.join(directory, "package.json");
  let packageJson = {};
  try {
    packageJson = JSON.parse(readFileSync(packagePath, "utf8"));
  } catch (error) {
    if (error.code !== "ENOENT") throw new Error("The Node.js package.json is invalid.");
  }
  if (typeof packageJson.scripts?.start === "string" && packageJson.scripts.start.trim()) {
    return { entry: null, command: ["npm", "start"] };
  }
  const declaredMain = typeof packageJson.main === "string" ? packageJson.main : "";
  const safeMain = declaredMain && !path.isAbsolute(declaredMain) && !declaredMain.split(/[\\/]/).includes("..")
    ? declaredMain
    : "";
  const candidates = [safeMain, "index.js", "main.js", "bot.js"].filter(Boolean);
  const entry = candidates.find((file) => requireFile(directory, file));
  if (!entry) throw new Error("Node.js bots need a start script, package.json main file, index.js, main.js, or bot.js.");
  return { entry, command: ["node", entry] };
}

function requireFile(directory, file) {
  try {
    return statSync(path.join(directory, file)).isFile();
  } catch (error) {
    if (error.code === "ENOENT") return false;
    throw error;
  }
}

async function installDependencies(bot, directory) {
  const image = botRuntimeImages[bot.runtime];
  const common = [
    "run", "--rm", "--network", "bridge",
    "--memory=512m", "--cpus=0.50", "--pids-limit=128",
    "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=128m",
    "--cap-drop=ALL", "--security-opt=no-new-privileges",
    "--user", `${process.getuid()}:${process.getgid()}`,
    "--mount", `type=bind,source=${directory},target=/app`,
    "--workdir", "/app",
  ];

  if (bot.runtime === "node" && await fileExists(path.join(directory, "package.json"))) {
    const hasLock = await fileExists(path.join(directory, "package-lock.json")) ||
      await fileExists(path.join(directory, "npm-shrinkwrap.json"));
    const installCommand = hasLock
      ? ["npm", "ci", "--omit=dev", "--no-audit", "--no-fund"]
      : ["npm", "install", "--omit=dev", "--no-audit", "--no-fund"];
    await docker([...common, image, ...installCommand], { timeout: 5 * 60_000, maxBuffer: 5 * 1024 * 1024 });
  }
  if (bot.runtime === "python" && await fileExists(path.join(directory, "requirements.txt"))) {
    await docker([
      ...common, image, "python", "-m", "pip", "install", "--disable-pip-version-check",
      "--no-cache-dir", "--target", "/app/.waternodes-deps", "-r", "requirements.txt",
    ], { timeout: 5 * 60_000, maxBuffer: 5 * 1024 * 1024 });
  }
}

async function fileExists(file) {
  try {
    await fs.access(file);
    return true;
  } catch (error) {
    if (error.code === "ENOENT") return false;
    throw error;
  }
}

async function createEnvFile(encryptedEnv) {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "waternodes-env-"));
  await fs.chmod(directory, 0o700);
  try {
    const file = path.join(directory, "environment");
    const values = decryptEnv(encryptedEnv);
    const contents = Object.entries(values).map(([key, value]) => `${key}=${value}`).join("\n");
    await fs.writeFile(file, contents, { mode: 0o600 });
    return { directory, file };
  } catch (error) {
    await fs.rm(directory, { recursive: true, force: true });
    throw error;
  }
}

async function startBot(bot) {
  if (runningOperations.has(bot.id)) throw new Error("An operation is already running for this bot.");
  runningOperations.add(bot.id);
  try {
    const status = await getBotStatus(bot.id);
    if (status === "running") return;
    if (status !== "not created") await docker(["rm", "-f", botContainerName(bot.id)]);

    const directory = botDirectory(bot.id);
    const startup = getStartup(bot.runtime, directory);
    await installDependencies(bot, directory);

    const env = await createEnvFile(bot.encrypted_env);
    try {
      await docker([
        "run", "-d", "--restart", "unless-stopped",
        ...containerSecurityArgs(directory, bot.id),
        "--env-file", env.file,
        ...(bot.runtime === "python" && await fileExists(path.join(directory, "requirements.txt"))
          ? ["--env", "PYTHONPATH=/app/.waternodes-deps"]
          : []),
        botRuntimeImages[bot.runtime],
        ...startup.command,
      ], { timeout: 60_000 });
    } finally {
      await fs.rm(env.directory, { recursive: true, force: true });
    }
  } finally {
    runningOperations.delete(bot.id);
  }
}

async function stopBot(id) {
  if (runningOperations.has(id)) throw new Error("An operation is already running for this bot.");
  runningOperations.add(id);
  try {
    const status = await getBotStatus(id);
    if (status === "not created" || status === "exited" || status === "dead") return;
    await docker(["stop", "--time", "10", botContainerName(id)]);
  } finally {
    runningOperations.delete(id);
  }
}

async function removeBotContainer(id) {
  const status = await getBotStatus(id);
  if (status !== "not created") await docker(["rm", "-f", botContainerName(id)]);
}

async function safeGitHubImport(url, directory) {
  const match = /^https:\/\/(?:www\.)?github\.com\/([A-Za-z0-9-]{1,39})\/([A-Za-z0-9_.-]{1,100})(?:\.git)?\/?$/.exec(url.trim());
  if (!match || match[2] === "." || match[2] === "..") {
    throw new Error("Enter a public GitHub repository URL, such as https://github.com/owner/repository.");
  }
  const repositoryUrl = `https://github.com/${match[1]}/${match[2].replace(/\.git$/, "")}.git`;
  await dockerGitClone(repositoryUrl, directory);
  await fs.rm(path.join(directory, ".git"), { recursive: true, force: true });
  await validateBotFiles(directory);
}

async function dockerGitClone(repositoryUrl, directory) {
  try {
    await execFile("git", [
      "-c", "credential.helper=",
      "-c", "protocol.file.allow=never",
      "-c", "protocol.ext.allow=never",
      "clone", "--depth", "1", "--", repositoryUrl, directory,
    ], {
      timeout: 90_000,
      maxBuffer: 2 * 1024 * 1024,
      encoding: "utf8",
      env: {
        ...process.env,
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_CONFIG_SYSTEM: os.devNull,
        GIT_CONFIG_GLOBAL: os.devNull,
        GIT_CONFIG_COUNT: "0",
        GIT_CONFIG_PARAMETERS: "",
        GIT_TERMINAL_PROMPT: "0",
        GIT_ALLOW_PROTOCOL: "https",
      },
    });
  } catch (error) {
    const detail = (error.stderr || error.stdout || error.message || "Git clone failed").trim().slice(0, 1200);
    throw new Error(`Could not import that public repository: ${detail}`);
  }
}

async function validateBotFiles(directory) {
  let totalBytes = 0;
  let totalFiles = 0;
  async function visit(current) {
    const entries = await fs.readdir(current, { withFileTypes: true });
    for (const entry of entries) {
      const target = path.join(current, entry.name);
      const stat = await fs.lstat(target);
      if (stat.isSymbolicLink() || (!stat.isDirectory() && !stat.isFile())) {
        throw new Error("Imported repositories cannot contain symlinks or special files.");
      }
      if (stat.isDirectory()) {
        await visit(target);
      } else {
        totalFiles += 1;
        totalBytes += stat.size;
        if (totalFiles > 10_000 || totalBytes > 100 * 1024 * 1024) {
          throw new Error("The imported repository exceeds the 10,000-file or 100 MB limit.");
        }
      }
    }
  }
  await visit(directory);
}

function getAccessibleBot(req, id) {
  const bot = db.prepare("SELECT * FROM bots WHERE id = ?").get(id);
  if (!bot) return null;
  if (req.session.user.role === "admin") return bot;
  const access = db.prepare("SELECT 1 FROM bot_access WHERE bot_id = ? AND user_id = ?").get(id, req.session.user.id);
  return access ? bot : null;
}

function renderBotCard(user, bot, status, sharedUsers = []) {
  const sharedHtml = user.role === "admin"
    ? `<div class="sharing">
        <p class="muted">Shared with:</p>
        ${sharedUsers.length ? sharedUsers.map((entry) => `<div class="shared-user"><span>${escapeHtml(entry.email)}</span><form method="post" action="/bots/${escapeHtml(bot.id)}/unshare" class="inline-form">${hiddenCsrf(user)}<input type="hidden" name="email" value="${escapeHtml(entry.email)}"><button class="link-button" type="submit">Revoke</button></form></div>`).join("") : `<p class="muted">Nobody</p>`}
        <form method="post" action="/bots/${escapeHtml(bot.id)}/share" class="inline-form">
          ${hiddenCsrf(user)}
          <label class="sr-only" for="share-${escapeHtml(bot.id)}">User email to share with</label>
          <input id="share-${escapeHtml(bot.id)}" type="email" name="email" placeholder="user@example.com" required>
          <button type="submit">Grant access</button>
        </form>
      </div>`
    : "";
  const statusClass = status === "running" ? "status-running" : "status-stopped";
  const controls = status === "running"
    ? `<form method="post" action="/bots/${escapeHtml(bot.id)}/stop">${hiddenCsrf(user)}<button class="secondary" type="submit">Stop</button></form>`
    : `<form method="post" action="/bots/${escapeHtml(bot.id)}/start">${hiddenCsrf(user)}<button type="submit">Start</button></form>`;
  const createdBy = user.role === "admin" ? `<span class="muted">Created by ${escapeHtml(bot.creator_email)}</span>` : "";
  const logs = bot.logText !== null
    ? `<details><summary>Recent logs</summary><pre>${escapeHtml(bot.logText || "No output yet.")}</pre></details>`
    : "";
  const deleteForm = user.role === "admin"
    ? `<form method="post" action="/bots/${escapeHtml(bot.id)}/delete">${hiddenCsrf(user)}<button class="danger" type="submit">Delete bot</button></form>`
    : "";
  return `<article class="bot-card">
    <div class="bot-heading"><div><h2>${escapeHtml(bot.name)}</h2><p class="muted">${escapeHtml(bot.runtime === "node" ? "Node.js" : "Python")} · ${createdBy}</p></div><span class="status ${statusClass}">${escapeHtml(status)}</span></div>
    <div class="actions">${controls}<form method="get" action="/bots/${escapeHtml(bot.id)}/logs"><button class="secondary" type="submit">Refresh logs</button></form>${deleteForm}</div>
    ${renderEnvForm(user, bot)}
    ${sharedHtml}
    ${logs}
  </article>`;
}

const authRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: "draft-8",
  legacyHeaders: false,
});

app.get("/", async (req, res) => {
  if (!req.session.user) {
    sendPage(res, null, "Welcome", `<section class="hero"><p class="eyebrow">BOT HOSTING, ON YOUR MACHINE</p><h1>Run your bots.<br><span>Own your panel.</span></h1><p>Manage Python and Node.js bots with isolated Docker containers and import public GitHub repositories.</p><div class="actions"><a class="button" href="/signup">Create an account</a><a class="button secondary" href="/login">Log in</a></div></section>`);
    return;
  }

  const user = req.session.user;
  const rows = user.role === "admin"
    ? db.prepare(`
        SELECT bots.*, users.email AS creator_email
        FROM bots JOIN users ON users.id = bots.created_by
        ORDER BY bots.created_at DESC
      `).all()
    : db.prepare(`
        SELECT bots.*, users.email AS creator_email
        FROM bots JOIN users ON users.id = bots.created_by
        JOIN bot_access ON bot_access.bot_id = bots.id
        WHERE bot_access.user_id = ?
        ORDER BY bots.created_at DESC
      `).all(user.id);
  const cards = [];
  for (const bot of rows) {
    let status;
    try {
      status = await getBotStatus(bot.id);
    } catch (error) {
      console.error("Could not read bot status:", error.message);
      status = "status unavailable";
    }
    bot.logText = null;
    const sharedUsers = user.role === "admin"
      ? db.prepare("SELECT users.email FROM bot_access JOIN users ON users.id = bot_access.user_id WHERE bot_access.bot_id = ? ORDER BY users.email").all(bot.id)
      : [];
    cards.push(renderBotCard(user, bot, status, sharedUsers));
  }
  const createForm = user.role === "admin"
    ? `<section class="panel"><h2>Create a bot</h2>
        <form method="post" action="/bots">
          ${hiddenCsrf(user)}
          <label>Bot name<input name="name" maxlength="60" required placeholder="My Discord bot"></label>
          <label>Runtime<select name="runtime" required><option value="node">Node.js</option><option value="python">Python</option></select></label>
          <label>Public GitHub repository URL (optional)<input type="url" name="github_url" placeholder="https://github.com/owner/repository"></label>
          <p class="muted">Leave the URL blank for a starter bot. Repositories must be public and contain index.js/main.js/bot.js (or a start script), or main.py/bot.py.</p>
          <label>Environment variables<textarea name="environment" rows="4" placeholder="DISCORD_TOKEN=your-token"></textarea></label>
          <p class="muted">Secrets are encrypted in the panel database and never shown again.</p>
          <button type="submit">Create bot</button>
        </form>
      </section>`
    : "";
  const content = `<div class="page-heading"><div><p class="eyebrow">CONTROL CENTER</p><h1>Your bots</h1><p class="muted">${user.role === "admin" ? "Create and manage bots, then share access with users." : "Bots shared with your account."}</p></div></div>
    ${createForm}
    <section class="bot-list">${cards.length ? cards.join("") : `<div class="empty"><h2>No bots available</h2><p>${user.role === "admin" ? "Create your first bot above." : "Ask an administrator to share a bot with you."}</p></div>`}</section>`;
  sendPage(res, user, "Your bots", content, 200, req.query.notice || "");
});

app.get("/signup", (req, res) => {
  const csrf = escapeHtml(req.session.csrfToken);
  const body = `<section class="auth-card"><p class="eyebrow">GET STARTED</p><h1>Create an account</h1><p class="muted">The first account created on this panel becomes the administrator. New accounts can manage bots shared with them.</p>
    <form method="post" action="/signup">
      <input type="hidden" name="csrf" value="${csrf}">
      <label>Email<input type="email" name="email" autocomplete="email" maxlength="254" required></label>
      <label>Password<input type="password" name="password" autocomplete="new-password" minlength="12" maxlength="72" required><span class="hint">Use at least 12 characters.</span></label>
      <button type="submit">Create account</button>
    </form><p class="muted">Already registered? <a href="/login">Log in</a>.</p></section>`;
  sendPage(res, req.session.user, "Sign up", body);
});

app.post("/signup", authRateLimit, requireCsrf, async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    formError(res, null, "Sign-up failed", "Enter a valid email address.", "/signup");
    return;
  }
  if (Buffer.byteLength(password) < 12 || Buffer.byteLength(password) > 72) {
    formError(res, null, "Sign-up failed", "Password must be between 12 and 72 bytes.", "/signup");
    return;
  }
  const passwordHash = await bcrypt.hash(password, 12);
  const userId = randomBytes(16).toString("hex");
  const createUser = db.transaction(() => {
    const role = db.prepare("SELECT COUNT(*) AS count FROM users WHERE role = 'admin'").get().count === 0 ? "admin" : "user";
    db.prepare("INSERT INTO users (id, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)")
      .run(userId, email, passwordHash, role, new Date().toISOString());
    db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(req.session.tokenHash);
    return role;
  });
  try {
    const role = createUser();
    const session = makeSession(userId);
    setSessionCookie(res, session.token);
    res.redirect(`/?notice=${encodeURIComponent(role === "admin" ? "Your account is the panel administrator." : "Account created. Ask an administrator to share a bot with you.")}`);
  } catch (error) {
    if (error.code === "SQLITE_CONSTRAINT_UNIQUE") {
      formError(res, null, "Sign-up failed", "An account with that email already exists.", "/signup", 409);
      return;
    }
    throw error;
  }
});

app.get("/login", (req, res) => {
  const csrf = escapeHtml(req.session.csrfToken);
  const body = `<section class="auth-card"><p class="eyebrow">WELCOME BACK</p><h1>Log in</h1>
    <form method="post" action="/login">
      <input type="hidden" name="csrf" value="${csrf}">
      <label>Email<input type="email" name="email" autocomplete="username" required></label>
      <label>Password<input type="password" name="password" autocomplete="current-password" required></label>
      <button type="submit">Log in</button>
    </form><p class="muted">New to the panel? <a href="/signup">Create an account</a>.</p></section>`;
  sendPage(res, req.session.user, "Log in", body);
});

app.post("/login", authRateLimit, requireCsrf, async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const account = db.prepare("SELECT id, email, password_hash FROM users WHERE email = ?").get(email);
  const valid = account ? await bcrypt.compare(password, account.password_hash) : false;
  if (!valid) {
    formError(res, null, "Log-in failed", "Email or password is incorrect.", "/login", 401);
    return;
  }
  db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(req.session.tokenHash);
  const session = makeSession(account.id);
  setSessionCookie(res, session.token);
  res.redirect("/");
});

app.post("/logout", requireUser, requireCsrf, (req, res) => {
  db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(req.session.tokenHash);
  clearSessionCookie(res);
  res.redirect("/login");
});

app.post("/bots", requireUser, requireAdmin, requireCsrf, async (req, res) => {
  const name = String(req.body.name || "").trim();
  const runtime = String(req.body.runtime || "");
  const githubUrl = String(req.body.github_url || "").trim();
  if (!name || name.length > 60 || /[\0\r\n]/.test(name)) {
    formError(res, req.session.user, "Could not create bot", "Bot name must be between 1 and 60 characters.", "/");
    return;
  }
  if (!Object.hasOwn(botRuntimeImages, runtime)) {
    formError(res, req.session.user, "Could not create bot", "Choose Node.js or Python.", "/");
    return;
  }
  let environment;
  try {
    environment = parseEnv(String(req.body.environment || ""));
  } catch (error) {
    formError(res, req.session.user, "Could not create bot", error.message, "/");
    return;
  }
  const id = randomUUID();
  const directory = botDirectory(id);
  await fs.mkdir(directory, { mode: 0o700 });
  try {
    if (githubUrl) {
      await safeGitHubImport(githubUrl, directory);
    } else if (runtime === "node") {
      await fs.writeFile(path.join(directory, "index.js"), 'console.log("Bot started. Add your bot code here.");\n', { mode: 0o600 });
      await fs.writeFile(path.join(directory, "package.json"), JSON.stringify({ name: "waternodes-bot", version: "1.0.0", private: true }, null, 2) + "\n", { mode: 0o600 });
    } else {
      await fs.writeFile(path.join(directory, "main.py"), 'print("Bot started. Add your bot code here.")\n', { mode: 0o600 });
    }
    getStartup(runtime, directory);
    await validateBotFiles(directory);
    db.prepare("INSERT INTO bots (id, name, runtime, encrypted_env, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)")
      .run(id, name, runtime, encryptEnv(environment), req.session.user.id, new Date().toISOString());
  } catch (error) {
    await fs.rm(directory, { recursive: true, force: true });
    formError(res, req.session.user, "Could not create bot", error.message, "/");
    return;
  }
  res.redirect(`/?notice=${encodeURIComponent(`Bot "${name}" created.`)}`);
});

for (const action of ["start", "stop"]) {
  app.post(`/bots/:id/${action}`, requireUser, requireCsrf, async (req, res) => {
    const bot = getAccessibleBot(req, req.params.id);
    if (!bot) {
      sendPage(res, req.session.user, "Not found", "<h1>Bot not found</h1><p>You do not have access to that bot.</p>", 404);
      return;
    }
    try {
      if (action === "start") await startBot(bot);
      else await stopBot(bot.id);
    } catch (error) {
      console.error(`Could not ${action} bot ${bot.id}:`, error.message);
      formError(res, req.session.user, `Could not ${action} bot`, error.message, "/");
      return;
    }
    res.redirect(`/?notice=${encodeURIComponent(`Bot ${action === "start" ? "started" : "stopped"}.`)}`);
  });
}

app.get("/bots/:id/logs", requireUser, async (req, res) => {
  const bot = getAccessibleBot(req, req.params.id);
  if (!bot) {
    sendPage(res, req.session.user, "Not found", "<h1>Bot not found</h1><p>You do not have access to that bot.</p>", 404);
    return;
  }
  try {
    bot.logText = await docker(["logs", "--tail", "200", botContainerName(bot.id)], {
      timeout: 15_000,
      maxBuffer: 256 * 1024,
      includeStderr: true,
    });
  } catch (error) {
    if (/no such container/i.test(String(error.message))) bot.logText = "No container has been started yet.";
    else {
      console.error(`Could not read bot logs ${bot.id}:`, error.message);
      formError(res, req.session.user, "Could not load logs", error.message, "/");
      return;
    }
  }
  const status = await getBotStatus(bot.id).catch((error) => {
    console.error("Could not read bot status:", error.message);
    return "status unavailable";
  });
  bot.creator_email = db.prepare("SELECT email FROM users WHERE id = ?").get(bot.created_by).email;
  const sharedUsers = req.session.user.role === "admin"
    ? db.prepare("SELECT users.email FROM bot_access JOIN users ON users.id = bot_access.user_id WHERE bot_access.bot_id = ? ORDER BY users.email").all(bot.id)
    : [];
  const card = renderBotCard(req.session.user, bot, status, sharedUsers);
  sendPage(res, req.session.user, `${bot.name} logs`, `<div class="page-heading"><h1>Bot details</h1><a href="/">Back to bots</a></div>${card}`);
});

app.post("/bots/:id/environment", requireUser, requireCsrf, async (req, res) => {
  const bot = getAccessibleBot(req, req.params.id);
  if (!bot) {
    sendPage(res, req.session.user, "Not found", "<h1>Bot not found</h1><p>You do not have access to that bot.</p>", 404);
    return;
  }
  if (req.body.clear !== "yes") {
    res.redirect(`/?notice=${encodeURIComponent("Environment settings were not changed. Check the box to replace them.")}`);
    return;
  }
  let environment;
  try {
    environment = parseEnv(String(req.body.environment || ""));
  } catch (error) {
    formError(res, req.session.user, "Could not save environment", error.message, "/");
    return;
  }
  const encryptedEnv = encryptEnv(environment);
  db.prepare("UPDATE bots SET encrypted_env = ? WHERE id = ?").run(encryptedEnv, bot.id);
  try {
    if (await getBotStatus(bot.id) === "running") {
      await stopBot(bot.id);
      await startBot({ ...bot, encrypted_env: encryptedEnv });
    }
  } catch (error) {
    console.error(`Environment saved but bot restart failed for ${bot.id}:`, error.message);
    formError(res, req.session.user, "Environment saved; restart failed", error.message, "/");
    return;
  }
  res.redirect(`/?notice=${encodeURIComponent("Environment settings saved.")}`);
});

app.post("/bots/:id/share", requireUser, requireAdmin, requireCsrf, (req, res) => {
  const bot = db.prepare("SELECT id FROM bots WHERE id = ?").get(req.params.id);
  if (!bot) {
    sendPage(res, req.session.user, "Not found", "<h1>Bot not found</h1>", 404);
    return;
  }
  const email = String(req.body.email || "").trim().toLowerCase();
  const account = db.prepare("SELECT id, role FROM users WHERE email = ?").get(email);
  if (!account) {
    formError(res, req.session.user, "Could not share bot", "That email does not have an account yet.", "/");
    return;
  }
  if (account.role === "admin") {
    formError(res, req.session.user, "Could not share bot", "Administrators already have access to every bot.", "/");
    return;
  }
  db.prepare("INSERT OR IGNORE INTO bot_access (bot_id, user_id) VALUES (?, ?)").run(bot.id, account.id);
  res.redirect(`/?notice=${encodeURIComponent(`Bot access granted to ${email}.`)}`);
});

app.post("/bots/:id/unshare", requireUser, requireAdmin, requireCsrf, (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const bot = db.prepare("SELECT id FROM bots WHERE id = ?").get(req.params.id);
  const account = db.prepare("SELECT id FROM users WHERE email = ?").get(email);
  if (!bot || !account) {
    sendPage(res, req.session.user, "Not found", "<h1>Bot or user not found</h1>", 404);
    return;
  }
  db.prepare("DELETE FROM bot_access WHERE bot_id = ? AND user_id = ?").run(bot.id, account.id);
  res.redirect(`/?notice=${encodeURIComponent(`Bot access revoked for ${email}.`)}`);
});

app.post("/bots/:id/delete", requireUser, requireAdmin, requireCsrf, async (req, res) => {
  const bot = db.prepare("SELECT id FROM bots WHERE id = ?").get(req.params.id);
  if (!bot) {
    sendPage(res, req.session.user, "Not found", "<h1>Bot not found</h1>", 404);
    return;
  }
  if (runningOperations.has(bot.id)) {
    formError(res, req.session.user, "Could not delete bot", "A bot operation is already in progress. Try again shortly.", "/");
    return;
  }
  runningOperations.add(bot.id);
  try {
    await removeBotContainer(bot.id);
    await fs.rm(botDirectory(bot.id), { recursive: true, force: true });
    db.prepare("DELETE FROM bots WHERE id = ?").run(bot.id);
  } catch (error) {
    console.error(`Could not delete bot ${bot.id}:`, error.message);
    formError(res, req.session.user, "Could not delete bot", error.message, "/");
    return;
  } finally {
    runningOperations.delete(bot.id);
  }
  res.redirect(`/?notice=${encodeURIComponent("Bot and its files deleted.")}`);
});

app.use((req, res) => {
  sendPage(res, req.session?.user || null, "Not found", "<h1>Page not found</h1>", 404);
});

app.use((error, req, res, next) => {
  console.error("Unhandled request error:", error);
  if (res.headersSent) {
    next(error);
    return;
  }
  sendPage(res, req.session?.user || null, "Server error", "<h1>Something went wrong</h1><p>The error was logged by the panel.</p>", 500);
});

setInterval(() => {
  db.prepare("DELETE FROM sessions WHERE expires_at <= ?").run(Date.now());
}, 60 * 60 * 1000).unref();

const server = app.listen(port, "0.0.0.0", () => {
  console.log(`WaterNodes Bot Panel listening on port ${port}`);
});

function shutdown() {
  server.close(() => {
    db.close();
    process.exit(0);
  });
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
