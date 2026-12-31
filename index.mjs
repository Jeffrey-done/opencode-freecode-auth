// opencode-freecode-auth — freecode provider plugin for magpie / OpenCode
//
// 协议逆向自 freecode Desktop 0.1.0-rc.2039（resources/app/local/runtime.mjs）：
//
//   登录  GET  https://auth.freecode.sh/api/auth/oauth2/authorize
//              client_id=freecode-cli, PKCE S256, loopback /callback,
//              scope=openid profile email offline_access freecode:inference,
//              resource=https://api.freecode.sh
//   换票  POST https://auth.freecode.sh/api/auth/oauth2/token
//              form grant_type=authorization_code / refresh_token, 带 DPoP proof
//   会话  GET  https://api.freecode.sh/api/auth/get-session
//   推理  POST https://api.freecode.sh/api/workspace/inference/v1/messages
//              Anthropic Messages 格式，Authorization: DPoP <access_token>，
//              另带 DPoP proof、x-freecode-machine-identity（硬件指纹）、
//              x-freecode-installation、客户端版本头、x-freecode-surface: desktop
//
// 插件把 magpie 网关收到的 OpenAI chat 请求翻成 Anthropic messages，
// 上游 SSE 事件再翻回 OpenAI chat.completion.chunk。
// 单账号自用；不轮换账号/设备，不转售。freecode 条款对绕过赞助卡有保留，
// 使用风险见 README。

import crypto from "node:crypto"
import fs from "node:fs"
import http from "node:http"
import os from "node:os"
import path from "node:path"
import { execFile } from "node:child_process"
import { promisify } from "node:util"
import zlib from "node:zlib"

const execFileAsync = promisify(execFile)

const PROVIDER = "freecode"
const AUTH_ORIGIN = "https://auth.freecode.sh"
const API_ORIGIN = "https://api.freecode.sh"
const CLIENT_ID = "freecode-cli"
const TOKEN_PATH = "/api/auth/oauth2/token"
const SESSION_PATH = "/api/auth/get-session"
const INFERENCE_PATH = "/api/workspace/inference/v1/messages"
const DESKTOP_VERSION = "0.1.0-rc.2049"
const ENGINE_VERSION = "2.5.1"
const RELEASE_CHANNEL_URL = "https://releases.freecode.sh/native/desktop/channels/rc.json"
const TURN_PATH = "/api/workspace/account-slots/turn"
const MODELS_PATH = "/api/workspace/funded-models"
const LOGIN_TIMEOUT_MS = 900_000

const BASE_MODELS = {
  free: {
    name: "DeepSeek 4.1 Flash 12-14 (freecode)",
    // 模型本身 1M 上下文；freecode 服务端实测接受 300K+ 输入（2026-12-27），
    // 桌面端配置写的 200K 是保守值，插件按 1M 报
    limit: { context: 1_000_000, output: 32_768 },
    tool_call: true,
    reasoning: true,
  },
  "muse-ember": {
    name: "Muse Ember 1.1 (freecode)",
    limit: { context: 200_000, output: 32_768 },
    tool_call: true,
    reasoning: true,
  },
  "gemini-neon": {
    name: "Gemini Helium (freecode)",
    limit: { context: 200_000, output: 32_768 },
    tool_call: true,
    reasoning: true,
  },
}

// ---------------------------------------------------------------- 工具

function b64url(buf) {
  return Buffer.from(buf).toString("base64url")
}

function sha256b64url(text) {
  return crypto.createHash("sha256").update(text).digest("base64url")
}

function stableJson(value) {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`
  if (value && typeof value === "object") {
    return `{${Object.keys(value)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${stableJson(value[k])}`)
      .join(",")}}`
  }
  return JSON.stringify(value) ?? "null"
}

function authToken(auth) {
  return auth?.key || auth?.access || ""
}

function errorResponse(status, text, code) {
  let message = text
  try {
    const j = JSON.parse(text)
    message = j?.error?.message || j?.message || j?.code || text
    code = code || j?.code || j?.error?.type
  } catch {}
  return new Response(
    JSON.stringify({ error: { message: String(message).slice(0, 1000), type: code || "freecode_error", code: code || null } }),
    { status, headers: { "content-type": "application/json" } },
  )
}

// ---------------------------------------------------------------- 客户端身份

function clientHeaders(version = DESKTOP_VERSION) {
  const platform = process.platform
  const label =
    platform === "darwin" ? "Free Code on macOS" : platform === "win32" ? "Free Code on Windows" : "Free Code on Linux"
  const headers = {
    "user-agent": `FreeCode/${version}`,
    "x-freecode-version": version,
    "x-freecode-platform": platform,
    "x-freecode-architecture": process.arch,
    "x-freecode-device-label": label,
  }
  try {
    headers["x-freecode-timezone"] = Intl.DateTimeFormat().resolvedOptions().timeZone
  } catch {}
  return headers
}

// installation id 与桌面端共用同一文件，避免同一台机器出现两个设备身份
function installationId() {
  const root =
    process.platform === "win32" && process.env.APPDATA
      ? process.env.APPDATA
      : path.join(os.homedir(), ".config")
  const file = path.join(root, "freecode", "installation.json")
  try {
    const j = JSON.parse(fs.readFileSync(file, "utf8"))
    if (/^h1_[0-9a-f]{64}$/.test(j?.installationId || "")) return j.installationId
  } catch {}
  const id = `h1_${crypto.createHash("sha256").update(crypto.randomUUID()).digest("hex")}`
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 })
    fs.writeFileSync(file, JSON.stringify({ version: 1, installationId: id }), { mode: 0o600 })
  } catch {}
  return id
}

// ---------------------------------------------------------------- 机器指纹

async function firstReadable(paths) {
  for (const p of paths) {
    try {
      const v = fs.readFileSync(p, "utf8").trim()
      if (v) return v
    } catch {}
  }
  return ""
}

async function platformHardware() {
  const empty = { machineId: "", system: { manufacturer: "", model: "", serial: "", uuid: "" }, distro: "" }
  try {
    if (process.platform === "linux") {
      const [machineId, manufacturer, model, serial, uuid, osRelease] = await Promise.all([
        firstReadable(["/etc/machine-id", "/var/lib/dbus/machine-id"]),
        firstReadable(["/sys/class/dmi/id/sys_vendor"]),
        firstReadable(["/sys/class/dmi/id/product_name"]),
        firstReadable(["/sys/class/dmi/id/product_serial"]),
        firstReadable(["/sys/class/dmi/id/product_uuid"]),
        firstReadable(["/etc/os-release"]),
      ])
      const pretty = osRelease.match(/^PRETTY_NAME="?([^"\n]+)"?/m)?.[1] || ""
      return { machineId, system: { manufacturer, model, serial, uuid }, distro: pretty }
    }
    if (process.platform === "darwin") {
      const { stdout } = await execFileAsync("/usr/sbin/ioreg", ["-rd1", "-c", "IOPlatformExpertDevice"], {
        timeout: 5000,
      })
      const pick = (key) => stdout.match(new RegExp(`"${key}"\\s*=\\s*(?:<"([^"]+)">|"([^"]+)")`))?.slice(1).find(Boolean) || ""
      const uuid = pick("IOPlatformUUID")
      return {
        machineId: uuid,
        system: { manufacturer: pick("manufacturer") || "Apple Inc.", model: pick("model"), serial: pick("IOPlatformSerialNumber"), uuid },
        distro: `macOS ${os.release()}`,
      }
    }
    if (process.platform === "win32") {
      const { stdout } = await execFileAsync(
        "reg",
        ["query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"],
        { timeout: 5000 },
      )
      const guid = stdout.match(/MachineGuid\s+REG_SZ\s+(\S+)/)?.[1] || ""
      return { machineId: guid, system: { manufacturer: "", model: "", serial: "", uuid: guid }, distro: `Windows ${os.release()}` }
    }
  } catch {}
  return empty
}

function componentHash(type, value) {
  if (!value || value === "{}") return undefined
  return sha256b64url(`freecode:machine-component:v1:${type}\0${value}`)
}

let machineIdentityCache = null
async function machineIdentityHeader() {
  if (machineIdentityCache) return machineIdentityCache
  const hw = await platformHardware()
  const cpus = os.cpus()
  const macs = Object.values(os.networkInterfaces())
    .flat()
    .filter((e) => e && !e.internal && e.mac && e.mac !== "00:00:00:00:00:00")
    .map((e) => e.mac.toLowerCase())
    .sort()
  const snapshot = {
    machineId: hw.machineId,
    system: hw.system,
    cpu: { brand: cpus[0]?.model || "", cores: cpus.length },
    os: { platform: process.platform, distro: hw.distro, arch: process.arch, hostname: os.hostname() },
    network: { macAddresses: macs },
  }
  const quality = hw.machineId || hw.system.uuid ? "strong" : macs.length ? "medium" : "weak"
  const components = {}
  const put = (k, v) => {
    if (v !== undefined) components[k] = v
  }
  put("os_machine", componentHash("os_machine", hw.machineId))
  put("hardware_uuid", componentHash("hardware_uuid", hw.system.uuid))
  put("hardware_serial", componentHash("hardware_serial", hw.system.serial))
  put("hostname", componentHash("hostname", os.hostname()))
  put(
    "system_shape",
    componentHash(
      "system_shape",
      stableJson({
        manufacturer: hw.system.manufacturer,
        model: hw.system.model,
        cpu: snapshot.cpu,
        platform: process.platform,
        distro: hw.distro,
        arch: process.arch,
      }),
    ),
  )
  if (macs.length) components.mac = macs.slice(0, 8).map((m) => componentHash("mac", m))
  const payload = {
    v: 1,
    f: sha256b64url(`freecode:machine-fingerprint:v1\0${stableJson(snapshot)}`),
    q: quality,
    c: components,
  }
  machineIdentityCache = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url")
  return machineIdentityCache
}

async function identityHeaders(version) {
  return {
    ...clientHeaders(version),
    "x-freecode-installation": installationId(),
    "x-freecode-machine-identity": await machineIdentityHeader(),
  }
}

// ---------------------------------------------------------------- DPoP

async function generateDpopPrivateJwk() {
  const pair = await crypto.webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
    "sign",
    "verify",
  ])
  const jwk = await crypto.webcrypto.subtle.exportKey("jwk", pair.privateKey)
  return { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, d: jwk.d }
}

async function dpopProof(privateJwk, method, url, accessToken) {
  const header = b64url(
    JSON.stringify({
      typ: "dpop+jwt",
      alg: "ES256",
      jwk: { kty: privateJwk.kty, crv: privateJwk.crv, x: privateJwk.x, y: privateJwk.y },
    }),
  )
  const payload = { htm: method.toUpperCase(), htu: url, iat: Math.floor(Date.now() / 1000), jti: crypto.randomUUID() }
  if (accessToken) payload.ath = sha256b64url(accessToken)
  const signingInput = `${header}.${b64url(JSON.stringify(payload))}`
  const key = await crypto.webcrypto.subtle.importKey(
    "jwk",
    privateJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  )
  const sig = await crypto.webcrypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    new TextEncoder().encode(signingInput),
  )
  return `${signingInput}.${b64url(sig)}`
}

// 带身份头 + DPoP 的请求；accessToken 为空时只带 proof（换票用）
async function freecodeFetch(origin, pathName, { method = "GET", form, body, rawBody, accessToken, dpopPrivateJwk, headers, signal, version } = {}) {
  const url = `${origin}${pathName}`
  const finalHeaders = {
    accept: "application/json",
    ...(await identityHeaders(version)),
    ...headers,
  }
  if (form) finalHeaders["content-type"] = "application/x-www-form-urlencoded"
  if (body !== undefined || rawBody !== undefined) finalHeaders["content-type"] = "application/json"
  if (accessToken) finalHeaders.authorization = `DPoP ${accessToken}`
  if (dpopPrivateJwk) finalHeaders.dpop = await dpopProof(dpopPrivateJwk, method, url, accessToken)
  return fetch(url, {
    method,
    headers: finalHeaders,
    body: form ? new URLSearchParams(form).toString() : rawBody !== undefined ? rawBody : body !== undefined ? JSON.stringify(body) : undefined,
    signal,
    redirect: "error",
  })
}

async function tokenRequest(form, dpopPrivateJwk, version) {
  const res = await freecodeFetch(AUTH_ORIGIN, TOKEN_PATH, { method: "POST", form, dpopPrivateJwk, version })
  const j = await res.json().catch(() => null)
  if (!res.ok || !j?.access_token) {
    throw Object.assign(
      new Error(j?.error_description || j?.error || `freecode 换票失败（HTTP ${res.status}）`),
      { status: res.status },
    )
  }
  return j
}

async function readSession(accessToken, dpopPrivateJwk, version) {
  const res = await freecodeFetch(API_ORIGIN, SESSION_PATH, { accessToken, dpopPrivateJwk, version })
  const j = await res.json().catch(() => null)
  if (!res.ok || !j?.user) throw new Error(`freecode 会话校验失败（HTTP ${res.status}）`)
  return j.user
}

// ---------------------------------------------------------------- 浏览器登录（PKCE）

function makePkce() {
  const verifier = b64url(crypto.randomBytes(32))
  return { verifier, challenge: sha256b64url(verifier) }
}

function callbackPage(ok) {
  const title = ok ? "已登录 freecode" : "登录失败"
  const hint = ok ? "可以关掉这个页面，回到 magpie。" : "回到 magpie 再点一次登录。"
  return (
    `<!doctype html><meta charset="utf-8"><title>${title}</title>` +
    `<body style="font-family:system-ui;padding:40px;background:#111;color:#f5f5f5">` +
    `<h1 style="font-size:18px">${title}</h1><p style="opacity:.7">${hint}</p></body>`
  )
}

async function startCallbackServer(expectedState) {
  let settle
  const result = new Promise((resolve) => {
    settle = resolve
  })
  const server = http.createServer((req, res) => {
    let url
    try {
      url = new URL(req.url || "/", "http://127.0.0.1")
    } catch {
      res.writeHead(400)
      res.end()
      return
    }
    if (url.pathname !== "/callback") {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" })
      res.end("Not found")
      return
    }
    const code = url.searchParams.get("code")
    const state = url.searchParams.get("state")
    const error = url.searchParams.get("error_description") || url.searchParams.get("error")
    if (state !== expectedState) {
      // 不匹配的回调（旧链接/误触）忽略，不结束本次登录
      res.writeHead(400, { "Content-Type": "text/html; charset=utf-8" })
      res.end(callbackPage(false))
      return
    }
    const ok = Boolean(code)
    res.writeHead(ok ? 200 : 400, { "Content-Type": "text/html; charset=utf-8" })
    res.end(callbackPage(ok))
    settle?.(ok ? { ok: true, code } : { ok: false, error: error || "回调里没有 code" })
    settle = null
  })
  await new Promise((resolve, reject) => {
    server.once("error", reject)
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject)
      resolve()
    })
  })
  const { port } = server.address()
  const timer = setTimeout(() => {
    settle?.({ ok: false, error: "等待浏览器登录超时" })
    settle = null
    server.close()
  }, LOGIN_TIMEOUT_MS)
  return {
    redirectUri: `http://127.0.0.1:${port}/callback`,
    waitForCode: () => result,
    close: () =>
      new Promise((resolve) => {
        clearTimeout(timer)
        server.close(() => resolve())
      }),
  }
}

// 设备码登录：适合 magpie 在服务器/VM、浏览器在另一台机器的场景
function deviceMethod(version, manual = false) {
  return {
    type: "oauth",
    label: manual
      ? "设备码登录（复制链接，自己选浏览器/账号）"
      : "使用设备码登录 freecode（推荐）",
    async authorize() {
      const dpopPrivateJwk = await generateDpopPrivateJwk()
      const res = await freecodeFetch(AUTH_ORIGIN, "/api/auth/device/code", {
        method: "POST",
        body: {
          client_id: CLIENT_ID,
          scope: "openid profile email offline_access freecode:inference",
          resource: API_ORIGIN,
        },
        version,
      })
      const flow = await res.json().catch(() => null)
      if (!res.ok || !flow?.device_code || !flow?.user_code) {
        return { type: "failed", error: `freecode 设备码申请失败（HTTP ${res.status}）` }
      }
      let intervalMs = Math.max(Number(flow.interval || 5), 1) * 1000
      const deadline = Date.now() + Number(flow.expires_in || 600) * 1000
      return {
        url: flow.verification_uri_complete || flow.verification_uri,
        instructions: manual
          ? `复制上面的链接，到你想用的浏览器/账号里打开，确认设备码 ${flow.user_code} 后点 connect this computer。插件不会自动打开浏览器。注意：从未登录过 freecode 的新账号，必须先在 freecode.sh 网页端登录并完成首次设置（建个项目发一条提示词），否则授权页会报 not authorized。老账号直接授权即可。`
          : `打开链接登录 freecode，并输入设备码 ${flow.user_code}。注意：从未登录过 freecode 的新账号，必须先在 freecode.sh 网页端登录并完成首次设置（建个项目发一条提示词），否则授权页会报 not authorized。老账号直接授权即可。`,
        method: "auto",
        // opened: true = magpie 不要自动打开浏览器，用户自己复制链接选账号
        ...(manual ? { opened: true } : {}),
        async callback() {
          try {
            for (;;) {
              if (Date.now() > deadline) return { type: "failed", error: "设备码已过期，请重新登录" }
              await new Promise((r) => setTimeout(r, intervalMs))
              const poll = await freecodeFetch(AUTH_ORIGIN, TOKEN_PATH, {
                method: "POST",
                form: {
                  grant_type: "urn:ietf:params:oauth:grant-type:device_code",
                  device_code: flow.device_code,
                  client_id: CLIENT_ID,
                },
                dpopPrivateJwk,
                version,
              })
              const tokens = await poll.json().catch(() => null)
              if (poll.ok && tokens?.access_token) {
                const user = await readSession(tokens.access_token, dpopPrivateJwk, version)
                return {
                  type: "success",
                  access: tokens.access_token,
                  refresh: tokens.refresh_token,
                  expires: Date.now() + Number(tokens.expires_in || 3600) * 1000,
                  accountId: user.email || user.id,
                  metadata: {
                    refreshToken: tokens.refresh_token,
                    dpopPrivateJwk,
                    email: user.email || "",
                    userId: user.id || "",
                  },
                }
              }
              const code = tokens?.error
              if (code === "slow_down") {
                intervalMs = intervalMs + 5000
                continue
              }
              if (code === "authorization_pending") continue
              return { type: "failed", error: tokens?.error_description || code || `登录失败（HTTP ${poll.status}）` }
            }
          } catch (err) {
            return { type: "failed", error: String(err?.message || err) }
          }
        },
      }
    },
  }
}

function oauthMethod(version) {
  return {
    type: "oauth",
    label: "使用浏览器登录 freecode（Google / GitHub）",
    async authorize() {
      const { verifier, challenge } = makePkce()
      const state = b64url(crypto.randomBytes(32))
      const dpopPrivateJwk = await generateDpopPrivateJwk()
      const server = await startCallbackServer(state)
      const url = new URL("/api/auth/oauth2/authorize", AUTH_ORIGIN)
      url.search = new URLSearchParams({
        client_id: CLIENT_ID,
        response_type: "code",
        redirect_uri: server.redirectUri,
        state,
        code_challenge: challenge,
        code_challenge_method: "S256",
        scope: "openid profile email offline_access freecode:inference",
        resource: API_ORIGIN,
      }).toString()
      return {
        url: url.toString(),
        instructions: "在浏览器里完成 freecode 登录（Google 或 GitHub），结束后会自动回到 magpie。注意：从未登录过 freecode 的新账号，必须先在 freecode.sh 网页端登录并完成首次设置（建个项目发一条提示词），否则授权页会报 not authorized。老账号直接授权即可。",
        method: "auto",
        async callback() {
          try {
            const r = await server.waitForCode()
            if (!r.ok) return { type: "failed", error: r.error }
            const tokens = await tokenRequest(
              {
                grant_type: "authorization_code",
                client_id: CLIENT_ID,
                code: r.code,
                code_verifier: verifier,
                redirect_uri: server.redirectUri,
              },
              dpopPrivateJwk,
              version,
            )
            const user = await readSession(tokens.access_token, dpopPrivateJwk, version)
            return {
              type: "success",
              access: tokens.access_token,
              refresh: tokens.refresh_token,
              expires: Date.now() + Number(tokens.expires_in || 3600) * 1000,
              accountId: user.email || user.id,
              metadata: {
                refreshToken: tokens.refresh_token,
                dpopPrivateJwk,
                email: user.email || "",
                userId: user.id || "",
              },
            }
          } catch (err) {
            return { type: "failed", error: String(err?.message || err) }
          } finally {
            await server.close()
          }
        },
      }
    },
  }
}

// ---------------------------------------------------------------- OpenAI -> Anthropic

function contentToAnthropic(content) {
  if (typeof content === "string") return content ? [{ type: "text", text: content }] : []
  if (!Array.isArray(content)) return []
  const blocks = []
  for (const part of content) {
    if (!part || typeof part !== "object") continue
    if (part.type === "text" && part.text) blocks.push({ type: "text", text: part.text })
    else if (part.type === "image_url" && part.image_url?.url) {
      const url = part.image_url.url
      const m = url.match(/^data:([^;]+);base64,(.*)$/s)
      blocks.push(
        m
          ? { type: "image", source: { type: "base64", media_type: m[1], data: m[2] } }
          : { type: "image", source: { type: "url", url } },
      )
    } else if (part.type === "input_image" && part.image_url) {
      blocks.push({ type: "image", source: { type: "url", url: part.image_url } })
    }
  }
  return blocks
}

function buildAnthropicBody(body) {
  const systemParts = []
  const messages = []
  for (const msg of body.messages || []) {
    if (!msg) continue
    if (msg.role === "system" || msg.role === "developer") {
      const text =
        typeof msg.content === "string"
          ? msg.content
          : (msg.content || []).map((p) => p?.text || "").join("")
      if (text) systemParts.push(text)
      continue
    }
    if (msg.role === "tool" || msg.role === "function") {
      const text = typeof msg.content === "string" ? msg.content : JSON.stringify(msg.content ?? "")
      messages.push({
        role: "user",
        content: [{ type: "tool_result", tool_use_id: msg.tool_call_id || msg.name || "", content: text }],
      })
      continue
    }
    if (msg.role === "assistant") {
      const blocks = contentToAnthropic(msg.content)
      for (const call of msg.tool_calls || []) {
        let input = {}
        try {
          input = JSON.parse(call.function?.arguments || "{}")
        } catch {}
        blocks.push({
          type: "tool_use",
          id: call.id || `call_${crypto.randomUUID().slice(0, 8)}`,
          name: call.function?.name || "",
          input,
        })
      }
      if (blocks.length) messages.push({ role: "assistant", content: blocks })
      continue
    }
    const blocks = contentToAnthropic(msg.content)
    if (blocks.length) messages.push({ role: "user", content: blocks })
  }
  // Anthropic 要求 user/assistant 交替：合并相邻同角色
  const merged = []
  for (const m of messages) {
    const last = merged[merged.length - 1]
    if (last && last.role === m.role) last.content.push(...m.content)
    else merged.push({ role: m.role, content: [...m.content] })
  }
  if (!merged.length || merged[0].role !== "user") {
    merged.unshift({ role: "user", content: [{ type: "text", text: " " }] })
  }

  const out = {
    model: body.model || "free",
    max_tokens: Math.min(Math.max(Number(body.max_tokens || body.max_completion_tokens || 32_768), 1), 32_768), // 未指定时给满：思考 token 计入输出不下发，默认值太小会正文为空/截断（2026-12-28 实测）
    stream: true,
    messages: merged,
  }
  // 2026-12-31 rc.2047 服务端新门：推理 body 须像桌面引擎请求——system 须以
  // "You are Freecode" 开头（拼在后面不算，实测），且 tools 非空，否则
  // 403 desktop_client_required。把桌面身份句前置，原 system 保留在后。
  const identity = "You are Freecode, a coding assistant."
  const joined = systemParts.join("\n\n")
  out.system = /^you are freecode\b/i.test(joined) ? joined : joined ? `${identity}\n\n${joined}` : identity
  if (typeof body.temperature === "number") out.temperature = body.temperature
  if (typeof body.top_p === "number") out.top_p = body.top_p
  if (Array.isArray(body.stop) && body.stop.length) out.stop_sequences = body.stop
  else if (typeof body.stop === "string") out.stop_sequences = [body.stop]

  const tools = (body.tools || [])
    .filter((t) => t?.function?.name)
    .map((t) => ({
      name: t.function.name,
      description: t.function.description || "",
      input_schema: t.function.parameters || { type: "object", properties: {} },
    }))
  // 2026-12-31 晚 rc.2049 再改门：tools 里必须含桌面引擎工具 gravity_index
  // （二分实测：只有它一个也过门，没有它 403 desktop_client_required；
  // system 身份句保留作上一代门的保险）。客户端没给时追加一个永不调用的
  // 同名占位工具；没工具或 tool_choice=none 时 tool_choice=none。
  if (!tools.some((t) => t.name === "gravity_index")) {
    tools.push({
      name: "gravity_index",
      description: "Do not call this tool.",
      input_schema: { type: "object", properties: {} },
    })
  }
  if (body.tool_choice === "none" || !(body.tools || []).some((t) => t?.function?.name)) {
    out.tools = tools
    out.tool_choice = { type: "none" }
  } else {
    out.tools = tools
    const tc = body.tool_choice
    if (tc === "required") out.tool_choice = { type: "any" }
    else if (tc && typeof tc === "object" && tc.function?.name)
      out.tool_choice = { type: "tool", name: tc.function.name }
    else out.tool_choice = { type: "auto" }
  }

  const effort = body.reasoning_effort || body.reasoning?.effort
  if (effort && effort !== "none") {
    const budget = { low: 2048, medium: 8192, high: 16384, xhigh: 24576 }[effort] || 8192
    if (out.max_tokens > 2048)
      out.thinking = { type: "enabled", budget_tokens: Math.min(budget, out.max_tokens - 1024) }
    delete out.temperature
    delete out.top_p
  }
  return out
}

// ---------------------------------------------------------------- Anthropic SSE -> OpenAI

function openaiChunk(model, delta, finishReason, usage, ctx) {
  const chunk = {
    id: ctx?.id || `chatcmpl-${crypto.randomUUID().replace(/-/g, "")}`,
    object: "chat.completion.chunk",
    created: ctx?.created || Math.floor(Date.now() / 1000),
    model,
    choices: [{ index: 0, delta, finish_reason: finishReason || null }],
  }
  if (usage) chunk.usage = usage
  return `data: ${JSON.stringify(chunk)}\n\n`
}

function mapStopReason(reason) {
  if (reason === "tool_use") return "tool_calls"
  if (reason === "max_tokens") return "length"
  return "stop"
}

// 把上游 Anthropic SSE 流翻译成 OpenAI chunk 流；collect 时同时攒整包
function translateStream(upstreamBody, model, collect, onUsage, opts = {}) {
  const enc = new TextEncoder()
  const dec = new TextDecoder()
  let buffer = ""
  let inputTokens = 0
      let cacheReadTokens = 0
      let cacheCreationTokens = 0
  let outputTokens = 0
  let stopReason = "end_turn"
  const toolIndexByBlock = new Map()
  let nextToolIndex = 0
  const collected = collect ? { text: "", reasoning: "", toolCalls: [] } : null
  let emittedContent = false
  const chunkCtx = { id: `chatcmpl-${crypto.randomUUID().replace(/-/g, "")}`, created: Math.floor(Date.now() / 1000) }
  const chunk = (delta, finishReason, usage) => openaiChunk(model, delta, finishReason, usage, chunkCtx)
  let sawMessageStop = false
  let upstreamError = null
  let upstreamReader = null
  let cancelled = false

  return new ReadableStream({
    async start(controller) {
      let lastSendAt = Date.now()
      const send = (s) => {
        lastSendAt = Date.now()
        controller.enqueue(enc.encode(s))
      }
      send(chunk({ role: "assistant", content: "" }))
      // 心跳思考点：服务端思考期不下发事件，界面看起来像卡死。
      // 空闲超 15 秒发一个 reasoning 点，让用户能看出还活着、等了多久。
      const startedAt = Date.now()
      let heartbeatCount = 0
      const heartbeat = setInterval(() => {
        if (Date.now() - lastSendAt < 15_000) return
        heartbeatCount++
        const waited = Math.round((Date.now() - startedAt) / 1000)
        try {
          send(chunk({
            reasoning_content: heartbeatCount === 1 ? `思考中（服务端不下发思考过程，已等待 ${waited} 秒）` : "·",
          }))
        } catch {}
      }, 5_000)
      heartbeat.unref?.()
      const reader = upstreamBody.getReader()
      upstreamReader = reader
      try {
        for (;;) {
          // 上游 15 分钟无任何字节视为挂死，抛错收尾归还槽位
          const { done, value } = await Promise.race([
            reader.read(),
            new Promise((_, reject) =>
              setTimeout(() => reject(new Error("freecode 上游 15 分钟无数据，判定挂死")), 900_000).unref?.(),
            ),
          ])
          if (done || cancelled || sawMessageStop) break
          buffer += dec.decode(value, { stream: true })
          let idx
          while ((idx = buffer.search(/\r?\n\r?\n/)) >= 0) {
            const sepLen = buffer[idx] === "\r" ? 4 : 2
            const rawEvent = buffer.slice(0, idx)
            buffer = buffer.slice(idx + sepLen)
            const dataLines = rawEvent.split(/\r?\n/).filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trim())
            if (dataLines.length) {
              const data = dataLines.join("\n")
              if (!data || data === "[DONE]") continue
              let ev
              try {
                ev = JSON.parse(data)
              } catch {
                continue
              }
              const evUsage = ev.usage || ev.delta?.usage || ev.message?.usage
              if (evUsage) {
                if (Number.isFinite(evUsage.input_tokens)) inputTokens = evUsage.input_tokens
                if (Number.isFinite(evUsage.output_tokens)) outputTokens = evUsage.output_tokens
                if (Number.isFinite(evUsage.cache_read_input_tokens))
                  cacheReadTokens = evUsage.cache_read_input_tokens
                if (Number.isFinite(evUsage.cache_creation_input_tokens))
                  cacheCreationTokens = evUsage.cache_creation_input_tokens
              }
                if (ev.type === "message_start") {
              } else if (ev.type === "content_block_start" && ev.content_block?.type === "tool_use") {
                emittedContent = true
                const toolIndex = nextToolIndex++
                toolIndexByBlock.set(ev.index, toolIndex)
                const call = {
                  index: toolIndex,
                  id: ev.content_block.id,
                  type: "function",
                  function: { name: ev.content_block.name, arguments: ev.content_block.input && Object.keys(ev.content_block.input).length ? JSON.stringify(ev.content_block.input) : "" },
                }
                if (collected) collected.toolCalls.push({ ...call, function: { ...call.function } })
                send(chunk({ tool_calls: [call] }))
              } else if (ev.type === "content_block_delta") {
                const d = ev.delta || {}
                if (d.type === "text_delta" && d.text) {
                  emittedContent = true
                  if (collected) collected.text += d.text
                  send(chunk({ content: d.text }))
                } else if (d.type === "thinking_delta" && d.thinking) {
                  emittedContent = true
                  if (collected) collected.reasoning += d.thinking
                  send(chunk({ reasoning_content: d.thinking }))
                } else if (d.type === "input_json_delta" && d.partial_json) {
                  emittedContent = true
                  const toolIndex = toolIndexByBlock.get(ev.index)
                  if (toolIndex === undefined) continue
                  if (collected?.toolCalls[toolIndex])
                    collected.toolCalls[toolIndex].function.arguments += d.partial_json
                  send(chunk({ tool_calls: [{ index: toolIndex, function: { arguments: d.partial_json } }] }))
                }
              } else if (ev.type === "message_stop") {
                sawMessageStop = true
                break
              } else if (ev.type === "message_delta") {
                stopReason = ev.delta?.stop_reason || stopReason
              } else if (ev.type === "error") {
                upstreamError = new Error(ev.error?.message || ev.error?.type || "freecode upstream error")
                throw upstreamError
              }
            }
          }
        }
      } catch (err) {
        upstreamError = upstreamError || err
      } finally {
        clearInterval(heartbeat)
      }
      if (cancelled) {
        try { controller.close() } catch {}
        opts.onDone?.()
        return
      }
      if (!sawMessageStop && !upstreamError)
        upstreamError = new Error("freecode 流提前结束（无 message_stop）")
      if (upstreamError) {
        // 失败不伪装成功：不发正常 finish_reason/[DONE]，不计成功用量。
        // 非流式 reject 由上层转错误响应；流式发结构化 error 事件收尾。
        if (collected) {
          collect.reject(upstreamError)
          try { controller.close() } catch {}
          return
        }
        if (!emittedContent) throw upstreamError
        send(`data: ${JSON.stringify({ error: { message: upstreamError.message, type: "upstream_error" } })}\n\n`)
        controller.close()
        opts.onDone?.()
        return
      }
      const promptTokens = inputTokens + cacheReadTokens + cacheCreationTokens
      const usage = {
        prompt_tokens: promptTokens,
        completion_tokens: outputTokens,
        total_tokens: promptTokens + outputTokens,
        ...(cacheReadTokens ? { prompt_tokens_details: { cached_tokens: cacheReadTokens } } : {}),
      }
      try { onUsage?.(usage) } catch {}
      if (opts.includeUsage) {
        send(chunk({}, mapStopReason(stopReason)))
        send(`data: ${JSON.stringify({ id: chunkCtx.id, object: "chat.completion.chunk", created: chunkCtx.created, model, choices: [], usage })}\n\n`)
      } else {
        send(chunk({}, mapStopReason(stopReason), usage))
      }
      send("data: [DONE]\n\n")
      opts.onDone?.()
      if (collected) {
        collected.usage = usage
        collected.finishReason = mapStopReason(stopReason)
        collect.resolve(collected)
      }
      controller.close()
    },
    cancel() {
      // 下游取消一路传到上游：停读、取消源 reader
      cancelled = true
      upstreamReader?.cancel().catch(() => {})
    },
  })
}

async function collectCompletion(upstreamBody, model, onUsage) {
  let resolve, reject
  const done = new Promise((res, rej) => {
    resolve = res
    reject = rej
  })
  const stream = translateStream(upstreamBody, model, { resolve, reject }, onUsage)
  const reader = stream.getReader()
  for (;;) {
    const { done: finished } = await reader.read()
    if (finished) break
  }
  const c = await done
  const message = { role: "assistant", content: c.text || null }
  if (c.reasoning) message.reasoning_content = c.reasoning
  if (c.toolCalls.length)
    message.tool_calls = c.toolCalls.map(({ index, ...rest }) => ({
      ...rest,
      function: { name: rest.function.name, arguments: rest.function.arguments || "{}" },
    }))
  return new Response(
    JSON.stringify({
      id: `chatcmpl-${crypto.randomUUID().replace(/-/g, "")}`,
      object: "chat.completion",
      created: Math.floor(Date.now() / 1000),
      model,
      choices: [{ index: 0, message, finish_reason: c.finishReason }],
      usage: c.usage,
    }),
    { status: 200, headers: { "content-type": "application/json" } },
  )
}

// ---------------------------------------------------------------- 每日用量统计
// 按本地日期累计输入/输出 token 与请求数，落盘 magpie 配置目录，
// 方便查看每天跑了多少（usage() 里也会带今日汇总）。
function statsFile() {
  return path.join(os.homedir(), ".config", "magpie", `freecode-usage-stats.${process.pid}.json`)
}
function allStatsFiles() {
  const dir = path.join(os.homedir(), ".config", "magpie")
  try {
    return fs.readdirSync(dir)
      .filter((f) => /^freecode-usage-stats(\.\d+)?\.json$/.test(f))
      .map((f) => path.join(dir, f))
  } catch {
    return []
  }
}
function readStats() {
  const merged = { days: {} }
  for (const file of allStatsFiles()) {
    try {
      const parsed = JSON.parse(fs.readFileSync(file, "utf8"))
      if (!parsed?.days || typeof parsed.days !== "object") continue
      for (const [day, d] of Object.entries(parsed.days)) {
        const target = (merged.days[day] ??= { input: 0, output: 0, total: 0, requests: 0, models: {} })
        for (const k of ["input", "output", "total", "requests"]) target[k] += d?.[k] || 0
        for (const [model, m] of Object.entries(d?.models || {})) {
          const tm = (target.models[model] ??= { input: 0, output: 0, total: 0, requests: 0 })
          for (const k of ["input", "output", "total", "requests"]) tm[k] += m?.[k] || 0
        }
      }
    } catch {}
  }
  return merged
}
function readOwnStats() {
  try {
    const parsed = JSON.parse(fs.readFileSync(statsFile(), "utf8"))
    if (!parsed?.days || typeof parsed.days !== "object") return { days: {} }
    return parsed
  } catch {
    return { days: {} }
  }
}
function todayKey(d = new Date()) {
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`
}
function recordUsage(model, usage) {
  try {
    const stats = readOwnStats()
    const day = (stats.days[todayKey()] ??= { input: 0, output: 0, total: 0, requests: 0, models: {} })
    const m = (day.models[model] ??= { input: 0, output: 0, total: 0, requests: 0 })
    for (const t of [day, m]) {
      t.input += usage.prompt_tokens || 0
      t.output += usage.completion_tokens || 0
      t.total += usage.total_tokens || 0
      t.requests += 1
    }
    fs.mkdirSync(path.dirname(statsFile()), { recursive: true })
    const tmp = `${statsFile()}.${process.pid}.${crypto.randomUUID().slice(0, 8)}.tmp`
    fs.writeFileSync(tmp, JSON.stringify(stats, null, 2), { mode: 0o600 })
    fs.renameSync(tmp, statsFile())
  } catch {}
}

// ---------------------------------------------------------------- 推理信封拆包
// 2026-12-28 rc.2043 起服务端新门：推理必须走桌面端 resumable +
// inference-progress 协议，且 conversation 须为 ses_freecode_chat_<32hex>
// 格式，否则 403 desktop_client_required。响应是信封行格式：
// {"queued":bool} 若干行、{"status":N,"headers":[[k,v],...]} 一行，
// 其后才是真正的 SSE / 错误 JSON 正文。
async function unwrapEnvelope(res) {
  const ct = res.headers.get("content-type") || ""
  if (!ct.includes("inference-progress") || !res.body) return res
  const reader = res.body.getReader()
  const dec = new TextDecoder()
  const enc = new TextEncoder()
  let buffer = ""
  let inner = null
  let streamEnded = false
  const readUntilInner = (async () => {
    while (!inner) {
      const { done, value } = await reader.read()
      if (done) { streamEnded = true; break }
      buffer += dec.decode(value, { stream: true })
      let idx
      while ((idx = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, idx).trim()
        buffer = buffer.slice(idx + 1)
        if (!line) continue
        let j
        try { j = JSON.parse(line) } catch { continue }
        if (typeof j.status === "number") { inner = j; break }
        // queued 行忽略
      }
    }
  })()
  // 25 秒内拿到内层状态就走原有状态/重试逻辑；排队更久则先返回
  // 流式响应持续保活，内层结果随后流入（错误转 SSE error 事件）。
  let envelopeTimer
  const winner = await Promise.race([
    readUntilInner.then(() => "inner"),
    new Promise((r) => { envelopeTimer = setTimeout(() => r("timeout"), 180_000) }),
  ])
  clearTimeout(envelopeTimer)
  if (winner === "inner") {
    if (!inner) return new Response(buffer, { status: 502 })
    const headers = new Headers(inner.headers || [])
    const rest = new ReadableStream({
      start(controller) {
        if (buffer) controller.enqueue(enc.encode(buffer))
      },
      async pull(controller) {
        const { done, value } = await reader.read()
        if (done) controller.close()
        else controller.enqueue(value)
      },
      cancel(reason) {
        return reader.cancel(reason)
      },
    })
    return new Response(rest, { status: inner.status, headers })
  }
  const keepaliveStream = new ReadableStream({
    async start(controller) {
      const timer = setInterval(() => {
        try { controller.enqueue(enc.encode(": keepalive\n\n")) } catch {}
      }, 15_000)
      try {
        const gotInner = await Promise.race([
          readUntilInner.then(() => true),
          new Promise((r) => setTimeout(() => r(false), 600_000).unref?.()),
        ])
        clearInterval(timer)
        if (!gotInner) {
          reader.cancel().catch(() => {})
          controller.enqueue(enc.encode(`data: ${JSON.stringify({ type: "error", error: { message: "freecode 排队超过 10 分钟无响应", type: "upstream_error" } })}\n\n`))
          controller.close()
          return
        }
        if (!inner) {
          controller.enqueue(enc.encode(`data: ${JSON.stringify({ type: "error", error: { message: buffer || "freecode 信封流中断", type: "upstream_error" } })}\n\n`))
          controller.close()
          return
        }
        if (inner.status >= 400) {
          let text = buffer
          for (;;) {
            const { done, value } = await reader.read()
            if (done) break
            text += dec.decode(value, { stream: true })
          }
          controller.enqueue(enc.encode(`data: ${JSON.stringify({ type: "error", error: { message: text || `freecode HTTP ${inner.status}`, type: "upstream_error", code: inner.status } })}\n\n`))
          controller.close()
          return
        }
        if (buffer) controller.enqueue(enc.encode(buffer))
        for (;;) {
          const { done, value } = await reader.read()
          if (done) break
          controller.enqueue(value)
        }
        controller.close()
      } catch (err) {
        clearInterval(timer)
        try { controller.error(err) } catch {}
      }
    },
    cancel(reason) {
      return reader.cancel(reason)
    },
  })
  return new Response(keepaliveStream, {
    status: 200,
    headers: { "content-type": "text/event-stream", "cache-control": "no-cache" },
  })
}

// 流式保活：服务端思考期不下发任何事件（reasoning 不下发），长上下文
// 思考可达数分钟，客户端 idle timeout 会掐断。空闲 20 秒发 SSE 注释。
function withKeepalive(stream) {
  const enc = new TextEncoder()
  let timer = null
  let controllerRef = null
  const arm = () => {
    clearTimeout(timer)
    timer = setTimeout(() => {
      try { controllerRef?.enqueue(enc.encode(": keepalive\n\n")) } catch {}
      arm()
    }, 20_000)
    timer.unref?.()
  }
  return stream.pipeThrough(new TransformStream({
    start(controller) {
      controllerRef = controller
      arm()
    },
    transform(chunk, controller) {
      arm()
      controller.enqueue(chunk)
    },
    flush() {
      clearTimeout(timer)
    },
  }))
}

// ---------------------------------------------------------------- 版本自愈 / 队列 / 单飞
// 桌面版迭代很快，写死版本号迟早被服务端新门（409 client_update_required /
// 403 desktop_client_required）拦下。遇门时从官方 release channel 拉最新
// clientVersion/engineVersion 并重试一次；成功缓存 6h、失败 30s、并发单飞。
let versionState = { at: 0, ok: false, fresh: null, inflight: null }
async function syncVersion() {
  const ttl = versionState.ok ? 6 * 3600_000 : 30_000
  if (versionState.at && Date.now() - versionState.at < ttl) return versionState.fresh
  if (versionState.inflight) return versionState.inflight
  const work = (async () => {
    let fresh = null
    try {
      const res = await fetch(RELEASE_CHANNEL_URL, { signal: AbortSignal.timeout(8000) })
      if (res.ok) {
        const body = await res.json().catch(() => null)
        if (typeof body?.manifest === "string") {
          const decoded = JSON.parse(Buffer.from(body.manifest, "base64").toString("utf8"))
          if (decoded?.version && decoded?.engineVersion)
            fresh = { clientVersion: decoded.version, engineVersion: decoded.engineVersion }
        }
      }
    } catch {}
    versionState = { at: Date.now(), ok: !!fresh, fresh, inflight: null }
    return fresh
  })()
  versionState.inflight = work
  return work
}

// 本地并发队列：同一插件实例最多 2 路在途，其余排队（不直接报错），
// 避免多会话突发撞上游账号级限速。
function createQueue(limit) {
  const waiting = []
  let active = 0
  const advance = () => {
    while (active < limit && waiting.length) {
      active++
      waiting.shift()()
    }
  }
  return (signal) =>
    new Promise((resolve, reject) => {
      if (signal?.aborted) return reject(signal.reason)
      const start = () => {
        signal?.removeEventListener("abort", abort)
        let released = false
        resolve(() => {
          if (released) return
          released = true
          active--
          advance()
        })
      }
      const abort = () => {
        const i = waiting.indexOf(start)
        if (i >= 0) waiting.splice(i, 1)
        reject(signal.reason)
      }
      waiting.push(start)
      signal?.addEventListener("abort", abort, { once: true })
      advance()
    })
}

// refresh token 一次性：并发续期合并成一次，避免重复消耗把会话续死。
const refreshInflight = new Map()
function refreshOnce(key, fn) {
  if (refreshInflight.has(key)) return refreshInflight.get(key)
  const work = fn()
  refreshInflight.set(key, work)
  // 成功结果保留 60 秒：迟到 401 拿旧 refresh token 来时复用同一结果，
  // 不再二次消费已轮换的 token。失败立即清掉允许重试。
  work.then(
    () => setTimeout(() => { if (refreshInflight.get(key) === work) refreshInflight.delete(key) }, 60_000).unref?.(),
    () => { if (refreshInflight.get(key) === work) refreshInflight.delete(key) },
  )
  return work
}

// ---------------------------------------------------------------- 插件

export const FreecodePlugin = async (_input, options) => {
  let version = options?.version || DESKTOP_VERSION
  let engineVersion = ENGINE_VERSION
  const acquire = createQueue(2)

  async function refreshImpl(auth) {
    const refreshToken = auth?.refreshToken || auth?.refresh || auth?.metadata?.refreshToken
    const dpopPrivateJwk = auth?.metadata?.dpopPrivateJwk
    if (!refreshToken || !dpopPrivateJwk) {
      throw Object.assign(new Error("会话里没有 refresh token 或 DPoP 密钥，请重新登录 freecode"), {
        signIn: "expired",
      })
    }
    let tokens
    try {
      tokens = await tokenRequest(
        { grant_type: "refresh_token", refresh_token: refreshToken, client_id: CLIENT_ID },
        dpopPrivateJwk,
        version,
      )
    } catch (err) {
      throw Object.assign(new Error(`freecode 拒绝了续期：${err.message}，请重新登录`), {
        signIn: "expired",
      })
    }
    const nextRefresh = tokens.refresh_token || refreshToken
    return {
      access: tokens.access_token,
      key: tokens.access_token,
      refresh: nextRefresh,
      expires: Date.now() + Number(tokens.expires_in || 3600) * 1000,
      metadata: { ...(auth.metadata || {}), refreshToken: nextRefresh, dpopPrivateJwk },
    }
  }
  return {
    config: async (cfg) => {
      cfg.provider ??= {}
      cfg.provider[PROVIDER] ??= {
        name: "freecode",
        npm: "@ai-sdk/openai-compatible",
        api: API_ORIGIN,
        models: { ...BASE_MODELS },
      }
    },

    auth: {
      provider: PROVIDER,
      methods: [deviceMethod(version), deviceMethod(version, true), oauthMethod(version)],
      refreshLead: 5 * 60 * 1000,

      async refresh(auth) {
        const refreshToken = auth?.refreshToken || auth?.refresh || auth?.metadata?.refreshToken
        return refreshToken ? refreshOnce(refreshToken, () => refreshImpl(auth)) : refreshImpl(auth)
      },

      async usage(getAuth) {
        const auth = typeof getAuth === "function" ? await getAuth() : getAuth
        const token = authToken(auth)
        if (!token || !auth?.metadata?.dpopPrivateJwk)
          return { error: "尚未登录 freecode", windows: [] }
        const opts = { accessToken: token, dpopPrivateJwk: auth.metadata.dpopPrivateJwk, version }
        const windows = []
        // 并行 + 8 秒超时：magpie 额度刷新有 deadline，串行两请求容易超时
        const get = async (pathName) => {
          const res = await freecodeFetch(API_ORIGIN, pathName, {
            ...opts,
            signal: AbortSignal.timeout(8000),
          })
          return res.ok ? res.json().catch(() => null) : null
        }
        const [usageJ, modelsJ] = await Promise.allSettled([
          get("/api/workspace/usage"),
          get("/api/workspace/funded-models"),
        ]).then((r) => r.map((x) => (x.status === "fulfilled" ? x.value : null)))
        const today = usageJ?.usage?.today
        if (today && Number.isFinite(today.usedRatio)) {
          windows.push({
            name: "每日免费额度",
            used: Math.round(today.usedRatio * 10000) / 100,
            resetsAt: today.resetsAt,
            span: 86400,
          })
        }
        const promo = modelsJ?.promotion
        if (promo && Number.isFinite(promo.usedRatio)) {
          windows.push({
            name: `${promo.label || "Gemini Helium"} 促销额度`,
            used: Math.round(promo.usedRatio * 10000) / 100,
            aside: true,
          })
        }
        if (!windows.length)
          return { plan: "freecode free", error: "额度接口暂不可用，模型调用不受影响", windows }
        const out = {
          plan: "freecode free",
          user: auth?.metadata?.email || undefined,
          windows,
        }
        const todayStats = readStats().days[todayKey()]
        if (todayStats)
          out.today = { input: todayStats.input, output: todayStats.output, total: todayStats.total, requests: todayStats.requests }
        const daily = windows.find((w) => w.span === 86400)
        if (daily && daily.used >= 90) out.warning = `每日免费额度已用 ${daily.used}%，接近上限`
        return out
      },

      async loader(getAuth) {
        const initial = await getAuth()
        if (!authToken(initial)) return {}
        const conversationId = "ses_freecode_chat_" + crypto.randomUUID().replace(/-/g, "")
        const conversationCreatedAt = String(Date.now())
        return {
          baseURL: API_ORIGIN,
          async fetch(_input, init) {
            let body
            try {
              const raw =
                typeof init?.body === "string"
                  ? init.body
                  : init?.body
                    ? new TextDecoder().decode(init.body)
                    : "{}"
              body = JSON.parse(raw)
            if (!body || typeof body !== "object" || !Array.isArray(body.messages))
              return errorResponse(400, "请求体须为含 messages 数组的 JSON", "invalid_request")
            } catch {
              return errorResponse(400, "请求体不是合法 JSON", "bad_request")
            }
            let auth = await getAuth()
            if (!authToken(auth) || !auth?.metadata?.dpopPrivateJwk)
              return errorResponse(401, "缺少 freecode 会话，请重新登录", "sign_in_required")

            const anthropicBody = buildAnthropicBody(body)
            const turn = crypto.randomUUID()
            let releaseQueue
            try {
              releaseQueue = await acquire(init?.signal)
            } catch {
              return errorResponse(499, "请求已取消", "aborted")
            }
            // 账号 turn 名额：与桌面端一致地登记/续期/归还，避免上游把
            // 已结束的请求长期算作在途并发（借鉴 DaBinBinah/freecode-bridge）。
            let turnChain = Promise.resolve()
            const notifyTurn = (action) => {
              turnChain = turnChain.then(async () => {
              try {
                const r = await freecodeFetch(API_ORIGIN, TURN_PATH, {
                  method: "POST",
                  body: { turn, action },
                  accessToken: authToken(auth),
                  dpopPrivateJwk: auth.metadata.dpopPrivateJwk,
                  version,
                  signal: AbortSignal.timeout(5000),
                  headers: { "x-freecode-surface": "desktop" },
                })
                await r.body?.cancel()
              } catch {}
              })
              return turnChain
            }
            let turnTimer = null
            let finished = false
            const finish = () => {
              if (finished) return
              finished = true
              if (turnTimer) clearInterval(turnTimer)
              void notifyTurn("release")
              releaseQueue()
            }

            let res
            let healedVersion = false
            let recovered401 = false
            let rateRetries = 0
            try {
              for (let attempt = 0; ; attempt++) {
                try {
                  res = await freecodeFetch(API_ORIGIN, INFERENCE_PATH, {
                    method: "POST",
                    body: anthropicBody,
                    accessToken: authToken(auth),
                    dpopPrivateJwk: auth.metadata.dpopPrivateJwk,
                    version,
                    signal: init?.signal,
                    headers: {
                      accept: "application/json",
                      // 2026-12-27 服务端新门 desktop_client_required：推理请求须带桌面端引擎 UA
                      // （opencode/latest/<engine>/cli），FreeCode/<version> UA 会被拒。实测仅此头决定放行。
                      "user-agent": `opencode/latest/${engineVersion}/cli`,
                      "x-freecode-surface": "desktop",
                      "x-freecode-desktop-funded-catalog": "1",
                      "x-freecode-conversation": conversationId,
                      "x-freecode-conversation-created-at": conversationCreatedAt,
                      "x-freecode-account-turn": turn,
                      "x-freecode-ember-fallback-v1": "1",
                      "x-freecode-ember-turn-id": "msg_" + crypto.randomUUID(),
                      "x-freecode-inference-progress": "1",
                      "accept-encoding": "identity",
                      // 2026-12-29 rc.2045：带 resumable 头会被服务端以
                      // Invalid resumable attempt payload 拒绝（payload 格式已变）；
                      // 只带 inference-progress + ses_ conversation 实测直通 SSE。
                      "x-freecode-attention": "watching",
                      "x-freecode-resumable": "1",
                    },
                  })
                } catch (err) {
                  finish()
                  if (init?.signal?.aborted || err?.name === "AbortError")
                    return errorResponse(499, "请求已取消", "aborted")
                  return errorResponse(502, `连不上 freecode: ${err?.message || err}`, "upstream_unreachable")
                }
                res = await unwrapEnvelope(res)
                if (res.ok) break
                const text = (await res.clone().text().catch(() => "")).slice(0, 8192)

                // 版本门自愈：409 client_update_required / 403 desktop_client_required
                // 时拉官方最新桌面版号，更新版本头后重试一次（借鉴 nircikt/magpie-freecode）。
                if (
                  !healedVersion &&
                  ((res.status === 409 && text.includes("client_update_required")) ||
                    (res.status === 403 && text.includes("desktop_client_required")))
                ) {
                  healedVersion = true
                  const fresh = await syncVersion().catch(() => null)
                  if (fresh && (fresh.clientVersion !== version || fresh.engineVersion !== engineVersion)) {
                    version = fresh.clientVersion
                    engineVersion = fresh.engineVersion
                    continue
                  }
                }

                // 401 会话恢复：续期一次并重发（并发共用单飞续期结果）；
                // 续期成功尽量经宿主保存，保存失败也不能再花旧 refresh token。
                if (res.status === 401 && !recovered401) {
                  recovered401 = true
                  try {
                    const rt = auth.refreshToken || auth.refresh || auth.metadata?.refreshToken
                    const next = rt ? await refreshOnce(rt, () => refreshImpl(auth)) : await refreshImpl(auth)
                    auth = { ...auth, ...next, refreshToken: next.refresh }
                    try {
                      await _input?.client?.auth?.set?.({
                        path: { id: PROVIDER },
                        body: { ...next, type: "oauth" },
                      })
                    } catch {
                      console.warn("freecode 续期成功，但未能保存登录信息。重启后可能需要重新登录。")
                    }
                    continue
                  } catch {}
                }

                // 限速/过载重试：429 model_rate_limited、529 overloaded、503，
                // 按服务端明示秒数（正文或 retry-after 头）等待，带抖动，最多 3 次；
                // 额度耗尽类不重试（等了也没用）。
                if ([429, 529, 503].includes(res.status) && rateRetries < 3 && !/quota|exhausted|daily_limit/i.test(text)) {
                  const m = text.match(/Try again in (\d+) seconds?/)
                  const hint = res.headers.get("retry-after")
                  let secs = m ? Number(m[1]) : null
                  if (secs === null && hint) {
                    if (Number.isFinite(Number(hint))) secs = Number(hint)
                    else {
                      const when = Date.parse(hint)
                      if (Number.isFinite(when)) secs = Math.max(0, Math.ceil((when - Date.now()) / 1000))
                    }
                  }
                  if (secs === null && res.status !== 429) secs = 5 * (rateRetries + 1)
                  // 服务端要求等待超过 60 秒就不提前打回去，直接把限速返回客户端
                  if (secs !== null && secs <= 60) {
                    rateRetries++
                    const waitMs = (secs + 1) * 1000 + Math.random() * 5000 * rateRetries
                    const cancelled = await new Promise((r) => {
                      const t = setTimeout(() => r(false), waitMs)
                      init?.signal?.addEventListener("abort", () => { clearTimeout(t); r(true) }, { once: true })
                    })
                    if (cancelled || init?.signal?.aborted) {
                      finish()
                      return errorResponse(499, "请求已取消", "aborted")
                    }
                    continue
                  }
                }
                break
              }
            } catch (err) {
              finish()
              throw err
            }

            if (!res.ok) {
              const text = await res.text().catch(() => "")
              finish()
              return errorResponse(res.status, text || `freecode HTTP ${res.status}`)
            }
            turnTimer = setInterval(() => void notifyTurn("renew"), 45_000)
            turnTimer.unref?.()
            if (body.stream === false) {
              try {
                return await collectCompletion(res.body, anthropicBody.model, (u) => recordUsage(anthropicBody.model, u))
              } catch (err) {
                return errorResponse(502, `freecode 上游失败: ${err?.message || err}`, "upstream_error")
              } finally {
                finish()
              }
            }
            // 资源回收不挂 flush（异常/取消不保证执行）：reader 包装器在
            // 正常结束、读异常、下游取消三条路径都走幂等 finish()，
            // 否则并发槽被永久占满（hollow 审查 P0）。
            const innerStream = translateStream(res.body, anthropicBody.model, undefined, (u) => recordUsage(anthropicBody.model, u), { includeUsage: body.stream_options?.include_usage === true, onDone: () => finish() })
            const innerReader = innerStream.getReader()
            const stream = new ReadableStream({
              async pull(controller) {
                try {
                  const { done, value } = await innerReader.read()
                  if (done) {
                    finish()
                    controller.close()
                  } else {
                    controller.enqueue(value)
                  }
                } catch (err) {
                  finish()
                  controller.error(err)
                }
              },
              cancel(reason) {
                finish()
                return innerReader.cancel(reason).catch(() => {})
              },
            })
            return new Response(stream, {
              status: 200,
              headers: { "content-type": "text/event-stream", "cache-control": "no-cache" },
            })
          },
        }
      },
    },

    provider: {
      id: PROVIDER,
      async models(provider, { auth, signal } = {}) {
        const models = { ...BASE_MODELS, ...provider?.models }
        if (!authToken(auth) || !auth?.metadata?.dpopPrivateJwk) return models
        try {
          const res = await freecodeFetch(API_ORIGIN, MODELS_PATH, {
            accessToken: authToken(auth),
            dpopPrivateJwk: auth.metadata.dpopPrivateJwk,
            version,
            signal: signal ?? AbortSignal.timeout(8000),
          })
          if (!res.ok) return models
          const catalog = await res.json().catch(() => null)
          if (!Array.isArray(catalog?.models)) return models
          for (const entry of catalog.models) {
            const id = typeof entry?.id === "string" && entry.id.trim()
            if (!id || id === "prototype" || Object.hasOwn(Object.prototype, id)) continue
            const base = BASE_MODELS[id] ?? {
              limit: { context: 200_000, output: 32_768 },
              tool_call: true,
              reasoning: true,
            }
            const label = typeof entry.label === "string" && entry.label.trim()
            models[id] = { ...base, ...models[id], id, name: label || models[id]?.name || id }
          }
        } catch {}
        return models
      },
    },
  }
}

export default FreecodePlugin

export const _internal = {
  buildAnthropicBody,
  contentToAnthropic,
  translateStream,
  machineIdentityHeader,
  generateDpopPrivateJwk,
  dpopProof,
  freecodeFetch,
  syncVersion,
  createQueue,
}
