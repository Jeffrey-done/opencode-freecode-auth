// 一次性登录：走插件的设备码方法，把结果按 magpie plugin-auth.json 格式落盘。
// 绕开 `magpie plugin login` 的交互式选择（在无头环境会卡审批）。
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { FreecodePlugin } from "./index.mjs"

const plugin = await FreecodePlugin()
const method = plugin.auth.methods[0]
const auth = await method.authorize()
if (auth.type === "failed") {
  console.error("authorize failed:", auth.error)
  process.exit(1)
}
fs.writeFileSync(
  path.join(import.meta.dirname, "login-url.txt"),
  `${auth.url}\n${auth.instructions}\n`,
  { mode: 0o600 },
)
console.log("verification url written, waiting for authorization…")
const result = await auth.callback()
if (result.type !== "success") {
  console.error("login failed:", result.error)
  process.exit(1)
}
const authFile = path.join(os.homedir(), ".config", "magpie", "plugin-auth.json")
const existing = JSON.parse(fs.readFileSync(authFile, "utf8"))
fs.copyFileSync(authFile, `${authFile}.bak-freecode`)
existing.freecode = {
  type: "oauth",
  refresh: result.refresh,
  access: result.access,
  expires: result.expires,
  accountId: result.accountId,
  metadata: result.metadata,
}
fs.writeFileSync(authFile, JSON.stringify(existing, null, 2), { mode: 0o600 })
console.log("signed in as", result.accountId)
