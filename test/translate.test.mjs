import assert from "node:assert"
import { _internal } from "../index.mjs"

// OpenAI -> Anthropic
const body = _internal.buildAnthropicBody({
  model: "free",
  max_tokens: 4096,
  messages: [
    { role: "system", content: "be brief" },
    { role: "user", content: "hi" },
    {
      role: "assistant",
      content: "",
      tool_calls: [{ id: "call_1", type: "function", function: { name: "read", arguments: '{"path":"a.txt"}' } }],
    },
    { role: "tool", tool_call_id: "call_1", content: "file body" },
    { role: "user", content: "thanks" },
  ],
  tools: [{ type: "function", function: { name: "read", description: "read file", parameters: { type: "object" } } }],
})
assert.equal(body.model, "free")
assert.equal(body.system, "You are Freecode, a coding assistant.\n\nbe brief")
assert.equal(body.messages[0].role, "user")
assert.equal(body.messages[1].content[0].type, "tool_use")
assert.deepEqual(body.messages[1].content[0].input, { path: "a.txt" })
// tool_result 与后续 user 合并
assert.equal(body.messages[2].content[0].type, "tool_result")
assert.equal(body.messages[2].content[1].text, "thanks")
assert.equal(body.tools[0].input_schema.type, "object")

// rc.2047 新门：无 system / 无 tools 时注入桌面身份句与占位工具
const bare = _internal.buildAnthropicBody({
  model: "free",
  messages: [{ role: "user", content: "hi" }],
})
assert.equal(bare.system, "You are Freecode, a coding assistant.")
assert.equal(bare.tools[0].name, "gravity_index")
assert.deepEqual(bare.tool_choice, { type: "none" })

// Anthropic SSE -> OpenAI chunks
const sse = [
  'event: message_start\ndata: {"type":"message_start","message":{"usage":{"input_tokens":10}}}',
  'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"hmm"}}',
  'event: content_block_delta\ndata: {"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"hello"}}',
  'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}',
  'event: message_stop\ndata: {"type":"message_stop"}',
].join("\n\n") + "\n\n"
const upstream = new Response(sse).body
const out = await new Response(_internal.translateStream(upstream, "free")).text()
assert.match(out, /"reasoning_content":"hmm"/)
assert.match(out, /"content":"hello"/)
assert.match(out, /"finish_reason":"stop"/)
assert.match(out, /"total_tokens":15/)
assert.match(out, /\[DONE\]/)

// DPoP proof 形状
const jwk = await _internal.generateDpopPrivateJwk()
const proof = await _internal.dpopProof(jwk, "POST", "https://api.freecode.sh/x", "token123")
const [h, p] = proof.split(".").slice(0, 2).map((s) => JSON.parse(Buffer.from(s, "base64url").toString()))
assert.equal(h.typ, "dpop+jwt")
assert.equal(h.alg, "ES256")
assert.equal(p.htm, "POST")
assert.equal(p.htu, "https://api.freecode.sh/x")
assert.ok(p.ath)

// 机器指纹可生成且稳定
const id1 = await _internal.machineIdentityHeader()
const payload = JSON.parse(Buffer.from(id1, "base64url").toString())
assert.equal(payload.v, 1)
assert.match(payload.f, /^[A-Za-z0-9_-]{43}$/)
assert.ok(["strong", "medium", "weak"].includes(payload.q))
console.log("machine identity quality:", payload.q)

console.log("all tests passed")
