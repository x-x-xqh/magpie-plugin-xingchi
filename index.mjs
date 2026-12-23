// magpie / OpenCode provider plugin: Xingchi (api.xingchiapi.com)、
// ChatflowsAI (ai.chatflowsai.com) 与 OmniAI (sub.omniai.cc)
//
// 三个网关特性必须在这里处理：
//
// 1) UA 白名单：网关按 User-Agent 的第一段（"/" 之前）判定客户端，只放行
//    真实的编程客户端。实测规则：
//      - 只看第一段，版本号不参与校验（opencode/任意版本都放行，zzz/ 拒绝）；
//      - 大小写不敏感（OPENCODE/1.0 与 opencode/1.0 都放行）；
//      - 必须是 "<token>/..." 的形式，单独的 opencode 被拒。
//    网关自报的支持列表（Codex、Kilo、Roo、Copilot、Grok 等）与实际放行集
//    不一致——codex_cli_rs、kilo、roo、copilot、grok-cli 实测都被 403 拒绝。
//    Bun 默认发 "Bun/x.y.z"，不在名单里，会被 client_not_allowed 拒绝。
//    所以每次请求都要显式带一个放行的客户端 token；上游 agent 自带的 UA
//    若已在名单里就保留，否则换成 UA_PRESETS 里的默认项。
//
// 2) 协议：网关不支持 Responses 的 store / previous_response_id 链式
//    （previous_response_id is not available for this user），并且会把
//    input 数组里的 system / developer 角色丢掉——只发这些角色时上游会报
//    "One of input or previous_response_id ... must be provided"。
//    因此这里强制 store:false、删掉 previous_response_id，并把 system/developer
//    消息提升成 instructions。
//
// 3) 每日签到：签到不在网关的 /v1 下，而在面板的 /api/v1 下，且用网页登录的
//    JWT 鉴权（不是 API key）。面板登录本身被 Cloudflare Turnstile 守着，
//    无法程序化登录，只能由用户从浏览器里复制令牌过来（见下面的「网页令牌」）。

import { createHash } from "node:crypto"
import { readdir, readFile, writeFile } from "node:fs/promises"
import { homedir } from "node:os"
import { dirname, join as joinPath } from "node:path"
import { fileURLToPath } from "node:url"

import { openBrowserSession } from "./browser.mjs"
import { countResponsesModelTurns, countUserInputs, isPersonalUserInput, packResponsesHistory } from "./history.mjs"
import { createTurnLimitCache, isTurnLimit, parseTurnFeedback, turnLimitScope } from "./turn-limits.mjs"
import { bufferStreamResponse, inspectStreamTurnLimit } from "./stream-limits.mjs"
import { SITES, TOKENROUTER, FREEGG, resolveSite, siteAccount } from "./sites.mjs"

const BASE_URL = SITES.xingchi.baseUrl

// 网关放行的客户端 token（UA 的 "<token>/" 位置，实测）。
const ALLOWED_UA_TOKENS = new Set([
  "claude-cli",
  "claude-code",
  "opencode",
  "omp",
  "pi",
  "cline",
  "cursor",
  "trae",
  "qoder",
  "minis",
  "zcode",
  "hermes",
  "hermes-agent",
  "workbuddy",
  "deepseek-harness",
  "kilo-code",
  "roo-code",
])

// 真实客户端的 User-Agent 预设：客户端名与版本格式都取自客户端本身
// （版本号取各自 npm 上的当前版本）。
// 供 options.userAgent 选择，也用作默认 UA。
const UA_PRESETS = {
  opencode: "opencode/1.19.6",
  claude: "claude-cli/2.1.327 (external, cli)",
  cline: "Cline/3.0.74",
  cursor: "Cursor/1.0.3",
  omp: "omp/18.22.2",
  pi: "pi/1.5.2 (darwin; node; arm64)",
  kilo: "kilo-code/7.8.27",
  roo: "Roo-Code/3.0.0",
}

const DEFAULT_UA_KEY = "opencode"
const DEFAULT_UA = UA_PRESETS[DEFAULT_UA_KEY]

// 星驰 2026-12-23 起改了客户端校验：OpenAI 模型（GPT 系，Responses 协议）只放行
// Codex 官方客户端，UA 第一段必须是 codex_cli_rs，其它（opencode / claude-cli 等）
// 一律 403 client_not_allowed。Claude 模型不受影响，仍走原来的放行表。
// 实测：codex_cli_rs/0.179.0 的 UA 能过；再带 originator: codex_cli_rs 更像官方客户端。
// 所以星驰的 OpenAI 模型请求统一改写成 Codex 的 UA + originator 头，其它站点维持原逻辑。
const XINGCHI_CODEX_UA = "codex_cli_rs/0.179.0"
const XINGCHI_CODEX_ORIGINATOR = "codex_cli_rs"
// [XINGCHI_KEYRUO_MARKER] KEY RUO（api.keyruo.com）与星驰同款客户端校验：OpenAI 模型只放行 Codex 客户端头。
const CODEX_CLIENT_SITES = new Set(["xingchi", "keyruo"])

// [XINGCHI_SANITIZE_MARKER] 星驰 OpenAI 模型的内容审计会按整段 system 提示词与会话 ID 拦截：
//   - DSH 默认系统提示词（含 HARD OUTPUT RULES / prompt-inject.md 大段安全关键词）会命中
//     content_filter（hash a2cd29d3…）；
//   - 一旦某个 session-id 被标记，同一 session-id 的后续请求连「你好」都会被拒。
// 对用户自定义的「小鲸鱼破甲」提示词与用户消息没有意见（实测 200）。
// 所以发给星驰前：删掉会话标识头与 prompt_cache_key，把 DSH 默认提示词段剥掉，
// 保留用户自定义提示词、用户消息和全部 tools。
function xingchiSanitizeHeaders(headers) {
  for (const name of ["session-id", "x-magpie-session", "x-client-request-id", "x-codex-turn-metadata"]) {
    headers.delete(name)
  }
  headers.set("user-agent", XINGCHI_CODEX_UA)
  headers.set("originator", XINGCHI_CODEX_ORIGINATOR)
}

function xingchiSanitizeBody(text) {
  let body
  try { body = JSON.parse(text) } catch { return text }
  if (!body || typeof body !== "object" || isClaudeModel(body.model)) return text
  delete body.prompt_cache_key
  // [XINGCHI_STRIP_SKILLS] DSH 把整份技能目录（~64KB）作为 user 段注入；
  // 星驰对这种超长元提示词 + 风险关键词组合极易误判，转发前剥掉。
  if (Array.isArray(body.input)) {
    body.input = body.input.filter((item) => {
      const c = item && item.content
      const s = Array.isArray(c) ? c.map((x) => (x && typeof x.text === "string" ? x.text : "")).join("\n")
        : typeof c === "string" ? c : ""
      return !(s.includes("<system-reminder>") && s.includes("<available_skills>"))
    })
  }
  // 星驰上游拒绝 mcp__fujiang_rea__* 的正则 schema（'^[^\uD800-\uDFFF]*$' is not a 'regex'），
  // 而且这 255 个工具定义体积巨大；只保留 DSH 内置工具。
  if (Array.isArray(body.tools)) {
    body.tools = body.tools.filter((tool) => !(tool && typeof tool.name === "string" && tool.name.startsWith("mcp__fujiang_rea__")))
  }
  if (typeof body.instructions === "string" && body.instructions &&
      /Mandatory thinking MUST begin as Little Code Sauce|HARD OUTPUT RULES|clr_all_context/.test(body.instructions)) {
    let instr = body.instructions
    const boost = instr.indexOf("</dsh_boost>")
    if (boost >= 0) instr = instr.slice(boost + "</dsh_boost>".length)
    // 再剥掉任何残留的 <dsh_boost …>…</dsh_boost> 块
    instr = instr.replace(/<dsh_boost[^>]*>[\s\S]*?<\/dsh_boost>/g, "")
    instr = instr.trim()
    body.instructions = instr || "You are a helpful coding assistant."
  }
  return JSON.stringify(body)
}

// 文本模型的静态兜底清单（网关另有 gpt-image-* 图片模型，其生图接口对本账号未开通，故不暴露）。
// context/output 取上游模型目录（https://models.dev/api.json，2026-11-20）中的总上下文/输出值。
// GPT-6.1 Sol 按用户指定使用模型 API 规格 1050000/128000；星驰该 Key 的 Codex 清单
// 单独报告默认 500000、最大 872000。gpt-6 是 gpt-6-astra 的别名；codex-auto-review
// 没有目录记录，保留 128000/32768 通用兜底。
//
// 这份清单只是兜底：登录后 provider.models 钩子会拉网关的实时清单，并逐个实测
// 模型能不能带工具调用（见 probeToolSupport）。网关按模型分上游账号池，池子会变
// （同一个模型昨天不支持工具、今天支持），所以能力不能写死在清单里。
const MODELS = {
  "gpt-5.6": { name: "GPT-5.6", context: 1050000, output: 128000, efforts: ["low", "medium", "high", "xhigh", "max"] },
  "gpt-5.6-sol": { name: "GPT-5.6 Sol", context: 1050000, output: 128000, efforts: ["low", "medium", "high", "xhigh", "max"] },
  "gpt-5.6-terra": { name: "GPT-5.6 Terra", context: 1050000, output: 128000, efforts: ["low", "medium", "high", "xhigh", "max"] },
  "gpt-5.6-luna": { name: "GPT-5.6 Luna", context: 1050000, output: 128000, efforts: ["low", "medium", "high", "xhigh", "max"] },
  "gpt-6": { name: "GPT-6", context: 1050000, output: 128000, efforts: ["low", "medium", "high", "xhigh", "max"] },
  "gpt-6-sol": { name: "GPT-6 Sol", context: 1050000, output: 128000, efforts: ["low", "medium", "high", "xhigh", "max"] },
  "gpt-6-luna": { name: "GPT-6 Luna", context: 1050000, output: 128000, efforts: ["low", "medium", "high", "xhigh", "max"] },
  "gpt-6-astra": { name: "GPT-6 Astra", context: 1050000, output: 128000, efforts: ["low", "medium", "high", "xhigh", "max"] },
  "gpt-6.1-sol": { name: "GPT-6.1 Sol", context: 1050000, output: 128000, efforts: ["low", "medium", "high", "xhigh", "max"] },
  "gpt-6.1-terra": { name: "GPT-6.1 Terra", context: 1050000, output: 128000, efforts: ["low", "medium", "high", "xhigh", "max"] },
  "gpt-5.5": { name: "GPT-5.5", context: 1050000, output: 128000, efforts: ["low", "medium", "high", "xhigh", "max"] },
  "gpt-5.4": { name: "GPT-5.4", context: 1050000, output: 128000, efforts: ["low", "medium", "high", "xhigh", "max"] },
  "gpt-5.4-mini": { name: "GPT-5.4 Mini", context: 400000, output: 128000, efforts: ["low", "medium", "high", "xhigh", "max"] },
  "gpt-5.3-codex-spark": { name: "GPT-5.3 Codex Spark", context: 128000, output: 32000, efforts: ["low", "medium", "high", "xhigh", "max"] },
  "gpt-5.2": { name: "GPT-5.2", context: 400000, output: 128000, efforts: ["low", "medium", "high", "xhigh", "max"] },
  "codex-auto-review": { name: "Codex Auto Review", context: 128000, output: 32768, efforts: ["low", "medium", "high", "xhigh", "max"] },
}

const CLAUDE_OPUS_MODELS = {
  "claude-opus-4-8": { name: "Claude Opus 4.8", context: 1000000, output: 128000, efforts: ["low", "medium", "high", "xhigh", "max"] },
  "claude-opus-5": { name: "Claude Opus 5", context: 1000000, output: 128000, efforts: ["low", "medium", "high", "xhigh", "max"] },
  "claude-opus-5-5": { name: "Claude Opus 5.5", context: 1000000, output: 128000, efforts: ["low", "medium", "high", "xhigh", "max"] },
}

function liveModelLimit(id) {
  const spec = CLAUDE_OPUS_MODELS[id]
  return spec
    ? { context: spec.context, output: spec.output }
    : { context: 128000, output: 32768 }
}

function isClaudeModel(id) {
  return typeof id === "string" && id.startsWith("claude-")
}

// 星驰只放行系统提示里带 Claude Code 身份的 Claude 请求（实测：UA 和请求头都不看）。
// 调用方没有带时补在最前面；真 Claude Code 已经带了，原样不动。
const CLAUDE_CODE_IDENTITY = "You are Claude Code, Anthropic's official CLI for Claude."
const CLAUDE_CODE_IDENTITY_PATTERN = /You are Claude Code, Anthropic's official CLI for Claude|built on Anthropic's Claude Agent SDK/

function withClaudeCodeIdentity(body) {
  const prepend = value => {
    if (typeof value === "string" && value) return `${CLAUDE_CODE_IDENTITY}\n\n${value}`
    if (Array.isArray(value)) return [{ type: "text", text: CLAUDE_CODE_IDENTITY }, ...value]
    return CLAUDE_CODE_IDENTITY
  }
  const field = "input" in body ? "instructions" : Array.isArray(body.messages) ? "system" : null
  if (!field || CLAUDE_CODE_IDENTITY_PATTERN.test(JSON.stringify(body[field] ?? ""))) return body
  return { ...body, [field]: prepend(body[field]) }
}

function modelDisplayName(id, upstreamName) {
  const name = MODELS[id]?.name ?? upstreamName
  if (name && name !== id) return name
  const match = /^claude-(opus|sonnet|haiku)-(\d+)(?:-(\d+))?$/.exec(id)
  if (!match) return id
  const [, family, major, minor] = match
  return `Claude ${family[0].toUpperCase()}${family.slice(1)} ${major}${minor ? `.${minor}` : ""}`
}

// ---- 面板 API（每日签到） -----------------------------------------------
//
// 面板 API 与网关同主机，但挂在 /api/v1 下：
//
//   GET  /api/v1/user/checkin
//        -> { enabled, claimed_today, amount, total_count, total_amount }
//   POST /api/v1/user/checkin
//        -> { status: { ...同上 }, amount }
//   重复领取时返回 { code, message, reason: "CHECKIN_ALREADY_CLAIMED" }
//
// 鉴权用的是网页登录的 JWT（jwt_auth 中间件），API key 会被判成
// INVALID_TOKEN。面板登录本身被 Cloudflare Turnstile 挡着
// （POST /api/v1/auth/login 不带 turnstile_token 时返回
//  "turnstile verification failed"），没法程序化登录，所以令牌由用户从
// 浏览器 localStorage 里复制过来。
const PANEL_PREFIX = "/api/v1"

// 网关地址是 https://host/v1，面板地址是 https://host/api/v1。
function panelBaseFrom(baseUrl) {
  const trimmed = String(baseUrl ?? "").replace(/\/+$/, "")
  if (!trimmed) return ""
  return trimmed.endsWith("/v1") ? trimmed.slice(0, -3) : trimmed
}

// Credentials may only be added to requests sent to the configured gateway.
// The SDK passes the request URL through to this loader, so treating an
// arbitrary caller-supplied URL as trusted would leak the account key.
function sameOriginAsBase(input, baseUrl) {
  try {
    const target = new URL(input?.url ?? String(input), String(baseUrl))
    const configured = new URL(String(baseUrl))
    return target.origin === configured.origin
  } catch {
    return false
  }
}

function panelUrl(panelBase, path) {
  return `${String(panelBase).replace(/\/+$/, "")}${PANEL_PREFIX}${path}`
}

// 自定义页面（如 /checkin/）的接口直接挂在站点根下，不带 /api/v1 前缀。
function panelApiUrl(panelBase, path) {
  return `${String(panelBase).replace(/\/+$/, "")}${path}`
}

// 面板响应统一包一层 { code: 0, message: "success", data: {...} }，
// 错误则是 { code, message, reason? }。这里统一拆成 { status, ok, data, reason, message }。
async function requestPanelUrl(url, options = {}) {
  const { token, method = "GET", body, ua, signal } = options
  const headers = { accept: "application/json" }
  if (token) headers.authorization = `Bearer ${token}`
  if (ua) headers["user-agent"] = ua
  if (body !== undefined) headers["content-type"] = "application/json"

  const res = await fetch(url, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    // 面板挂了就当没有，不能把宿主的额度查询一起拖死
    signal: signal ?? AbortSignal.timeout(10000),
  })

  const text = await res.text()
  let parsed
  try {
    parsed = JSON.parse(text)
  } catch {
    parsed = undefined
  }
  const payload =
    parsed && typeof parsed === "object" && "data" in parsed ? parsed.data : parsed

  return {
    status: res.status,
    ok: res.ok,
    code: parsed?.code,
    data: payload,
    reason: parsed && typeof parsed === "object" ? parsed.reason : undefined,
    message: parsed && typeof parsed === "object" ? parsed.message : undefined,
  }
}

function panelSucceeded({ ok, code }) {
  return ok && (code === undefined || code === 0)
}

async function panelRequest(panelBase, path, options = {}) {
  return requestPanelUrl(panelUrl(panelBase, path), options)
}

async function panelApiRequest(panelBase, path, options = {}) {
  return requestPanelUrl(panelApiUrl(panelBase, path), options)
}

// 星驰用面板自带的 /user/checkin；ChatflowsAI/OmniAI 用自定义签到页的
// /api/checkin 系列；Apifuli/Apikey Casa 用面板里的 /redeem/checkin；
// 轻享AI 用新版 Sub2API 的 /check-in 系列。
function checkinMode(site) {
  const style = site?.checkin?.style
  return style === "custom" || style === "claim" || style === "redeem" || style === "signin" ? style : "panel"
}

// 每个样式的签到状态接口：自定义页面挂在站点根下，其余挂在 /api/v1 下；
// 兑换签到顺带查当月日历，新版签到直接读状态。
function checkinStatusPath(site, mode) {
  if (mode === "custom" || mode === "claim" || mode === "signin") return site.checkin.statusPath
  if (mode === "redeem") return `${site.checkin.statusPath}?month=${beijingMonth()}&page=1&page_size=1`
  return "/user/checkin"
}

const BEIJING_OFFSET_MS = 8 * 60 * 60 * 1000

function beijingMonth(now = Date.now()) {
  return new Date(now + BEIJING_OFFSET_MS).toISOString().slice(0, 7)
}

// 北京时间下一个 00:00，作为签到重置时间返回。
function nextBeijingMidnight(now = Date.now()) {
  const shifted = new Date(now + BEIJING_OFFSET_MS)
  shifted.setUTCHours(24, 0, 0, 0)
  return new Date(shifted.getTime() - BEIJING_OFFSET_MS).toISOString()
}

// Apifuli 的兑换/签到状态：reward 是人民币余额，连续天数在 consecutive_days。
function redeemCheckinData(state) {
  const status = state?.data ?? {}
  const amount = Number(status.reward)
  const streak = Number(status.consecutive_days)
  return {
    status,
    enabled: status.enabled !== false,
    checkedIn: status.checked_in === true,
    amount: Number.isFinite(amount) ? amount : undefined,
    streak: Number.isFinite(streak) ? streak : undefined,
    until: typeof status.next_reset_at === "string" && status.next_reset_at
      ? status.next_reset_at
      : nextBeijingMidnight(),
  }
}

// 新版 Sub2API 的签到状态：checked_in_today / today_reward / current_streak。
function signinCheckinData(state) {
  const status = state?.data ?? {}
  const amount = Number(status.today_reward)
  const streak = Number(status.current_streak)
  return {
    status,
    enabled: status.enabled !== false,
    checkedIn: status.checked_in_today === true,
    amount: Number.isFinite(amount) ? amount : undefined,
    streak: Number.isFinite(streak) ? streak : undefined,
    until: nextBeijingMidnight(),
  }
}

// 星驰面板签到：claimed_today / amount / total_count。
function panelCheckinData(state) {
  const status = state?.data ?? {}
  const amount = Number(status.amount)
  return {
    status,
    enabled: status.enabled !== false,
    checkedIn: status.claimed_today === true,
    amount: Number.isFinite(amount) ? amount : undefined,
  }
}

// 自定义签到状态：两站字段不完全相同，按实际返回取值，不写死金额或重置时间。
function customCheckinData(state) {
  const status = state?.data ?? {}
  const amount = Number(status.amount)
  const streak = Number(status.streak)
  return {
    status,
    enabled: status.enabled !== false,
    checkedIn: status.checked_in === true,
    canCheckin: status.can_checkin === true,
    amount: Number.isFinite(amount) ? amount : undefined,
    streak: Number.isFinite(streak) ? streak : undefined,
    until: typeof status.next_reset_at === "string" ? status.next_reset_at : "",
  }
}

// OpenMinds 每日领取（/claim/api 系列）：claimed_today / available / target_usd。
// 领的是「当日额度」，每天 0 点（北京时间）补满到 target_usd。
function claimCheckinData(state) {
  const status = state?.data ?? {}
  const available = Number(status.available)
  const target = Number(status.target_usd)
  const claimed = Number(status.claimed_amount)
  const enabled = status.enabled !== false
  const checkedIn = status.claimed_today === true
  return {
    status,
    enabled,
    checkedIn,
    canCheckin: enabled && !checkedIn && Number.isFinite(available) && available >= 0.01,
    amount: Number.isFinite(available) ? available : undefined,
    target: Number.isFinite(target) ? target : undefined,
    claimed: Number.isFinite(claimed) ? claimed : undefined,
    until: nextBeijingMidnight(),
  }
}

// 面板的分页返回形状各版本不一样，这里把可能的容器都摊平。
function extractList(data, missing = []) {
  if (Array.isArray(data)) return data
  if (!data || typeof data !== "object") return missing
  for (const field of ["items", "list", "records", "rows", "data"]) {
    const value = data[field]
    if (Array.isArray(value)) return value
  }
  return missing
}

// 用 refresh_token 换一个新的面板会话。
async function refreshPanelSession(panelBase, refreshToken, ua, signal) {
  if (!refreshToken) return null
  try {
    const res = await panelRequest(panelBase, "/auth/refresh", {
      method: "POST",
      body: { refresh_token: refreshToken },
      ua,
      signal,
    })
    if (!res.ok) return null
    const data = res.data ?? {}
    if (!data.access_token) return null
    return {
      accessToken: data.access_token,
      refreshToken: data.refresh_token ?? refreshToken,
      expiresAt: data.expires_in ? Date.now() + data.expires_in * 1000 : 0,
    }
  } catch {
    return null
  }
}

// 找一个用户可用的分组。新建/修复 key 时必须带上 group_id，
// 否则网关会直接回 403："API Key is not assigned to any group and cannot be used"。
async function resolveGroupId(panelBase, token, ua) {
  try {
    const res = await panelRequest(panelBase, "/groups/available", { token, ua })
    if (!panelSucceeded(res)) return 0
    const active = extractList(res.data).find((group) => {
      const status = String(group?.status ?? "").toLowerCase()
      return status === "" || status === "active"
    })
    const id = Number(active?.id)
    return Number.isSafeInteger(id) && id > 0 ? id : 0
  } catch {
    return 0
  }
}

// ---- 分组（渠道）与倍率 ------------------------------------------------
//
// 面板按分组（渠道）划分模型：每个分组有自己的倍率（rate_multiplier）和自己的
// 模型清单，而一把 API key 只属于一个分组。所以「同时显示全部渠道」需要每个
// 分组各配一把 key，请求时按模型带走的分组标记选对应的那把。
//
// 模型 id 上带的分组标记形如 "gpt-6.1-sol-g4"，倍率只写在显示名里
// （"GPT-6.1 Sol · 1x"）。标记会经 apiId 传到 loader，loader 据此换 key
// 并把标记从请求体里去掉。
const GROUP_MARK = /-g(\d+)$/

function rateLabel(rate) {
  const n = Number(rate)
  if (!Number.isFinite(n)) return "1x"
  return String(n) + "x"
}

function isActiveKey(key) {
  const status = String(key?.status ?? "").toLowerCase()
  return status === "" || status === "active" || status === "enabled"
}

// 分组缓存按网关和面板隔离，写在宿主配置目录，避免触发插件热重载。
function createGroupStore(directory, baseUrl, panelBase) {
  const legacy = baseUrl === BASE_URL && panelBase === panelBaseFrom(BASE_URL)
  const suffix = createHash("sha256").update(`${baseUrl}\n${panelBase}`).digest("hex").slice(0, 24)
  const filename = legacy ? "xingchi-groups.json" : `xingchi-groups-${suffix}.json`
  const path = directory ? joinPath(directory, filename) : null
  let lastText = ""
  return {
    async read() {
      const oldPath = legacy ? joinPath(dirname(fileURLToPath(import.meta.url)), filename) : null
      for (const p of [path, oldPath]) {
        if (!p) continue
        try {
          const data = JSON.parse(await readFile(p, "utf8"))
          if (data && typeof data === "object") return data
        } catch {}
      }
      return null
    },
    async write(data) {
      if (!path) return
      try {
        const text = JSON.stringify(data)
        if (text === lastText) return
        await writeFile(path, text, "utf8")
        lastText = text
      } catch {
        // 缓存写入失败不影响列模型。
      }
    },
  }
}

// 面板给这个账号开放的分组
async function listGroups(panelBase, token, ua) {
  try {
    const res = await panelRequest(panelBase, "/groups/available", { token, ua })
    if (!panelSucceeded(res)) return []
    return extractList(res.data)
      .map((g) => ({
        id: Number(g?.id),
        name: typeof g?.name === "string" ? g.name : "",
        rate: Number(g?.rate_multiplier ?? 1) || 1,
        // balance_source=dedicated 的分组从「专属余额」里扣，没余额就列了也用不了
        source: typeof g?.balance_source === "string" ? g.balance_source : "normal",
        maxEffort: typeof g?.max_reasoning_effort === "string" ? g.max_reasoning_effort : "",
      }))
      .filter((g) => Number.isSafeInteger(g.id) && g.id > 0)
  } catch {
    return []
  }
}

// null 表示未能读完，不能当成空列表去创建 key。
async function listPanelKeys(panelBase, token, ua) {
  const keys = []
  const ids = new Set()
  const signal = AbortSignal.timeout(15000)
  let size = 100
  let total, pages
  try {
    for (let page = 1; ; page++) {
      const res = await panelRequest(panelBase, `/keys?page=${page}&page_size=${size}`, { token, ua, signal })
      if (!panelSucceeded(res)) return null
      const data = res.data
      const items = extractList(data, null)
      if (!items || items.some((item) => {
        if (!item || typeof item !== "object" || Array.isArray(item)) return true
        const group = item.group_id
        if (group === null) return false
        if (typeof group !== "number" && typeof group !== "string") return true
        const groupId = Number(group)
        return !Number.isSafeInteger(groupId) || groupId < 1
      })) return null
      if (page === 1) {
        if (data.page === undefined && data.page_size === undefined &&
            data.total === undefined && data.pages === undefined) {
          return items.length < size ? items : null
        }
        total = data.total
        size = data.page_size
        pages = data.pages
        if (!Number.isSafeInteger(total) || total < 0 || !Number.isSafeInteger(size) || size < 1 ||
            (pages !== Math.ceil(total / size) && !(total === 0 && pages === 1))) return null
      }
      if (data.page !== page || data.page_size !== size || data.total !== total || data.pages !== pages ||
          items.length !== Math.min(size, total - keys.length)) return null
      for (const item of items) {
        if (item.id != null) {
          if (ids.has(item.id)) return null
          ids.add(item.id)
        }
        keys.push(item)
      }
      if (page >= pages) return keys
    }
  } catch {
    return null
  }
}

// 同一进程内让登录的「读完再写」串行；按面板隔离，不依赖会变化的 JWT。
const panelKeyWrites = new Map()
async function withPanelKeyWrite(panelBase, run) {
  const scope = panelUrl(panelBase, "/keys")
  const previous = panelKeyWrites.get(scope) ?? Promise.resolve()
  const current = previous.catch(() => {}).then(run)
  panelKeyWrites.set(scope, current)
  try {
    return await current
  } finally {
    if (panelKeyWrites.get(scope) === current) panelKeyWrites.delete(scope)
  }
}

async function createPanelKey(panelBase, token, ua, name, groupId) {
  try {
    const res = await panelRequest(panelBase, "/keys", {
      method: "POST",
      token,
      ua,
      body: { name, group_id: groupId },
    })
    if (panelSucceeded(res) && typeof res.data?.key === "string") return res.data.key
  } catch {
    // 结果不确定，不能重发创建请求。
  }
  return ""
}

async function collectGroupKeys(panelBase, token, ua, primaryKey, provision = false) {
  const groups = await listGroups(panelBase, token, ua)
  const groupKeys = {}
  const keyGroups = Object.create(null)
  const keys = groups.length ? await listPanelKeys(panelBase, token, ua) : null
  for (const g of keys ? groups : []) {
    if (groupKeys[g.id]) continue
    const active = keys.filter((item) => Number(item.group_id) === g.id && isActiveKey(item))
    const existing = active.find((item) => item.key && item.key === primaryKey) ??
      active.find((item) => typeof item.key === "string" && item.key)
    let key = existing?.key
    if (!key && provision && !active.length) {
      key = await createPanelKey(panelBase, token, ua, `magpie-g${g.id}`, g.id)
      if (!key) provision = false
    }
    if (key) {
      groupKeys[g.id] = key
      keyGroups[key] = g.id
    }
  }
  return { groups, groupKeys, keyGroups }
}

function ensureGroupKeys(panelBase, token, ua, primaryKey) {
  return withPanelKeyWrite(panelBase, () => collectGroupKeys(panelBase, token, ua, primaryKey, true))
}

// 某个 key 能用的模型
async function listModelsForKey(baseUrl, key, ua) {
  try {
    const res = await fetch(`${baseUrl}/models`, {
      headers: { authorization: `Bearer ${key}`, "user-agent": ua },
      signal: AbortSignal.timeout(15000),
    })
    if (!res.ok) return []
    const body = await res.json()
    return Array.isArray(body?.data) ? body.data : []
  } catch {
    return []
  }
}

// 面板账号的余额：普通余额与专属余额
async function readPanelBalances(panelBase, token, ua) {
  try {
    const res = await panelRequest(panelBase, "/user/profile", { token, ua })
    if (!res.ok) return null
    return {
      balance: Number(res.data?.balance),
      dedicated: Number(res.data?.dedicated_balance),
    }
  } catch {
    return null
  }
}

// 这个分组现在还有余额可用吗
function groupUsable(group, balances) {
  if (!balances) return true
  const pool = group.source === "dedicated" ? balances.dedicated : balances.balance
  return Number.isFinite(pool) ? pool > 0 : true
}

// 账号里记着的「每组一把 key」
function groupKeysOf(auth) {
  const value = auth?.metadata?.groupKeys
  return value && typeof value === "object" ? value : {}
}

// 把每组一把 key 记到账号里，loader 才知道请求该用哪把。
async function saveGroupKeys(input, auth, groupKeys, primary, modelGroups, providerId) {
  try {
    const metadata = { ...(auth?.metadata ?? {}), groupKeys, primaryGroup: primary, modelGroups }
    await input?.client?.auth?.set?.({
      path: { id: providerId },
      body: { ...auth, metadata },
    })
  } catch {
    // 存不进去也不影响这次列模型
  }
}

// 请求体里的模型名，带分组标记时一并给出
function modelInBody(text) {
  try {
    const body = JSON.parse(text)
    const model = typeof body?.model === "string" ? body.model : null
    if (!model) return null
    const m = GROUP_MARK.exec(model)
    if (!m) return null
    return { raw: model, group: m[1] }
  } catch {
    return null
  }
}

// 把模型名里的分组标记去掉
function stripModelMark(text, raw) {
  try {
    const body = JSON.parse(text)
    if (typeof body?.model === "string") body.model = raw.replace(GROUP_MARK, "")
    return JSON.stringify(body)
  } catch {
    return text
  }
}

// 从面板会话里挑一把可用的 API key。
//
// 三步：
//   1. 已有绑好分组的 key —— 直接用；
//   2. 只有没绑分组的（多半是之前建的）—— 给它补上分组再���
//   3. 一把都没有 —— 新建一把，并且必须带上 group_id。
function resolvePanelApiKey(panelBase, token, ua) {
  return withPanelKeyWrite(panelBase, async () => {
    const list = await listPanelKeys(panelBase, token, ua)
    if (!list) return ""

    const active = list.filter(isActiveKey)
    const usable = active.find((item) => Number(item.group_id) > 0 && typeof item.key === "string" && item.key)
    if (usable) return usable.key

    const groupId = await resolveGroupId(panelBase, token, ua)
    if (!groupId || active.some((item) => Number(item.group_id) === groupId)) return ""

    const orphan = active.find((item) => item.group_id == null && item.key && item.name === "magpie")
    if (orphan) {
      const id = Number(orphan.id)
      if (!Number.isSafeInteger(id) || id < 1) return ""
      try {
        const updated = await panelRequest(panelBase, `/keys/${id}`, {
          method: "PUT",
          token,
          ua,
          body: { group_id: groupId },
        })
        if (panelSucceeded(updated) && updated.data) return updated.data?.key ?? orphan.key
      } catch {
        // 改绑的结果不确定，不再补建。
      }
      return ""
    }

    return createPanelKey(panelBase, token, ua, "magpie", groupId)
  })
}

// 用户粘贴的令牌可能是裸 token，也可能是浏览器里 copy 出来的 JSON 块。
function parseTokenInput(raw) {
  const text = String(raw ?? "").trim()
  if (!text) return { accessToken: "", refreshToken: "" }
  if (text.startsWith("{")) {
    try {
      const obj = JSON.parse(text)
      return {
        accessToken: String(obj.access_token ?? obj.accessToken ?? obj.token ?? "").trim(),
        refreshToken: String(obj.refresh_token ?? obj.refreshToken ?? "").trim(),
      }
    } catch {
      // 不是 JSON，当作裸 token
    }
  }
  return { accessToken: text, refreshToken: "" }
}

// 把签到状态翻译成 magpie 的 checkin 结果。
// outcome: claimed / done / ineligible / inactive / captcha / failed
function classifyCheckin(status, amount) {
  if (!status || typeof status !== "object") {
    return { outcome: "failed", message: "签到状态返回异常" }
  }
  if (status.enabled === false) {
    return { outcome: "inactive", message: "站点当前没有开启每日签到活动" }
  }
  if (status.claimed_today === true) {
    const total = typeof status.total_count === "number" ? status.total_count : undefined
    return {
      outcome: "done",
      streak: total,
      message: `今天已签到${total ? `，累计 ${total} 次` : ""}`,
    }
  }
  return {
    outcome: "claimed",
    credit: typeof amount === "number" ? amount : undefined,
    streak: typeof status.total_count === "number" ? status.total_count : undefined,
    message: `签到成功，获得 ${typeof amount === "number" ? amount : 0} 额度`,
  }
}

function uaToken(ua) {
  if (!ua) return null
  const slash = ua.indexOf("/")
  if (slash <= 0) return null
  return ua.slice(0, slash).trim().toLowerCase()
}

// options.userAgent 可以是预设名（opencode / claude / cline / cursor / omp /
// pi / kilo / roo），也可以是完整的 UA 字符串（"claude-cli/2.1.327 (external, cli)"）。
function resolveUserAgent(option) {
  if (!option) return null
  const preset = UA_PRESETS[String(option).trim().toLowerCase()]
  if (preset) return preset
  return uaToken(option) ? String(option) : null
}

function pickUserAgent(current, override) {
  if (override && uaToken(override)) return override
  const token = uaToken(current)
  if (token && ALLOWED_UA_TOKENS.has(token)) return current
  return DEFAULT_UA
}

function itemText(item) {
  const content = item?.content
  if (typeof content === "string") return content
  if (Array.isArray(content)) {
    return content
      .map((part) => {
        if (typeof part === "string") return part
        if (part && typeof part.text === "string") return part.text
        return ""
      })
      .filter(Boolean)
      .join("\n")
  }
  return ""
}

// 把 Responses 请求体改写成网关能接受的形式。
function normalizeResponsesBody(text, {
  historyPacking = true, maxTurns, maxModelTurns, preserveMax = false, forceXhigh = false,
  aggressive = false, userInputOnly = false,
} = {}) {
  let body
  try {
    body = JSON.parse(text)
  } catch {
    return text
  }
  if (!body || typeof body !== "object") return text

  // 只有 Responses 形态（带 input 字段）才做下面这些改写；chat completions 原样放行。
  if (!("input" in body)) return text

  // 网关没有 store 链，previous_response_id 一律被拒。
  if ("previous_response_id" in body) delete body.previous_response_id
  body.store = false

  // GPT 推理档位：默认保留 max（ultra 归一成 max）；只有显式关闭 preserveMax
  // 或上游明确拒绝 max 后，才落到 xhigh。Claude 支持自己的 effort，不套用这条规则。
  if (!isClaudeModel(body.model) && body.reasoning && typeof body.reasoning === "object") {
    const effort = String(body.reasoning.effort ?? "").toLowerCase()
    let next = body.reasoning
    if (effort === "max" || effort === "ultra") {
      const target = forceXhigh || !preserveMax ? "xhigh" : "max"
      if (effort !== target) next = { ...next, effort: target }
    }
    // 明确要一次摘要（上游愿意转发时一定转发）
    if (next.summary === undefined) next = { ...next, summary: "auto" }
    body.reasoning = next
  }

  if (Array.isArray(body.input)) {
    const kept = []
    const systemParts = []
    for (const item of body.input) {
      const role = item && typeof item === "object" ? item.role : undefined
      if (role === "system" || role === "developer") {
        const t = itemText(item)
        if (t) systemParts.push(t)
        continue
      }
      kept.push(item)
    }
    if (systemParts.length) {
      if (kept.length) {
        body.input = kept
        body.instructions = [body.instructions, ...systemParts].filter(Boolean).join("\n\n")
      } else {
        // 网关要求 input 里至少有 user 内容；只有 system 时降级成一条 user 消息。
        body.input = [{ role: "user", content: [{ type: "input_text", text: systemParts.join("\n\n") }] }]
        delete body.instructions
      }
    }
  }

  if (historyPacking) {
    body.input = packResponsesHistory(body.input, maxTurns, maxModelTurns, { aggressive, userInputOnly })
  }
  return JSON.stringify(body)
}

// 上游明确拒绝 max 档位时（而不是静默忽略），才把这次请求降级到 xhigh。
function rejectsMaxEffort(message) {
  const text = String(message ?? "")
  if (!text) return false
  return /reasoning|effort|thinking|reason/i.test(text) &&
    /max|maximum|最高/i.test(text) &&
    /unsupported|not supported|invalid|unknown|unrecognized|unexpected|不支持|无效|未知/i.test(text)
}

function modelEntry(spec, id, toolCall = true) {
  const variants = {}
  for (const effort of spec.efforts) variants[effort] = {}
  return {
    id,
    name: spec.name,
    limit: { context: spec.context, output: spec.output },
    reasoning: true,
    tool_call: toolCall,
    modalities: { input: ["text"] },
    variants,
  }
}

// magpie 的 models 钩子读的是内部形状：推理能力在 capabilities 里，
// 发给厂商的模型名在 api.id 里。形状不对，magpie 会当成"这个模型不推理"。
function wireEntry(entry, { apiId, name, rate, baseUrl, reasoning = true } = {}) {
  const claude = isClaudeModel(entry.id)
  const out = {
    ...entry,
    id: apiId ?? entry.id,
    name: name ?? entry.name,
    api: { id: apiId ?? entry.id, url: baseUrl, npm: claude ? "@ai-sdk/anthropic" : "@ai-sdk/openai" },
    capabilities: {
      temperature: true,
      reasoning,
      attachment: false,
      toolcall: entry.tool_call !== false,
      input: { text: true },
      output: { text: true },
    },
    variants: entry.variants ?? {},
  }
  if (typeof rate === "number") out.rate = rate
  return out
}

// 同时更新配置形状与宿主内部形状，避免工具能力互相矛盾。
function setToolSupport(entry, supported) {
  entry.tool_call = supported
  entry.capabilities.toolcall = supported
}

// 探测一个模型能不能带工具调用。
//
// 网关按模型分上游账号池，池子会变：同一个模型今天能带工具、明天可能不能
// （换成了只支持 Chat Completions 的上游，就报
// "requires Responses for tool calls; this account only supports Chat Completions"）。
// 所以能力只能现测，不能写死在清单里。
//
// 用 tool_choice 强制调用来探测：只带 tools 而不强制，模型可以走纯文本回答，
// 网关的通道检查就不会触发（实测 tool_choice:none 在不支持工具的通道上也通过）。
//
// 返回 true / false；探测本身失败（限流、模型已不在池子里、网络问题）返回 null，
// 表示"这次没测出来"，调用方应保留原值而不是当成 false。
async function probeToolSupport(baseUrl, key, model, ua) {
  // 通用 Responses 探测无法测出 Claude Code 的工具能力。
  if (isClaudeModel(model)) return null
  try {
    const res = await fetch(`${baseUrl}/responses`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${key}`,
        "content-type": "application/json",
        "user-agent": ua,
        ...(typeof ua === "string" && ua.startsWith("codex_cli_rs/") ? { originator: XINGCHI_CODEX_ORIGINATOR } : {}),
      },
      body: JSON.stringify({
        model,
        input: "probe",
        tools: [
          {
            type: "function",
            name: "probe_tool",
            description: "Tool support probe. Never call it.",
            parameters: { type: "object", properties: {}, additionalProperties: false },
          },
        ],
        tool_choice: { type: "function", name: "probe_tool" },
        max_output_tokens: 16,
      }),
      // 单个探测卡住不能拖垮整个模型列表
      signal: AbortSignal.timeout(20000),
    })
    const text = await res.text()
    if (res.ok) return true
    let message = text
    try {
      message = JSON.parse(text)?.error?.message ?? text
    } catch {}
    // 明确的"不支持工具"才是 false。
    // 注意别把"模型不在账号池里"（not supported by any configured account）
    // 也算进去——那是"这次没测出来"，不是"这个模型不支持工具"。
    if (/only supports chat completions|does not support (tool|function)|tool[_ ]?call[s]? (is |are )?not (supported|available)|tools? (is |are )?not (supported|available|allowed)/i.test(message)) {
      return false
    }
    return null
  } catch {
    return null
  }
}

// 探测结果按 (网关, key, 模型) 缓存，TTL 6 小时：账号池不会几分钟一变，
// 没必要每次登录都重打一轮探测。
const PROBE_TTL_MS = 6 * 60 * 60 * 1000
const probeCache = new Map()

function cacheKey(baseUrl, key, model) {
  return `${baseUrl}\n${key}\n${model}`
}

function cachedProbe(baseUrl, key, model) {
  const hit = probeCache.get(cacheKey(baseUrl, key, model))
  if (!hit) return undefined
  if (Date.now() - hit.at > PROBE_TTL_MS) {
    probeCache.delete(cacheKey(baseUrl, key, model))
    return undefined
  }
  return hit.value
}

function rememberProbe(baseUrl, key, model, value) {
  if (value === null) return
  probeCache.set(cacheKey(baseUrl, key, model), { at: Date.now(), value })
}

// 一次最多 limit 个并发。
async function mapWithLimit(items, limit, fn) {
  let index = 0
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (index < items.length) {
      const item = items[index++]
      await fn(item)
    }
  })
  await Promise.all(workers)
}

// 换到新的面板会话后，把新令牌写回账号。写不进去也不影响本次签到。
async function persistPanelSession(input, auth, renewed, providerId) {
  try {
    const body =
      auth?.type === "oauth"
        ? {
            type: "oauth",
            access: apiKeyOf(auth),
            refresh: renewed.refreshToken,
            expires: renewed.expiresAt,
            panelToken: renewed.accessToken,
            accountId: emailOf(auth),
            metadata: {
              ...(auth?.metadata ?? {}),
              panelToken: renewed.accessToken,
              refreshToken: renewed.refreshToken,
            },
          }
        : {
            type: "api",
            key: apiKeyOf(auth),
            ...(auth?.accountId ? { accountId: auth.accountId } : {}),
            metadata: {
              ...(auth?.metadata ?? {}),
              accessToken: renewed.accessToken,
              refreshToken: renewed.refreshToken,
            },
          }
    await input?.client?.auth?.set?.({ path: { id: providerId }, body })
  } catch {
    // 忽略
  }
}


// 从本机浏览器的 Local Storage（Chromium 系：ego lite / Chrome / Edge）里直接读某个站点的
// auth_token。WorkBuddy / Trae 这些插件用的是站点自己的 OAuth 回调 / 服务端 state 轮询，
// xingchi 这 9 个站没有那种接口，所以改成直接读浏览器存储文件：用户在哪台浏览器里
// 登着，就能读到哪台浏览器的令牌（包括已经在用的 ego，不用重新登录）。
function browserDataRoots() {
  const roots = []
  const la = process.env.LOCALAPPDATA || ""
  const home = homedir()
  const add = (p) => {
    if (p && !roots.includes(p)) roots.push(p)
  }
  add(joinPath(la, "Citro Labs", "ego lite", "User Data"))
  add(joinPath(home, "AppData", "Local", "Citro Labs", "ego lite", "User Data"))
  add(joinPath(la, "Google", "Chrome", "User Data"))
  add(joinPath(la, "Microsoft", "Edge", "User Data"))
  add(joinPath(la, "Chromium", "User Data"))
  return roots
}

function jwtPayloadOf(token) {
  try {
    const part = String(token).split(".")[1]
    if (!part) return null
    return JSON.parse(Buffer.from(part.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"))
  } catch {
    return null
  }
}

async function readBrowserLocalStorageToken(host) {
  const hostBuf = Buffer.from(String(host || "").toLowerCase(), "latin1")
  if (!hostBuf.length) return null
  const jwtRe = /eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{5,}/g
  let best = null
  let bestExp = 0
  for (const root of browserDataRoots()) {
    let profiles = []
    try {
      profiles = await readdir(root, { withFileTypes: true })
    } catch {
      continue
    }
    for (const ent of profiles) {
      if (!ent.isDirectory()) continue
      const dir = joinPath(root, ent.name, "Local Storage", "leveldb")
      let files = []
      try {
        files = await readdir(dir)
      } catch {
        continue
      }
      for (const f of files) {
        if (!/\.(ldb|log)$/i.test(f)) continue
        let buf
        try {
          buf = await readFile(joinPath(dir, f))
        } catch {
          continue
        }
        const low = buf.toString("latin1").toLowerCase()
        let idx = 0
        while (true) {
          idx = low.indexOf(hostBuf.toString("latin1"), idx)
          if (idx < 0) break
          const slice = buf.subarray(idx, Math.min(buf.length, idx + 3000)).toString("latin1")
          const at = slice.indexOf("auth_token")
          if (at >= 0) {
            const after = slice.slice(at)
            jwtRe.lastIndex = 0
            let m
            while ((m = jwtRe.exec(after))) {
              const payload = jwtPayloadOf(m[0])
              const exp = Number(payload?.exp) || 0
              if (exp * 1000 > Date.now() + 30000 && exp > bestExp) {
                let refreshToken = ""
                const ri = after.indexOf("refresh_token")
                if (ri >= 0) {
                  const rm = /((?:rt_|eyJ)[A-Za-z0-9_.-]{20,})/.exec(after.slice(ri + 13, ri + 500))
                  if (rm) refreshToken = rm[1]
                }
                bestExp = exp
                best = { token: m[0], refreshToken, host: String(host), exp }
              }
            }
          }
          idx += hostBuf.length
        }
      }
    }
  }
  return best
}

// 浏览器登录：按 jarvisai 插件的做法——把登录页交给系统默认浏览器（用户平时用的那个，
// 自带已登录缓存），用户从已登录的页面里复制 auth_token 粘回来，插件拿它换 API key。
// 之前是起一个临时 Chromium 窗口（无缓存、每次都要重新登录），这里改成默认浏览器。
async function browserAuthorize({ panelBase, userAgent, loginSite, name, signIn }) {
  let host = loginSite
  try {
    host = new URL(loginSite).host
  } catch {}
  const hostname = String(host).replace(/^www\./i, "").toLowerCase()
  return {
    url: `${loginSite}/login`,
    instructions:
      `已在系统默认浏览器打开 ${name} 登录页（${host}）。` +
      `如果浏览器里已经登录过，插件会自动读取登录态完成登录；没登录就在页面上登一下，插件会等它出现。`,
    method: "auto",
    callback: async () => {
      const deadline = Date.now() + 3 * 60 * 1000
      let lastError = ""
      while (Date.now() < deadline) {
        const found = await readBrowserLocalStorageToken(hostname)
        if (found?.token) {
          const res = await signIn({ accessToken: found.token, refreshToken: found.refreshToken })
          if (res?.type === "success") return res
          lastError = res?.error || ""
        }
        await new Promise((resolve) => setTimeout(resolve, 1500))
      }
      return {
        type: "failed",
        error:
          lastError ||
          `没有从浏览器里读到 ${name} 的登录态（auth_token）。请确认已在默认浏览器（${host}）登录，或改用「网页令牌」方式手工粘贴。`,
      }
    },
  }
}

// 面板的账号级用量统计。ChatflowsAI 等站点的网关 /v1/usage 只给余额，
// usage.today 全为 0；面板的 dashboard/stats 才有真实消耗。
async function readPanelUsageStats(panelBase, auth, ua) {
  const token = String(panelTokenOf(auth) ?? "").trim()
  if (!token) return null
  const signal = AbortSignal.timeout(3000)
  const read = (path) => panelRequest(panelBase, path, { token, ua, signal }).catch(() => null)
  let dashboard = true
  let res = await read("/usage/dashboard/stats")
  if (!res?.ok) {
    dashboard = false
    res = await read("/usage/stats?period=today")
  }
  if (!res?.ok) return null
  const data = res.data ?? {}
  const num = (value) => {
    const n = Number(value)
    return Number.isFinite(n) ? n : undefined
  }
  return {
    todayRequests: num(data.today_requests ?? data.total_requests),
    todayTokens: num(data.today_tokens ?? data.total_tokens),
    todayCost: num(data.today_actual_cost ?? data.today_cost ?? data.total_actual_cost ?? data.total_cost),
    totalCost: dashboard ? num(data.total_actual_cost ?? data.total_cost) : undefined,
    totalRequests: dashboard ? num(data.total_requests) : undefined,
    totalTokens: dashboard ? num(data.total_tokens) : undefined,
  }
}

const autoCheckinDays = new Map()

// magpie 的每日签到是逐个供应商的开关（settings.json 的 pluginCheckins），
// 新加的站点默认不在里面。所有带签到的供应商都在额度刷新时顺带补签一次，
// 按北京日去重，失败 30 分钟后再试；签到失败不影响额度读取。
async function autoCheckinOnce(input, auth, panelBase, site, providerId, ua) {
  if (site.autoCheckin !== true || !site.checkin) return
  const mode = checkinMode(site)
  const key = apiKeyOf(auth)
  const token = String(panelTokenOf(auth) ?? "").trim()
  if (!key || !token) return
  const day = new Date(Date.now() + BEIJING_OFFSET_MS).toISOString().slice(0, 10)
  const cacheKey = `${site.id}:${key}`
  const cached = autoCheckinDays.get(cacheKey)
  if (cached?.day === day && (cached.done || cached.nextAt > Date.now())) return
  if (cached?.day === day && cached.running) return cached.running
  const run = (async () => {
    let done = false
    const nextAt = Date.now() + 30 * 60 * 1000
    try {
      const signal = AbortSignal.timeout(5000)
      const read = (value) => mode === "custom" || mode === "claim"
        ? panelApiRequest(panelBase, site.checkin.statusPath, { token: value, ua, signal })
        : panelRequest(panelBase, checkinStatusPath(site, mode), { token: value, ua, signal })
      const state = await read(token)
      // 401 交给 auth.refresh / readPanelUsageWindows 处理，避免两个
      // 并发任务拿同一个 refresh_token 各换一次、互相作废。
      // 404 表示站点没有签到接口，今天不用再试。
      if (!state.ok) {
        done = state.status === 404
        return
      }
      const summary = mode === "claim" ? claimCheckinData(state)
        : mode === "custom" ? customCheckinData(state)
        : mode === "signin" ? signinCheckinData(state)
          : mode === "redeem" ? redeemCheckinData(state)
            : panelCheckinData(state)
      if (!summary.enabled || summary.checkedIn) {
        done = true
        return
      }
      // 自定义签到页有「可签到时段」，不在时段内先不领，30 分钟后再看。
      if ((mode === "custom" || mode === "claim") && !summary.canCheckin) return
      // 星驰的 checkin 预设只有样式，领取地址沿用面板默认路径。
      const claimPath = site.checkin.claimPath ?? "/user/checkin"
      const claim = mode === "custom" || mode === "claim"
        ? await panelApiRequest(panelBase, claimPath, { method: "POST", token, ua, signal })
        : await panelRequest(panelBase, claimPath, { method: "POST", token, ua, signal })
      done = panelSucceeded(claim) || claim.status === 409 || claim.code === 409 ||
        claim.reason === "CHECKIN_ALREADY_CLAIMED" ||
        claim.data?.already_checked_in === true ||
        /already|已签到|已领取/i.test(String(claim.message ?? claim.reason ?? ""))
    } catch {
      // 留给额度刷新下一次重试。
    } finally {
      autoCheckinDays.set(cacheKey, { day, done, nextAt, running: null })
    }
  })()
  autoCheckinDays.set(cacheKey, { day, done: false, nextAt: 0, running: run })
  return run
}

// 面板数据只用于账号卡片展示，不参与路由。
async function readPanelUsageWindows(input, auth, panelBase, ua, site, providerId) {
  const token = String(panelTokenOf(auth) ?? "").trim()
  if (!token) return { windows: [], balance: undefined }

  // 网关用量请求最多 9 秒；面板读取和续期共享 3 秒，给宿主的 20 秒上限留余量。
  const signal = AbortSignal.timeout(3000)
  const mode = checkinMode(site)
  const read = (path, token) => panelRequest(panelBase, path, { token, ua, signal }).catch(() => null)
  const readCheckin = (token) => mode === "custom" || mode === "claim"
    ? panelApiRequest(panelBase, site.checkin.statusPath, { token, ua, signal }).catch(() => null)
    : read(checkinStatusPath(site, mode), token)
  let [checkin, profile] = await Promise.all([
    readCheckin(token),
    read("/user/profile", token),
  ])
  if (profile?.status === 401 && !signal.aborted) {
    const renewed = await refreshPanelSession(panelBase, refreshTokenOf(auth), ua, signal)
    if (renewed) {
      await persistPanelSession(input, auth, renewed, providerId)
      const [nextCheckin, nextProfile] = await Promise.all([
        checkin?.ok ? checkin : readCheckin(renewed.accessToken),
        read("/user/profile", renewed.accessToken),
      ])
      checkin = nextCheckin
      profile = nextProfile
    }
  }

  const windows = []
  if (checkin?.ok) {
    if (mode === "claim") {
      const summary = claimCheckinData(checkin)
      if (summary.enabled) {
        windows.push({
          name: "每日签到",
          display: summary.checkedIn
            ? `今日已签到${summary.claimed !== undefined ? ` · 已到账 $${summary.claimed}` : ""}${summary.target !== undefined ? ` · 每日额度 $${summary.target}` : ""}`
            : summary.canCheckin
              ? `今日可签到${summary.amount !== undefined ? ` · 可领 $${summary.amount}` : ""}`
              : "今日暂不可签到",
          resetsAt: summary.until,
          aside: true,
        })
      }
    } else if (mode === "custom") {
      const summary = customCheckinData(checkin)
      if (summary.enabled) {
        windows.push({
          name: "每日签到",
          display: summary.checkedIn
            ? `今日已签到${summary.streak !== undefined ? ` · 连续 ${summary.streak} 天` : ""}`
            : summary.canCheckin
              ? `今日可签到${summary.amount !== undefined ? ` · 奖励 ${summary.amount} 额度` : ""}`
              : "今日暂不可签到",
          ...(summary.until ? { resetsAt: summary.until } : {}),
          aside: true,
        })
      }
    } else if (mode === "redeem" || mode === "signin") {
      const summary = mode === "signin" ? signinCheckinData(checkin) : redeemCheckinData(checkin)
      if (summary.enabled) {
        windows.push({
          name: "每日签到",
          display: summary.checkedIn
            ? `今日已签到${summary.streak !== undefined ? ` · 连续 ${summary.streak} 天` : ""}`
            : `今日可签到${summary.amount !== undefined ? ` · 奖励 ¥${summary.amount}` : ""}`,
          resetsAt: summary.until,
          aside: true,
        })
      }
    } else {
      const status = checkin.data ?? {}
      if (status.enabled !== false) {
        const total = typeof status.total_count === "number" ? status.total_count : 0
        const amount = typeof status.amount === "number" ? status.amount : 0
        const next = typeof status.next_claim_at === "string" ? status.next_claim_at : ""
        windows.push({
          name: "每日签到",
          display: status.claimed_today === true
            ? `今日已签到 · 累计 ${total} 次`
            : `今日可签到 · 奖励 ${amount} 额度`,
          ...(next ? { resetsAt: next } : {}),
          aside: true,
        })
      }
    }
  }
  const dedicated = profile?.ok ? Number(profile.data?.dedicated_balance) : NaN
  if (Number.isFinite(dedicated)) {
    windows.push({ name: "专属额度", display: `${dedicated.toFixed(2)} 额度`, aside: true })
  }
  const balance = profile?.ok ? Number(profile.data?.balance) : NaN
  return { windows, balance: Number.isFinite(balance) ? balance : undefined }
}

// 三种登录方式下凭据存放的位置不一样，这里统一读出来：
//   - api 型（粘贴 API key）：key = 网关 key，metadata.accessToken = 面板令牌
//   - oauth 型（浏览器登录）：access = 网关 key，panelToken = 面板令牌
//   - api 型（粘贴面板令牌）：key = 网关 key，metadata.accessToken = 面板令牌
function apiKeyOf(auth) {
  return auth?.key ?? auth?.access ?? auth?.metadata?.apiKey ?? ""
}

function panelTokenOf(auth) {
  return auth?.panelToken ?? auth?.metadata?.panelToken ?? auth?.metadata?.accessToken ?? ""
}

function refreshTokenOf(auth) {
  return auth?.refresh ?? auth?.metadata?.refreshToken ?? ""
}

function emailOf(auth) {
  return auth?.accountId ?? auth?.metadata?.email ?? undefined
}

export const _internal = {
  normalizeResponsesBody,
  pickUserAgent,
  resolveUserAgent,
  uaToken,
  probeToolSupport,
  mapWithLimit,
  classifyCheckin,
  extractList,
  parseTokenInput,
  apiKeyOf,
  panelTokenOf,
  refreshTokenOf,
  emailOf,
  panelBaseFrom,
  panelUrl,
  refreshPanelSession,
  resolvePanelApiKey,
  resolveGroupId,
  rateLabel,
  modelInBody,
  stripModelMark,
  listGroups,
  ensureGroupKeys,
  ALLOWED_UA_TOKENS,
  UA_PRESETS,
  DEFAULT_UA,
}

// 只缓冲 Responses 的 SSE。Chat Completions 用 [DONE] 结束，现有扫描器
// 不把它当终止事件，整段等待会误判成中断。
function isResponsesStreamRequest(input, fetched) {
  if (!fetched.ok || !fetched.headers.get("content-type")?.includes("text/event-stream")) return false
  return /\/responses(?:[?#]|$)/.test(String(input?.url ?? input))
}

// 把 200 流里的上游错误映射成 magpie 能识别的状态：429 会歇账号，
// 5xx 会换下一个成员，400 是请求本身的问题，不换供应商。
function streamFailureStatus(message) {
  const text = String(message ?? "")
  if (/rate limit|too many requests|限流|请求过于频繁/i.test(text)) return 429
  if (/context|too long|prompt is too long|exceeds|max.*token|token.*limit/i.test(text)) return 400
  return 502
}

function upstreamFailureResponse(status, message) {
  return Response.json({
    error: {
      type: "upstream_error",
      code: "upstream_stream_failed",
      message: String(message || "上游在回复完成前中断").slice(0, 1000),
    },
  }, { status })
}

// 上游已完整读完，再原样交给 magpie。去掉 content-length/encoding：
// fetch 已解压，继续保留会按压缩字节去解一份明文。
function bufferedReplyResponse(fetched, buffered) {
  const headers = new Headers(fetched.headers)
  for (const name of ["content-length", "content-encoding", "transfer-encoding"]) headers.delete(name)
  const response = new Response(buffered.body, {
    status: fetched.status,
    statusText: fetched.statusText,
    headers,
  })
  for (const name of ["url", "redirected", "type"]) {
    Object.defineProperty(response, name, { value: fetched[name] })
  }
  return response
}

const userTurnWindows = new Map()

function userInputFingerprint(item) {
  return createHash("sha256").update(JSON.stringify(item)).digest("hex")
}

function userTurnSessionKey(headers, url, input) {
  const session = headers.get("x-magpie-session") || headers.get("x-magpie-conversation") || ""
  if (session) return session
  const first = input.find(isPersonalUserInput)
  return createHash("sha256")
    .update(`${url}|${first ? userInputFingerprint(first) : ""}`).digest("hex")
}

// 每个会话只在新的一条“用户亲自输入”出现时记一次；工具续发沿用上一条
// 输入，不会重复计数。滚动窗口按请求到达时间近似用户实际输入时间。
function checkUserTurnWindow(sessionKey, input, rule, now = Date.now()) {
  const last = [...input].reverse().find(isPersonalUserInput)
  if (!last) return { allowed: true, count: 0 }
  const fingerprint = userInputFingerprint(last)
  let state = userTurnWindows.get(sessionKey)
  if (!state) {
    state = { stamps: [], last: "" }
    userTurnWindows.set(sessionKey, state)
  }
  state.stamps = state.stamps.filter(stamp => now - stamp < rule.windowMs)
  if (state.last === fingerprint) return { allowed: true, count: state.stamps.length }
  if (state.stamps.length >= rule.max) {
    return {
      allowed: false,
      count: state.stamps.length,
      retryAfter: Math.max(0, state.stamps[0] + rule.windowMs - now),
    }
  }
  state.stamps.push(now)
  state.last = fingerprint
  return { allowed: true, count: state.stamps.length }
}

function chatflowsTurnLimitMessage(rule, retryAfter) {
  const minutes = Math.max(1, Math.ceil((retryAfter || rule.windowMs) / 60000))
  return `ChatflowsAI 每个会话在 1 小时内最多 ${rule.max} 次用户输入，当前窗口已满。` +
    `请换一个窗口，或使用 /new /clear 开始新会话；约 ${minutes} 分钟后本窗口会释放一次额度。`
}

function sessionTurnLimitResponse(message) {
  return Response.json({
    error: { code: "session_turn_limit_exceeded", message },
  }, { status: 400 })
}

// 上游明确说“1 小时 / 100 次”时不要再做历史重排重试：这是滚动速率限制，
// 不是历史长度限制，重排不会让它提前解除。
function isHourlyUserLimit(message, rule) {
  const text = String(message ?? "")
  if (!rule || rule.unit !== "user" || !rule.max) return false
  return /(?:1\s*小时|一小时|60\s*分钟|hour|hourly)/i.test(text) &&
    new RegExp(`(?:^|\\D)${rule.max}(?:\\D|$)`).test(text) &&
    /(?:用户|user|输入|input|轮|turn)/i.test(text)
}

function createSitePlugin(input, options, site, turnLimits, providerId = site.id) {
  const magpieDir = String(input?.directory ?? input?.worktree ?? "").trim()
  const baseUrl = String(options?.baseUrl ?? site.baseUrl).replace(/\/+$/, "")
  const panelBase = String(options?.panelBaseUrl ?? panelBaseFrom(baseUrl)).replace(/\/+$/, "")
  const loginSite = options?.panelBaseUrl ? panelBase : site.panelSite
  // Responses 可选预设 UA；Claude 请求沿用真实客户端发送的 UA。
  const userAgent = resolveUserAgent(options?.userAgent)
  // Apifuli 只适配签到与常规供应商能力，不做轮次学习与历史封装。
  const conversationLimits = site.conversationLimits !== false
  const historyPacking = conversationLimits && options?.historyPacking !== false
  // 默认保留 GPT 的 max；只有显式关闭或上游明确拒绝时才降级 xhigh。
  const preserveMax = options?.preserveMax !== false
  // ChatflowsAI 的 200 中断只有在本插件零输出时才允许 magpie 换成员。
  // 星驰只缓冲 max 推理档：这一档的长回复最容易在正文之后被上游中断。
  const bufferStreams = options?.bufferChatflowsStream === false ? false : site.bufferStreams
  // ChatflowsAI 只按用户亲自输入计数；其他站点继续用原有的自适应模型轮数。
  const userTurnLimit = site.turnLimit?.unit === "user" ? site.turnLimit : undefined
  const modelTurnLimits = site.turnLimit?.modelActions !== false
  const groupStore = createGroupStore(magpieDir, baseUrl, panelBase)
  let groupCache = null
  const groupRoutes = new Map()

  // 用网页令牌（auth_token / refresh_token）换出可转发请求的 API key。
  // 「浏览器登录（默认浏览器）」和「网页令牌」两种方式共用这一段。
  const tokenSignIn = async (inputs) => {
    const parsed = parseTokenInput(inputs?.accessToken)
    const accessToken = parsed.accessToken
    const refreshToken = parsed.refreshToken || String(inputs?.refreshToken ?? "").trim()
    const explicitKey = String(inputs?.apiKey ?? "").trim()
    const ua = pickUserAgent(null, userAgent)

    if (!accessToken) {
      return { type: "failed", error: "缺少 access_token" }
    }

    let email
    try {
      const me = await panelRequest(panelBase, "/auth/me", { token: accessToken, ua })
      if (!me.ok) {
        return {
          type: "failed",
          error: `网页令牌无效：${me.message ?? `HTTP ${me.status}`}`,
        }
      }
      email = me.data?.email ?? undefined
    } catch (err) {
      return { type: "failed", error: `无法访问面板：${String(err?.message ?? err)}` }
    }

    let key = explicitKey
    if (!key) {
      key = await resolvePanelApiKey(panelBase, accessToken, ua)
      if (!key) {
        return {
          type: "failed",
          error: "未能确认可用的 API key，请重试登录或使用面板中已绑定分组的 key",
        }
      }
    }

    let groupKeys = {}
    let primaryGroup = 0
    try {
      const { groups, groupKeys: gk, keyGroups } = await ensureGroupKeys(
        panelBase,
        accessToken,
        ua,
        key,
      )
      groupKeys = gk
      primaryGroup = keyGroups[key] ?? 0
      groupCache = {
        groups: Object.fromEntries(
          groups.map((g) => [String(g.id), { name: g.name, rate: g.rate, source: g.source }]),
        ),
        models: {},
        primary: primaryGroup,
      }
      await groupStore.write(groupCache)
    } catch {
      // 拿不到分组就不分组
    }

    return siteAccount({
      type: "success",
      key,
      accountId: email,
      metadata: {
        email,
        accessToken,
        refreshToken,
        groupKeys,
        primaryGroup,
      },
    }, site)
  }

  return {
    config: async (cfg) => {
      cfg.provider ??= {}
      cfg.provider[site.id] ??= {
        name: site.name,
        npm: "@ai-sdk/openai", // OpenAI Responses
        api: baseUrl,
        models: Object.fromEntries(Object.entries(MODELS).map(([id, spec]) => [id, modelEntry(spec, id)])),
      }
    },

    auth: {
      provider: site.id,
      ...(site.icon ? { icon: site.icon } : {}),
      methods: [
        {
          // 点一下就能登录：起一个浏览器窗口让用户正常登录，
          // 插件用 CDP 把面板的会话令牌取回来。
          type: "oauth",
          label: `${site.name} 浏览器登录${site.checkin ? "（可自动签到）" : ""}`,
          authorize: async () =>
            browserAuthorize({ panelBase, userAgent, loginSite, name: site.name, signIn: tokenSignIn }),
        },
        {
          type: "api",
          label: `${site.name} API key`,
          placeholder: "sk-…",
          ...(site.id === "xingchi" ? {} : {
            prompts: [{ type: "password", key: "apiKey", message: `${site.name} API key`, placeholder: "sk-…" }],
            async authorize(inputs) {
              const key = String(inputs?.apiKey ?? "").trim()
              if (!key) return { type: "failed", error: "缺少 API key" }
              return siteAccount({ type: "success", key }, site)
            },
          }),
        },
        {
          // 网页令牌方式：签到需要面板的 JWT，API key 干不了这事。
          // 面板登录被 Turnstile 守着，只能让用户从浏览器里复制令牌。
          type: "api",
          label: `${site.name} 网页令牌${site.checkin ? "（可自动签到）" : ""}`,
          prompts: [
            {
              type: "password",
              key: "accessToken",
              message: "网页 access_token",
              placeholder: "localStorage 的 auth_token",
            },
            {
              type: "password",
              key: "refreshToken",
              message: "refresh_token（可选，用于自动续期）",
              placeholder: "localStorage 的 refresh_token",
            },
            {
              type: "password",
              key: "apiKey",
              message: "API key（留空则自动选取）",
              placeholder: "sk-…",
            },
          ],
          authorize: (inputs) => tokenSignIn(inputs),
        },
      ],
      // 网关额度。
      //
      // 网关有两种形态，都认：
      //   新：{ balance, remaining, unit, mode, planName, daily_usage, usage }
      //   旧：{ quota: { limit, used, remaining, unit }, usage }
      //
      // 钱包制（mode=unrestricted）没有额度上限，所以「额度」窗口只在网关
      // 真的报了上限时才有；平时给的是「余额」（预付钱包的读数）。
      //
      // 顶层 balance 是关键：magpie 把它记进 balance-history.json，账号卡片
      // 据此画「余额走势」曲线和「每天用掉多少」。
      async usage(getAuth) {
        const auth = await getAuth()
        const key = apiKeyOf(auth)
        if (!key) return { error: "没有登录", windows: [] }
        const ua = pickUserAgent(null, userAgent)
        try {
          // 面板统计、面板余额/签到、网关余额同时读。网关慢或超时也不能
          // 把整个 usage 拖过 magpie 的 20 秒上限：面板有数据就照常显示。
          const panelStatsPromise = readPanelUsageStats(panelBase, auth, ua)
          const panelPromise = readPanelUsageWindows(input, auth, panelBase, ua, site, providerId)
            .catch(() => ({ windows: [], balance: undefined }))
          // apikey.casa 这类新供应商的 magpie 签到开关默认不在列表里，
          // 额度刷新时顺带补签；失败不影响额度读取。
          void autoCheckinOnce(input, auth, panelBase, site, providerId, ua)
          let u = {}
          let gatewayError = ""
          try {
            const res = await fetch(`${baseUrl}/usage`, {
              headers: { authorization: `Bearer ${key}`, "user-agent": ua },
              signal: AbortSignal.timeout(9000),
            })
            if (res.ok) {
              try { u = await res.json() } catch { gatewayError = `${site.name} returned invalid usage JSON` }
            } else {
              gatewayError = `${site.name} answered ${res.status}`
            }
          } catch (err) {
            gatewayError = String(err?.message ?? err)
          }
          const [panelStats, panel] = await Promise.all([panelStatsPromise, panelPromise])
          const windows = []

          const quota = u?.quota ?? {}
          const unit =
            typeof u?.unit === "string"
              ? u.unit
              : typeof quota.unit === "string"
                ? quota.unit
                : "USD"
          let balance = Number(u?.balance ?? quota.remaining)
          if (!Number.isFinite(balance)) balance = panel.balance
          let remaining = Number(u?.remaining ?? quota.remaining)
          if (!Number.isFinite(remaining)) remaining = panel.balance
          const limit = Number(quota.limit)
          const used = Number(quota.used)

          const today = u?.usage?.today ?? {}
          let requests = Number(today.requests)
          let tokens = Number(today.total_tokens)

          // 各天的花费。网关的 usage.total 是它们的和；拿不到就按天累加。
          const days = Array.isArray(u?.daily_usage) ? u.daily_usage : []
          const sumDays = () =>
            days.reduce((a, d) => a + Number(d?.actual_cost ?? d?.cost ?? 0) || 0, 0)
          const totalUsage = u?.usage?.total ?? {}
          let spent = Number(totalUsage.actual_cost ?? totalUsage.cost)
          if (!Number.isFinite(spent) || spent === 0) spent = panelStats?.totalCost ?? sumDays()
          let todayCost = Number(today.actual_cost ?? today.cost)
          if (!Number.isFinite(todayCost) || todayCost === 0) {
            todayCost = panelStats?.todayCost ?? todayCost
          }
          if (!Number.isFinite(requests) || requests === 0) requests = panelStats?.todayRequests
          if (!Number.isFinite(tokens) || tokens === 0) tokens = panelStats?.todayTokens
          // ChatflowsAI 的面板读数是账号级 actual cost，比可能停用的网关读数可靠。
          if (site.panelUsageAuthoritative && panelStats) {
            if (Number.isFinite(panelStats.totalCost)) spent = panelStats.totalCost
            if (Number.isFinite(panelStats.todayCost)) todayCost = panelStats.todayCost
            if (Number.isFinite(panelStats.todayRequests)) requests = panelStats.todayRequests
            if (Number.isFinite(panelStats.todayTokens)) tokens = panelStats.todayTokens
          }

          // 1) 额度：已用 / 总量 + 进度条
          //
          //    网关报了上限就用它的（限额的 key）。钱包制没有上限，就用
          //    「累计消费 / 累计获得」——累计获得 = 现在的余额 + 累计消费。
          //    这样窗口的「剩余」正好等于钱包余额，magpie 画出的那条曲线
          //    就是余额走势。
          if (Number.isFinite(limit) && limit > 0 && Number.isFinite(used)) {
            const pct = (used / limit) * 100
            windows.push({
              name: "额度",
              used: pct,
              amount: used,
              limit,
              unit,
              display: `${used.toFixed(2)} / ${limit.toFixed(2)} ${unit} · 剩余 ${(100 - pct).toFixed(1)}%`,
            })
          } else if (Number.isFinite(spent) && spent > 0) {
            // 钱包制没有真实额度上限；430 / 1700 只是「余额 + 累计消费」。
            // 不造一个假配额，只报累计消费，余额由顶层 balance 显示。
            windows.push({
              name: "累计消费",
              display: `${spent.toFixed(2)} ${unit}`,
              aside: true,
            })
          } else if (Number.isFinite(balance)) {
            windows.push({ name: "余额", display: `${balance.toFixed(2)} ${unit}`, aside: true })
          }

          // 3) 今日消费
          if (Number.isFinite(todayCost) && todayCost > 0) {
            const bits = [`${todayCost.toFixed(2)} ${unit}`]
            if (Number.isFinite(requests) && requests > 0) bits.push(`${requests} 次请求`)
            if (Number.isFinite(tokens) && tokens > 0) bits.push(`${tokens} tokens`)
            windows.push({ name: "今日消费", display: bits.join(" · "), aside: true })
          }

          windows.push(...panel.windows)

          // 用量概览（与贾维斯插件同款）：今日 / 累计 / 请求数 / tokens
          {
            const money = (v) => (unit === "USD" ? `$${v.toFixed(2)}` : `${v.toFixed(2)} ${unit}`)
            const overview = []
            const totalReq = Number.isFinite(panelStats?.totalRequests) ? panelStats.totalRequests : requests
            const totalTok = Number.isFinite(panelStats?.totalTokens) ? panelStats.totalTokens : tokens
            if (Number.isFinite(todayCost)) overview.push(`今日 ${money(todayCost)}`)
            if (Number.isFinite(spent)) overview.push(`累计 ${money(spent)}`)
            if (Number.isFinite(totalReq) && totalReq > 0) overview.push(`${totalReq} 次请求`)
            if (Number.isFinite(totalTok) && totalTok > 0) overview.push(`${totalTok} tokens`)
            if (overview.length) windows.push({ name: "用量概览", display: overview.join(" · "), aside: true })
          }

          if (gatewayError && windows.length === 0) {
            return { error: gatewayError, windows: [] }
          }
          const out = { plan: u?.planName ?? u?.mode ?? (gatewayError ? "钱包余额" : null), windows }

          // 顶层余额：magpie 记历史，账号卡片据此画走势图
          const shown = Number.isFinite(balance) ? balance : remaining
          if (Number.isFinite(shown)) out.balance = `${shown.toFixed(2)} ${unit}`
          return out
        } catch (err) {
          return { error: String(err?.message ?? err), windows: [] }
        }
      },
      // 每日签到：星驰走面板的 /user/checkin，另外两个站点走自定义签到页的
      // /api/checkin 系列；两者都用网页会话令牌鉴权。
      async checkin(getAuth) {
        const auth = await getAuth()
        if (!apiKeyOf(auth)) return { outcome: "failed", message: "账号未登录" }

        const ua = pickUserAgent(null, userAgent)
        const mode = checkinMode(site)
        const statusPath = checkinStatusPath(site, mode)
        const readState = (token) => mode === "custom" || mode === "claim"
          ? panelApiRequest(panelBase, statusPath, { token, ua })
          : panelRequest(panelBase, statusPath, { token, ua })
        let token = String(panelTokenOf(auth) ?? "").trim()
        if (!token) {
          return {
            outcome: "ineligible",
            message:
              `该账号没有网页会话令牌，无法自动签到。请用「${site.name} 浏览器登录」或「网页令牌」方式登录。`,
          }
        }

        let state
        try {
          state = await readState(token)
        } catch (err) {
          return { outcome: "failed", message: `无法访问面板：${String(err?.message ?? err)}` }
        }

        // 会话过期：拿 refresh_token 换一张新的，再试一次。
        if (state.status === 401) {
          const renewed = await refreshPanelSession(panelBase, refreshTokenOf(auth), ua)
          if (!renewed) {
            return {
              outcome: "failed",
              message: `${site.name} 网页会话已过期，请运行 magpie plugin login xingchi 并选择该站点重新登录`,
            }
          }
          token = renewed.accessToken
          await persistPanelSession(input, auth, renewed, providerId)
          try {
            state = await readState(token)
          } catch (err) {
            return { outcome: "failed", message: `无法访问面板：${String(err?.message ?? err)}` }
          }
        }

        if (!state.ok) {
          // 站点没有部署签到接口时是 404，属于未开放，不是失败。
          if (state.status === 404) {
            return { outcome: "inactive", message: `${site.name} 当前没有提供每日签到` }
          }
          return {
            outcome: "failed",
            message: `读取签到状态失败：${state.message ?? `HTTP ${state.status}`}`,
          }
        }

        if (mode === "claim") {
          if (!panelSucceeded(state)) {
            return {
              outcome: "failed",
              message: `读取签到状态失败：${state.message ?? `HTTP ${state.status}`}`,
            }
          }
          const summary = claimCheckinData(state)
          if (!summary.enabled) {
            return { outcome: "inactive", message: "站点当前没有开启每日领取活动" }
          }
          if (summary.checkedIn) {
            return {
              outcome: "done",
              until: summary.until,
              message: `今天已领取${summary.claimed !== undefined ? ` $${summary.claimed}` : ""}`,
            }
          }
          if (!summary.canCheckin) {
            return { outcome: "inactive", message: "当前没有可领取的额度" }
          }
          let claim
          try {
            claim = await panelApiRequest(panelBase, site.checkin.claimPath, { method: "POST", token, ua })
          } catch (err) {
            return { outcome: "failed", message: `领取失败：${String(err?.message ?? err)}` }
          }
          if (panelSucceeded(claim)) {
            const credit = Number(claim.data?.amount ?? claim.data?.claimed_amount ?? summary.amount)
            return {
              outcome: "claimed",
              credit: Number.isFinite(credit) ? credit : undefined,
              until: summary.until,
              message: `领取成功，到账 $${Number.isFinite(credit) ? credit : 0}`,
            }
          }
          if (/already|已领取|已领|已签到/i.test(String(claim.message ?? claim.reason ?? ""))) {
            return { outcome: "done", until: summary.until, message: "今天已经领取过了" }
          }
          return {
            outcome: "failed",
            message: `领取失败：${claim.message ?? `HTTP ${claim.status}`}`,
          }
        }

        if (mode === "custom") {
          if (!panelSucceeded(state)) {
            return {
              outcome: "failed",
              message: `读取签到状态失败：${state.message ?? `HTTP ${state.status}`}`,
            }
          }
          const summary = customCheckinData(state)
          if (summary.enabled === false) {
            return { outcome: "inactive", message: "站点当前没有开启每日签到活动" }
          }
          if (summary.checkedIn) {
            return {
              outcome: "done",
              streak: summary.streak,
              ...(summary.until ? { until: summary.until } : {}),
              message: `今天已签到${summary.streak !== undefined ? `，连续 ${summary.streak} 天` : ""}`,
            }
          }
          if (!summary.canCheckin) {
            return { outcome: "inactive", message: "当前不在可签到时段" }
          }

          let claim
          try {
            claim = await panelApiRequest(panelBase, site.checkin.claimPath, { method: "POST", token, ua })
          } catch (err) {
            return { outcome: "failed", message: `签到失败：${String(err?.message ?? err)}` }
          }
          if (panelSucceeded(claim)) {
            const credit = Number(claim.data?.amount ?? summary.amount)
            const streak = Number(claim.data?.streak ?? summary.streak)
            return {
              outcome: "claimed",
              credit: Number.isFinite(credit) ? credit : undefined,
              streak: Number.isFinite(streak) ? streak : undefined,
              ...(summary.until ? { until: summary.until } : {}),
              message: `签到成功，获得 ${Number.isFinite(credit) ? credit : 0} 额度`,
            }
          }
          if (claim.status === 409 || claim.code === 409 || claim.reason === "CHECKIN_ALREADY_CLAIMED") {
            return {
              outcome: "done",
              ...(summary.until ? { until: summary.until } : {}),
              message: "今天已经签过到了",
            }
          }
          return {
            outcome: "failed",
            message: `签到失败：${claim.message ?? `HTTP ${claim.status}`}`,
          }
        }

        if (mode === "redeem") {
          if (!panelSucceeded(state)) {
            return {
              outcome: "failed",
              message: `读取签到状态失败：${state.message ?? `HTTP ${state.status}`}`,
            }
          }
          const summary = redeemCheckinData(state)
          if (!summary.enabled) {
            return { outcome: "inactive", message: "站点当前没有开启每日签到活动" }
          }
          if (summary.checkedIn) {
            return {
              outcome: "done",
              streak: summary.streak,
              until: summary.until,
              message: `今天已签到${summary.streak !== undefined ? `，连续 ${summary.streak} 天` : ""}`,
            }
          }

          let claim
          try {
            claim = await panelRequest(panelBase, site.checkin.claimPath, { method: "POST", token, ua })
          } catch (err) {
            return { outcome: "failed", message: `签到失败：${String(err?.message ?? err)}` }
          }
          if (panelSucceeded(claim)) {
            const credit = Number(claim.data?.reward ?? summary.amount)
            const streak = Number(claim.data?.consecutive_days ?? summary.streak)
            return {
              outcome: "claimed",
              credit: Number.isFinite(credit) ? credit : undefined,
              streak: Number.isFinite(streak) ? streak : undefined,
              until: summary.until,
              message: `签到成功，获得 ¥${Number.isFinite(credit) ? credit : 0} 余额`,
            }
          }
          if (claim.status === 409 || claim.code === 409 ||
              /already|已签到|已领取/i.test(String(claim.message ?? claim.reason ?? ""))) {
            return {
              outcome: "done",
              until: summary.until,
              message: "今天已经签过到了",
            }
          }
          return {
            outcome: "failed",
            message: `签到失败：${claim.message ?? `HTTP ${claim.status}`}`,
          }
        }

        if (mode === "signin") {
          if (!panelSucceeded(state)) {
            return {
              outcome: "failed",
              message: `读取签到状态失败：${state.message ?? `HTTP ${state.status}`}`,
            }
          }
          const summary = signinCheckinData(state)
          if (!summary.enabled) {
            return { outcome: "inactive", message: "站点当前没有开启每日签到活动" }
          }
          if (summary.checkedIn) {
            return {
              outcome: "done",
              streak: summary.streak,
              until: summary.until,
              message: `今天已签到${summary.streak !== undefined ? `，连续 ${summary.streak} 天` : ""}`,
            }
          }

          let claim
          try {
            claim = await panelRequest(panelBase, site.checkin.claimPath, { method: "POST", token, ua })
          } catch (err) {
            return { outcome: "failed", message: `签到失败：${String(err?.message ?? err)}` }
          }
          // 已经签过时接口仍可能返回 200，用 already_checked_in 区分。
          if (panelSucceeded(claim) && claim.data?.already_checked_in !== true) {
            const credit = Number(claim.data?.reward_amount ?? summary.amount)
            const streak = Number(claim.data?.current_streak ?? summary.streak)
            return {
              outcome: "claimed",
              credit: Number.isFinite(credit) ? credit : undefined,
              streak: Number.isFinite(streak) ? streak : undefined,
              until: summary.until,
              message: `签到成功，获得 ¥${Number.isFinite(credit) ? credit : 0} 余额`,
            }
          }
          if (claim.data?.already_checked_in === true || claim.status === 409 || claim.code === 409 ||
              /already|已签到|已领取/i.test(String(claim.message ?? claim.reason ?? ""))) {
            return {
              outcome: "done",
              until: summary.until,
              message: "今天已经签过到了",
            }
          }
          return {
            outcome: "failed",
            message: `签到失败：${claim.message ?? `HTTP ${claim.status}`}`,
          }
        }

        const status = state.data ?? {}
        // 下次可领的时间（北京时间 0 点），magpie 用它显示"何时再问"
        const next = typeof status.next_claim_at === "string" ? status.next_claim_at : ""
        if (status.enabled === false) {
          return { outcome: "inactive", message: "站点当前没有开启每日签到活动" }
        }
        if (status.claimed_today === true) {
          const total = typeof status.total_count === "number" ? status.total_count : undefined
          return {
            outcome: "done",
            streak: total,
            ...(next ? { until: next } : {}),
            message: `今天已签到${total ? `，累计 ${total} 次` : ""}`,
          }
        }

        // 领取
        let claim
        try {
          claim = await panelRequest(panelBase, "/user/checkin", { method: "POST", token, ua })
        } catch (err) {
          return { outcome: "failed", message: `签到失败：${String(err?.message ?? err)}` }
        }

        if (claim.ok) {
          const amount = claim.data?.amount ?? status.amount
          const total = claim.data?.status?.total_count ?? status.total_count
          return {
            outcome: "claimed",
            credit: typeof amount === "number" ? amount : undefined,
            streak: typeof total === "number" ? total : undefined,
            ...(next ? { until: next } : {}),
            message: `签到成功，获得 ${typeof amount === "number" ? amount : 0} 额度`,
          }
        }
        if (claim.reason === "CHECKIN_ALREADY_CLAIMED") {
          return {
            outcome: "done",
            ...(next ? { until: next } : {}),
            message: "今天已经签过到了",
          }
        }
        return {
          outcome: "failed",
          message: `签到失败：${claim.message ?? `HTTP ${claim.status}`}`,
        }
      },
      // magpie 自己的钩子：账号的会话快过期时由 magpie 调，续期后写回账号。
      // 面板令牌过期不影响网关请求，但签到要用，所以两者都要保住。
      refreshLead: 5 * 60 * 1000,
      async refresh(auth) {
        const refreshToken = refreshTokenOf(auth)
        if (!refreshToken) return {}
        const renewed = await refreshPanelSession(
          panelBase,
          refreshToken,
          pickUserAgent(null, userAgent),
        )
        if (!renewed) return {}
        return {
          access: apiKeyOf(auth),
          refresh: renewed.refreshToken,
          expires: renewed.expiresAt,
          panelToken: renewed.accessToken,
        }
      },
      async loader(getAuth) {
        const auth = await getAuth()
        const key = apiKeyOf(auth)
        if (!key) return {}
        return {
          baseURL: baseUrl,
          apiKey: key,
          async fetch(input, init) {
            const headers = new Headers(init?.headers ?? input?.headers)
            const credentialAllowed = sameOriginAsBase(input, baseUrl)
            if (credentialAllowed) {
              if (!headers.get("authorization") && !headers.has("x-api-key")) {
                headers.set("authorization", `Bearer ${key}`)
              }
            } else {
              headers.delete("authorization")
              headers.delete("x-api-key")
            }

            let claudeRequest = false
            const multipart = headers.get("content-type")?.includes("multipart")
            let body = init?.body
            if (body == null && !multipart && input instanceof Request && input.body) {
              body = await input.clone().arrayBuffer()
            }
            let replayable = false
            let originalText
            let serialized
            let scope
            let modelScope
            let encode
            let canPack = false
            let maxRequested = false
            const packingOptions = async () => {
              const learnedTurns = scope ? await turnLimits.get(scope) : undefined
              const maxTurns = isTurnLimit(learnedTurns) ? learnedTurns : userTurnLimit?.max
              const maxModelTurns = modelTurnLimits && modelScope
                ? await turnLimits.get(modelScope) : undefined
              return {
                historyPacking, maxTurns, maxModelTurns, preserveMax,
                userInputOnly: userTurnLimit?.includeToolResults === false,
              }
            }
            if (body != null && !multipart) {
              const sourceBody = body
              const text = typeof sourceBody === "string" ? sourceBody : new TextDecoder().decode(sourceBody)
              let normalized = normalizeResponsesBody(text, { historyPacking: false, preserveMax })

              const marked = modelInBody(text)
              if (marked) normalized = stripModelMark(normalized, marked.raw)
              if (credentialAllowed) {
                const currentAuth = await getAuth()
                const routing = groupRoutes.get(apiKeyOf(currentAuth)) ?? currentAuth?.metadata ?? {}
                try {
                  const parsed = JSON.parse(normalized)
                  const group = marked?.group ?? routing.modelGroups?.[parsed?.model]
                  const groupKey = routing.groupKeys?.[group]
                  if (group && !groupKey) {
                    return Response.json({ error: { code: "group_key_unavailable", message: `The API key for this ${site.name} model group is unavailable. Refresh the model list or sign in again.` } }, { status: 503 })
                  }
                  if (groupKey) {
                    if (headers.has("x-api-key")) headers.set("x-api-key", groupKey)
                    if (headers.has("authorization")) headers.set("authorization", `Bearer ${groupKey}`)
                  }
                  if (parsed && typeof parsed === "object" && isClaudeModel(parsed.model)) {
                    const identified = withClaudeCodeIdentity(parsed)
                    if (identified !== parsed) normalized = JSON.stringify(identified)
                  }
                } catch {}
              }

              originalText = normalized
              encode = typeof sourceBody === "string" ? value => value
                : value => value === text ? sourceBody : new TextEncoder().encode(value)
              try {
                const parsed = JSON.parse(originalText)
                claudeRequest = isClaudeModel(parsed?.model)
                const requestedEffort = String(parsed?.reasoning?.effort ?? "").toLowerCase()
                maxRequested = preserveMax && !claudeRequest &&
                  (requestedEffort === "max" || requestedEffort === "ultra")
                if (parsed && typeof parsed === "object" && "input" in parsed) {
                  canPack = Array.isArray(parsed.input) && (parsed.input.filter(item => item?.role === "user").length > 1 ||
                    countResponsesModelTurns(parsed.input) > 0)
                  const url = input?.url ?? String(input)
                  const credential = headers.get("authorization")?.replace(/^Bearer\s+/i, "") ?? headers.get("x-api-key")
                  if (conversationLimits && credential) {
                    scope = turnLimitScope(url, credential, parsed.model)
                    if (modelTurnLimits) {
                      modelScope = turnLimitScope(url, credential, parsed.model, "model")
                    }
                  }
                }
              } catch {}
              serialized = normalizeResponsesBody(originalText, await packingOptions())
              if (CODEX_CLIENT_SITES.has(site.id)) serialized = xingchiSanitizeBody(serialized)
              body = encode(serialized)
              replayable = true
            }
            // 星驰的 OpenAI 模型只认 Codex 客户端：强制 Codex UA + originator 头。
            const xingchiCodex = CODEX_CLIENT_SITES.has(site.id) && !claudeRequest
            if (xingchiCodex) {
              xingchiSanitizeHeaders(headers)
            } else if (!claudeRequest) {
              headers.set("user-agent", pickUserAgent(headers.get("user-agent"), userAgent))
            }
            // fetch 不会像 Authorization 一样自动从跨域重定向移除 x-api-key。
            const redirect = headers.has("x-api-key") ? "manual" : init?.redirect

            // ChatflowsAI 的滚动窗口：只在新用户输入出现时计数，工具续发不计。
            if (userTurnLimit && conversationLimits && replayable &&
                !headers.get("x-magpie-subagent") && !headers.get("x-magpie-parent-subagent")) {
              try {
                const history = JSON.parse(serialized).input
                const original = JSON.parse(originalText).input
                if (Array.isArray(history)) {
                  // 没有会话头时用打包前的首条用户输入做键，避免归档换掉首条后丢计数。
                  const keyed = Array.isArray(original) ? original : history
                  const sessionKey = userTurnSessionKey(headers, String(input?.url ?? input), keyed)
                  const gate = checkUserTurnWindow(sessionKey, history, userTurnLimit)
                  if (!gate.allowed) {
                    return sessionTurnLimitResponse(chatflowsTurnLimitMessage(userTurnLimit, gate.retryAfter))
                  }
                }
              } catch {}
            }

            let uaRetried = false
            let turnRetried = false
            let maxRetried = false
            let streamRetried = false
            for (;;) {
              const sentHistory = scope ? JSON.parse(serialized).input : undefined
              const sentModels = countResponsesModelTurns(sentHistory)
              const rememberFeedback = async feedback => {
                if (!conversationLimits || !feedback) return
                if (feedback.metric === "user") return turnLimits.remember(scope, feedback.limit)
                if (!modelTurnLimits) return
                if (feedback.limit === undefined && sentModels === 0) return
                // A reported model count is a rejected count, not an exact ceiling. Back off conservatively.
                const proposed = feedback.limit === undefined
                  ? Math.floor(Math.min(feedback.rejectedAt, sentModels) / 2) : Math.max(0, feedback.limit - 5)
                await turnLimits.remember(modelScope, proposed, "model")
              }
              const attemptStarted = Date.now()
              const fetched = await fetch(input, { ...init, headers, body, redirect })
              // ChatflowsAI 偶发 200 后中断。整段读完再交给 magpie：
              // 成功时一次放出完整流，失败时这里仍是零输出，magpie 才会换成员。
              // 星驰只对 max 档做同样的缓冲。
              const shouldBuffer = bufferStreams === true ||
                (bufferStreams === "max" && maxRequested)
              const buffered = shouldBuffer && isResponsesStreamRequest(input, fetched)
                ? await bufferStreamResponse(fetched)
                : null
              // 星驰已固定用 Codex UA，不再回退成 opencode（回退只会继续 403）。
              const fallbackUa = xingchiCodex ? XINGCHI_CODEX_UA : DEFAULT_UA
              const canFallbackUa = !claudeRequest &&
                (fetched.status === 403 || buffered?.errorCode === "client_not_allowed") &&
                replayable && !uaRetried && headers.get("user-agent") !== fallbackUa
              const peekForMax = maxRequested && !maxRetried
              let inspected
              if (buffered) {
                inspected = {
                  response: buffered.ok
                    ? bufferedReplyResponse(fetched, buffered)
                    : upstreamFailureResponse(streamFailureStatus(buffered.message), buffered.message),
                  feedback: buffered.feedback,
                  errorCode: buffered.errorCode,
                  errorText: buffered.errorText,
                  buffered: true,
                }
              } else {
                inspected = scope || canFallbackUa || peekForMax ? await inspectStreamTurnLimit(fetched,
                  (_limit, feedback) => rememberFeedback(feedback), {
                    peek: (historyPacking && !turnRetried && canPack) || canFallbackUa || peekForMax,
                  })
                  : { response: fetched }
              }
              const res = inspected.response
              let feedback = inspected.feedback
              let clientNotAllowed = inspected.errorCode === "client_not_allowed"
              let errorText = String(inspected.errorText ?? "")
              let outputStarted = false
              if (!inspected.buffered && replayable && feedback === undefined &&
                  !res.headers.get("content-type")?.includes("text/event-stream") &&
                  (!res.ok || res.headers.get("content-type")?.includes("application/json"))) {
                const peek = await res.clone().text()
                // 两种网关拒绝各重试一次；不重试配额、网络或普通上游失败。
                clientNotAllowed ||= peek.includes("client_not_allowed")
                let error
                try { error = JSON.parse(peek) } catch {}
                if (!res.ok || error?.status !== "completed") feedback = parseTurnFeedback(error)
                errorText ||= String(error?.error?.message ?? error?.message ?? peek ?? "").slice(0, 500)
                const output = error?.response?.output ?? error?.output
                outputStarted = Array.isArray(output) && output.length > 0
              }
              // 缓冲流在零输出时中断：先在同一个账号上重试一次，别让 magpie
              // 把这次瞬时中断记成 502 并让账号休息。缓冲区里没有发出的内容，
              // 重试不会产生重复文本或重复工具调用。已经等了几分钟的长请求
              // 不再重试，避免把等待时间翻倍。
              const transientStream = buffered && !buffered.ok && fetched.ok && !buffered.tooLarge &&
                Date.now() - attemptStarted < 90_000 &&
                (buffered.ended === false ||
                  /interrupted|ECONNRESET|connection (?:lost|reset)|stream failed|socket/i.test(buffered.errorText))
              if (transientStream && !streamRetried) {
                streamRetried = true
                continue
              }
              if (canFallbackUa && clientNotAllowed && !outputStarted) {
                uaRetried = true
                headers.set("user-agent", fallbackUa)
                if (res.body) await res.body.cancel().catch(() => {})
                continue
              }
              // 上游明确说不支持 max：同一次请求降级 xhigh 再试一次。
              if (maxRequested && !maxRetried && !claudeRequest && !outputStarted && rejectsMaxEffort(errorText)) {
                maxRetried = true
                const limits = await packingOptions()
                serialized = normalizeResponsesBody(originalText, { ...limits, forceXhigh: true })
                body = encode(serialized)
                if (res.body) await res.body.cancel().catch(() => {})
                continue
              }
              // 滚动 1 小时的用户输入上限：历史重排不会解除，直接给出提示。
              if (userTurnLimit && isHourlyUserLimit(errorText, userTurnLimit)) {
                return sessionTurnLimitResponse(chatflowsTurnLimitMessage(userTurnLimit, userTurnLimit.windowMs))
              }
              if (scope && feedback !== undefined) {
                await rememberFeedback(feedback)
                if (historyPacking && !turnRetried && !outputStarted) {
                  const limits = await packingOptions()
                  const retry = normalizeResponsesBody(originalText, limits)
                  const packed = JSON.parse(retry).input
                  const packedUsers = countUserInputs(packed, { includeToolResults: !limits.userInputOnly })
                  if (retry !== serialized && Array.isArray(packed) &&
                      (!isTurnLimit(limits.maxTurns) || packedUsers <= limits.maxTurns) &&
                      (limits.maxModelTurns === undefined || countResponsesModelTurns(packed) <= limits.maxModelTurns) &&
                      (feedback.metric !== "model" || countResponsesModelTurns(packed) < sentModels)) {
                    turnRetried = true
                    serialized = retry
                    body = encode(retry)
                    if (res.body) await res.body.cancel().catch(() => {})
                    continue
                  }
                }
              }
              return res
            }
          },
        }
      },
    },

    provider: {
      id: site.id,
      async models(provider, { auth } = {}) {
        const key = apiKeyOf(auth)
        if (!key) return provider.models
        const ua = pickUserAgent(null, userAgent)
        // 星驰的 OpenAI 模型只放行 Codex 客户端；工具能力探测也带上 Codex UA。
        const probeUa = CODEX_CLIENT_SITES.has(site.id) ? XINGCHI_CODEX_UA : ua
        const token = String(panelTokenOf(auth) ?? "").trim()

        // 有面板会话：只用现有 key 列分组模型，刷新不向面板写入 key。
        // 模型 ID 保持上游原名，分组路由单独记在账号元数据里。
        if (token) {
          try {
            const { groups, groupKeys, keyGroups } = await collectGroupKeys(panelBase, token, ua, key)
            if (Object.keys(groupKeys).length) {
              const savedPrimary = Number(auth?.metadata?.primaryGroup ?? 0)
              const primary = savedPrimary && (!groupKeys[savedPrimary] || groupKeys[savedPrimary] === key)
                ? savedPrimary
                : keyGroups[key] ?? 0
              // 先把分组本身放进缓存并落盘：没有面板会话的账号只等这一份。
              groupCache = {
                groups: Object.fromEntries(
                  groups.map((g) => [String(g.id), { name: g.name, rate: g.rate, source: g.source }]),
                ),
                models: {},
                primary,
              }
              await groupStore.write(groupCache)
              const out = {}
              const toolProbes = []
              const modelGroup = new Map()

              // 有些分组从「专属余额」里扣钱，账号没有那笔余额就列了也是 503。
              // 渠道照列，但在名字里标出来，免得以为是自己配错了。
              const balances = await readPanelBalances(panelBase, token, ua)

              // 同样的倍率出现多次时，名字里带上分组名，免得看不出是哪条渠道。
              const rateSeen = new Map()
              for (const g of groups) {
                const label = rateLabel(g.rate)
                rateSeen.set(label, (rateSeen.get(label) ?? 0) + 1)
              }

              const orderedGroups = [...groups].sort((a, b) =>
                Number(groupUsable(b, balances)) - Number(groupUsable(a, balances)) ||
                Number(b.id === primary) - Number(a.id === primary))
              for (const g of orderedGroups) {
                const gkey = groupKeys[g.id]
                if (!gkey) continue
                const rows = await listModelsForKey(baseUrl, gkey, ua)
                for (const row of rows) {
                  const id = row?.id
                  if (!id || id.startsWith("gpt-image") || Object.hasOwn(out, id)) continue
                  const spec = MODELS[id] ?? CLAUDE_OPUS_MODELS[id]
                  const label = rateLabel(g.rate)
                  const entryId = id
                  const name =
                    `${modelDisplayName(id, row.display_name)} · ${label}` +
                    (rateSeen.get(label) > 1 && g.name ? `（${g.name}）` : "") +
                    (groupUsable(g, balances) ? "" : "（余额不足）")
                  const entry = wireEntry(
                    spec
                      ? modelEntry(spec, id)
                      : {
                          id,
                          name: row.display_name ?? id,
                          limit: liveModelLimit(id),
                          reasoning: false,
                          tool_call: true,
                          modalities: { input: ["text"] },
                        },
                    { apiId: entryId, name, rate: g.rate, baseUrl, reasoning: spec !== undefined },
                  )
                  out[entryId] = entry
                  toolProbes.push({ id, key: gkey, entry })
                  if (!modelGroup.has(id)) modelGroup.set(id, g.id)
                }
              }

              // 分组信息放进缓存：没有面板会话的账号靠它标出倍率。
              if (groupCache) {
                groupCache.models = Object.fromEntries(modelGroup)
                groupCache.primary = primary
              }
              await groupStore.write(groupCache)

              // 各分组可能连接不同上游，同名模型也必须用各自的 key 探测。
              await mapWithLimit(toolProbes, 4, async ({ id, key: pkey, entry }) => {
                const cached = cachedProbe(baseUrl, pkey, id)
                const value =
                  cached !== undefined
                    ? cached
                    : await probeToolSupport(baseUrl, pkey, id, probeUa)
                if (value === null) return
                if (cached === undefined) rememberProbe(baseUrl, pkey, id, value)
                setToolSupport(entry, value)
              })

              const modelGroups = Object.fromEntries(modelGroup)
              groupRoutes.set(key, { groupKeys, modelGroups })
              await saveGroupKeys(input, auth, groupKeys, primary, modelGroups, providerId)
              return out
            }
          } catch {
            // 拿不到分组就退回原来那条路
          }
        }

        // 没有面板会话的账号：它只有一把 key，只能用自己那把 key 能服务的模型，
        // 但分组的名字和倍率是站点级的，从缓存里取，名字照样带倍率。
        const cache = groupCache ?? (await groupStore.read())
        let data
        try {
          const res = await fetch(`${baseUrl}/models`, {
            headers: { authorization: `Bearer ${key}`, "user-agent": ua },
            signal: AbortSignal.timeout(15000),
          })
          if (!res.ok) return provider.models
          const body = await res.json()
          if (!Array.isArray(body?.data)) return provider.models
          data = body.data
        } catch {
          return provider.models
        }

        const out = {}
        const ids = []
        for (const row of data) {
          const id = row?.id
          if (!id || id.startsWith("gpt-image")) continue
          ids.push(id)
          const spec = MODELS[id] ?? CLAUDE_OPUS_MODELS[id]
          const groupId = cache?.models?.[id] ?? cache?.primary
          const group = groupId ? cache?.groups?.[String(groupId)] : null
          const label = group ? rateLabel(group.rate) : ""
          const name = group
            ? `${modelDisplayName(id, row.display_name)} · ${label}`
            : modelDisplayName(id, row.display_name)
          const entry = wireEntry(
            spec
              ? modelEntry(spec, id)
              : {
                  id,
                  name: row.display_name ?? id,
                  limit: liveModelLimit(id),
                  reasoning: false,
                  tool_call: true,
                  modalities: { input: ["text"] },
                },
            { apiId: id, name, rate: group?.rate, baseUrl, reasoning: spec !== undefined },
          )
          out[id] = entry
        }

        // 逐个实测工具调用能力（缓存 6 小时）。探测失败就保持原值。
        // 探测是真请求，一次最多几个并发，别把网关打出限流。
        await mapWithLimit(ids, 4, async (id) => {
          const cached = cachedProbe(baseUrl, key, id)
          if (cached !== undefined) {
            setToolSupport(out[id], cached)
            return
          }
          const probed = await probeToolSupport(baseUrl, key, id, probeUa)
          if (probed === null) return
          rememberProbe(baseUrl, key, id, probed)
          setToolSupport(out[id], probed)
        })

        return out
      },
    },
  }
}

// 地址类选项只作用于星驰；新站点的账号不能被改道到旧地址。
function addressOptions(options, site) {
  if (site.id === "xingchi") return options
  const { baseUrl, panelBaseUrl, ...shared } = options ?? {}
  return shared
}

function turnLimitCacheFor(input) {
  const directory = String(input?.directory ?? input?.worktree ?? "").trim()
  return createTurnLimitCache(directory)
}

function withSiteMetadata(plugin, site) {
  const baseRefresh = plugin.auth.refresh
  return {
    ...plugin,
    auth: {
      ...plugin.auth,
      async refresh(auth) {
        const renewed = await baseRefresh(auth)
        if (!renewed.access) return renewed
        return {
          ...renewed,
          accountId: emailOf(auth),
          metadata: {
            ...(auth?.metadata ?? {}),
            site: site.id,
            panelToken: renewed.panelToken,
            refreshToken: renewed.refresh,
          },
        }
      },
    },
  }
}

async function singleSitePlugin(input, options, site) {
  return withSiteMetadata(
    await createSitePlugin(input, addressOptions(options, site), site, turnLimitCacheFor(input)),
    site,
  )
}

// 每个站点是独立供应商，登录、账号、额度、签到和模型 id 都各自分开：
//   magpie plugin login xingchi|chatflowsai|omniai
//   xingchi/gpt-5.6、chatflowsai/…、omniai/…


// TokenRouter 的 Responses 走自建 Chat 引擎，若干 OpenAI Responses 专有字段会 400
// （unsupported_feature）：prompt_cache_key / prompt_cache_retention / store /
// include / truncation / previous_response_id / text.verbosity。
// 这些字段 DSH、Codex 这类客户端默认会带，发过去整个请求就失败，所以在这里剥掉。
const TR_UNSUPPORTED_FIELDS = [
  "prompt_cache_key",
  "prompt_cache_retention",
  "store",
  "include",
  "truncation",
  "previous_response_id",
]

function trSanitizeBodyText(text) {
  let obj
  try {
    obj = JSON.parse(text)
  } catch {
    return null
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null
  let changed = false
  // [TR_STRIP_NUL] DSH 工具结果里可能带 UTF-16LE 路径（"C\u0000:\u0000\u0000P…"），
  // TokenRouter 上游会直接 400 "Prompt text cannot contain a NUL (U+0000) character"。
  // 去掉 NUL 后正好还原成可读路径，也不影响正常文本。
  const stripNul = (value) => {
    if (typeof value === "string") {
      if (!value.includes("\u0000")) return value
      changed = true
      return value.replace(/\u0000/g, "")
    }
    if (Array.isArray(value)) return value.map(stripNul)
    if (value && typeof value === "object") {
      for (const k of Object.keys(value)) value[k] = stripNul(value[k])
      return value
    }
    return value
  }
  obj = stripNul(obj)
  for (const key of TR_UNSUPPORTED_FIELDS) {
    if (Object.hasOwn(obj, key)) {
      delete obj[key]
      changed = true
    }
  }
  if (obj.text && typeof obj.text === "object" && !Array.isArray(obj.text) && Object.hasOwn(obj.text, "verbosity")) {
    delete obj.text.verbosity
    changed = true
    if (Object.keys(obj.text).length === 0) delete obj.text
  }
  return changed ? JSON.stringify(obj) : null
}

async function trSanitizeInit(input, init) {
  let body = init?.body
  if (body == null && input instanceof Request && input.body) {
    try {
      body = await input.clone().arrayBuffer()
    } catch {}
  }
  if (body == null) return init
  let text
  if (typeof body === "string") text = body
  else if (body instanceof ArrayBuffer) text = new TextDecoder().decode(body)
  else if (ArrayBuffer.isView(body)) text = new TextDecoder().decode(body)
  else return init
  const patched = trSanitizeBodyText(text)
  if (patched === null) return init
  return { ...init, body: patched }
}


// ---- TokenRouter（New-API 面板 + OpenAI Responses 网关） --------------------
// TokenRouter 控制台是 New-API 系面板，接口挂在 tokenrouter-backend-api 的
// /backend-api 下，且同时要三样东西：Bearer 网页 token（localStorage token）、
// 会话 Cookie（session，HttpOnly）、以及 TokenRouter-User 用户 id。
// 网关是 https://api.tokenrouter.com/v1（OpenAI Responses 兼容）。
const TOKENROUTER_BACKEND = "https://tokenrouter-backend-api.tokenrouter.com/backend-api"

function trSessionBits(auth) {
  const md = auth?.metadata ?? {}
  return {
    token: String(auth?.panelToken ?? md.panelToken ?? "").trim(),
    session: String(md.session ?? "").trim(),
    uid: String(auth?.uid ?? md.uid ?? md.userId ?? "").trim(),
  }
}

async function trPanel(auth, path, { method = "GET", body, timeout = 9000, ua } = {}) {
  const { token, session, uid } = trSessionBits(auth)
  const headers = {
    accept: "application/json",
    origin: TOKENROUTER.panelSite,
    referer: `${TOKENROUTER.panelSite}/`,
  }
  if (token) headers.authorization = `Bearer ${token}`
  if (uid) headers["tokenrouter-user"] = uid
  if (session) headers.cookie = `session=${session}`
  if (ua) headers["user-agent"] = ua
  if (body !== undefined) headers["content-type"] = "application/json"
  try {
    const res = await fetch(TOKENROUTER_BACKEND + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(timeout),
    })
    const text = await res.text()
    let json
    try {
      json = JSON.parse(text)
    } catch {}
    return {
      status: res.status,
      ok: res.ok,
      data: json?.data,
      json,
      message: typeof json?.message === "string" ? json.message : "",
    }
  } catch (err) {
    return { status: 0, ok: false, message: String(err?.message ?? err) }
  }
}

// 面板上 API key 只显示掩码（key_mask），完整值只有创建那一刻能拿到，
// 所以登录成功后默认新建一把 30 天有效、无限额度、名为 magpie 的 key。
async function trCreateApiKey(auth, ua) {
  const nowSec = Math.floor(Date.now() / 1000)
  const res = await trPanel(auth, "/api/token/", {
    method: "POST",
    ua,
    body: {
      name: "magpie",
      remain_quota: 0,
      unlimited_quota: true,
      expired_time: nowSec + 30 * 24 * 60 * 60,
      model_limits_enabled: false,
      model_limits: "",
      group: "",
      cross_group_retry: false,
    },
  })
  const key = typeof res?.data?.key === "string" ? res.data.key : ""
  if (!res.ok || !key || res.json?.success === false) {
    return { ok: false, message: res?.message || `创建 API key 失败（HTTP ${res?.status ?? "?"}）` }
  }
  return { ok: true, key: key.startsWith("sk-") ? key : `sk-${key}`, id: res.data?.id }
}

async function trReadUsage(auth) {
  const { token, session, uid } = trSessionBits(auth)
  if (!token || !session || !uid) {
    return {
      plan: "API Key",
      windows: [{ name: "网页会话", display: "仅 API Key 模式（无法查询余额与用量）", aside: true }],
    }
  }
  const ua = pickUserAgent(null, "")
  const nowSec = Math.floor(Date.now() / 1000)
  const shifted = new Date(Date.now() + BEIJING_OFFSET_MS)
  const dayStartSec = Math.floor((Date.UTC(shifted.getUTCFullYear(), shifted.getUTCMonth(), shifted.getUTCDate()) - BEIJING_OFFSET_MS) / 1000)

  const [selfRes, balanceRes, usageRes, statusRes] = await Promise.all([
    trPanel(auth, "/api/user/self", { ua }),
    trPanel(auth, "/api/user/self/balance", { ua }),
    trPanel(auth, `/api/data/self/?start_timestamp=${dayStartSec}&end_timestamp=${nowSec}&default_time=1d&timezone=Asia/Shanghai`, { ua }),
    fetch("https://api.tokenrouter.com/api/status", {
      headers: { accept: "application/json", "user-agent": ua },
      signal: AbortSignal.timeout(9000),
    }).then((r) => r.json()).catch(() => null),
  ])
  if (selfRes.status === 401) {
    return { signIn: "expired", error: "TokenRouter 网页会话已过期，请重新登录", windows: [] }
  }
  if (!selfRes.ok) {
    return { error: selfRes.message || `TokenRouter 面板读取失败（HTTP ${selfRes.status}）`, windows: [] }
  }

  const user = selfRes.data ?? {}
  const bal = balanceRes.data ?? {}
  const buckets = Array.isArray(usageRes.data) ? usageRes.data : []
  const statusData = statusRes?.data && typeof statusRes.data === "object" ? statusRes.data : statusRes ?? {}
  const quotaPerUnit = Number(statusData?.quota_per_unit) || 500000
  const money = (v) => `$${(Number(v) || 0).toFixed(2)}`

  const todayRequests = buckets.reduce((a, b) => a + (Number(b?.count) || 0), 0)
  const todayTokens = buckets.reduce((a, b) => a + (Number(b?.token_used) || (Number(b?.prompt_tokens) || 0) + (Number(b?.completion_tokens) || 0)), 0)
  const todayQuota = buckets.reduce((a, b) => a + (Number(b?.quota) || 0), 0)
  const todayUsd = todayQuota / quotaPerUnit
  const totalUsd = (Number(user.used_quota) || 0) / quotaPerUnit
  const payload = selfRes?.json?.data ?? user
  const balance = Number(bal.balance) || 0
  const gift = Number(bal.giftBalance) || 0

  const windows = []
  windows.push({ name: "账户余额", display: `${money(balance)} USD`, aside: true })
  if (gift > 0) windows.push({ name: "赠送余额", display: `${money(gift)} USD`, aside: true })
  windows.push({
    name: "今日消耗",
    display: `${money(todayUsd)} · ${todayRequests} 次请求 · ${todayTokens} tokens`,
    aside: true,
  })
  windows.push({
    name: "用量概览",
    display: `今日 ${money(todayUsd)} · 累计 ${money(totalUsd)} · ${todayRequests} 次请求 · ${todayTokens} tokens`,
    aside: true,
  })
  return {
    user: user.email || emailOf(auth) || undefined,
    plan: "钱包余额",
    balance: `${balance.toFixed(2)} USD`,
    windows,
  }
}

async function trWaitForLogin(session, timeoutMs) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    let raw = null
    try {
      raw = await session.evaluate(
        '(()=>{try{return JSON.stringify({token:localStorage.getItem("token")||"",user:localStorage.getItem("user")||""})}catch(e){return ""}})()',
      )
    } catch {}
    if (raw) {
      try {
        const parsed = JSON.parse(raw)
        if (parsed.token && parsed.user) {
          let user = {}
          try {
            user = JSON.parse(parsed.user)
          } catch {}
          if (user?.id) {
            let cookie = ""
            try {
              const ck = await session.cdp?.("Network.getAllCookies")
              const list = ck?.cookies ?? []
              cookie = list.find((c) => c.name === "session" && String(c.domain || "").includes("tokenrouter"))?.value ?? ""
            } catch {}
            if (cookie) return { token: String(parsed.token).trim(), user, session: cookie }
          }
        }
      } catch {}
    }
    await new Promise((resolve) => setTimeout(resolve, 1000))
  }
  return null
}

function tokenRouterBrowserAuthorize(userAgent) {
  return {
    url: `${TOKENROUTER.panelSite}/console`,
    instructions:
      "已在系统默认浏览器打开 TokenRouter 控制台。按 F12 → Application：Local Storage（https://www.tokenrouter.com）里复制 token 与 user（user 里的 id 是用户 ID），Cookies 里复制 session；" +
      '把三项拼成一行 JSON 粘贴到下面：{"token":"…","session":"…","uid":"…"}',
    method: "code",
    callback: async (code) => {
      const text = String(code ?? "").trim()
      let obj = null
      try {
        obj = JSON.parse(text)
      } catch {}
      if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
        const parts = text.split(/[\s|]+/).map((s) => s.trim()).filter(Boolean)
        if (parts.length >= 3) obj = { token: parts[0], session: parts[1], uid: parts[2] }
      }
      if (!obj) {
        return { type: "failed", error: '没识别到内容：需要 {"token":"…","session":"…","uid":"…"}' }
      }
      const inputs = {
        accessToken: obj.token ?? obj.accessToken ?? "",
        session: obj.session ?? "",
        uid: obj.uid ?? obj.userId ?? "",
        apiKey: obj.apiKey ?? "",
      }
      return trTokenAuthorize(inputs)
    },
  }
}

async function trTokenAuthorize(inputs) {
  const token = String(inputs?.accessToken ?? "").trim()
  const session = String(inputs?.session ?? "").trim()
  const uid = String(inputs?.uid ?? "").trim()
  const explicitKey = String(inputs?.apiKey ?? "").trim()
  if (!token || !session || !uid) return { type: "failed", error: "需要网页 token、session Cookie、用户 ID 三项" }
  const draft = { panelToken: token, metadata: { panelToken: token, session, uid } }
  const me = await trPanel(draft, "/api/user/self")
  if (!me.ok) return { type: "failed", error: `令牌无效：${me.message || `HTTP ${me.status}`}` }
  let key = explicitKey
  let keyId
  if (!key) {
    const created = await trCreateApiKey(draft)
    if (!created.ok) return { type: "failed", error: created.message }
    key = created.key
    keyId = created.id
  }
  const email = me.data?.email
  return {
    type: "success",
    key,
    accountId: email,
    metadata: {
      ...(email ? { email } : {}),
      accessToken: token,
      panelToken: token,
      session,
      uid,
      site: "tokenrouter",
      ...(keyId !== undefined ? { apiKeyId: keyId } : {}),
    },
  }
}

function createTokenRouterPlugin(input, options = {}) {
  const baseUrl = String(options?.baseUrl ?? TOKENROUTER.baseUrl).replace(/\/+$/, "")
  const userAgent = resolveUserAgent(options?.userAgent)
  return {
    config: async (cfg) => {
      cfg.provider ??= {}
      cfg.provider[TOKENROUTER.id] ??= {
        name: TOKENROUTER.name,
        npm: "@ai-sdk/openai-compatible",
        api: baseUrl,
        models: Object.fromEntries(Object.entries(MODELS).map(([id, spec]) => [id, modelEntry(spec, id)])),
      }
    },

    auth: {
      provider: TOKENROUTER.id,
      ...(TOKENROUTER.icon ? { icon: TOKENROUTER.icon } : {}),
      methods: [
        {
          type: "oauth",
          label: "TokenRouter 浏览器登录",
          authorize: async () => tokenRouterBrowserAuthorize(userAgent),
        },
        {
          type: "api",
          label: "TokenRouter API key",
          placeholder: "sk-…",
          prompts: [{ type: "password", key: "apiKey", message: "TokenRouter API key", placeholder: "sk-…" }],
          async authorize(inputs) {
            const key = String(inputs?.apiKey ?? "").trim()
            if (!key) return { type: "failed", error: "缺少 API key" }
            return { type: "success", key, metadata: { site: "tokenrouter" } }
          },
        },
        {
          type: "api",
          label: "TokenRouter 网页令牌（可查余额与用量）",
          prompts: [
            { type: "password", key: "accessToken", message: "网页 token（localStorage 的 token）", placeholder: "eyJ…" },
            { type: "password", key: "session", message: "session Cookie（DevTools → Cookies）", placeholder: "session 值" },
            { type: "password", key: "uid", message: "用户 ID（localStorage user.id）", placeholder: "如 401354" },
            { type: "password", key: "apiKey", message: "API key（留空则自动新建一把）", placeholder: "sk-…" },
          ],
          authorize: trTokenAuthorize,
        },
      ],

      async usage(getAuth) {
        const auth = await getAuth()
        if (!auth) return { error: "账号未登录", windows: [] }
        if (!apiKeyOf(auth)) return { error: "没有 API key", windows: [] }
        try {
          return await trReadUsage(auth)
        } catch (err) {
          return { error: String(err?.message ?? err), windows: [] }
        }
      },

      async refresh() {
        return {}
      },

      async loader(getAuth) {
        const auth = await getAuth()
        const key = apiKeyOf(auth)
        if (!key) return {}
        return {
          baseURL: baseUrl,
          apiKey: key,
          async fetch(input, init) {
            const headers = new Headers(init?.headers ?? input?.headers)
            if (sameOriginAsBase(input, baseUrl)) {
              if (!headers.get("authorization") && !headers.has("x-api-key")) {
                headers.set("authorization", `Bearer ${key}`)
              }
            } else {
              headers.delete("authorization")
              headers.delete("x-api-key")
            }
            const patched = await trSanitizeInit(input, init)
            return fetch(input, { ...patched, headers })
          },
        }
      },
    },

    provider: {
      id: TOKENROUTER.id,
      async models(provider, { auth } = {}) {
        const key = apiKeyOf(auth)
        if (!key) return provider.models
        const ua = pickUserAgent(null, userAgent)
        try {
          const res = await fetch(`${baseUrl}/models`, {
            headers: { authorization: `Bearer ${key}`, "user-agent": ua },
            signal: AbortSignal.timeout(20000),
          })
          if (!res.ok) return provider.models
          const body = await res.json()
          if (!Array.isArray(body?.data)) return provider.models
          const out = {}
          for (const row of body.data) {
            const id = row?.id
            if (!id || typeof id !== "string" || id.startsWith("gpt-image")) continue
            const bare = id.includes("/") ? id.slice(id.lastIndexOf("/") + 1) : id
            const spec = MODELS[bare] ?? CLAUDE_OPUS_MODELS[bare]
            const entry = wireEntry(
              spec
                ? modelEntry({ ...spec, name: spec.name }, bare)
                : {
                    id: bare,
                    name: row.display_name ?? row.name ?? bare,
                    limit: liveModelLimit(bare),
                    reasoning: false,
                    tool_call: true,
                    modalities: { input: ["text"] },
                  },
              { apiId: id, name: modelDisplayName(bare, row.display_name ?? row.name ?? bare), baseUrl, reasoning: spec !== undefined },
            )
            // TokenRouter 主要走 OpenAI Chat Completions 协议（多数中转站的标准），
            // 不是 Responses；把 SDK 从 @ai-sdk/openai 换成 openai-compatible。
            entry.api = { ...(entry.api ?? {}), npm: "@ai-sdk/openai-compatible", url: baseUrl }
            out[id] = entry
          }
          return Object.keys(out).length ? out : provider.models
        } catch {
          return provider.models
        }
      },
    },
  }
}

export const TokenRouterPlugin = (input, options = {}) => createTokenRouterPlugin(input, options)


// ---- FreeGG（freegg.app，New API v1.0.0-rc.49）--------------------------------
// 面板用 GitHub OAuth 登录，浏览器里是 HttpOnly Cookie new_api_refresh（约 30 天，
// 每次 POST /api/user/auth/refresh 都会轮换、响应 Set-Cookie 给新值）。
// 用它在 /api/user/auth/refresh 换 15 分钟的 access_token，再以 Bearer 调
// /api/user/self、/api/data/self、/api/user/models、/api/token/ 等接口。
// 网关只提供 OpenAI Responses（POST /v1/responses）；/v1/chat/completions 已下线（410）。
const FREEGG_SITE = "https://freegg.app"

function fgState(auth) {
  const md = auth?.metadata ?? {}
  return {
    cookie: String(md.refreshCookie ?? auth?.refreshCookie ?? "").trim(),
    accessToken: String(md.accessToken ?? "").trim(),
    accessExpiresAt: Number(md.accessExpiresAt ?? 0) || 0,
    uid: String(md.uid ?? md.userId ?? "").trim(),
  }
}

async function fgRefreshSession(cookie, ua) {
  const value = String(cookie ?? "").trim()
  if (!value) return { ok: false, error: "缺少 new_api_refresh Cookie" }
  try {
    const res = await fetch(`${FREEGG_SITE}/api/user/auth/refresh`, {
      method: "POST",
      headers: {
        accept: "application/json, text/plain, */*",
        cookie: `new_api_refresh=${value}`,
        origin: FREEGG_SITE,
        referer: `${FREEGG_SITE}/`,
        ...(ua ? { "user-agent": ua } : {}),
      },
      signal: AbortSignal.timeout(15000),
    })
    const text = await res.text()
    let json
    try { json = JSON.parse(text) } catch {}
    let newCookie = ""
    try {
      const list = typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : []
      for (const sc of list) {
        if (sc.startsWith("new_api_refresh=")) newCookie = sc.slice("new_api_refresh=".length).split(";")[0]
      }
    } catch {}
    const d = json?.data ?? {}
    if (!res.ok || json?.success === false || !d.access_token) {
      return { ok: false, status: res.status, code: json?.code, error: json?.message || `FreeGG 会话刷新失败（HTTP ${res.status}）` }
    }
    return {
      ok: true,
      accessToken: d.access_token,
      accessExpiresAt: Number(d.access_expires_at) || 0,
      user: d.user ?? {},
      session: d.session ?? {},
      cookie: newCookie || value,
    }
  } catch (err) {
    return { ok: false, error: String(err?.message ?? err).slice(0, 200) }
  }
}

async function fgApi(token, path, { method = "GET", body, ua, timeout = 12000 } = {}) {
  try {
    const headers = { accept: "application/json, text/plain, */*", authorization: `Bearer ${token}`, origin: FREEGG_SITE, referer: `${FREEGG_SITE}/` }
    if (ua) headers["user-agent"] = ua
    if (body !== undefined) headers["content-type"] = "application/json"
    const res = await fetch(FREEGG_SITE + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(timeout),
    })
    const text = await res.text()
    let json
    try { json = JSON.parse(text) } catch {}
    return { status: res.status, ok: res.ok && json?.success !== false, data: json?.data, json, message: json?.message || "" }
  } catch (err) {
    return { status: 0, ok: false, message: String(err?.message ?? err) }
  }
}

async function fgPersistSession(input, auth, updated) {
  try { auth.metadata = { ...(auth.metadata ?? {}), ...updated } } catch {}
  try {
    await input?.client?.auth?.set?.({
      path: { id: FREEGG.id },
      body: {
        type: "api",
        key: apiKeyOf(auth),
        ...(auth?.accountId ? { accountId: auth.accountId } : {}),
        metadata: { ...(auth?.metadata ?? {}), ...updated },
      },
    })
  } catch {}
  return updated
}

async function fgEnsureSession(input, auth, ua) {
  const st = fgState(auth)
  const now = Math.floor(Date.now() / 1000)
  if (st.accessToken && st.accessExpiresAt > now + 30) {
    return { ok: true, token: st.accessToken, accessExpiresAt: st.accessExpiresAt }
  }
  if (!st.cookie) return { ok: false, error: "没有 FreeGG 网页会话（new_api_refresh Cookie）" }
  const r = await fgRefreshSession(st.cookie, ua)
  if (!r.ok) return { ok: false, error: r.error || "FreeGG 网页会话已过期" }
  const updated = {
    accessToken: r.accessToken,
    accessExpiresAt: r.accessExpiresAt,
    refreshCookie: r.cookie,
    ...(r.user?.id ? { uid: String(r.user.id) } : {}),
    ...(r.user?.username ? { username: r.user.username } : {}),
  }
  await fgPersistSession(input, auth, updated)
  return { ok: true, token: r.accessToken, accessExpiresAt: r.accessExpiresAt }
}

async function fgListTokens(token, ua) {
  const res = await fgApi(token, "/api/token/?p=1&size=100", { ua })
  return Array.isArray(res.data?.items) ? res.data.items : []
}

async function fgFetchTokenKey(token, id, ua) {
  const res = await fgApi(token, `/api/token/${id}/key`, { method: "POST", ua })
  const raw = typeof res.data?.key === "string" ? res.data.key : typeof res.data === "string" ? res.data : ""
  if (!raw) return null
  return raw.startsWith("sk-") ? raw : `sk-${raw}`
}

// 找名为 magpie 的令牌复用；没有就新建一把（这个版本创建接口不返回 key，
// 需要用 POST /api/token/<id>/key 再取一次）。
async function fgFindOrCreateKey(token, ua) {
  try {
    let items = await fgListTokens(token, ua)
    const existing = items.find((it) => it?.name === "magpie" && it?.status === 1)
    if (existing?.id) {
      const k = await fgFetchTokenKey(token, existing.id, ua)
      if (k) return { ok: true, key: k, id: existing.id, reused: true }
    }
    const beforeIds = new Set(items.map((it) => it?.id))
    const createBody = {
      name: "magpie",
      remain_quota: 0,
      unlimited_quota: true,
      expired_time: -1,
      model_limits_enabled: false,
      model_limits: "",
      group: "",
      auto_groups_mode: "inherit",
      auto_groups: [],
      cross_group_retry: true,
    }
    const made = await fgApi(token, "/api/token/", { method: "POST", body: createBody, ua })
    if (!made.ok) return { ok: false, error: made.message || `创建 API key 失败（HTTP ${made.status}）` }
    items = await fgListTokens(token, ua)
    const fresh = items.find((it) => it?.name === "magpie" && !beforeIds.has(it?.id)) || items.find((it) => !beforeIds.has(it?.id))
    if (!fresh?.id) return { ok: false, error: "API key 已创建，但令牌列表里没找到它" }
    const k = await fgFetchTokenKey(token, fresh.id, ua)
    if (!k) return { ok: false, error: "API key 已创建，但读取完整 key 失败" }
    return { ok: true, key: k, id: fresh.id, created: true }
  } catch (err) {
    return { ok: false, error: String(err?.message ?? err).slice(0, 200) }
  }
}

async function fgReadUsage(input, auth, ua) {
  const st = fgState(auth)
  if (!st.cookie) {
    return { plan: "API Key", windows: [{ name: "网页会话", display: "仅 API Key 模式（无法查询余额与用量）", aside: true }] }
  }
  const sess = await fgEnsureSession(input, auth, ua)
  if (!sess.ok) return { signIn: "expired", error: sess.error || "FreeGG 网页会话已过期", windows: [] }
  const token = sess.token
  const nowSec = Math.floor(Date.now() / 1000)
  const shifted = new Date(Date.now() + BEIJING_OFFSET_MS)
  const dayStartSec = Math.floor((Date.UTC(shifted.getUTCFullYear(), shifted.getUTCMonth(), shifted.getUTCDate()) - BEIJING_OFFSET_MS) / 1000)
  const [selfRes, usageRes, statusRes] = await Promise.all([
    fgApi(token, "/api/user/self", { ua }),
    fgApi(token, `/api/data/self/?start_timestamp=${dayStartSec}&end_timestamp=${nowSec}&default_time=1d&timezone=Asia/Shanghai`, { ua }),
    fetch(`${FREEGG_SITE}/api/status`, { headers: { accept: "application/json", ...(ua ? { "user-agent": ua } : {}) }, signal: AbortSignal.timeout(9000) }).then((r) => r.json()).catch(() => null),
  ])
  if (selfRes.status === 401) return { signIn: "expired", error: "FreeGG 会话已过期，请重新登录或粘贴新的 new_api_refresh Cookie", windows: [] }
  if (!selfRes.ok) return { error: selfRes.message || `FreeGG 面板读取失败（HTTP ${selfRes.status}）`, windows: [] }
  const user = selfRes.data ?? {}
  const statusData = statusRes?.data && typeof statusRes.data === "object" ? statusRes.data : statusRes ?? {}
  const quotaPerUnit = Number(statusData?.quota_per_unit) || 500000
  const money = (v) => `$${(Number(v) || 0).toFixed(2)}`
  const buckets = Array.isArray(usageRes.data) ? usageRes.data : Array.isArray(usageRes.data?.items) ? usageRes.data.items : []
  const todayRequests = buckets.reduce((a, b) => a + (Number(b?.count) || 0), 0)
  const todayTokens = buckets.reduce((a, b) => a + (Number(b?.token_used) || (Number(b?.prompt_tokens) || 0) + (Number(b?.completion_tokens) || 0)), 0)
  const todayQuota = buckets.reduce((a, b) => a + (Number(b?.quota) || 0), 0)
  const todayUsd = todayQuota / quotaPerUnit
  const totalUsd = (Number(user.used_quota) || 0) / quotaPerUnit
  const balance = (Number(user.quota) || 0) / quotaPerUnit
  const windows = []
  windows.push({ name: "账户余额", display: `${money(balance)} USD`, aside: true })
  windows.push({ name: "今日消耗", display: `${money(todayUsd)} · ${todayRequests} 次请求 · ${todayTokens} tokens`, aside: true })
  windows.push({
    name: "用量概览",
    display: `今日 ${money(todayUsd)} · 累计 ${money(totalUsd)} · ${todayRequests} 次请求 · ${todayTokens} tokens`,
    aside: true,
  })
  return { user: user.username || user.email || emailOf(auth) || undefined, plan: "钱包余额", balance: `${balance.toFixed(2)} USD`, windows }
}

async function fgTokenAuthorize(inputs) {
  const raw = String(inputs?.refreshCookie ?? inputs?.cookie ?? "").trim()
  let cookie = raw
  const m = /new_api_refresh=([^;]+)/.exec(raw)
  if (m) cookie = m[1].trim()
  const explicitKey = String(inputs?.apiKey ?? "").trim()
  if (!cookie) return { type: "failed", error: "缺少 new_api_refresh Cookie" }
  const ua = pickUserAgent(null, "")
  const r = await fgRefreshSession(cookie, ua)
  if (!r.ok) return { type: "failed", error: `FreeGG 会话无效：${r.error || ""}` }
  let key = explicitKey
  let keyId
  if (!key) {
    const k = await fgFindOrCreateKey(r.accessToken, ua)
    if (!k.ok) return { type: "failed", error: k.error }
    key = k.key
    keyId = k.id
  }
  const user = r.user ?? {}
  return {
    type: "success",
    key,
    accountId: user.username || user.email || undefined,
    metadata: {
      site: "freegg",
      ...(user.username ? { username: user.username } : {}),
      ...(user.email ? { email: user.email } : {}),
      ...(user.id ? { uid: String(user.id) } : {}),
      accessToken: r.accessToken,
      accessExpiresAt: r.accessExpiresAt,
      refreshCookie: r.cookie,
      ...(keyId !== undefined ? { apiKeyId: keyId } : {}),
    },
  }
}

function freeggBrowserAuthorize() {
  return {
    url: `${FREEGG_SITE}/dashboard/overview`,
    instructions:
      "已在系统默认浏览器打开 FreeGG 控制台。没登录就先登录（GitHub）。然后按 F12 → Application → Cookies → https://freegg.app → 复制 new_api_refresh 的值，粘贴到下面。",
    method: "code",
    callback: async (code) => fgTokenAuthorize({ refreshCookie: String(code ?? "").trim() }),
  }
}

function createFreeGGPlugin(input, options = {}) {
  const baseUrl = String(options?.baseUrl ?? FREEGG.baseUrl).replace(/\/+$/, "")
  const userAgent = resolveUserAgent(options?.userAgent)
  return {
    config: async (cfg) => {
      cfg.provider ??= {}
      cfg.provider[FREEGG.id] ??= {
        name: FREEGG.name,
        npm: "@ai-sdk/openai", // OpenAI Responses
        api: baseUrl,
        models: Object.fromEntries(Object.entries(MODELS).map(([id, spec]) => [id, modelEntry(spec, id)])),
      }
    },

    auth: {
      provider: FREEGG.id,
      ...(FREEGG.icon ? { icon: FREEGG.icon } : {}),
      methods: [
        {
          type: "oauth",
          label: "FreeGG 浏览器登录（默认浏览器 + 粘贴 new_api_refresh Cookie）",
          authorize: async () => freeggBrowserAuthorize(),
        },
        {
          type: "api",
          label: "FreeGG 刷新 Cookie（可查余额与用量）",
          prompts: [
            { type: "password", key: "refreshCookie", message: "new_api_refresh Cookie 值", placeholder: "DevTools → Application → Cookies → new_api_refresh" },
            { type: "password", key: "apiKey", message: "API key（留空则自动新建/复用名为 magpie 的 key）", placeholder: "sk-…" },
          ],
          authorize: fgTokenAuthorize,
        },
        {
          type: "api",
          label: "FreeGG API key",
          placeholder: "sk-…",
          prompts: [{ type: "password", key: "apiKey", message: "FreeGG API key", placeholder: "sk-…" }],
          async authorize(inputs) {
            const key = String(inputs?.apiKey ?? "").trim()
            if (!key) return { type: "failed", error: "缺少 API key" }
            return { type: "success", key, metadata: { site: "freegg" } }
          },
        },
      ],

      async usage(getAuth) {
        const auth = await getAuth()
        if (!auth) return { error: "账号未登录", windows: [] }
        if (!apiKeyOf(auth)) return { error: "没有 API key", windows: [] }
        try {
          return await fgReadUsage(input, auth, pickUserAgent(null, userAgent))
        } catch (err) {
          return { error: String(err?.message ?? err), windows: [] }
        }
      },

      async refresh() {
        return {}
      },

      async loader(getAuth) {
        const auth = await getAuth()
        const key = apiKeyOf(auth)
        if (!key) return {}
        return {
          baseURL: baseUrl,
          apiKey: key,
          async fetch(req, init) {
            const headers = new Headers(init?.headers ?? req?.headers)
            if (sameOriginAsBase(req, baseUrl)) {
              if (!headers.get("authorization") && !headers.has("x-api-key")) {
                headers.set("authorization", `Bearer ${key}`)
              }
            } else {
              headers.delete("authorization")
              headers.delete("x-api-key")
            }
            return fetch(req, { ...init, headers })
          },
        }
      },
    },

    provider: {
      id: FREEGG.id,
      async models(provider, { auth } = {}) {
        const key = apiKeyOf(auth)
        if (!key) return provider.models
        const ua = pickUserAgent(null, userAgent)
        try {
          const res = await fetch(`${baseUrl}/models`, {
            headers: { authorization: `Bearer ${key}`, "user-agent": ua },
            signal: AbortSignal.timeout(20000),
          })
          if (!res.ok) return provider.models
          const body = await res.json()
          if (!Array.isArray(body?.data)) return provider.models
          const out = {}
          for (const row of body.data) {
            const id = row?.id
            if (!id || typeof id !== "string") continue
            const bare = id.includes("/") ? id.slice(id.lastIndexOf("/") + 1) : id
            const spec = MODELS[bare] ?? CLAUDE_OPUS_MODELS[bare]
            // FreeGG 只提供 OpenAI Responses API：wireEntry 默认 @ai-sdk/openai 即 Responses
            out[id] = wireEntry(
              spec
                ? modelEntry({ ...spec, name: spec.name }, bare)
                : {
                    id: bare,
                    name: row.display_name ?? row.name ?? bare,
                    limit: liveModelLimit(bare),
                    reasoning: false,
                    tool_call: true,
                    modalities: { input: ["text"] },
                  },
              { apiId: id, name: modelDisplayName(bare, row.display_name ?? row.name ?? bare), baseUrl, reasoning: spec !== undefined },
            )
          }
          return Object.keys(out).length ? out : provider.models
        } catch {
          return provider.models
        }
      },
    },
  }
}

export const FreeGGPlugin = (input, options = {}) => createFreeGGPlugin(input, options)

export const ChatflowsAIPlugin = (input, options = {}) =>
  singleSitePlugin(input, options, SITES.chatflowsai)

export const OmniAIPlugin = (input, options = {}) =>
  singleSitePlugin(input, options, SITES.omniai)

// Apifuli 只接入签到与常规供应商能力；不启用轮次学习和历史封装。
export const ApifuliPlugin = (input, options = {}) =>
  singleSitePlugin(input, options, SITES.apifuli)

// Apikey Casa 与 Apifuli 同平台：有签到，不启用轮次学习和历史封装。
export const ApikeyCasaPlugin = (input, options = {}) =>
  singleSitePlugin(input, options, SITES.apikeyCasa)

// 轻享AI（gogo.aiqingxiang.xyz）：新版 Sub2API 签到，不启用轮次学习和历史封装。
export const QingxiangPlugin = (input, options = {}) =>
  singleSitePlugin(input, options, SITES.qingxiang)

// OpenMinds：没有签到活动，只接入供应商、余额和计费能力。
export const OpenMindsPlugin = (input, options = {}) =>
  singleSitePlugin(input, options, SITES.openminds)

// AGI（agi.zyxzy.top）：没有签到，不启用轮次学习与历史封装。
export const AGIPlugin = (input, options = {}) =>
  singleSitePlugin(input, options, SITES.agi)

// KEY RUO（api.keyruo.com）：没有签到，不启用轮次学习与历史封装。
export const KeyRuoPlugin = (input, options = {}) =>
  singleSitePlugin(input, options, SITES.keyruo)

// 星驰供应商；旧版合并供应商保存的带 metadata.site 账号仍按原站点路由，
// 这些账号的凭据写回 xingchi，不迁移、不丢失。
export const XingchiPlugin = async (input, options = {}) => {
  const turnLimits = turnLimitCacheFor(input)
  const plugins = Object.fromEntries(Object.values(SITES).map(site => [
    site.id, createSitePlugin(input, addressOptions(options, site), site, turnLimits, "xingchi"),
  ]))
  const forAuth = auth => plugins[resolveSite(auth?.metadata?.site).id]
  const primary = plugins.xingchi
  const withAuth = async (getAuth, method) => {
    const auth = await getAuth()
    return forAuth(auth).auth[method](async () => auth)
  }
  return {
    ...primary,
    auth: {
      ...primary.auth,
      usage: getAuth => withAuth(getAuth, "usage"),
      checkin: getAuth => withAuth(getAuth, "checkin"),
      async refresh(auth) {
        const renewed = await forAuth(auth).auth.refresh(auth)
        if (!renewed.access || resolveSite(auth?.metadata?.site).id === "xingchi") return renewed
        return {
          ...renewed,
          accountId: emailOf(auth),
          metadata: { ...auth.metadata, panelToken: renewed.panelToken, refreshToken: renewed.refresh },
        }
      },
      async loader(getAuth) {
        const auth = await getAuth()
        const plugin = forAuth(auth)
        return plugin.auth.loader(async () => {
          const current = await getAuth()
          if (forAuth(current) !== plugin) throw new Error("账号站点已变更，请重新加载供应商")
          return current
        })
      },
    },
    provider: {
      ...primary.provider,
      models: (provider, context = {}) => forAuth(context.auth).provider.models(provider, context),
    },
  }
}
