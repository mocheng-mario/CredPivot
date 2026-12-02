import {readBrowserSettings, siteEnabled, updateBrowserSettings, rulesMatch} from "./browser_settings.js";

const ENABLED_SITES = "passkey_enabled_sites";
let afterSiteChange = async () => {};
export function onPasskeySitesChanged(listener) { afterSiteChange = listener; }
const active = new Map();
const pendingMfaFills = new Map();
const PAGE_SCRIPT = "credpivot-passkey-page";
const RELATED_ORIGIN_TIMEOUT_MS = 5000;
const MAX_RELATED_ORIGIN_BYTES = 16 * 1024;
const DELIVERY_GRACE_MS = 2000;

export function trackMfaFill(tabId, origin) {
  const key = `${tabId}:${origin}`;
  const pending = pendingMfaFills.get(key) ?? new Set();
  let finish;
  const completion = new Promise((resolve) => { finish = resolve; });
  pending.add(completion);
  pendingMfaFills.set(key, pending);
  return () => {
    pending.delete(completion);
    if (pending.size === 0) pendingMfaFills.delete(key);
    finish();
  };
}

function rpIdMatchesHost(rpId, host) {
  if (rpId == null || rpId === "") return true;
  // 此处只预筛选主机关系，Core 会用 PSL 拒绝公共后缀 RP。
  return host === rpId || (host.endsWith(`.${rpId}`) && host.length > rpId.length + 1);
}

async function fetchRelatedOrigins(rpId, signal) {
  // RP ID 来自网页，只允许规范 DNS 主机名，不能作为任意 URL 或 IP 使用。
  if (typeof rpId !== "string" || rpId.length > 253 ||
      !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(rpId)) return null;
  // 扩展清单的 connect-src 对 Fetch 的每一跳生效，阻止降级到 HTTP。
  const response = await fetch(`https://${rpId}/.well-known/webauthn`, {
    credentials: "omit", referrerPolicy: "no-referrer", redirect: "follow", cache: "no-store", signal,
  });
  const type = response.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase();
  if (!response.url.startsWith("https://") || response.status !== 200 || type !== "application/json" || !response.body) {
    void response.body?.cancel().catch(() => {});
    return response.status === 408 || response.status === 429 || response.status >= 500
      ? {retryable:true} : null;
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", {fatal: true});
  let size = 0;
  let body = "";
  try {
    while (true) {
      const {done, value} = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_RELATED_ORIGIN_BYTES) return null;
      try { body += decoder.decode(value, {stream: true}); }
      catch (_) { return null; }
    }
    let origins;
    try { origins = JSON.parse(body + decoder.decode())?.origins; }
    catch (_) { return null; }
    return Array.isArray(origins) && origins.length > 0 && origins.every((item) => typeof item === "string")
      ? {origins} : null;
  } finally {
    void reader.cancel().catch(() => {});
  }
}

async function sessionPasskeySelection(tabId, origin) {
  if (!tabId || !origin?.startsWith("https://")) return {};
  const key = `selected_account:${tabId}:${origin}`;
  const stored = await chrome.storage.session.get(key);
  const id = stored[key];
  // 显式保存的空串表示「独立账号」，不向 App 建议关联。
  if (typeof id !== "string" || !id) return {};
  const mfaKey = `selected_mfa:${tabId}:${origin}:${id}`;
  const selection = await chrome.storage.session.get([key, mfaKey]);
  if (selection[key] !== id) return {};
  const mfa = selection[mfaKey];
  return {
    suggested_linked_login_id: id,
    ...(typeof mfa === "string" && mfa ? {suggested_mfa_id: mfa} : {}),
  };
}

function siteEnabledInMap(sites, origin) {
  if (Object.prototype.hasOwnProperty.call(sites, origin)) return sites[origin] === true;
  return true;
}

export async function syncPasskeyScripts() {
  // 由清单在 document_start 注入，清理旧版本遗留的动态注册，避免重复接管。
  if ((await chrome.scripting.getRegisteredContentScripts({ids:[PAGE_SCRIPT]})).length) {
    await chrome.scripting.unregisterContentScripts({ids:[PAGE_SCRIPT]});
  }
}

export async function enablePasskeySiteIfUnset(origin) {
  const stored = await chrome.storage.local.get(ENABLED_SITES);
  const sites = stored[ENABLED_SITES] || {};
  return siteEnabledInMap(sites, origin);
}

export async function passkeySiteState(origin) {
  const settings = await readBrowserSettings();
  return siteEnabled(settings.passkey, origin);
}

export async function setPasskeySiteState(origin, enabled) {
  await updateBrowserSettings(({passkey}) => {
    if (enabled) {
      passkey.deny = passkey.deny.filter((rule) => !(rule.match_mode === "exact_origin" && rule.uri === origin));
      if (passkey.default_enabled === false && !rulesMatch(passkey.allow, origin) && passkey.allow.length < 100) {
        passkey.allow.push({id: crypto.randomUUID(), uri: origin, match_mode: "exact_origin"});
      }
    } else if (!rulesMatch(passkey.deny, origin) && passkey.deny.length < 100) {
      passkey.deny.push({id: crypto.randomUUID(), uri: origin, match_mode: "exact_origin"});
    }
  });
  await syncPasskeyScripts();
  try { await afterSiteChange(); } catch (_) { /* 本机 App 未连接时保留浏览器里的开关。 */ }
  for (const request of active.values()) {
    if (request.origin === origin && !enabled) request.controller.abort();
  }
}

async function checkDocument(request) {
  request.controller.signal.throwIfAborted();
  const tab = await chrome.tabs.get(request.tabId);
  if (!tab.url || new URL(tab.url).origin !== request.origin) throw new Error("网页来源已改变");
  const response = await chrome.tabs.sendMessage(request.tabId, {type:"passkey_document_check"},
    {frameId:0,...(request.documentId ? {documentId:request.documentId} : {})});
  if (response?.document_token !== request.documentToken) throw new Error("页面已跳转，请重新操作");
  request.controller.signal.throwIfAborted();
  return tab.active && response.focused === true;
}

function supported(kind, options) {
  if (!options || typeof options !== "object" || JSON.stringify(options).length > 64 * 1024) return false;
  if (options.extensions && Object.keys(options.extensions).some((key) => key !== "credProps" &&
      !(key === "appid" && kind === "get") && !(key === "appidExclude" && kind === "create"))) return false;
  const attachment = options.authenticatorSelection?.authenticatorAttachment;
  if (attachment !== undefined && attachment !== "platform") return false;
  if (options.attestation === "enterprise") return false;
  if (kind === "create") {
    const params = options.pubKeyCredParams;
    if (!Array.isArray(params) || (params.length > 0 && !params.some((p) => p?.type === "public-key" && p.alg === -7))) return false;
  }
  return true;
}

function appUnavailable(response) {
  return response?.code === "app_unreachable" || response?.code === "browser_integration_disabled";
}

export function cancelPasskey(message, sender) {
  const request = active.get(message.request_id);
  if (!request || sender.frameId !== 0 || request.tabId !== sender.tab?.id ||
      request.documentToken !== message.document_token) return;
  if (!request.documentId || request.documentId === sender.documentId) request.controller.abort();
}

export async function handlePasskey(message, sender, sendNative, gateGeneration = () => 0) {
  if (sender.frameId !== 0 || !sender.tab?.id || !/^https:\/\//.test(sender.url || "") ||
      !["create","get"].includes(message.kind) || typeof message.request_id !== "string" ||
      !/^[0-9a-f-]{36}$/.test(message.request_id) || typeof message.document_token !== "string") {
    return {error:{name:"SecurityError",message:"通行密钥仅支持顶层 HTTPS 页面"}};
  }
  const {origin, hostname} = new URL(sender.url);
  if ([...active.values()].some((r) => r.tabId === sender.tab.id) || active.size >= 8) {
    return {error:{name:"NotAllowedError",message:"已有通行密钥请求正在处理"}};
  }
  const request = {tabId:sender.tab.id,documentId:sender.documentId ?? null,documentToken:message.document_token,origin,controller:new AbortController()};
  active.set(message.request_id,request);
  const options = message.options;
  const requested = Number(options?.timeout);
  const latest = Date.now() + (Number.isFinite(requested) && requested > 0 ? Math.floor(Math.min(requested,120_000)) : 120_000);
  const expires = Number.isSafeInteger(message.deadline_ms) ? Math.min(latest, message.deadline_ms) : latest;
  const deliveryExpires = expires + DELIVERY_GRACE_MS;
  let started = false;
  let sent = false;
  let waitingForGate = false, gateRequested = false;
  let waitingForBrowserFocus = false;
  let expectedGateGeneration;
  try {
    if (!await passkeySiteState(origin) || !supported(message.kind,options)) return {fallback:true};
    const rpId = message.kind === "create" ? options.rp?.id : options.rpId;
    if (rpId != null && typeof rpId !== "string") return {fallback:true};
    const relatedOrigin = !rpIdMatchesHost(rpId, hostname);
    let originLookup = null;
    let checkRelatedOrigin = relatedOrigin;
    let userRequestedRetry = false;
    const mfaFills = pendingMfaFills.get(`${request.tabId}:${origin}`);
    // 网页可能在验证码的 input 事件中发起录入；等填充结果和账号记录写入后再取默认值。
    if (message.kind === "create" && mfaFills) await Promise.all(mfaFills);
    // 以 Chrome 提供的发送方 URL/documentId 为准，忽略网页自报的 origin。
    while (Date.now() < expires || (started && !waitingForBrowserFocus && Date.now() < deliveryExpires)) {
      let documentFocused = await checkDocument(request);
      if (waitingForBrowserFocus) {
        if (documentFocused && Date.now() < expires) return {fallback:true};
        await new Promise((resolve) => setTimeout(resolve,150));
        continue;
      }
      if (checkRelatedOrigin) {
        const budget = Math.min(RELATED_ORIGIN_TIMEOUT_MS, expires - Date.now());
        if (budget <= 0) break;
        const signal = AbortSignal.any([request.controller.signal, AbortSignal.timeout(budget)]);
        originLookup = await fetchRelatedOrigins(rpId, signal).catch(() => ({retryable:true}));
        documentFocused = await checkDocument(request);
        if (Date.now() >= expires) break;
        if (!originLookup?.origins) {
          console.debug("[CredPivot] passkey related origins lookup did not return a declaration");
          if (message.kind !== "create") return {fallback:true};
        }
        if (!await passkeySiteState(origin)) return {fallback:true};
        checkRelatedOrigin = false;
      }
      if (waitingForGate) {
        // 取消验证后只读状态并结束；不能再次 begin 重建待验证标记，导致指纹反复弹出。
        const state = await sendNative({action:"status"});
        await checkDocument(request);
        if (relatedOrigin && appUnavailable(state)) return {fallback:true};
        if (expectedGateGeneration !== gateGeneration()) {
          return {error:{name:"NotAllowedError",message:"已有其他验证请求，请重新发起本次操作"}};
        }
        if (!state?.ok) return {error:{name:"NotAllowedError",message:state?.message || "无法读取本机验证状态"}};
        if (state.payload?.extension_gate_active && state.payload?.unlocked && state.payload?.database_attached) {
          waitingForGate = false;
        } else {
          if (state.payload?.extension_gate_pending !== true) {
            return {error:{name:"NotAllowedError",message:state.payload?.extension_gate_pending === false
              ? "验证已取消，请先在扩展中点击「连接与验证」，再重试通行密钥操作" : "请更新 App，或先在插件面板完成验证后重试"}};
          }
          await new Promise((resolve) => setTimeout(resolve,500));
          continue;
        }
      }
      let beginPayload = {action:"passkey.begin",passkey_request_id:message.request_id,origin,kind:message.kind,options,deadline_ms:expires,
        show_origin_warning:message.kind === "create" && relatedOrigin && (documentFocused || userRequestedRetry),
        origin_lookup_retryable:originLookup?.retryable === true,
        ...(originLookup?.origins ? {related_origins:originLookup.origins} : {})};
      if (!started && message.kind === "create") {
        beginPayload = {...beginPayload, ...await sessionPasskeySelection(request.tabId, origin)};
      }
      request.controller.signal.throwIfAborted();
      const collecting = Date.now() >= expires;
      if (collecting && (!started || Date.now() >= deliveryExpires)) break;
      sent = true;
      const response = await sendNative(started ? {action:"passkey.poll",passkey_request_id:message.request_id,origin} : beginPayload);
      await checkDocument(request);
      const result = response?.payload;
      if (response?.ok && result?.state === "done" && result.credential) {
        sent = false; // Agent 已移除这次请求，结果回包无需等待取消。
        if (Date.now() >= deliveryExpires) break;
        if (message.kind === "create") void enablePasskeySiteIfUnset(origin).catch(() => {});
        return {credential:result.credential};
      }
      if (response?.ok && result?.state === "pending" && !collecting) {
        started = true;
        const remaining = expires - Date.now();
        if (remaining > 0) await new Promise((resolve) => setTimeout(resolve, Math.min(350, remaining)));
        continue;
      }
      if (Date.now() >= expires) break;
      if (!response?.ok) {
        if (relatedOrigin && !started && appUnavailable(response)) {
          // App 明确未接管；已建立的验证请求仍交给 finally 清理。
          sent = gateRequested;
          return {fallback:true};
        }
        // 仅首次连接可等待解锁；操作中途失去授权立即失败，不静默重新签名。
        if (!started && !gateRequested && response?.code === "extension_gate_required") {
          gateRequested = true;
          waitingForGate = true;
          expectedGateGeneration = gateGeneration();
          await new Promise((resolve) => setTimeout(resolve,500));
          continue;
        }
        return {error:{name:"NotAllowedError",message:response?.message || "CredPivot 操作失败"}};
      }
      if (result?.state === "retry_origin" && started && originLookup?.retryable && message.kind === "create") {
        // Agent 已消费旧提示的结果。用同一页面、请求和期限重新读取 RP 声明。
        started = false;
        checkRelatedOrigin = true;
        userRequestedRetry = true;
        continue;
      }
      if (result?.state === "fallback") {
        if (started) sent = false; // Agent 已消费用户选择的回退结果。
        if (result.wait_for_focus !== true) return {fallback:true};
        // App 可能仍在前台。等原页面恢复焦点后再交回浏览器创建，原请求的期限仍然生效。
        waitingForBrowserFocus = true;
        continue;
      }
      if (result?.state === "done") {
        sent = false;
        if (result.error) return {error:result.error};
      }
      throw new Error("无效的通行密钥响应");
    }
    return {error:{name:"NotAllowedError",message:"通行密钥请求已超时"}};
  } catch (_) {
    return {error:{name:"NotAllowedError",message:"页面已改变、操作已取消或本机连接中断，请重试"}};
  } finally {
    active.delete(message.request_id);
    if (sent) {
      // 清理绑定原请求 ID，失去连接时由 Agent 按期限回收。
      void sendNative({action:'extension.cancel',gate_request_id:message.request_id}).catch(() => {});
      void sendNative({action:"passkey.cancel",passkey_request_id:message.request_id}).catch(() => {});
    }
  }
}
