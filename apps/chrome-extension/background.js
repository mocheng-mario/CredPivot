import {
  runFillLoginOnTab,
  runFillOtpFromVaultOnTab,
  runOtpFillOnTab,
  requestPageContext,
} from "./fill_flow.js";
import {handlePasskey, cancelPasskey, passkeySiteState, setPasskeySiteState, syncPasskeyScripts, enablePasskeySiteIfUnset, onPasskeySitesChanged, trackMfaFill} from "./passkey_background.js";
import {addMfa, cancelMfa, cancelMfaIfOriginChanged} from "./mfa_background.js";
import {readBrowserSettings, writeBrowserSettings, updateBrowserSettings, acceptBrowserSettings, siteEnabled, savePromptEnabled, usesSingleConfirmation, addExactDeny, isUnsupportedRegex} from "./browser_settings.js";

chrome.runtime.onInstalled.addListener(() => {
  installInlineMenus();
  void syncBrowserSettings().catch(() => {});
  void readBrowserSettings().then(() => publishPasskeySites()).catch(() => {});
  void syncPasskeyScripts().catch(() => {});
  // 更新后旧标签页的脚本上下文可能失效，主动升级非敏感 UI，不重放填充或认证。
  void chrome.tabs.query({}).then((tabs) => Promise.allSettled(tabs
    .filter((tab) => tab.id && /^https?:\/\//.test(tab.url || ''))
    .map((tab) => chrome.scripting.executeScript({target:{tabId:tab.id,frameIds:[0]},files:['content.js'],world:'ISOLATED'}))))
    .catch(() => {});
});
chrome.runtime.onStartup.addListener(() => {
  void refreshInlineMenus().catch(() => {});
  void syncBrowserSettings().catch(() => {});
  void readBrowserSettings().then(() => publishPasskeySites()).catch(() => {});
  void syncPasskeyScripts().catch(() => {});
});

const HOST_NAME = "com.credpivot.chrome.m0";
const NATIVE_IDLE_DISCONNECT_MS = 5 * 60 * 1000;
const PROTOCOL_VERSION = 2;
const NATIVE_REQUEST_TIMEOUT_MS = 30_000;
const mfaResults = new Map();
let nativeGateGeneration = 0;

const loginFillChecks = new Map();
const mfaFillChecks = new Map();
const fillAuthorizationCodes = new Set([
  "app_unreachable", "agent_unavailable", "agent_timeout", "host_outdated", "native_connection",
  "peer_denied", "browser_parent_denied", "protocol_mismatch", "locked", "auth_required",
  "extension_gate_required", "extension_gate_cancelled", "extension_gate_paused",
  "browser_integration_disabled",
]);
const loginFillFailureCodes = new Set([
  ...fillAuthorizationCodes, "origin_mismatch", "frame_mismatch", "document_mismatch",
  "target_changed", "inline_session_expired",
  "no_login_fields", "not_found", "request_gone", "forbidden",
]);
const mfaFillFailureCodes = new Set([
  ...fillAuthorizationCodes, "origin_mismatch", "document_mismatch", "target_changed",
  "forbidden", "vault", "no_otp_code", "no_otp_field", "write_unconfirmed",
]);

function notifyCheckChanged(type, tabId) {
  try { void chrome.runtime.sendMessage({type, tab_id:tabId}).catch(() => {}); }
  catch (_) { /* 弹窗通知失败不影响实际操作。 */ }
}

function clearLoginFillCheck(tabId) {
  if (loginFillChecks.delete(tabId)) notifyCheckChanged("login_fill_check_changed", tabId);
}

async function readLoginFillCheck(tabId) {
  const check = loginFillChecks.get(tabId);
  if (!check) return null;
  if (check.documentId) {
    const page = await chrome.tabs.sendMessage(tabId, {type:"login_fill_check_document"}, {frameId:0}).catch(() => null);
    if (loginFillChecks.get(tabId) !== check) return null;
    if (page?.documentId !== check.documentId) {
      clearLoginFillCheck(tabId);
      return null;
    }
  }
  return {stage:check.stage, status:check.status, code:check.code};
}

function fillFailureCode(response) {
  return response?.diagnostic_code ?? response?.raw?.code ?? response?.code ?? response?.deliver?.reason;
}

async function runWithLoginFillCheck(tabId, run, documentId = null) {
  // 只保存阶段、状态和固定错误码。文档 ID 仅用于判定结果是否仍属于当前页面。
  const check = {documentId, stage:"page", status:"running", code:null};
  loginFillChecks.set(tabId, check);
  notifyCheckChanged("login_fill_check_changed", tabId);
  function update(stage, status, code, documentId) {
    // 导航、关闭标签页或发起新请求后，迟到的响应不能恢复旧诊断。
    if (loginFillChecks.get(tabId) !== check) return;
    check.stage = stage;
    check.status = status;
    check.code = code;
    if (documentId) check.documentId = documentId;
    notifyCheckChanged("login_fill_check_changed", tabId);
  }
  function finishFailure(code) {
    const stage = fillAuthorizationCodes.has(code) ? "authorize" : check.stage;
    update(stage, "failed", loginFillFailureCodes.has(code) ? code : "stage_failed");
  }
  try {
    const result = await run((stage, documentId) => update(stage, "running", null, documentId));
    if (result?.ok) update(check.stage, result.partial ? "partial" : "passed", null);
    else finishFailure(fillFailureCode(result));
    return result;
  } catch (error) {
    finishFailure(error?.nativeConnection ? "native_connection" : fillFailureCode(error));
    throw error;
  }
}

function clearMfaFillCheck(tabId) {
  if (mfaFillChecks.delete(tabId)) notifyCheckChanged("mfa_fill_check_changed", tabId);
}

async function fillPopupMfa(tabId, credentialId, totpId) {
  const check = {documentId:null, stage:"page", status:"running", code:null};
  mfaFillChecks.set(tabId, check);
  notifyCheckChanged("mfa_fill_check_changed", tabId);

  function reportStage(stage, documentId) {
    // 每次点击有独立状态，导航后旧请求也不能绑定到新文档。
    if (mfaFillChecks.get(tabId) !== check || (check.documentId && check.documentId !== documentId)) return false;
    check.documentId ??= documentId;
    if (check.stage !== stage) {
      check.stage = stage;
      notifyCheckChanged("mfa_fill_check_changed", tabId);
    }
    return true;
  }

  function finish(status, code) {
    if (mfaFillChecks.get(tabId) !== check) return;
    check.status = status;
    check.code = code === null || mfaFillFailureCodes.has(code) ? code : "stage_failed";
    notifyCheckChanged("mfa_fill_check_changed", tabId);
  }

  try {
    const result = await runFillOtpFromVaultOnTab(tabId, sendNative, credentialId, totpId,
      {rememberSelection: rememberSelectedMfa, trackFill: trackMfaFill, reportStage});
    if (result?.ok === true && result.otp_filled === true) finish("passed", null);
    else finish("failed", fillFailureCode(result));
    return result;
  } catch (error) {
    finish("failed", error?.nativeConnection ? "native_connection" : fillFailureCode(error));
    throw error;
  }
}

/** @type {chrome.runtime.Port | null} */
let nativePort = null;
/** @type {string | null} */
let lastNativeError = null;
/** @type {Map<string, { resolve: Function, reject: Function, listener: Function, timer: ReturnType<typeof setTimeout> }>} */
const inflight = new Map();

const METADATA_CACHE_PREFIX = "metadata_cache:";
const METADATA_CACHE_TTL_MS = 5 * 60 * 1000;
async function clearMetadataCache() {
  try {
    const stored = await chrome.storage.session.get(null);
    const keys = Object.keys(stored).filter((key) => key.startsWith(METADATA_CACHE_PREFIX));
    if (keys.length) await chrome.storage.session.remove(keys);
  } catch (_) { /* 缓存不可用不影响实时凭据操作。 */ }
}

// 严格白名单：即便响应将来增加字段，也不能把密码、密钥或验证码写入扩展存储。
function metadataPayload(payload, mfa) {
  const fields = mfa ? ["id", "issuer", "account", "linked", "match_rank", "partition_id", "partition_name"] :
    ["id", "origin", "username", "display_name", "current_revision", "partition_id", "partition_name", "password_fill_allowed"];
  return {
    candidates: (payload.candidates ?? []).map((row) => Object.fromEntries(
      fields.filter((field) => Object.hasOwn(row, field)).map((field) => [field, row[field]]))),
    ...(mfa ? {can_check_other_matches: Boolean(payload.can_check_other_matches), all_matches: Boolean(payload.all_matches)} :
      {manual_account_selection: Boolean(payload.manual_account_selection)}),
  };
}

async function suggestMetadata(request, mfa = false) {
  // 授权、锁定和修订始终向 Agent 实时查询，缓存只用于列表展示。
  const state = await sendNative({action: "status"});
  const status = state?.payload;
  if (!state?.ok || !status?.unlocked || !status.database_attached || !status.extension_gate_active || !status.data_revision) {
    await clearMetadataCache();
    return await sendNative({...request});
  }
  const key = METADATA_CACHE_PREFIX + JSON.stringify([request.action, request.origin, request.credential_id ?? "", Boolean(request.include_other_matches)]);
  let cached;
  try { cached = (await chrome.storage.session.get(key))[key]; } catch (_) { /* 读取失败退回实时查询。 */ }
  if (cached && cached.revision === status.data_revision && cached.lockGeneration === status.vault_lock_generation &&
      Date.now() - cached.created >= 0 && Date.now() - cached.created < METADATA_CACHE_TTL_MS) {
    return {ok: true, payload: metadataPayload(cached.payload, mfa)};
  }
  const response = await sendNative({...request});
  if (response?.ok) {
    const payload = metadataPayload(response.payload ?? {}, mfa);
    try {
      const entries = await chrome.storage.session.get(null);
      const old = Object.entries(entries).filter(([name]) => name.startsWith(METADATA_CACHE_PREFIX))
        .sort((a, b) => (a[1].created ?? 0) - (b[1].created ?? 0));
      if (old.length >= 32) await chrome.storage.session.remove(old.slice(0, old.length - 31).map(([name]) => name));
      if (JSON.stringify(payload).length <= 256 * 1024) await chrome.storage.session.set({[key]: {
        created: Date.now(), revision: status.data_revision, lockGeneration: status.vault_lock_generation, payload,
      }});
    } catch (_) { /* 缓存写入失败不使查询失败。 */ }
  } else { await clearMetadataCache(); }
  return response;
}

function uuid() {
  return crypto.randomUUID();
}

function selectedAccountKey(tabId, origin) {
  return `selected_account:${tabId}:${origin}`;
}

function selectedMfaKey(tabId, origin, credentialId) {
  return `selected_mfa:${tabId}:${origin}:${credentialId}`;
}

// 仅保存账号 ID；不同标签页和网站分别记录，秘密不会写入扩展存储。
async function rememberSelectedAccount(tabId, origin, credentialId) {
  await chrome.storage.session.set({ [selectedAccountKey(tabId, origin)]: credentialId });
}

async function rememberSelectedMfa(tabId, origin, credentialId, totpId) {
  await chrome.storage.session.set({
    [selectedAccountKey(tabId, origin)]: credentialId,
    [selectedMfaKey(tabId, origin, credentialId)]: totpId,
  });
}

chrome.tabs.onRemoved.addListener((tabId) => {
  clearLoginFillCheck(tabId);
  clearMfaFillCheck(tabId);
  manualSaveRequests.delete(tabId);
  clearSaveCheck(tabId);
  saveCaptureRequests.delete(tabId);
  dropSaveOffer(tabId);
  void cancelMfa(tabId, sendNative).catch(() => {});
  mfaResults.delete(tabId);
  for (const record of inlineSessions.values()) if (record.tabId === tabId) cancelInline(record,false);
  (async () => {
    const stored = await chrome.storage.session.get(null);
    const keys = Object.keys(stored).filter((key) => key.startsWith(`selected_account:${tabId}:`) || key.startsWith(`selected_mfa:${tabId}:`));
    if (keys.length) await chrome.storage.session.remove(keys);
  })().catch(() => {});
});

/** 凭据操作只信任标签页真实 URL，不用消息自报的 origin。 */
async function originFromSender(sender, msg) {
  const tabId = msg?.tab_id ?? sender?.tab?.id;
  if (tabId != null) {
    try {
      const tab = await chrome.tabs.get(tabId);
      if (tab?.url?.startsWith("http")) {
        return new URL(tab.url).origin;
      }
    } catch (_) {
      return null;
    }
  }
  const url = sender?.tab?.url;
  if (url?.startsWith("http")) {
    try {
      return new URL(url).origin;
    } catch (_) {
      return null;
    }
  }
  return null;
}

// 每个请求绑定创建它的 Port，迟到的旧连接回调不能清理新连接。
function closeNativePort(port, error, disconnect = true) {
  if (nativePort === port) {
    nativePort = null;
    lastNativeError = error.message;
    void clearMetadataCache();
  }
  for (const [id, entry] of inflight) {
    if (entry.port !== port) continue;
    clearTimeout(entry.timer);
    port.onMessage.removeListener(entry.listener);
    inflight.delete(id);
    entry.reject(error);
  }
  if (disconnect) { try { port.disconnect(); } catch (_) { /* 已断开。 */ } }
}

function connectionError(message) {
  const error = new Error(message);
  error.nativeConnection = true;
  return error;
}

function connectNativeIfNeeded() {
  if (nativePort) return nativePort;
  lastNativeError = null;
  let port;
  try { port = chrome.runtime.connectNative(HOST_NAME); }
  catch (_) { throw connectionError("无法启动本机连接，请在 App 中更新 Native Host 后重试"); }
  nativePort = port;
  port.onDisconnect.addListener(() => {
    const message = chrome.runtime.lastError?.message || "native host disconnected";
    closeNativePort(port, connectionError(message), false);
  });
  // 已打开的浏览器不用重启：一连上本机就把待开启的站点开关应用掉。
  void publishPasskeySites();
  return port;
}

// session storage 跨后台休眠保留，浏览器退出、扩展重载或更新后自动失效。
let browserSessionPromise;
function browserSessionId() {
  return browserSessionPromise ??= (async () => {
    const stored = await chrome.storage.session.get("browser_session_id");
    if (stored.browser_session_id) return stored.browser_session_id;
    const id = uuid();
    await chrome.storage.session.set({ browser_session_id: id });
    return id;
  })().catch((error) => { browserSessionPromise = null; throw error; });
}

const AUTO_VERIFICATION_BLOCKED = 'automatic_verification_blocked';
let verificationStarting = false;
let verificationWatch = null;
const cancelledVerifications = new Set();

async function watchBrowserVerification(watch) {
  const deadline = Date.now() + 120_000;
  try {
    while (verificationWatch === watch && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve,1000));
      if (verificationWatch !== watch) return;
      const state = await sendNative({action:'status'});
      if (verificationWatch !== watch || !state?.ok) return;
      if (state.payload?.extension_gate_active && state.payload?.unlocked && state.payload?.database_attached) {
        // 工具栏可能因系统指纹窗口而关闭，成功状态仍由后台收尾。
        if (verificationStarting) continue;
        verificationStarting = true;
        try {
          await chrome.storage.session.remove(AUTO_VERIFICATION_BLOCKED);
          if (verificationWatch === watch) verificationWatch = null;
        } finally { verificationStarting = false; }
        return;
      }
      if (state.payload?.extension_gate_pending !== true ||
          (state.payload?.extension_gate_request_id && state.payload.extension_gate_request_id !== watch.requestId)) return;
    }
  } catch (_) { /* 无法确认验证成功时，保留手动入口，不自动重试验证。 */ }
}

async function requestBrowserVerification(requestId, automatic = false, validate = null) {
  if (verificationStarting) return {ok:false,code:'extension_gate_paused',message:'正在检查验证状态，请稍后点击「连接与验证」'};
  verificationStarting = true;
  try {
    const state = await sendNative({action:'status'});
    if (cancelledVerifications.has(requestId)) return {ok:false,code:'extension_gate_cancelled'};
    if (!state?.ok) return state;
    if (state.payload?.extension_gate_active && state.payload?.unlocked && state.payload?.database_attached) {
      await chrome.storage.session.remove(AUTO_VERIFICATION_BLOCKED);
      verificationWatch = null;
      return state;
    }
    const stored = await chrome.storage.session.get(AUTO_VERIFICATION_BLOCKED);
    if (automatic && stored[AUTO_VERIFICATION_BLOCKED] === true) {
      return {ok:false,code:'extension_gate_paused',message:'自动验证已暂停，请点击「连接与验证」手动继续'};
    }
    // 在发起验证前就记录本次尝试，防止取消后重开面板或后台重启又自动弹窗。
    await chrome.storage.session.set({[AUTO_VERIFICATION_BLOCKED]:true});
    const watch = {requestId};
    verificationWatch = watch;
    if (validate) await validate();
    if (cancelledVerifications.has(requestId)) return {ok:false,code:'extension_gate_cancelled'};
    const response = await sendNative({action:'handshake',protocol_version:PROTOCOL_VERSION,
      request_id:requestId,manual:!automatic});
    if (response?.ok) {
      await chrome.storage.session.remove(AUTO_VERIFICATION_BLOCKED);
      verificationWatch = null;
    } else if (response?.code === 'extension_gate_required') {
      void watchBrowserVerification(watch);
    }
    return response;
  } finally { verificationStarting = false; }
}

function sendNativeOnce(message) {
  // 后台设置和站点同步不能替用户续期常驻连接。
  const maintenance = message.action === "browser.settings_sync" || message.action === "passkey.sites_report";
  return new Promise((resolve, reject) => {
    let port;
    try { port = connectNativeIfNeeded(); }
    catch (error) { reject(error); return; }
    const requestId = message.request_id || uuid();
    const listener = (response) => {
      if (response?.request_id !== requestId) return;
      const entry = inflight.get(requestId);
      if (!entry || entry.port !== port) return;
      clearTimeout(entry.timer);
      port.onMessage.removeListener(listener);
      inflight.delete(requestId);
      if (!maintenance) lastNativeActivity = Date.now();
      // 更新 App 后旧 Host 可能仍存活；释放它，下次由 Chrome 按新清单启动。
      if (["peer_denied", "protocol_mismatch", "host_outdated", "browser_parent_denied"].includes(response.code)) {
        closeNativePort(port, connectionError("本机组件已变化，请在 App 更新 Native Host 后重试"));
      }
      resolve(response);
    };
    const timer = setTimeout(() => {
      closeNativePort(port, connectionError("本机连接超时，连接已重置，请重试"));
    }, NATIVE_REQUEST_TIMEOUT_MS);
    inflight.set(requestId, { resolve, reject, listener, timer, port });
    if (!maintenance) lastNativeActivity = Date.now();
    port.onMessage.addListener(listener);
    try { port.postMessage({...message, request_id: requestId}); }
    catch (_) { closeNativePort(port, connectionError("本机连接已断开，请重试")); }
  });
}

async function sendNative(message) {
  const verificationStartedMs = Date.now();
  const session = await browserSessionId();
  const verification = ['handshake','extension.connect','extension.cancel','passkey.begin'].includes(message.action);
  const request = {...message, browser_session_id: session,
    ...(verification ? {verification_started_ms:verificationStartedMs} : {})};
  // 验证握手会唤起系统弹窗，响应丢失后也不能自动重放。
  const retryable = ["status", "agent.status", "passkey.sites_report",
    "credential.suggest_for_origin", "mfa.accounts_for_origin", "mfa.suggest_for_origin"].includes(message.action);
  for (let attempt = 0; ; attempt++) {
    try {
      const response = await sendNativeOnce(request);
      if (response?.code === "app_unreachable") remindAppClosed();
      else if (response?.ok) {
        clearAppReminder();
        if (message.action !== "browser.settings_sync" && Date.now() - lastSettingsSync > 60_000) {
          void syncBrowserSettings().catch(() => {});
        }
      }
      if (retryable && attempt === 0 && ["agent_unavailable", "agent_timeout", "host_outdated"].includes(response?.code)) {
        if (nativePort) closeNativePort(nativePort, connectionError("正在重新连接本机 App"));
        continue;
      }
      if (response?.code === 'extension_gate_required' &&
          ['handshake','extension.connect','passkey.begin'].includes(message.action)) nativeGateGeneration++;
      return response;
    } catch (error) {
      if (!retryable || attempt > 0 || !error.nativeConnection) throw error;
    }
  }
}

let lastDetachedPasskeyDiagnostic = 0;
async function reportPasskeyDiagnostic(message, sender, stage, reason, extensionNames = []) {
  try {
    if (sender.frameId !== 0 || !sender.url?.startsWith("https://") || !["create", "get"].includes(message.kind)) return;
    if (typeof message.request_id !== "string" || !/^[0-9a-f-]{36}$/.test(message.request_id)) return;
    const rpId = message.type === "passkey_page_fallback" ? message.rpId :
      message.kind === "create" ? message.options?.rp?.id : message.options?.rpId;
    const domain = rpId ?? new URL(sender.url).hostname;
    const unsupportedExtensions = extensionNames.filter((name) => /^[A-Za-z0-9_-]{1,64}$/.test(name)).slice(0,16).join(",");
    const diagnostic = {
      action: "passkey.diagnostic", passkey_request_id: message.request_id, kind: message.kind,
      rp_id: typeof domain === "string" && domain.length <= 253 && /^[a-z0-9.-]+$/i.test(domain) ? domain : "-",
      mediation: ["optional", "required", "conditional", "silent"].includes(message.mediation)
        ? message.mediation : message.mediation == null ? "default" : "unknown",
      stage, reason:typeof reason === "string" && /^[a-z0-9_]{1,64}$/.test(reason) ? reason : undefined,
      ...(unsupportedExtensions ? {unsupported_extensions:unsupportedExtensions} : {}),
    };
    console.debug("[CredPivot] passkey", diagnostic);
    // 诊断消息不建立验证会话，也不接管现有的 Native Host 连接状态。
    if (nativePort) {
      nativePort.postMessage(diagnostic);
    } else if (Date.now() - lastDetachedPasskeyDiagnostic >= 1000) {
      lastDetachedPasskeyDiagnostic = Date.now();
      await chrome.runtime.sendNativeMessage(HOST_NAME, diagnostic);
    }
  } catch (_) { /* 日志发送失败不能改变通行密钥结果。 */ }
}

function remindAppClosed() {
  chrome.action.setBadgeBackgroundColor({color: "#B45309"}).catch(() => {});
  chrome.action.setBadgeText({text: "!"}).catch(() => {});
  chrome.action.setTitle({title: "请先打开 CredPivot"}).catch(() => {});
}

function clearAppReminder() {
  chrome.action.setBadgeText({text: ""}).catch(() => {});
  chrome.action.setTitle({title: "CredPivot"}).catch(() => {});
}

let publishingPasskeySites = false;
let settingsSyncPromise = null;
let settingsSyncAgain = false;
let lastSettingsSync = 0;
async function syncBrowserSettings() {
  if (settingsSyncPromise) { settingsSyncAgain = true; return settingsSyncPromise; }
  settingsSyncPromise = (async () => {
    do {
      settingsSyncAgain = false;
      const current = await readBrowserSettings();
      const {updated_at_ms, device_name, ...settings} = current;
      const response = await sendNative({action: "browser.settings_sync",
        document: {version: 1, updated_at_ms, device_name, settings}});
      if (!response?.ok) throw new Error(response?.message || "请先打开 CredPivot，设置将在连接后同步");
      const document = response.payload?.document;
      if (document && !await acceptBrowserSettings(document, current)) settingsSyncAgain = true;
      lastSettingsSync = Date.now();
    } while (settingsSyncAgain);
  })().finally(() => { settingsSyncPromise = null; });
  return settingsSyncPromise;
}
async function publishPasskeySites() {
  if (publishingPasskeySites) return;
  publishingPasskeySites = true;
  try {
    const stored = await chrome.storage.local.get("passkey_enabled_sites");
    const response = await sendNative({action: "passkey.sites_report", sites: stored.passkey_enabled_sites || {}});
    const pending = response?.payload?.pending;
    if (!Array.isArray(pending) || pending.length === 0) return;
    for (const origin of pending) {
      if (typeof origin === "string") await enablePasskeySiteIfUnset(origin);
    }
    const again = await chrome.storage.local.get("passkey_enabled_sites");
    await sendNative({action: "passkey.sites_report", sites: again.passkey_enabled_sites || {}});
  } catch (_) { /* App 未运行时保留插件本地开关。 */ }
  finally { publishingPasskeySites = false; }
}
onPasskeySitesChanged(publishPasskeySites);
chrome.alarms.create("passkey-sites", {periodInMinutes: 1});
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name !== "passkey-sites") return;
  // 保留空闲期间的同步，任务用完临时连接就释放。
  void Promise.allSettled([publishPasskeySites(), syncBrowserSettings()]).then(disconnectIdleNativePort);
});
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.browser_settings) {
    void syncBrowserSettings().catch(() => {});
    void broadcastBrowserPreference();
    void publishPasskeySites();
    void refreshInlineMenus().catch(() => {});
  }
});
async function broadcastBrowserPreference() {
  const settings = await readBrowserSettings();
  const tabs = await chrome.tabs.query({});
  for (const tab of tabs) {
    try {
      if (!tab.id || !/^https?:\/\//.test(tab.url || "")) continue;
      const origin = new URL(tab.url).origin;
      await chrome.tabs.sendMessage(tab.id, {
        type: "browser_preference",
        hidden: !siteEnabled(settings.fill, origin),
        save_prompt: savePromptEnabled(settings, origin),
      }, {frameId: 0});
    } catch (_) { /* 页面没有内容脚本时跳过。 */ }
  }
}

// 页面入口只建立短期操作；候选界面和选取操作必须来自扩展自己的 iframe。
const inlineSessions = new Map();
const INLINE_TTL_MS = 5 * 60 * 1000;
function inlineUIUrl() { return chrome.runtime.getURL('inline.html'); }
function inlineError(message, code) { return Object.assign(new Error(message),{code}); }
function inlineSafeError(response) {
  const reason = response?.error || response?.message || response?.code;
  const messages = {target_changed:'输入框已改变，请重新点击填充图标',document_mismatch:'页面已跳转，请重新填充',
    no_login_fields:'未找到可填写的登录框',no_otp_field:'未找到完整、可填写的验证码输入框',
    locked:'保险库已锁定，请点击「连接与验证」解锁。',
    extension_gate_required:'需要身份验证，请点击「连接与验证」。',
    extension_gate_cancelled:'验证已取消，需要继续时请点击「连接与验证」。',
    extension_gate_paused:'自动验证已暂停，请点击「连接与验证」手动继续。',
    browser_integration_disabled:'CredPivot 已暂停浏览器连接，请在 Mac App 中开启。',
    host_outdated:'本机组件已更新，请关闭面板后重新打开；若仍失败，请在 App 更新 Native Host。',
    agent_timeout:'App 响应超时，请检查 App 后重试；刚才的填充不会自动重复。',
    agent_unavailable:'App 连接已中断，请点击「连接与验证」重试。',
    app_unreachable:'无法连接 App，请先打开 CredPivot，再点击「连接与验证」。'};
  return inlineError(messages[response?.code] || messages[reason] || (typeof reason === 'string' ? reason : '填充未完成，请重试'),response?.code);
}
function inlineRecord(token) {
  const record = inlineSessions.get(token);
  if (!record || record.cancelled || Date.now() > record.expires) {
    if (record) cancelInline(record);
    throw inlineError('本次操作已过期，请重新点击输入框旁的图标','inline_session_expired');
  }
  return record;
}
function cancelInline(record, close = true) {
  record.cancelled = true;
  inlineSessions.delete(record.token);
  if (record.gateRequestId) void sendNative({action:'extension.cancel',gate_request_id:record.gateRequestId}).catch(() => {});
  if (close) void chrome.tabs.sendMessage(record.tabId,
    {type:'inline_close',token:record.token},{frameId:0,...(record.chromeDocumentId ? {documentId:record.chromeDocumentId} : {})}).catch(() => {});
}
async function checkInline(record, allowNativePrompt = false) {
  if (inlineRecord(record.token) !== record) throw inlineError('请求已取消');
  const tab = await chrome.tabs.get(record.tabId);
  if (!tab?.active || tab.url !== record.url) throw inlineError('页面或标签页已改变，请重新填充','document_mismatch');
  if (!allowNativePrompt && !(await chrome.windows.get(record.windowId)).focused) throw inlineError('请回到原来的浏览器窗口重新填充');
  const page = await requestPageContext(record.tabId,record.targetId);
  if (page?.documentId !== record.documentId || page.url !== record.url) {
    throw inlineError('页面或目标输入框已改变，请重新填充','document_mismatch');
  }
  if (page.targetId !== record.targetId || !page.targetValid) {
    throw inlineError('页面或目标输入框已改变，请重新填充','target_changed');
  }
  if (inlineRecord(record.token) !== record) throw inlineError('请求已取消');
}
async function authoriseInline(record, verify = false, automatic = false, reportStage) {
  await checkInline(record);
  reportStage?.('authorize');
  if (record.authorised) {
    await checkInlineAuthorisation(record); return;
  }
  const currentState = await sendNative({action:'status'});
  await checkInline(record);
  if (!currentState?.ok) throw inlineSafeError(currentState);
  if (currentState.payload?.extension_gate_active && currentState.payload?.unlocked) {
    acceptInlineAuthorisation(record,currentState); return;
  }
  if (!verify) throw inlineError('尚未连接保险库，请点击「连接与验证」','extension_gate_required');
  const requestId = uuid();
  record.gateRequestId = requestId;
  try {
    const response = await requestBrowserVerification(requestId,automatic,() => checkInline(record));
    await checkInline(record,true);
    if (response?.ok) {
      const state = await sendNative({action:'status'});
      acceptInlineAuthorisation(record,state); return;
    }
    if (response?.code !== 'extension_gate_required') throw inlineSafeError(response);
    const gateGeneration = nativeGateGeneration;
    const deadline = Date.now() + 120_000;
    // 只发起一次验证，随后只读状态；取消不能通过重复握手又唤起一次指纹。
    while (Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve,1000));
      await checkInline(record,true);
      const state = await sendNative({action:'status'});
      if (gateGeneration !== nativeGateGeneration) throw inlineError('本次验证请求已变化，请重新连接并验证','extension_gate_cancelled');
      if (!state?.ok) throw inlineSafeError(state);
      if (state.payload?.extension_gate_active && state.payload?.unlocked) {
        acceptInlineAuthorisation(record,state);
        // 主密码验证可能临时前台显示 App；回到原 Chrome 窗口后再投递，不填后台窗口。
        const focusDeadline = Date.now() + 20_000;
        while (Date.now() < focusDeadline) {
          await checkInline(record,true);
          if ((await chrome.windows.get(record.windowId)).focused) return;
          await new Promise((resolve) => setTimeout(resolve,250));
        }
        throw inlineError('验证已完成，请回到原网页重新点击填充图标');
      }
      if (state.payload?.extension_gate_pending === false ||
          (state.payload?.extension_gate_request_id && state.payload.extension_gate_request_id !== requestId)) {
        throw inlineError('验证已取消或未能启动，请确认 App 没有其他验证窗口后重新连接','extension_gate_cancelled');
      }
      if (state.payload?.extension_gate_pending === undefined) {
        throw inlineError('请更新本机 App 以支持页面内验证，或先通过插件面板完成验证后重试');
      }
    }
    throw inlineError('等待验证超时，请重新验证','extension_gate_cancelled');
  } finally {
    if (record.gateRequestId === requestId) record.gateRequestId = null;
    // 只清理本次待验证标记；迟到的清理不能取消新面板的验证或撤销已完成的授权。
    try { await sendNative({action:'extension.cancel',gate_request_id:requestId}); } catch (_) { /* App 也会清理完成的请求。 */ }
  }
}
function acceptInlineAuthorisation(record,state) {
  const payload = state?.payload;
  if (!state?.ok || !payload?.unlocked || !payload.database_attached || !payload.extension_gate_active ||
      (record.authorised && (record.lockGeneration !== payload.vault_lock_generation || record.vaultId !== payload.vault_id))) {
    record.authorised = false;
    throw inlineError('保险库或浏览器授权已改变，请重新验证','extension_gate_required');
  }
  record.authorised = true; record.lockGeneration = payload.vault_lock_generation; record.vaultId = payload.vault_id;
}
async function checkInlineAuthorisation(record) {
  acceptInlineAuthorisation(record,await sendNative({action:'status'}));
}
async function inlineMetadata(record, accountId) {
  await checkInline(record);
  const response = await suggestMetadata({action:record.mode === 'otp' ? 'mfa.accounts_for_origin' : 'credential.suggest_for_origin',origin:record.origin});
  if (!response?.ok) throw inlineSafeError(response);
  const accounts = metadataPayload(response.payload || {},false).candidates;
  if (accountId !== undefined && accountId !== '' && !accounts.some((row) => row.id === accountId)) {
    throw inlineError('这个账号已不适用于当前网站，请重新选择');
  }
  const key = selectedAccountKey(record.tabId,record.origin);
  const stored = await chrome.storage.session.get(key);
  const remembered = stored[key];
  if (record.accountChosen && record.accountId && !accounts.some((row) => row.id === record.accountId)) {
    throw inlineError('已选账号发生变化，请重新打开候选面板');
  }
  const independent = Object.hasOwn(stored,key) && remembered === '';
  const selected = accountId ?? (record.accountChosen ? record.accountId : independent ? '' :
    accounts.find((row) => row.id === record.accountId)?.id || accounts.find((row) => row.id === remembered)?.id ||
    (record.mode === 'login' && accounts.length === 1 ? accounts[0].id : ''));
  if (accountId !== undefined) record.accountChosen = true;
  record.accountChoiceKnown = record.accountChosen || independent || accounts.some((row) => row.id === remembered);
  record.accountId = selected; record.accounts = accounts;
  record.candidates = accounts; record.more = false;
  if (record.mode === 'otp') {
    const mfaKey = selectedMfaKey(record.tabId, record.origin, selected);
    const rememberedMfa = (await chrome.storage.session.get(mfaKey))[mfaKey];
    let mfas = await suggestMetadata({action:'mfa.suggest_for_origin',origin:record.origin,
      credential_id:selected,include_other_matches:record.includeOther === true},true);
    if (!mfas?.ok) throw inlineSafeError(mfas);
    if (rememberedMfa && !record.includeOther && !(mfas.payload?.candidates || []).some((row) => row.id === rememberedMfa)) {
      mfas = await suggestMetadata({action:'mfa.suggest_for_origin',origin:record.origin,
        credential_id:selected,include_other_matches:true},true);
      if (!mfas?.ok) throw inlineSafeError(mfas);
      record.includeOther = true;
    }
    record.candidates = metadataPayload(mfas.payload || {},true).candidates;
    record.more = Boolean(mfas.payload?.can_check_other_matches) && !mfas.payload?.all_matches;
    record.selectedMfa = record.candidates.some((row) => row.id === rememberedMfa) ? rememberedMfa : '';
  }
  await checkInline(record);
  return {ok:true,origin:record.origin,mode:record.mode,accounts,candidates:record.candidates,
    manual_account_selection:response.payload?.manual_account_selection === true,
    account_id:record.accountId,selected_id:record.mode === 'login' ? record.accountId : record.selectedMfa,more:record.more};
}
async function fillInline(record, id, reportStage) {
  const binding = {documentId:record.documentId,url:record.url,targetId:record.targetId,
    validate:async () => { await checkInline(record); await checkInlineAuthorisation(record); }};
  await checkInline(record);
  const result = record.mode === 'login'
    ? await runFillLoginOnTab(record.tabId,sendNative,id,binding,reportStage)
    : await runFillOtpFromVaultOnTab(record.tabId, sendNative, record.accountId, id,
      {binding, rememberSelection: rememberSelectedMfa, trackFill: trackMfaFill});
  if (!result?.ok) {
    const error = inlineSafeError(result);
    if (reportStage) error.diagnostic_code = fillFailureCode(result);
    throw error;
  }
  record.completed = true;
  if (record.mode === 'login') {
    try { await rememberSelectedAccount(record.tabId, record.origin, id); }
    catch (_) { /* 本次已经填充成功，记忆失败不能重放秘密。 */ }
  }
  return {ok:true,filled:true,partial:result.partial === true,
    message:result.partial ? '仅填入了当前步骤可用的字段。进入下一步后，可继续使用同一账号。' :
      record.mode === 'otp' ? 'MFA 验证码已填充，请在网页确认后继续。' : '账号与密码已填充，请在网页确认后继续。'};
}

async function fillInlineSelection(record, message, reportStage) {
  await authoriseInline(record,false,false,reportStage);
  const previousAccount = record.accountId;
  reportStage?.('match');
  await inlineMetadata(record);
  if (record.mode === 'otp' && previousAccount !== record.accountId) throw inlineError('账号候选已改变，请重新读取候选并选择 MFA');
  const id = typeof message.candidate_id === 'string' ? message.candidate_id : '';
  if (!record.candidates.some((row) => row.id === id)) throw inlineError('此记录已不适用于当前网站，请刷新候选',reportStage ? 'not_found' : undefined);
  return await fillInline(record,id,reportStage);
}

async function setInlineHidden(origin, hidden) {
  if (hidden) {
    const settings = await addExactDeny("fill", origin);
    if (siteEnabled(settings.fill, origin)) throw inlineError("禁用的网站过多，请先在插件设置中删除部分规则");
    return;
  }
  await updateBrowserSettings(({fill}) => {
    fill.deny = fill.deny.filter((rule) => !(rule.match_mode === "exact_origin" && rule.uri === origin));
  });
}
async function fillGeneratedPassword(expected, password) {
  const tabId = expected?.tabId;
  if (!Number.isInteger(tabId) || !expected.targetId || expected.targetKind !== 'password') {
    return {ok:false,message:'请从要填写的密码框重新打开生成器'};
  }
  const page = await requestPageContext(tabId, expected.targetId);
  if (!page || page.documentId !== expected.documentId || page.url !== expected.url || page.origin !== expected.origin ||
      !page.targetValid || page.targetId !== expected.targetId || page.targetKind !== 'password') {
    return {ok:false,message:'页面或目标输入框已改变，请重新打开生成器'};
  }
  if (!siteEnabled((await readBrowserSettings()).fill, page.origin)) return {ok:false,message:'此网站已关闭密码填充'};
  const tab = await chrome.tabs.get(tabId);
  if (!tab.active || tab.url !== expected.url || !(await chrome.windows.get(tab.windowId)).focused) {
    return {ok:false,message:'请回到原来的标签页重新打开生成器'};
  }
  try {
    const result = await chrome.tabs.sendMessage(tabId, {type:'deliver_secret',mode:'generated_password',
      document_id:page.documentId,origin:page.origin,url:page.url,target_id:expected.targetId,password}, {frameId:0});
    return result?.password_filled ? {ok:true} : {ok:false,message:'未找到可填写的密码框，或密码超过输入框长度限制'};
  } finally { password = ''; }
}

let pendingGenerator = null;
function passwordGeneratorTarget(tabId, page) {
  if (!page?.documentId || !page.origin || !page.targetId || page.targetKind !== 'password') return null;
  const {url, origin, documentId, targetId, targetKind} = page;
  return {tabId, url, origin, documentId, targetId, targetKind};
}

async function handleGenerator(message) {
  const password = message.password;
  message.password = '';
  if (typeof password !== 'string' || !/^[!-~]{5,128}$/.test(password)) throw new Error('生成的密码参数无效');
  if (message.type === 'generator_copy') {
    const response = await sendNative({action:'clipboard.copy',password});
    if (!response?.ok) throw new Error(response?.message || '请先打开 CredPivot App 再复制');
    const id = response.payload?.id;
    if (typeof id !== 'string') throw new Error('请更新 Native Host 后再复制');
    for (let attempt = 0; attempt < 20; attempt++) {
      const status = await sendNative({action:'clipboard.status',copy_id:id});
      if (!status?.ok || status.payload?.copied === false) throw new Error('未能写入系统剪贴板，请重试');
      if (status.payload?.copied === true) return {ok:true};
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
    throw new Error('复制请求未得到确认，请检查本机 App');
  }
  return fillGeneratedPassword(message.target, password);
}

async function handleInlineMessage(message, sender) {
  if (sender.id !== chrome.runtime.id) throw inlineError('来源未授权');
  const fromPopup = !sender.tab && sender.url?.split('#')[0] === chrome.runtime.getURL('popup.html');
  const fromPage = sender.frameId === 0 && sender.tab?.id && /^https?:\/\//.test(sender.url || "");
  // Firefox 旧版本没有浏览器 documentId，面板使用扩展页自己生成的文档标识。
  const panelDocumentId = sender.documentId ?? message.document_id;
  if (message.type === 'inline_resume') {
    // 后台休眠或重启后只恢复面板与当前文档的绑定，不恢复授权，也不重放填充。
    const token = message.token;
    const tabId = sender.tab?.id ?? message.tab_id;
    if (typeof token !== 'string' || !/^[0-9a-f-]{36}$/.test(token) || typeof panelDocumentId !== 'string' || !panelDocumentId ||
        sender.url !== `${inlineUIUrl()}#${token}` || !Number.isInteger(tabId)) throw inlineError('请重新点击网页填充图标');
    if (inlineSessions.has(token)) {
      const record = inlineRecord(token);
      if (record.panelDocumentId !== panelDocumentId || record.tabId !== tabId) throw inlineError('候选面板已失效，请重新打开');
      await checkInline(record,true); return {ok:true,origin:record.origin};
    }
    const tab = await chrome.tabs.get(tabId);
    const page = await requestPageContext(tabId);
    if (!tab.active || page?.url !== tab.url || page.panelToken !== token || !page.targetId || !page.targetValid) {
      throw inlineError('网页或输入框已变化，请重新点击填充图标','target_changed');
    }
    const [top] = sender.documentId
      ? await chrome.scripting.executeScript({target:{tabId,frameIds:[0]},world:'ISOLATED',func:()=>null}) : [];
    if ((sender.documentId && !top?.documentId) || (await chrome.tabs.get(tabId)).url !== tab.url) throw inlineError('网页已跳转，请重新点击填充图标','document_mismatch');
    const current = await requestPageContext(tabId,page.targetId);
    if (current.documentId !== page.documentId || current.panelToken !== token) throw inlineError('页面已变化，请重新点击填充图标','document_mismatch');
    if (inlineSessions.size >= 8) throw inlineError('已有填充操作正在处理，请先关闭其他面板');
    const record = {token,tabId,windowId:tab.windowId,url:tab.url,origin:page.origin,
      chromeDocumentId:top?.documentId,documentId:page.documentId,targetId:page.targetId,panelDocumentId,
      targetKind:page.targetKind,newPassword:page.newPassword === true,
      mode:page.targetKind === 'otp' ? 'otp' : 'login',expires:Date.now()+INLINE_TTL_MS,
      busy:false,cancelled:false,completed:false,autoUsed:true,panelReady:true,accountId:'',accounts:[],candidates:[]};
    inlineSessions.set(token,record);
    return {ok:true,origin:record.origin,resumed:true};
  }
  if (['inline_site_state','inline_site_set'].includes(message.type)) {
    if (!fromPopup && (!fromPage || message.type === 'inline_site_set')) throw inlineError('请从插件设置操作');
    const origin = fromPopup ? await originFromSender(sender,message) : new URL(sender.url).origin;
    if (!origin || (fromPopup && message.origin !== origin)) throw inlineError('网站已改变，请重新操作');
    if (message.type === 'inline_site_set') await setInlineHidden(origin,message.hidden === true);
    const settings = await readBrowserSettings();
    return {ok:true,hidden:!siteEnabled(settings.fill, origin),save_prompt:savePromptEnabled(settings, origin)};
  }
  if (message.type === 'inline_open') {
    if (!fromPage || typeof message.target_id !== 'string' || message.target_id.length > 80) throw inlineError('请点击输入框旁的填充图标');
    const pageOrigin = new URL(sender.url).origin;
    if (!siteEnabled((await readBrowserSettings()).fill, pageOrigin)) throw inlineError('此网站已关闭密码填充');
    const page = await requestPageContext(sender.tab.id,message.target_id);
    const tab = await chrome.tabs.get(sender.tab.id);
    if (!tab.active) throw inlineError('标签页已切换，请返回原标签页后重新点击填充图标','tab_inactive');
    if (!page?.documentId || page.documentId !== message.document_id) {
      throw inlineError('网页已重新加载或连接失效，请重新点击填充图标','document_mismatch');
    }
    if (page.origin !== pageOrigin) {
      throw inlineError('网站已改变，请在当前页面重新点击填充图标','origin_mismatch');
    }
    // 同一文档内切换路由后，Firefox 的 sender.url 可能仍是消息通道建立时的地址。
    if (page.url !== message.url || page.url !== tab.url) {
      throw inlineError('页面地址已改变，请在当前页面重新点击填充图标','url_mismatch');
    }
    if (page.targetId !== message.target_id || !page.targetValid) {
      throw inlineError('目标输入框已改变，请重新选择输入框并点击填充图标','target_changed');
    }
    for (const record of inlineSessions.values()) {
      if (record.tabId === tab.id || Date.now() > record.expires) cancelInline(record);
    }
    if (inlineSessions.size >= 8) throw inlineError('已有填充操作正在处理，请先关闭其他面板');
    const record = {token:uuid(),tabId:tab.id,windowId:tab.windowId,url:tab.url,origin:page.origin,
      chromeDocumentId:sender.documentId,documentId:page.documentId,targetId:page.targetId,
      targetKind:page.targetKind,newPassword:page.newPassword === true,
      mode:page.targetKind === 'otp' ? 'otp' : 'login',expires:Date.now()+INLINE_TTL_MS,
      busy:false,cancelled:false,completed:false,autoUsed:false,accountId:'',accounts:[],candidates:[]};
    inlineSessions.set(record.token,record);
    return {ok:true,token:record.token};
  }
  const record = inlineRecord(message.token);
  if (fromPage && message.type === 'inline_cancel' && sender.tab.id === record.tabId &&
      message.document_id === record.documentId) {
    if (record.chromeDocumentId && sender.documentId && sender.documentId !== record.chromeDocumentId) throw inlineError('请求已取消');
    cancelInline(record); return {ok:true};
  }
  // 只接收随扩展发布的候选面板；普通内容脚本没有候选选择和取密权限。
  const tabId = sender.tab?.id ?? message.tab_id;
  if (sender.url !== `${inlineUIUrl()}#${record.token}` || tabId !== record.tabId || typeof panelDocumentId !== 'string' || !panelDocumentId ||
      (record.panelDocumentId && record.panelDocumentId !== panelDocumentId)) throw inlineError('候选面板已失效，请重新操作');
  record.panelDocumentId ??= panelDocumentId;
  if (message.type === 'inline_cancel') { cancelInline(record); return {ok:true}; }
  if (message.type === 'inline_feedback') {
    await checkInline(record,true);
    await chrome.tabs.sendMessage(record.tabId,{type:'inline_feedback',token:record.token,
      message:typeof message.message === 'string' ? message.message.slice(0,500) : ''},
      {frameId:0,...(record.chromeDocumentId ? {documentId:record.chromeDocumentId} : {})});
    return {ok:true};
  }
  if (message.type === 'inline_ping') {
    await checkInline(record,true);
    if (!record.panelReady) {
      record.panelReady = true;
      await chrome.tabs.sendMessage(record.tabId,{type:'inline_ready',token:record.token},
        {frameId:0,...(record.chromeDocumentId ? {documentId:record.chromeDocumentId} : {})});
    }
    return {ok:true,origin:record.origin,new_password:record.newPassword,target_kind:record.targetKind};
  }
  if (record.completed) throw inlineError('本次填充已完成，请继续操作网页');
  if (record.busy) throw inlineError('正在处理，请稍候');
  record.busy = true;
  try {
    if (message.type === 'inline_open_generator') {
      await checkInline(record);
      const target = passwordGeneratorTarget(record.tabId, record);
      if (!target || record.mode !== 'login') throw inlineError('请从密码输入框打开生成器');
      const offer = {target, expires:Date.now() + 10000};
      pendingGenerator = offer;
      if (!await openActionPopup(record.windowId)) {
        if (pendingGenerator === offer) pendingGenerator = null;
        throw inlineError('请点击浏览器工具栏的 CredPivot 图标，在「操作」中打开密码生成器');
      }
      cancelInline(record);
      return {ok:true};
    }
    if (message.type === 'inline_hide_site') {
      await checkInline(record); await setInlineHidden(record.origin,true);
      cancelInline(record); return {ok:true};
    }
    if (!['inline_load','inline_connect','inline_account','inline_more','inline_fill'].includes(message.type)) throw inlineError('未知操作');
    if (message.type === 'inline_fill') {
      if (record.mode !== 'login') return await fillInlineSelection(record,message);
      return await runWithLoginFillCheck(record.tabId,
        (reportStage) => fillInlineSelection(record,message,reportStage), record.documentId);
    }
    const automatic = message.type === 'inline_load' && message.automatic === true;
    await authoriseInline(record,message.type === 'inline_connect' || automatic,automatic);
    if (message.type === 'inline_more') record.includeOther = true;
    const metadata = await inlineMetadata(record,message.type === 'inline_account' ? message.credential_id : undefined);
    if (message.type === 'inline_account') await rememberSelectedAccount(record.tabId,record.origin,record.accountId);
    const firstLoad = ['inline_load','inline_connect'].includes(message.type) && !record.autoUsed;
    record.autoUsed = true;
    // 密码框保留生成器入口；其他位置只有一个无歧义候选时仍可直接填充。
    const single = usesSingleConfirmation(await readBrowserSettings());
    if (single && firstLoad && record.targetKind !== 'password' && record.candidates.length === 1 && !record.more &&
        (record.mode === 'login' || record.accounts.length === 0 || record.accountChoiceKnown)) {
      return await fillInline(record,record.candidates[0].id);
    }
    return metadata;
  } finally { record.busy = false; }
}
let menuGeneration = 0;
async function refreshInlineMenus() {
  if (!chrome.contextMenus) return;
  const generation = ++menuGeneration;
  const [[tab], settings] = await Promise.all([
    chrome.tabs.query({active: true, lastFocusedWindow: true}), readBrowserSettings(),
  ]);
  if (generation !== menuGeneration) return;
  const url = /^https?:\/\//.test(tab?.url || '') ? new URL(tab.url) : null;
  const properties = url && siteEnabled(settings.fill, url.origin)
    ? {visible:true, documentUrlPatterns:[`${url.protocol}//${url.hostname}/*`]}
    : {visible:false};
  chrome.contextMenus.update('credpivot-fill', properties, () => { void chrome.runtime.lastError; });
}

function installInlineMenus() {
  if (!chrome.contextMenus) return;
  chrome.contextMenus.removeAll(() => {
    if (chrome.runtime.lastError) return;
    const options = {contexts:['editable'],documentUrlPatterns:['https://*/*','http://*/*']};
    const create = (item) => chrome.contextMenus.create({...options,...item},() => { void chrome.runtime.lastError; });
    create({id:'credpivot-fill',title:'CredPivot',visible:false});
    create({id:'credpivot-login',parentId:'credpivot-fill',title:'填充账号与密码'});
    create({id:'credpivot-otp',parentId:'credpivot-fill',title:'填充 MFA 验证码'});
    create({id:'credpivot-add-mfa-qr',title:'识别此页面的 MFA 二维码',contexts:['page','image']});
    void refreshInlineMenus().catch(() => {});
  });
}
async function recordMfaResult(tabId, response) {
  const message = response?.ok ? 'MFA 已保存。网站要求时，请使用验证码完成启用。' : response?.message || '请从插件面板点击「连接与验证」后重新识别。';
  mfaResults.set(tabId, {ok: response?.ok === true, message});
  await chrome.action.setBadgeText({tabId, text: response?.ok ? '✓' : '!'});
  await chrome.action.setTitle({tabId, title: `CredPivot · ${message}`});
}

function requestPageCapturePermission() {
  if (typeof chrome.tabs.captureVisibleTab === "function") return Promise.resolve(true);
  if (!chrome.permissions?.request) return Promise.resolve(false);
  // 必须在右键回调里立刻调用，浏览器才把它当成用户手势并弹出授权。
  return chrome.permissions.request({origins: ["<all_urls>"]}).catch(() => false);
}

async function explainCapturePermission(tabId, granted) {
  const message = granted
    ? "网站访问权限已生效。请重新加载扩展后，再从右键菜单识别二维码。"
    : "未授予网站访问权限，无法截取页面二维码。请在插件面板点击「识别页面二维码」完成授权。";
  await recordMfaResult(tabId, {ok: false, message});
  try { await chrome.tabs.sendMessage(tabId, {type: "page_notice", message}, {frameId: 0}); } catch (_) {}
  await chrome.storage.session.set({mfaPermissionPrompt: message});
  try { await chrome.action.openPopup(); } catch (_) {}
}

chrome.contextMenus?.onClicked.addListener((info,tab) => {
  if (info.menuItemId === 'credpivot-add-mfa-qr' && tab?.id) {
    const tabId = tab.id;
    const asking = requestPageCapturePermission();
    void (async () => {
      const granted = await asking;
      if (typeof chrome.tabs.captureVisibleTab !== "function") {
        await explainCapturePermission(tabId, granted === true);
        return;
      }
      await chrome.action.setBadgeText({tabId, text: 'MFA'});
      const response = await addMfa(tabId, null, sendNative, requestBrowserVerification, clearMetadataCache);
      if (response?.code === 'mfa_pending') return;
      await recordMfaResult(tabId, response);
    })().catch(() => {});
    return;
  }
  if (!['credpivot-login','credpivot-otp'].includes(info.menuItemId) || info.frameId !== 0 || !tab?.id) return;
  (async () => {
    if (!/^https?:\/\//.test(tab.url || '') || !siteEnabled((await readBrowserSettings()).fill, new URL(tab.url).origin)) return;
    await requestPageContext(tab.id);
    const page = await chrome.tabs.sendMessage(tab.id,
      {type:'inline_menu_context',mode:info.menuItemId === 'credpivot-otp' ? 'otp' : 'login'},{frameId:0});
    if (!page?.menuTarget) return;
    await chrome.tabs.sendMessage(tab.id,
      {type:'inline_show',document_id:page.documentId,target_id:page.menuTarget},{frameId:0});
  })().catch(() => {});
});
chrome.tabs.onUpdated?.addListener((tabId,change,tab) => {
  if (tab.active && (change.url || change.status === 'complete')) void refreshInlineMenus().catch(() => {});
  if (change.url) void cancelMfaIfOriginChanged(tabId, change.url, sendNative).catch(() => {});
  if (!change.url && change.status !== 'loading') return;
  clearLoginFillCheck(tabId);
  clearMfaFillCheck(tabId);
  manualSaveRequests.delete(tabId);
  if (saveChecks.get(tabId)?.source === "manual") clearSaveCheck(tabId);
  for (const record of inlineSessions.values()) if (record.tabId === tabId) cancelInline(record);
});
chrome.tabs.onActivated?.addListener(({tabId,windowId}) => {
  void refreshInlineMenus().catch(() => {});
  for (const record of inlineSessions.values()) if (record.windowId === windowId && record.tabId !== tabId) cancelInline(record);
  void refreshInlinePage(tabId);
});
chrome.windows?.onFocusChanged?.addListener((windowId) => {
  if (windowId < 0) return; // 系统指纹弹窗不属于 Chrome 窗口，不能因此取消合法验证。
  void refreshInlineMenus().catch(() => {});
  for (const record of inlineSessions.values()) if (record.windowId !== windowId) cancelInline(record);
});
async function refreshInlinePage(tabId) {
  try {
    const tab = await chrome.tabs.get(tabId);
    if (/^https?:\/\//.test(tab?.url || '')) await requestPageContext(tabId);
  } catch (_) { /* 浏览器限制页面保持原状，不发起任何验证。 */ }
}
// 更新插件后给已打开的活动页补装入口，其他标签页在激活时按需恢复。
if (chrome.tabs.query) void chrome.tabs.query({active:true,currentWindow:true})
  .then((tabs) => { if (tabs[0]?.id) return refreshInlinePage(tabs[0].id); }).catch(() => {});

const saveOffers = new Map();
const SAVE_OFFER_TTL_MS = 120_000;
const saveCaptureRequests = new Map();
const manualSaveRequests = new Map();
const saveChecks = new Map();
const SAVE_CHECK_ERROR_CODES = new Set([
  "browser_integration_disabled",
  "app_unreachable", "agent_unavailable", "agent_timeout", "host_outdated", "native_connection",
  "locked", "extension_gate_required", "conflict", "not_found", "forbidden",
  "document_mismatch", "no_password", "capture_unavailable",
]);

function readSaveCheck(tabId) {
  const check = saveChecks.get(tabId);
  if (!check || (check.expires !== null && check.expires <= Date.now())) return null;
  return {source:check.source, status:check.status, code:check.code};
}

function clearSaveCheck(tabId) {
  const check = saveChecks.get(tabId);
  if (!check) return;
  clearTimeout(check.timer);
  saveChecks.delete(tabId);
  notifyCheckChanged("save_check_changed", tabId);
}

function hasManualSaveForm(tabId, check) {
  return check?.source === "manual" && check.documentId && manualSaveRequests.get(tabId) === check.id;
}

function setSaveCheck(tabId, id, status, {
  source = "submit", documentId = null, code = null, expires = Date.now() + SAVE_OFFER_TTL_MS,
} = {}) {
  clearTimeout(saveChecks.get(tabId)?.timer);
  const check = {id, source, documentId, status, expires,
    code:code === null || SAVE_CHECK_ERROR_CODES.has(code) ? code : "save_failed"};
  if (expires !== null) {
    check.timer = setTimeout(() => {
      if (saveChecks.get(tabId) !== check) return;
      // 隐藏过期结果，保留当前表单手动重试所需的关联。
      if (hasManualSaveForm(tabId, check)) notifyCheckChanged("save_check_changed", tabId);
      else clearSaveCheck(tabId);
    }, Math.max(0, expires - Date.now()));
  }
  saveChecks.set(tabId, check);
  notifyCheckChanged("save_check_changed", tabId);
  return check;
}

function updateSaveCheck(tabId, check, status, options) {
  // 同一请求可以重试确认。只让当前这次操作的回调更新状态。
  if (check && saveChecks.get(tabId) === check) {
    return setSaveCheck(tabId, check.id, status, {source:check.source, documentId:check.documentId, ...options});
  }
  return null;
}

function manualSaveCheckFor(msg) {
  const check = saveChecks.get(msg.tab_id);
  return hasManualSaveForm(msg.tab_id, check) && check.id === msg.save_check_id &&
    check.documentId === msg.document_id ? check : null;
}

async function writeWithSaveCheck(tabId, saving, request) {
  let response;
  try {
    response = await sendNative(request);
  } catch (error) {
    updateSaveCheck(tabId, saving, "unconfirmed", {code:error?.nativeConnection ? "native_connection" : error?.code});
    throw error;
  }
  if (response?.ok === true) updateSaveCheck(tabId, saving, "saved");
  else {
    const status = !response || ["agent_timeout", "agent_unavailable"].includes(response.code) ? "unconfirmed" : "failed";
    updateSaveCheck(tabId, saving, status, {code:response?.code});
  }
  return response;
}

function currentSaveOffer(tabId) {
  const offer = saveOffers.get(tabId);
  if (offer && offer.expires <= Date.now()) {
    dropSaveOffer(tabId, offer.id);
    return null;
  }
  return offer ?? null;
}
async function activeSaveTab(tabId) {
  const [tab] = await chrome.tabs.query({active: true, currentWindow: true});
  return tabId != null && tab?.id === tabId;
}
function publicSaveOffer(offer) {
  if (!offer) return null;
  return {offer_id: offer.id, origin: offer.origin, username: offer.username, kind: offer.kind,
    credential_id: offer.credentialId, expected_revision: offer.revision};
}
const SAVE_BADGE = "存";
async function markSaveBadge(tabId, offerId) {
  await chrome.action.setBadgeBackgroundColor({tabId, color: "#565dd9"}).catch(() => {});
  if (saveOffers.get(tabId)?.id === offerId) {
    await chrome.action.setBadgeText({tabId, text: SAVE_BADGE}).catch(() => {});
  }
}
async function clearSaveBadge(tabId, offerId) {
  const text = await chrome.action.getBadgeText({tabId}).catch(() => "");
  if (text === SAVE_BADGE && saveOffers.get(tabId)?.id === offerId) {
    await chrome.action.setBadgeText({tabId, text: ""}).catch(() => {});
  }
}
function dropSaveOffer(tabId, offerId) {
  // 旧提示的取消或写入回调不能清除后来收到的新提示。
  const offer = saveOffers.get(tabId);
  if (!offer || (offerId !== undefined && offer.id !== offerId)) return;
  clearTimeout(offer.timer);
  offer.password = "";
  saveOffers.delete(tabId);
  const check = saveChecks.get(tabId);
  if (check?.source === "submit" && check.id === offer.id && ["awaiting_confirmation", "manual_open"].includes(check.status)) clearSaveCheck(tabId);
  void clearSaveBadge(tabId);
}
async function openActionPopup(windowId, allowFallback = true) {
  try {
    await chrome.action.openPopup(windowId ? {windowId} : undefined);
    return true;
  } catch (_) {
    if (!windowId || !allowFallback) return false;
    try { await chrome.action.openPopup(); return true; } catch (_) { return false; }
  }
}

async function captureSavePrompt(msg, sender) {
  const origin = new URL(sender.url).origin;
  const password = typeof msg.password === "string" ? msg.password : "";
  const username = typeof msg.username === "string" ? msg.username.slice(0, 500) : "";
  msg.password = "";
  if (msg.origin !== origin || !password || password.length > 4096) return {ok:true, prompt:false};
  const tabId = sender.tab.id;
  const existing = saveOffers.get(tabId);
  const now = Date.now();
  const duplicate = existing && existing.expires > now && now - existing.created < 2000 &&
    existing.documentId === sender.documentId && existing.origin === origin &&
    existing.username === username && existing.password === password;
  const id = duplicate ? null : uuid();
  // 手动保存可以替换展示中的诊断，但不会取消正常的网页提交提示。
  if (id) saveCaptureRequests.set(tabId, id);
  const check = id ? setSaveCheck(tabId, id, "checking", {expires:null}) : null;
  let awaiting = null;
  try {
    const settings = await readBrowserSettings();
    if (!savePromptEnabled(settings, origin)) {
      updateSaveCheck(tabId, check, "disabled");
      return {ok:true, prompt:false};
    }
    if (duplicate) return currentSaveOffer(tabId) === existing
      ? {ok:true, prompt:true, kind:existing.kind} : {ok:true, prompt:false};
    if (saveCaptureRequests.get(tabId) !== id) return {ok:true, prompt:false};

    let kind = "save", credentialId = "", revision = "";
    const checked = await sendNative({action:"credential.password_check", origin, username, password}).catch(() => null);
    const result = checked?.ok ? checked.payload?.result : "";
    if (result === "unchanged") {
      updateSaveCheck(tabId, check, "unchanged");
      return {ok:true, prompt:false};
    }
    if (result === "update" || result === "save") {
      kind = result;
      credentialId = checked.payload.credential_id || "";
      revision = checked.payload.current_revision || "";
    } else {
      const listed = await suggestMetadata({action:"credential.suggest_for_origin", origin}).catch(() => null);
      const match = listed?.ok ? (listed.payload?.candidates || []).find((row) => row.username === username && row.password_fill_allowed !== false) : null;
      if (match) { kind = "update"; credentialId = match.id; revision = match.current_revision || ""; }
    }
    const tab = await chrome.tabs.get(tabId).catch(() => null);
    if (saveCaptureRequests.get(tabId) !== id) return {ok:true, prompt:false};
    if (!tab) {
      if (saveChecks.get(tabId) === check) clearSaveCheck(tabId);
      return {ok:true, prompt:false};
    }
    dropSaveOffer(tabId);
    const created = Date.now(), expires = created + SAVE_OFFER_TTL_MS;
    const timer = setTimeout(() => dropSaveOffer(tabId, id), SAVE_OFFER_TTL_MS);
    saveOffers.set(tabId, {id, origin, username, password, kind, credentialId, revision, timer,
      created, expires, documentId: sender.documentId});
    awaiting = updateSaveCheck(tabId, check, "awaiting_confirmation", {expires});
    await markSaveBadge(tabId, id);
    const opened = currentSaveOffer(tabId)?.id === id && await activeSaveTab(tabId)
      && (await chrome.tabs.get(tabId).catch(() => null))?.windowId === tab.windowId
      && saveCaptureRequests.get(tabId) === id && currentSaveOffer(tabId)?.id === id
      && await openActionPopup(tab.windowId, false);
    if (!opened) updateSaveCheck(tabId, awaiting, "manual_open", {expires});
    return {ok:true, prompt:true, kind, opened};
  } catch (error) {
    if (awaiting) updateSaveCheck(tabId, awaiting, "manual_open", {expires:awaiting.expires});
    else updateSaveCheck(tabId, check, "check_failed");
    throw error;
  } finally {
    if (saveCaptureRequests.get(tabId) === id) saveCaptureRequests.delete(tabId);
  }
}

async function captureManualSave(tabId, expectedOrigin, requestId) {
  if (!Number.isInteger(tabId) || typeof requestId !== "string" || !requestId) {
    return {ok:false, message:"请在普通 http(s) 网页中打开插件。"};
  }
  manualSaveRequests.set(tabId, requestId);
  const check = setSaveCheck(tabId, requestId, "reading", {source:"manual", expires:null});
  function isCurrent() {
    return manualSaveRequests.get(tabId) === requestId;
  }
  function failed(code, message) {
    if (isCurrent()) manualSaveRequests.delete(tabId);
    updateSaveCheck(tabId, check, "read_failed", {code});
    return {ok:false, message};
  }
  function pageChanged() {
    return failed("document_mismatch", "页面已改变，请重新读取表单。");
  }
  try {
    const tab = await chrome.tabs.get(tabId);
    if (!isCurrent()) return pageChanged();
    if (!/^https?:\/\//.test(tab?.url ?? "") || new URL(tab.url).origin !== expectedOrigin) {
      return failed("document_mismatch", "页面已改变，请重新打开插件面板。");
    }
    const page = await requestPageContext(tabId);
    if (!isCurrent() || !page?.documentId || page.origin !== expectedOrigin) return pageChanged();
    const form = await chrome.tabs.sendMessage(tabId, {
      type:"capture_login", document_id:page.documentId, origin:page.origin,
    }, {frameId:0});
    if (!isCurrent() || form?.documentId !== page.documentId || form?.origin !== page.origin) return pageChanged();
    if (!form.password) return failed("no_password", "未找到已填写的密码。");
    // 明文表单只经原确认界面使用，诊断只关联文档和请求标识。
    updateSaveCheck(tabId, check, "awaiting_confirmation", {documentId:page.documentId, expires:null});
    return {ok:true, form};
  } catch (_) {
    return isCurrent() ? failed("capture_unavailable", "无法读取当前登录表单。") : pageChanged();
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      if (msg?.type === "save_prompt_capture" && sender.frameId === 0 && sender.tab?.id && /^https?:\/\//.test(sender.url || "")) {
        sendResponse(await captureSavePrompt(msg, sender));
        return;
      }
      if (typeof msg?.type === 'string' && msg.type.startsWith('inline_')) {
        try { sendResponse(await handleInlineMessage(msg,sender)); }
        catch (error) { sendResponse({ok:false,code:error.code,message:error.message || '操作未完成，请重试'}); }
        return;
      }
      if (sender.id === chrome.runtime.id && sender.tab && ["passkey_request","passkey_cancel","passkey_page_fallback"].includes(msg?.type)) {
        if (msg.type === "passkey_cancel") { cancelPasskey(msg,sender); sendResponse({ok:true}); }
        else if (msg.type === "passkey_page_fallback") {
          if (["mediation_delegated", "serialization_failed"].includes(msg.reason)) {
            await reportPasskeyDiagnostic(msg,sender,"fallback",msg.reason);
          }
          sendResponse({ok:true});
        } else {
          const report = (stage, reason, extensionNames) => { void reportPasskeyDiagnostic(msg,sender,stage,reason,extensionNames); };
          sendResponse(await handlePasskey(msg,sender,sendNative,report,() => nativeGateGeneration));
        }
        return;
      }
      // 只有扩展自己的界面能发起操作；网页及内容脚本不能自行保存或领取秘密。
      const extensionPage = sender.url?.split(/[?#]/)[0];
      const fromPopup = !sender.tab && extensionPage === chrome.runtime.getURL("popup.html");
      // 设置页以独立标签打开时也会携带 sender.tab，按扩展 ID 和页面 URL 验证来源。
      const fromOptions = extensionPage === chrome.runtime.getURL("options.html");
      if (sender.id !== chrome.runtime.id || (!fromPopup && !fromOptions)) {
        sendResponse({ok:false,code:"forbidden",message:"请从扩展面板操作"}); return;
      }
      if (fromOptions && !["agent_status", "browser_settings_sync", "browser_settings_save"].includes(msg.type)) {
        sendResponse({ok:false,code:"forbidden",message:"请从扩展面板操作"}); return;
      }
      if (msg.type === "login_fill_check") {
        const check = Number.isInteger(msg.tab_id) ? await readLoginFillCheck(msg.tab_id) : null;
        sendResponse({ok:true, check});
        return;
      }
      if (msg.type === "mfa_fill_check") {
        const record = mfaFillChecks.get(msg.tab_id);
        const check = record ? {stage:record.stage, status:record.status, code:record.code} : null;
        sendResponse({ok:true, check});
        return;
      }
      if (msg.type === "save_check") {
        const check = Number.isInteger(msg.tab_id) ? readSaveCheck(msg.tab_id) : null;
        sendResponse({ok:true, check});
        return;
      }
      if (msg.type === "manual_save_capture") {
        sendResponse(await captureManualSave(msg.tab_id, msg.origin, msg.save_check_id));
        return;
      }
      if (msg.type === "manual_save_check_dismiss") {
        if (manualSaveRequests.get(msg.tab_id) === msg.save_check_id) manualSaveRequests.delete(msg.tab_id);
        const check = saveChecks.get(msg.tab_id);
        if (check?.source === "manual" && check.id === msg.save_check_id &&
          (["reading", "awaiting_confirmation"].includes(check.status) ||
            (check.expires !== null && check.expires <= Date.now()))) clearSaveCheck(msg.tab_id);
        sendResponse({ok:true});
        return;
      }
      if (msg.type === 'generator_context') {
        const [tab] = await chrome.tabs.query({active:true,currentWindow:true});
        if (msg.from_inline === true) {
          const offer = pendingGenerator;
          if (offer?.expires > Date.now() && offer.target.tabId === tab?.id && offer.target.url === tab.url) {
            pendingGenerator = null;
            sendResponse({ok:true,target:offer.target}); return;
          }
          if (offer?.expires <= Date.now()) pendingGenerator = null;
          sendResponse({ok:true,target:null}); return;
        }
        const page = tab?.id && /^https?:\/\//.test(tab.url || '')
          ? await requestPageContext(tab.id).catch(() => null) : null;
        const target = page?.targetFocused && page.url === tab.url ? passwordGeneratorTarget(tab.id, page) : null;
        sendResponse({ok:true,target});
        return;
      }
      if (msg.type === 'generator_copy' || msg.type === 'generator_fill') {
        sendResponse(await handleGenerator(msg));
        return;
      }
      if (msg.type === "browser_settings_save" && fromOptions) {
        if (!msg.expected_settings || typeof msg.expected_settings !== "object") {
          sendResponse({ok:false, message:"请刷新设置页后再保存"}); return;
        }
        try { await writeBrowserSettings(msg.settings, msg.expected_settings); }
        catch (error) { sendResponse({ok:false, message:error.message || "保存失败"}); return; }
        let synced = true;
        try { await syncBrowserSettings(); } catch (_) { synced = false; }
        sendResponse({ok: true, synced, settings: await readBrowserSettings()});
        return;
      }
      if (msg.type === "browser_settings_sync") {
        try { await syncBrowserSettings(); } catch (_) { /* 本机 App 离线时仍可编辑浏览器设置。 */ }
        sendResponse({ok: true, settings: await readBrowserSettings()}); return;
      }
      if (msg.type === "fill_site_state") {
        const settings = await readBrowserSettings();
        const origin = typeof msg.origin === "string" ? msg.origin : "";
        sendResponse({ok:true, enabled: !origin || siteEnabled(settings.fill, origin),
          unsupported_deny_regex: settings.fill.deny.some(isUnsupportedRegex)});
        return;
      }
      if (msg.type === "save_prompt_status") {
        if (!await activeSaveTab(msg.tab_id)) { sendResponse({ok:true, offer:null}); return; }
        const offer = currentSaveOffer(msg.tab_id);
        if (!offer) {
          // 后台重启会清空内存中的提示，浏览器可能仍保留角标。
          void clearSaveBadge(msg.tab_id);
          sendResponse({ok:true, offer:null}); return;
        }
        const listed = msg.include_candidates === true
          ? await suggestMetadata({action:"credential.suggest_for_origin", origin:offer.origin}).catch(() => null)
          : null;
        if (!await activeSaveTab(msg.tab_id) || currentSaveOffer(msg.tab_id) !== offer) {
          sendResponse({ok:true, offer:null}); return;
        }
        if (msg.include_candidates === true) void clearSaveBadge(msg.tab_id, offer.id);
        const candidates = listed?.ok ? metadataPayload(listed.payload ?? {}, false).candidates : [];
        sendResponse({ok:true, offer:publicSaveOffer(offer), candidates});
        return;
      }
      if (msg.type === "save_prompt_dismiss") {
        if (typeof msg.offer_id === "string") dropSaveOffer(msg.tab_id, msg.offer_id);
        sendResponse({ok:true});
        return;
      }
      if (msg.type === "save_prompt_mute") {
        const offer = await activeSaveTab(msg.tab_id) ? currentSaveOffer(msg.tab_id) : null;
        if (!offer || offer.id !== msg.offer_id) { sendResponse({ok:false, message:"保存提示已过期或已改变，请重新打开插件面板"}); return; }
        try { await addExactDeny("save_prompt", offer.origin); }
        catch (error) { sendResponse({ok:false, message:error.message || "设置失败"}); return; }
        for (const [tabId, pending] of saveOffers) {
          if (pending.origin === offer.origin) dropSaveOffer(tabId, pending.id);
        }
        sendResponse({ok:true});
        return;
      }
      if (msg.type === "save_prompt_commit") {
        const offer = await activeSaveTab(msg.tab_id) ? currentSaveOffer(msg.tab_id) : null;
        if (!offer || offer.id !== msg.offer_id) { sendResponse({ok:false, message:"保存提示已过期或已改变，请重新打开插件面板"}); return; }
        if (saveCaptureRequests.get(msg.tab_id) === offer.id) saveCaptureRequests.delete(msg.tab_id);
        const check = saveChecks.get(msg.tab_id);
        const saving = check?.source === "submit" && check.id === offer.id
          ? updateSaveCheck(msg.tab_id, check, "saving", {expires:null}) : null;
        const resp = await writeWithSaveCheck(msg.tab_id, saving, {
          action: msg.update === true ? "credential.update" : "credential.save",
          credential_id: msg.credential_id || offer.credentialId,
          expected_revision: msg.expected_revision || offer.revision,
          origin: offer.origin,
          username: typeof msg.username === "string" ? msg.username : offer.username,
          password: offer.password,
          display_name: msg.display_name ?? "",
          partition_id: msg.partition_id ?? "",
        });
        if (resp?.ok) { dropSaveOffer(msg.tab_id, offer.id); await clearMetadataCache(); }
        sendResponse(resp);
        return;
      }
      if (msg.type === "add_mfa_qr") {
        const tabId = msg.tab_id;
        const pageScan = msg.image == null;
        // 页面框选会关掉面板。先应答，结果留给角标和下次打开面板。
        if (pageScan) sendResponse({ok: true, pending: true});
        if (pageScan) await chrome.action.setBadgeText({tabId, text: 'MFA'}).catch(() => {});
        const response = await addMfa(tabId, msg.image ?? null, sendNative, requestBrowserVerification, clearMetadataCache);
        // 重复发起不覆盖进行中的角标；上传图片的结果已在面板显示，不再留给下次打开。
        if (pageScan && response?.code !== 'mfa_pending') await recordMfaResult(tabId, response).catch(() => {});
        if (!pageScan) sendResponse(response);
        return;
      }
      if (msg.type === "cancel_mfa_qr") {
        sendResponse(await cancelMfa(msg.tab_id, sendNative));
        return;
      }
      if (msg.type === "mfa_result") {
        const result = mfaResults.get(msg.tab_id) ?? null;
        sendResponse({ok:true,result});
        mfaResults.delete(msg.tab_id);
        if (result) {
          const offer = currentSaveOffer(msg.tab_id);
          if (offer) void markSaveBadge(msg.tab_id, offer.id);
          else void chrome.action.setBadgeText({tabId:msg.tab_id,text:''}).catch(() => {});
        }
        return;
      }
      if (msg.type === "handshake") {
        if (typeof msg.gate_request_id !== 'string' || !/^[0-9a-f-]{36}$/.test(msg.gate_request_id)) {
          sendResponse({ok:false,code:'invalid_request',message:'请重新打开插件后验证'}); return;
        }
        const resp = await requestBrowserVerification(msg.gate_request_id,msg.automatic === true);
        sendResponse({
          ok: resp?.ok === true,
          code: resp?.code,
          message: resp?.message,
          payload: resp?.payload,
          protocol_version: resp?.protocol_version,
          lastNativeError,
        });
        return;
      }
      if (msg.type === 'cancel_verification') {
        if (typeof msg.gate_request_id !== 'string' || !/^[0-9a-f-]{36}$/.test(msg.gate_request_id)) {
          sendResponse({ok:false,code:'invalid_request'}); return;
        }
        // 取消可能先于异步状态检查返回；记住请求标识，禁止随后才发起系统验证。
        cancelledVerifications.add(msg.gate_request_id);
        while (cancelledVerifications.size > 64) cancelledVerifications.delete(cancelledVerifications.values().next().value);
        if (msg.explicit === true) await chrome.storage.session.set({[AUTO_VERIFICATION_BLOCKED]:true});
        sendResponse(await sendNative({action:'extension.cancel',gate_request_id:msg.gate_request_id}));
        return;
      }
      if (msg.type === "agent_status") {
        const resp = await sendNative({ action: "status" });
        sendResponse(resp);
        return;
      }
      if (msg.type === "passkey_site_state" || msg.type === "passkey_site_set") {
        const origin = await originFromSender(sender,msg);
        if (!origin?.startsWith("https://") || origin !== msg.origin) { sendResponse({ok:false,message:"网站已改变，或当前页面不是 HTTPS 网站"}); return; }
        if (msg.type === "passkey_site_set") await setPasskeySiteState(origin,msg.enabled === true);
        sendResponse({ok:true,enabled:await passkeySiteState(origin)});
        return;
      }
      if (msg.type === "select_account") {
        const origin = await originFromSender(sender, msg);
        if (!origin || origin !== msg.origin || typeof msg.credential_id !== "string") {
          sendResponse({ ok: false, message: "页面已改变，请重新打开插件面板" });
          return;
        }
        await rememberSelectedAccount(msg.tab_id, origin, msg.credential_id);
        sendResponse({ ok: true });
        return;
      }
      connectNativeIfNeeded();
      if (msg.type === "suggest_mfas" || msg.type === "select_mfa") {
        const origin = await originFromSender(sender, msg);
        const selecting = msg.type === "select_mfa";
        if (!origin || (selecting && (!Number.isInteger(msg.tab_id) || msg.origin !== origin))) {
          sendResponse({ok:false,message:selecting ? "页面已改变，请重新打开插件面板" : "无法确定页面来源"}); return;
        }
        const credentialId = typeof msg.credential_id === "string" ? msg.credential_id : "";
        const key = selectedMfaKey(msg.tab_id, origin, credentialId);
        const stored = await chrome.storage.session.get(key);
        const remembered = stored[key];
        const request = {action:"mfa.suggest_for_origin",origin,credential_id:credentialId,
          include_other_matches: selecting || msg.include_other_matches === true};
        let resp = await suggestMetadata(request, true);
        // 用户曾手动选过次级/独立匹配时，重新检查全部规则后再恢复选择。
        if (resp?.ok && remembered && !request.include_other_matches &&
            !(resp.payload?.candidates ?? []).some((row) => row.id === remembered)) {
          resp = await suggestMetadata({...request, include_other_matches:true}, true);
        }
        if (resp?.ok) {
          const candidates = resp.payload?.candidates ?? [];
          if (selecting) {
            if (!candidates.some((row) => row.id === msg.totp_id)) { sendResponse({ok:false,message:"MFA 已不适用于当前网站"}); return; }
            if (await originFromSender(sender, msg) !== origin) {
              sendResponse({ok:false,message:"页面已改变，请重新打开插件面板"}); return;
            }
            await rememberSelectedMfa(msg.tab_id, origin, credentialId, msg.totp_id);
          } else {
            const valid = candidates.some((row) => row.id === remembered);
            resp.payload = {...resp.payload,selected_totp_id:valid ? remembered : null};
            if (remembered && !valid) await chrome.storage.session.remove(key);
          }
        }
        sendResponse(resp); return;
      }
      if (msg.type === "suggest_credentials") {
        const origin = await originFromSender(sender, msg);
        if (!origin) {
          sendResponse({ ok: false, code: "bad_origin", message: "无法确定页面 origin" });
          return;
        }
        const resp = await suggestMetadata({action: "mfa.accounts_for_origin", origin});
        if (resp?.ok) {
          const key = selectedAccountKey(msg.tab_id, origin);
          const stored = await chrome.storage.session.get(key);
          const selected = stored[key];
          const valid = (resp.payload?.candidates ?? []).some((row) => row.id === selected);
          const independent = Object.hasOwn(stored,key) && selected === '';
          resp.payload = { ...resp.payload, selected_credential_id: valid || independent ? selected : null,
            account_selection_set: valid || independent };
          if (selected && !valid) await chrome.storage.session.remove(key);
        }
        sendResponse(resp);
        return;
      }
      if (msg.type === "list_partitions") {
        sendResponse(await sendNative({action: "partitions.list"}));
        return;
      }
      if (msg.type === "save_credential" || msg.type === "update_credential") {
        const saving = updateSaveCheck(msg.tab_id, manualSaveCheckFor(msg), "saving", {expires:null});
        const origin = await originFromSender(sender, msg);
        if (!origin) {
          updateSaveCheck(msg.tab_id, saving, "failed", {code:"document_mismatch"});
          sendResponse({ ok: false, code: "bad_origin", message: "无法确定页面 origin" });
          return;
        }
        let page;
        try {
          page = await requestPageContext(msg.tab_id);
        } catch (error) {
          updateSaveCheck(msg.tab_id, saving, "failed", {code:"capture_unavailable"});
          throw error;
        }
        if (page?.documentId !== msg.document_id || page?.origin !== origin || (msg.expected_origin && msg.expected_origin !== origin)) {
          updateSaveCheck(msg.tab_id, saving, "failed", {code:"document_mismatch"});
          sendResponse({ok:false,message:"页面已改变，请重新读取表单"}); return;
        }
        const resp = await writeWithSaveCheck(msg.tab_id, saving, {
          action: msg.type === "update_credential" ? "credential.update" : "credential.save",
          credential_id: msg.credential_id, expected_revision: msg.expected_revision,
          origin, username: msg.username, password: msg.password,
          display_name: msg.display_name ?? "", partition_id: msg.partition_id ?? "",
        });
        if (resp?.ok) await clearMetadataCache();
        sendResponse(resp);
        return;
      }
      if (msg.type === "fill_prepare") {
        const tabId = msg.tab_id ?? sender.tab?.id ?? 0;
        const frameId = msg.frame_id ?? 0;
        const documentId = msg.document_id ?? "";
        const origin = await originFromSender(sender, msg);
        if (!origin) {
          sendResponse({ ok: false, code: "bad_origin", message: "无法确定页面 origin" });
          return;
        }
        const resp = await sendNative({
          action: "credential.fill_prepare",
          credential_id: msg.credential_id,
          origin,
          tab_id: tabId,
          frame_id: frameId,
          document_id: documentId,
        });
        sendResponse(resp);
        return;
      }
      if (msg.type === "fill_consume") {
        const origin = (await originFromSender(sender, msg)) ?? "";
        const resp = await sendNative({
          action: "credential.fill_consume",
          request_id: msg.request_id,
          origin,
          frame_id: msg.frame_id ?? 0,
          document_id: msg.document_id ?? "",
        });
        sendResponse(resp);
        return;
      }
      if (msg.type === "fill_login_tab" || msg.type === "fill_active_tab") {
        const tabId = msg.tab_id;
        if (!tabId) {
          sendResponse({ ok: false, error: "缺少 tab_id" });
          return;
        }
        const result = await runWithLoginFillCheck(tabId,
          (reportStage) => runFillLoginOnTab(tabId, sendNative, msg.credential_id, undefined, reportStage));
        // 后台负责记录，popup 因指纹验证失焦关闭后仍能保留本次成功使用的账号。
        if (result.ok) {
          try {
            await rememberSelectedAccount(tabId, result.origin, result.credential_id);
          } catch (_) {
            result.selection_remembered = false;
          }
        }
        sendResponse(result);
        return;
      }
      if (msg.type === "fill_otp_vault_tab") {
        const tabId = msg.tab_id;
        if (!tabId) {
          sendResponse({ ok: false, error: "缺少 tab_id" });
          return;
        }
        const result = await fillPopupMfa(tabId, msg.credential_id, msg.totp_id);
        sendResponse(result);
        return;
      }
      if (msg.type === "fill_otp_tab") {
        const tabId = msg.tab_id;
        const code = msg.totp_code;
        if (!tabId || !code) {
          sendResponse({ ok: false, error: "缺少 tab_id 或验证码" });
          return;
        }
        const result = await runOtpFillOnTab(tabId, code, sendNative);
        sendResponse(result);
        return;
      }
      sendResponse({ ok: false, error: "unknown message" });
    } catch (e) {
      sendResponse({
        ok: false,
        error: String(e),
        lastNativeError,
        hint: "请确认正在运行所需版本的 App，在浏览器设置中更新 Native Host，然后点击插件「连接与验证」重试",
      });
    }
  })();
  return true;
});

let lastNativeActivity = 0;

// 仅在长时间空闲时断开，避免 popup 关闭后立刻掉线。
function disconnectIdleNativePort() {
  if (!nativePort) return;
  if (inflight.size > 0) return;
  if (Date.now() - lastNativeActivity < NATIVE_IDLE_DISCONNECT_MS) return;
  closeNativePort(nativePort, connectionError("本机连接空闲，已释放"));
}
setInterval(disconnectIdleNativePort, 60_000);
