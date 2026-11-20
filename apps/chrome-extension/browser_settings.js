const STORAGE_KEY = "browser_settings";
const LEGACY_MERGED = "browser_settings_legacy_merged";
let pendingSettingsWrite = Promise.resolve();

function serializeSettingsWrite(action) {
  const result = pendingSettingsWrite.then(action);
  pendingSettingsWrite = result.catch(() => {});
  return result;
}

export function defaultBrowserSettings() {
  return {
    version: 1,
    updated_at_ms: 0,
    device_name: "",
    simplify_single_confirmation: true,
    passkey: {default_enabled: true, allow: [], deny: []},
    fill: {default_enabled: true, allow: [], deny: []},
    save_prompt: {enabled: false, deny: []},
  };
}

function ruleId() {
  return crypto.randomUUID?.() ?? [...crypto.getRandomValues(new Uint8Array(16))]
    .map((value) => value.toString(16).padStart(2, "0")).join("");
}

function asRules(value) {
  if (!Array.isArray(value)) return [];
  return value.filter((rule) => rule && typeof rule.uri === "string" && typeof rule.match_mode === "string").slice(0, 100)
    .map((rule) => ({id: String(rule.id || ruleId()), uri: rule.uri, match_mode: rule.match_mode}));
}

export function normalizeBrowserSettings(value) {
  const source = value && typeof value === "object" ? value : {};
  const policy = (raw) => ({
    default_enabled: raw?.default_enabled !== false,
    allow: asRules(raw?.allow),
    deny: asRules(raw?.deny),
  });
  return {
    version: 1,
    updated_at_ms: Number.isSafeInteger(source.updated_at_ms) && source.updated_at_ms >= 0 ? source.updated_at_ms : 0,
    device_name: typeof source.device_name === "string" ? source.device_name : "",
    simplify_single_confirmation: source.simplify_single_confirmation !== false,
    passkey: policy(source.passkey),
    fill: policy(source.fill),
    save_prompt: {enabled: source.save_prompt?.enabled === true, deny: asRules(source.save_prompt?.deny)},
  };
}

function websiteUrl(value) {
  const text = String(value || "").trim();
  if (!text || text.length > 4096) return null;
  let url;
  try { url = new URL(text.includes("://") ? text : `https://${text}`); }
  catch { return null; }
  if (!["http:", "https:"].includes(url.protocol) || !url.hostname || url.username || url.password || url.hostname.includes("*")) return null;
  return url;
}

function knownPort(url) {
  if (url.port) return Number(url.port);
  if (url.protocol === "https:") return 443;
  if (url.protocol === "http:") return 80;
  return null;
}

function bareHost(host) {
  const value = host.toLowerCase();
  return value.startsWith("www.") ? value.slice(4) : value;
}

function wildcardPattern(pattern) {
  let value = String(pattern || "").trim();
  if (value.length > 4096) return null;
  if (!value.includes("://")) value = `https://${value}`;
  const split = value.indexOf("://");
  const scheme = value.slice(0, split).toLowerCase();
  const authority = value.slice(split + 3).replace(/\/$/, "");
  const host = authority.split(":")[0];
  if (!["http", "https"].includes(scheme) || /[/?#@\\]/.test(authority) || !/^[\x00-\x7F]+$/.test(host)) return null;
  if (![...host].every((char) => /[a-z0-9.*-]/i.test(char)) || !host.replaceAll("*", "").includes(".")) return null;
  const probe = websiteUrl(value.replaceAll("*", "wildcard"));
  if (!probe) return null;
  return {scheme, port:knownPort(probe), host:host.toLowerCase()};
}

// 每个分支只允许一处可变重复，分组内只接受固定宽度的原子，避免组合回溯。
const regexCache = new Map();
function userRegex(pattern) {
  const text = String(pattern || "").trim();
  if (!text || text.length > 1024) return null;
  if (regexCache.has(text)) return regexCache.get(text);
  let compiled = null;
  if (boundedRegex(text)) {
    try { compiled = new RegExp(`^(?:${text})$`, "u"); } catch (_) { /* Invalid syntax. */ }
  }
  if (regexCache.size >= 128) regexCache.delete(regexCache.keys().next().value);
  regexCache.set(text, compiled);
  return compiled;
}

function boundedRegex(text) {
  let group = false, atom = "", variable = false;
  const safeEscape = (next) => next && "dDwWsS\\^$.*+?()[]{}|/-".includes(next);
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    switch (c) {
    case "\\":
      if (!safeEscape(text[++i])) return false;
      atom = "single";
      break;
    case "[":
      for (i++; i < text.length && text[i] !== "]"; i++) {
        if (text[i] === "\\" && !safeEscape(text[++i])) return false;
      }
      if (i === text.length) return false;
      atom = "single";
      break;
    case "(":
      if (group) return false;
      if (text.slice(i + 1, i + 3) === "?:") i += 2;
      else if (text[i + 1] === "?") return false;
      group = true;
      atom = "";
      break;
    case ")":
      if (!group) return false;
      group = false;
      atom = "group";
      break;
    case "|":
      if (group) return false;
      variable = false;
      atom = "";
      break;
    case "^": case "$":
      if (group) return false;
      atom = "";
      break;
    case "*": case "+": case "?": case "{":
      if (group || !atom || (atom === "group" && c !== "?")) return false;
      if (c === "{") {
        const match = /^\{(\d{1,2})(?:(,)(\d{0,2}))?\}/.exec(text.slice(i));
        if (!match) return false;
        const fixed = !match[2] || (match[3] && Number(match[1]) === Number(match[3]));
        if (!fixed && variable) return false;
        variable ||= !fixed;
        i += match[0].length - 1;
      } else {
        if (variable) return false;
        variable = true;
      }
      atom = "";
      break;
    default:
      atom = "single";
    }
  }
  return !group;
}

function hostMatches(pattern, host) {
  let p = 0, h = 0, star = -1, consumed = 0;
  while (h < host.length) {
    if (pattern[p] === "*") { star = p++; consumed = h; }
    else if (pattern[p] === host[h]) { p++; h++; }
    else if (star >= 0) { p = star + 1; h = ++consumed; }
    else return false;
  }
  while (pattern[p] === "*") p++;
  return p === pattern.length;
}

function ruleMatches(rule, origin) {
  let page;
  try { page = new URL(origin); }
  catch { return false; }
  if (rule.match_mode === "exact_origin" || rule.match_mode === "bitwarden_default") {
    const expected = websiteUrl(rule.uri);
    return Boolean(expected) && expected.protocol === page.protocol && knownPort(expected) === knownPort(page)
      && bareHost(expected.hostname) === bareHost(page.hostname);
  }
  if (rule.match_mode === "wildcard") {
    const expected = wildcardPattern(rule.uri);
    return Boolean(expected) && expected.scheme + ":" === page.protocol &&
      expected.port === knownPort(page) && hostMatches(expected.host,page.hostname.toLowerCase());
  }
  if (rule.match_mode === "regex") {
    const regex = userRegex(rule.uri);
    return regex && origin.length <= 1024 ? regex.test(origin) : null;
  }
  return false;
}

export function rulesMatch(rules, origin, deny = false) {
  return (rules || []).some((rule) => {
    const result = ruleMatches(rule, origin);
    return result === true || (deny && result === null);
  });
}

export function isUnsupportedRegex(rule) {
  return rule.match_mode === "regex" && !userRegex(rule.uri);
}

export function siteEnabled(policy, origin) {
  if (rulesMatch(policy?.deny, origin, true)) return false;
  if (policy?.default_enabled !== false) return true;
  return rulesMatch(policy?.allow, origin);
}

export function savePromptEnabled(settings, origin) {
  return settings?.save_prompt?.enabled === true && !rulesMatch(settings.save_prompt?.deny, origin, true);
}

export function usesSingleConfirmation(settings) {
  return settings?.simplify_single_confirmation !== false;
}

export function settingsError(settings) {
  const lists = [settings.passkey.allow, settings.passkey.deny, settings.fill.allow, settings.fill.deny, settings.save_prompt.deny];
  if (lists.some((rules) => rules.length > 100)) return "每个列表最多 100 条规则";
  for (const rules of lists) {
    for (const rule of rules) {
      if (rule.uri.length > 4096) return "有一条规则过长";
      if (isUnsupportedRegex(rule)) return `正则规则不受支持：${rule.uri.slice(0, 120)}。每个分支只允许一处可变重复，不支持嵌套分组、分组内分支或前后查找。`;
      if (rule.match_mode === "wildcard" && !wildcardPattern(rule.uri)) return "通配规则需要类似 https://*.example.com，星号只放在域名里";
      if ((rule.match_mode === "exact_origin" || rule.match_mode === "bitwarden_default") && !websiteUrl(rule.uri)) return "域名规则需要是 http 或 https 网站";
    }
  }
  return "";
}

function mergeLegacy(settings, legacy) {
  let changed = false;
  for (const [origin, enabled] of Object.entries(legacy.passkey_enabled_sites || {})) {
    if (enabled === false && origin.startsWith("https://") && !rulesMatch(settings.passkey.deny, origin) && settings.passkey.deny.length < 100) {
      settings.passkey.deny.push({id: ruleId(), uri: origin, match_mode: "exact_origin"});
      changed = true;
    }
  }
  for (const [origin, hidden] of Object.entries(legacy.inline_hidden_sites || {})) {
    if (hidden === true && /^https?:\/\//.test(origin) && !rulesMatch(settings.fill.deny, origin) && settings.fill.deny.length < 100) {
      settings.fill.deny.push({id: ruleId(), uri: origin, match_mode: "exact_origin"});
      changed = true;
    }
  }
  return changed;
}

async function mirrorExactPasskeyDenies(settings) {
  const stored = await chrome.storage.local.get("passkey_enabled_sites");
  const sites = {...(stored.passkey_enabled_sites || {})};
  const denied = new Set(settings.passkey.deny
    .filter((rule) => rule.match_mode === "exact_origin" && rule.uri.startsWith("https://"))
    .map((rule) => rule.uri));
  for (const origin of denied) sites[origin] = false;
  for (const origin of Object.keys(sites)) {
    if (sites[origin] === false && !denied.has(origin)) delete sites[origin];
  }
  await chrome.storage.local.set({passkey_enabled_sites: sites});
}

async function loadBrowserSettings() {
  const stored = await chrome.storage.local.get([STORAGE_KEY, "passkey_enabled_sites", "inline_hidden_sites", LEGACY_MERGED]);
  const settings = normalizeBrowserSettings(stored[STORAGE_KEY]);
  if (stored[STORAGE_KEY] && !Object.hasOwn(stored[STORAGE_KEY], "updated_at_ms")) {
    settings.updated_at_ms = Date.now();
    await chrome.storage.local.set({[STORAGE_KEY]: settings});
  }
  if (stored[LEGACY_MERGED]) return settings;
  const changed = mergeLegacy(settings, stored);
  if (changed) settings.updated_at_ms = Math.max(Date.now(), settings.updated_at_ms + 1);
  await chrome.storage.local.set({[LEGACY_MERGED]: true, ...(changed ? {[STORAGE_KEY]: settings} : {})});
  if (changed) await mirrorExactPasskeyDenies(settings);
  return settings;
}

export function readBrowserSettings() {
  return serializeSettingsWrite(loadBrowserSettings);
}

async function persistBrowserSettings(settings, current) {
  const normalized = normalizeBrowserSettings(settings);
  const error = settingsError(normalized);
  if (error) throw new Error(error);
  normalized.updated_at_ms = Math.max(Date.now(), current.updated_at_ms + 1);
  normalized.device_name = "";
  await chrome.storage.local.set({[STORAGE_KEY]: normalized});
  await mirrorExactPasskeyDenies(normalized);
  return normalized;
}

export async function writeBrowserSettings(settings, expected) {
  return serializeSettingsWrite(async () => {
    const current = await loadBrowserSettings();
    // 与同步写入共用队列，检查和保存之间不能插入另一份设置。
    if (expected !== undefined && JSON.stringify(current) !== JSON.stringify(expected)) {
      throw new Error("设置已在其他页面或同步中更新，请刷新设置页后重新修改并保存");
    }
    return persistBrowserSettings(settings, current);
  });
}

export function updateBrowserSettings(edit) {
  return serializeSettingsWrite(async () => {
    const settings = await loadBrowserSettings();
    const before = JSON.stringify(settings);
    edit(settings);
    return JSON.stringify(settings) === before ? settings : persistBrowserSettings(settings, settings);
  });
}

// 同步返回值保留来源时间；请求期间若发生本地编辑，交给下一次交换处理。
export async function acceptBrowserSettings(document, expected) {
  return serializeSettingsWrite(async () => {
    const current = await loadBrowserSettings();
    if (JSON.stringify(current) !== JSON.stringify(expected)) return false;
    const settings = normalizeBrowserSettings({...document.settings,
      updated_at_ms: document.updated_at_ms, device_name: document.device_name});
    const error = settingsError(settings);
    if (error) throw new Error(error);
    if (JSON.stringify(settings) !== JSON.stringify(current)) {
      await chrome.storage.local.set({[STORAGE_KEY]: settings});
      await mirrorExactPasskeyDenies(settings);
    }
    return true;
  });
}

export async function addExactDeny(section, origin) {
  return updateBrowserSettings((settings) => {
    const list = section === "save_prompt" ? settings.save_prompt.deny : settings[section]?.deny;
    if (!list) throw new Error("网站规则类型无效");
    if (rulesMatch(list, origin)) return;
    if (list.length >= 100) throw new Error("禁用规则已达 100 条，请先在插件设置中删除部分规则");
    list.push({id: ruleId(), uri: origin, match_mode: "exact_origin"});
  });
}
