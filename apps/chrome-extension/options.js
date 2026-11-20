import {settingsError, isUnsupportedRegex} from "./browser_settings.js";

const $ = (id) => document.getElementById(id);
const lists = {
  passkeyAllow: $("passkeyAllow"),
  passkeyDeny: $("passkeyDeny"),
  fillAllow: $("fillAllow"),
  fillDeny: $("fillDeny"),
  saveDeny: $("saveDeny"),
};
let loadedSettings = null;
$("save").disabled = true;

function setStatus(message, state = "idle") {
  $("status").textContent = message;
  $("status").dataset.state = state;
}

let toastTimer;
function hideToast() {
  clearTimeout(toastTimer);
  $("toast").hidden = true;
}
function showToast(message, state = "idle") {
  clearTimeout(toastTimer);
  $("toast").hidden = false;
  $("toastMessage").textContent = message;
  $("toast").dataset.state = state;
  if (state !== "error") toastTimer = setTimeout(hideToast, state === "success" ? 6000 : 9000);
}
$("toastDismiss").addEventListener("click", hideToast);

function ruleRow(rule = {}) {
  const row = document.createElement("div");
  row.className = "rule";
  row.dataset.id = rule.id || crypto.randomUUID();
  const mode = document.createElement("select");
  for (const [value, label] of [["exact_origin", "域名"], ["wildcard", "通配"], ["regex", "正则"]]) {
    const option = document.createElement("option");
    option.value = value;
    option.textContent = label;
    mode.append(option);
  }
  mode.value = ["exact_origin", "wildcard", "regex"].includes(rule.match_mode) ? rule.match_mode : "exact_origin";
  const uri = document.createElement("input");
  uri.type = "text";
  uri.value = rule.uri || "";
  const placeholder = {exact_origin: "https://example.com", wildcard: "https://*.example.com", regex: String.raw`https://(login|sso)\.example\.com`};
  const warning = document.createElement("small");
  warning.className = "rule-error";
  warning.id = `rule-error-${crypto.randomUUID()}`;
  warning.textContent = "此正则不受支持，请修改或删除。";
  const refreshRule = () => {
    uri.placeholder = placeholder[mode.value] || placeholder.exact_origin;
    const pattern = uri.value.trim();
    warning.hidden = !pattern || !isUnsupportedRegex({match_mode: mode.value, uri: pattern});
    if (warning.hidden) {
      uri.removeAttribute("aria-invalid");
      uri.removeAttribute("aria-describedby");
    } else {
      uri.setAttribute("aria-invalid", "true");
      uri.setAttribute("aria-describedby", warning.id);
    }
  };
  mode.addEventListener("change", refreshRule);
  uri.addEventListener("input", refreshRule);
  refreshRule();
  const remove = document.createElement("button");
  remove.type = "button";
  remove.textContent = "删除";
  remove.addEventListener("click", () => row.remove());
  row.append(mode, uri, remove, warning);
  return row;
}

function render(container, rules) {
  container.replaceChildren(...(rules || []).map(ruleRow));
}

function collect(container) {
  return [...container.querySelectorAll(".rule")].map((row) => ({
    id: row.dataset.id,
    match_mode: row.querySelector("select").value,
    uri: row.querySelector("input").value.trim(),
  })).filter((rule) => rule.uri);
}

function syncVisibility() {
  $("passkeyAllowBlock").hidden = $("passkeyDefault").checked && !lists.passkeyAllow.querySelector('[aria-invalid="true"]');
  $("fillAllowBlock").hidden = $("fillDefault").checked && !lists.fillAllow.querySelector('[aria-invalid="true"]');
  $("saveDenyBlock").hidden = !$("savePrompt").checked && !lists.saveDeny.querySelector('[aria-invalid="true"]');
}

function show(settings) {
  loadedSettings = settings;
  $("single").checked = settings.simplify_single_confirmation !== false;
  $("passkeyDefault").checked = settings.passkey.default_enabled !== false;
  $("fillDefault").checked = settings.fill.default_enabled !== false;
  $("savePrompt").checked = settings.save_prompt.enabled === true;
  render(lists.passkeyAllow, settings.passkey.allow);
  render(lists.passkeyDeny, settings.passkey.deny);
  render(lists.fillAllow, settings.fill.allow);
  render(lists.fillDeny, settings.fill.deny);
  render(lists.saveDeny, settings.save_prompt.deny);
  syncVisibility();
}

function current() {
  return {
    version: 1,
    simplify_single_confirmation: $("single").checked,
    passkey: {default_enabled: $("passkeyDefault").checked, allow: collect(lists.passkeyAllow), deny: collect(lists.passkeyDeny)},
    fill: {default_enabled: $("fillDefault").checked, allow: collect(lists.fillAllow), deny: collect(lists.fillDeny)},
    save_prompt: {enabled: $("savePrompt").checked, deny: collect(lists.saveDeny)},
  };
}

for (const button of document.querySelectorAll("[data-add]")) {
  button.addEventListener("click", () => lists[button.dataset.add].append(ruleRow()));
}
for (const id of ["passkeyDefault", "fillDefault", "savePrompt"]) $(id).addEventListener("change", syncVisibility);

$("save").addEventListener("click", async () => {
  if (!loadedSettings || $("save").disabled) return;
  const settings = current();
  const error = settingsError(settings);
  if (error) { showToast(error, "error"); return; }
  hideToast();
  const controls = [...document.querySelectorAll("main input, main select, main button, #save")];
  for (const control of controls) control.disabled = true;
  try {
    const response = await chrome.runtime.sendMessage({type: "browser_settings_save", settings, expected_settings: loadedSettings});
    if (!response?.ok) throw new Error(response?.message || "保存失败");
    show(response.settings);
    if (response.synced) {
      showToast("已保存到 Mac App。可在 App 的同步范围中开启浏览器设置备份。", "success");
    } else {
      showToast("已保存在浏览器中；请打开 Mac App，连接恢复后会自动保存到 App。");
    }
  } catch (cause) {
    showToast(cause?.message || "保存失败", "error");
  } finally {
    for (const control of controls) control.disabled = false;
  }
});

$("versionsRefresh").addEventListener("click", async () => {
  $("versionsRefresh").disabled = true;
  try {
    const response = await chrome.runtime.sendMessage({type: "agent_status"});
    const payload = response?.payload || {};
    const extensionVersion = chrome.runtime.getManifest().version;
    if (!response?.ok) {
      $("versions").textContent = response?.message || "还没有连上 Mac App。";
      $("versionHint").textContent = "";
      return;
    }
    $("versions").textContent = `插件 ${extensionVersion} · Agent ${payload.agent_version || "未知"} · Native Host ${payload.native_host_version || "未知"} · 协议 ${payload.protocol_version || "未知"} · Schema ${payload.schema_user_version || "未知"}`;
    $("versionHint").textContent = payload.expected_extension_version && extensionVersion !== payload.expected_extension_version
      ? `App 配套插件为 ${payload.expected_extension_version}。请在 App 打开插件目录，在扩展管理页重新加载。`
      : "更新 App 后请重新加载配套插件。组件不一致时，在 App 更新 Native Host。";
  } catch (cause) {
    $("versions").textContent = cause?.message || "读取版本失败";
  } finally {
    $("versionsRefresh").disabled = false;
  }
});

chrome.runtime.sendMessage({type: "browser_settings_sync"}).then((response) => {
  if (!response?.ok || !response.settings) throw new Error(response?.message || "读取配置失败");
  const settings = response.settings;
  show(settings);
  $("save").disabled = false;
  setStatus("Chrome 和 Firefox 共用此设置；可在 Mac App 的同步范围中开启 WebDAV 备份。");
  const error = settingsError(settings);
  if (error) showToast(error, "error");
}).catch((cause) => setStatus(cause?.message || "读取配置失败", "error"));
