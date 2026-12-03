import {settingsError, isUnsupportedRegex} from "./browser_settings.js";

const $ = (id) => document.getElementById(id);
const manifest = chrome.runtime.getManifest();
const isChrome = Boolean(manifest.minimum_chrome_version);
const suppressBrowserPasswordSaving = $("suppressBrowserPasswordSaving");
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

if (manifest.optional_permissions?.includes("privacy")) {
  const browserName = isChrome ? "Chrome" : "Firefox";
  const browserApi = isChrome ? chrome : browser;
  const control = suppressBrowserPasswordSaving;
  const status = $("browserPasswordSavingStatus");
  const permission = {permissions: ["privacy"]};
  const settingOptions = isChrome ? {scope: "regular_only"} : {};
  const blocked = {
    not_controllable: `当前 ${browserName} 设置受浏览器或管理员策略限制。`,
    controlled_by_other_extensions: "当前由其他扩展控制。请在该扩展里交还控制权后重试。",
  };
  let updating = false;

  function passwordSaving() {
    const setting = browserApi.privacy?.services?.passwordSavingEnabled;
    if (!setting) throw new Error(`当前 ${browserName} 无法控制内置保存提示。`);
    return setting;
  }

  async function update(enabled) {
    if (updating) return;
    updating = true;
    control.disabled = true;
    try {
      if (enabled === true) {
        if (!await browserApi.permissions.request(permission)) throw new Error(`未授予管理 ${browserName} 保存提示所需的权限。`);
        try {
          const setting = passwordSaving();
          const {levelOfControl} = await setting.get({});
          if (blocked[levelOfControl]) throw new Error(blocked[levelOfControl]);
          if (await setting.set({value: false, ...settingOptions}) === false) {
            // Firefox 可能保留暂未生效的覆盖，撤销它以免之后意外生效。
            await setting.clear(settingOptions);
            throw new Error(`未能控制 ${browserName} 的内置保存提示。`);
          }
        } catch (error) {
          await browserApi.permissions.remove(permission).catch(() => {});
          throw error;
        }
      } else if (enabled === false) {
        const setting = passwordSaving();
        const cleared = await setting.clear(settingOptions);
        // Firefox 移除处于次要优先级的覆盖时，有效设置值未变，也可能返回 false。
        if (cleared === false && (await setting.get({})).levelOfControl === "controlled_by_this_extension") {
          throw new Error(`未能交还 ${browserName} 保存提示的控制权。`);
        }
        if (!await browserApi.permissions.remove(permission) && await browserApi.permissions.contains(permission)) {
          throw new Error(`已交还 ${browserName} 保存提示的控制权，但权限还未撤销，请再次关闭开关。`);
        }
      }
    } catch (error) {
      showToast(error?.message || `更改 ${browserName} 保存提示失败。`, "error");
    }

    try {
      // 此权限只用于本开关。即使当前被其他设置覆盖，也可以关闭开关来清除自己的覆盖值。
      control.checked = await browserApi.permissions.contains(permission);
      status.textContent = "";
      if (control.checked) {
        const {levelOfControl, value} = await passwordSaving().get({});
        const applied = levelOfControl === "controlled_by_this_extension" && value === false;
        status.textContent = applied ? `${browserName} 的保存提示已由 CredPivot 关闭。` :
          blocked[levelOfControl] || `CredPivot 已获授权，当前未控制 ${browserName} 的保存提示。`;
      }
    } catch (_) {
      status.textContent = `无法读取 ${browserName} 保存提示的状态，请稍后重试。`;
    } finally {
      status.hidden = !status.textContent;
      control.disabled = false;
      updating = false;
    }
  }

  control.addEventListener("change", () => void update(control.checked));
  window.addEventListener("focus", () => void update());
  $("browserPasswordSavingLabel").textContent = `接管 ${browserName} 自带的密码保存提示`;
  $("browserPasswordSavingHint").textContent = isChrome
    ? "控制 Chrome 的「提示保存密码和通行密钥」，仅在当前配置的常规窗口生效。切换后立即应用。"
    : "控制 Firefox 的「询问是否保存密码」，仅在当前 Firefox 配置生效。切换后立即应用。";
  $("browserPasswordSaving").hidden = false;
  void update();
}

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
  const controls = [...document.querySelectorAll("main input, main select, main button, #save")]
    .filter((control) => control !== suppressBrowserPasswordSaving);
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
    const extensionVersion = manifest.version;
    const expectedVersion = isChrome ? payload.expected_extension_version : null;
    if (!response?.ok) {
      $("versions").textContent = response?.message || "还没有连上 Mac App。";
      $("versionHint").textContent = "";
      return;
    }
    $("versions").textContent = `插件 ${extensionVersion} · Agent ${payload.agent_version || "未知"} · Native Host ${payload.native_host_version || "未知"} · 协议 ${payload.protocol_version || "未知"} · Schema ${payload.schema_user_version || "未知"}`;
    $("versionHint").textContent = expectedVersion && extensionVersion !== expectedVersion
      ? `App 配套插件为 ${expectedVersion}。请在 App 打开插件目录，在扩展管理页重新加载。`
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
