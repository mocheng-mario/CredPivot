import { mountPasswordGenerator } from "./password_generator.js";

const $ = (id) => document.getElementById(id);
const accountEl = $("account");
let targetTab = null;
let targetOrigin = null;
let candidates = [];
let manualAccountSelection = false;
let selectedId = "";
let mfaCandidates = [];
let selectedTotpId = "";
let mfaGeneration = 0;
let hasMoreMfas = false;
let allMfaMatches = false;
let selectionSource = "";
let captured = null;
let manualSaveRequestId = null;
let saveMode = "new";
let ready = false;
let busy = false;
let stopWaiting = false;
let gateRequestId = null;
let fillSiteEnabled = true;
let unsupportedFillDenyRegex = false;
let siteAccessPattern = '';
let loadHomeOnReturn = false;
let disposeGenerator = null;
let loginFillCheckRead = 0;
let mfaFillCheckRead = 0;
let saveCheckRead = 0;

$("ver").textContent = `v${chrome.runtime.getManifest().version}`;

function selectedAccount() {
  return candidates.find((row) => row.id === selectedId);
}

function passwordAccounts() {
  const rows = captured?.fromPrompt ? captured.accounts : candidates;
  return rows.filter((row) => row.password_fill_allowed !== false);
}

function setStatus(message, state = "idle") {
  $("status").textContent = message;
  $("status").dataset.state = state;
  $("errorDetails").hidden = true;
  $("errorDetails").open = false;
  $("errorDetail").textContent = "";
  if (!$("savePage").hidden && state === "error") {
    $("retryCapture").hidden = false;
    $("status").scrollIntoView({block: "nearest"});
  }
}

async function refreshLoginFillCheck() {
  const tabId = targetTab?.id;
  if (!tabId) return;
  const read = ++loginFillCheckRead;
  const result = await chrome.runtime.sendMessage({type:"login_fill_check", tab_id:tabId}).catch(() => null);
  if (read !== loginFillCheckRead || tabId !== targetTab?.id) return;
  const check = result?.check;
  const row = $("loginFillCheck");
  const stage = {page:"识别页面", match:"匹配账号", authorize:"本机授权", write:"写入字段"}[check?.stage];
  const outcome = {running:"进行中", passed:"已填充", partial:"仅填入部分字段", failed:"失败"}[check?.status];
  const reason = {
    target_changed:"目标输入框已改变", document_mismatch:"页面已改变",
    inline_session_expired:"网页内填充会话已过期", extension_gate_required:"需要本机身份验证",
    locked:"保险库已锁定",
  }[check?.code] ?? check?.code;
  row.hidden = !stage || !outcome;
  row.textContent = row.hidden ? "" : `最近一次手动密码填充 · ${stage} · ${outcome}${reason ? `（${reason}）` : ""}`;
}

async function refreshMfaFillCheck() {
  const tabId = targetTab?.id;
  if (!tabId) return;
  const read = ++mfaFillCheckRead;
  const result = await chrome.runtime.sendMessage({type:"mfa_fill_check", tab_id:tabId}).catch(() => null);
  if (read !== mfaFillCheckRead || tabId !== targetTab?.id) return;
  const check = result?.check;
  const stage = {page:"识别页面", code:"获取验证码", wait:"获取验证码（等待下一组）", write:"写入验证码"}[check?.stage];
  const outcome = {running:"进行中", passed:"已填充", failed:"失败"}[check?.status];
  const reason = {
    document_mismatch:"页面已改变", target_changed:"目标输入框已改变", origin_mismatch:"MFA 与网站不匹配",
    no_otp_code:"未读到验证码", no_otp_field:"未找到可填写的验证码输入框", write_unconfirmed:"未收到写入确认",
    extension_gate_required:"需要本机身份验证", locked:"保险库已锁定", vault:"MFA 读取失败",
    stage_failed:"",
  }[check?.code] ?? check?.code;
  const row = $("mfaFillCheck");
  row.hidden = !stage || !outcome;
  row.textContent = row.hidden ? "" : `最近一次 MFA 填充 · ${stage} · ${outcome}${reason ? `（${reason}）` : ""}`;
}

async function refreshSaveCheck() {
  const tabId = targetTab?.id;
  if (!tabId) return;
  const read = ++saveCheckRead;
  const result = await chrome.runtime.sendMessage({type:"save_check", tab_id:tabId}).catch(() => null);
  if (read !== saveCheckRead || tabId !== targetTab?.id) return;
  const check = result?.check;
  const source = {submit:"网页提交保存", manual:"手动保存"}[check?.source];
  const outcome = {
    checking:"正在检查网页提交", disabled:"此网站已关闭保存提示", check_failed:"无法检查网页提交",
    unchanged:"密码未变化", awaiting_confirmation:"等待确认", manual_open:"提示未自动打开，等待确认",
    reading:"正在读取登录表单", read_failed:"表单读取失败",
    saving:"正在写入", saved:"已保存", failed:"保存失败", unconfirmed:"未收到写入确认",
  }[check?.status];
  const reason = {document_mismatch:"页面已改变", no_password:"未读到密码", capture_unavailable:"无法读取表单"}[check?.code] ?? check?.code;
  const row = $("saveCheck");
  row.hidden = !source || !outcome;
  row.textContent = row.hidden ? "" : `最近一次${source} · ${outcome}${reason ? `（${reason}）` : ""}`;
}

chrome.runtime.onMessage.addListener((message, sender) => {
  if (sender.id !== chrome.runtime.id || sender.tab || !targetTab?.id || message?.tab_id !== targetTab.id) return;
  if (message.type === "login_fill_check_changed") void refreshLoginFillCheck();
  if (message.type === "mfa_fill_check_changed") void refreshMfaFillCheck();
  if (message.type === "save_check_changed") void refreshSaveCheck();
});

function showError(result) {
  const code = result?.code ?? result?.raw?.code;
  const reason = result?.deliver?.reason || result?.error;
  const messages = {
    extension_gate_required: "请点击「连接与验证」，完成指纹或 App 内的主密码验证。",
    extension_gate_cancelled: "验证已取消。需要继续时，请点击「连接与验证」。",
    extension_gate_paused: "自动验证已暂停，请点击「连接与验证」手动继续。",
    browser_integration_disabled: "CredPivot 已暂停浏览器连接，请在 Mac App 中开启。",
    locked: "保险库已锁定，请点击「连接与验证」解锁。",
    browser_parent_denied: "浏览器身份验证未通过，请确认使用正式 Google Chrome 或 Canary；可在 App 诊断中查看失败分类。",
    host_outdated: "本机组件已更新，请重新连接；保存、更新等操作不会自动重复。",
    agent_timeout: "App 响应超时，请检查 App 后重试；刚才的写入操作不会自动重复。",
    agent_unavailable: "App 连接已中断，请点击「连接与验证」重试。",
    app_unreachable: "CredPivot 没有打开。请先启动 Mac App，再点击「连接与验证」。",
    peer_denied: "本机连接尚未授权，请在 App 的浏览器设置中检查 Native Host 配置。",
    no_login_fields: "当前页面未找到账号或密码输入框，请进入登录页面后重试。",
    no_otp_field: "当前页面未找到验证码输入框，请进入 MFA 验证页面后重试。",
    document_mismatch: "页面已跳转，请在新页面重新填充。",
    origin_mismatch: "网站已发生变化，请重新打开插件面板。",
    "partitions.errors.notFound": "所选分区不存在，请重新读取表单后再保存。",
  };
  const gated = result?.needs_gate || ['extension_gate_required','extension_gate_cancelled','extension_gate_not_started','extension_gate_paused','locked'].includes(code);
  const disconnected = ['app_unreachable','agent_unavailable'].includes(code);
  const paused = code === 'browser_integration_disabled';
  if (gated || disconnected || paused || result?.lastNativeError) {
    ready = false;
    candidates = [];
    selectedId = "";
    mfaCandidates = []; selectedTotpId = ""; hasMoreMfas = false; allMfaMatches = false; mfaGeneration++;
    renderMfas();
    clearCapturedForm();
    setSavePage(false);
    renderAccounts();
    $("connectionState").textContent = paused ? "连接已暂停" : code === 'app_unreachable' ? "App 未运行" : gated ? "需要验证" : "连接中断";
    $("connectionState").dataset.state = "warning";
    $("connect").textContent = "连接与验证";
  }
  const message = messages[code] || messages[result?.message] || messages[reason] || result?.message || result?.error || "操作未完成，请重试。";
  setStatus(message, "error");
  // 只提供排障字段，不展示包含凭据或验证码的原始响应。
  const details = [code, result?.detail, result?.lastNativeError].filter(Boolean).join("\n");
  $("errorDetail").textContent = details;
  $("errorDetails").hidden = !details;
}

function updateControls() {
  const row = selectedAccount();
  accountEl.title = row?.username || "选择登录账号";
  $("connect").disabled = busy || $("homeView").hidden;
  accountEl.disabled = busy || !ready || !candidates.length;
  $("accountSearch").disabled = busy || !ready;
  $("fillLogin").disabled = busy || !ready || !fillSiteEnabled || !row || row.password_fill_allowed === false;
  $("fillOtp").disabled = busy || !ready || !mfaCandidates.some((m) => m.id === selectedTotpId);
  $("otp").disabled = busy || !ready || !mfaCandidates.length || (mfaCandidates.length === 1 && Boolean(selectedTotpId));
  $("otherMfas").disabled = busy || !ready;
  $("scanMfa").disabled = busy || !ready || !targetOrigin;
  $("uploadMfa").disabled = busy || !ready || !targetOrigin;
  $("cancelMfa").disabled = !targetOrigin;
  $("otherMfas").hidden = !ready || !hasMoreMfas || allMfaMatches;
  $("capture").disabled = busy || !ready || !targetOrigin;
  const partitionReady = Boolean($("savePartition").value);
  const updating = saveMode === "update";
  const updateAccount = passwordAccounts().find((item) => item.id === $("saveAccount").value);
  $("saveUsername").disabled = busy || !captured;
  $("saveUsername").placeholder = updating ? "留空时保留所选账号的用户名" : "";
  $("saveDisplayName").disabled = busy || !captured;
  $("savePartition").disabled = busy || !captured || !$("savePartition").options.length;
  $("saveAccount").disabled = busy || !captured || !passwordAccounts().length;
  $("saveSubmit").disabled = busy || !ready || !captured || (updating ? !updateAccount : !partitionReady);
  $("saveSubmit").textContent = updating ? "更新账号" : "保存账号";
  $("saveMode").disabled = busy || !captured || !passwordAccounts().length;
  $("saveMode").textContent = updating ? "改为保存新账号" : "更新已有账号…";
  $("saveTitle").textContent = !$("saveResult").hidden ? "保存结果" : updating ? "更新账号" : "保存账号";
  $("saveNewFields").hidden = updating;
  $("saveAccountField").hidden = !updating;
  $("saveTarget").hidden = !updating;
  $("saveTarget").textContent = updateAccount
    ? `将更新「${updateAccount.partition_name || "当前分区"}」中此账号的用户名和密码，名称和分区保持不变。请先确认新密码已在网站生效。`
    : "请选择要更新的账号，并确认新密码已在网站生效。";
  $("saveBack").disabled = busy;
  $("saveDone").disabled = busy;
  $("retryCapture").disabled = busy || !ready;
  $("fillLoginHint").textContent = unsupportedFillDenyRegex ? "禁用列表中有不受支持的正则" :
    !fillSiteEnabled ? "此网站已关闭密码填充" : row?.password_fill_allowed === false ? "此账号仅用于选择 MFA" : row ? `使用 ${row.username || "无用户名账号"}` : "先选择登录账号";
  $("fixFillRules").hidden = !unsupportedFillDenyRegex;
  const mfa = mfaCandidates.find((m) => m.id === selectedTotpId);
  $("fillOtpHint").textContent = mfa ? `${mfa.issuer || "MFA"} · ${mfa.account || "无账号标签"}` : "选择当前网站的 MFA";
  const linkedCount = mfaCandidates.filter((m) => m.linked).length;
  $("mfa").hidden = !row;
  $("mfa").textContent = linkedCount ? `${linkedCount} 个可用 MFA` : "无网站 MFA 关联";
  $("mfa").dataset.available = String(linkedCount > 0);
  $("selectionNote").textContent = manualAccountSelection ? "没有匹配的账户，可手动选择本次登录账号以查找其关联 MFA；密码仍按网站规则限制。" :
    !row ? "请选择本次登录账号，也可在下方选择独立 MFA。" : selectionSource === "remembered" ? "已恢复此标签页使用的账号，MFA 按当前网站匹配。" : "切换账号会重新匹配适用的 MFA。";
  document.body.setAttribute("aria-busy", String(busy));
}

function setBusy(value) {
  busy = value;
  updateControls();
}

function setPage(page) {
  $("homeView").hidden = page !== "home";
  $("savePage").hidden = page !== "save";
  $("generatorPage").hidden = page !== "generator";
  $("headerConnect").hidden = page === "generator";
  $("popupFooter").hidden = page !== "home";
  (page === "save" ? $("saveFeedback") : $("homeFeedback")).append($("feedback"));
  window.scrollTo(0, 0);
  if (page === "save") $("saveTitle").focus();
  if (page === "generator") $("generatorTitle").focus();
  updateControls();
}

function setSavePage(open) {
  if ($("generatorPage").hidden) setPage(open ? "save" : "home");
}

function showGenerator(target) {
  const send = async (type, password) => {
    const reply = await chrome.runtime.sendMessage({type, password, ...(type === "generator_fill" ? {target} : {})});
    if (!reply?.ok) throw new Error(reply?.message || reply?.error || "操作未完成，请重试");
  };
  $("generatorTarget").textContent = target ? `填入 ${target.origin} 的已选密码框` :
    "可在此生成并复制密码。如需直接填入，请先选中网页上的密码框，再打开生成器。";
  disposeGenerator = mountPasswordGenerator($("generator"), {
    onCopy: (password) => send("generator_copy", password),
    onFill: target ? (password) => send("generator_fill", password) : null,
  });
  setPage("generator");
}

function dismissManualSaveCheck() {
  if (!manualSaveRequestId) return;
  const requestId = manualSaveRequestId;
  manualSaveRequestId = null;
  void chrome.runtime.sendMessage({type:"manual_save_check_dismiss", tab_id:targetTab?.id, save_check_id:requestId}).catch(() => {});
}

function clearCapturedForm() {
  dismissManualSaveCheck();
  if (captured) {
    captured.password = "";
    captured.username = "";
  }
  captured = null;
  saveMode = "new";
  $("saveForm").hidden = true;
  $("saveResult").hidden = true;
  $("retryCapture").hidden = true;
  $("captureInfo").textContent = "";
  $("saveOrigin").textContent = "";
  $("saveUsername").value = "";
  $("saveDisplayName").value = "";
  $("savePartition").replaceChildren();
  $("saveAccount").replaceChildren();
  $("saveTarget").textContent = "";
  $("saveMute").hidden = true;
  $("savedOrigin").textContent = "";
  $("savedUsername").textContent = "";
  $("savedPartition").textContent = "";
  updateControls();
}

function showCapturedForm(value, partitions) {
  let host = value.origin;
  try { host = new URL(value.origin).host; } catch { /* 保留 origin。 */ }
  $("saveOrigin").textContent = value.origin;
  $("saveOrigin").title = value.origin;
  $("captureInfo").textContent = "✓ 已读取网页中的密码，不在面板中显示";
  $("saveUsername").value = value.username || "";
  $("saveDisplayName").value = host;
  const select = $("savePartition");
  select.replaceChildren();
  for (const row of partitions?.partitions ?? []) {
    if (!row?.id) continue;
    const option = document.createElement("option");
    option.value = row.id;
    option.textContent = row.name || row.id;
    select.append(option);
  }
  const preferred = partitions?.default_partition_id;
  if ([...select.options].some((option) => option.value === preferred)) select.value = preferred;
  const accounts = $("saveAccount");
  accounts.replaceChildren();
  const placeholder = document.createElement("option");
  placeholder.value = "";
  placeholder.textContent = "请选择要更新的账号";
  placeholder.disabled = true;
  accounts.append(placeholder);
  for (const row of passwordAccounts()) {
    const option = document.createElement("option");
    option.value = row.id;
    option.textContent = `${row.partition_name ? `[${row.partition_name}] ` : ""}${row.display_name ? `${row.display_name} · ` : ""}${row.username || "（无用户名）"}`;
    accounts.append(option);
  }
  accounts.value = "";
  $("saveForm").hidden = false;
  updateControls();
}

function renderAccounts() {
  const query = $("accountSearch").value.trim().toLowerCase();
  const matches = candidates.filter((row) => (row.username || "").toLowerCase().includes(query));
  accountEl.replaceChildren();
  const placeholder = document.createElement("option");
  placeholder.value = "";
  placeholder.textContent = !ready ? "连接后加载账号" : "不关联登录账号，选择独立 MFA";
  placeholder.disabled = !ready;
  accountEl.append(placeholder);
  // 搜索只过滤列表，不清空已选账号，避免后续 MFA 填充丢失选择。
  const rows = [...matches];
  const selected = selectedAccount();
  if (selected && !rows.some((row) => row.id === selectedId)) rows.unshift(selected);
  for (const row of rows) {
    const option = document.createElement("option");
    option.value = row.id;
    const filtered = !matches.includes(row) ? " · 当前已选" : "";
    option.textContent = `${row.partition_name ? `[${row.partition_name}] ` : ""}${row.display_name ? `${row.display_name} · ` : ""}${row.username || "（无用户名）"}${row.password_fill_allowed === false ? " · 仅 MFA" : ""}${filtered}`;
    accountEl.append(option);
  }
  accountEl.value = selected ? selectedId : "";
  $("accountCount").textContent = query ? `${matches.length} / ${candidates.length} 个账号` : `${candidates.length} 个账号`;
  $("searchField").hidden = candidates.length < 2;
  updateControls();
}

function renderMfas() {
  const select = $("otp");
  select.replaceChildren();
  const placeholder = document.createElement("option");
  placeholder.value = "";
  placeholder.textContent = !ready ? "连接后加载 MFA" : mfaCandidates.length ? "请选择 MFA" : "此网站暂无可用 MFA";
  placeholder.disabled = true;
  select.append(placeholder);
  for (const linked of [true, false]) {
    const rows = mfaCandidates.filter((m) => Boolean(m.linked) === linked);
    if (!rows.length) continue;
    const group = document.createElement("optgroup");
    group.label = linked ? "当前账号关联" : "独立匹配网站";
    for (const row of rows) {
      const option = document.createElement("option"); option.value = row.id;
      option.textContent = `${row.partition_name ? `[${row.partition_name}] ` : ""}${row.issuer || "MFA"} · ${row.account || "无账号标签"}（${["精确来源", "通配符", "正则"][row.match_rank] || "网站匹配"}）`;
      group.append(option);
    }
    select.append(group);
  }
  select.value = selectedTotpId;
  $("otpCount").textContent = `${mfaCandidates.length} 个 MFA`;
  $("otpNote").textContent = selectedTotpId ? "仅在点击填充后读取验证码，不会自动提交。" : mfaCandidates.length > 1 ? "有多个匹配项，请选择本次登录所需的 MFA。" : "请在 App 中配置 MFA 的适用网站；账号关联不会覆盖网站限制。";
  updateControls();
}

async function refreshMfas(includeOtherMatches = false) {
  const version = ++mfaGeneration;
  const credentialId = selectedId;
  const tab = await getTargetTab();
  const previous = selectedTotpId;
  mfaCandidates = []; selectedTotpId = ""; hasMoreMfas = false; allMfaMatches = false; renderMfas();
  const response = await chrome.runtime.sendMessage({type:"suggest_mfas",tab_id:tab.id,credential_id:credentialId,include_other_matches:includeOtherMatches});
  if (version !== mfaGeneration || selectedId !== credentialId) return false;
  await getTargetTab();
  if (!response?.ok) { showError(response); return false; }
  mfaCandidates = response.payload?.candidates ?? [];
  hasMoreMfas = Boolean(response.payload?.can_check_other_matches);
  allMfaMatches = Boolean(response.payload?.all_matches);
  const remembered = response.payload?.selected_totp_id;
  const linked = mfaCandidates.filter((m) => m.linked);
  selectedTotpId = mfaCandidates.find((m) => m.id === previous)?.id || mfaCandidates.find((m) => m.id === remembered)?.id ||
    (linked.length === 1 ? linked[0].id : !credentialId && mfaCandidates.length === 1 ? mfaCandidates[0].id : "");
  renderMfas(); return true;
}

async function getTargetTab() {
  if (!targetTab?.id || !targetOrigin) throw new Error("请在普通 http(s) 网页中打开插件。");
  const tab = await chrome.tabs.get(targetTab.id);
  if (!/^https?:\/\//.test(tab?.url ?? "") || new URL(tab.url).origin !== targetOrigin) {
    throw new Error("网站已发生变化，请重新打开插件面板。");
  }
  return tab;
}

async function refreshAccounts() {
  const tab = await getTargetTab();
  const response = await chrome.runtime.sendMessage({ type: "suggest_credentials", tab_id: tab.id });
  if (!response?.ok) { ready = false; showError(response); return false; }
  await getTargetTab();
  candidates = response.payload?.candidates ?? [];
  manualAccountSelection = response.payload?.manual_account_selection === true;
  const previous = candidates.find((row) => row.id === selectedId);
  const remembered = candidates.find((row) => row.id === response.payload?.selected_credential_id);
  const independent = (selectionSource === "manual" && selectedId === "") ||
    (response.payload?.account_selection_set === true && response.payload?.selected_credential_id === "");
  selectedId = independent ? "" : previous?.id || remembered?.id || "";
  selectionSource = !previous && remembered ? "remembered" : selectionSource;
  renderAccounts();
  return await refreshMfas();
}

async function handshake(verify = false) {
  if (busy) return;
  stopWaiting = false;
  ready = false;
  candidates = [];
  mfaCandidates = []; selectedTotpId = ""; hasMoreMfas = false; allMfaMatches = false; mfaGeneration++; renderMfas();
  clearCapturedForm();
  setSavePage(false);
  renderAccounts();
  setBusy(true);
  $("connectionState").textContent = "连接中…";
  $("connectionState").dataset.state = "pending";
  setStatus("正在连接本机保险库…", "pending");
  const requestId = verify ? crypto.randomUUID() : null;
  gateRequestId = requestId;
  $("stopWaiting").hidden = !verify;
  try {
    await getTargetTab();
    if (stopWaiting) { showError({code:'extension_gate_cancelled'}); return; }
    // 首次打开可自动验证一次；取消后的自动抑制由后台统一管理，手动点击始终可重试。
    let response = await chrome.runtime.sendMessage(verify
      ? {type:"handshake",gate_request_id:requestId,automatic:verify === 'automatic'} : {type:"agent_status"});
    if (stopWaiting) { showError({code:'extension_gate_cancelled'}); return; }
    if (!response?.ok && response?.code === "extension_gate_required") {
      setStatus("请完成系统指纹验证；如需主密码，请在 App 中输入。完成后会自动继续。", "pending");
      $("stopWaiting").hidden = false;
      for (let i = 0; i < 120; i++) {
        await new Promise((resolve) => setTimeout(resolve, 1000));
        if (stopWaiting) {
          showError({code:'extension_gate_cancelled'});
          return;
        }
        const state = await chrome.runtime.sendMessage({ type: "agent_status" });
        if (stopWaiting) { showError({code:'extension_gate_cancelled'}); return; }
        if (!state?.ok) { showError(state); return; }
        if (state?.payload?.extension_gate_active === true) { response = { ok: true, payload: state.payload }; break; }
        if (state.payload?.extension_gate_pending !== true ||
            (state.payload?.extension_gate_request_id && state.payload.extension_gate_request_id !== requestId)) {
          showError({code:'extension_gate_not_started',message:'验证已取消或未能启动。请确认 App 没有其他验证窗口，再点击「连接与验证」。'}); return;
        }
      }
    }
    if (!response?.ok) { showError(response); return; }
    let payload = response.payload ?? {};
    // 同协议的旧 App 握手尚不包含完整状态；新 App 则省去这次重复查询。
    if (!Object.hasOwn(payload, "database_attached")) {
      const state = await chrome.runtime.sendMessage({type: "agent_status"});
      if (!state?.ok) { showError(state); return; }
      payload = {...payload, ...state.payload};
    }
    if (!payload.unlocked || !payload.database_attached || !payload.extension_gate_active) {
      showError({ code: !payload.unlocked ? "locked" : !payload.database_attached ? "database_unavailable" : "extension_gate_required", message: "保险库未就绪，请在 App 中重新解锁后连接。" });
      return;
    }
    ready = true;
    if (!await refreshAccounts()) return;
    $("connectionState").textContent = "已连接 · 已验证";
    $("connectionState").dataset.state = "success";
    $("connect").textContent = "刷新连接";
    setStatus(!candidates.length ? (mfaCandidates.length ? "此网站有独立 MFA，可直接选择并填充验证码。" : "此网站暂无账号或 MFA，请在 App 中配置匹配网站。") : selectedAccount() ? "账号已就绪，选择下方按钮填充。" : "请先选择本次使用的账号，或选择独立 MFA。");
    await offerPendingSave();
  } catch (e) {
    ready = false;
    candidates = [];
    renderAccounts();
    showError({ error: e.message });
  } finally {
    if (requestId) {
      try { await chrome.runtime.sendMessage({type:'cancel_verification',gate_request_id:requestId}); } catch (_) { /* 本机断开时不重发验证。 */ }
    }
    if (gateRequestId === requestId) gateRequestId = null;
    $("stopWaiting").hidden = true;
    if (!ready) {
      $("connectionState").textContent = "尚未连接";
      $("connectionState").dataset.state = "warning";
      $("connect").textContent = "连接与验证";
    }
    setBusy(false);
  }
}

$("accountSearch").addEventListener("input", renderAccounts);
accountEl.addEventListener("change", async () => {
  selectedId = accountEl.value;
  selectedTotpId = ""; mfaCandidates = []; renderMfas();
  selectionSource = "manual";
  setStatus(selectedId ? "已切换账号，密码和 MFA 将使用当前选择。" : "已切换为独立 MFA，按当前网站匹配各分区的验证器。");
  setBusy(true);
  try {
    const tab = await getTargetTab();
    const response = await chrome.runtime.sendMessage({ type: "select_account", tab_id: tab.id, origin: targetOrigin, credential_id: selectedId });
    if (!response?.ok) showError(response);
    else await refreshMfas();
  } catch (e) { showError({ error: e.message }); }
  finally { setBusy(false); }
});

$("otherMfas").addEventListener("click", async () => {
  if (busy || !ready) return;
  setBusy(true);
  try {
    if (await refreshMfas(true)) setStatus("已列出当前网站的全部匹配 MFA，包括其他匹配层级和未关联的验证器。");
  } catch (e) { showError({error:e.message}); }
  finally { setBusy(false); }
});

$("otp").addEventListener("change", async () => {
  selectedTotpId = $("otp").value; setBusy(true);
  try {
    const tab = await getTargetTab();
    const response = await chrome.runtime.sendMessage({
      type: "select_mfa", tab_id: tab.id, origin: targetOrigin, credential_id: selectedId, totp_id: selectedTotpId,
    });
    if (!response?.ok) { selectedTotpId = ""; renderMfas(); showError(response); }
    else setStatus("已选择 MFA，可直接填充验证码。");
  } catch (e) { selectedTotpId = ""; renderMfas(); showError({error:e.message}); }
  finally { setBusy(false); }
});

async function fill(mode) {
  const account = selectedAccount();
  if (busy || !ready || (mode === "login" ? !account || account.password_fill_allowed === false : !selectedTotpId)) return;
  setBusy(true);
  setStatus(mode === "otp" ? "正在获取并填充 MFA；验证码即将过期时会等待下一组…" : "正在填充账号与密码…", "pending");
  try {
    const tab = await getTargetTab();
    const result = await chrome.runtime.sendMessage({ type: mode === "otp" ? "fill_otp_vault_tab" : "fill_login_tab", tab_id: tab.id, credential_id: account?.id || "", totp_id: mode === "otp" ? selectedTotpId : undefined });
    if (!result?.ok) { showError(result); return; }
    selectionSource = "remembered";
    if (mode === "login" && result.partial) {
      const field = result.password_filled ? "密码" : "用户名";
      setStatus(`仅填充了${field}，另一个字段未找到或不可填写。如果是分步登录，请进入下一步后再次填充。`, "warning");
      return;
    }
    const next = mode === "login" && mfaCandidates.length > 0 ? "进入验证码页面后，可直接填充 MFA。" : "请在网页确认后继续。";
    setStatus(result.selection_remembered === false ? "填充成功，但未能记住选择，下次打开时请重新选择。" : `${mode === "otp" ? "MFA 验证码" : "账号与密码"}已填充。${next}`, result.selection_remembered === false ? "warning" : "success");
  } catch (e) { showError({ error: e.message }); }
  finally { setBusy(false); }
}

$("fillLogin").addEventListener("click", () => fill("login"));
$("fillOtp").addEventListener("click", () => fill("otp"));
$("connect").addEventListener("click", () => void handshake(true));
$("stopWaiting").addEventListener("click", () => {
  stopWaiting = true;
  if (gateRequestId) void chrome.runtime.sendMessage({type:'cancel_verification',gate_request_id:gateRequestId,explicit:true}).catch(() => {});
  $("stopWaiting").hidden = true;
  setStatus("正在停止等待…", "pending");
});

async function captureCurrentPage() {
  if (busy || !ready) return;
  clearCapturedForm();
  setSavePage(true);
  $("retryCapture").hidden = false;
  setBusy(true);
  setStatus("正在读取当前登录表单…", "pending");
  try {
    const tabId = targetTab?.id;
    const requestId = crypto.randomUUID();
    manualSaveRequestId = requestId;
    const response = await chrome.runtime.sendMessage({type:"manual_save_capture", tab_id:tabId, origin:targetOrigin, save_check_id:requestId});
    if (!response?.ok) throw new Error(response?.message || "无法读取当前登录表单。");
    const value = response.form;
    captured = {...value, tabId, saveCheckId:requestId};
    const listed = await chrome.runtime.sendMessage({type: "list_partitions"});
    if (!listed?.ok && (listed?.needs_gate || ["extension_gate_required", "locked"].includes(listed?.code))) {
      showError(listed);
      return;
    }
    showCapturedForm(value, listed?.ok ? listed.payload : null);
    $("retryCapture").hidden = Boolean(listed?.ok);
    setStatus(listed?.ok ? "表单已读取，请确认以下信息后保存。" : (listed?.message || "表单已读取，但分区列表加载失败，请重新读取网页后保存，或选择更新已有账号。"), listed?.ok ? "idle" : "warning");
  } catch (e) { showError({ error: e.message }); }
  finally { setBusy(false); }
}

async function saveCaptured() {
  if (busy || !ready || !captured) return;
  const update = saveMode === "update";
  const account = passwordAccounts().find((row) => row.id === $("saveAccount").value);
  if (update && !account) return;
  const value = captured;
  const typedName = $("saveUsername").value.trim();
  // 改密页面可能没有用户名输入框，不能因此清空已选账号的名称。
  const username = update ? typedName || account.username : typedName;
  const displayName = update ? "" : $("saveDisplayName").value.trim();
  const partitionId = update ? "" : $("savePartition").value;
  if (!update && ([...displayName].length > 200 || [...displayName].some((ch) => ch.charCodeAt(0) < 32))) {
    setStatus("名称过长或包含无法保存的字符。", "error");
    return;
  }
  if (!update && !partitionId) { setStatus("请选择分区。", "error"); return; }
  setBusy(true);
  setStatus("正在保存…", "pending");
  try {
    const response = value.fromPrompt
      ? await chrome.runtime.sendMessage({type: "save_prompt_commit", tab_id: value.tabId, offer_id: value.offerId, update, username, credential_id: account?.id, expected_revision: account?.current_revision, display_name: displayName, partition_id: partitionId})
      : await chrome.runtime.sendMessage({
          type:update ? "update_credential" : "save_credential", tab_id:value.tabId,
          document_id:value.documentId, expected_origin:value.origin, save_check_id:value.saveCheckId,
          username, password:value.password, credential_id:account?.id, expected_revision:account?.current_revision,
          display_name:displayName, partition_id:partitionId,
        });
    if (response?.ok !== true) { showError(response); return; }
    const saved = response.payload?.credential;
    const ignored = !update && (saved?.partition_id !== partitionId || (saved?.display_name ?? "") !== displayName);
    const origin = value.origin;
    const savedUsername = saved?.username ?? username;
    const partitionName = update ? account.partition_name || "当前分区"
      : [...$("savePartition").options].find((option) => option.value === saved?.partition_id)?.textContent || "请在 App 中确认";
    // 写入成功后先清除密码并展示结果，返回主页时再刷新账号列表。
    clearCapturedForm();
    $("savedOrigin").textContent = origin;
    $("savedUsername").textContent = savedUsername || "（无用户名）";
    $("savedPartition").textContent = partitionName;
    $("saveResultTitle").textContent = update ? "账号已更新" : "账号已保存";
    $("saveResult").hidden = false;
    setStatus(ignored ? "账号已保存，但当前本机组件没有按所选分区或名称写入。请更新 App 中的 Native Host 后重新连接。" : "可在插件或 App 中使用此账号。", ignored ? "warning" : "success");
    window.scrollTo(0, 0);
    $("saveResultTitle").focus();
  } catch (e) { showError({ error: e.message }); }
  finally { setBusy(false); }
}

async function leaveSavePage() {
  if (busy) return;
  const saved = !$("saveResult").hidden;
  const offer = captured?.fromPrompt ? captured : null;
  clearCapturedForm();
  if (offer && !saved) await chrome.runtime.sendMessage({type:"save_prompt_dismiss", tab_id:offer.tabId, offer_id:offer.offerId}).catch(() => {});
  setSavePage(false);
  if (!saved) {
    setStatus("已取消保存。");
    $("capture").focus();
    return;
  }
  setBusy(true);
  setStatus("正在刷新账号列表…", "pending");
  try {
    if (await refreshAccounts()) setStatus("账号列表已刷新。", "success");
  } catch (error) { showError({error: error.message}); }
  finally { setBusy(false); $("capture").focus(); }
}

$("capture").addEventListener("click", captureCurrentPage);
$("retryCapture").addEventListener("click", captureCurrentPage);
$("saveForm").addEventListener("submit", (event) => {
  event.preventDefault();
  void saveCaptured();
});
$("saveMode").addEventListener("click", () => {
  if (busy || !captured) return;
  saveMode = saveMode === "update" ? "new" : "update";
  updateControls();
  setStatus(saveMode === "update" ? "请选择要更新的账号，再确认用户名和密码。" : "请确认名称和分区后保存为新账号。");
  (saveMode === "update" ? $("saveAccount") : $("saveUsername")).focus();
});
$("saveAccount").addEventListener("change", updateControls);
$("savePartition").addEventListener("change", updateControls);
$("saveBack").addEventListener("click", leaveSavePage);
$("saveDone").addEventListener("click", leaveSavePage);
$("saveMute").addEventListener("click", async () => {
  if (busy || !captured?.fromPrompt) return;
  const response = await chrome.runtime.sendMessage({type:"save_prompt_mute", tab_id:captured.tabId, offer_id:captured.offerId});
  if (!response?.ok) { setStatus(response?.message || "设置失败", "error"); return; }
  clearCapturedForm();
  setSavePage(false);
  setStatus("此网站不再询问保存。");
});
window.addEventListener("pagehide", () => {
  disposeGenerator?.();
  dismissManualSaveCheck();
  if (captured?.fromPrompt && $("saveResult").hidden) {
    chrome.runtime.sendMessage({type:"save_prompt_dismiss", tab_id:captured.tabId, offer_id:captured.offerId}).catch(() => {});
  }
});

async function startPageScan() {
  if (busy || !ready) return;
  try {
    const tab = await getTargetTab();
    const response = await chrome.runtime.sendMessage({type: "add_mfa_qr", tab_id: tab.id});
    if (!response?.pending) { showError(response || {error: "请重新打开插件后识别"}); return; }
    // 面板挡住页面时无法框选，应答后立即关闭，把焦点还给网页。
    window.close();
  } catch (error) { showError({error: error.message}); }
}

async function addMfaImage(image = null) {
  if (busy || !ready) return;
  setBusy(true);
  setStatus("请在 CredPivot App 中确认识别结果，并选择是否关联当前网站的账密。", "pending");
  try {
    const tab = await getTargetTab();
    const response = await chrome.runtime.sendMessage({type: "add_mfa_qr", tab_id: tab.id, image});
    if (!response?.ok) { showError(response); return; }
    await refreshMfas();
    setStatus("MFA 已保存。网站要求时，请使用生成的验证码完成网站上的启用步骤。", "success");
  } catch (error) { showError({error: error.message}); }
  finally { setBusy(false); }
}

async function addMfaFile(file) {
  if (!file || busy || !ready) return;
  if (!["image/png", "image/jpeg"].includes(file.type) || file.size > 1500 * 1024) {
    setStatus("请选择不超过 1.5 MB 的 PNG 或 JPEG 图片。", "error"); return;
  }
  const reader = new FileReader();
  reader.onload = () => { void addMfaImage(reader.result); };
  reader.onerror = () => setStatus("二维码图片读取失败，请重试。", "error");
  reader.readAsDataURL(file);
}

$("scanMfa").addEventListener("click", () => {
  if (busy || !ready) return;
  // 必须在点击当次调用，Firefox 才把这次操作视为用户手势。
  const missing = typeof chrome.tabs.captureVisibleTab !== "function";
  const asking = missing && chrome.permissions?.request
    ? chrome.permissions.request({origins: ["<all_urls>"]}).catch(() => false)
    : Promise.resolve(true);
  void (async () => {
    try {
      const granted = await asking;
      if (typeof chrome.tabs.captureVisibleTab !== "function") {
        if (!granted) throw new Error("未授予网站访问权限，无法截取页面二维码。请在扩展管理中允许访问所有网站，然后重新加载扩展。");
        setStatus("网站访问权限已生效。扩展即将重载，请再次点击「识别页面二维码」。", "pending");
        chrome.runtime.reload();
        return;
      }
      await startPageScan();
    } catch (error) { showError({error: error.message}); }
  })();
});
$("uploadMfa").addEventListener("click", () => $("mfaImage").click());
$("mfaImage").addEventListener("change", (event) => {
  void addMfaFile(event.target.files?.[0]); event.target.value = "";
});
$("cancelMfa").addEventListener("click", async () => {
  try {
    const tab = await getTargetTab();
    await chrome.runtime.sendMessage({type: "cancel_mfa_qr", tab_id: tab.id});
    setStatus("已取消待处理的 MFA 添加。");
  } catch (error) { showError({error: error.message}); }
});
document.addEventListener("paste", (event) => {
  const image = [...(event.clipboardData?.items || [])].find((item) => item.kind === "file" && item.type.startsWith("image/"));
  if (image && ready && !busy && !$("homeView").hidden) { event.preventDefault(); void addMfaFile(image.getAsFile()); }
});

$("openOptions").addEventListener("click", () => chrome.runtime.openOptionsPage());
$("fixFillRules").addEventListener("click", () => chrome.runtime.openOptionsPage());

async function refreshSiteAccess() {
  $('siteAccess').hidden = !siteAccessPattern || await chrome.permissions.contains({origins:[siteAccessPattern]});
}

$('allowSiteAccess').addEventListener('click',async () => {
  if (!siteAccessPattern) return;
  $('allowSiteAccess').disabled = true;
  try {
    // 直接在点击回调中申请，Firefox 要求保留用户手势。
    const granted = await chrome.permissions.request({origins:[siteAccessPattern]});
    if (!granted) { setStatus('未授予网站访问权限，自动接管和页面入口尚未启用。','warning'); return; }
    await getTargetTab();
    await refreshSiteAccess();
    setStatus('已允许自动访问此网站。请刷新网页，使通行密钥和填充入口生效。','success');
  } catch (error) { showError({error:error.message}); }
  finally { $('allowSiteAccess').disabled = false; }
});

async function init() {
  [targetTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (/^https?:\/\//.test(targetTab?.url ?? "")) {
    targetOrigin = new URL(targetTab.url).origin;
    const url = new URL(targetTab.url);
    siteAccessPattern = `${url.protocol}//${url.hostname}/*`;
    $("site").textContent = new URL(targetTab.url).host;
    $("site").title = targetOrigin;
  } else {
    $("site").textContent = "请选择普通网页";
  }
  renderAccounts();
  const pending = await chrome.runtime.sendMessage({type:"generator_context",from_inline:true}).catch(() => null);
  if (pending?.target) {
    loadHomeOnReturn = true;
    showGenerator(pending.target);
    return;
  }
  await loadHome();
}

async function loadHome() {
  void refreshLoginFillCheck();
  void refreshMfaFillCheck();
  void refreshSaveCheck();
  await refreshSiteAccess();
  if (targetOrigin) {
    const policy = await chrome.runtime.sendMessage({type:"fill_site_state", origin: targetOrigin});
    fillSiteEnabled = policy?.enabled !== false;
    unsupportedFillDenyRegex = policy?.unsupported_deny_regex === true;
    updateControls();
  }
  await handshake('automatic');
  await offerPendingSave();
  const mfaResult = await chrome.runtime.sendMessage({type:'mfa_result',tab_id:targetTab?.id});
  if (mfaResult?.result) setStatus(mfaResult.result.message,mfaResult.result.ok ? 'success' : 'error');
  const prompt = await chrome.storage.session.get("mfaPermissionPrompt");
  if (prompt.mfaPermissionPrompt) {
    await chrome.storage.session.remove("mfaPermissionPrompt");
    setStatus(String(prompt.mfaPermissionPrompt), "warning");
  }
}
async function offerPendingSave() {
  if (!targetTab?.id || captured || !$("generatorPage").hidden) return;
  const pending = await chrome.runtime.sendMessage({type:"save_prompt_status", tab_id:targetTab.id, include_candidates:ready});
  const offer = pending?.offer;
  if (!offer || captured || !$("generatorPage").hidden) return;
  if (!ready) {
    setStatus(offer.kind === "update" ? "有一份待更新的密码。请先连接，再确认保存。" : "有一份待保存的密码。请先连接，再确认保存。", "warning");
    return;
  }
  const accounts = pending.candidates ?? [];
  captured = {offerId: offer.offer_id, origin: offer.origin, username: offer.username || "", password: "", fromPrompt: true, tabId: targetTab.id, accounts};
  if (offer.kind === "update" && offer.credential_id) {
    if (!accounts.some((row) => row.id === offer.credential_id)) {
      accounts.push({id: offer.credential_id, username: offer.username || "", current_revision: offer.expected_revision || "", password_fill_allowed: true, display_name: "", partition_name: ""});
    }
    saveMode = "update";
  }
  const listed = await chrome.runtime.sendMessage({type:"list_partitions"});
  setSavePage(true);
  showCapturedForm(captured, listed?.ok ? listed.payload : null);
  if (saveMode === "update" && offer.credential_id) {
    $("saveAccount").value = offer.credential_id;
    updateControls();
  }
  $("saveMute").hidden = false;
  setStatus(offer.kind === "update" ? "网页刚提交了已有账号的密码。确认后更新，密码不会在这里显示。" : "网页刚提交了登录表单。确认后保存，密码不会在这里显示。");
}
init().catch((e) => showError({ error: e.message }));

$("openGenerator").addEventListener("click", async (event) => {
  if (!event.isTrusted || $("openGenerator").disabled) return;
  $("openGenerator").disabled = true;
  try {
    const result = await chrome.runtime.sendMessage({type:"generator_context"});
    if (!result?.ok) throw new Error(result?.message || result?.error || "无法打开密码生成器");
    if (!$("homeView").hidden && !captured) showGenerator(result.target);
  } catch (error) { setStatus(error.message, "error"); }
  finally { $("openGenerator").disabled = false; }
});

$("generatorBack").addEventListener("click", async () => {
  disposeGenerator?.();
  disposeGenerator = null;
  setPage("home");
  $("openGenerator").focus();
  try {
    if (loadHomeOnReturn) {
      loadHomeOnReturn = false;
      await loadHome();
    } else if (!busy) {
      await offerPendingSave();
    }
  } catch (error) { showError({error:error.message}); }
});
