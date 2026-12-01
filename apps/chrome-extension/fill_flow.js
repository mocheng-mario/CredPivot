/** 在 service worker 中执行，popup 关闭后仍可完成填充。 */

// JS 无法强制清零字符串堆内存；尽快断开对象引用并覆写可缩短明文暴露窗口。
function scrubSecretPayload(value) {
  if (!value || typeof value !== "object") return;
  if (Object.hasOwn(value, "password")) value.password = "";
  if (Object.hasOwn(value, "username")) value.username = "";
  if (Object.hasOwn(value, "code")) value.code = "";
  if (Object.hasOwn(value, "totp_code")) value.totp_code = "";
  const nested = value.payload;
  if (nested && typeof nested === "object" && nested !== value) scrubSecretPayload(nested);
}

function gateHint(resp) {
  if (!resp) return null;
  const code = resp.code ?? (resp.ok === false ? resp.code : null);
  if (code === "extension_gate_required") {
    return resp.message || "请在 CredPivot App 中完成指纹确认后重试";
  }
  return null;
}

export async function requestPageContext(tabId, targetId) {
  const message = {type:"fill_context", ...(targetId ? {target_id:targetId} : {})};
  try {
    const context = await chrome.tabs.sendMessage(tabId, message, {frameId:0});
    if (context?.content_version === chrome.runtime.getManifest().version) return context;
    // 新版页面入口需要新的目标输入框绑定；旧标签页只升级脚本，不重放秘密投递。
    await chrome.scripting.executeScript({target:{tabId,frameIds:[0]},files:["content.js"],world:"ISOLATED"});
    return await chrome.tabs.sendMessage(tabId,message,{frameId:0});
  } catch (e) {
    // 扩展重载后，已打开的标签页可能没有接收端；只重试不含秘密的上下文请求。
    if (!String(e).includes("Receiving end does not exist")) throw e;
    try {
      await chrome.scripting.executeScript({
        target: { tabId, frameIds: [0] },
        files: ["content.js"],
        world: "ISOLATED",
      });
      return await chrome.tabs.sendMessage(tabId, message, { frameId: 0 });
    } catch (_) {
      throw new Error("无法连接页面，请确认已允许扩展访问此网站；浏览器限制页面不支持填充。若页面正在跳转，请加载完成后重试。");
    }
  }
}

async function loadPageContext(tabId, origin, binding) {
  let ctx;
  try {
    if (binding?.validate) await binding.validate();
    ctx = await requestPageContext(tabId,binding?.targetId);
  } catch (e) {
    return {
      error: {
        ok: false,
        error: "无法与页面通信",
        detail: String(e),
        ...(binding ? {diagnostic_code:e?.nativeConnection ? "native_connection" : e?.code} : {}),
      },
    };
  }
  if (!ctx?.documentId || !ctx?.origin) {
    return { error: { ok: false, error: "无法读取目标页面上下文" } };
  }
  if (ctx.origin !== origin) {
    return { error: { ok: false, error: "页面 origin 不一致" } };
  }
  if (binding) {
    const documentChanged = ctx.documentId !== binding.documentId || ctx.url !== binding.url;
    if (documentChanged || ctx.targetId !== binding.targetId || ctx.targetValid !== true) {
      return {error:{ok:false,error:"页面或目标输入框已改变，请重新填充",
        diagnostic_code:documentChanged ? "document_mismatch" : "target_changed"}};
    }
  }
  return { ctx };
}

async function suggestFirstCredential(origin, sendNative, selectedId) {
  const suggest = await sendNative({
    action: "credential.suggest_for_origin",
    origin,
  });
  const gate = gateHint(suggest);
  if (gate) {
    return { error: { ok: false, error: gate, raw: suggest, needs_gate: true } };
  }
  if (!suggest?.ok) {
    return {
      error: {
        ok: false,
        error: suggest?.message || suggest?.code || "suggest 失败",
        raw: suggest,
      },
    };
  }
  const candidates = suggest?.payload?.candidates ?? [];
  const selected = candidates.find((c) => c.id === selectedId);
  const credentialId = selected?.id;
  if (!credentialId) {
    return {
      error: {
        ok: false,
        error: "请先选择当前站点的登录账户",
        origin,
      },
    };
  }
  return { credentialId: selected.id, candidate: selected, candidates };
}

async function consumeLoginSecrets(tabId, ctx, credentialId, sendNative, binding) {
  if (binding?.validate) await binding.validate();
  const prep = await sendNative({
    action: "credential.fill_prepare",
    credential_id: credentialId,
    origin: ctx.origin,
    tab_id: tabId,
    frame_id: ctx.frameId ?? 0,
    document_id: ctx.documentId,
  });
  const gate = gateHint(prep);
  if (gate) {
    return { error: { ok: false, error: gate, raw: prep, needs_gate: true } };
  }
  if (!prep?.ok || !prep?.payload?.prepared) {
    return {
      error: { ok: false, error: prep?.message || prep?.code || "prepare 失败", raw: prep },
    };
  }
  const requestId = prep.payload?.request_id || prep.request_id;
  if (binding) {
    const current = await loadPageContext(tabId,ctx.origin,binding);
    if (current.error) return current;
  }
  const consume = await sendNative({
    action: "credential.fill_consume",
    request_id: requestId,
    origin: ctx.origin,
    frame_id: ctx.frameId ?? 0,
    document_id: ctx.documentId,
  });
  const gate2 = gateHint(consume);
  if (gate2) {
    return { error: { ok: false, error: gate2, raw: consume, needs_gate: true } };
  }
  if (!consume?.ok) {
    return {
      error: { ok: false, error: consume?.message || consume?.code || "consume 失败", raw: consume },
    };
  }
  const payload = consume.payload ?? consume;
  const secrets = { username: payload.username, password: payload.password };
  scrubSecretPayload(consume);
  return { secrets };
}

export async function runFillLoginOnTab(tabId, sendNative, selectedId, binding, reportStage) {
  const tab = await chrome.tabs.get(tabId);
  if (!tab?.url || !tab.url.startsWith("http")) {
    return { ok: false, error: "请在普通 http(s) 网页标签页中使用填充" };
  }
  const origin = new URL(tab.url).origin;
  const { ctx, error } = await loadPageContext(tabId, origin,binding);
  if (error) return error;

  reportStage?.("match", ctx.documentId);
  const suggested = await suggestFirstCredential(ctx.origin, sendNative, selectedId);
  if (suggested.error) return suggested.error;

  reportStage?.("authorize");
  const consumed = await consumeLoginSecrets(tabId, ctx, suggested.credentialId, sendNative,binding);
  if (consumed.error) return consumed.error;
  let username = consumed.secrets?.username;
  let password = consumed.secrets?.password;
  if (!username && !password) {
    scrubSecretPayload(consumed.secrets);
    return { ok: false, error: "未拿到用户名或密码" };
  }

  let deliver;
  try {
    reportStage?.("write");
    if (binding) {
      const current = await loadPageContext(tabId,origin,binding);
      if (current.error) return current.error;
    }
    deliver = await chrome.tabs.sendMessage(
      tabId,
      {
        type: "deliver_secret",
        mode: "login",
        document_id: ctx.documentId,
        origin: ctx.origin,
        url: ctx.url,
        target_id: ["username","password"].includes(ctx.targetKind) ? ctx.targetId : undefined,
        username,
        password,
      },
      { frameId: ctx.frameId ?? 0 }
    );
    if (!deliver?.login_filled && !deliver?.filled) {
      return {
        ok: false,
        error: deliver?.reason || "页面上未找到账号或密码输入框",
        deliver,
      };
    }
    return { ok: true, filled: true, origin: ctx.origin, login_filled: true, credential_id: suggested.credentialId,
      partial: deliver.partial === true, username_filled: deliver.username_filled, password_filled: deliver.password_filled };
  } catch (e) {
    return { ok: false, error: "投递到页面失败", detail: String(e) };
  } finally {
    username = "";
    password = "";
    scrubSecretPayload(consumed.secrets);
  }
}

export async function runFillOtpFromVaultOnTab(tabId, sendNative, selectedId, totpId, {binding, rememberSelection, trackFill, reportStage} = {}) {
  const tab = await chrome.tabs.get(tabId);
  if (!tab?.url || !tab.url.startsWith("http")) {
    return { ok: false, error: "请在普通 http(s) 网页标签页中使用填充" };
  }
  const origin = new URL(tab.url).origin;
  const { ctx, error } = await loadPageContext(tabId, origin,binding);
  if (error) return error;

  const pageChanged = {ok:false, error:"页面已改变，请重新填充", diagnostic_code:"document_mismatch"};
  if (reportStage?.("code", ctx.documentId) === false) return pageChanged;
  if (!totpId) return {ok:false,error:"请先选择当前网站的 MFA"};
  const request = {action:"credential.totp_code", credential_id:selectedId || "", totp_id:totpId, origin:ctx.origin};
  let codeResp = await sendNative({...request});
  if (codeResp?.ok && codeResp.payload?.wait_seconds != null) {
    if (reportStage?.("wait", ctx.documentId) === false) return pageChanged;
    await new Promise((resolve) => setTimeout(resolve, (codeResp.payload.wait_seconds + 1) * 1000));
    // 等待新一组验证码后再次获取页面上下文，防止跳转后向旧页面投递。
    const current = await loadPageContext(tabId, origin,binding);
    if (current.error || current.ctx.documentId !== ctx.documentId ||
        reportStage?.("code", current.ctx.documentId) === false) return pageChanged;
    codeResp = await sendNative({...request});
  }
  const gate = gateHint(codeResp);
  if (gate) {
    return { ok: false, error: gate, raw: codeResp, needs_gate: true };
  }
  if (!codeResp?.ok) {
    return {
      ok: false,
      error: codeResp?.message || codeResp?.code || "读取 MFA 失败",
      raw: codeResp,
    };
  }
  let code = codeResp?.payload?.code;
  if (typeof code !== "string" || !code) {
    scrubSecretPayload(codeResp);
    return {ok:false, error:"MFA 验证码为空", diagnostic_code:"no_otp_code"};
  }
  scrubSecretPayload(codeResp);

  let finishFill;
  try {
    if (reportStage?.("write", ctx.documentId) === false) return pageChanged;
    const current = await loadPageContext(tabId, origin, binding);
    if (current.error) return current.error;
    if (current.ctx.documentId !== ctx.documentId || current.ctx.url !== ctx.url ||
        reportStage?.("write", current.ctx.documentId) === false) return pageChanged;
    finishFill = trackFill?.(tabId, ctx.origin);
    const deliver = await chrome.tabs.sendMessage(
      tabId,
      {
        type: "deliver_secret",
        mode: "otp",
        document_id: ctx.documentId,
        origin: ctx.origin,
        url: ctx.url,
        target_id: ctx.targetKind === "otp" ? ctx.targetId : undefined,
        totp_code: code,
      },
      { frameId: ctx.frameId ?? 0 }
    );
    if (deliver?.otp_filled !== true) {
      return {
        ok: false,
        error: deliver?.reason || "无法确认验证码已写入页面",
        diagnostic_code: deliver?.reason || "write_unconfirmed",
        deliver,
      };
    }
    let selectionRemembered = true;
    try {
      await rememberSelection?.(tabId, ctx.origin, request.credential_id, totpId);
    } catch (_) {
      selectionRemembered = false;
    }
    return { ok: true, filled: true, origin: ctx.origin, otp_filled: true, credential_id: request.credential_id,
      totp_id: totpId, selection_remembered: selectionRemembered };
  } catch (e) {
    return { ok: false, error: "投递到页面失败", detail: String(e) };
  } finally {
    finishFill?.();
    code = "";
  }
}

/** @deprecated 使用 runFillLoginOnTab + runFillOtpFromVaultOnTab */
export async function runFillOnTab(tabId, sendNative, selectedId) {
  return runFillLoginOnTab(tabId, sendNative, selectedId);
}

export async function runOtpFillOnTab(tabId, totpCode, sendNative) {
  const tab = await chrome.tabs.get(tabId);
  if (!tab?.url || !tab.url.startsWith("http")) {
    return { ok: false, error: "请在普通 http(s) 网页标签页中使用填充" };
  }
  const origin = new URL(tab.url).origin;
  const { ctx, error } = await loadPageContext(tabId, origin);
  if (error) return error;
  let code = totpCode;
  try {
    const deliver = await chrome.tabs.sendMessage(
      tabId,
      {
        type: "deliver_secret",
        mode: "otp",
        document_id: ctx.documentId,
        origin: ctx.origin,
        url: ctx.url,
        target_id: ctx.targetKind === "otp" ? ctx.targetId : undefined,
        totp_code: code,
      },
      { frameId: ctx.frameId ?? 0 }
    );
    if (!deliver?.otp_filled && !deliver?.filled) {
      return { ok: false, error: deliver?.reason || "未找到 MFA 输入框" };
    }
    return { ok: true };
  } finally {
    code = "";
  }
}
