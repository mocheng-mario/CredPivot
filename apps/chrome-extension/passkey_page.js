// 签名私钥和 PRF 密钥留在 App，网页只收到 WebAuthn 规范定义的结果。
(() => {
  if (globalThis.__credpivotPasskeyPageReady) return;
  if (!window.isSecureContext || window !== window.top || !navigator.credentials || !window.PublicKeyCredential) return;
  globalThis.__credpivotPasskeyPageReady = true;
  const container = navigator.credentials;
  const originalCreate = container.create.bind(container);
  const originalGet = container.get.bind(container);
  const channel = "credpivot.passkey.v1";
  const DELIVERY_GRACE_MS = 2000;

  function encode(value, maxLength = 4096, allowEmpty = false) {
    const bytes = value instanceof ArrayBuffer ? new Uint8Array(value) :
      ArrayBuffer.isView(value) ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength) : null;
    if (!bytes || (!allowEmpty && !bytes.length) || bytes.length > maxLength) throw new TypeError("Invalid WebAuthn BufferSource");
    let text = "";
    for (const byte of bytes) text += String.fromCharCode(byte);
    return btoa(text).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
  }

  function decode(value) {
    const normalized = value.replaceAll("-", "+").replaceAll("_", "/");
    const text = atob(normalized);
    return Uint8Array.from(text, (c) => c.charCodeAt(0)).buffer;
  }

  function serializePrf(prf) {
    if (prf == null) return {};
    if (typeof prf !== "object") throw new TypeError("Invalid WebAuthn PRF input");
    let remaining = 48 * 1024; // Base64url 编码后仍受整份请求的 64 KiB 上限约束。
    const salt = (value) => {
      const encoded = encode(value, remaining, true);
      remaining -= Math.floor(encoded.length * 3 / 4);
      return encoded;
    };
    const values = ({first, second}) => ({first:salt(first),
      ...(second !== undefined ? {second:salt(second)} : {})});
    const result = {};
    if (prf.eval !== undefined) result.eval = values(prf.eval);
    if (prf.evalByCredential !== undefined) {
      if (prf.evalByCredential === null || typeof prf.evalByCredential !== "object") throw new TypeError("Invalid PRF credential map");
      const entries = Object.entries(prf.evalByCredential);
      if (entries.length > 128) throw new TypeError("Too many PRF credential inputs");
      result.evalByCredential = Object.fromEntries(entries.map(([id,input]) => [id,values(input)]));
    }
    return result;
  }

  function serialize(pk, create) {
    const result = { challenge: encode(pk.challenge) };
    for (const field of ["rpId", "rp", "timeout", "pubKeyCredParams", "authenticatorSelection", "userVerification", "attestation", "extensions", "hints"]) {
      if (pk[field] !== undefined) result[field] = pk[field];
    }
    if (result.extensions?.prf !== undefined) {
      result.extensions = {...result.extensions, prf:serializePrf(result.extensions.prf)};
    }
    if (create) result.user = { id: encode(pk.user.id), name: pk.user.name, displayName: pk.user.displayName };
    for (const field of ["excludeCredentials", "allowCredentials"]) {
      if (pk[field] !== undefined) result[field] = Array.from(pk[field], (d) => ({ type: d.type, id: encode(d.id), transports: d.transports }));
    }
    // 不传页面对象/访问器到扩展，也不传 AbortSignal 等无法序列化的字段。
    const serialized = JSON.stringify(result);
    if (serialized.length > 64 * 1024) throw new TypeError("WebAuthn options too large");
    return JSON.parse(serialized);
  }

  function credential(data, create) {
    const fields = data.response;
    const response = Object.create((create ? AuthenticatorAttestationResponse : AuthenticatorAssertionResponse).prototype);
    for (const field of ["clientDataJSON", "attestationObject", "authenticatorData", "signature", "userHandle"]) {
      if (fields[field] !== undefined) Object.defineProperty(response, field, {value: fields[field] === null ? null : decode(fields[field]), enumerable: true});
    }
    if (create) {
      Object.defineProperties(response, {
        getTransports: {value: () => [...fields.transports]},
        getAuthenticatorData: {value: () => decode(fields.authenticatorData)},
        getPublicKey: {value: () => decode(fields.publicKey)},
        getPublicKeyAlgorithm: {value: () => fields.publicKeyAlgorithm},
      });
    }
    const value = Object.create(PublicKeyCredential.prototype);
    Object.defineProperties(value, {
      id: {value: data.id, enumerable: true}, rawId: {value: decode(data.rawId), enumerable: true},
      type: {value: "public-key", enumerable: true}, response: {value: response, enumerable: true},
      authenticatorAttachment: {value: data.authenticatorAttachment, enumerable: true},
      getClientExtensionResults: {value: () => {
        const extensions = structuredClone(data.clientExtensionResults);
        const results = extensions?.prf?.results;
        if (results) {
          results.first = decode(results.first);
          if (results.second !== undefined) results.second = decode(results.second);
        }
        return extensions;
      }},
      // 原生方法需要浏览器内部状态；网站的 WebAuthn 库仍可覆盖此方法。
      toJSON: {configurable: true, writable: true, value: () => {
        const names = create
          ? ["clientDataJSON", "attestationObject", "authenticatorData", "transports", "publicKey", "publicKeyAlgorithm"]
          : ["clientDataJSON", "authenticatorData", "signature", "userHandle"];
        const response = Object.fromEntries(names.filter((name) => fields[name] != null)
          .map((name) => [name, structuredClone(fields[name])]));
        return {id:data.id, rawId:data.rawId, type:"public-key", response,
          authenticatorAttachment:data.authenticatorAttachment, clientExtensionResults:structuredClone(data.clientExtensionResults)};
      }},
    });
    return value;
  }

  async function request(options, create) {
    const original = create ? originalCreate : originalGet;
    if (!options?.publicKey) return original(options);
    const kind = create ? "create" : "get";
    const mediation = options.mediation;
    const diagnosticMediation = mediation === undefined || ["optional", "required", "conditional", "silent"].includes(mediation)
      ? mediation : "unknown";
    function reportFallback(reason) {
      try {
        const rpId = create ? options.publicKey.rp?.id : options.publicKey.rpId;
        window.postMessage({channel, kind, mediation:diagnosticMediation,
          rpId:typeof rpId === "string" && rpId.length <= 253 ? rpId : rpId == null ? undefined : "-",
          fallback_reason:reason}, location.origin);
      } catch (_) { /* 诊断不能影响浏览器原生请求。 */ }
    }
    // 自动填充条件请求暂交浏览器处理，不抢占其已有凭据提供器。
    if (["conditional", "silent"].includes(mediation)) {
      reportFallback("mediation_delegated");
      return original(options);
    }
    if (options.signal?.aborted) throw new DOMException("WebAuthn request aborted", "AbortError");
    let publicKey;
    try { publicKey = serialize(options.publicKey, create); }
    catch (_) {
      reportFallback("serialization_failed");
      return original(options);
    }
    const reply = await new Promise((resolve, reject) => {
      const ports = new MessageChannel();
      let finished = false;
      const requested = Number(options.publicKey.timeout);
      const timeout = Number.isFinite(requested) && requested > 0 ? Math.floor(Math.min(120_000, requested)) : 120_000;
      const deadlineMs = Date.now() + timeout;
      let timer;
      const cleanup = () => {
        clearTimeout(timer);
        options.signal?.removeEventListener("abort", abort);
        ports.port1.close();
      };
      const abort = () => {
        if (finished) return;
        finished = true;
        ports.port1.postMessage({cancel: true});
        cleanup();
        reject(new DOMException("WebAuthn request aborted or timed out", options.signal?.aborted ? "AbortError" : "NotAllowedError"));
      };
      // 原始期限仍发给 Agent。这里的余量只用来接收期限内已完成的凭据。
      timer = setTimeout(abort, timeout + DELIVERY_GRACE_MS);
      options.signal?.addEventListener("abort", abort, {once: true});
      ports.port1.onmessage = (event) => {
        if (finished) return;
        const now = Date.now();
        if (now >= deadlineMs + DELIVERY_GRACE_MS || (now >= deadlineMs && !event.data?.credential)) {
          abort();
          return;
        }
        finished = true;
        cleanup();
        resolve(event.data);
      };
      window.postMessage({channel, kind, mediation:diagnosticMediation,
        options:publicKey, deadline_ms:deadlineMs}, location.origin, [ports.port2]);
    });
    if (options.signal?.aborted) throw new DOMException("WebAuthn request aborted", "AbortError");
    if (reply?.fallback) return original(options);
    if (reply?.error) throw new DOMException(reply.error.message || "Passkey request failed", reply.error.name || "NotAllowedError");
    if (!reply?.credential) throw new DOMException("Invalid passkey response", "UnknownError");
    return credential(reply.credential, create);
  }

  Object.defineProperties(container, {
    create: {configurable: true, writable: true, value: (options) => request(options, true)},
    get: {configurable: true, writable: true, value: (options) => request(options, false)},
  });
})();
