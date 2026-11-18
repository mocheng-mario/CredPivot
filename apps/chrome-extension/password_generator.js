// 拒绝采样避免取模偏差；生成值只留在当前扩展面板，不写入存储。
function randomIndex(size) {
  const sample = new Uint32Array(1);
  const limit = Math.floor(0x100000000 / size) * size;
  do { crypto.getRandomValues(sample); } while (sample[0] >= limit);
  return sample[0] % size;
}

export function generatePassword(options) {
  const {length, uppercase, lowercase, numbers, symbols, excludeAmbiguous, minNumbers, minSymbols} = options;
  if (!Number.isInteger(length) || length < 5 || length > 128 ||
      ![minNumbers,minSymbols].every((v) => Number.isInteger(v) && v >= 0 && v <= 9)) throw new Error('密码参数无效');
  const groups = [
    [uppercase, excludeAmbiguous ? 'ABCDEFGHJKLMNPQRSTUVWXYZ' : 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 1],
    [lowercase, excludeAmbiguous ? 'abcdefghijkmnpqrstuvwxyz' : 'abcdefghijklmnopqrstuvwxyz', 1],
    [numbers, excludeAmbiguous ? '23456789' : '0123456789', minNumbers],
    [symbols, '!@#$%^&*_-+=?', minSymbols],
  ].filter(([enabled]) => enabled);
  if (!groups.length) throw new Error('请至少选择一种字符类型');
  if (groups.reduce((count, group) => count + group[2], 0) > length) throw new Error('最少字符总数超过密码长度');
  const result = [];
  for (const [, pool, minimum] of groups) {
    for (let i = 0; i < minimum; i++) result.push(pool[randomIndex(pool.length)]);
  }
  const pool = groups.map((group) => group[1]).join('');
  while (result.length < length) result.push(pool[randomIndex(pool.length)]);
  for (let i = result.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    [result[i], result[j]] = [result[j], result[i]];
  }
  return result.join('');
}

export function mountPasswordGenerator(container, onFill) {
  const panel = document.createElement('details'); panel.className = 'password-generator';
  const title = document.createElement('summary'); title.textContent = '密码生成器'; panel.append(title);
  const output = document.createElement('input'); output.readOnly = true; output.autocomplete = 'off';
  output.spellcheck = false; output.className = 'generated-password'; output.setAttribute('aria-label', '生成的密码'); panel.append(output);
  const message = document.createElement('p'); message.setAttribute('role', 'status');
  let working = false;
  const options = {length:24,uppercase:true,lowercase:true,numbers:true,symbols:true,excludeAmbiguous:true,minNumbers:1,minSymbols:1};
  const controls = document.createElement('div'); controls.className = 'generator-options';
  const update = () => {
    try { output.value = generatePassword(options); message.textContent = ''; }
    catch (error) { output.value = ''; message.textContent = error.message; }
    copy.disabled = fill.disabled = working || !output.value;
  };
  for (const [key, label, type] of [
    ['length','密码长度','number'], ['uppercase','大写字母 A–Z','checkbox'], ['lowercase','小写字母 a–z','checkbox'],
    ['numbers','数字 0–9','checkbox'], ['symbols','符号 !@#$%…','checkbox'], ['excludeAmbiguous','排除易混淆字符','checkbox'],
    ['minNumbers','最少数字个数','number'], ['minSymbols','最少符号个数','number'],
  ]) {
    const row = document.createElement('label'); row.textContent = label;
    const input = document.createElement('input'); input.type = type;
    if (type === 'checkbox') input.checked = options[key];
    else { input.min = key === 'length' ? '5' : '0'; input.max = key === 'length' ? '128' : '9'; input.value = options[key]; }
    input.addEventListener('input', () => { options[key] = type === 'checkbox' ? input.checked : Number(input.value); update(); });
    row.append(input); controls.append(row);
  }
  const actions = document.createElement('div'); actions.className = 'generator-actions';
  const button = (label, action) => {
    const el = document.createElement('button'); el.type = 'button'; el.textContent = label;
    el.addEventListener('click', async (event) => {
      if (!event.isTrusted || working) return;
      working = true;
      for (const control of panel.querySelectorAll('input:not(.generated-password),button')) control.disabled = true;
      try { await action(); }
      catch (error) { message.textContent = error.message || '操作未完成，请重试'; }
      finally {
        working = false;
        for (const control of panel.querySelectorAll('input,button')) control.disabled = false;
        copy.disabled = fill.disabled = !output.value;
      }
    });
    actions.append(el); return el;
  };
  button('重新生成', update);
  const copy = button('复制', async () => {
    let copied = false;
    try { await navigator.clipboard.writeText(output.value); copied = true; } catch (_) { /* HTTP 页面内的扩展面板可能没有 Clipboard API。 */ }
    if (!copied) { output.focus(); output.select(); copied = document.execCommand('copy'); }
    if (!copied) throw new Error('无法自动复制，请选中密码后手动复制');
    message.textContent = '已复制密码';
  });
  const fill = button('填入密码', async () => { await onFill(output.value); message.textContent = '已填入密码，请在网页确认并保存账号'; });
  copy.dataset.requiresPassword = fill.dataset.requiresPassword = 'true';
  panel.append(actions, controls, message); container.append(panel); update();
  window.addEventListener('pagehide', () => { output.value = ''; });
  return panel;
}
