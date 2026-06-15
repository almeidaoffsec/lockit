'use strict';

const PBKDF2_ITERATIONS = 100_000;
const SALT_BYTES = 16;
const IV_BYTES = 12;

// ── DOM refs ──────────────────────────────────────────────────────────────────

const form          = document.getElementById('main-form');
const actionRadios  = form.querySelectorAll('input[name="action"]');
const datatypeRadios= form.querySelectorAll('input[name="datatype"]');
const algorithmSel  = document.getElementById('algorithm');
const passwordInput = document.getElementById('password');
const togglePwdBtn  = document.getElementById('toggle-password');
const submitBtn     = document.getElementById('submit-btn');
const submitLabel   = document.getElementById('submit-label');
const fileZoneName  = document.getElementById('file-zone-name');
const iconEye       = document.getElementById('icon-eye');
const iconEyeOff    = document.getElementById('icon-eye-off');

const textInputWrap  = document.getElementById('text-input-wrap');
const textInput      = document.getElementById('text-input');
const fileInputWrap  = document.getElementById('file-input-wrap');
const fileInput      = document.getElementById('file-input');

const textOutputWrap = document.getElementById('text-output-wrap');
const textOutput     = document.getElementById('text-output');
const copyBtn        = document.getElementById('copy-btn');
const fileOutputWrap = document.getElementById('file-output-wrap');
const fileOutputMsg  = document.getElementById('file-output-msg');
const downloadLink   = document.getElementById('download-link');

const confirmInput   = document.getElementById('password-confirm');
const confirmWrap    = document.getElementById('password-confirm-wrap');
const strengthWrap   = document.getElementById('strength-wrap');
const strengthFill   = document.getElementById('strength-fill');
const strengthLabel  = document.getElementById('strength-label');
const algoWarning    = document.getElementById('algo-warning');
const algoWarningTxt = document.getElementById('algo-warning-text');

const spinner        = document.getElementById('spinner');
const errorMsg       = document.getElementById('error-msg');
const successMsg     = document.getElementById('success-msg');

// ── UI state helpers ──────────────────────────────────────────────────────────

function getAction()   { return form.querySelector('input[name="action"]:checked').value; }
function getDatatype() { return form.querySelector('input[name="datatype"]:checked').value; }

function updateUI() {
  const isText    = getDatatype() === 'text';
  const isEncrypt = getAction() === 'encrypt';

  textInputWrap.classList.toggle('hidden', !isText);
  fileInputWrap.classList.toggle('hidden', isText);

  submitLabel.textContent = isEncrypt ? 'Criptografar' : 'Descriptografar';

  confirmWrap.classList.toggle('hidden', !isEncrypt);
  if (!isEncrypt) confirmInput.value = '';

  const hasPwd = passwordInput.value.length > 0;
  strengthWrap.classList.toggle('hidden', !isEncrypt || !hasPwd);

  clearOutput();
}

function clearOutput() {
  textOutputWrap.classList.add('hidden');
  fileOutputWrap.classList.add('hidden');
  textOutput.value = '';
  fileOutputMsg.textContent = '';
  if (downloadLink.href.startsWith('blob:')) URL.revokeObjectURL(downloadLink.href);
  downloadLink.href = '#';
  setError('');
  setSuccess('');
}

function setError(msg) {
  errorMsg.textContent = msg;
  errorMsg.classList.toggle('hidden', !msg);
}

function setSuccess(msg) {
  successMsg.textContent = msg;
  successMsg.classList.toggle('hidden', !msg);
}

function setLoading(on) {
  spinner.classList.toggle('hidden', !on);
  submitBtn.disabled = on;
}

// ── Crypto: Web Crypto API (AES-GCM) ─────────────────────────────────────────

async function deriveKey(password, salt, algo) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    'raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    keyMaterial,
    { name: algo, length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function encryptAesGcm(plainBuffer, password) {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const iv   = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const key  = await deriveKey(password, salt, 'AES-GCM');
  const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plainBuffer);

  const result = new Uint8Array(SALT_BYTES + IV_BYTES + cipher.byteLength);
  result.set(salt, 0);
  result.set(iv, SALT_BYTES);
  result.set(new Uint8Array(cipher), SALT_BYTES + IV_BYTES);
  return result.buffer;
}

async function decryptAesGcm(cipherBuffer, password) {
  const data = new Uint8Array(cipherBuffer);
  if (data.length < SALT_BYTES + IV_BYTES + 1) throw new Error('Dados inválidos ou corrompidos.');

  const salt    = data.slice(0, SALT_BYTES);
  const iv      = data.slice(SALT_BYTES, SALT_BYTES + IV_BYTES);
  const payload = data.slice(SALT_BYTES + IV_BYTES);
  const key     = await deriveKey(password, salt, 'AES-GCM');

  try {
    return await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, payload);
  } catch {
    throw new Error('Descriptografia falhou. Verifique a senha e tente novamente.');
  }
}

// ── Crypto: CryptoJS (legacy algorithms) ─────────────────────────────────────

function legacyEncrypt(plainText, password, algorithm) {
  const handlers = {
    'aes-cbc':   (t, p) => CryptoJS.AES.encrypt(t, p).toString(),
    'tripledes': (t, p) => CryptoJS.TripleDES.encrypt(t, p).toString(),
    'rabbit':    (t, p) => CryptoJS.Rabbit.encrypt(t, p).toString(),
  };
  return handlers[algorithm](plainText, password);
}

function legacyDecrypt(cipherText, password, algorithm) {
  const handlers = {
    'aes-cbc':   (c, p) => CryptoJS.AES.decrypt(c, p),
    'tripledes': (c, p) => CryptoJS.TripleDES.decrypt(c, p),
    'rabbit':    (c, p) => CryptoJS.Rabbit.decrypt(c, p),
  };
  const bytes = handlers[algorithm](cipherText, password);
  const result = bytes.toString(CryptoJS.enc.Utf8);
  if (!result) throw new Error('Descriptografia falhou. Verifique a senha e tente novamente.');
  return result;
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function bufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

function base64ToBuffer(b64) {
  const binary = atob(b64.trim());
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

function readFileAsArrayBuffer(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(new Error('Erro ao ler o arquivo.'));
    reader.readAsArrayBuffer(file);
  });
}

function decryptedFileName(original) {
  return original.endsWith('.enc') ? original.slice(0, -4) : `decrypted_${original}`;
}

// ── Main handler ──────────────────────────────────────────────────────────────

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  clearOutput();

  const action    = getAction();
  const datatype  = getDatatype();
  const algorithm = algorithmSel.value;
  const password  = passwordInput.value;

  if (!password) { setError('A senha é obrigatória.'); return; }
  if (action === 'encrypt' && password !== confirmInput.value) {
    setError('As senhas não coincidem.'); return;
  }
  if (datatype === 'file' && !fileInput.files[0]) { setError('Selecione um arquivo.'); return; }
  if (datatype === 'text' && !textInput.value.trim()) { setError('Insira o texto.'); return; }

  setLoading(true);

  // Yield to the event loop so the spinner renders before a sync-heavy operation
  await new Promise(r => setTimeout(r, 20));

  try {
    if (datatype === 'text') {
      await handleText(action, algorithm, password);
    } else {
      await handleFile(action, algorithm, password, fileInput.files[0]);
    }
  } catch (err) {
    setError(err.message || 'Ocorreu um erro inesperado.');
  } finally {
    setLoading(false);
  }
});

async function handleText(action, algorithm, password) {
  if (algorithm === 'aes-gcm') {
    if (action === 'encrypt') {
      const plain = new TextEncoder().encode(textInput.value);
      const cipher = await encryptAesGcm(plain, password);
      textOutput.value = bufferToBase64(cipher);
    } else {
      let b64 = textInput.value.trim();
      const cipher = base64ToBuffer(b64);
      const plain = await decryptAesGcm(cipher, password);
      textOutput.value = new TextDecoder().decode(plain);
    }
  } else {
    if (action === 'encrypt') {
      textOutput.value = legacyEncrypt(textInput.value, password, algorithm);
    } else {
      textOutput.value = legacyDecrypt(textInput.value.trim(), password, algorithm);
    }
  }

  textOutputWrap.classList.remove('hidden');
  setSuccess(action === 'encrypt' ? 'Texto criptografado com sucesso.' : 'Texto descriptografado com sucesso.');
}

async function handleFile(action, algorithm, password, file) {
  if (algorithm !== 'aes-gcm') {
    setError('Criptografia de arquivos só é suportada com AES-GCM. Selecione AES-GCM para arquivos.');
    return;
  }

  const buffer = await readFileAsArrayBuffer(file);
  let resultBuffer, downloadName;

  if (action === 'encrypt') {
    resultBuffer = await encryptAesGcm(buffer, password);
    downloadName = `${file.name}.enc`;
  } else {
    resultBuffer = await decryptAesGcm(buffer, password);
    downloadName = decryptedFileName(file.name);
  }

  const blob = new Blob([resultBuffer]);
  const url  = URL.createObjectURL(blob);
  downloadLink.href = url;
  downloadLink.download = downloadName;
  fileOutputMsg.textContent = `Pronto: ${downloadName}`;
  fileOutputWrap.classList.remove('hidden');
  setSuccess(action === 'encrypt' ? 'Arquivo criptografado com sucesso.' : 'Arquivo descriptografado com sucesso.');
}

// ── Password strength ─────────────────────────────────────────────────────────

const ALGO_WARNINGS = {
  'aes-cbc':   'AES-CBC não autentica os dados — vulnerável a adulteração e padding oracle. Use apenas para compatibilidade com dados já cifrados.',
  'tripledes': 'TripleDES tem chave efetiva de ~112 bits e é considerado legado pelo NIST desde 2017.',
  'rabbit':    'Rabbit não autentica os dados — adulterações passam silenciosamente.',
};

function passwordStrength(pwd) {
  if (!pwd) return null;
  let score = 0;
  if (pwd.length >= 8)  score++;
  if (pwd.length >= 12) score++;
  if (pwd.length >= 16) score++;
  if (/[A-Z]/.test(pwd)) score++;
  if (/[a-z]/.test(pwd)) score++;
  if (/[0-9]/.test(pwd)) score++;
  if (/[^A-Za-z0-9]/.test(pwd)) score++;

  if (score <= 2) return { cls: 'weak',        label: 'Fraca' };
  if (score <= 4) return { cls: 'medium',       label: 'Média' };
  if (score <= 5) return { cls: 'strong',       label: 'Forte' };
  return           { cls: 'very-strong',  label: 'Muito forte' };
}

function updateStrength() {
  const isEncrypt = getAction() === 'encrypt';
  const pwd = passwordInput.value;
  const result = isEncrypt ? passwordStrength(pwd) : null;

  strengthWrap.classList.toggle('hidden', !result);
  if (!result) return;

  strengthFill.className = `strength-fill ${result.cls}`;
  strengthLabel.className = `strength-label ${result.cls}`;
  strengthLabel.textContent = result.label;
}

// ── Minor interactions ────────────────────────────────────────────────────────

togglePwdBtn.addEventListener('click', () => {
  const isPassword = passwordInput.type === 'password';
  passwordInput.type = isPassword ? 'text' : 'password';
  togglePwdBtn.setAttribute('aria-label', isPassword ? 'Ocultar senha' : 'Mostrar senha');
  iconEye.classList.toggle('hidden', isPassword);
  iconEyeOff.classList.toggle('hidden', !isPassword);
});

fileInput.addEventListener('change', () => {
  const file = fileInput.files[0];
  if (file) {
    fileZoneName.textContent = file.name;
    fileZoneName.classList.remove('hidden');
  } else {
    fileZoneName.textContent = '';
    fileZoneName.classList.add('hidden');
  }
});

copyBtn.addEventListener('click', async () => {
  if (!textOutput.value) return;
  await navigator.clipboard.writeText(textOutput.value);
  const original = copyBtn.textContent;
  copyBtn.textContent = 'Copiado!';
  setTimeout(() => { copyBtn.textContent = original; }, 1500);
});

passwordInput.addEventListener('input', updateStrength);

algorithmSel.addEventListener('change', () => {
  const warning = ALGO_WARNINGS[algorithmSel.value];
  algoWarning.classList.toggle('hidden', !warning);
  algoWarningTxt.textContent = warning ?? '';
});

actionRadios.forEach(r  => r.addEventListener('change', updateUI));
datatypeRadios.forEach(r => r.addEventListener('change', updateUI));

updateUI();
