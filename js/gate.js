(() => {
  'use strict';

  const KEY_STORAGE = 'studio_vault_dk_v1';
  let cachedPayload = null;

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
  }

  function bytesToB64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i += 1) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin);
  }

  async function deriveRawKey(passcode, saltB64, iterations) {
    const enc = new TextEncoder().encode(passcode);
    const baseKey = await crypto.subtle.importKey('raw', enc, 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: b64ToBytes(saltB64),
        iterations,
        hash: 'SHA-256',
      },
      baseKey,
      256
    );
    return new Uint8Array(bits);
  }

  async function decryptPayload(payload, rawKeyBytes) {
    const cryptoKey = await crypto.subtle.importKey('raw', rawKeyBytes, 'AES-GCM', false, ['decrypt']);
    const plainBuf = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: b64ToBytes(payload.iv),
      },
      cryptoKey,
      b64ToBytes(payload.ct)
    );
    return JSON.parse(new TextDecoder().decode(plainBuf));
  }

  function mountBundle(bundle) {
    const gate = document.getElementById('vault-gate');
    const mount = document.getElementById('app-mount');
    if (!mount) throw new Error('Mount target missing');

    if (bundle.title) document.title = bundle.title;

    let styleEl = document.getElementById('studio-app-styles');
    if (!styleEl) {
      styleEl = document.createElement('style');
      styleEl.id = 'studio-app-styles';
      document.head.appendChild(styleEl);
    }
    styleEl.textContent = bundle.css || '';

    mount.innerHTML = bundle.html || '';
    mount.hidden = false;
    if (gate) gate.hidden = true;
    document.body.classList.remove('vault-booting');

    const scripts = Array.isArray(bundle.js) ? bundle.js : [];
    for (const code of scripts) {
      const s = document.createElement('script');
      s.textContent = code;
      document.body.appendChild(s);
    }
  }

  function showGate() {
    document.body.classList.remove('vault-booting');
    const gate = document.getElementById('vault-gate');
    const mount = document.getElementById('app-mount');
    if (mount) mount.hidden = true;
    if (gate) gate.hidden = false;
    const input = document.getElementById('vault-passcode');
    if (input) setTimeout(() => input.focus(), 40);
  }

  function registerServiceWorker() {
    if (!('serviceWorker' in navigator) || !location.protocol.startsWith('http')) return;
    navigator.serviceWorker
      .register('./sw.js')
      .then((reg) => {
        reg.addEventListener('updatefound', () => {
          const worker = reg.installing;
          if (!worker) return;
          worker.addEventListener('statechange', () => {
            if (worker.state === 'installed' && navigator.serviceWorker.controller) {
              // Next reload activates updated precache automatically
            }
          });
        });
      })
      .catch(() => {});
  }

  function wireGateEvents() {
    const form = document.getElementById('vault-unlock-form');
    const card = document.getElementById('vault-card');
    const input = document.getElementById('vault-passcode');
    const toggleBtn = document.getElementById('vault-toggle-vis');
    const rememberBox = document.getElementById('vault-remember');
    const errorEl = document.getElementById('vault-error');
    const submitBtn = document.getElementById('vault-submit');

    if (toggleBtn && input) {
      toggleBtn.onclick = () => {
        input.type = input.type === 'password' ? 'text' : 'password';
        input.focus();
      };
    }

    if (form) {
      form.onsubmit = async (ev) => {
        ev.preventDefault();
        if (!cachedPayload) {
          if (errorEl) errorEl.textContent = 'Не удалось загрузить данные';
          return;
        }
        const passcode = input ? input.value : '';
        if (!passcode) return;

        if (errorEl) errorEl.textContent = '';
        if (submitBtn) {
          submitBtn.disabled = true;
          submitBtn.textContent = 'Проверка...';
        }

        try {
          const rawKey = await deriveRawKey(passcode, cachedPayload.salt, cachedPayload.iter);
          const bundle = await decryptPayload(cachedPayload, rawKey);

          if (rememberBox?.checked) {
            try {
              localStorage.setItem(KEY_STORAGE, JSON.stringify({
                salt: cachedPayload.salt,
                keyB64: bytesToB64(rawKey),
              }));
            } catch {
              // ignore quota error
            }
          } else {
            try { localStorage.removeItem(KEY_STORAGE); } catch {}
          }

          if (input) input.value = '';
          mountBundle(bundle);
        } catch {
          if (errorEl) errorEl.textContent = 'Неверный код доступа';
          if (card) {
            card.classList.remove('shake');
            void card.offsetWidth;
            card.classList.add('shake');
          }
          if (input) {
            input.focus();
            input.select();
          }
        } finally {
          if (submitBtn) {
            submitBtn.disabled = false;
            submitBtn.textContent = 'Войти';
          }
        }
      };
    }
  }

  window.StudioVault = {
    lock() {
      try { localStorage.removeItem(KEY_STORAGE); } catch {}
      location.reload();
    },
  };

  async function boot() {
    registerServiceWorker();
    wireGateEvents();

    try {
      const res = await fetch('./payload.enc.json', { cache: 'no-store' });
      if (!res.ok) throw new Error('Payload fetch failed');
      cachedPayload = await res.json();

      let saved = null;
      try {
        const raw = localStorage.getItem(KEY_STORAGE);
        if (raw) saved = JSON.parse(raw);
      } catch {
        saved = null;
      }

      if (saved && saved.salt === cachedPayload.salt && typeof saved.keyB64 === 'string') {
        try {
          const bundle = await decryptPayload(cachedPayload, b64ToBytes(saved.keyB64));
          mountBundle(bundle);
          return;
        } catch {
          try { localStorage.removeItem(KEY_STORAGE); } catch {}
        }
      }
    } catch {
      const errorEl = document.getElementById('vault-error');
      if (errorEl) errorEl.textContent = 'Ошибка загрузки зашифрованного модуля';
    }

    showGate();
  }

  boot();
})();
