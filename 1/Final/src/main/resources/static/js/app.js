const notice = document.querySelector('#notice');
let csrfToken = '';
let setupUsername = '';
let pendingLogin = false;

function show(message, type = 'success') {
  notice.textContent = message;
  notice.className = `notice show ${type}`;
}
function clearNotice() { notice.className = 'notice'; notice.textContent = ''; }
async function refreshCsrf() {
  const response = await fetch('/api/csrf', { credentials: 'same-origin' });
  const data = await response.json(); csrfToken = data.token;
}
async function api(path, body) {
  if (!csrfToken) await refreshCsrf();
  const response = await fetch(path, {
    method: 'POST', credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-XSRF-TOKEN': csrfToken },
    body: JSON.stringify(body)
  });
  let data = {}; try { data = await response.json(); } catch (_) {}
  if (!response.ok) {
    const wait = data.retryAfterSeconds ? ` Try again in about ${data.retryAfterSeconds} seconds.` : '';
    throw new Error((data.error || 'Request failed.') + wait);
  }
  await refreshCsrf();
  return data;
}
function switchTab(name) {
  document.querySelectorAll('.tab').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
  document.querySelector('#login-form').classList.toggle('hidden', name !== 'login');
  document.querySelector('#register-form').classList.toggle('hidden', name !== 'register');
  document.querySelector('#totp-form').classList.add('hidden');
  document.querySelector('#setup').classList.add('hidden'); clearNotice();
}
document.querySelectorAll('.tab').forEach(button => button.addEventListener('click', () => switchTab(button.dataset.tab)));

document.querySelector('#register-form').addEventListener('submit', async event => {
  event.preventDefault(); clearNotice();
  const form = new FormData(event.currentTarget); setupUsername = form.get('username');
  try {
    const data = await api('/api/auth/register', { username: setupUsername, password: form.get('password') });
    if (data.totpEnabled === false) {
      switchTab('login');
      document.querySelector('#login-form [name=username]').value = setupUsername;
      show(data.message);
    } else {
      document.querySelector('#secret').textContent = data.secret;
      document.querySelector('#setup').classList.remove('hidden');
      document.querySelector('#register-form').classList.add('hidden');
      show('Account created. Add the secret to your authenticator app, then verify a code to activate it.');
    }
  } catch (error) { show(error.message, 'error'); }
});

document.querySelector('#copy-secret').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText(document.querySelector('#secret').textContent); show('Secret copied. Store it privately.'); }
  catch (_) { show('Clipboard access unavailable. Select and copy the secret manually.', 'error'); }
});

document.querySelector('#activate-form').addEventListener('submit', async event => {
  event.preventDefault(); clearNotice(); const code = new FormData(event.currentTarget).get('code');
  try {
    const data = await api('/api/auth/activate', { username: setupUsername, code });
    document.querySelector('#setup').classList.add('hidden'); switchTab('login');
    document.querySelector('#login-form [name=username]').value = setupUsername;
    show(data.message);
  } catch (error) { show(error.message, 'error'); }
});

document.querySelector('#login-form').addEventListener('submit', async event => {
  event.preventDefault(); clearNotice(); const form = new FormData(event.currentTarget);
  try {
    const data = await api('/api/auth/login', { username: form.get('username'), password: form.get('password') });
    if (data.requiresTotp === false) {
      show(`Signed in as ${data.username}.`);
      await showAccount();
    } else {
      pendingLogin = true; document.querySelector('#login-form').classList.add('hidden');
      document.querySelector('#totp-form').classList.remove('hidden'); show('Password accepted. Complete the authenticator check.');
    }
  } catch (error) { show(error.message, 'error'); }
});

document.querySelector('#totp-form').addEventListener('submit', async event => {
  event.preventDefault(); clearNotice(); const code = new FormData(event.currentTarget).get('code');
  try { const data = await api('/api/auth/totp', { code }); pendingLogin = false; show(`Signed in as ${data.username}.`); await showAccount(); }
  catch (error) { show(error.message, 'error'); }
});

async function showAccount() {
  const response = await fetch('/api/me', { credentials: 'same-origin' });
  if (!response.ok) return;
  const data = await response.json(); document.querySelector('#auth-panel').classList.add('hidden');
  document.querySelector('#account-panel').classList.remove('hidden'); document.querySelector('#welcome').textContent = `Welcome, ${data.username}.`;
}
document.querySelector('#logout').addEventListener('click', async () => {
  try { await api('/api/auth/logout', {}); document.querySelector('#account-panel').classList.add('hidden'); document.querySelector('#auth-panel').classList.remove('hidden'); switchTab('login'); show('You have signed out.'); }
  catch (error) { show(error.message, 'error'); }
});

(async () => {
  try { await refreshCsrf(); await showAccount(); } catch (_) { show('Could not connect to the application. Check that Spring Boot is running.', 'error'); }
})();
