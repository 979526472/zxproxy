function toggleForgotHint() {
  const box = document.getElementById('forgot-box');
  if (box) box.style.display = box.style.display === 'none' ? 'block' : 'none';
}

function resolveNextPath() {
  try {
    const params = new URLSearchParams(window.location.search);
    const next = params.get('next') || '/';
    if (next.startsWith('/') && !next.startsWith('//')) return next;
  } catch {}
  return '/';
}

async function doLogin() {
  const pw = document.getElementById('login-pw').value;
  document.getElementById('login-err').textContent = '';
  try {
    await api('/api/auth/login', {method:'POST', body: JSON.stringify({password: pw})});
    window.location.replace(resolveNextPath());
  } catch (e) {
    document.getElementById('login-err').textContent = e.message;
  }
}

document.addEventListener('DOMContentLoaded', () => {
  const pwInput = document.getElementById('login-pw');
  if (pwInput) pwInput.focus();
});
