(async () => {
  'use strict';
  try {
    const r = await fetch('/api/admin/me', { credentials: 'same-origin' });
    if (r.ok) { location.replace('/dashboard'); return; }
  } catch (e) {}
  const f = document.getElementById('f');
  const a = document.getElementById('alert');
  f.addEventListener('submit', async (e) => {
    e.preventDefault();
    a.classList.add('hidden');
    const b = f.querySelector('button');
    b.disabled = true;
    try {
      const r = await fetch('/api/admin/login', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: f.username.value, password: f.password.value }),
      });
      const d = await r.json().catch(() => ({}));
      if (r.ok) { location.replace('/dashboard'); return; }
      a.textContent = d.error || 'Login failed';
    } catch (err) {
      a.textContent = 'Network error. Try again.';
    }
    a.classList.remove('hidden');
    b.disabled = false;
  });
})();
