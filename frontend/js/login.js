let lang = 'ar';
const t = {
  ar: { title: 'مرحباً بعودتك', sub: 'سجّل الدخول للمتابعة إلى لوحة التحكم', user: 'اسم المستخدم أو البريد', pass: 'كلمة المرور', btn: 'تسجيل الدخول', forgot: 'نسيت كلمة المرور؟', guest: 'المتابعة كزائر', reg: 'ما عندك حساب؟ ', regA: 'أنشئ حساب', brand: 'مركز التحكم', err: 'بيانات الدخول غير صحيحة', net: 'تعذر الاتصال بالخادم' },
  en: { title: 'Welcome back', sub: 'Sign in to continue to the control center', user: 'Username or email', pass: 'Password', btn: 'Sign in', forgot: 'Forgot password?', guest: 'Continue as guest', reg: "Don't have an account? ", regA: 'Create one', brand: 'Control Center', err: 'Invalid credentials', net: 'Could not reach server' }
};

function toggleLang() {
  lang = lang === 'ar' ? 'en' : 'ar';
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';
  document.getElementById('langBtn').textContent = lang === 'ar' ? 'English' : 'العربية';
  const d = t[lang];
  document.getElementById('title').textContent = d.title;
  document.getElementById('subtitle').textContent = d.sub;
  document.getElementById('lblUser').textContent = d.user;
  document.getElementById('lblPass').textContent = d.pass;
  document.getElementById('btnText').textContent = d.btn;
  document.getElementById('forgotLink').textContent = d.forgot;
  document.getElementById('guestBtn').textContent = d.guest;
  document.getElementById('brandSub').textContent = d.brand;
  document.getElementById('regLine').innerHTML = d.reg + '<a href="register.html">' + d.regA + '</a>';
}

document.getElementById('langBtn')?.addEventListener('click', toggleLang);
document.getElementById('guestBtn')?.addEventListener('click', () => { location.href = 'dashboard.html'; });

const errBox = document.getElementById('errBox');
const btn = document.getElementById('submitBtn');
document.getElementById('loginForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  errBox.classList.remove('show');
  btn.disabled = true;
  btn.classList.add('loading');
  const username = document.getElementById('username').value.trim();
  const password = document.getElementById('password').value;
  try {
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ username, password, email: username })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      errBox.textContent = data.error || data.message || t[lang].err;
      if (data.details) errBox.textContent += (Array.isArray(data.details) ? ' — ' + data.details.join(', ') : '');
      errBox.classList.add('show');
      return;
    }
    localStorage.removeItem('token');
    sessionStorage.removeItem('demoToken');
    if (data.user) localStorage.setItem('user', JSON.stringify(data.user));
    location.href = 'dashboard.html';
  } catch (err) {
    errBox.textContent = t[lang].net;
    errBox.classList.add('show');
  } finally {
    btn.disabled = false;
    btn.classList.remove('loading');
  }
});

(async function redirectIfSignedIn() {
  if (localStorage.getItem('token')) {
    location.href = 'dashboard.html';
    return;
  }
  try {
    const res = await fetch('/api/auth/me', { credentials: 'include' });
    if (res.ok) location.href = 'dashboard.html';
  } catch (_) {}
})();
