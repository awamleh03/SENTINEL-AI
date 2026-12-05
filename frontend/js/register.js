let lang = 'ar';
const t = {
  ar: { title: 'إنشاء حساب', sub: 'ابدأ بحماية منشأتك خلال دقيقة', user: 'اسم المستخدم', email: 'البريد الإلكتروني', pass: 'كلمة المرور', btn: 'إنشاء الحساب', login: 'عندك حساب؟ ', loginA: 'تسجيل الدخول', brand: 'مركز التحكم', hintU: '3–80 حرفاً: حروف وأرقام و . _ -', hintP: '8 أحرف على الأقل، وحرف كبير واحد على الأقل', ok: 'تم إنشاء الحساب — جاري التحويل...', net: 'تعذر الاتصال بالخادم' },
  en: { title: 'Create account', sub: 'Start protecting your organization in a minute', user: 'Username', email: 'Email', pass: 'Password', btn: 'Create account', login: 'Already have an account? ', loginA: 'Sign in', brand: 'Control Center', hintU: '3–80 chars: letters, numbers, . _ -', hintP: 'At least 8 characters and one uppercase letter', ok: 'Account created — redirecting...', net: 'Could not reach server' }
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
  document.getElementById('lblEmail').textContent = d.email;
  document.getElementById('lblPass').textContent = d.pass;
  document.getElementById('btnText').textContent = d.btn;
  document.getElementById('brandSub').textContent = d.brand;
  document.getElementById('hintUser').textContent = d.hintU;
  document.getElementById('hintPass').textContent = d.hintP;
  document.getElementById('loginLine').innerHTML = d.login + '<a href="login.html">' + d.loginA + '</a>';
}

document.getElementById('langBtn')?.addEventListener('click', toggleLang);

const errBox = document.getElementById('errBox');
const okBox = document.getElementById('okBox');
const btn = document.getElementById('submitBtn');
document.getElementById('regForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  errBox.classList.remove('show');
  okBox.classList.remove('show');
  btn.disabled = true;
  btn.classList.add('loading');
  const username = document.getElementById('username').value.trim();
  const email = document.getElementById('email').value.trim();
  const password = document.getElementById('password').value;
  try {
    const res = await fetch('/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ username, email, password })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      let msg = data.error || 'Validation failed';
      if (Array.isArray(data.details)) msg = data.details.join(' — ');
      errBox.textContent = msg;
      errBox.classList.add('show');
      return;
    }
    localStorage.removeItem('token');
    sessionStorage.removeItem('demoToken');
    if (data.user) localStorage.setItem('user', JSON.stringify(data.user));
    okBox.textContent = t[lang].ok;
    okBox.classList.add('show');
    setTimeout(() => { location.href = 'dashboard.html'; }, 700);
  } catch (err) {
    errBox.textContent = t[lang].net;
    errBox.classList.add('show');
  } finally {
    btn.disabled = false;
    btn.classList.remove('loading');
  }
});
