const API = '/api/auth';
let lang = 'ar';
const t = {
  ar: {
    title: 'استعادة كلمة المرور', sub: 'أدخل بريدك المسجّل لبدء الاستعادة', email: 'البريد الإلكتروني', btn: 'إرسال الرمز',
    token: 'رمز الاستعادة', newPass: 'كلمة المرور الجديدة', confirm: 'تأكيد كلمة المرور', resetBtn: 'تعيين كلمة المرور',
    back: 'العودة لتسجيل الدخول', reg: 'إنشاء حساب جديد', brand: 'مركز التحكم',
    info: 'سنرسل رمزاً إلى بريدك إن كان مسجّلاً. الرمز صالح لمرة واحدة فقط.',
    note: 'إن لم يصلك الرمز، تحقق من البريد المزعج أو تواصل مع مسؤول النظام.',
    okSent: 'إذا كان البريد مسجّلاً فقد أُرسل إليه رمز الاستعادة. أدخل الرمز أدناه.',
    okDone: 'تم تعيين كلمة المرور بنجاح. جارٍ تحويلك لتسجيل الدخول…',
    errMatch: 'كلمتا المرور غير متطابقتين.', errNet: 'تعذّر الاتصال بالخادم. حاول مرة أخرى.', errGeneric: 'تعذّر إكمال العملية.'
  },
  en: {
    title: 'Reset password', sub: 'Enter your registered email to start the reset', email: 'Email', btn: 'Send token',
    token: 'Reset token', newPass: 'New password', confirm: 'Confirm password', resetBtn: 'Set password',
    back: 'Back to sign in', reg: 'Create new account', brand: 'Control Center',
    info: 'If your email is registered we will send a token. It can be used only once.',
    note: 'If you did not receive a token, check spam or contact your system admin.',
    okSent: 'If the email is registered, a reset token has been sent. Enter it below.',
    okDone: 'Your password has been reset. Redirecting to sign in…',
    errMatch: 'The two passwords do not match.', errNet: 'Could not reach the server. Please try again.', errGeneric: 'The operation could not be completed.'
  }
};
const $ = id => document.getElementById(id);
const okEl = $('okBox'), errEl = $('errBox');
function show(el, msg) { el.textContent = msg; el.classList.add('show'); }
function hide(el) { el.classList.remove('show'); }
function hideAll() { hide(okEl); hide(errEl); }
function goStep(step) { $('reqForm').classList.toggle('active', step === 1); $('resetForm').classList.toggle('active', step === 2); }
function apply() {
  const d = t[lang];
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';
  $('langBtn').textContent = lang === 'ar' ? 'English' : 'العربية';
  $('title').textContent = d.title; $('subtitle').textContent = d.sub; $('lblEmail').textContent = d.email;
  $('btnText').textContent = d.btn; $('lblToken').textContent = d.token; $('lblNewPass').textContent = d.newPass;
  $('lblConfirm').textContent = d.confirm; $('resetBtnText').textContent = d.resetBtn;
  $('backBtn').textContent = d.back; $('regBtn').textContent = d.reg; $('brandSub').textContent = d.brand;
  $('infoBox').textContent = d.info; $('note').textContent = d.note;
}
function toggleLang() { lang = lang === 'ar' ? 'en' : 'ar'; apply(); }

$('langBtn')?.addEventListener('click', toggleLang);
$('regBtn')?.addEventListener('click', () => { location.href = 'register.html'; });
$('backBtn')?.addEventListener('click', () => { location.href = 'login.html'; });

$('reqForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  hideAll();
  const email = $('email').value.trim();
  if (!email) return;
  const btn = $('reqBtn'); btn.disabled = true;
  try {
    const res = await fetch(`${API}/forgot-password`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ email })
    });
    if (!res.ok) throw new Error('request failed');
    show(okEl, t[lang].okSent);
    goStep(2);
  } catch (_) { show(errEl, t[lang].errNet); }
  finally { btn.disabled = false; }
});

$('resetForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  hideAll();
  const token = $('token').value.trim();
  const p1 = $('newPassword').value;
  const p2 = $('confirmPassword').value;
  if (p1 !== p2) { show(errEl, t[lang].errMatch); return; }
  const btn = $('resetBtn'); btn.disabled = true;
  try {
    const res = await fetch(`${API}/reset-password`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ token, new_password: p1 })
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      localStorage.removeItem('token');
      localStorage.removeItem('user');
      show(okEl, t[lang].okDone);
      setTimeout(() => { location.href = 'login.html'; }, 1500);
    } else {
      const msg = (data.details && data.details[0]) || data.error || t[lang].errGeneric;
      show(errEl, msg);
    }
  } catch (_) { show(errEl, t[lang].errNet); }
  finally { btn.disabled = false; }
});

const preToken = new URLSearchParams(location.search).get('token');
if (preToken) { $('token').value = preToken; goStep(2); }
apply();
