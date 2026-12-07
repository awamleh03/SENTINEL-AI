let currentLang = 'ar';

function toggleLang() {
  currentLang = currentLang === 'ar' ? 'en' : 'ar';
  const html = document.documentElement;
  if (currentLang === 'en') {
    html.setAttribute('lang', 'en');
    html.setAttribute('dir', 'ltr');
    document.getElementById('langBtn').innerText = 'العربية';
    document.getElementById('brand-sub').innerText = 'Security monitoring platform';
    document.getElementById('nav-how').innerText = 'How it works';
    document.getElementById('nav-modules').innerText = 'Modules';
    document.getElementById('nav-value').innerText = 'Features';
    document.getElementById('btn-try-nav').innerText = 'Try free';
  } else {
    html.setAttribute('lang', 'ar');
    html.setAttribute('dir', 'rtl');
    document.getElementById('langBtn').innerText = 'English';
    document.getElementById('brand-sub').innerText = 'منصة مراقبة أمنية';
    document.getElementById('nav-how').innerText = 'كيف تعمل';
    document.getElementById('nav-modules').innerText = 'الموديلات';
    document.getElementById('nav-value').innerText = 'المميزات';
    document.getElementById('btn-try-nav').innerText = 'جرّب مجاناً';
  }
  document.querySelectorAll('[data-ar]').forEach(el => {
    const text = el.getAttribute('data-' + currentLang);
    if (text) el.innerText = text;
  });
}

document.getElementById('langBtn')?.addEventListener('click', toggleLang);
