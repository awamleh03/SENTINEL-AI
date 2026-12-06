let currentLang = 'ar';

function toggleLang() {
  currentLang = currentLang === 'ar' ? 'en' : 'ar';
  const html = document.documentElement;
  if (currentLang === 'en') {
    html.setAttribute('lang', 'en');
    html.setAttribute('dir', 'ltr');
    document.getElementById('langBtn').innerText = 'العربية';
    document.getElementById('brand-sub').innerText = 'Security Intelligence Platform';
    document.getElementById('nav-how').innerText = 'How it works';
    document.getElementById('nav-modules').innerText = 'Modules';
    document.getElementById('nav-value').innerText = 'Features';
    document.getElementById('nav-pricing').innerText = 'Pricing';
    document.getElementById('btn-try-nav').innerText = 'Try free';
  } else {
    html.setAttribute('lang', 'ar');
    html.setAttribute('dir', 'rtl');
    document.getElementById('langBtn').innerText = 'English';
    document.getElementById('brand-sub').innerText = 'منصة ذكاء أمني';
    document.getElementById('nav-how').innerText = 'كيف تعمل';
    document.getElementById('nav-modules').innerText = 'الموديلات';
    document.getElementById('nav-value').innerText = 'المميزات';
    document.getElementById('nav-pricing').innerText = 'التسعير';
    document.getElementById('btn-try-nav').innerText = 'جرّب مجاناً';
  }
  document.querySelectorAll('[data-ar]').forEach(el => {
    const text = el.getAttribute('data-' + currentLang);
    if (text) el.innerText = text;
  });
}

function openQuoteModal() { document.getElementById('quoteModal').classList.remove('hidden'); }
function closeQuoteModal() { document.getElementById('quoteModal').classList.add('hidden'); }

document.getElementById('langBtn')?.addEventListener('click', toggleLang);
document.querySelectorAll('[data-open-quote]').forEach(el => {
  el.addEventListener('click', openQuoteModal);
});
document.querySelectorAll('[data-close-quote]').forEach(el => {
  el.addEventListener('click', closeQuoteModal);
});
