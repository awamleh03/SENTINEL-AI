(function () {
  const origFetch = window.fetch.bind(window);
  window.fetch = function (url, options) {
    options = options || {};
    const asString = typeof url === 'string' ? url : (url && url.url) || '';
    const isApi = asString.startsWith('/api/') || asString.startsWith(location.origin + '/api/');
    if (!isApi) return origFetch(url, options);
    const headers = Object.assign({}, options.headers || {});
    const token = localStorage.getItem('token') || sessionStorage.getItem('demoToken');
    if (token && !headers.Authorization && !headers.authorization) {
      headers.Authorization = 'Bearer ' + token;
    }
    options = Object.assign({}, options, { headers: headers, credentials: 'include' });
    return origFetch(url, options).then(function (res) {
      if (res.status !== 401 || !token) return res;
      localStorage.removeItem('token');
      sessionStorage.removeItem('demoToken');
      const retryHeaders = Object.assign({}, options.headers || {});
      delete retryHeaders.Authorization;
      delete retryHeaders.authorization;
      return origFetch(url, Object.assign({}, options, {
        headers: retryHeaders,
        credentials: 'include'
      }));
    });
  };
})();

function isSignedIn() {
  return !!localStorage.getItem('user');
}

const titles = {
  overview: { ar: 'نظرة عامة', en: 'Overview' },
  docguard: { ar: 'DocGuard', en: 'DocGuard' },
  mailguard: { ar: 'MailGuard', en: 'MailGuard' },
  sysguard: { ar: 'SysGuard', en: 'SysGuard' },
  camguard: { ar: 'CamGuard', en: 'CamGuard' },
  scanguard: { ar: 'ScanGuard', en: 'ScanGuard' },
  alerts: { ar: 'التنبيهات', en: 'Alerts' },
  history: { ar: 'السجل', en: 'History' },
  sites: { ar: 'المواقع ومفاتيح API', en: 'Sites & API Keys' },
  events: { ar: 'سجل الأحداث', en: 'Security Events' },
  notifications: { ar: 'قنوات التنبيهات', en: 'Notification Channels' },
  policies: { ar: 'السياسات', en: 'Policies' },
  ratelimit: { ar: 'تحديد المعدل', en: 'Rate Limiting' },
  botguard: { ar: 'كشف البوتات', en: 'Bot Detection' },
  acl: { ar: 'قوائم السماح والحظر', en: 'Access Lists' }
};

const i18n = {
  ar: {
    control_center: 'مركز التحكم', nav_main: 'الرئيسية', nav_overview: 'نظرة عامة',
    nav_modules: 'الوحدات الأمنية', nav_ops: 'العمليات', nav_alerts: 'التنبيهات', nav_history: 'السجل',
    login: 'تسجيل الدخول', register: 'إنشاء حساب', logout: 'تسجيل الخروج',
    guest_title: 'تصفح كزائر.', guest_msg: 'تقدر تجرّب كل الوحدات بدون حساب. سجّل الدخول لحفظ السجل واستقبال التنبيهات.',
    st_scans: 'الفحوصات (24 ساعة)', st_today: 'اليوم', st_critical: 'فحوصات حرجة', st_risk70: 'مخاطر ≥ 70',
    st_high: 'فحوصات عالية المخاطر', st_risk40: 'مخاطر ≥ 40', st_unread: 'تنبيهات غير مقروءة', st_action: 'يحتاج إجراء',
    quick_title: 'ابدأ فحصاً سريعاً', q_doc: 'فحص مستندات', q_mail: 'تصنيف بريد', q_sys: 'مراقبة نظام', q_cam: 'تحليل كاميرا', q_scan: 'تدقيق كود',
    sys_snapshot: 'لقطة النظام', scan_now: 'فحص الآن', sys_empty_title: 'اضغط «فحص الآن»', sys_empty: 'لعرض المعالج / الذاكرة / القرص مباشرة.',
    module_perf: 'أداء الوحدات', mod_empty_title: 'لا توجد فحوصات بعد', mod_empty: 'ابدأ من الوحدات أعلاه.',
    recent_alerts: 'أحدث التنبيهات', recent_scans: 'أحدث الفحوصات', no_alerts: 'لا تنبيهات', no_scans: 'لا فحوصات',
    doc_title: 'ماسح المستندات', doc_file: 'رفع PDF / TXT', doc_text: '…أو الصق النص مباشرة', doc_ph: 'الصق نص المستند هنا...',
    doc_scan: 'فحص المستند', try_demo: 'جرّب مثالاً', run_demo_now: 'شغّل مثالاً الآن',
    mail_title: 'مصنّف البريد', mail_sender: 'المرسل', mail_subject: 'الموضوع', mail_body: 'المحتوى', mail_scan: 'تصنيف البريد',
    sys_title: 'مراقبة النظام المباشرة', sys_once: 'فحص مرة', sys_stream: 'تلقائي (5 ث)', sys_wait: 'اضغط فحص لعرض العمليات والسجل',
    cam_title: 'تحليل الكاميرا', cam_file: 'رفع صورة / إطار', cam_id: 'معرّف الكاميرا (اختياري)', cam_scan: 'تحليل الإطار',
    cam_hint: 'ارفع صورة من كاميرا مراقبة أو إطار لقطة. النظام يحلل الحركة والأجسام ويعطي درجة مخاطر.',
    scan_title: 'تدقيق الأكواد والملفات', scan_file: 'رفع ملف', scan_text: '…أو الصق كود / نص', scan_btn: 'تدقيق',
    alerts_title: 'التنبيهات', al_unread: 'غير مقروء فقط', hist_title: 'سجل الفحوصات', hist_all: 'كل الوحدات',
    guest: 'زائر', not_signed: 'غير مسجّل', signed_in: 'مسجّل الدخول',
    nav_sites: 'المواقع والمفاتيح', sites_title: 'المواقع ومفاتيح API', site_new: 'موقع جديد', site_edit: 'تعديل الموقع',
    sites_empty: 'لا مواقع بعد. أضف موقعاً للبدء.', sites_locked_title: 'تسجيل الدخول مطلوب',
    sites_locked_msg: 'سجّل الدخول لإدارة المواقع ومفاتيح API.', site_name: 'اسم الموقع', site_domain: 'النطاق (اختياري)',
    save: 'حفظ', cancel: 'إلغاء', close: 'إغلاق', edit: 'تعديل', delete: 'حذف',
    th_name: 'الموقع', th_domain: 'النطاق', th_status: 'الحالة', th_created: 'أُنشئ', th_last_used: 'آخر استخدام',
    th_key_name: 'الاسم', th_prefix: 'البادئة', active: 'نشط', inactive: 'معطّل', manage_keys: 'المفاتيح',
    keys_title: 'مفاتيح API', key_new: 'مفتاح جديد', key_name: 'اسم المفتاح', keys_empty: 'لا مفاتيح بعد.',
    key_active: 'فعّال', key_revoked: 'ملغى', key_rotate: 'تدوير', key_revoke: 'إلغاء',
    secret_title: 'مفتاح جديد — انسخه الآن', secret_once: 'يُعرض مرة واحدة',
    secret_warn: 'لن يُعرض هذا المفتاح مرة أخرى. خزّنه في مكان آمن.', secret_copy: 'نسخ', copied: 'تم النسخ',
    confirm_delete_site: 'حذف هذا الموقع؟ سيتم فصل سجلاته ولا يمكن التراجع.', confirm_revoke_key: 'إلغاء هذا المفتاح؟',
    confirm_rotate_key: 'تدوير المفتاح؟ سيتم إلغاء المفتاح الحالي وإنشاء بديل.',
    key_created: 'تم إنشاء المفتاح', key_revoked_msg: 'تم إلغاء المفتاح', key_rotated_msg: 'تم تدوير المفتاح',
    site_saved: 'تم حفظ الموقع', site_deleted: 'تم حذف الموقع', site_name_required: 'اسم الموقع مطلوب', err_generic: 'حدث خطأ',
    nav_events: 'سجل الأحداث', events_title: 'سجل الأحداث', events_empty: 'لا أحداث مطابقة',
    events_locked_title: 'تسجيل الدخول مطلوب', events_locked_msg: 'سجّل الدخول لعرض سجل الأحداث.',
    ev_site: 'الموقع', ev_all_sites: 'كل المواقع', ev_type: 'نوع الحدث', ev_decision: 'القرار', ev_all: 'الكل',
    ev_path: 'المسار', ev_from: 'من تاريخ', ev_to: 'إلى تاريخ', ev_apply: 'تطبيق', ev_reset: 'إعادة تعيين',
    ev_prev: 'السابق', ev_next: 'التالي', ev_page_info: 'صفحة {page} من {pages} · {total} حدث',
    th_time: 'الوقت', th_site: 'الموقع', th_type: 'النوع', th_ip: 'IP', th_path: 'المسار',
    th_decision: 'القرار', th_action: 'الإجراء', th_confidence: 'الثقة',
    nav_notifications: 'قنوات التنبيهات', notif_title: 'قنوات التنبيهات', notif_log: 'سجل التسليم',
    notif_log_empty: 'لا سجلات تسليم', ch_new: 'قناة جديدة', ch_add_title: 'إضافة قناة', ch_empty: 'لا قنوات مضافة',
    ch_type: 'النوع', ch_name: 'الاسم', ch_site: 'الموقع', ch_all_sites: 'كل المواقع', ch_min_sev: 'أدنى خطورة',
    cfg_to: 'البريد المستلم', cfg_smtp_host: 'SMTP Host (اختياري)', cfg_smtp_pass: 'SMTP Password (اختياري)',
    cfg_webhook: 'Webhook URL', cfg_bot: 'Bot Token', cfg_chat: 'Chat ID',
    ch_type_email: 'بريد', ch_type_slack: 'سلاك', ch_type_telegram: 'تيليجرام',
    ch_verified: 'مُوثّقة', ch_unverified: 'غير مُوثّقة', ch_enabled: 'مفعّلة', ch_disabled: 'معطّلة',
    ch_test: 'اختبار', ch_enable: 'تفعيل', ch_disable: 'تعطيل', ch_delete: 'حذف', ch_edit: 'تعديل',
    ch_confirm_delete: 'حذف القناة؟', ch_saved: 'تم حفظ القناة', ch_deleted: 'تم حذف القناة',
    ch_test_ok: 'نجح الاختبار وتم توثيق القناة', ch_test_fail: 'فشل الاختبار', ch_verify_first: 'وثّق القناة عبر اختبار ناجح قبل تفعيلها',
    ch_secret_set: 'مضبوط', ch_secret_unset: 'غير مضبوط',
    th_ch_name: 'الاسم', th_ch_type: 'النوع', th_ch_site: 'الموقع', th_ch_status: 'الحالة', th_ch_actions: 'إجراءات',
    nl_status: 'الحالة', nl_subject: 'الموضوع', nl_detail: 'التفاصيل',
    nav_policies: 'السياسات', pol_title: 'السياسات', pol_new: 'سياسة جديدة', pol_site_filter: 'تصفية بالموقع',
    pol_all_sites: 'كل المواقع', pol_empty: 'لا سياسات مضافة', pol_add_title: 'إضافة سياسة', pol_edit_title: 'تعديل السياسة',
    pol_name: 'الاسم', pol_site: 'الموقع', pol_mode: 'الوضع', pol_mode_monitor: 'مراقبة', pol_mode_block: 'حجب',
    pol_mode_hint: 'وضع المراقبة يسجّل القرارات فقط، ولا يُنفّذ الحجب إلا في وضع الحجب.',
    pol_mode_mon: 'مراقبة', pol_mode_blk: 'حجب', pol_enabled: 'مفعّلة', pol_disabled: 'معطّلة',
    pol_edit: 'تعديل السياسة', pol_delete: 'حذف', pol_enable: 'تفعيل', pol_disable: 'تعطيل',
    pol_rules: 'القواعد', pol_no_rules: 'لا قواعد', pol_add_rule: 'إضافة قاعدة', pol_edit_rule: 'تعديل القاعدة', pol_rule_new: 'قاعدة جديدة',
    pol_rule_label: 'التسمية', pol_rule_match: 'نوع المطابقة', pol_rule_pattern: 'نمط المسار', pol_rule_action: 'الإجراء', pol_rule_priority: 'الأولوية',
    pol_act_monitor: 'مراقبة', pol_act_allow: 'سماح', pol_act_block: 'حجب',
    pol_act_mon: 'مراقبة', pol_act_alw: 'سماح', pol_act_blk: 'حجب',
    pol_confirm_delete: 'حذف هذه السياسة وكل قواعدها؟', pol_confirm_delete_rule: 'حذف هذه القاعدة؟',
    pol_saved: 'تم حفظ السياسة', pol_deleted: 'تم حذف السياسة', pol_rule_saved: 'تم حفظ القاعدة', pol_rule_deleted: 'تم حذف القاعدة',
    pol_name_required: 'اسم السياسة مطلوب', pol_pattern_required: 'نمط المسار مطلوب', pol_site_required: 'اختر موقعاً',
    pol_locked_title: 'يلزم تسجيل الدخول', pol_locked_msg: 'سجّل الدخول لإدارة السياسات.',
    th_pol_name: 'السياسة', th_pol_mode: 'الوضع', th_pol_status: 'الحالة', th_pol_actions: 'إجراءات',
    th_rule_priority: 'الأولوية', th_rule_match: 'المطابقة', th_rule_pattern: 'النمط', th_rule_action: 'الإجراء', th_rule_status: 'الحالة', th_rule_actions: 'إجراءات',
    nav_ratelimit: 'تحديد المعدل', rl_title: 'تحديد المعدل', rl_new: 'قاعدة جديدة', rl_site_filter: 'تصفية بالموقع',
    rl_all_sites: 'كل المواقع', rl_empty: 'لا قواعد مضافة', rl_add_title: 'إضافة قاعدة', rl_edit_title: 'تعديل القاعدة',
    rl_name: 'الاسم', rl_site: 'الموقع', rl_scope: 'النطاق', rl_scope_ip: 'IP', rl_scope_key: 'مفتاح API',
    rl_scope_hint: 'يُحدّد النطاق ما يعدّه العدّاد: عنوان IP للزائر أو مفتاح API. وضع المراقبة يقيس فقط دون حجب.',
    rl_limit: 'عدد الطلبات', rl_window: 'النافذة (ثوانٍ)', rl_action: 'الإجراء', rl_priority: 'الأولوية',
    rl_act_monitor: 'مراقبة', rl_act_block: 'حجب',
    rl_action_hint: 'الافتراضي «مراقبة»: تُسجَّل التجاوزات دون تنفيذ الحجب.',
    rl_enabled: 'مفعّلة', rl_disabled: 'معطّلة', rl_edit: 'تعديل', rl_delete: 'حذف', rl_enable: 'تفعيل', rl_disable: 'تعطيل',
    rl_confirm_delete: 'حذف هذه القاعدة؟', rl_saved: 'تم حفظ القاعدة', rl_deleted: 'تم حذف القاعدة',
    rl_name_required: 'اسم القاعدة مطلوب', rl_site_required: 'اختر موقعاً',
    rl_locked_title: 'يلزم تسجيل الدخول', rl_locked_msg: 'سجّل الدخول لإدارة حدود المعدل.',
    th_rl_name: 'القاعدة', th_rl_scope: 'النطاق', th_rl_limit: 'الحد/النافذة', th_rl_action: 'الإجراء', th_rl_status: 'الحالة', th_rl_actions: 'إجراءات',
    nav_botguard: 'كشف البوتات', bg_title: 'كشف البوتات', bg_monitor_badge: 'وضع المراقبة',
    bg_intro: 'مرحلة أولية تُرصد السلوك الآلي المشبوه بالمراقبة فقط دون حجب. النتائج احتياطية وليست تأكيدًا قاطعًا، وتُبنى على عدة إشارات مجتمعة لا على User-Agent وحده.',
    bg_site_filter: 'تصفية بالموقع', bg_all_sites: 'كل المواقع', bg_empty: 'لا نتائج مشبوهة',
    bg_locked_title: 'يلزم تسجيل الدخول', bg_locked_msg: 'سجّل الدخول لعرض نتائج كشف البوتات.',
    th_bg_time: 'الوقت', th_bg_site: 'الموقع', th_bg_ip: 'IP', th_bg_path: 'المسار',
    th_bg_score: 'الدرجة', th_bg_level: 'التصنيف', th_bg_reasons: 'أسباب الاشتباه',
    bg_level_high: 'مرتفع', bg_level_medium: 'متوسط', bg_level_low: 'منخفض', bg_level_none: 'لا شيء',
    bg_monitored: 'مراقبة (دون حجب)',
    bg_note: 'احتياطي — ليس بوتًا مؤكدًا',
    sig_missing_user_agent: 'User-Agent مفقود',
    sig_automation_marker_in_user_agent: 'علامة أتمتة في User-Agent',
    sig_unusually_short_user_agent: 'User-Agent قصير بشكل غير معتاد',
    sig_missing_accept_language: 'Accept-Language مفقود',
    sig_missing_accept_header: 'Accept مفقود',
    sig_generic_accept_header: 'Accept عام (*/*)',
    sig_sensitive_path_targeted: 'استهداف مسار حساس',
    sig_missing_referer_on_sensitive_path: 'Referer مفقود على مسار حساس',
    sig_high_request_rate: 'معدل طلبات مرتفع',
    sig_too_regular_intervals: 'فواصل زمنية منتظمة بشكل آلي',
    nav_acl: 'قوائم السماح والحظر', acl_title: 'قوائم السماح والحظر', acl_new: 'قاعدة جديدة', acl_site_filter: 'تصفية بالموقع',
    acl_all_sites: 'كل المواقع', acl_type_filter: 'تصفية بالنوع', acl_all_types: 'الكل',
    acl_type_allow: 'سماح', acl_type_block: 'حظر',
    acl_priority_hint: 'قواعد الحظر لها الأولوية دائمًا على السماح. قاعدة السماح تُعفي النطاقات المختارة فقط ولا تتجاوز كل الحماية.',
    acl_empty: 'لا قواعد مضافة', acl_add_title: 'إضافة قاعدة', acl_edit_title: 'تعديل القاعدة',
    acl_list_type: 'النوع', acl_site: 'الموقع', acl_match_type: 'نوع المطابقة', acl_value: 'القيمة',
    acl_match_ip: 'IP', acl_match_cidr: 'نطاق CIDR', acl_match_path: 'مسار (بادئة)',
    acl_mode: 'الإجراء', acl_mode_monitor: 'مراقبة', acl_mode_block: 'حجب', acl_priority: 'الأولوية',
    acl_scope: 'النطاقات التي تُعفيها قاعدة السماح', acl_scope_policies: 'السياسات', acl_scope_ratelimit: 'تحديد المعدل', acl_scope_botguard: 'كشف البوتات',
    acl_scope_hint: 'النطاقات تُطبَّق على قواعد السماح فقط. الافتراضي بلا نطاقات: قاعدة السماح لا تتجاوز أي حماية.',
    acl_description: 'الوصف (اختياري)', acl_enabled: 'مفعّلة', acl_disabled: 'معطّلة',
    acl_edit: 'تعديل', acl_delete: 'حذف', acl_enable: 'تفعيل', acl_disable: 'تعطيل',
    acl_confirm_delete: 'حذف هذه القاعدة؟', acl_saved: 'تم حفظ القاعدة', acl_deleted: 'تم حذف القاعدة',
    acl_value_required: 'القيمة مطلوبة', acl_site_required: 'اختر موقعاً',
    acl_locked_title: 'يلزم تسجيل الدخول', acl_locked_msg: 'سجّل الدخول لإدارة قوائم السماح والحظر.',
    th_acl_type: 'النوع', th_acl_match: 'المطابقة', th_acl_value: 'القيمة', th_acl_site: 'الموقع', th_acl_mode: 'الإجراء', th_acl_scope: 'النطاقات', th_acl_status: 'الحالة', th_acl_actions: 'إجراءات'
  },
  en: {
    control_center: 'Control Center', nav_main: 'Main', nav_overview: 'Overview',
    nav_modules: 'Security Modules', nav_ops: 'Operations', nav_alerts: 'Alerts', nav_history: 'History',
    login: 'Login', register: 'Create account', logout: 'Logout',
    guest_title: 'Browsing as guest.', guest_msg: 'You can try all modules without an account. Sign in to save history and receive alerts.',
    st_scans: 'Scans (24h)', st_today: 'Today', st_critical: 'Critical scans', st_risk70: 'Risk ≥ 70',
    st_high: 'High risk scans', st_risk40: 'Risk ≥ 40', st_unread: 'Unread alerts', st_action: 'Needs action',
    quick_title: 'Start a quick scan', q_doc: 'Document scan', q_mail: 'Email classify', q_sys: 'System monitor', q_cam: 'Camera analysis', q_scan: 'Code audit',
    sys_snapshot: 'System snapshot', scan_now: 'Scan now', sys_empty_title: 'Click «Scan now»', sys_empty: 'to show CPU / Memory / Disk live.',
    module_perf: 'Module performance', mod_empty_title: 'No scans yet', mod_empty: 'Start from the modules above.',
    recent_alerts: 'Recent alerts', recent_scans: 'Recent scans', no_alerts: 'No alerts', no_scans: 'No scans',
    doc_title: 'Document scanner', doc_file: 'Upload PDF / TXT', doc_text: '…or paste text', doc_ph: 'Paste document text here...',
    doc_scan: 'Scan document', try_demo: 'Try demo', run_demo_now: 'Run a demo now',
    mail_title: 'Email classifier', mail_sender: 'Sender', mail_subject: 'Subject', mail_body: 'Body', mail_scan: 'Classify email',
    sys_title: 'Live system monitor', sys_once: 'Scan once', sys_stream: 'Auto (5s)', sys_wait: 'Click scan to show processes & history',
    cam_title: 'Camera analysis', cam_file: 'Upload image / frame', cam_id: 'Camera ID (optional)', cam_scan: 'Analyze frame',
    cam_hint: 'Upload a surveillance image or frame. The system analyzes motion and objects and returns a risk score.',
    scan_title: 'Code & file audit', scan_file: 'Upload file', scan_text: '…or paste code / text', scan_btn: 'Audit',
    alerts_title: 'Alerts', al_unread: 'Unread only', hist_title: 'Scan history', hist_all: 'All modules',
    guest: 'Guest', not_signed: 'Not signed in', signed_in: 'Signed in',
    nav_sites: 'Sites & Keys', sites_title: 'Sites & API Keys', site_new: 'New site', site_edit: 'Edit site',
    sites_empty: 'No sites yet. Add one to get started.', sites_locked_title: 'Sign in required',
    sites_locked_msg: 'Sign in to manage sites and API keys.', site_name: 'Site name', site_domain: 'Domain (optional)',
    save: 'Save', cancel: 'Cancel', close: 'Close', edit: 'Edit', delete: 'Delete',
    th_name: 'Site', th_domain: 'Domain', th_status: 'Status', th_created: 'Created', th_last_used: 'Last used',
    th_key_name: 'Name', th_prefix: 'Prefix', active: 'Active', inactive: 'Disabled', manage_keys: 'Keys',
    keys_title: 'API Keys', key_new: 'New key', key_name: 'Key name', keys_empty: 'No keys yet.',
    key_active: 'Active', key_revoked: 'Revoked', key_rotate: 'Rotate', key_revoke: 'Revoke',
    secret_title: 'New key — copy it now', secret_once: 'Shown once',
    secret_warn: 'This key will not be shown again. Store it securely.', secret_copy: 'Copy', copied: 'Copied',
    confirm_delete_site: 'Delete this site? Its records will be detached and this cannot be undone.', confirm_revoke_key: 'Revoke this key?',
    confirm_rotate_key: 'Rotate this key? The current key will be revoked and replaced.',
    key_created: 'Key created', key_revoked_msg: 'Key revoked', key_rotated_msg: 'Key rotated',
    site_saved: 'Site saved', site_deleted: 'Site deleted', site_name_required: 'Site name is required', err_generic: 'Something went wrong',
    nav_events: 'Security Events', events_title: 'Security Events', events_empty: 'No matching events',
    events_locked_title: 'Sign in required', events_locked_msg: 'Sign in to view the security event log.',
    ev_site: 'Site', ev_all_sites: 'All sites', ev_type: 'Event type', ev_decision: 'Decision', ev_all: 'All',
    ev_path: 'Path', ev_from: 'From date', ev_to: 'To date', ev_apply: 'Apply', ev_reset: 'Reset',
    ev_prev: 'Previous', ev_next: 'Next', ev_page_info: 'Page {page} of {pages} · {total} events',
    th_time: 'Time', th_site: 'Site', th_type: 'Type', th_ip: 'IP', th_path: 'Path',
    th_decision: 'Decision', th_action: 'Action', th_confidence: 'Confidence',
    nav_notifications: 'Notification Channels', notif_title: 'Notification Channels', notif_log: 'Delivery log',
    notif_log_empty: 'No deliveries yet', ch_new: 'New channel', ch_add_title: 'Add channel', ch_empty: 'No channels configured',
    ch_type: 'Type', ch_name: 'Name', ch_site: 'Site', ch_all_sites: 'All sites', ch_min_sev: 'Min severity',
    cfg_to: 'Recipient email', cfg_smtp_host: 'SMTP Host (optional)', cfg_smtp_pass: 'SMTP Password (optional)',
    cfg_webhook: 'Webhook URL', cfg_bot: 'Bot Token', cfg_chat: 'Chat ID',
    ch_type_email: 'Email', ch_type_slack: 'Slack', ch_type_telegram: 'Telegram',
    ch_verified: 'Verified', ch_unverified: 'Unverified', ch_enabled: 'Enabled', ch_disabled: 'Disabled',
    ch_test: 'Test', ch_enable: 'Enable', ch_disable: 'Disable', ch_delete: 'Delete', ch_edit: 'Edit',
    ch_confirm_delete: 'Delete this channel?', ch_saved: 'Channel saved', ch_deleted: 'Channel deleted',
    ch_test_ok: 'Test succeeded — channel verified', ch_test_fail: 'Test failed', ch_verify_first: 'Verify the channel with a successful test before enabling it',
    ch_secret_set: 'set', ch_secret_unset: 'not set',
    th_ch_name: 'Name', th_ch_type: 'Type', th_ch_site: 'Site', th_ch_status: 'Status', th_ch_actions: 'Actions',
    nl_status: 'Status', nl_subject: 'Subject', nl_detail: 'Detail',
    nav_policies: 'Policies', pol_title: 'Policies', pol_new: 'New policy', pol_site_filter: 'Filter by site',
    pol_all_sites: 'All sites', pol_empty: 'No policies yet', pol_add_title: 'Add policy', pol_edit_title: 'Edit policy',
    pol_name: 'Name', pol_site: 'Site', pol_mode: 'Mode', pol_mode_monitor: 'Monitor', pol_mode_block: 'Block',
    pol_mode_hint: 'Monitor mode only records decisions; blocking is only enforced in block mode.',
    pol_mode_mon: 'Monitor', pol_mode_blk: 'Block', pol_enabled: 'Enabled', pol_disabled: 'Disabled',
    pol_edit: 'Edit policy', pol_delete: 'Delete', pol_enable: 'Enable', pol_disable: 'Disable',
    pol_rules: 'Rules', pol_no_rules: 'No rules', pol_add_rule: 'Add rule', pol_edit_rule: 'Edit rule', pol_rule_new: 'New rule',
    pol_rule_label: 'Label', pol_rule_match: 'Match type', pol_rule_pattern: 'Path pattern', pol_rule_action: 'Action', pol_rule_priority: 'Priority',
    pol_act_monitor: 'Monitor', pol_act_allow: 'Allow', pol_act_block: 'Block',
    pol_act_mon: 'Monitor', pol_act_alw: 'Allow', pol_act_blk: 'Block',
    pol_confirm_delete: 'Delete this policy and all its rules?', pol_confirm_delete_rule: 'Delete this rule?',
    pol_saved: 'Policy saved', pol_deleted: 'Policy deleted', pol_rule_saved: 'Rule saved', pol_rule_deleted: 'Rule deleted',
    pol_name_required: 'Policy name is required', pol_pattern_required: 'Path pattern is required', pol_site_required: 'Select a site',
    pol_locked_title: 'Sign in required', pol_locked_msg: 'Sign in to manage policies.',
    th_pol_name: 'Policy', th_pol_mode: 'Mode', th_pol_status: 'Status', th_pol_actions: 'Actions',
    th_rule_priority: 'Priority', th_rule_match: 'Match', th_rule_pattern: 'Pattern', th_rule_action: 'Action', th_rule_status: 'Status', th_rule_actions: 'Actions',
    nav_ratelimit: 'Rate Limiting', rl_title: 'Rate Limiting', rl_new: 'New rule', rl_site_filter: 'Filter by site',
    rl_all_sites: 'All sites', rl_empty: 'No rules yet', rl_add_title: 'Add rule', rl_edit_title: 'Edit rule',
    rl_name: 'Name', rl_site: 'Site', rl_scope: 'Scope', rl_scope_ip: 'IP', rl_scope_key: 'API key',
    rl_scope_hint: 'Scope decides what the counter tracks: the visitor IP or the API key. Monitor mode only measures without blocking.',
    rl_limit: 'Request count', rl_window: 'Window (seconds)', rl_action: 'Action', rl_priority: 'Priority',
    rl_act_monitor: 'Monitor', rl_act_block: 'Block',
    rl_action_hint: 'Default is «Monitor»: violations are recorded without enforcing a block.',
    rl_enabled: 'Enabled', rl_disabled: 'Disabled', rl_edit: 'Edit', rl_delete: 'Delete', rl_enable: 'Enable', rl_disable: 'Disable',
    rl_confirm_delete: 'Delete this rule?', rl_saved: 'Rule saved', rl_deleted: 'Rule deleted',
    rl_name_required: 'Rule name is required', rl_site_required: 'Select a site',
    rl_locked_title: 'Sign in required', rl_locked_msg: 'Sign in to manage rate limits.',
    th_rl_name: 'Rule', th_rl_scope: 'Scope', th_rl_limit: 'Limit / Window', th_rl_action: 'Action', th_rl_status: 'Status', th_rl_actions: 'Actions',
    nav_botguard: 'Bot Detection', bg_title: 'Bot Detection', bg_monitor_badge: 'Monitor mode',
    bg_intro: 'An initial phase that observes suspected automated behaviour in monitor mode only, without blocking. Results are heuristic suspicions (not confirmed facts), built from several combined signals — never User-Agent alone.',
    bg_site_filter: 'Filter by site', bg_all_sites: 'All sites', bg_empty: 'No suspicious results',
    bg_locked_title: 'Sign in required', bg_locked_msg: 'Sign in to view bot detection results.',
    th_bg_time: 'Time', th_bg_site: 'Site', th_bg_ip: 'IP', th_bg_path: 'Path',
    th_bg_score: 'Score', th_bg_level: 'Level', th_bg_reasons: 'Suspicion reasons',
    bg_level_high: 'High', bg_level_medium: 'Medium', bg_level_low: 'Low', bg_level_none: 'None',
    bg_monitored: 'Monitored (no block)',
    bg_note: 'Heuristic — not a confirmed bot',
    sig_missing_user_agent: 'Missing User-Agent',
    sig_automation_marker_in_user_agent: 'Automation marker in User-Agent',
    sig_unusually_short_user_agent: 'Unusually short User-Agent',
    sig_missing_accept_language: 'Missing Accept-Language',
    sig_missing_accept_header: 'Missing Accept',
    sig_generic_accept_header: 'Generic Accept (*/*)',
    sig_sensitive_path_targeted: 'Sensitive path targeted',
    sig_missing_referer_on_sensitive_path: 'Missing Referer on sensitive path',
    sig_high_request_rate: 'High request rate',
    sig_too_regular_intervals: 'Machine-regular intervals',
    nav_acl: 'Access Lists', acl_title: 'Allow & Block Lists', acl_new: 'New rule', acl_site_filter: 'Filter by site',
    acl_all_sites: 'All sites', acl_type_filter: 'Filter by type', acl_all_types: 'All',
    acl_type_allow: 'Allow', acl_type_block: 'Block',
    acl_priority_hint: 'Block rules always take precedence over allow rules. An allow rule exempts only the selected scopes — it never bypasses all protections.',
    acl_empty: 'No rules yet', acl_add_title: 'Add rule', acl_edit_title: 'Edit rule',
    acl_list_type: 'Type', acl_site: 'Site', acl_match_type: 'Match type', acl_value: 'Value',
    acl_match_ip: 'IP', acl_match_cidr: 'CIDR range', acl_match_path: 'Path (prefix)',
    acl_mode: 'Action', acl_mode_monitor: 'Monitor', acl_mode_block: 'Block', acl_priority: 'Priority',
    acl_scope: 'Scopes an allow rule exempts', acl_scope_policies: 'Policies', acl_scope_ratelimit: 'Rate limiting', acl_scope_botguard: 'Bot detection',
    acl_scope_hint: 'Scopes apply to allow rules only. The default (no scopes) exempts nothing: an allow rule never bypasses all protections.',
    acl_description: 'Description (optional)', acl_enabled: 'Enabled', acl_disabled: 'Disabled',
    acl_edit: 'Edit', acl_delete: 'Delete', acl_enable: 'Enable', acl_disable: 'Disable',
    acl_confirm_delete: 'Delete this rule?', acl_saved: 'Rule saved', acl_deleted: 'Rule deleted',
    acl_value_required: 'Value is required', acl_site_required: 'Select a site',
    acl_locked_title: 'Sign in required', acl_locked_msg: 'Sign in to manage access lists.',
    th_acl_type: 'Type', th_acl_match: 'Match', th_acl_value: 'Value', th_acl_site: 'Site', th_acl_mode: 'Action', th_acl_scope: 'Scopes', th_acl_status: 'Status', th_acl_actions: 'Actions'
  }
};

let currentLang = 'ar';
let sysTimer = null;
let liveRefreshTimer = null;
const LIVE_REFRESH_MS = 15000;

function setLang(lang) {
  currentLang = lang;
  const html = document.documentElement;
  html.lang = lang;
  html.dir = lang === 'ar' ? 'rtl' : 'ltr';
  document.getElementById('btn-ar').classList.toggle('active', lang === 'ar');
  document.getElementById('btn-en').classList.toggle('active', lang === 'en');
  const dict = i18n[lang];
  document.querySelectorAll('[data-i18n]').forEach(el => {
    if (el.tagName === 'OPTION') return;
    const k = el.getAttribute('data-i18n');
    if (dict[k]) el.textContent = dict[k];
  });
  fillChannelTypeOptions();
  document.querySelectorAll('[data-i18n-placeholder]').forEach(el => {
    const k = el.getAttribute('data-i18n-placeholder');
    if (dict[k]) el.placeholder = dict[k];
  });
  const active = document.querySelector('.nav-link.active');
  if (active) {
    const nav = active.getAttribute('data-nav');
    document.getElementById('pageTitle').textContent = titles[nav]?.[lang] || nav;
  }
  if (!isSignedIn()) {
    document.getElementById('authLabel').textContent = dict.guest;
    document.getElementById('authRole').textContent = dict.not_signed;
  } else {
    document.getElementById('authRole').textContent = dict.signed_in;
  }
}

function showToast(msg, type = 'ok') {
  const area = document.getElementById('toastArea');
  const t = document.createElement('div');
  t.className = 'toast ' + type;
  t.textContent = msg;
  area.appendChild(t);
  setTimeout(() => t.remove(), 3500);
}

function authHeaders() {
  const h = {};
  const token = localStorage.getItem('token') || sessionStorage.getItem('demoToken');
  if (token) h['Authorization'] = 'Bearer ' + token;
  return h;
}

async function ensureDemoToken(force) {
  if (isSignedIn() || localStorage.getItem('token')) return;
  if (!force && sessionStorage.getItem('demoReady')) return;
  try {
    const res = await fetch('/api/auth/demo', { method: 'POST' });
    if (res.ok) sessionStorage.setItem('demoReady', '1');
  } catch (_) {}
}

async function authedFetch(url, options) {
  options = options || {};
  await ensureDemoToken(false);
  const headers = { ...(options.headers || {}), ...authHeaders() };
  let res = await fetch(url, { ...options, headers });
  if (res.status === 401 && !isSignedIn()) {
    await ensureDemoToken(true);
    const retryHeaders = { ...(options.headers || {}), ...authHeaders() };
    res = await fetch(url, { ...options, headers: retryHeaders });
  }
  return res;
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function t(key) {
  return (i18n[currentLang] && i18n[currentLang][key]) || key;
}

function fmtTime(s) {
  if (!s) return '—';
  return String(s).replace('T', ' ').slice(0, 16);
}

function riskLabel(score, level) {
  const s = Number(score) || 0;
  const lv = (level || '').toLowerCase();
  if (lv.includes('critical') || s >= 85) return currentLang === 'ar' ? 'حرج' : 'Critical';
  if (lv.includes('high') || s >= 70) return currentLang === 'ar' ? 'عالٍ' : 'High';
  if (lv.includes('medium') || s >= 40) return currentLang === 'ar' ? 'متوسط' : 'Medium';
  if (lv.includes('spam')) return currentLang === 'ar' ? 'سبام' : 'Spam';
  if (lv.includes('phish')) return currentLang === 'ar' ? 'تصيّد' : 'Phishing';
  return currentLang === 'ar' ? 'منخفض' : 'Low';
}

function localizeScanReason(text) {
  const s = String(text == null ? '' : text);
  if (currentLang !== 'ar' || !s) return s;
  const rules = [
    [/^Matches suspicious domain pattern:\s*(.*)$/i, 'يطابق نطاقاً مشبوهاً: $1'],
    [/^Non-HTTPS/i, 'اتصال غير مشفّر (ليس HTTPS)'],
    [/^Contains @ symbol/i, 'يحتوي رمز @ (تحويل محتمل للتصيّد)'],
    [/^Contains IP address/i, 'يستخدم عنوان IP بدل اسم الموقع'],
    [/^Unusually long URL/i, 'رابط طويل بشكل غير معتاد']
  ];
  for (const [re, ar] of rules) {
    const m = s.match(re);
    if (m) return ar.replace('$1', m[1] || '');
  }
  return s;
}

function classLabel(value) {
  const v = String(value || '').toLowerCase();
  if (!v) return '—';
  if (currentLang !== 'ar') return value;
  if (v.includes('phish')) return 'تصيّد';
  if (v.includes('spam')) return 'سبام';
  if (v.includes('urgent')) return 'استعجال';
  if (v.includes('safe') || v.includes('ham')) return 'سليم';
  return value;
}

function chipClass(score, level) {
  const s = Number(score) || 0;
  const lv = (level || '').toLowerCase();
  if (lv.includes('phish') || s >= 70 || lv.includes('critical') || lv.includes('high')) return 'chip-critical';
  if (lv.includes('spam') || s >= 40 || lv.includes('medium')) return 'chip-medium';
  return 'chip-low';
}

function renderResult(box, title, score, level, rows, lists) {
  if (!box) return;
  const chip = `<span class="chip ${chipClass(score, level)}">${esc(riskLabel(score, level))} · ${esc(score)}</span>`;
  let kv = '<div class="kv-grid">';
  (rows || []).forEach(([k, v]) => {
    const display = (v === null || v === undefined || v === '') ? '—' : v;
    kv += `<div class="kv"><div class="k">${esc(k)}</div><div class="v">${esc(display)}</div></div>`;
  });
  kv += '</div>';
  let extra = '';
  (lists || []).forEach(([label, items]) => {
    if (!items || !items.length) return;
    extra += `<div style="margin-top:14px"><div style="font-size:0.8rem;font-weight:600;color:#FCA5A5;margin-bottom:8px">${esc(label)}</div><ul class="issue-list">`;
    items.forEach(it => { extra += `<li>${typeof it === 'string' ? esc(it) : esc(JSON.stringify(it))}</li>`; });
    extra += '</ul></div>';
  });
  if (!extra && Number(score) >= 40) {
    extra = `<div style="margin-top:12px;font-size:0.84rem;color:var(--text-muted)">${currentLang === 'ar' ? 'تم رصد مخاطر — راجع التفاصيل أعلاه.' : 'Risk detected — see summary above.'}</div>`;
  }
  box.innerHTML = `<div class="result-head"><strong>${esc(title)}</strong>${chip}</div><div class="result-body">${kv}${extra}</div>`;
  box.classList.add('show');
  setTimeout(() => {
    try { box.scrollIntoView({ behavior: 'smooth', block: 'nearest' }); } catch (_) {}
  }, 80);
}

function closeSidebar() {
  const sb = document.getElementById('sidebar');
  sb.classList.remove('open');
  if (window.innerWidth <= 900) sb.classList.add('closed');
  document.getElementById('overlay').classList.remove('show');
}

function openSidebar() {
  const sb = document.getElementById('sidebar');
  sb.classList.remove('closed');
  sb.classList.add('open');
  if (window.innerWidth <= 900) document.getElementById('overlay').classList.add('show');
}

function toggleSidebar() {
  const sb = document.getElementById('sidebar');
  if (window.innerWidth <= 900) {
    if (sb.classList.contains('open')) closeSidebar();
    else openSidebar();
  } else {
    sb.classList.toggle('closed');
    document.getElementById('main').classList.toggle('full', sb.classList.contains('closed'));
  }
}

function showView(target) {
  document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
  const view = document.getElementById('view-' + target);
  if (view) view.classList.add('active');
  document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));
  const link = document.querySelector(`.nav-link[data-nav="${target}"]`);
  if (link) link.classList.add('active');
  document.getElementById('pageTitle').textContent = titles[target]?.[currentLang] || target;
  if (window.innerWidth <= 900) closeSidebar();

  if (target !== 'sysguard' && sysTimer) {
    clearInterval(sysTimer);
    sysTimer = null;
    const streamBtn = document.getElementById('sgStream');
    if (streamBtn) streamBtn.textContent = '▶ ' + i18n[currentLang].sys_stream;
  }

  // Near-live alerts/overview: poll only while those views are active.
  stopLiveRefresh();
  if (target === 'overview' || target === 'alerts') {
    startLiveRefresh(target);
  }

  if (target === 'overview') loadOverview();
  if (target === 'alerts') loadAlerts();
  if (target === 'history') loadHistory();
  if (target === 'sites') loadSites();
  if (target === 'events') loadEvents();
  if (target === 'notifications') loadNotifications();
  if (target === 'policies') loadPoliciesView();
  if (target === 'ratelimit') loadRateLimitsView();
  if (target === 'botguard') loadBotGuardView();
  if (target === 'acl') loadAclView();
  if (target === 'sysguard') fetchSysStatus();
  if (target === 'camguard') loadCamHealth();
}

document.querySelectorAll('.nav-link[data-nav]').forEach(el => {
  el.addEventListener('click', e => {
    e.preventDefault();
    showView(el.getAttribute('data-nav'));
  });
});
document.getElementById('toggleSidebar').addEventListener('click', toggleSidebar);
document.getElementById('overlay')?.addEventListener('click', closeSidebar);
document.getElementById('btn-ar')?.addEventListener('click', () => setLang('ar'));
document.getElementById('btn-en')?.addEventListener('click', () => setLang('en'));
document.querySelectorAll('.module-tile[data-view]').forEach(el => {
  el.addEventListener('click', () => showView(el.getAttribute('data-view')));
});
document.getElementById('overviewSysBtn')?.addEventListener('click', () => {
  showView('sysguard');
  fetchSysStatus();
});
document.getElementById('refreshBtn').addEventListener('click', () => {
  const active = document.querySelector('.nav-link.active')?.getAttribute('data-nav') || 'overview';
  showView(active);
  showToast(currentLang === 'ar' ? 'تم التحديث' : 'Refreshed', 'ok');
});

function setLoggedIn(user) {
  document.querySelectorAll('.guest-only').forEach(el => el.classList.add('hidden'));
  document.querySelectorAll('.auth-only').forEach(el => el.classList.remove('hidden'));
  document.getElementById('authDot').classList.add('on');
  document.getElementById('authDot').classList.remove('off');
  document.getElementById('authLabel').textContent = user?.username || user?.email || 'User';
  document.getElementById('authRole').textContent = i18n[currentLang].signed_in;
  document.getElementById('userAvatar').textContent = (user?.username || user?.email || 'U')[0].toUpperCase();
}
function setGuest() {
  document.querySelectorAll('.guest-only').forEach(el => el.classList.remove('hidden'));
  document.querySelectorAll('.auth-only').forEach(el => el.classList.add('hidden'));
  document.getElementById('authDot').classList.remove('on');
  document.getElementById('authDot').classList.add('off');
  document.getElementById('authLabel').textContent = i18n[currentLang].guest;
  document.getElementById('authRole').textContent = i18n[currentLang].not_signed;
  document.getElementById('userAvatar').textContent = currentLang === 'ar' ? 'ز' : 'G';
}

document.getElementById('logoutBtn')?.addEventListener('click', async () => {
  try { await fetch('/api/auth/logout', { method: 'POST' }); } catch (_) {}
  localStorage.removeItem('token');
  localStorage.removeItem('user');
  sessionStorage.removeItem('demoToken');
  sessionStorage.removeItem('demoReady');
  setGuest();
  window.location.href = 'login.html';
});

async function loadOverview() {
  try {
    const res = await fetch('/api/dashboard/summary', { headers: authHeaders() });
    if (!res.ok) throw new Error('summary');
    const data = await res.json();

    const scans = data.scans || {};
    const alerts = data.alerts || {};
    const scans24 = scans.last_24h ?? data.scans_24h ?? data.total_scans ?? scans.total ?? 0;
    const critical = scans.critical ?? data.critical_scans ?? data.critical ?? 0;
    const high = scans.high_risk ?? data.high_risk_scans ?? data.high ?? 0;
    const unread = alerts.unread ?? data.unread_alerts ?? data.unread ?? 0;

    document.getElementById('statScans').textContent = scans24;
    document.getElementById('statCritical').textContent = critical;
    document.getElementById('statHigh').textContent = high;
    document.getElementById('statUnread').textContent = unread;
    updateAlertsBadge(unread);

    const modWrap = document.getElementById('overviewModules');
    const byMod = data.by_module || [];
    if (modWrap) {
      if (!byMod.length) {
        modWrap.className = 'empty-state';
        modWrap.innerHTML = `<strong>${currentLang === 'ar' ? 'لا توجد فحوصات بعد' : 'No scans yet'}</strong><span>${currentLang === 'ar' ? 'ابدأ من الوحدات أعلاه.' : 'Start from the modules above.'}</span>`;
      } else {
        modWrap.className = '';
        modWrap.innerHTML = byMod.map(m => {
          const name = (m.module || '').toString();
          const label = name ? name.charAt(0).toUpperCase() + name.slice(1) : '—';
          const count = m.scan_count ?? m.count ?? 0;
          const avg = Math.round(Number(m.avg_risk ?? m.max_risk ?? 0));
          const riskClass = avg >= 70 ? 'danger' : avg >= 40 ? 'warning' : 'ok';
          return `<div style="display:flex;justify-content:space-between;align-items:center;padding:8px 0;border-bottom:1px solid var(--border);gap:10px">
            <div style="font-weight:600">${esc(label)}</div>
            <div style="display:flex;gap:10px;align-items:center;font-size:0.85rem;color:var(--text-muted)">
              <span>${count} ${currentLang === 'ar' ? 'فحص' : 'scans'}</span>
              <span class="risk-chip ${riskClass}" style="min-width:42px;text-align:center">${avg}</span>
            </div>
          </div>`;
        }).join('');
      }
    }

    const scansWrap = document.getElementById('overviewScans');
    const recentScans = data.recent_scans || [];
    if (scansWrap) {
      if (!recentScans.length) {
        scansWrap.className = 'empty-state';
        scansWrap.textContent = i18n[currentLang].no_scans;
      } else {
        scansWrap.className = 'overflow-x';
        scansWrap.innerHTML = `<table class="data-table"><thead><tr>
          <th>${currentLang === 'ar' ? 'الوحدة' : 'Module'}</th>
          <th>${currentLang === 'ar' ? 'الهدف' : 'Target'}</th>
          <th>${currentLang === 'ar' ? 'المخاطر' : 'Risk'}</th>
          <th>${currentLang === 'ar' ? 'الوقت' : 'Time'}</th>
        </tr></thead><tbody>${
          recentScans.slice(0, 8).map(s => {
            const risk = Number(s.risk_score ?? 0);
            const rc = risk >= 70 ? 'danger' : risk >= 40 ? 'warning' : 'ok';
            return `<tr>
              <td>${esc(s.module || '')}</td>
              <td>${esc(s.target || s.filename || '—')}</td>
              <td><span class="risk-chip ${rc}">${esc(String(s.risk_score ?? '—'))}</span></td>
              <td style="white-space:nowrap;font-size:0.8rem">${esc((s.created_at || '').replace('T', ' ').slice(0, 19))}</td>
            </tr>`;
          }).join('')
        }</tbody></table>`;
      }
    }

    const alertsWrap = document.getElementById('overviewAlerts');
    const recentAlerts = data.recent_alerts || [];
    if (alertsWrap) {
      if (!recentAlerts.length) {
        alertsWrap.className = 'empty-state';
        alertsWrap.textContent = i18n[currentLang].no_alerts;
      } else {
        alertsWrap.className = 'overflow-x';
        alertsWrap.innerHTML = `<table class="data-table"><thead><tr>
          <th>${currentLang === 'ar' ? 'المصدر' : 'Source'}</th>
          <th>${currentLang === 'ar' ? 'الشدة' : 'Severity'}</th>
          <th>${currentLang === 'ar' ? 'العنوان' : 'Title'}</th>
          <th>${currentLang === 'ar' ? 'الوقت' : 'Time'}</th>
        </tr></thead><tbody>${
          recentAlerts.slice(0, 8).map(a => `<tr>
            <td>${esc(a.source || '')}</td>
            <td>${esc(a.severity || '')}</td>
            <td>${esc(a.title || a.message || '')}</td>
            <td style="white-space:nowrap;font-size:0.8rem">${esc((a.created_at || '').replace('T', ' ').slice(0, 19))}</td>
          </tr>`).join('')
        }</tbody></table>`;
      }
    }
  } catch (err) {
    console.warn('loadOverview failed', err);
  }
  try { if (typeof fetchSysStatus === 'function') fetchSysStatus(); } catch (e) {}
}


function stopLiveRefresh() {
  if (liveRefreshTimer) {
    clearInterval(liveRefreshTimer);
    liveRefreshTimer = null;
  }
}

function startLiveRefresh(view) {
  stopLiveRefresh();
  if (view !== 'overview' && view !== 'alerts') return;
  liveRefreshTimer = setInterval(() => {
    const active = document.querySelector('.nav-link.active')?.getAttribute('data-nav');
    if (active === 'overview') {
      loadOverview();
    } else if (active === 'alerts') {
      loadAlerts();
      // Keep badge in sync even when only the alerts view is open.
      loadOverview();
    } else {
      stopLiveRefresh();
    }
  }, LIVE_REFRESH_MS);
}

function updateAlertsBadge(n) {

  const b = document.getElementById('alertsBadge');
  if (n > 0) b.classList.add('show'); else b.classList.remove('show');
}

async function loadAlerts() {
  const wrap = document.getElementById('alertsTableWrap');
  if (!wrap) return;
  try {
    const unreadOnly = !!document.getElementById('alertUnreadOnly')?.checked;
    const params = new URLSearchParams();
    if (unreadOnly) {
      // Preferred server filter; client-side filter below remains as fallback.
      params.set('unread', '1');
      params.set('is_read', 'false');
    }
    const qs = params.toString();
    const res = await fetch('/api/alerts' + (qs ? ('?' + qs) : ''), { headers: authHeaders() });
    if (!res.ok) throw new Error();
    const data = await res.json();
    let items = data.alerts || data.items || data || [];
    if (!Array.isArray(items)) items = [];
    if (unreadOnly) {
      items = items.filter(a => a && (a.is_read === false || a.is_read === 0 || a.is_read == null));
    }
    // Refresh badge from the unfiltered unread count when the API provides it.
    if (typeof data.unread === 'number') {
      updateAlertsBadge(data.unread);
      const stat = document.getElementById('statUnread');
      if (stat) stat.textContent = data.unread;
    }
    if (!items.length) {
      wrap.className = 'empty-state';
      wrap.textContent = i18n[currentLang].no_alerts;
      return;
    }
    const thSource = currentLang === 'ar' ? 'المصدر' : 'Source';
    const thSev = currentLang === 'ar' ? 'الشدة' : 'Severity';
    const thTitle = currentLang === 'ar' ? 'العنوان' : 'Title';
    const thTime = currentLang === 'ar' ? 'الوقت' : 'Time';
    wrap.className = 'overflow-x';
    wrap.innerHTML = `<table class="data-table"><thead><tr><th>${thSource}</th><th>${thSev}</th><th>${thTitle}</th><th>${thTime}</th></tr></thead><tbody>${
      items.slice(0, 50).map(a => `<tr><td>${esc(a.source||'')}</td><td>${esc(a.severity||'')}</td><td>${esc(a.title||a.message||'')}</td><td>${esc(a.created_at||a.time||'')}</td></tr>`).join('')
    }</tbody></table>`;
  } catch {
    wrap.className = 'empty-state';
    wrap.textContent = i18n[currentLang].no_alerts;
  }
}

async function loadHistory() {
  const wrap = document.getElementById('historyTableWrap');
  try {
    let url = '/api/scans?per_page=50';
    const mod = document.getElementById('scanModuleFilter')?.value;
    const minR = document.getElementById('scanMinRisk')?.value;
    if (mod) url += '&module=' + encodeURIComponent(mod);
    if (minR) url += '&min_risk=' + encodeURIComponent(minR);
    const res = await fetch(url, { headers: authHeaders() });
    if (!res.ok) throw new Error();
    const data = await res.json();
    const items = data.scans || data.items || data || [];
    if (!items.length) {
      wrap.className = 'empty-state';
      wrap.textContent = i18n[currentLang].no_scans;
      return;
    }
    wrap.className = 'overflow-x';
    wrap.innerHTML = `<table class="data-table"><thead><tr><th>Module</th><th>Target</th><th>Risk</th><th>Time</th></tr></thead><tbody>${
      items.slice(0, 50).map(s => `<tr><td>${esc(s.module||'')}</td><td>${esc(s.target||s.filename||'')}</td><td>${esc(s.risk_score??'')}</td><td>${esc(s.created_at||'')}</td></tr>`).join('')
    }</tbody></table>`;
  } catch {
    wrap.className = 'empty-state';
    wrap.textContent = i18n[currentLang].no_scans;
  }
}

document.getElementById('scanModuleFilter')?.addEventListener('change', loadHistory);
document.getElementById('scanMinRisk')?.addEventListener('change', loadHistory);
document.getElementById('alertUnreadOnly')?.addEventListener('change', loadAlerts);

// ===== Sites & API Keys =====
let editingSiteId = null;
let currentKeysSiteId = null;

function statusChip(isActive) {
  return '<span class="chip ' + (isActive ? 'chip-low' : 'chip-high') + '">'
    + (isActive ? t('active') : t('inactive')) + '</span>';
}

async function loadSites() {
  const wrap = document.getElementById('sitesTableWrap');
  if (!wrap) return;
  if (!isSignedIn()) {
    wrap.className = 'empty-state';
    wrap.innerHTML = '<strong>' + esc(t('sites_locked_title')) + '</strong>' + esc(t('sites_locked_msg'));
    return;
  }
  try {
    const res = await fetch('/api/sites', { headers: authHeaders() });
    if (!res.ok) throw new Error();
    const data = await res.json();
    const items = data.sites || [];
    if (!items.length) {
      wrap.className = 'empty-state';
      wrap.textContent = t('sites_empty');
      return;
    }
    wrap.className = 'overflow-x';
    wrap.innerHTML = `<table class="data-table"><thead><tr>
        <th>${t('th_name')}</th><th>${t('th_domain')}</th><th>${t('th_status')}</th><th>${t('th_created')}</th><th></th>
      </tr></thead><tbody>${items.map(s => `<tr>
        <td>${esc(s.name)}</td>
        <td>${esc(s.domain || '—')}</td>
        <td>${statusChip(s.is_active)}</td>
        <td>${esc(fmtTime(s.created_at))}</td>
        <td style="white-space:nowrap;text-align:end">
          <button type="button" class="btn btn-sm btn-ghost" data-act="keys" data-id="${s.id}">${t('manage_keys')}</button>
          <button type="button" class="btn btn-sm btn-ghost" data-act="edit" data-id="${s.id}">${t('edit')}</button>
          <button type="button" class="btn btn-sm btn-ghost" data-act="del" data-id="${s.id}">${t('delete')}</button>
        </td></tr>`).join('')}</tbody></table>`;
    wrap.querySelectorAll('button[data-act]').forEach(btn => {
      const id = Number(btn.getAttribute('data-id'));
      const site = items.find(x => x.id === id);
      btn.addEventListener('click', () => {
        const act = btn.getAttribute('data-act');
        if (act === 'keys') openKeys(id, site ? site.name : ('#' + id));
        else if (act === 'edit') openSiteForm(site);
        else if (act === 'del') deleteSite(id, site ? site.name : ('#' + id));
      });
    });
  } catch {
    wrap.className = 'empty-state';
    wrap.textContent = t('sites_empty');
  }
}

function openSiteForm(site) {
  editingSiteId = site ? site.id : null;
  document.getElementById('siteFormTitle').textContent = site ? t('site_edit') : t('site_new');
  document.getElementById('siteNameInput').value = site ? (site.name || '') : '';
  document.getElementById('siteDomainInput').value = site ? (site.domain || '') : '';
  document.getElementById('siteFormCard').style.display = '';
  document.getElementById('siteNameInput').focus();
}

function closeSiteForm() {
  document.getElementById('siteFormCard').style.display = 'none';
  editingSiteId = null;
}

async function saveSite() {
  const name = document.getElementById('siteNameInput').value.trim();
  const domain = document.getElementById('siteDomainInput').value.trim();
  if (!name) { showToast(t('site_name_required'), 'warn'); return; }
  const btn = document.getElementById('siteSaveBtn');
  btn.disabled = true;
  try {
    const url = editingSiteId ? '/api/sites/' + editingSiteId : '/api/sites';
    const method = editingSiteId ? 'PATCH' : 'POST';
    const res = await fetch(url, {
      method,
      headers: { ...authHeaders(), 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, domain })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || t('err_generic'));
    closeSiteForm();
    await loadSites();
    showToast(t('site_saved'), 'ok');
  } catch (e) {
    showToast(e.message || t('err_generic'), 'err');
  } finally {
    btn.disabled = false;
  }
}

async function deleteSite(id, name) {
  if (!confirm(t('confirm_delete_site') + '  (' + name + ')')) return;
  try {
    const res = await fetch('/api/sites/' + id, { method: 'DELETE', headers: authHeaders() });
    if (!res.ok) throw new Error();
    if (currentKeysSiteId === id) closeKeys();
    await loadSites();
    showToast(t('site_deleted'), 'ok');
  } catch {
    showToast(t('err_generic'), 'err');
  }
}

async function openKeys(siteId, siteName) {
  currentKeysSiteId = siteId;
  document.getElementById('siteKeysName').textContent = siteName;
  document.getElementById('siteKeysCard').style.display = '';
  hideSecret();
  await loadKeys();
}

function closeKeys() {
  document.getElementById('siteKeysCard').style.display = 'none';
  document.getElementById('keysTableWrap').className = 'empty-state';
  document.getElementById('keysTableWrap').textContent = t('keys_empty');
  currentKeysSiteId = null;
  hideSecret();
}

async function loadKeys() {
  const wrap = document.getElementById('keysTableWrap');
  if (!currentKeysSiteId) return;
  try {
    const res = await fetch('/api/sites/' + currentKeysSiteId + '/keys', { headers: authHeaders() });
    if (!res.ok) throw new Error();
    const data = await res.json();
    const items = data.keys || [];
    if (!items.length) {
      wrap.className = 'empty-state';
      wrap.textContent = t('keys_empty');
      return;
    }
    wrap.className = 'overflow-x';
    wrap.innerHTML = `<table class="data-table"><thead><tr>
        <th>${t('th_key_name')}</th><th>${t('th_prefix')}</th><th>${t('th_status')}</th><th>${t('th_created')}</th><th>${t('th_last_used')}</th><th></th>
      </tr></thead><tbody>${items.map(k => `<tr>
        <td>${esc(k.name)}</td>
        <td><code>${esc(k.key_prefix)}…</code></td>
        <td>${statusChip(k.is_active)}</td>
        <td>${esc(fmtTime(k.created_at))}</td>
        <td>${esc(fmtTime(k.last_used_at))}</td>
        <td style="white-space:nowrap;text-align:end">${k.is_active
          ? `<button type="button" class="btn btn-sm btn-ghost" data-act="rotate" data-id="${k.id}">${t('key_rotate')}</button>
             <button type="button" class="btn btn-sm btn-ghost" data-act="revoke" data-id="${k.id}">${t('key_revoke')}</button>`
          : '<span style="color:var(--text-muted);font-size:0.78rem">—</span>'}</td>
      </tr>`).join('')}</tbody></table>`;
    wrap.querySelectorAll('button[data-act]').forEach(btn => {
      const id = Number(btn.getAttribute('data-id'));
      btn.addEventListener('click', () => {
        if (btn.getAttribute('data-act') === 'revoke') revokeKey(id);
        else rotateKey(id);
      });
    });
  } catch {
    wrap.className = 'empty-state';
    wrap.textContent = t('keys_empty');
  }
}

function showSecret(raw) {
  const box = document.getElementById('keySecretBox');
  if (!box) return;
  box.innerHTML = `<div class="result-head"><strong>${t('secret_title')}</strong><span class="chip chip-medium">${t('secret_once')}</span></div>
    <div class="result-body">
      <div class="kv"><div class="k">${t('secret_warn')}</div><div class="v" style="word-break:break-all"><code>${esc(raw)}</code></div></div>
      <button type="button" class="btn btn-sm" id="secretCopyBtn" style="margin-top:12px">${t('secret_copy')}</button>
    </div>`;
  box.classList.add('show');
  document.getElementById('secretCopyBtn')?.addEventListener('click', () => {
    if (navigator.clipboard) {
      navigator.clipboard.writeText(raw).then(() => showToast(t('copied'), 'ok')).catch(() => {});
    }
  });
}

function hideSecret() {
  const box = document.getElementById('keySecretBox');
  if (!box) return;
  box.classList.remove('show');
  box.innerHTML = '';
}

async function createKey() {
  if (!currentKeysSiteId) return;
  const name = (document.getElementById('keyNameInput')?.value || 'default').trim() || 'default';
  const btn = document.getElementById('keyNewBtn');
  btn.disabled = true;
  try {
    const res = await fetch('/api/sites/' + currentKeysSiteId + '/keys', {
      method: 'POST',
      headers: { ...authHeaders(), 'Content-Type': 'application/json' },
      body: JSON.stringify({ name })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || t('err_generic'));
    showSecret(data.key);
    await loadKeys();
    showToast(t('key_created'), 'ok');
  } catch (e) {
    showToast(e.message || t('err_generic'), 'err');
  } finally {
    btn.disabled = false;
  }
}

async function revokeKey(id) {
  if (!confirm(t('confirm_revoke_key'))) return;
  try {
    const res = await fetch('/api/keys/' + id + '/revoke', { method: 'POST', headers: authHeaders() });
    if (!res.ok) throw new Error();
    await loadKeys();
    showToast(t('key_revoked_msg'), 'ok');
  } catch {
    showToast(t('err_generic'), 'err');
  }
}

async function rotateKey(id) {
  if (!confirm(t('confirm_rotate_key'))) return;
  try {
    const res = await fetch('/api/keys/' + id + '/rotate', { method: 'POST', headers: authHeaders() });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || t('err_generic'));
    showSecret(data.key);
    await loadKeys();
    showToast(t('key_rotated_msg'), 'ok');
  } catch (e) {
    showToast(e.message || t('err_generic'), 'err');
  }
}

document.getElementById('siteNewBtn')?.addEventListener('click', () => openSiteForm(null));
document.getElementById('siteFormCancel')?.addEventListener('click', closeSiteForm);
document.getElementById('siteSaveBtn')?.addEventListener('click', saveSite);
document.getElementById('siteKeysClose')?.addEventListener('click', closeKeys);
document.getElementById('keyNewBtn')?.addEventListener('click', createKey);

// ===== Security Events =====
let evPage = 1;
let evPages = 1;
const EV_PER_PAGE = 25;

const DECISION_LABELS = {
  allow: { ar: 'سماح', en: 'Allow' },
  deny: { ar: 'منع', en: 'Deny' },
  challenge: { ar: 'تحدٍ', en: 'Challenge' },
  suspicious: { ar: 'مشبوه', en: 'Suspicious' }
};
const ACTION_LABELS = {
  allowed: { ar: 'سُمح', en: 'Allowed' },
  rejected: { ar: 'رُفض', en: 'Rejected' },
  monitored: { ar: 'مراقبة', en: 'Monitored' },
  blocked: { ar: 'حُجب', en: 'Blocked' }
};

function evLabel(map, key) {
  if (!key) return '—';
  const m = map[key];
  return m ? (currentLang === 'ar' ? m.ar : m.en) : key;
}

function decisionChip(d) {
  const cls = d === 'allow' ? 'chip-low' : (d === 'deny' ? 'chip-critical' : 'chip-medium');
  return '<span class="chip ' + cls + '">' + esc(evLabel(DECISION_LABELS, d)) + '</span>';
}

async function loadEventSiteOptions() {
  const sel = document.getElementById('evSiteFilter');
  if (!sel) return;
  const cur = sel.value;
  try {
    const res = await fetch('/api/sites', { headers: authHeaders() });
    if (!res.ok) return;
    const data = await res.json();
    const items = data.sites || [];
    sel.innerHTML = '<option value="">' + esc(t('ev_all_sites')) + '</option>'
      + items.map(s => '<option value="' + s.id + '">' + esc(s.name) + '</option>').join('');
    sel.value = cur;
  } catch { /* ignore */ }
}

async function loadEvents() {
  const wrap = document.getElementById('eventsTableWrap');
  if (!wrap) return;
  if (!isSignedIn()) {
    wrap.className = 'empty-state';
    wrap.innerHTML = '<strong>' + esc(t('events_locked_title')) + '</strong> ' + esc(t('events_locked_msg'));
    return;
  }
  await loadEventSiteOptions();

  const params = new URLSearchParams();
  params.set('page', evPage);
  params.set('per_page', EV_PER_PAGE);
  const site = document.getElementById('evSiteFilter').value;
  const type = document.getElementById('evTypeFilter').value.trim();
  const decision = document.getElementById('evDecisionFilter').value;
  const path = document.getElementById('evPathFilter').value.trim();
  const from = document.getElementById('evFromFilter').value;
  const to = document.getElementById('evToFilter').value;
  if (site) params.set('site_id', site);
  if (type) params.set('event_type', type);
  if (decision) params.set('decision', decision);
  if (path) params.set('path', path);
  if (from) params.set('date_from', from);
  if (to) params.set('date_to', to);

  try {
    const res = await fetch('/api/events?' + params.toString(), { headers: authHeaders() });
    if (!res.ok) throw new Error();
    const data = await res.json();
    const items = data.events || [];
    evPages = data.pages || 1;
    const info = document.getElementById('evPageInfo');
    if (info) {
      info.textContent = t('ev_page_info')
        .replace('{page}', data.page || 1)
        .replace('{pages}', evPages)
        .replace('{total}', data.total || 0);
    }
    const prev = document.getElementById('evPrevBtn');
    const next = document.getElementById('evNextBtn');
    if (prev) prev.disabled = evPage <= 1;
    if (next) next.disabled = evPage >= evPages;

    if (!items.length) {
      wrap.className = 'empty-state';
      wrap.textContent = t('events_empty');
      return;
    }
    wrap.className = 'overflow-x';
    wrap.innerHTML = `<table class="data-table"><thead><tr>
        <th>${t('th_time')}</th><th>${t('th_site')}</th><th>${t('th_type')}</th>
        <th>${t('th_ip')}</th><th>${t('th_path')}</th><th>${t('th_decision')}</th>
        <th>${t('th_action')}</th><th>${t('th_confidence')}</th>
      </tr></thead><tbody>${items.map(ev => `<tr>
        <td>${esc(fmtTime(ev.created_at))}</td>
        <td>${esc(ev.site_id == null ? '—' : ev.site_id)}</td>
        <td>${esc(ev.event_type)}${ev.threat_type ? ' · ' + esc(ev.threat_type) : ''}</td>
        <td>${esc(ev.ip_address || '—')}</td>
        <td><code>${esc((ev.method ? ev.method + ' ' : '') + (ev.path || '—'))}</code></td>
        <td>${decisionChip(ev.decision)}</td>
        <td>${esc(evLabel(ACTION_LABELS, ev.action_taken))}</td>
        <td>${ev.confidence == null ? '—' : esc(ev.confidence)}</td>
      </tr>`).join('')}</tbody></table>`;
  } catch {
    wrap.className = 'empty-state';
    wrap.textContent = t('events_empty');
  }
}

document.getElementById('evApplyBtn')?.addEventListener('click', () => { evPage = 1; loadEvents(); });
document.getElementById('evResetBtn')?.addEventListener('click', () => {
  ['evTypeFilter', 'evPathFilter', 'evFromFilter', 'evToFilter'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.value = '';
  });
  const s = document.getElementById('evSiteFilter'); if (s) s.value = '';
  const d = document.getElementById('evDecisionFilter'); if (d) d.value = '';
  evPage = 1;
  loadEvents();
});
document.getElementById('evPrevBtn')?.addEventListener('click', () => { if (evPage > 1) { evPage--; loadEvents(); } });
document.getElementById('evNextBtn')?.addEventListener('click', () => { if (evPage < evPages) { evPage++; loadEvents(); } });

// ===== Notification Channels =====
let nlPage = 1;
let nlPages = 1;
let chEditingId = null;
const NL_PER_PAGE = 25;

const CH_TYPE_VALUES = ['email', 'slack', 'telegram'];
const CH_TYPE_ALIASES = {
  email: 'email', slack: 'slack', telegram: 'telegram',
  Email: 'email', Slack: 'slack', Telegram: 'telegram',
  'بريد': 'email', 'سلاك': 'slack', 'تيليجرام': 'telegram'
};
const CH_FIELDS = {
  email: [['to_address', 'cfgEmailTo', false], ['smtp_host', 'cfgSmtpHost', false], ['smtp_password', 'cfgSmtpPass', true]],
  slack: [['webhook_url', 'cfgSlackWebhook', true]],
  telegram: [['bot_token', 'cfgTgToken', true], ['chat_id', 'cfgTgChat', false]]
};

const NL_STATUS_LABELS = {
  sent: { ar: 'أُرسل', en: 'Sent' },
  failed: { ar: 'فشل', en: 'Failed' },
  aggregated: { ar: 'مُجمّع', en: 'Aggregated' },
  skipped: { ar: 'متخطّى', en: 'Skipped' },
  test: { ar: 'اختبار', en: 'Test' }
};

function fillChannelTypeOptions() {
  const sel = document.getElementById('chTypeInput');
  if (!sel) return;
  const current = channelTypeValue();
  sel.innerHTML = CH_TYPE_VALUES.map(function (type) {
    return '<option value="' + type + '">' + esc(t('ch_type_' + type)) + '</option>';
  }).join('');
  sel.value = CH_TYPE_VALUES.indexOf(current) >= 0 ? current : 'email';
}

function channelTypeValue() {
  const sel = document.getElementById('chTypeInput');
  if (!sel) return 'email';
  const opt = sel.options[sel.selectedIndex];
  const attr = opt ? String(opt.getAttribute('value') || '').trim().toLowerCase() : '';
  if (attr === 'email' || attr === 'slack' || attr === 'telegram') return attr;
  const raw = String(sel.value || '').trim().toLowerCase();
  if (raw === 'email' || raw === 'slack' || raw === 'telegram') return raw;
  const label = String((opt && opt.textContent) || '').trim();
  const aliased = CH_TYPE_ALIASES[label] || CH_TYPE_ALIASES[label.toLowerCase()];
  if (aliased) return aliased;
  return CH_TYPE_VALUES[sel.selectedIndex] || 'email';
}

function channelTypeLabel(type) {
  const key = 'ch_type_' + String(type || '').toLowerCase();
  return t(key) !== key ? t(key) : String(type || '—');
}

function toggleCfgGroups() {
  const type = channelTypeValue();
  document.querySelectorAll('.cfg-group').forEach(el => {
    el.style.display = (el.getAttribute('data-ct') === type) ? '' : 'none';
  });
}

async function loadNotifSiteOptions() {
  const sel = document.getElementById('chSiteInput');
  if (!sel) return;
  const cur = sel.value;
  try {
    const res = await fetch('/api/sites', { headers: authHeaders() });
    if (!res.ok) return;
    const data = await res.json();
    sel.innerHTML = '<option value="">' + esc(t('ch_all_sites')) + '</option>'
      + (data.sites || []).map(s => '<option value="' + s.id + '">' + esc(s.name) + '</option>').join('');
    sel.value = cur;
  } catch { /* ignore */ }
}

function chStatusChips(ch) {
  const ver = ch.is_verified
    ? '<span class="chip chip-low">' + esc(t('ch_verified')) + '</span>'
    : '<span class="chip chip-medium">' + esc(t('ch_unverified')) + '</span>';
  const en = ch.is_enabled
    ? '<span class="chip chip-info">' + esc(t('ch_enabled')) + '</span>'
    : '<span class="chip">' + esc(t('ch_disabled')) + '</span>';
  return ver + ' ' + en;
}

function renderChannels(channels) {
  const wrap = document.getElementById('channelsTableWrap');
  if (!wrap) return;
  if (!channels.length) {
    wrap.className = 'empty-state';
    wrap.textContent = t('ch_empty');
    return;
  }
  wrap.className = 'overflow-x';
    wrap.innerHTML = `<table class="data-table"><thead><tr>
      <th>${t('th_ch_name')}</th><th>${t('th_ch_type')}</th><th>${t('th_ch_site')}</th>
      <th>${t('th_ch_status')}</th><th>${t('th_ch_actions')}</th>
    </tr></thead><tbody>${channels.filter(ch => ch.channel_type !== 'whatsapp').map(ch => `<tr>
      <td>${esc(ch.name)}</td>
      <td>${esc(channelTypeLabel(ch.channel_type))}</td>
      <td>${ch.site_id == null ? '—' : esc(ch.site_id)}</td>
      <td>${chStatusChips(ch)}</td>
      <td>
        <button type="button" class="btn btn-sm btn-ghost" data-chact="test" data-id="${ch.id}">${t('ch_test')}</button>
        <button type="button" class="btn btn-sm btn-ghost" data-chact="toggle" data-id="${ch.id}" data-enabled="${ch.is_enabled ? 1 : 0}">${ch.is_enabled ? t('ch_disable') : t('ch_enable')}</button>
        <button type="button" class="btn btn-sm btn-ghost" data-chact="edit" data-id="${ch.id}">${t('ch_edit')}</button>
        <button type="button" class="btn btn-sm btn-ghost" data-chact="delete" data-id="${ch.id}">${t('ch_delete')}</button>
      </td>
    </tr>`).join('')}</tbody></table>`;
}

let chChannelsCache = [];

async function loadChannels() {
  const wrap = document.getElementById('channelsTableWrap');
  if (!wrap) return;
  if (!isSignedIn()) {
    wrap.className = 'empty-state';
    wrap.innerHTML = '<strong>' + esc(t('events_locked_title')) + '</strong> ' + esc(t('events_locked_msg'));
    return;
  }
  try {
    const res = await fetch('/api/notifications/channels', { headers: authHeaders() });
    if (!res.ok) throw new Error();
    const data = await res.json();
    chChannelsCache = data.channels || [];
    renderChannels(chChannelsCache);
  } catch {
    wrap.className = 'empty-state';
    wrap.textContent = t('ch_empty');
  }
}

function openChForm(channel) {
  chEditingId = channel ? channel.id : null;
  document.getElementById('chFormTitle').textContent = channel ? t('ch_edit') : t('ch_add_title');
  document.getElementById('chTypeInput').value = channel ? channel.channel_type : 'email';
  document.getElementById('chTypeInput').disabled = !!channel;
  document.getElementById('chNameInput').value = channel ? channel.name : '';
  document.getElementById('chMinSevInput').value = channel ? channel.min_severity : 'medium';
  document.getElementById('chSiteInput').value = (channel && channel.site_id != null) ? String(channel.site_id) : '';
  // Clear all config inputs, then prefill non-secret public values.
  Object.values(CH_FIELDS).flat().forEach(([, id]) => { const el = document.getElementById(id); if (el) el.value = ''; });
  if (channel) {
    Object.entries(CH_FIELDS[channel.channel_type] || []).forEach(([key, id, secret]) => {
      if (secret) return;
      const el = document.getElementById(id);
      if (el && channel.config && channel.config[key] != null) el.value = channel.config[key];
    });
  }
  document.getElementById('chFormCard').style.display = '';
  toggleCfgGroups();
}

function closeChForm() {
  document.getElementById('chFormCard').style.display = 'none';
  chEditingId = null;
}

function buildChConfig(type) {
  const cfg = {};
  (CH_FIELDS[type] || []).forEach(([key, id, secret]) => {
    const el = document.getElementById(id);
    if (!el) return;
    const val = el.value;
    if (val === '' || val == null) return;  // omit empty (keeps existing secret on edit)
    cfg[key] = val;
  });
  return cfg;
}

async function saveChannel() {
  const type = channelTypeValue();
  const name = document.getElementById('chNameInput').value.trim();
  if (!name) { showToast(t('site_name_required'), 'error'); return; }
  if (CH_TYPE_VALUES.indexOf(type) < 0) {
    showToast(t('err_generic'), 'error');
    return;
  }
  const payload = {
    name,
    min_severity: document.getElementById('chMinSevInput').value,
    config: buildChConfig(type)
  };
  const siteVal = document.getElementById('chSiteInput').value;
  payload.site_id = siteVal ? Number(siteVal) : null;

  try {
    let res;
    const jsonHeaders = { ...authHeaders(), 'Content-Type': 'application/json' };
    if (chEditingId) {
      res = await fetch('/api/notifications/channels/' + chEditingId, {
        method: 'PATCH', headers: jsonHeaders, body: JSON.stringify(payload)
      });
    } else {
      payload.channel_type = ({ email: 'email', slack: 'slack', telegram: 'telegram' })[type];
      res = await fetch('/api/notifications/channels', {
        method: 'POST', headers: jsonHeaders, body: JSON.stringify(payload)
      });
    }
    const data = await res.json();
    if (!res.ok) { showToast(data.error || t('err_generic'), 'error'); return; }
    showToast(t('ch_saved'), 'success');
    closeChForm();
    loadChannels();
  } catch { showToast(t('err_generic'), 'error'); }
}

async function testChannelById(id) {
  try {
    const res = await fetch('/api/notifications/channels/' + id + '/test', { method: 'POST', headers: authHeaders() });
    const data = await res.json();
    if (res.ok && data.verified) showToast(t('ch_test_ok'), 'success');
    else showToast((data.error || t('ch_test_fail')), 'error');
    loadChannels();
  } catch { showToast(t('err_generic'), 'error'); }
}

async function toggleChannel(id, enable) {
  try {
    const res = await fetch('/api/notifications/channels/' + id, {
      method: 'PATCH', headers: authHeaders(), body: JSON.stringify({ is_enabled: enable })
    });
    const data = await res.json();
    if (!res.ok) { showToast(data.error || t('err_generic'), 'error'); return; }
    loadChannels();
  } catch { showToast(t('err_generic'), 'error'); }
}

async function deleteChannelById(id) {
  if (!confirm(t('ch_confirm_delete'))) return;
  try {
    const res = await fetch('/api/notifications/channels/' + id, { method: 'DELETE', headers: authHeaders() });
    if (!res.ok) { showToast(t('err_generic'), 'error'); return; }
    showToast(t('ch_deleted'), 'success');
    loadChannels();
  } catch { showToast(t('err_generic'), 'error'); }
}

async function loadNotifLog() {
  const wrap = document.getElementById('notifLogTableWrap');
  if (!wrap) return;
  if (!isSignedIn()) {
    wrap.className = 'empty-state';
    wrap.textContent = t('events_locked_title');
    return;
  }
  const params = new URLSearchParams();
  params.set('page', nlPage);
  params.set('per_page', NL_PER_PAGE);
  try {
    const res = await fetch('/api/notifications/log?' + params.toString(), { headers: authHeaders() });
    if (!res.ok) throw new Error();
    const data = await res.json();
    const items = data.logs || [];
    nlPages = data.pages || 1;
    const info = document.getElementById('nlPageInfo');
    if (info) {
      info.textContent = t('ev_page_info')
        .replace('{page}', data.page || 1).replace('{pages}', nlPages).replace('{total}', data.total || 0);
    }
    const prev = document.getElementById('nlPrevBtn');
    const next = document.getElementById('nlNextBtn');
    if (prev) prev.disabled = nlPage <= 1;
    if (next) next.disabled = nlPage >= nlPages;

    if (!items.length) { wrap.className = 'empty-state'; wrap.textContent = t('notif_log_empty'); return; }
    wrap.className = 'overflow-x';
    wrap.innerHTML = `<table class="data-table"><thead><tr>
        <th>${t('th_time')}</th><th>${t('th_ch_type')}</th><th>${t('nl_status')}</th>
        <th>${t('nl_subject')}</th><th>${t('nl_detail')}</th>
      </tr></thead><tbody>${items.map(l => `<tr>
        <td>${esc(fmtTime(l.created_at))}</td>
        <td>${esc(channelTypeLabel(l.channel_type))}</td>
        <td>${esc(evLabel(NL_STATUS_LABELS, l.status))}</td>
        <td>${esc(l.subject || '—')}</td>
        <td>${esc(l.detail || '—')}</td>
      </tr>`).join('')}</tbody></table>`;
  } catch {
    wrap.className = 'empty-state';
    wrap.textContent = t('notif_log_empty');
  }
}

function loadNotifications() {
  nlPage = 1;
  loadNotifSiteOptions();
  loadChannels();
  loadNotifLog();
}

document.getElementById('chNewBtn')?.addEventListener('click', () => openChForm(null));
document.getElementById('chFormCancel')?.addEventListener('click', closeChForm);
document.getElementById('chSaveBtn')?.addEventListener('click', saveChannel);
document.getElementById('chTypeInput')?.addEventListener('change', toggleCfgGroups);
document.getElementById('channelsTableWrap')?.addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-chact]');
  if (!btn) return;
  const id = Number(btn.getAttribute('data-id'));
  const act = btn.getAttribute('data-chact');
  if (act === 'test') testChannelById(id);
  else if (act === 'toggle') toggleChannel(id, btn.getAttribute('data-enabled') !== '1');
  else if (act === 'edit') {
    const ch = chChannelsCache.find(c => c.id === id);
    if (ch) openChForm(ch);
  } else if (act === 'delete') deleteChannelById(id);
});
document.getElementById('nlPrevBtn')?.addEventListener('click', () => { if (nlPage > 1) { nlPage--; loadNotifLog(); } });
document.getElementById('nlNextBtn')?.addEventListener('click', () => { if (nlPage < nlPages) { nlPage++; loadNotifLog(); } });

// ===== Policy Engine =====
let polCache = [];
let polSites = [];
let polEditingId = null;
let polRuleEditingId = null;
let polRulePolicyId = null;

const POL_MODE_LABELS = {
  monitor: { ar: 'مراقبة', en: 'Monitor' },
  block: { ar: 'حجب', en: 'Block' }
};
const POL_ACTION_LABELS = {
  allow: { ar: 'سماح', en: 'Allow' },
  monitor: { ar: 'مراقبة', en: 'Monitor' },
  block: { ar: 'حجب', en: 'Block' }
};

function polModeChip(mode) {
  const cls = mode === 'block' ? 'chip-critical' : 'chip-info';
  return '<span class="chip ' + cls + '">' + esc(evLabel(POL_MODE_LABELS, mode)) + '</span>';
}

function polActionChip(action) {
  const cls = action === 'block' ? 'chip-critical' : (action === 'allow' ? 'chip-low' : 'chip-medium');
  return '<span class="chip ' + cls + '">' + esc(evLabel(POL_ACTION_LABELS, action)) + '</span>';
}

function polEnabledChip(enabled) {
  return enabled
    ? '<span class="chip chip-low">' + esc(t('pol_enabled')) + '</span>'
    : '<span class="chip">' + esc(t('pol_disabled')) + '</span>';
}

function polSiteName(siteId) {
  const s = polSites.find(x => x.id === siteId);
  return s ? s.name : ('#' + siteId);
}

async function loadPolSiteOptions() {
  const filter = document.getElementById('polSiteFilter');
  const form = document.getElementById('polSiteInput');
  if (!filter && !form) return;
  try {
    const res = await fetch('/api/sites', { headers: authHeaders() });
    if (!res.ok) return;
    const data = await res.json();
    polSites = data.sites || [];
    const curFilter = filter ? filter.value : '';
    if (filter) {
      filter.innerHTML = '<option value="">' + esc(t('pol_all_sites')) + '</option>'
        + polSites.map(s => '<option value="' + s.id + '">' + esc(s.name) + '</option>').join('');
      filter.value = curFilter;
    }
    if (form) {
      const curForm = form.value;
      form.innerHTML = polSites.map(s => '<option value="' + s.id + '">' + esc(s.name) + '</option>').join('');
      if (curForm) form.value = curForm;
    }
  } catch { /* ignore */ }
}

function renderPolicies(policies) {
  const wrap = document.getElementById('polTableWrap');
  if (!wrap) return;
  if (!policies.length) {
    wrap.className = 'empty-state';
    wrap.textContent = t('pol_empty');
    return;
  }
  wrap.className = '';
  wrap.innerHTML = policies.map(p => {
    const rules = (p.rules || []).slice().sort((a, b) => (b.priority - a.priority) || (a.id - b.id));
    const rulesHtml = rules.length
      ? `<table class="data-table"><thead><tr>
           <th>${t('th_rule_priority')}</th><th>${t('th_rule_match')}</th><th>${t('th_rule_pattern')}</th>
           <th>${t('th_rule_action')}</th><th>${t('th_rule_status')}</th><th>${t('th_rule_actions')}</th>
         </tr></thead><tbody>${rules.map(r => `<tr>
           <td>${esc(r.priority)}</td>
           <td>${esc(r.match_type)}</td>
           <td>${esc(r.path_pattern)}</td>
           <td>${polActionChip(r.action)}</td>
           <td>${polEnabledChip(r.is_enabled)}</td>
           <td>
             <button type="button" class="btn btn-sm btn-ghost" data-polract="editrule" data-id="${r.id}">${t('pol_edit_rule')}</button>
             <button type="button" class="btn btn-sm btn-ghost" data-polract="togglerule" data-id="${r.id}" data-enabled="${r.is_enabled ? 1 : 0}">${r.is_enabled ? t('pol_disable') : t('pol_enable')}</button>
             <button type="button" class="btn btn-sm btn-ghost" data-polract="delrule" data-id="${r.id}">${t('pol_delete')}</button>
           </td>
         </tr>`).join('')}</tbody></table>`
      : `<div class="empty-state">${esc(t('pol_no_rules'))}</div>`;
    return `<div style="border:1px solid var(--border);border-radius:10px;padding:12px;margin-bottom:12px">
      <div style="display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;align-items:center">
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
          <strong>${esc(p.name)}</strong>
          ${polModeChip(p.mode)} ${polEnabledChip(p.is_enabled)}
          <span style="color:var(--text-dim);font-size:0.8rem">${esc(t('pol_site'))}: ${esc(polSiteName(p.site_id))}</span>
        </div>
        <div>
          <button type="button" class="btn btn-sm btn-ghost" data-polact="addrule" data-id="${p.id}">${t('pol_rule_new')}</button>
          <button type="button" class="btn btn-sm btn-ghost" data-polact="edit" data-id="${p.id}">${t('pol_edit')}</button>
          <button type="button" class="btn btn-sm btn-ghost" data-polact="toggle" data-id="${p.id}" data-enabled="${p.is_enabled ? 1 : 0}">${p.is_enabled ? t('pol_disable') : t('pol_enable')}</button>
          <button type="button" class="btn btn-sm btn-ghost" data-polact="delete" data-id="${p.id}">${t('pol_delete')}</button>
        </div>
      </div>
      <div class="overflow-x" style="margin-top:10px">${rulesHtml}</div>
    </div>`;
  }).join('');
}

async function loadPolicies() {
  const wrap = document.getElementById('polTableWrap');
  if (!wrap) return;
  if (!isSignedIn()) {
    wrap.className = 'empty-state';
    wrap.innerHTML = '<strong>' + esc(t('pol_locked_title')) + '</strong> ' + esc(t('pol_locked_msg'));
    return;
  }
  const filter = document.getElementById('polSiteFilter');
  const params = new URLSearchParams();
  if (filter && filter.value) params.set('site_id', filter.value);
  try {
    const res = await fetch('/api/policies?' + params.toString(), { headers: authHeaders() });
    if (!res.ok) throw new Error();
    const data = await res.json();
    polCache = data.policies || [];
    renderPolicies(polCache);
  } catch {
    wrap.className = 'empty-state';
    wrap.textContent = t('pol_empty');
  }
}

function openPolForm(policy) {
  polEditingId = policy ? policy.id : null;
  document.getElementById('polFormTitle').textContent = policy ? t('pol_edit_title') : t('pol_add_title');
  document.getElementById('polNameInput').value = policy ? policy.name : '';
  document.getElementById('polModeInput').value = policy ? policy.mode : 'monitor';
  const siteSel = document.getElementById('polSiteInput');
  siteSel.disabled = !!policy;
  if (policy) siteSel.value = String(policy.site_id);
  document.getElementById('polFormCard').style.display = '';
}

function closePolForm() {
  document.getElementById('polFormCard').style.display = 'none';
  polEditingId = null;
}

async function savePolicy() {
  const name = document.getElementById('polNameInput').value.trim();
  if (!name) { showToast(t('pol_name_required'), 'error'); return; }
  const mode = document.getElementById('polModeInput').value;
  try {
    let res;
    if (polEditingId) {
      res = await fetch('/api/policies/' + polEditingId, {
        method: 'PATCH', headers: authHeaders(), body: JSON.stringify({ name, mode })
      });
    } else {
      const siteVal = document.getElementById('polSiteInput').value;
      if (!siteVal) { showToast(t('pol_site_required'), 'error'); return; }
      res = await fetch('/api/policies', {
        method: 'POST', headers: authHeaders(),
        body: JSON.stringify({ name, mode, site_id: Number(siteVal) })
      });
    }
    const data = await res.json();
    if (!res.ok) { showToast(data.error || t('err_generic'), 'error'); return; }
    showToast(t('pol_saved'), 'success');
    closePolForm();
    loadPolicies();
  } catch { showToast(t('err_generic'), 'error'); }
}

function openPolRuleForm(policyId, rule) {
  polRulePolicyId = policyId;
  polRuleEditingId = rule ? rule.id : null;
  document.getElementById('polRuleFormTitle').textContent = rule ? t('pol_edit_rule') : t('pol_add_rule');
  document.getElementById('polRuleLabel').value = rule ? rule.label : '';
  document.getElementById('polRuleMatch').value = rule ? rule.match_type : 'prefix';
  document.getElementById('polRulePattern').value = rule ? rule.path_pattern : '';
  document.getElementById('polRuleAction').value = rule ? rule.action : 'monitor';
  document.getElementById('polRulePriority').value = rule ? rule.priority : 100;
  document.getElementById('polRuleFormCard').style.display = '';
}

function closePolRuleForm() {
  document.getElementById('polRuleFormCard').style.display = 'none';
  polRuleEditingId = null;
  polRulePolicyId = null;
}

async function saveRule() {
  const label = document.getElementById('polRuleLabel').value.trim();
  const pattern = document.getElementById('polRulePattern').value.trim();
  if (!label) { showToast(t('pol_name_required'), 'error'); return; }
  if (!pattern) { showToast(t('pol_pattern_required'), 'error'); return; }
  const payload = {
    label,
    match_type: document.getElementById('polRuleMatch').value,
    path_pattern: pattern,
    action: document.getElementById('polRuleAction').value,
    priority: Number(document.getElementById('polRulePriority').value) || 0
  };
  try {
    let res;
    if (polRuleEditingId) {
      res = await fetch('/api/policies/rules/' + polRuleEditingId, {
        method: 'PATCH', headers: authHeaders(), body: JSON.stringify(payload)
      });
    } else {
      if (!polRulePolicyId) return;
      res = await fetch('/api/policies/' + polRulePolicyId + '/rules', {
        method: 'POST', headers: authHeaders(), body: JSON.stringify(payload)
      });
    }
    const data = await res.json();
    if (!res.ok) { showToast(data.error || t('err_generic'), 'error'); return; }
    showToast(t('pol_rule_saved'), 'success');
    closePolRuleForm();
    loadPolicies();
  } catch { showToast(t('err_generic'), 'error'); }
}

async function togglePolicy(id, enable) {
  try {
    const res = await fetch('/api/policies/' + id, {
      method: 'PATCH', headers: authHeaders(), body: JSON.stringify({ is_enabled: enable })
    });
    const data = await res.json();
    if (!res.ok) { showToast(data.error || t('err_generic'), 'error'); return; }
    loadPolicies();
  } catch { showToast(t('err_generic'), 'error'); }
}

async function deletePolicyById(id) {
  if (!confirm(t('pol_confirm_delete'))) return;
  try {
    const res = await fetch('/api/policies/' + id, { method: 'DELETE', headers: authHeaders() });
    if (!res.ok) { showToast(t('err_generic'), 'error'); return; }
    showToast(t('pol_deleted'), 'success');
    loadPolicies();
  } catch { showToast(t('err_generic'), 'error'); }
}

async function toggleRule(id, enable) {
  try {
    const res = await fetch('/api/policies/rules/' + id, {
      method: 'PATCH', headers: authHeaders(), body: JSON.stringify({ is_enabled: enable })
    });
    const data = await res.json();
    if (!res.ok) { showToast(data.error || t('err_generic'), 'error'); return; }
    loadPolicies();
  } catch { showToast(t('err_generic'), 'error'); }
}

async function deleteRuleById(id) {
  if (!confirm(t('pol_confirm_delete_rule'))) return;
  try {
    const res = await fetch('/api/policies/rules/' + id, { method: 'DELETE', headers: authHeaders() });
    if (!res.ok) { showToast(t('err_generic'), 'error'); return; }
    showToast(t('pol_rule_deleted'), 'success');
    loadPolicies();
  } catch { showToast(t('err_generic'), 'error'); }
}

function loadPoliciesView() {
  loadPolSiteOptions().then(loadPolicies);
}

document.getElementById('polNewBtn')?.addEventListener('click', () => openPolForm(null));
document.getElementById('polFormCancel')?.addEventListener('click', closePolForm);
document.getElementById('polSaveBtn')?.addEventListener('click', savePolicy);
document.getElementById('polRuleCancel')?.addEventListener('click', closePolRuleForm);
document.getElementById('polRuleSaveBtn')?.addEventListener('click', saveRule);
document.getElementById('polSiteFilter')?.addEventListener('change', () => loadPolicies());
document.getElementById('polTableWrap')?.addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-polact],button[data-polract]');
  if (!btn) return;
  const id = Number(btn.getAttribute('data-id'));
  const act = btn.getAttribute('data-polact');
  if (act === 'addrule') { openPolRuleForm(id, null); return; }
  if (act === 'edit') {
    const p = polCache.find(x => x.id === id);
    if (p) openPolForm(p);
    return;
  }
  if (act === 'toggle') { togglePolicy(id, btn.getAttribute('data-enabled') !== '1'); return; }
  if (act === 'delete') { deletePolicyById(id); return; }
  // Rule actions: resolve the owning policy from the cache.
  const ract = btn.getAttribute('data-polract');
  const owner = polCache.find(p => (p.rules || []).some(r => r.id === id));
  const rule = owner ? owner.rules.find(r => r.id === id) : null;
  if (ract === 'editrule' && owner && rule) openPolRuleForm(owner.id, rule);
  else if (ract === 'togglerule') toggleRule(id, btn.getAttribute('data-enabled') !== '1');
  else if (ract === 'delrule') deleteRuleById(id);
});

// ===== Rate Limiting =====
let rlCache = [];
let rlSites = [];
let rlEditingId = null;

const RL_SCOPE_LABELS = {
  ip: { ar: 'IP', en: 'IP' },
  api_key: { ar: 'مفتاح API', en: 'API key' }
};
const RL_ACTION_LABELS = {
  monitor: { ar: 'مراقبة', en: 'Monitor' },
  block: { ar: 'حجب', en: 'Block' }
};

function rlScopeChip(scope) {
  return '<span class="chip chip-info">' + esc(evLabel(RL_SCOPE_LABELS, scope)) + '</span>';
}

function rlActionChip(action) {
  const cls = action === 'block' ? 'chip-critical' : 'chip-medium';
  return '<span class="chip ' + cls + '">' + esc(evLabel(RL_ACTION_LABELS, action)) + '</span>';
}

function rlStatusChip(enabled) {
  return enabled
    ? '<span class="chip chip-low">' + esc(t('rl_enabled')) + '</span>'
    : '<span class="chip">' + esc(t('rl_disabled')) + '</span>';
}

function rlSiteName(siteId) {
  const s = rlSites.find(x => x.id === siteId);
  return s ? s.name : ('#' + siteId);
}

async function loadRlSiteOptions() {
  const filter = document.getElementById('rlSiteFilter');
  const form = document.getElementById('rlSiteInput');
  if (!filter && !form) return;
  try {
    const res = await fetch('/api/sites', { headers: authHeaders() });
    if (!res.ok) return;
    const data = await res.json();
    rlSites = data.sites || [];
    const curFilter = filter ? filter.value : '';
    if (filter) {
      filter.innerHTML = '<option value="">' + esc(t('rl_all_sites')) + '</option>'
        + rlSites.map(s => '<option value="' + s.id + '">' + esc(s.name) + '</option>').join('');
      filter.value = curFilter;
    }
    if (form) {
      const curForm = form.value;
      form.innerHTML = rlSites.map(s => '<option value="' + s.id + '">' + esc(s.name) + '</option>').join('');
      if (curForm) form.value = curForm;
    }
  } catch { /* ignore */ }
}

function renderRateLimits(rules) {
  const wrap = document.getElementById('rlTableWrap');
  if (!wrap) return;
  if (!rules.length) {
    wrap.className = 'empty-state';
    wrap.textContent = t('rl_empty');
    return;
  }
  wrap.className = 'overflow-x';
  wrap.innerHTML = `<table class="data-table"><thead><tr>
      <th>${t('th_rl_name')}</th><th>${t('th_rl_scope')}</th><th>${t('th_rl_limit')}</th>
      <th>${t('th_rl_action')}</th><th>${t('th_rl_status')}</th><th>${t('th_rl_actions')}</th>
    </tr></thead><tbody>${rules.map(r => `<tr>
      <td>${esc(r.name)}<div style="color:var(--text-dim);font-size:0.75rem">${esc(t('rl_site'))}: ${esc(rlSiteName(r.site_id))} · ${esc(t('rl_priority'))}: ${esc(r.priority)}</div></td>
      <td>${rlScopeChip(r.scope)}</td>
      <td>${esc(r.limit_count)} / ${esc(r.window_seconds)}s</td>
      <td>${rlActionChip(r.action)}</td>
      <td>${rlStatusChip(r.is_enabled)}</td>
      <td>
        <button type="button" class="btn btn-sm btn-ghost" data-rlact="edit" data-id="${r.id}">${t('rl_edit')}</button>
        <button type="button" class="btn btn-sm btn-ghost" data-rlact="toggle" data-id="${r.id}" data-enabled="${r.is_enabled ? 1 : 0}">${r.is_enabled ? t('rl_disable') : t('rl_enable')}</button>
        <button type="button" class="btn btn-sm btn-ghost" data-rlact="delete" data-id="${r.id}">${t('rl_delete')}</button>
      </td>
    </tr>`).join('')}</tbody></table>`;
}

async function loadRateLimits() {
  const wrap = document.getElementById('rlTableWrap');
  if (!wrap) return;
  if (!isSignedIn()) {
    wrap.className = 'empty-state';
    wrap.innerHTML = '<strong>' + esc(t('rl_locked_title')) + '</strong> ' + esc(t('rl_locked_msg'));
    return;
  }
  const filter = document.getElementById('rlSiteFilter');
  const params = new URLSearchParams();
  if (filter && filter.value) params.set('site_id', filter.value);
  try {
    const res = await fetch('/api/ratelimit/rules?' + params.toString(), { headers: authHeaders() });
    if (!res.ok) throw new Error();
    const data = await res.json();
    rlCache = data.rules || [];
    renderRateLimits(rlCache);
  } catch {
    wrap.className = 'empty-state';
    wrap.textContent = t('rl_empty');
  }
}

function openRlForm(rule) {
  rlEditingId = rule ? rule.id : null;
  document.getElementById('rlFormTitle').textContent = rule ? t('rl_edit_title') : t('rl_add_title');
  document.getElementById('rlNameInput').value = rule ? rule.name : '';
  document.getElementById('rlScopeInput').value = rule ? rule.scope : 'ip';
  document.getElementById('rlLimitInput').value = rule ? rule.limit_count : 60;
  document.getElementById('rlWindowInput').value = rule ? rule.window_seconds : 60;
  document.getElementById('rlActionInput').value = rule ? rule.action : 'monitor';
  document.getElementById('rlPriorityInput').value = rule ? rule.priority : 100;
  const siteSel = document.getElementById('rlSiteInput');
  siteSel.disabled = !!rule;
  if (rule) siteSel.value = String(rule.site_id);
  document.getElementById('rlFormCard').style.display = '';
}

function closeRlForm() {
  document.getElementById('rlFormCard').style.display = 'none';
  rlEditingId = null;
}

async function saveRateLimitRule() {
  const name = document.getElementById('rlNameInput').value.trim();
  if (!name) { showToast(t('rl_name_required'), 'error'); return; }
  const payload = {
    name,
    scope: document.getElementById('rlScopeInput').value,
    limit_count: Number(document.getElementById('rlLimitInput').value),
    window_seconds: Number(document.getElementById('rlWindowInput').value),
    action: document.getElementById('rlActionInput').value,
    priority: Number(document.getElementById('rlPriorityInput').value) || 0
  };
  try {
    let res;
    if (rlEditingId) {
      res = await fetch('/api/ratelimit/rules/' + rlEditingId, {
        method: 'PATCH', headers: authHeaders(), body: JSON.stringify(payload)
      });
    } else {
      const siteVal = document.getElementById('rlSiteInput').value;
      if (!siteVal) { showToast(t('rl_site_required'), 'error'); return; }
      payload.site_id = Number(siteVal);
      res = await fetch('/api/ratelimit/rules', {
        method: 'POST', headers: authHeaders(), body: JSON.stringify(payload)
      });
    }
    const data = await res.json();
    if (!res.ok) { showToast(data.error || t('err_generic'), 'error'); return; }
    showToast(t('rl_saved'), 'success');
    closeRlForm();
    loadRateLimits();
  } catch { showToast(t('err_generic'), 'error'); }
}

async function toggleRateLimitRule(id, enable) {
  try {
    const res = await fetch('/api/ratelimit/rules/' + id, {
      method: 'PATCH', headers: authHeaders(), body: JSON.stringify({ is_enabled: enable })
    });
    const data = await res.json();
    if (!res.ok) { showToast(data.error || t('err_generic'), 'error'); return; }
    loadRateLimits();
  } catch { showToast(t('err_generic'), 'error'); }
}

async function deleteRateLimitRuleById(id) {
  if (!confirm(t('rl_confirm_delete'))) return;
  try {
    const res = await fetch('/api/ratelimit/rules/' + id, { method: 'DELETE', headers: authHeaders() });
    if (!res.ok) { showToast(t('err_generic'), 'error'); return; }
    showToast(t('rl_deleted'), 'success');
    loadRateLimits();
  } catch { showToast(t('err_generic'), 'error'); }
}

function loadRateLimitsView() {
  loadRlSiteOptions().then(loadRateLimits);
}

document.getElementById('rlNewBtn')?.addEventListener('click', () => openRlForm(null));
document.getElementById('rlFormCancel')?.addEventListener('click', closeRlForm);
document.getElementById('rlSaveBtn')?.addEventListener('click', saveRateLimitRule);
document.getElementById('rlSiteFilter')?.addEventListener('change', () => loadRateLimits());
document.getElementById('rlTableWrap')?.addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-rlact]');
  if (!btn) return;
  const id = Number(btn.getAttribute('data-id'));
  const act = btn.getAttribute('data-rlact');
  if (act === 'edit') {
    const r = rlCache.find(x => x.id === id);
    if (r) openRlForm(r);
    return;
  }
  if (act === 'toggle') { toggleRateLimitRule(id, btn.getAttribute('data-enabled') !== '1'); return; }
  if (act === 'delete') { deleteRateLimitRuleById(id); return; }
});

// ===== Bot Detection =====
let bgPage = 1;
let bgPages = 1;
let bgSites = [];
const BG_PER_PAGE = 25;

const BG_LEVEL_LABELS = {
  high: { ar: 'مرتفع', en: 'High' },
  medium: { ar: 'متوسط', en: 'Medium' },
  low: { ar: 'منخفض', en: 'Low' },
  none: { ar: 'لا شيء', en: 'None' }
};

function bgLevelChip(level) {
  const cls = level === 'high' ? 'chip-critical' : (level === 'medium' ? 'chip-medium' : 'chip-low');
  return '<span class="chip ' + cls + '">' + esc(evLabel(BG_LEVEL_LABELS, level)) + '</span>';
}

function bgReasonLabel(code) {
  const key = 'sig_' + code;
  return (i18n[currentLang] && i18n[currentLang][key]) || code;
}

function bgSiteName(siteId) {
  const s = bgSites.find(x => x.id === siteId);
  return s ? s.name : ('#' + siteId);
}

async function loadBgSiteOptions() {
  const sel = document.getElementById('bgSiteFilter');
  if (!sel) return;
  const cur = sel.value;
  try {
    const res = await fetch('/api/sites', { headers: authHeaders() });
    if (!res.ok) return;
    const data = await res.json();
    bgSites = data.sites || [];
    sel.innerHTML = '<option value="">' + esc(t('bg_all_sites')) + '</option>'
      + bgSites.map(s => '<option value="' + s.id + '">' + esc(s.name) + '</option>').join('');
    sel.value = cur;
  } catch { /* ignore */ }
}

async function loadBotGuard() {
  const wrap = document.getElementById('bgTableWrap');
  if (!wrap) return;
  if (!isSignedIn()) {
    wrap.className = 'empty-state';
    wrap.innerHTML = '<strong>' + esc(t('bg_locked_title')) + '</strong> ' + esc(t('bg_locked_msg'));
    return;
  }
  const params = new URLSearchParams();
  params.set('page', bgPage);
  params.set('per_page', BG_PER_PAGE);
  params.set('event_type', 'bot_suspected');
  const site = document.getElementById('bgSiteFilter').value;
  if (site) params.set('site_id', site);
  try {
    const res = await fetch('/api/events?' + params.toString(), { headers: authHeaders() });
    if (!res.ok) throw new Error();
    const data = await res.json();
    const items = data.events || [];
    bgPages = data.pages || 1;
    const info = document.getElementById('bgPageInfo');
    if (info) {
      info.textContent = t('ev_page_info')
        .replace('{page}', data.page || 1)
        .replace('{pages}', bgPages)
        .replace('{total}', data.total || 0);
    }
    const prev = document.getElementById('bgPrevBtn');
    const next = document.getElementById('bgNextBtn');
    if (prev) prev.disabled = bgPage <= 1;
    if (next) next.disabled = bgPage >= bgPages;

    if (!items.length) {
      wrap.className = 'empty-state';
      wrap.textContent = t('bg_empty');
      return;
    }
    wrap.className = 'overflow-x';
    wrap.innerHTML = `<table class="data-table"><thead><tr>
        <th>${t('th_bg_time')}</th><th>${t('th_bg_site')}</th><th>${t('th_bg_ip')}</th>
        <th>${t('th_bg_path')}</th><th>${t('th_bg_score')}</th><th>${t('th_bg_level')}</th>
        <th>${t('th_bg_reasons')}</th>
      </tr></thead><tbody>${items.map(ev => {
        const d = ev.details || {};
        const reasons = d.reasons || [];
        const badges = reasons.length
          ? reasons.map(r => '<span class="chip chip-medium" style="margin:2px">' + esc(bgReasonLabel(r)) + '</span>').join('')
          : '—';
        const score = d.score == null
          ? (ev.confidence == null ? '—' : Math.round(ev.confidence * 100))
          : d.score;
        return `<tr>
        <td>${esc(fmtTime(ev.created_at))}</td>
        <td>${esc(ev.site_id == null ? '—' : bgSiteName(ev.site_id))}</td>
        <td>${esc(ev.ip_address || '—')}</td>
        <td><code>${esc((ev.method ? ev.method + ' ' : '') + (ev.path || '—'))}</code></td>
        <td>${esc(score)}</td>
        <td>${bgLevelChip(d.level || 'low')}</td>
        <td>${badges}</td>
      </tr>`; }).join('')}</tbody></table>`;
  } catch {
    wrap.className = 'empty-state';
    wrap.textContent = t('bg_empty');
  }
}

function loadBotGuardView() {
  loadBgSiteOptions().then(loadBotGuard);
}

document.getElementById('bgSiteFilter')?.addEventListener('change', () => { bgPage = 1; loadBotGuard(); });
document.getElementById('bgPrevBtn')?.addEventListener('click', () => { if (bgPage > 1) { bgPage--; loadBotGuard(); } });
document.getElementById('bgNextBtn')?.addEventListener('click', () => { if (bgPage < bgPages) { bgPage++; loadBotGuard(); } });

// ===== Access Lists =====
let aclCache = [];
let aclSites = [];
let aclEditingId = null;

const ACL_TYPE_LABELS = {
  allow: { ar: 'سماح', en: 'Allow' },
  block: { ar: 'حظر', en: 'Block' }
};
const ACL_MODE_LABELS = {
  monitor: { ar: 'مراقبة', en: 'Monitor' },
  block: { ar: 'حجب', en: 'Block' }
};
const ACL_MATCH_LABELS = {
  ip: { ar: 'IP', en: 'IP' },
  cidr: { ar: 'CIDR', en: 'CIDR' },
  path: { ar: 'مسار', en: 'Path' }
};
const ACL_SCOPE_LABELS = {
  policies: { ar: 'السياسات', en: 'Policies' },
  ratelimit: { ar: 'تحديد المعدل', en: 'Rate limiting' },
  botguard: { ar: 'كشف البوتات', en: 'Bot detection' }
};

function aclTypeChip(type) {
  const cls = type === 'block' ? 'chip-critical' : 'chip-low';
  return '<span class="chip ' + cls + '">' + esc(evLabel(ACL_TYPE_LABELS, type)) + '</span>';
}

function aclModeChip(mode) {
  const cls = mode === 'block' ? 'chip-critical' : 'chip-medium';
  return '<span class="chip ' + cls + '">' + esc(evLabel(ACL_MODE_LABELS, mode)) + '</span>';
}

function aclScopeChips(scope) {
  if (!scope || !scope.length) return '<span style="color:var(--text-dim)">—</span>';
  return scope.map(s => '<span class="chip chip-info" style="margin:2px">' + esc(evLabel(ACL_SCOPE_LABELS, s)) + '</span>').join('');
}

function aclStatusChip(enabled) {
  return enabled
    ? '<span class="chip chip-low">' + esc(t('acl_enabled')) + '</span>'
    : '<span class="chip">' + esc(t('acl_disabled')) + '</span>';
}

function aclSiteName(siteId) {
  const s = aclSites.find(x => x.id === siteId);
  return s ? s.name : ('#' + siteId);
}

async function loadAclSiteOptions() {
  const filter = document.getElementById('aclSiteFilter');
  const form = document.getElementById('aclSiteInput');
  if (!filter && !form) return;
  try {
    const res = await fetch('/api/sites', { headers: authHeaders() });
    if (!res.ok) return;
    const data = await res.json();
    aclSites = data.sites || [];
    const curFilter = filter ? filter.value : '';
    if (filter) {
      filter.innerHTML = '<option value="">' + esc(t('acl_all_sites')) + '</option>'
        + aclSites.map(s => '<option value="' + s.id + '">' + esc(s.name) + '</option>').join('');
      filter.value = curFilter;
    }
    if (form) {
      const curForm = form.value;
      form.innerHTML = aclSites.map(s => '<option value="' + s.id + '">' + esc(s.name) + '</option>').join('');
      if (curForm) form.value = curForm;
    }
  } catch { /* ignore */ }
}

function renderAclRules(rules) {
  const wrap = document.getElementById('aclTableWrap');
  if (!wrap) return;
  if (!rules.length) {
    wrap.className = 'empty-state';
    wrap.textContent = t('acl_empty');
    return;
  }
  wrap.className = 'overflow-x';
  wrap.innerHTML = `<table class="data-table"><thead><tr>
      <th>${t('th_acl_type')}</th><th>${t('th_acl_match')}</th><th>${t('th_acl_value')}</th>
      <th>${t('th_acl_site')}</th><th>${t('th_acl_mode')}</th><th>${t('th_acl_scope')}</th>
      <th>${t('th_acl_status')}</th><th>${t('th_acl_actions')}</th>
    </tr></thead><tbody>${rules.map(r => `<tr>
      <td>${aclTypeChip(r.list_type)}</td>
      <td>${esc(evLabel(ACL_MATCH_LABELS, r.match_type))}</td>
      <td><code>${esc(r.value)}</code></td>
      <td>${esc(aclSiteName(r.site_id))}<div style="color:var(--text-dim);font-size:0.75rem">${esc(t('acl_priority'))}: ${esc(r.priority)}</div></td>
      <td>${aclModeChip(r.mode)}</td>
      <td>${aclScopeChips(r.scope)}</td>
      <td>${aclStatusChip(r.is_active)}</td>
      <td>
        <button type="button" class="btn btn-sm btn-ghost" data-aclact="edit" data-id="${r.id}">${t('acl_edit')}</button>
        <button type="button" class="btn btn-sm btn-ghost" data-aclact="toggle" data-id="${r.id}" data-enabled="${r.is_active ? 1 : 0}">${r.is_active ? t('acl_disable') : t('acl_enable')}</button>
        <button type="button" class="btn btn-sm btn-ghost" data-aclact="delete" data-id="${r.id}">${t('acl_delete')}</button>
      </td>
    </tr>`).join('')}</tbody></table>`;
}

async function loadAclRules() {
  const wrap = document.getElementById('aclTableWrap');
  if (!wrap) return;
  if (!isSignedIn()) {
    wrap.className = 'empty-state';
    wrap.innerHTML = '<strong>' + esc(t('acl_locked_title')) + '</strong> ' + esc(t('acl_locked_msg'));
    return;
  }
  const params = new URLSearchParams();
  const site = document.getElementById('aclSiteFilter');
  const type = document.getElementById('aclTypeFilter');
  if (site && site.value) params.set('site_id', site.value);
  if (type && type.value) params.set('list_type', type.value);
  try {
    const res = await fetch('/api/acl/rules?' + params.toString(), { headers: authHeaders() });
    if (!res.ok) throw new Error();
    const data = await res.json();
    aclCache = data.rules || [];
    renderAclRules(aclCache);
  } catch {
    wrap.className = 'empty-state';
    wrap.textContent = t('acl_empty');
  }
}

function aclScopeFields() {
  return [
    ['aclScopePolicies', 'policies'],
    ['aclScopeRatelimit', 'ratelimit'],
    ['aclScopeBotguard', 'botguard']
  ];
}

function openAclForm(rule) {
  aclEditingId = rule ? rule.id : null;
  document.getElementById('aclFormTitle').textContent = rule ? t('acl_edit_title') : t('acl_add_title');
  document.getElementById('aclListTypeInput').value = rule ? rule.list_type : 'block';
  document.getElementById('aclMatchTypeInput').value = rule ? rule.match_type : 'ip';
  document.getElementById('aclValueInput').value = rule ? rule.value : '';
  document.getElementById('aclModeInput').value = rule ? rule.mode : 'monitor';
  document.getElementById('aclPriorityInput').value = rule ? rule.priority : 100;
  document.getElementById('aclDescInput').value = rule ? (rule.description || '') : '';
  const scope = (rule && rule.scope) ? rule.scope : [];
  aclScopeFields().forEach(pair => {
    const el = document.getElementById(pair[0]);
    if (el) el.checked = scope.indexOf(pair[1]) !== -1;
  });
  const siteSel = document.getElementById('aclSiteInput');
  siteSel.disabled = !!rule;
  if (rule) siteSel.value = String(rule.site_id);
  document.getElementById('aclFormCard').style.display = '';
}

function closeAclForm() {
  document.getElementById('aclFormCard').style.display = 'none';
  aclEditingId = null;
}

async function saveAclRule() {
  const value = document.getElementById('aclValueInput').value.trim();
  if (!value) { showToast(t('acl_value_required'), 'error'); return; }
  const scopes = aclScopeFields().filter(pair => {
    const el = document.getElementById(pair[0]);
    return el && el.checked;
  }).map(pair => pair[1]);
  const payload = {
    list_type: document.getElementById('aclListTypeInput').value,
    match_type: document.getElementById('aclMatchTypeInput').value,
    value: value,
    scope: scopes,
    mode: document.getElementById('aclModeInput').value,
    priority: Number(document.getElementById('aclPriorityInput').value) || 0,
    description: document.getElementById('aclDescInput').value.trim()
  };
  try {
    let res;
    if (aclEditingId) {
      res = await fetch('/api/acl/rules/' + aclEditingId, {
        method: 'PATCH', headers: authHeaders(), body: JSON.stringify(payload)
      });
    } else {
      const siteVal = document.getElementById('aclSiteInput').value;
      if (!siteVal) { showToast(t('acl_site_required'), 'error'); return; }
      payload.site_id = Number(siteVal);
      res = await fetch('/api/acl/rules', {
        method: 'POST', headers: authHeaders(), body: JSON.stringify(payload)
      });
    }
    const data = await res.json();
    if (!res.ok) { showToast(data.error || t('err_generic'), 'error'); return; }
    showToast(t('acl_saved'), 'success');
    closeAclForm();
    loadAclRules();
  } catch { showToast(t('err_generic'), 'error'); }
}

async function toggleAclRule(id, enable) {
  try {
    const res = await fetch('/api/acl/rules/' + id, {
      method: 'PATCH', headers: authHeaders(), body: JSON.stringify({ is_active: enable })
    });
    const data = await res.json();
    if (!res.ok) { showToast(data.error || t('err_generic'), 'error'); return; }
    loadAclRules();
  } catch { showToast(t('err_generic'), 'error'); }
}

async function deleteAclRuleById(id) {
  if (!confirm(t('acl_confirm_delete'))) return;
  try {
    const res = await fetch('/api/acl/rules/' + id, { method: 'DELETE', headers: authHeaders() });
    if (!res.ok) { showToast(t('err_generic'), 'error'); return; }
    showToast(t('acl_deleted'), 'success');
    loadAclRules();
  } catch { showToast(t('err_generic'), 'error'); }
}

function loadAclView() {
  loadAclSiteOptions().then(loadAclRules);
}

document.getElementById('aclNewBtn')?.addEventListener('click', () => openAclForm(null));
document.getElementById('aclFormCancel')?.addEventListener('click', closeAclForm);
document.getElementById('aclSaveBtn')?.addEventListener('click', saveAclRule);
document.getElementById('aclSiteFilter')?.addEventListener('change', () => loadAclRules());
document.getElementById('aclTypeFilter')?.addEventListener('change', () => loadAclRules());
document.getElementById('aclTableWrap')?.addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-aclact]');
  if (!btn) return;
  const id = Number(btn.getAttribute('data-id'));
  const act = btn.getAttribute('data-aclact');
  if (act === 'edit') {
    const r = aclCache.find(x => x.id === id);
    if (r) openAclForm(r);
    return;
  }
  if (act === 'toggle') { toggleAclRule(id, btn.getAttribute('data-enabled') !== '1'); return; }
  if (act === 'delete') { deleteAclRuleById(id); return; }
});

// ===== DocGuard =====
document.getElementById('docDemo')?.addEventListener('click', () => {
  document.getElementById('docText').value = 'Urgent: verify your account at http://paypal-login.bit.ly/secure password reset. Card 4111111111111111';
  document.getElementById('docFile').value = '';
  showToast(currentLang === 'ar' ? 'تشغيل مثال تصيّد…' : 'Running phishing demo…', 'ok');
  setTimeout(() => document.getElementById('docScanBtn')?.click(), 280);
});

document.getElementById('docScanBtn')?.addEventListener('click', async () => {
  const btn = document.getElementById('docScanBtn');
  const file = document.getElementById('docFile').files[0];
  const text = document.getElementById('docText').value.trim();
  if (!file && !text) { showToast(currentLang === 'ar' ? 'ارفع ملفاً أو الصق نصاً' : 'Upload a file or paste text', 'warn'); return; }
  btn.disabled = true; btn.classList.add('loading');
  try {
    let res;
    if (file) {
      const fd = new FormData();
      fd.append('file', file);
      res = await authedFetch('/api/docguard/scan', { method: 'POST', body: fd });
    } else {
      res = await authedFetch('/api/docguard/analyze-text', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text, filename: 'pasted_text.txt' })
      });
      if (!res.ok) {
        res = await authedFetch('/api/docguard/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ text, filename: 'pasted_text.txt' })
        });
      }
    }
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Scan failed');

    const bag = (data.issues && typeof data.issues === 'object' && !Array.isArray(data.issues)) ? data.issues : data;
    const asArr = (x) => Array.isArray(x) ? x : (x ? [x] : []);
    const urls = asArr(data.suspicious_urls || bag.suspicious_urls || bag.urls);
    const cards = asArr(data.credit_cards || bag.credit_cards || bag.cards);
    const keywords = asArr(data.danger_keywords || data.dangerous_keywords || bag.dangerous_keywords || bag.danger_keywords || bag.keywords);
    const findings = asArr(data.findings || bag.findings);
    const issueCount = Number(data.issues_found ?? data.total_issues ?? data.issues_count ?? (urls.length + cards.length + keywords.length + findings.length)) || 0;

    const lists = [];
    if (urls.length) {
      lists.push([
        currentLang === 'ar' ? 'روابط مشبوهة' : 'Suspicious URLs',
        urls.map(u => {
          if (typeof u === 'string') return u;
          const risk = u.risk != null ? (currentLang === 'ar' ? ` (مخاطر ${u.risk})` : ` (risk ${u.risk})`) : '';
          const reasons = Array.isArray(u.reasons) && u.reasons.length
            ? ' — ' + u.reasons.map(localizeScanReason).join('؛ ')
            : '';
          return (u.url || JSON.stringify(u)) + risk + reasons;
        })
      ]);
    }
    if (cards.length) {
      lists.push([
        currentLang === 'ar' ? 'بطاقات ائتمان مكتشفة' : 'Credit cards detected',
        cards.map(c => {
          if (typeof c === 'string') return c;
          const risk = c.risk != null ? (currentLang === 'ar' ? ` (مخاطر ${c.risk})` : ` (risk ${c.risk})`) : '';
          return (c.card_number_masked || c.masked || c.number || JSON.stringify(c)) + risk;
        })
      ]);
    }
    if (keywords.length) {
      lists.push([
        currentLang === 'ar' ? 'كلمات خطرة' : 'Danger keywords',
        keywords.map(k => {
          if (typeof k === 'string') return k;
          return (k.keyword || k.word || JSON.stringify(k)) + (k.count ? ` × ${k.count}` : '');
        })
      ]);
    }
    if (findings.length) {
      lists.push([
        currentLang === 'ar' ? 'نتائج إضافية' : 'Findings',
        findings.map(f => typeof f === 'string' ? f : (f.rule || f.message || f.description || JSON.stringify(f)))
      ]);
    }

    renderResult(
      document.getElementById('docResult'),
      currentLang === 'ar' ? 'نتيجة الفحص' : 'Scan result',
      data.risk_score,
      data.risk_level || data.level,
      [
        [currentLang === 'ar' ? 'درجة المخاطر' : 'Risk score', data.risk_score ?? 0],
        [currentLang === 'ar' ? 'المستوى' : 'Level', riskLabel(data.risk_score, data.risk_level || data.level)],
        [currentLang === 'ar' ? 'طول النص' : 'Text length', data.text_length ?? data.length ?? '—'],
        [currentLang === 'ar' ? 'المشاكل المكتشفة' : 'Issues found', issueCount]
      ],
      lists
    );
    try { loadOverview(); } catch (e) {}
    showToast(currentLang === 'ar' ? 'تم الفحص بنجاح' : 'Scan complete', Number(data.risk_score) >= 70 ? 'warn' : 'ok');
  } catch (e) {
    showToast(e.message || (currentLang === 'ar' ? 'فشل الفحص — حاول مرة أخرى' : 'Scan failed — try again'), 'err');
  } finally {
    btn.disabled = false;
    btn.classList.remove('loading');
  }
});

// ===== MailGuard =====
document.getElementById('mailDemo')?.addEventListener('click', () => {
  document.getElementById('mailSender').value = 'security@paypal-verify.com';
  document.getElementById('mailSubject').value = 'Urgent: verify your account now';
  document.getElementById('mailBody').value = 'Dear user,\n\nWe detected unusual activity on your account. Click here immediately to verify your identity and update your password, or your access will be suspended within 24 hours.\n\nVerify now: http://bit.ly/paypal-secure-login\n\nRegards,\nSecurity Team';
  showToast(currentLang === 'ar' ? 'تشغيل مثال بريد تصيّد…' : 'Running phishing mail demo…', 'ok');
  setTimeout(() => document.getElementById('mailScanBtn')?.click(), 350);
});

document.getElementById('mailScanBtn')?.addEventListener('click', async () => {
  const btn = document.getElementById('mailScanBtn');
  const sender = document.getElementById('mailSender').value.trim();
  const subject = document.getElementById('mailSubject').value.trim();
  const body = document.getElementById('mailBody').value.trim();
  if (!sender && !subject && !body) { showToast(currentLang==='ar'?'أدخل بيانات البريد':'Enter email fields', 'warn'); return; }
  btn.disabled = true; btn.classList.add('loading');
  try {
    const res = await authedFetch('/api/mailguard/classify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sender, subject, body, content_type: 'text/plain' })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed');
    const scores = data.scores || data.category_scores || {};
    const scoreRows = Object.entries(scores).map(([k, v]) => [classLabel(k), typeof v === 'number' ? Math.round(v * 10) / 10 : v]);
    const lists = [];
    const hitsBag = data.hits || data.details?.hits || {};
    const spamHits = data.spam_hits || hitsBag.spam_hits || data.keyword_hits || data.details?.spam_hits || [];
    const phishingHits = data.phishing_hits || hitsBag.phishing_hits || data.details?.phishing_hits || [];
    const urgentHits = data.urgent_hits || hitsBag.urgent_hits || data.details?.urgent_hits || [];
    const linkIssues = data.link_issues || data.suspicious_urls || data.details?.link_issues || [];
    const fmtHit = (h) => typeof h === 'string' ? h : `${h.keyword || h.word || JSON.stringify(h)}${h.count ? ' ×' + h.count : ''}${h.weight != null ? ' (w' + h.weight + ')' : ''}`;
    if (phishingHits.length) lists.push([currentLang === 'ar' ? 'مؤشرات تصيّد' : 'Phishing signals', phishingHits.map(fmtHit)]);
    if (spamHits.length) lists.push([currentLang === 'ar' ? 'كلمات سبام' : 'Spam keywords', spamHits.map(fmtHit)]);
    if (urgentHits.length) lists.push([currentLang === 'ar' ? 'كلمات استعجال' : 'Urgency keywords', urgentHits.map(h => typeof h === 'string' ? h : `${h.keyword || h.word || JSON.stringify(h)}${h.count ? ' ×' + h.count : ''}`)]);
    if (linkIssues.length) lists.push([currentLang === 'ar' ? 'مشاكل الروابط' : 'Link issues', linkIssues.map(l => {
      if (typeof l === 'string') return localizeScanReason(l);
      const reason = l.reason ? localizeScanReason(l.reason) : '';
      return (l.url || '') + (reason ? ' — ' + reason : (l.url ? '' : JSON.stringify(l)));
    })]);

    renderResult(
      document.getElementById('mailResult'),
      currentLang === 'ar' ? 'التصنيف' : 'Classification',
      data.risk_score ?? data.score,
      data.classification || data.risk_level,
      [
        [currentLang === 'ar' ? 'التصنيف' : 'Class', classLabel(data.classification)],
        [currentLang === 'ar' ? 'درجة المخاطر' : 'Risk', data.risk_score ?? data.score ?? '—'],
        [currentLang === 'ar' ? 'المستوى' : 'Level', riskLabel(data.risk_score, data.classification)],
        [currentLang === 'ar' ? 'طول النص' : 'Length', data.text_length || body.length]
      ].concat(scoreRows),
      lists
    );
    try { loadOverview(); } catch (e) {}
    showToast(currentLang === 'ar' ? 'تم التصنيف' : 'Classified', Number(data.risk_score) >= 70 ? 'warn' : 'ok');
  } catch (e) {
    showToast(e.message || (currentLang === 'ar' ? 'فشل التصنيف' : 'Classify failed'), 'err');
  } finally {
    btn.disabled = false;
    btn.classList.remove('loading');
  }
});

// ===== SysGuard =====
function _numMetric(v) {
  if (v == null) return null;
  if (typeof v === 'number' && !Number.isNaN(v)) return v;
  if (typeof v === 'object') {
    const n = v.percent ?? v.value ?? v.usage ?? v.pct;
    if (typeof n === 'number' && !Number.isNaN(n)) return n;
  }
  const p = parseFloat(v);
  return Number.isNaN(p) ? null : p;
}
function _fmtPct(n) {
  return n == null ? '—' : (Math.round(n * 10) / 10) + '%';
}
async function fetchSysStatus() {
  try {
    const res = await fetch('/api/sysguard/status', { headers: authHeaders() });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 || res.status === 403) {
      const msg = currentLang === 'ar'
        ? 'مقاييس الجهاز متاحة للمسؤول فقط.'
        : 'Host metrics are available to administrators only.';
      const extra = document.getElementById('sysExtra');
      if (extra) { extra.className = 'empty-state'; extra.textContent = msg; }
      return;
    }
    if (!res.ok) throw new Error(data.error || 'Failed');

    const cpu = _numMetric(data.cpu_percent ?? data.cpu);
    const mem = _numMetric(data.memory_percent ?? data.memory);
    const diskObj = (data.disk && typeof data.disk === 'object') ? data.disk : null;
    const disk = _numMetric(data.disk_percent ?? diskObj?.max_used_percent ?? diskObj?.percent ?? diskObj?.partitions?.[0]?.percent ?? data.disk);
    const risk = _numMetric(data.risk_score ?? data.risk);

    document.getElementById('sysCpu').textContent = _fmtPct(cpu);
    document.getElementById('sysMem').textContent = _fmtPct(mem);
    document.getElementById('sysDisk').textContent = _fmtPct(disk);
    const riskEl = document.getElementById('sysRisk');
    riskEl.textContent = risk == null ? '—' : (Math.round(risk * 10) / 10) + (data.risk_level ? ' · ' + data.risk_level : '');

    const memInfo = (data.memory && typeof data.memory === 'object') ? data.memory : {};
    const diskInfo = diskObj || {};
    const part0 = Array.isArray(diskInfo.partitions) && diskInfo.partitions[0] ? diskInfo.partitions[0] : null;
    const procs = data.top_processes || data.processes || [];
    const anomalies = data.anomalies || [];
    let html = '';

    const diskUsed = diskInfo.used_gb ?? part0?.used_gb;
    const diskTotal = diskInfo.total_gb ?? part0?.total_gb;
    if (memInfo.used_gb != null || diskUsed != null) {
      html += '<div style="margin-top:10px;font-size:0.82rem;color:var(--text-secondary);display:flex;flex-wrap:wrap;gap:14px">';
      if (memInfo.used_gb != null) html += `<span>RAM: ${esc(memInfo.used_gb)} / ${esc(memInfo.total_gb)} GB</span>`;
      if (diskUsed != null) html += `<span>Disk: ${esc(diskUsed)} / ${esc(diskTotal)} GB</span>`;
      if (data.history_samples != null) html += `<span>${currentLang==='ar'?'عينات':'Samples'}: ${esc(data.history_samples)}</span>`;
      html += '</div>';
    }

    if (anomalies.length) {
      html += `<div style="margin-top:12px;font-size:0.85rem"><strong>${currentLang==='ar'?'الشذوذ المكتشف':'Anomalies'}</strong><ul class="issue-list">`;
      anomalies.slice(0, 8).forEach(a => {
        html += `<li>${esc(a.title || a.type || 'anomaly')}${a.message ? ' — ' + esc(a.message) : ''}</li>`;
      });
      html += '</ul></div>';
    }

    if (procs.length) {
      html += `<div style="margin-top:12px;font-size:0.85rem"><strong>${currentLang==='ar'?'أعلى العمليات':'Top Processes'}</strong><ul class="issue-list">`;
      procs.slice(0, 8).forEach(p => {
        html += `<li>${esc(p.name || p.pid)} — CPU ${esc(p.cpu_percent ?? 0)}% · RAM ${esc(p.memory_percent ?? 0)}%</li>`;
      });
      html += '</ul></div>';
    }

    document.getElementById('sysExtra').innerHTML = html || `<div class="empty-state">${i18n[currentLang].sys_wait}</div>`;

    const ov = document.getElementById('overviewSys');
    if (ov) {
      ov.className = '';
      ov.innerHTML = `<div class="metric-row" style="margin:0">
        <div class="metric"><div class="val">${_fmtPct(cpu)}</div><div class="lbl">CPU</div></div>
        <div class="metric"><div class="val">${_fmtPct(mem)}</div><div class="lbl">RAM</div></div>
        <div class="metric"><div class="val">${_fmtPct(disk)}</div><div class="lbl">Disk</div></div>
        <div class="metric"><div class="val">${risk == null ? '—' : Math.round(risk)}</div><div class="lbl">Risk</div></div>
      </div>`;
    }
  } catch (e) {
    showToast(e.message || 'SysGuard error', 'err');
  }
}
document.getElementById('sgOnce')?.addEventListener('click', fetchSysStatus);
document.getElementById('sgStream')?.addEventListener('click', function () {
  if (sysTimer) {
    clearInterval(sysTimer); sysTimer = null;
    this.textContent = '▶ ' + i18n[currentLang].sys_stream;
    return;
  }
  fetchSysStatus();
  sysTimer = setInterval(fetchSysStatus, 5000);
  this.textContent = '⏹ ' + (currentLang === 'ar' ? 'إيقاف' : 'Stop');
});

// ===== CamGuard =====
async function loadCamHealth() {
  const box = document.getElementById('camHealthNote');
  try {
    const res = await authedFetch('/api/camguard/health');
    const data = await res.json();
    if (!res.ok) throw new Error('health');
    const yolo = data.yolo_model_loaded
      ? (currentLang === 'ar' ? 'موديل YOLO محمّل' : 'YOLO model loaded')
      : (currentLang === 'ar' ? 'YOLO غير محمّل — كشف الحركة يعمل، كشف الأجسام محدود' : 'YOLO not loaded — motion works, object detection limited');
    const cv = data.opencv_available ? 'OpenCV OK' : 'OpenCV missing';
    const msg = `${cv} · ${yolo}`;
    if (box) {
      box.style.display = 'inline-flex';
      box.textContent = msg;
      box.className = data.yolo_model_loaded ? 'cam-health ok' : 'cam-health warn';
    }
  } catch (e) {
    if (box) {
      box.style.display = 'inline-flex';
      box.className = 'cam-health warn';
      box.textContent = currentLang === 'ar' ? 'تعذر قراءة حالة CamGuard' : 'Could not read CamGuard health';
    }
  }
}

// Demo for CamGuard (mock realistic result)
document.getElementById('camDemo')?.addEventListener('click', () => {
  showToast(currentLang === 'ar' ? 'تشغيل مثال تحليل كاميرا…' : 'Running camera analysis demo…', 'ok');
  const mockScore = 78;
  const mockLevel = 'high';
  renderResult(
    document.getElementById('camResult'),
    currentLang === 'ar' ? 'نتيجة التحليل (مثال)' : 'Analysis result (demo)',
    mockScore,
    mockLevel,
    [
      [currentLang === 'ar' ? 'المخاطر' : 'Risk', mockScore],
      [currentLang === 'ar' ? 'الأجسام' : 'Objects', 3],
      [currentLang === 'ar' ? 'الحركة' : 'Motion', '0.72'],
      [currentLang === 'ar' ? 'YOLO' : 'YOLO', currentLang === 'ar' ? 'محمّل (مثال)' : 'loaded (demo)']
    ],
    [
      [currentLang === 'ar' ? 'الأجسام المكتشفة' : 'Detected objects', [
        'person 94%',
        'backpack 81%',
        'car 67%'
      ]],
      [currentLang === 'ar' ? 'الوسوم' : 'Tags', ['motion_detected', 'person_in_frame', 'night_scene']]
    ]
  );
});

document.getElementById('camScanBtn')?.addEventListener('click', async () => {
  const btn = document.getElementById('camScanBtn');
  const file = document.getElementById('camFile').files[0];
  if (!file) { showToast(currentLang==='ar'?'ارفع صورة':'Upload an image', 'warn'); return; }
  btn.disabled = true; btn.classList.add('loading');
  try {
    const fd = new FormData();
    fd.append('frame', file);
    fd.append('image', file);
    fd.append('camera_id', document.getElementById('camId').value || 'default');
    const res = await authedFetch('/api/camguard/analyze', { method: 'POST', body: fd });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed');
    const tags = data.scene?.tags || data.tags || [];
    const dets = data.detections || data.yolo_detections || [];
    const lists = [];
    if (tags.length) lists.push([currentLang === 'ar' ? 'الوسوم' : 'Tags', tags]);
    if (dets.length) {
      lists.push([
        currentLang === 'ar' ? 'الأجسام المكتشفة' : 'Detected objects',
        dets.slice(0, 20).map(d => {
          if (typeof d === 'string') return d;
          const name = d.name || d.class || d.label || 'object';
          const conf = d.confidence != null ? ` ${Math.round(d.confidence * 100)}%` : '';
          return name + conf;
        })
      ]);
    }
    renderResult(
      document.getElementById('camResult'),
      currentLang === 'ar' ? 'نتيجة التحليل' : 'Analysis',
      data.risk_score,
      data.risk_level,
      [
        [currentLang === 'ar' ? 'المخاطر' : 'Risk', data.risk_score],
        [currentLang === 'ar' ? 'الأجسام' : 'Objects', dets.length],
        [currentLang === 'ar' ? 'الحركة' : 'Motion', data.motion_score ?? data.motion ?? '—'],
        [currentLang === 'ar' ? 'YOLO' : 'YOLO', (data.yolo_model_loaded ? (currentLang === 'ar' ? 'محمّل' : 'loaded') : (data.yolo_available === false ? (currentLang === 'ar' ? 'غير متاح' : 'unavailable') : (currentLang === 'ar' ? 'غير محمّل (حركة فقط)' : 'not loaded (motion only)')))]
      ],
      lists
    );
    try { loadOverview(); } catch (e) {}
    showToast(currentLang === 'ar' ? 'تم التحليل' : 'Analyzed', Number(data.risk_score) >= 70 ? 'warn' : 'ok');
  } catch (e) {
    showToast(e.message || (currentLang === 'ar' ? 'فشل التحليل' : 'Analysis failed'), 'err');
  } finally {
    btn.disabled = false;
    btn.classList.remove('loading');
  }
});

// ===== ScanGuard =====
document.getElementById('scanDemo')?.addEventListener('click', () => {
  const el = document.getElementById('scanText');
  if (el) {
    el.value = [
      'SELECT * FROM users WHERE id = 1 OR 1=1; -- admin bypass',
      '<' + 'script>alert(document.cookie)<' + '/script>',
      'const aws_secret_key = "AKIAIOSFODNN7EXAMPLE";',
      'password = "SuperSecret123!"'
    ].join('\n');
  }
  showToast(currentLang === 'ar' ? 'تشغيل مثال كود…' : 'Running code demo…', 'ok');
  setTimeout(() => document.getElementById('scanScanBtn')?.click(), 350);
});

document.getElementById('scanScanBtn')?.addEventListener('click', async () => {
  const btn = document.getElementById('scanScanBtn');
  const file = document.getElementById('scanFile').files[0];
  const text = document.getElementById('scanText').value.trim();
  if (!file && !text) { showToast(currentLang==='ar'?'ارفع ملفاً أو الصق نصاً':'Upload or paste content', 'warn'); return; }
  btn.disabled = true; btn.classList.add('loading');
  try {
    let res;
    if (file) {
      const fd = new FormData();
      fd.append('file', file);
      res = await authedFetch('/api/scanguard/analyze', { method: 'POST', body: fd });
    } else {
      res = await authedFetch('/api/scanguard/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content: text, text, filename: 'pasted.txt' })
      });
    }
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed');

    const findings = data.findings || data.issues || {};
    const lists = [];
    let totalFound = data.total_issues_found ?? data.issues_found ?? 0;

    if (Array.isArray(findings)) {
      if (findings.length) {
        lists.push([
          currentLang === 'ar' ? 'التفاصيل' : 'Details',
          findings.slice(0, 25).map(i => i.description || i.rule || i.type || JSON.stringify(i))
        ]);
      }
      if (!totalFound) totalFound = findings.length;
    } else if (findings && typeof findings === 'object') {
      const labels = {
        sqli: currentLang === 'ar' ? 'حقن SQL' : 'SQLi',
        xss: 'XSS',
        secrets: currentLang === 'ar' ? 'أسرار حساسة' : 'Secrets',
        log_issues: currentLang === 'ar' ? 'مشاكل سجلات' : 'Log issues',
        generic_issues: currentLang === 'ar' ? 'عام' : 'Generic'
      };
      let count = 0;
      Object.keys(findings).forEach(key => {
        const arr = findings[key];
        if (!Array.isArray(arr) || !arr.length) return;
        count += arr.length;
        lists.push([
          labels[key] || key,
          arr.slice(0, 15).map(i => {
            if (typeof i === 'string') return i;
            const rule = i.rule || i.description || i.type || '';
            const match = i.match ? ` → ${i.match}` : '';
            const line = i.line != null ? ` (L${i.line})` : '';
            return `${rule}${match}${line}`.trim() || JSON.stringify(i);
          })
        ]);
      });
      if (!totalFound) totalFound = count;
    }

    const cat = data.category_summary || {};
    const catRows = Object.entries(cat).filter(([, v]) => v && (v.count > 0)).map(([k, v]) => [k, v.count]);

    renderResult(
      document.getElementById('scanResult'),
      currentLang === 'ar' ? 'نتيجة التدقيق' : 'Audit result',
      data.risk_score,
      data.risk_level,
      [
        [currentLang === 'ar' ? 'المخاطر' : 'Risk', data.risk_score],
        [currentLang === 'ar' ? 'المستوى' : 'Level', riskLabel(data.risk_score, data.risk_level)],
        [currentLang === 'ar' ? 'المشاكل' : 'Issues', totalFound],
        [currentLang === 'ar' ? 'نوع الإدخال' : 'Input type', data.detected_input_type || '—']
      ].concat(catRows),
      lists
    );
    try { loadOverview(); } catch (e) {}
    showToast(currentLang === 'ar' ? 'تم التدقيق' : 'Audit complete', Number(data.risk_score) >= 70 ? 'warn' : 'ok');
  } catch (e) {
    showToast(e.message || (currentLang === 'ar' ? 'فشل التدقيق' : 'Audit failed'), 'err');
  } finally {
    btn.disabled = false;
    btn.classList.remove('loading');
  }
});

// Init
setLang('ar');

async function restoreSession() {
  try {
    const res = await fetch('/api/auth/me');
    if (res.ok) {
      const data = await res.json();
      if (data.user) {
        localStorage.setItem('user', JSON.stringify(data.user));
        localStorage.removeItem('token');
        sessionStorage.removeItem('demoToken');
        setLoggedIn(data.user);
        return;
      }
    }
  } catch (_) {}
  localStorage.removeItem('token');
  localStorage.removeItem('user');
  sessionStorage.removeItem('demoToken');
  setGuest();
}

(function initSidebar() {
  const sb = document.getElementById('sidebar');
  const main = document.getElementById('main');
  if (!sb) return;
  if (window.innerWidth > 900) {
    sb.classList.remove('closed');
    sb.classList.add('open');
    if (main) main.classList.remove('full');
  } else {
    sb.classList.add('closed');
    sb.classList.remove('open');
  }
})();

document.getElementById('overviewDemoBtn')?.addEventListener('click', () => {
  showView('docguard');
  setTimeout(() => document.getElementById('docDemo')?.click(), 220);
});

async function checkApiHealth() {
  const el = document.getElementById('apiStatus');
  const tx = document.getElementById('apiStatusText');
  if (!el) return;
  try {
    const res = await fetch('/api/health', { cache: 'no-store' });
    if (!res.ok) throw new Error();
    el.classList.add('ok'); el.classList.remove('bad');
    tx.textContent = currentLang === 'ar' ? 'متصل' : 'Online';
  } catch {
    el.classList.add('bad'); el.classList.remove('ok');
    tx.textContent = currentLang === 'ar' ? 'غير متصل' : 'Offline';
  }
}

(async function boot() {
  await restoreSession();
  showView('overview');
  loadOverview();
  checkApiHealth();
  setInterval(checkApiHealth, 60000);
  const q = new URLSearchParams(location.search).get('demo');
  if (!q) return;
  const map = { doc: 'docguard', mail: 'mailguard', sys: 'sysguard', cam: 'camguard', scan: 'scanguard' };
  const view = map[q] || q;
  setTimeout(() => {
    showView(view);
    if (view === 'docguard') document.getElementById('docDemo')?.click();
    if (view === 'mailguard') document.getElementById('mailDemo')?.click();
    if (view === 'scanguard') document.getElementById('scanDemo')?.click();
    if (view === 'camguard') document.getElementById('camDemo')?.click();
    if (view === 'sysguard') fetchSysStatus();
  }, 400);
})();
