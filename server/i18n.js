'use strict';
// Server-side strings (email / webhook bodies). UI strings live in public/i18n.js.

const L = {
  ar: {
    dir: 'rtl',
    mailSubject: (n, critical) => `[MiniSIEM] ${n} تنبيه جديد${critical ? ' - منها ' + critical + ' حرج' : ''}`,
    mailIntro: 'تنبيهات جديدة من MiniSIEM:',
    mailFooter: 'هذه رسالة آلية من MiniSIEM. عدّل إعدادات الإيميل من صفحة الإعدادات.',
    fieldTime: 'الوقت',
    fieldRule: 'القاعدة',
    fieldSeverity: 'الخطورة',
    fieldEntity: 'الكيان',
    fieldCount: 'عدد التكرار',
    fieldWhy: 'سبب التنبيه',
    severity: { info: 'معلومة', low: 'منخفض', medium: 'متوسط', high: 'عالي', critical: 'حرج' },
    testSubject: '[MiniSIEM] رسالة تجربة',
    testBody: 'لو وصلتك الرسالة دي، إعدادات الإيميل شغالة صح.',
    webhookTest: 'اختبار Webhook من MiniSIEM',
    auditIngest: 'إدخال لوجز',
    auditLogin: 'تسجيل دخول',
    auditLoginFail: 'محاولة دخول فاشلة',
    auditSettings: 'تعديل إعدادات',
    auditRule: 'تعديل قاعدة',
    auditExport: 'تصدير بيانات',
    auditAlert: 'تحديث تنبيه'
  },
  en: {
    dir: 'ltr',
    mailSubject: (n, critical) => `[MiniSIEM] ${n} new alert${n === 1 ? '' : 's'}${critical ? ' (' + critical + ' critical)' : ''}`,
    mailIntro: 'New alerts from MiniSIEM:',
    mailFooter: 'Automated message from MiniSIEM. Change email settings on the Settings page.',
    fieldTime: 'Time',
    fieldRule: 'Rule',
    fieldSeverity: 'Severity',
    fieldEntity: 'Entity',
    fieldCount: 'Count',
    fieldWhy: 'Why',
    severity: { info: 'Info', low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical' },
    testSubject: '[MiniSIEM] Test message',
    testBody: 'If you received this, your email settings work.',
    webhookTest: 'Webhook test from MiniSIEM',
    auditIngest: 'Log ingest',
    auditLogin: 'Login',
    auditLoginFail: 'Failed login',
    auditSettings: 'Settings change',
    auditRule: 'Rule change',
    auditExport: 'Data export',
    auditAlert: 'Alert update'
  }
};

function t(lang) {
  return L[lang === 'en' ? 'en' : 'ar'];
}

module.exports = { t, L };
