// UI translations (Czech / English).
//
// Dictionaries live in static/js/i18n/<area>.js and register themselves with
// i18nAdd({cs: {...}, en: {...}}). Static HTML carries data-i18n (text),
// data-i18n-title, data-i18n-placeholder and data-i18n-html; texts built in JS
// call tr(<key>, {var: value}) and re-render on the 'alert:lang' event.
// The function is called tr(), not t(): several modules use a local `t`.
const I18N = {cs: {}, en: {}};

function i18nAdd(dict) {
    for (const lang of ['cs', 'en']) Object.assign(I18N[lang], (dict && dict[lang]) || {});
}

// data-lang: the page inside the phone application has the language of the application
let currentLang = document.documentElement.dataset.lang || localStorage.getItem('alert_lang')
    || ((navigator.language || '').toLowerCase().startsWith('cs') ? 'cs' : 'en');

function tr(key, vars) {
    let s = I18N[currentLang][key];
    if (s === undefined) s = I18N.en[key];
    if (s === undefined) s = I18N.cs[key];
    if (s === undefined) s = key;
    if (vars) for (const [k, v] of Object.entries(vars)) s = s.split('{' + k + '}').join(String(v));
    return s;
}

function applyI18n(root) {
    const r = root || document;
    r.querySelectorAll('[data-i18n]').forEach(el => { el.textContent = tr(el.dataset.i18n); });
    r.querySelectorAll('[data-i18n-html]').forEach(el => { el.innerHTML = tr(el.dataset.i18nHtml); });
    r.querySelectorAll('[data-i18n-title]').forEach(el => { el.title = tr(el.dataset.i18nTitle); });
    r.querySelectorAll('[data-i18n-aria-label]').forEach(el => { el.setAttribute('aria-label', tr(el.dataset.i18nAriaLabel)); });
    r.querySelectorAll('[data-i18n-placeholder]').forEach(el => { el.placeholder = tr(el.dataset.i18nPlaceholder); });
    document.documentElement.lang = currentLang;
    document.querySelectorAll('[data-lang-toggle]').forEach(el => { el.textContent = currentLang === 'cs' ? 'EN' : 'CS'; });
}

function toggleLang() {
    currentLang = currentLang === 'cs' ? 'en' : 'cs';
    localStorage.setItem('alert_lang', currentLang);
    applyI18n();
    // Texts built in JS re-render in the new language.
    document.dispatchEvent(new CustomEvent('alert:lang', {detail: currentLang}));
}

document.addEventListener('DOMContentLoaded', () => applyI18n());

// Server log events may carry both language variants (msg_i18n); English msg otherwise.
function trMsg(m) {
    return (m && m.msg_i18n && m.msg_i18n[currentLang]) || (m && m.msg) || '';
}
