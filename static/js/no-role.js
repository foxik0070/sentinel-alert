// The notice for an LDAP account without a role: language as in the application, and sign out.
const lang = localStorage.getItem('alert_lang')
    || ((navigator.language || '').toLowerCase().startsWith('cs') ? 'cs' : 'en');
document.documentElement.lang = lang === 'cs' ? 'cs' : 'en';
document.querySelectorAll('[data-signout]').forEach(btn => btn.addEventListener('click', async () => {
    await fetch('/api/logout', { method: 'POST' });
    location.href = '/';
}));
