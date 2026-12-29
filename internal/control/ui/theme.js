'use strict';
// Runs before the page is drawn, so there is no flash of the wrong theme. All
// colours are in themes.css, made by the program from the files in themes/.
const Theme = {
  mem: {}, system: matchMedia('(prefers-color-scheme: dark)'),
  get(k, d) { try { return this.mem[k] ?? localStorage.getItem('dwaalspoor.' + k) ?? d; } catch { return d; } },
  set(k, v) { this.mem[k] = v; try { localStorage.setItem('dwaalspoor.' + k, v); } catch { /* only for this visit */ } this.apply(); },
  // mode is auto, light or dark. Light and dark each remember their own theme.
  mode() { return this.get('mode', 'auto'); },
  dark() { return this.mode() === 'auto' ? this.system.matches : this.mode() === 'dark'; },
  id(dark) { return this.get(dark ? 'dark' : 'light', dark ? 'catppuccin-mocha' : 'catppuccin-latte'); },
  accent(id) { let a; try { a = JSON.parse(this.get('accents', '{}'))[id]; } catch { /* default */ } return typeof a === 'string' && /^[a-z0-9-]+$/.test(a) ? a : 'default'; },
  setAccent(id, a) { let all = {}; try { all = JSON.parse(this.get('accents', '{}')); } catch { /* start again */ } this.set('accents', JSON.stringify({ ...all, [id]: a })); },
  paint(el, id) { // the variables of a theme, on any element
    const a = this.accent(id);
    el.dataset.theme = id;
    el.style.setProperty('--accent', `var(--a-${a}, var(--a-default))`);
    el.style.setProperty('--on-accent', `var(--on-${a}, var(--on-default))`);
  },
  apply() {
    const root = document.documentElement, d = this.dark();
    this.paint(root, this.id(d));
    if (!getComputedStyle(root).getPropertyValue('--bg')) this.paint(root, d ? 'catppuccin-mocha' : 'catppuccin-latte'); // a theme that was removed
  },
};
Theme.apply();
Theme.system.addEventListener('change', () => Theme.apply());
if (location.pathname === '/login') {
  // Half of the login is a cookie, and this is the other half. A cookie goes to
  // every port of this computer, this stays with the page of the node.
  const half = document.querySelector('meta[name=half]')?.content;
  try { if (half) localStorage.setItem('dwaalspoor.half', half); } catch { /* then you cannot log in */ }
  location.replace('/');
}
