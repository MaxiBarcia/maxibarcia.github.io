(() => {
  const root = document.documentElement;
  let storedTheme = null;

  try {
    storedTheme = localStorage.getItem('theme');
  } catch (_) {
    // Ignore storage errors so theme boot never blocks rendering.
  }

  const dark = storedTheme ? storedTheme === 'dark' : true;

  root.classList.toggle('dark', dark);
  root.style.colorScheme = dark ? 'dark' : 'light';
})();
