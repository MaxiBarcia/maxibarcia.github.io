import Alpine from 'alpinejs';

window.Alpine = Alpine;

const THEME_STORAGE_KEY = 'theme';

function readStoredTheme() {
  try {
    return localStorage.getItem(THEME_STORAGE_KEY);
  } catch (_) {
    return null;
  }
}

function writeStoredTheme(theme) {
  try {
    localStorage.setItem(THEME_STORAGE_KEY, theme);
  } catch (_) {
    // Ignore storage errors; the current page can still use the selected theme.
  }
}

function prefersReducedMotion() {
  return window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;
}

function applyTheme(dark) {
  document.documentElement.classList.toggle('dark', dark);
  document.documentElement.style.colorScheme = dark ? 'dark' : 'light';
}

Alpine.data('themeToggle', () => ({
  dark: false,
  init() {
    const stored = readStoredTheme();
    this.dark = stored
      ? stored === 'dark'
      : true;
    this.apply();
  },
  toggle() {
    this.dark = !this.dark;
    writeStoredTheme(this.dark ? 'dark' : 'light');
    this.apply();
    window.dispatchEvent(new CustomEvent('theme-changed', { detail: { dark: this.dark } }));
  },
  apply() {
    applyTheme(this.dark);
  },
}));

Alpine.data('terminalPortfolio', (config = {}) => ({
  commands: {},
  quickCommands: [],
  history: [],
  input: '',
  isProcessing: false,
  isFullscreen: false,
  bootCompleted: false,
  reducedMotion: false,
  prompt: {
    user: config.user || 'guest',
    host: config.host || 'MacBook-Pro',
    directory: config.directory || '~',
  },
  autoCommand: config.autoCommand || 'help',

  init() {
    this.reducedMotion = prefersReducedMotion();
    this.$nextTick(() => {
      this.loadCommands();
      this.boot();
    });
  },

  loadCommands() {
    const templates = this.$root.querySelectorAll('template[data-terminal-command]');

    templates.forEach((template) => {
      const command = template.dataset.terminalCommand;
      const weight = Number.parseInt(template.dataset.weight || '999', 10);
      const definition = {
        name: command,
        label: template.dataset.label || command,
        description: template.dataset.description || '',
        quick: template.dataset.quick === 'true',
        weight,
        html: template.innerHTML.trim(),
      };

      this.commands[command] = definition;

      if (definition.quick) {
        this.quickCommands.push(definition);
      }
    });

    this.quickCommands.sort((a, b) => a.weight - b.weight || a.label.localeCompare(b.label));
  },

  async boot() {
    this.isProcessing = true;

    const now = new Date();
    const bootMessages = [
      'System initializing...',
      'Loading profile modules: OK',
      `Restored session: ${now.toDateString()}`,
    ];

    for (const message of bootMessages) {
      this.pushOutput(`<div class="mb-1 text-xs text-slate-600 dark:text-slate-500">${this.escapeHtml(message)}</div>`);
      await this.wait(this.reducedMotion ? 0 : 100);
    }

    this.pushOutput('<div class="mb-4 mt-2 text-slate-700 dark:text-slate-400">Type <span class="font-bold text-accent-cyan">help</span> to see available commands.</div>');

    this.isProcessing = false;
    this.bootCompleted = true;
    this.focusInput();

    if (this.autoCommand) {
      await this.processCommand(this.autoCommand, true);
    }
  },

  recordThemeChange(isDark) {
    if (!this.bootCompleted) return;
    const mode = isDark ? 'Dark' : 'Light';
    this.pushOutput(`<div class="mb-4 text-xs italic text-slate-700 dark:text-slate-400">[System] Theme switched to ${mode} mode.</div>`);
  },

  async submit() {
    const command = this.input.trim();
    await this.processCommand(command);
  },

  async runQuickCommand(command) {
    await this.processCommand(command, true);
  },

  toggleFullscreen() {
    this.isFullscreen = !this.isFullscreen;
    this.updateFullscreenState();
  },

  exitFullscreen() {
    if (!this.isFullscreen) return;
    this.isFullscreen = false;
    this.updateFullscreenState();
  },

  updateFullscreenState() {
    document.body.classList.toggle('overflow-hidden', this.isFullscreen);
    this.focusInput();
  },

  async processCommand(commandString, simulateTyping = false) {
    if (this.isProcessing) return;

    this.isProcessing = true;

    if (simulateTyping) {
      this.input = '';
      await this.typeCommand(commandString);
      await this.wait(this.reducedMotion ? 0 : 150);
    }

    this.pushCommand(commandString);
    this.input = '';

    const args = commandString.split(' ').filter(Boolean);
    const command = (args[0] || '').toLowerCase();

    if (command === 'clear') {
      this.history = [];
      this.isProcessing = false;
      this.focusInput();
      return;
    }

    const output = this.resolveCommand(command, args);

    if (output) {
      this.pushOutput(output);
    }

    this.isProcessing = false;
    this.focusInput();
  },

  resolveCommand(command, args) {
    if (!command) return '';

    if (command === 'date') {
      return `<div class="mb-4 text-slate-800 dark:text-slate-300">${this.escapeHtml(new Date().toString())}</div>`;
    }

    if (command === 'echo') {
      return `<div class="mb-4 text-slate-800 dark:text-slate-300">${this.escapeHtml(args.slice(1).join(' '))}</div>`;
    }

    if (command === 'sudo') {
      return '<div class="mb-4 font-bold text-red-500">guest is not in the sudoers file. This incident will be reported.</div>';
    }

    if (this.commands[command]) {
      return `<div class="mb-4 text-slate-800 dark:text-slate-300">${this.commands[command].html}</div>`;
    }

    return `<div class="mb-4 text-red-400">bash: ${this.escapeHtml(command)}: command not found. Type 'help' to see available commands.</div>`;
  },

  pushCommand(command) {
    this.history.push({ type: 'command', command });
    this.scrollToBottom();
  },

  pushOutput(html) {
    this.history.push({ type: 'output', html });
    this.scrollToBottom();
  },

  async typeCommand(command) {
    if (this.reducedMotion) {
      this.input = command;
      this.scrollToBottom();
      return;
    }

    for (const char of command) {
      this.input += char;
      this.scrollToBottom();
      await this.wait(20 + Math.random() * 40);
    }
  },

  focusInput() {
    this.$nextTick(() => {
      this.$refs.input?.focus();
      this.scrollToBottom();
    });
  },

  scrollToBottom() {
    this.$nextTick(() => {
      if (this.$refs.container) {
        this.$refs.container.scrollTop = this.$refs.container.scrollHeight;
      }
    });
  },

  wait(milliseconds) {
    return new Promise((resolve) => setTimeout(resolve, milliseconds));
  },

  escapeHtml(value) {
    return String(value)
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;')
      .replaceAll("'", '&#039;');
  },
}));

function initPostToc() {
  const tocLinks = Array.from(document.querySelectorAll('[data-toc-link]'));
  if (!tocLinks.length) return;

  const sections = tocLinks
    .map((link) => document.getElementById(link.dataset.target))
    .filter(Boolean);

  if (!sections.length) return;

  const activeOffset = 112;
  let ticking = false;

  const setActive = (id) => {
    tocLinks.forEach((link) => {
      link.classList.toggle('toc-active', link.dataset.target === id);
    });
  };

  const sectionTop = (section) => section.getBoundingClientRect().top + window.scrollY;

  const updateActive = () => {
    const scrollPosition = window.scrollY + activeOffset;
    let activeSection = sections[0];

    for (const section of sections) {
      if (sectionTop(section) <= scrollPosition) {
        activeSection = section;
      } else {
        break;
      }
    }

    setActive(activeSection.id);
    ticking = false;
  };

  const requestUpdate = () => {
    if (ticking) return;
    ticking = true;
    window.requestAnimationFrame(updateActive);
  };

  tocLinks.forEach((link) => {
    link.addEventListener('click', (event) => {
      const section = document.getElementById(link.dataset.target);
      if (!section) return;

      event.preventDefault();
      setActive(section.id);
      section.scrollIntoView({ behavior: 'smooth', block: 'start' });
      window.history.pushState(null, '', `#${section.id}`);
    });
  });

  window.addEventListener('scroll', requestUpdate, { passive: true });
  window.addEventListener('resize', requestUpdate);
  updateActive();
}

function initPageShare() {
  const shareButton = document.querySelector('[data-share-page]');
  if (!shareButton) return;

  shareButton.addEventListener('click', async () => {
    const shareData = {
      title: document.title,
      url: window.location.href,
    };

    try {
      if (navigator.share) {
        await navigator.share(shareData);
      } else if (navigator.clipboard) {
        await navigator.clipboard.writeText(shareData.url);
        shareButton.textContent = 'Copied_URL.sh';
        window.setTimeout(() => {
          shareButton.textContent = 'Share_Log.sh';
        }, 1600);
      }
    } catch (_error) {
      // Ignore cancelled native share dialogs.
    }
  });
}

async function copyTextToClipboard(text) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }

  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  textarea.style.position = 'fixed';
  textarea.style.top = '-9999px';
  textarea.style.opacity = '0';
  document.body.append(textarea);
  textarea.select();

  try {
    document.execCommand('copy');
  } finally {
    textarea.remove();
  }
}

function initCodeBlockCopy() {
  const codeBlocks = document.querySelectorAll('.nerdy-prose pre');
  if (!codeBlocks.length) return;

  codeBlocks.forEach((pre) => {
    if (pre.closest('.nerdy-code-block')) return;

    const wrapper = document.createElement('div');
    wrapper.className = 'nerdy-code-block';

    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'nerdy-code-copy-button';
    button.textContent = 'Copy';
    button.setAttribute('aria-label', 'Copy code to clipboard');

    pre.before(wrapper);
    wrapper.append(pre, button);

    button.addEventListener('click', async () => {
      try {
        const code = pre.querySelector('code')?.textContent ?? pre.textContent;
        await copyTextToClipboard(code.trimEnd());
        button.textContent = 'Copied';
        button.classList.add('nerdy-code-copy-button--copied');
      } catch (_error) {
        button.textContent = 'Failed';
      }

      window.setTimeout(() => {
        button.textContent = 'Copy';
        button.classList.remove('nerdy-code-copy-button--copied');
      }, 1600);
    });
  });
}

function initParticles() {
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

  const canvas = document.querySelector('.bg-particles');
  if (!canvas) return;

  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  const rootStyles = getComputedStyle(document.documentElement);
  let colorA = rootStyles.getPropertyValue('--particle-a').trim() || '#00ffcc';
  let colorB = rootStyles.getPropertyValue('--particle-b').trim() || '#ff0055';

  const hexToRgba = (hex, alpha) => {
    const value = hex.replace('#', '');
    const full = value.length === 3
      ? value.split('').map((char) => char + char).join('')
      : value;
    const num = Number.parseInt(full, 16);
    if (Number.isNaN(num)) return `rgba(0, 255, 204, ${alpha})`;
    return `rgba(${(num >> 16) & 255},${(num >> 8) & 255},${num & 255},${alpha})`;
  };

  const refreshColors = () => {
    const styles = getComputedStyle(document.documentElement);
    colorA = styles.getPropertyValue('--particle-a').trim() || colorA;
    colorB = styles.getPropertyValue('--particle-b').trim() || colorB;
  };

  const mouse = { x: -1e4, y: -1e4 };
  let width = 0;
  let height = 0;
  let particles = [];
  let frame = 0;
  let resizeTimer = 0;

  const resize = () => {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const count = Math.min(80, Math.floor((width * height) / 18000));
    particles = Array.from({ length: count }, () => ({
      x: Math.random() * width,
      y: Math.random() * height,
      vx: (Math.random() - 0.5) * 0.35,
      vy: (Math.random() - 0.5) * 0.35,
      r: Math.random() * 1.8 + 0.6,
    }));
  };

  const draw = () => {
    ctx.clearRect(0, 0, width, height);

    for (let i = 0; i < particles.length; i++) {
      const p = particles[i];

      for (let j = i + 1; j < particles.length; j++) {
        const q = particles[j];
        const dx = p.x - q.x;
        const dy = p.y - q.y;
        const dist = Math.hypot(dx, dy);

        if (dist < 110) {
          ctx.strokeStyle = hexToRgba(colorA, (1 - dist / 110) * 0.22);
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.moveTo(p.x, p.y);
          ctx.lineTo(q.x, q.y);
          ctx.stroke();
        }
      }

      ctx.fillStyle = i % 3 === 0 ? hexToRgba(colorB, 0.5) : hexToRgba(colorA, 0.55);
      ctx.beginPath();
      ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
      ctx.fill();

      const dm = Math.hypot(p.x - mouse.x, p.y - mouse.y);
      if (dm < 150) {
        ctx.strokeStyle = hexToRgba(colorB, (1 - dm / 150) * 0.3);
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(p.x, p.y);
        ctx.lineTo(mouse.x, mouse.y);
        ctx.stroke();
      }

      p.x += p.vx;
      p.y += p.vy;

      if (p.x < -10) p.x = width + 10;
      if (p.x > width + 10) p.x = -10;
      if (p.y < -10) p.y = height + 10;
      if (p.y > height + 10) p.y = -10;
    }

    frame = window.requestAnimationFrame(draw);
  };

  const start = () => {
    if (!frame) frame = window.requestAnimationFrame(draw);
  };

  const stop = () => {
    if (frame) {
      window.cancelAnimationFrame(frame);
      frame = 0;
    }
  };

  resize();
  window.addEventListener('resize', () => {
    window.clearTimeout(resizeTimer);
    resizeTimer = window.setTimeout(resize, 200);
  }, { passive: true });
  window.addEventListener('mousemove', (event) => {
    mouse.x = event.clientX;
    mouse.y = event.clientY;
  }, { passive: true });
  window.addEventListener('mouseout', () => {
    mouse.x = -1e4;
    mouse.y = -1e4;
  });
  window.addEventListener('theme-changed', refreshColors);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      stop();
    } else {
      start();
    }
  });

  start();
}

function initWriteupsFilter() {
  const root = document.querySelector('[data-writeups-root]');
  if (!root) return;

  const input = root.querySelector('[data-writeups-search]');
  const buttons = Array.from(root.querySelectorAll('[data-writeup-tag]'));
  const cards = Array.from(root.querySelectorAll('[data-writeup-card]'));
  const countEl = root.querySelector('[data-writeups-count]');
  const emptyEl = root.querySelector('[data-writeups-empty]');
  let activeTag = '';

  const apply = () => {
    const query = (input?.value || '').trim().toLowerCase();
    let visible = 0;

    cards.forEach((card) => {
      const text = card.dataset.search || '';
      const tags = (card.dataset.tags || '').split('|').filter(Boolean);
      const matchesQuery = !query || text.includes(query);
      const matchesTag = !activeTag || tags.includes(activeTag);
      const show = matchesQuery && matchesTag;
      card.style.display = show ? '' : 'none';
      if (show) visible += 1;
    });

    if (countEl) {
      countEl.textContent = `${visible} writeup${visible === 1 ? '' : 's'}`;
    }
    if (emptyEl) {
      emptyEl.style.display = visible > 0 ? 'none' : '';
    }
  };

  input?.addEventListener('input', apply);

  buttons.forEach((button) => {
    button.addEventListener('click', () => {
      const tag = button.dataset.writeupTag || '';
      activeTag = tag === activeTag ? '' : tag;
      buttons.forEach((b) => {
        const on = (b.dataset.writeupTag || '') === activeTag;
        b.classList.toggle('is-active', on);
        b.setAttribute('aria-pressed', on ? 'true' : 'false');
      });
      apply();
    });
  });
}

document.addEventListener('DOMContentLoaded', () => {
  initPostToc();
  initPageShare();
  initCodeBlockCopy();
  initParticles();
  initWriteupsFilter();
});

Alpine.start();
