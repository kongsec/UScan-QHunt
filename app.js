/**
 * URLScan Cyborg Query Forge — app.js
 * All logic runs locally in the browser. Zero network calls (except opening urlscan.io links).
 *
 * Sections:
 *  1. Constants & configuration
 *  2. DOM helpers
 *  3. Input normalization & validation
 *  4. Query generation engine
 *  5. Confidence scoring
 *  6. AI Suggestions panel
 *  7. Campaign mode presets
 *  8. Output rendering (typing reveal + instant)
 *  9. Clipboard & export
 * 10. Toast notifications
 * 11. Self-test / diagnostics
 * 12. Event wiring & init
 */

'use strict';

/* ══════════════════════════════════════════════════════════════
   1. CONSTANTS & CONFIGURATION
   ══════════════════════════════════════════════════════════════ */

/** Absolute maximum number of generated queries. */
const MAX_QUERIES = 35;
/** Default target without optional modules. */
const DEFAULT_QUERIES = 20;

/** Phishing trigger keywords used for scoring. */
const PHISHING_TRIGGERS = ['login', 'verify', 'secure', 'reset', 'update', 'billing',
  'account', 'password', 'signin', 'credential', 'support', 'suspend', 'confirm'];

/** Strong title signals used for scoring. */
const STRONG_TITLES = ['sign in', 'account', 'verify', 'password', 'secure', 'login',
  'authenticate', 'two-factor', '2fa', 'suspended', 'confirm'];

/**
 * Brand → product keyword mapping for AI suggestions.
 * Keys are lowercase. Each brand can match on substrings.
 */
const BRAND_PRODUCTS = {
  google:    ['gmail', 'drive', 'workspace', 'ads', 'gemini', 'docs', 'meet', 'cloud', 'pay', 'wallet'],
  microsoft: ['outlook', 'office', 'onedrive', 'teams', 'azure', '365', 'live', 'login'],
  apple:     ['icloud', 'appleid', 'itunes', 'support', 'verify', 'id', 'login'],
  meta:      ['facebook', 'meta', 'instagram', 'whatsapp', 'business', 'ads', 'verify'],
  facebook:  ['facebook', 'meta', 'instagram', 'whatsapp', 'business', 'ads', 'verify'],
  amazon:    ['prime', 'aws', 'kindle', 'seller', 'pay', 'billing', 'account'],
  paypal:    ['paypal', 'invoice', 'billing', 'resolution', 'login', 'secure'],
};

/** Fallback keywords for unknown brands. */
const GENERIC_PRODUCTS = ['account', 'login', 'verify', 'secure', 'support', 'update', 'billing', 'payment'];

/** TLDs for abuse queries. */
const ABUSE_TLDS = ['.top', '.xyz', '.live', '.online', '.site'];

/** CDN / noise domains excluded by the noise-reduction toggle. */
const NOISE_DOMAINS = ['cloudfront.net', 'azureedge.net', 'akamaihd.net'];

/** Google brand-specific infra exclusions. */
const GOOGLE_INFRA_DOMAINS = ['gstatic.com', 'googleusercontent.com', 'appspot.com', 'firebaseapp.com'];

/**
 * Simple ASCII homoglyph substitution rules: [from, to].
 * Only generates a variant when it differs from the original.
 */
const GLYPH_RULES = [
  [/o/g, '0'],
  [/l/g, '1'],
  [/i/g, '1'],
  [/g/g, 'q'],
  [/e/g, '3'],
  [/a/g, '@'],
];

/** Campaign mode → toggle configuration. */
const CAMPAIGN_CONFIGS = {
  custom:     { tld: null, apk: null, products: null, homoglyph: null },
  credential: { tld: false, apk: false, products: false, homoglyph: false },
  suspension: { tld: false, apk: false, products: false, homoglyph: false },
  product:    { tld: false, apk: false, products: true,  homoglyph: false },
  malware:    { tld: false, apk: true,  products: false, homoglyph: false },
  tld:        { tld: true,  apk: false, products: false, homoglyph: false },
};

/* ══════════════════════════════════════════════════════════════
   2. DOM HELPERS
   ══════════════════════════════════════════════════════════════ */

/** @param {string} id @returns {HTMLElement} */
const $id = id => document.getElementById(id);

/** @param {string} sel @param {Element} [ctx] @returns {Element} */
const $  = (sel, ctx = document) => ctx.querySelector(sel);

/** @param {string} tag @param {Object} [attrs] @param {string} [text] @returns {Element} */
function el(tag, attrs = {}, text = '') {
  const e = document.createElement(tag);
  Object.entries(attrs).forEach(([k, v]) => {
    if (k === 'class') e.className = v;
    else e.setAttribute(k, v);
  });
  if (text) e.textContent = text;
  return e;
}

/* ══════════════════════════════════════════════════════════════
   3. INPUT NORMALIZATION & VALIDATION
   ══════════════════════════════════════════════════════════════ */

/**
 * Strips protocol, trailing slashes, and path from a URL-like string.
 * "https://accounts.google.com/path" → "accounts.google.com"
 * @param {string} raw
 * @returns {string}
 */
function normalizeDomain(raw) {
  let s = raw.trim().toLowerCase();
  s = s.replace(/^https?:\/\//i, '');
  s = s.replace(/^www\./i, '');
  s = s.split('/')[0];   // strip path
  s = s.split('?')[0];   // strip query
  s = s.split('#')[0];   // strip hash
  return s;
}

/**
 * Extracts the Second-Level Domain from a hostname.
 * "accounts.google.com" → "google"
 * "pay.google.co.uk"    → "google"   (heuristic: 3rd from end if TLD looks like cc-TLD pair)
 * @param {string} hostname normalized hostname
 * @returns {string}
 */
function extractBrandCore(hostname) {
  const parts = hostname.split('.').filter(Boolean);
  if (parts.length === 0) return '';
  if (parts.length === 1) return parts[0];
  // Very short cc-TLD pairs like .co.uk, .com.au → SLD is index -3
  const last = parts[parts.length - 1];
  const second = parts[parts.length - 2];
  if (last.length === 2 && second.length <= 3 && parts.length >= 3) {
    return parts[parts.length - 3];
  }
  return parts[parts.length - 2];
}

/**
 * Validates and normalizes domain input.
 * Returns { valid, domain, error }
 * @param {string} raw
 */
function validateDomain(raw) {
  const domain = normalizeDomain(raw);
  if (!domain) return { valid: false, domain, error: 'Domain is required.' };
  if (!domain.includes('.')) return { valid: false, domain, error: 'Domain must contain at least one dot (e.g. google.com).' };
  if (/\s/.test(domain)) return { valid: false, domain, error: 'Domain must not contain spaces.' };
  return { valid: true, domain, error: '' };
}

/* ══════════════════════════════════════════════════════════════
   4. QUERY GENERATION ENGINE
   ══════════════════════════════════════════════════════════════ */

/**
 * Builds the NOT exclusion suffix for every query.
 * @param {string} targetDomain
 * @param {string} brandNameLower
 * @param {string[]} extraExclusions
 * @param {boolean} noiseReduction
 * @returns {string}
 */
function buildExclusions(targetDomain, brandNameLower, extraExclusions, noiseReduction) {
  const parts = [`NOT page.domain:"${targetDomain}"`];

  // Google-specific infra domains
  if (brandNameLower.includes('google')) {
    GOOGLE_INFRA_DOMAINS.forEach(d => parts.push(`NOT page.domain:"${d}"`));
  }

  // Noise reduction CDN exclusions
  if (noiseReduction) {
    NOISE_DOMAINS.forEach(d => parts.push(`NOT page.domain:"${d}"`));
  }

  // Extra user-defined exclusions
  extraExclusions
    .filter(d => d.trim().length > 0)
    .forEach(d => parts.push(`NOT page.domain:"${d.trim()}"`));

  return parts.join(' ');
}

/**
 * Generates ASCII homoglyph variants for a given string.
 * Each rule is applied independently (not combined) to avoid combinatorial explosion.
 * @param {string} str
 * @returns {string[]} unique variants that differ from the original
 */
function generateHomoglyphs(str) {
  const variants = new Set();
  GLYPH_RULES.forEach(([pattern, replacement]) => {
    const variant = str.replace(pattern, replacement);
    if (variant !== str) variants.add(variant);
  });
  return Array.from(variants);
}

/**
 * Main query generation function.
 * @param {Object} opts
 * @returns {{ core: string[], products: string[], tld: string[], apk: string[], homoglyph: string[] }}
 */
function generateQueries(opts) {
  const {
    targetDomain,
    brandName,
    brandCore,
    includeTLD,
    includeAPK,
    includeProducts,
    includeHomoglyph,
    noiseReduction,
    extraExclusions,
    activeKeywords,
    campaignMode,
  } = opts;

  const excl = buildExclusions(targetDomain, brandName.toLowerCase(), extraExclusions, noiseReduction);
  const bn = brandName;          // original case for title matching
  const bc = brandCore;          // lowercase SLD

  // ── CORE PHISHING QUERIES ────────────────────────────────────
  const allCore = [
    `page.domain:"${bc}-login" AND page.title:"Sign in" ${excl}`,
    `page.domain:"${bc}-secure" AND page.title:"${bn}" ${excl}`,
    `page.domain:"${bc}-verify" AND page.title:"${bn}" ${excl}`,
    `page.domain:"${bc}-account" AND page.title:"Sign in" ${excl}`,
    `page.url:"${bc}" AND page.url:"login" AND page.title:"Sign in" ${excl}`,
    `page.url:"${bc}" AND page.url:"verify" AND page.title:"${bn}" ${excl}`,
    `page.url:"${bc}" AND page.url:"reset" AND page.title:"Password" ${excl}`,
    `page.title:"Sign in with ${bn}" ${excl}`,
    `page.title:"${bn} Account" AND page.url:"login" ${excl}`,
    `page.url:"${bc}" AND page.url:"secure" AND page.title:"${bn}" ${excl}`,
  ];

  // Campaign mode can override with focused subset
  let coreQueries = [];
  if (campaignMode === 'credential') {
    coreQueries = allCore.filter(q => /login|sign in/i.test(q)).slice(0, 8);
    if (coreQueries.length < 8) coreQueries = allCore.slice(0, 8);
  } else if (campaignMode === 'suspension') {
    coreQueries = allCore.filter(q => /verify|secure|account/i.test(q));
    if (coreQueries.length < 5) coreQueries.push(...allCore.slice(0, 5));
    coreQueries = [...new Set(coreQueries)].slice(0, 8);
  } else {
    coreQueries = allCore;
  }

  // ── PRODUCT QUERIES ──────────────────────────────────────────
  let productQueries = [];
  if (includeProducts && activeKeywords.length > 0) {
    for (const kw of activeKeywords) {
      productQueries.push(`page.url:"${kw}" AND page.title:"Sign in" ${excl}`);
      productQueries.push(`page.url:"${kw}" AND page.url:"login" ${excl}`);
    }
  }

  // ── TLD ABUSE QUERIES ────────────────────────────────────────
  let tldQueries = [];
  if (includeTLD) {
    tldQueries = ABUSE_TLDS.map(tld =>
      `page.domain:"${tld}" AND page.url:"${bc}" ${excl}`
    );
  }

  // ── APK / MALWARE QUERIES ────────────────────────────────────
  let apkQueries = [];
  if (includeAPK) {
    apkQueries = [
      `filename:".apk" AND page.url:"${bc}" ${excl}`,
      `filename:"${bc}.apk" ${excl}`,
    ];
  }

  // ── HOMOGLYPH QUERIES ────────────────────────────────────────
  let homoglyphQueries = [];
  if (includeHomoglyph) {
    const variants = generateHomoglyphs(bc);
    homoglyphQueries = variants.map(v =>
      `page.domain:"${v}" AND page.title:"${bn}" ${excl}`
    );
  }

  // ── DEDUPLICATE ──────────────────────────────────────────────
  const dedup = arr => [...new Set(arr)];

  coreQueries      = dedup(coreQueries);
  productQueries   = dedup(productQueries);
  tldQueries       = dedup(tldQueries);
  apkQueries       = dedup(apkQueries);
  homoglyphQueries = dedup(homoglyphQueries);

  // ── APPLY GLOBAL CAP ─────────────────────────────────────────
  let total = coreQueries.length + productQueries.length + tldQueries.length +
              apkQueries.length + homoglyphQueries.length;

  // If total exceeds MAX_QUERIES, trim optional sections proportionally
  if (total > MAX_QUERIES) {
    const optional = MAX_QUERIES - coreQueries.length;
    const remaining = Math.max(0, optional);
    const optCount  = productQueries.length + tldQueries.length + apkQueries.length + homoglyphQueries.length;
    if (optCount > 0 && remaining < optCount) {
      const ratio = remaining / optCount;
      productQueries   = productQueries.slice(0,   Math.max(1, Math.floor(productQueries.length * ratio)));
      tldQueries       = tldQueries.slice(0,       Math.max(1, Math.floor(tldQueries.length * ratio)));
      apkQueries       = apkQueries.slice(0,       Math.max(1, Math.floor(apkQueries.length * ratio)));
      homoglyphQueries = homoglyphQueries.slice(0, Math.max(1, Math.floor(homoglyphQueries.length * ratio)));
    }
  }

  return { core: coreQueries, products: productQueries, tld: tldQueries, apk: apkQueries, homoglyph: homoglyphQueries };
}

/* ══════════════════════════════════════════════════════════════
   5. CONFIDENCE SCORING
   ══════════════════════════════════════════════════════════════ */

/**
 * Returns { level: 'high'|'medium'|'low', label }
 * @param {string} query
 * @param {string} brandCore
 */
function scoreQuery(query, brandCore) {
  const q = query.toLowerCase();
  const hasBrandCore = q.includes(brandCore.toLowerCase());
  const hasTrigger   = PHISHING_TRIGGERS.some(t => q.includes(t));
  const hasTitle     = STRONG_TITLES.some(t => q.includes(t));
  const hasFilename  = q.includes('filename:');
  const hasDomain    = q.includes('page.domain:');

  let score = 0;
  if (hasBrandCore) score += 2;
  if (hasTrigger)   score += 2;
  if (hasTitle)     score += 2;
  if (hasFilename)  score += 1;
  if (hasDomain)    score += 1;

  if (score >= 5) return { level: 'high',   label: 'High' };
  if (score >= 3) return { level: 'medium', label: 'Med'  };
  return             { level: 'low',    label: 'Low'  };
}

/* ══════════════════════════════════════════════════════════════
   6. AI SUGGESTIONS PANEL
   ══════════════════════════════════════════════════════════════ */

/** @type {Set<string>} */
let activeKeywords = new Set();

/**
 * Returns suggested product keywords for a brand name.
 * @param {string} brandName
 * @returns {string[]}
 */
function getSuggestions(brandName) {
  const lc = brandName.toLowerCase();
  for (const [key, kws] of Object.entries(BRAND_PRODUCTS)) {
    if (lc.includes(key)) return kws;
  }
  return GENERIC_PRODUCTS;
}

/**
 * Renders suggestion chips into the given container.
 * @param {HTMLElement} container
 * @param {string[]} keywords
 */
function renderChips(container, keywords) {
  container.innerHTML = '';
  keywords.forEach(kw => {
    const chip = el('button', {
      class: `chip${activeKeywords.has(kw) ? ' active' : ''}`,
      type: 'button',
      'aria-pressed': activeKeywords.has(kw) ? 'true' : 'false',
      'aria-label': `Toggle keyword ${kw}`,
      role: 'listitem',
    }, kw);
    chip.addEventListener('click', () => {
      if (activeKeywords.has(kw)) {
        activeKeywords.delete(kw);
        chip.classList.remove('active');
        chip.setAttribute('aria-pressed', 'false');
      } else {
        activeKeywords.add(kw);
        chip.classList.add('active');
        chip.setAttribute('aria-pressed', 'true');
      }
    });
    container.appendChild(chip);
  });
}

/**
 * Shows / updates the AI suggestions panels.
 * @param {string} brandName
 */
function showSuggestions(brandName) {
  if (!brandName.trim()) return;
  const suggestions = getSuggestions(brandName);

  // Mobile panel
  const mobilePanel  = $id('suggestions-panel');
  const mobileBrand  = $id('suggestions-brand-name');
  const mobileChips  = $id('suggestions-chips');

  // Desktop inline panel
  const inlinePanel  = $id('inline-suggestions');
  const inlineBrand  = $id('inline-brand-name');
  const inlineChips  = $id('inline-chips');

  mobileBrand.textContent = brandName;
  inlineBrand.textContent = brandName;

  renderChips(mobileChips, suggestions);
  renderChips(inlineChips, suggestions);

  mobilePanel.classList.remove('hidden');
  inlinePanel.classList.remove('hidden');
}

/* ══════════════════════════════════════════════════════════════
   7. CAMPAIGN MODE PRESETS
   ══════════════════════════════════════════════════════════════ */

/**
 * Applies campaign mode toggle configuration.
 * null = don't touch; true/false = force.
 * @param {string} mode
 */
function applyCampaignMode(mode) {
  const cfg = CAMPAIGN_CONFIGS[mode] || CAMPAIGN_CONFIGS.custom;
  for (const [key, val] of Object.entries(cfg)) {
    if (val === null) continue;
    const el = $id(`toggle-${key}`);
    if (el) el.checked = val;
  }
}

/* ══════════════════════════════════════════════════════════════
   8. OUTPUT RENDERING
   ══════════════════════════════════════════════════════════════ */

/** Holds the last generated query set for export. */
let lastGeneratedData = null;

/**
 * Renders the full output section.
 * @param {{ core, products, tld, apk, homoglyph }} groups
 * @param {string} brandCore
 * @param {boolean} typingReveal
 */
function renderOutput(groups, brandCore, typingReveal) {
  const outputSection = $id('output-section');
  const emptyState    = $id('empty-state');
  const groupsEl      = $id('query-groups');
  const totalCountEl  = $id('total-count');

  const sections = [
    { id: 'core',      label: '01 / Core Phishing Queries',     queries: groups.core      },
    { id: 'products',  label: '02 / Product Impersonation',     queries: groups.products  },
    { id: 'tld',       label: '03 / TLD Abuse Queries',         queries: groups.tld       },
    { id: 'apk',       label: '04 / APK / Malware Delivery',    queries: groups.apk       },
    { id: 'homoglyph', label: '05 / Homoglyph / Lookalike',     queries: groups.homoglyph },
  ].filter(s => s.queries.length > 0);

  const totalCount = sections.reduce((acc, s) => acc + s.queries.length, 0);
  totalCountEl.textContent = `${totalCount} quer${totalCount === 1 ? 'y' : 'ies'}`;

  groupsEl.innerHTML = '';

  // Queue for typing reveal
  const typingQueue = [];

  sections.forEach(section => {
    const groupEl = el('article', { class: 'query-group', role: 'listitem' });

    // Group header (toggle button)
    const header = el('button', {
      class: 'query-group-header',
      type: 'button',
      'aria-expanded': 'true',
      'aria-controls': `group-body-${section.id}`,
    });

    const titleEl  = el('span', { class: 'group-title' }, section.label);
    const countEl  = el('span', { class: 'group-count' }, `${section.queries.length}`);
    const copyBtn  = el('button', {
      class: 'btn btn-outline btn-xs group-copy-btn',
      type: 'button',
      'aria-label': `Copy all queries in ${section.label}`,
    }, '⎘ Copy Section');
    const toggleIcon = el('span', { class: 'group-toggle-icon', 'aria-hidden': 'true' }, '▾');

    // Stop collapse when clicking copy
    copyBtn.addEventListener('click', e => {
      e.stopPropagation();
      const text = section.queries.join('\n');
      copyToClipboard(text, `${section.queries.length} queries copied`);
    });

    header.append(titleEl, countEl, copyBtn, toggleIcon);

    // Toggle collapse
    header.addEventListener('click', () => {
      const expanded = header.getAttribute('aria-expanded') === 'true';
      header.setAttribute('aria-expanded', String(!expanded));
      groupEl.classList.toggle('is-collapsed', expanded);
    });

    const body = el('div', { class: 'query-group-body', id: `group-body-${section.id}`, role: 'list' });

    section.queries.forEach((query, idx) => {
      const conf     = scoreQuery(query, brandCore);
      const row      = el('div', { class: 'query-row', role: 'listitem' });
      const textEl   = el('code', { class: 'query-text', 'aria-label': `Query: ${query}` });
      const confChip = el('span', { class: `conf-chip conf-${conf.level}`, title: `Confidence: ${conf.label}` }, conf.label);
      const copyBtn2 = el('button', {
        class: 'row-btn',
        type: 'button',
        'aria-label': 'Copy this query',
      }, '⎘ Copy');
      const searchBtn = el('a', {
        class: 'row-btn',
        href: `https://urlscan.io/search/#q=${encodeURIComponent(query)}`,
        target: '_blank',
        rel: 'noopener noreferrer',
        'aria-label': 'Open this query in urlscan.io search',
        role: 'button',
      }, '⌕ Search');

      copyBtn2.addEventListener('click', () => copyToClipboard(query, 'Query copied'));

      row.append(textEl, confChip, copyBtn2, searchBtn);
      body.appendChild(row);

      // Schedule typing or instant render
      if (typingReveal) {
        typingQueue.push({ el: textEl, text: query, delay: idx * 80 });
      } else {
        textEl.textContent = query;
      }
    });

    groupEl.append(header, body);
    groupsEl.appendChild(groupEl);
  });

  outputSection.classList.remove('hidden');
  emptyState.classList.add('hidden');
  emptyState.setAttribute('aria-hidden', 'true');

  // Enable exports
  $id('export-json-btn').disabled = false;
  $id('export-txt-btn').disabled  = false;

  // Kick off typing animation
  if (typingReveal) runTypingQueue(typingQueue);
}

/**
 * Runs typing animation for the queue.
 * Each entry types its text character by character.
 * @param {{ el: Element, text: string, delay: number }[]} queue
 */
function runTypingQueue(queue) {
  queue.forEach(({ el: textEl, text, delay }) => {
    let i = 0;
    const cursor = el('span', { class: 'typing-cursor', 'aria-hidden': 'true' });

    setTimeout(() => {
      textEl.textContent = '';
      textEl.appendChild(cursor);

      const interval = setInterval(() => {
        if (i < text.length) {
          // Insert char before cursor
          textEl.insertBefore(document.createTextNode(text[i]), cursor);
          i++;
        } else {
          cursor.remove();
          clearInterval(interval);
        }
      }, 12); // ~12ms per char = ~80 chars/sec
    }, delay);
  });
}

/* ══════════════════════════════════════════════════════════════
   9. CLIPBOARD & EXPORT
   ══════════════════════════════════════════════════════════════ */

/**
 * Copies text to clipboard using Clipboard API with execCommand fallback.
 * @param {string} text
 * @param {string} [successMsg]
 */
async function copyToClipboard(text, successMsg = 'Copied!') {
  try {
    await navigator.clipboard.writeText(text);
    showToast(successMsg, 'success');
  } catch {
    // Fallback
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.cssText = 'position:fixed;opacity:0;top:0;left:0;';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
      showToast(successMsg, 'success');
    } catch {
      showToast('Copy failed — please copy manually.', 'error');
    }
    document.body.removeChild(ta);
  }
}

/**
 * Collects all current query text from the DOM.
 * @returns {string[]}
 */
function collectAllQueries() {
  return Array.from(document.querySelectorAll('.query-text'))
    .map(el => el.textContent.trim())
    .filter(Boolean);
}

/**
 * Downloads a file with the given content.
 * @param {string} content
 * @param {string} filename
 * @param {string} mime
 */
function downloadFile(content, filename, mime) {
  const blob = new Blob([content], { type: mime });
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement('a');
  a.href     = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

/** Exports queries as JSON. */
function exportJSON() {
  if (!lastGeneratedData) return;
  const payload = {
    generated_at: new Date().toISOString(),
    inputs: lastGeneratedData.inputs,
    queries: lastGeneratedData.groups,
    total: lastGeneratedData.total,
  };
  downloadFile(JSON.stringify(payload, null, 2), 'urlscan-queries.json', 'application/json');
  showToast('JSON downloaded', 'success');
}

/** Exports queries as TXT. */
function exportTXT() {
  if (!lastGeneratedData) return;
  const lines = [
    `# URLScan Cyborg Query Forge`,
    `# Generated: ${new Date().toISOString()}`,
    `# Target: ${lastGeneratedData.inputs.targetDomain}`,
    `# Brand:  ${lastGeneratedData.inputs.brandName}`,
    '',
  ];
  for (const [section, queries] of Object.entries(lastGeneratedData.groups)) {
    if (queries.length === 0) continue;
    lines.push(`## ${section.toUpperCase()}`);
    queries.forEach(q => lines.push(q));
    lines.push('');
  }
  downloadFile(lines.join('\n'), 'urlscan-queries.txt', 'text/plain');
  showToast('TXT downloaded', 'success');
}

/* ══════════════════════════════════════════════════════════════
   10. TOAST NOTIFICATIONS
   ══════════════════════════════════════════════════════════════ */

/**
 * Shows a temporary toast notification.
 * @param {string} message
 * @param {'success'|'info'|'error'} type
 * @param {number} [duration=2800]
 */
function showToast(message, type = 'info', duration = 2800) {
  const container = $id('toast-container');
  const icons = { success: '✔', info: '◈', error: '✕' };
  const toast = el('div', { class: `toast toast-${type}`, role: 'status' });
  toast.innerHTML = `<span aria-hidden="true">${icons[type]}</span> ${message}`;
  container.appendChild(toast);
  setTimeout(() => toast.remove(), duration + 100);
}

/* ══════════════════════════════════════════════════════════════
   11. SELF-TEST / DIAGNOSTICS
   ══════════════════════════════════════════════════════════════ */

/**
 * Validates a set of generated queries against rules.
 * Returns array of failure messages; empty = all pass.
 * @param {string[]} allQueries
 * @param {string} targetDomain
 * @returns {string[]}
 */
function runSelfTest(allQueries, targetDomain) {
  const ALLOWED_TOKENS = /^(page\.url:|page\.domain:|page\.title:|filename:|AND|NOT|"[^"]*"|\s)+$/;
  const failures = [];

  // 1. Allowed tokens only
  allQueries.forEach((q, i) => {
    // Strip whitespace between tokens and check tokens
    const tokens = q.split(/\s+/);
    tokens.forEach(token => {
      if (!token) return;
      const allowed = (
        token === 'AND' ||
        token === 'NOT' ||
        /^page\.(url|domain|title):".*"$/.test(token) ||
        /^filename:".*"$/.test(token) ||
        /^".*"$/.test(token) ||
        // partial quoted string (multi-word titles split on space)
        /^page\.(url|domain|title):/.test(token) ||
        token.startsWith('filename:') ||
        token.startsWith('"') ||
        token.endsWith('"')
      );
      if (!allowed) {
        failures.push(`Query ${i + 1}: Disallowed token "${token}" — ${q.substring(0, 60)}…`);
      }
    });
  });

  // 2. Every query must contain NOT page.domain:"<targetDomain>"
  const required = `NOT page.domain:"${targetDomain}"`;
  allQueries.forEach((q, i) => {
    if (!q.includes(required)) {
      failures.push(`Query ${i + 1}: Missing required exclusion: ${required}`);
    }
  });

  // 3. No duplicates
  const seen = new Set();
  allQueries.forEach((q, i) => {
    if (seen.has(q)) {
      failures.push(`Query ${i + 1}: Duplicate query detected: ${q.substring(0, 60)}…`);
    }
    seen.add(q);
  });

  // 4. Forbidden operators
  const forbidden = ['page.body:', ' OR ', '/regex/', 'wildcard:'];
  allQueries.forEach((q, i) => {
    forbidden.forEach(f => {
      if (q.includes(f)) {
        failures.push(`Query ${i + 1}: Forbidden operator "${f}" detected.`);
      }
    });
  });

  return failures;
}

/**
 * Displays diagnostics panel with failure messages.
 * @param {string[]} failures
 */
function showDiagnostics(failures) {
  const panel   = $id('diagnostics-panel');
  const list    = $id('diag-list');
  list.innerHTML = '';
  failures.forEach(msg => {
    const li = el('li', {}, msg);
    list.appendChild(li);
  });
  panel.classList.remove('hidden');
}

function hideDiagnostics() {
  $id('diagnostics-panel').classList.add('hidden');
}

/* ══════════════════════════════════════════════════════════════
   12. EVENT WIRING & INIT
   ══════════════════════════════════════════════════════════════ */

/** Clears validation errors on inputs. */
function clearErrors() {
  $id('target-domain-error').textContent = '';
  $id('brand-name-error').textContent = '';
  $id('target-domain').classList.remove('is-error');
  $id('brand-name').classList.remove('is-error');
}

/** Resets the whole UI to initial state. */
function resetUI() {
  clearErrors();
  $id('target-domain').value     = '';
  $id('brand-name').value        = '';
  $id('extra-exclusions').value  = '';
  $id('campaign-mode').value     = 'custom';
  $id('toggle-tld').checked      = false;
  $id('toggle-apk').checked      = false;
  $id('toggle-products').checked = false;
  $id('toggle-homoglyph').checked= false;
  $id('toggle-noise').checked    = false;
  $id('toggle-typing').checked   = true;
  $id('query-groups').innerHTML  = '';
  $id('output-section').classList.add('hidden');
  $id('empty-state').classList.remove('hidden');
  $id('empty-state').setAttribute('aria-hidden', 'false');
  $id('suggestions-panel').classList.add('hidden');
  $id('inline-suggestions').classList.add('hidden');
  $id('export-json-btn').disabled = true;
  $id('export-txt-btn').disabled  = true;
  $id('total-count').textContent  = '';
  activeKeywords.clear();
  lastGeneratedData = null;
  hideDiagnostics();
  showToast('Reset complete', 'info');
}

/** Main generate handler. */
function handleGenerate() {
  clearErrors();
  hideDiagnostics();

  // ── Validate inputs ──────────────────────────────────────────
  const rawDomain = $id('target-domain').value.trim();
  const rawBrand  = $id('brand-name').value.trim();
  let hasError = false;

  const domainResult = validateDomain(rawDomain);
  if (!domainResult.valid) {
    $id('target-domain-error').textContent = domainResult.error;
    $id('target-domain').classList.add('is-error');
    hasError = true;
  }

  if (!rawBrand) {
    $id('brand-name-error').textContent = 'Brand name is required.';
    $id('brand-name').classList.add('is-error');
    hasError = true;
  }

  if (hasError) return;

  // ── Normalize ────────────────────────────────────────────────
  const targetDomain = domainResult.domain;
  const brandName    = rawBrand;
  const brandCore    = extractBrandCore(targetDomain);

  // ── Auto-normalize domain input display ──────────────────────
  $id('target-domain').value = targetDomain;

  // ── Read toggles ─────────────────────────────────────────────
  const includeTLD       = $id('toggle-tld').checked;
  const includeAPK       = $id('toggle-apk').checked;
  const includeProducts  = $id('toggle-products').checked;
  const includeHomoglyph = $id('toggle-homoglyph').checked;
  const noiseReduction   = $id('toggle-noise').checked;
  const typingReveal     = $id('toggle-typing').checked;
  const campaignMode     = $id('campaign-mode').value;

  // ── Extra exclusions ─────────────────────────────────────────
  const extraExclusions = $id('extra-exclusions').value
    .split('\n')
    .map(s => s.trim())
    .filter(Boolean);

  // ── Get active product keywords ───────────────────────────────
  // If products toggle on but user hasn't selected chips, auto-select all
  let keywords = [...activeKeywords];
  if (includeProducts && keywords.length === 0) {
    keywords = getSuggestions(brandName);
    keywords.forEach(kw => activeKeywords.add(kw));
    // Refresh chips to show all active
    renderChips($id('suggestions-chips'), keywords);
    renderChips($id('inline-chips'),      keywords);
  }

  // ── Generate ─────────────────────────────────────────────────
  const groups = generateQueries({
    targetDomain,
    brandName,
    brandCore,
    includeTLD,
    includeAPK,
    includeProducts,
    includeHomoglyph,
    noiseReduction,
    extraExclusions,
    activeKeywords: keywords,
    campaignMode,
  });

  const allQueries = [
    ...groups.core,
    ...groups.products,
    ...groups.tld,
    ...groups.apk,
    ...groups.homoglyph,
  ];

  // ── Self-test ────────────────────────────────────────────────
  const testFailures = runSelfTest(allQueries, targetDomain);
  if (testFailures.length > 0) {
    showDiagnostics(testFailures);
  }

  // ── Store for export ─────────────────────────────────────────
  lastGeneratedData = {
    inputs: { targetDomain, brandName, brandCore, campaignMode },
    groups: {
      core:      groups.core,
      products:  groups.products,
      tld:       groups.tld,
      apk:       groups.apk,
      homoglyph: groups.homoglyph,
    },
    total: allQueries.length,
  };

  // ── Render ───────────────────────────────────────────────────
  renderOutput(groups, brandCore, typingReveal);

  const total = allQueries.length;
  showToast(`${total} quer${total === 1 ? 'y' : 'ies'} generated`, 'success');
}

/**
 * Handles brand name input to show AI suggestions.
 * Debounced to 400ms.
 */
let suggestionTimer = null;
function handleBrandInput() {
  clearTimeout(suggestionTimer);
  suggestionTimer = setTimeout(() => {
    const brand = $id('brand-name').value.trim();
    if (brand.length >= 2) showSuggestions(brand);
  }, 400);
}

/**
 * Expand / collapse all groups.
 * @param {boolean} expand
 */
function setAllGroupsExpanded(expand) {
  document.querySelectorAll('.query-group').forEach(group => {
    const header = group.querySelector('.query-group-header');
    if (expand) {
      group.classList.remove('is-collapsed');
      header && header.setAttribute('aria-expanded', 'true');
    } else {
      group.classList.add('is-collapsed');
      header && header.setAttribute('aria-expanded', 'false');
    }
  });
}

/** Wire all DOM events. */
function wireEvents() {
  // Generate
  $id('generate-btn').addEventListener('click', handleGenerate);

  // Enter key on inputs
  [$id('target-domain'), $id('brand-name')].forEach(input => {
    input.addEventListener('keydown', e => {
      if (e.key === 'Enter') handleGenerate();
    });
  });

  // Reset
  $id('reset-btn').addEventListener('click', resetUI);

  // Brand input → AI suggestions
  $id('brand-name').addEventListener('input', handleBrandInput);

  // Dismiss suggestions
  $id('dismiss-suggestions').addEventListener('click', () => {
    $id('suggestions-panel').classList.add('hidden');
  });
  $id('dismiss-inline').addEventListener('click', () => {
    $id('inline-suggestions').classList.add('hidden');
  });

  // Campaign mode
  $id('campaign-mode').addEventListener('change', e => {
    applyCampaignMode(e.target.value);
  });

  // Copy all global
  $id('copy-all-global-btn').addEventListener('click', () => {
    const queries = collectAllQueries();
    if (queries.length === 0) { showToast('No queries to copy', 'info'); return; }
    copyToClipboard(queries.join('\n'), `${queries.length} queries copied`);
  });

  // Expand / Collapse all
  $id('expand-all-btn').addEventListener('click', () => setAllGroupsExpanded(true));
  $id('collapse-all-btn').addEventListener('click', () => setAllGroupsExpanded(false));

  // Export
  $id('export-json-btn').addEventListener('click', exportJSON);
  $id('export-txt-btn').addEventListener('click', exportTXT);

  // Diagnostics close
  $id('diag-close-btn').addEventListener('click', hideDiagnostics);

  // Auto-strip protocol on domain input blur
  $id('target-domain').addEventListener('blur', function () {
    const normalized = normalizeDomain(this.value);
    if (normalized) this.value = normalized;
  });
}

/** Entry point. */
function init() {
  wireEvents();
}

document.addEventListener('DOMContentLoaded', init);
