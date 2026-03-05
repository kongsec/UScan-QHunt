/**
 * URLScan Cyborg Query Forge — app.js  (v2 — fully corrected)
 * ─────────────────────────────────────────────────────────────
 * FREE-plan operator whitelist (urlscan.io):
 *   page.url:"..."      ✔
 *   page.title:"..."    ✔
 *   filename:"..."      ✔
 *   AND                 ✔
 *   NOT                 ✔
 *
 * BANNED (enterprise-only, never generated):
 *   page.domain:"..."   ✘  ← was the root cause of the urlscan error
 *   page.body:"..."     ✘
 *   OR                  ✘
 *   /regex/             ✘
 *
 * Every exclusion now uses:  NOT page.url:"targetdomain"
 * NOT page.domain:  has been removed everywhere.
 */

'use strict';

/* ══════════════════════════════════════════════════════════════
   1. CONSTANTS & CONFIGURATION
   ══════════════════════════════════════════════════════════════ */

const MAX_QUERIES = 35;

const PHISHING_TRIGGERS = [
  'login','verify','secure','reset','update','billing',
  'account','password','signin','credential','support',
  'suspend','confirm','recover','unlock','authenticate',
];

const STRONG_TITLES = [
  'sign in','account','verify','password','secure','login',
  'authenticate','2fa','suspended','confirm','recover',
];

const BRAND_PRODUCTS = {
  google:    ['gmail','drive','workspace','ads','gemini','docs','meet','cloud','pay','wallet'],
  microsoft: ['outlook','office','onedrive','teams','azure','365','live'],
  apple:     ['icloud','appleid','itunes','support','verify'],
  meta:      ['facebook','instagram','whatsapp','business','ads'],
  facebook:  ['facebook','instagram','whatsapp','business','ads'],
  amazon:    ['prime','aws','kindle','seller','billing'],
  paypal:    ['invoice','billing','resolution','checkout'],
};

const GENERIC_PRODUCTS = ['account','login','verify','secure','support','update','billing','payment'];

const ABUSE_TLDS = ['.top','.xyz','.live','.online','.site'];

/** Google infra — excluded via NOT page.url (free plan). */
const GOOGLE_INFRA = ['gstatic.com','googleusercontent.com','appspot.com','firebaseapp.com'];

/** CDN noise (optional, noise-reduction toggle). */
const NOISE_DOMAINS = ['cloudfront.net','azureedge.net','akamaihd.net'];

const GLYPH_RULES = [
  [/o/g,'0'],[/l/g,'1'],[/i/g,'1'],[/g/g,'q'],[/e/g,'3'],[/a/g,'4'],
];

const CAMPAIGN_CONFIGS = {
  custom:     {tld:null, apk:null, products:null, homoglyph:null},
  credential: {tld:false,apk:false,products:false,homoglyph:false},
  suspension: {tld:false,apk:false,products:false,homoglyph:false},
  product:    {tld:false,apk:false,products:true, homoglyph:false},
  malware:    {tld:false,apk:true, products:false,homoglyph:false},
  tld:        {tld:true, apk:false,products:false,homoglyph:false},
};

/* ══════════════════════════════════════════════════════════════
   2. DOM HELPERS
   ══════════════════════════════════════════════════════════════ */

const $id = id => document.getElementById(id);

function el(tag, attrs={}, text='') {
  const e = document.createElement(tag);
  for (const [k,v] of Object.entries(attrs)) {
    if (k==='class') e.className=v; else e.setAttribute(k,v);
  }
  if (text) e.textContent = text;
  return e;
}

/* ══════════════════════════════════════════════════════════════
   3. INPUT NORMALISATION & VALIDATION
   ══════════════════════════════════════════════════════════════ */

function normalizeDomain(raw) {
  let s = raw.trim().toLowerCase()
    .replace(/^https?:\/\//i,'')
    .replace(/^www\./i,'');
  s = s.split('/')[0].split('?')[0].split('#')[0];
  return s.trim();
}

function extractBrandCore(hostname) {
  const parts = hostname.split('.').filter(Boolean);
  if (parts.length === 0) return '';
  if (parts.length === 1) return parts[0];
  const last=parts[parts.length-1], second=parts[parts.length-2];
  if (last.length===2 && second.length<=3 && parts.length>=3)
    return parts[parts.length-3];
  return parts[parts.length-2];
}

function validateDomain(raw) {
  const domain = normalizeDomain(raw);
  if (!domain)               return {valid:false,domain,error:'Domain is required.'};
  if (!domain.includes('.')) return {valid:false,domain,error:'Must contain a dot — e.g. google.com'};
  if (/\s/.test(domain))     return {valid:false,domain,error:'Domain must not contain spaces.'};
  return {valid:true,domain,error:''};
}

/* ══════════════════════════════════════════════════════════════
   4. QUERY GENERATION ENGINE
   ══════════════════════════════════════════════════════════════ */

/**
 * Build the NOT exclusion tail.
 * Uses page.url (FREE plan) — NOT page.domain (enterprise-only, banned).
 */
function buildExclusions(targetDomain, brandLower, extras, noise) {
  const parts = [`NOT page.url:"${targetDomain}"`];
  if (brandLower.includes('google'))
    GOOGLE_INFRA.forEach(d => parts.push(`NOT page.url:"${d}"`));
  if (noise)
    NOISE_DOMAINS.forEach(d => parts.push(`NOT page.url:"${d}"`));
  extras.filter(d=>d.trim()).forEach(d => parts.push(`NOT page.url:"${d.trim()}"`));
  return parts.join(' ');
}

function generateHomoglyphs(str) {
  const variants = new Set();
  for (const [p,r] of GLYPH_RULES) {
    const v = str.replace(p,r);
    if (v!==str) variants.add(v);
  }
  return [...variants];
}

function generateQueries(opts) {
  const {
    targetDomain,brandName,brandCore,
    includeTLD,includeAPK,includeProducts,includeHomoglyph,
    noiseReduction,extraExclusions,activeKeywords,campaignMode,
  } = opts;

  const excl = buildExclusions(targetDomain,brandName.toLowerCase(),extraExclusions,noiseReduction);
  const bn = brandName;   // original case for page.title values
  const bc = brandCore;   // lowercase SLD for page.url values

  /* ── CORE PHISHING QUERIES ───────────────────────────────────
     All use page.url (free plan).
     page.title values may contain spaces — they are inside quotes, valid.
  ──────────────────────────────────────────────────────────── */
  const allCore = [
    `page.url:"${bc}-login" AND page.title:"${bn}" ${excl}`,
    `page.url:"${bc}-secure" AND page.title:"${bn}" ${excl}`,
    `page.url:"${bc}-verify" AND page.title:"${bn}" ${excl}`,
    `page.url:"${bc}-account" AND page.title:"${bn}" ${excl}`,
    `page.url:"${bc}-update" AND page.title:"${bn}" ${excl}`,
    `page.url:"${bc}" AND page.url:"login" AND page.title:"${bn}" ${excl}`,
    `page.url:"${bc}" AND page.url:"verify" AND page.title:"${bn}" ${excl}`,
    `page.url:"${bc}" AND page.url:"reset" AND page.title:"${bn}" ${excl}`,
    `page.url:"${bc}" AND page.url:"secure" AND page.title:"${bn}" ${excl}`,
    `page.url:"${bc}" AND page.url:"account" AND page.title:"${bn}" ${excl}`,
    `page.title:"${bn} Login" AND page.url:"${bc}" ${excl}`,
    `page.title:"${bn} Account Login" ${excl}`,
    `page.title:"${bn} Password Reset" ${excl}`,
    `page.title:"${bn} Verification" ${excl}`,
    `page.url:"${bc}" AND page.url:"suspended" AND page.title:"${bn}" ${excl}`,
    `page.url:"${bc}" AND page.url:"confirm" AND page.title:"${bn}" ${excl}`,
    `page.url:"${bc}" AND page.url:"recover" AND page.title:"${bn}" ${excl}`,
    `page.url:"${bc}" AND page.url:"billing" AND page.title:"${bn}" ${excl}`,
    `page.url:"${bc}" AND page.url:"support" AND page.title:"${bn}" ${excl}`,
    `page.url:"${bc}" AND page.url:"authenticate" AND page.title:"${bn}" ${excl}`,
  ];

  let coreQueries = [];
  if (campaignMode==='credential') {
    coreQueries = allCore.filter(q=>/login|verify|secure|reset/.test(q));
    if (coreQueries.length<6) coreQueries=allCore.slice(0,10);
  } else if (campaignMode==='suspension') {
    coreQueries = allCore.filter(q=>/verify|secure|account|suspend|confirm|recover/.test(q));
    if (coreQueries.length<6) coreQueries=allCore.slice(0,10);
  } else {
    coreQueries = allCore;
  }

  /* ── PRODUCT IMPERSONATION ───────────────────────────────── */
  let productQueries = [];
  if (includeProducts && activeKeywords.length>0) {
    for (const kw of activeKeywords) {
      productQueries.push(`page.url:"${kw}" AND page.title:"${bn}" ${excl}`);
      productQueries.push(`page.url:"${kw}" AND page.url:"login" AND page.title:"${bn}" ${excl}`);
    }
  }

  /* ── TLD ABUSE ───────────────────────────────────────────── */
  let tldQueries = [];
  if (includeTLD) {
    tldQueries = ABUSE_TLDS.map(tld =>
      `page.url:"${bc}" AND page.url:"${tld}" ${excl}`
    );
  }

  /* ── APK / MALWARE ───────────────────────────────────────── */
  let apkQueries = [];
  if (includeAPK) {
    apkQueries = [
      `filename:".apk" AND page.url:"${bc}" ${excl}`,
      `filename:"${bc}.apk" ${excl}`,
      `filename:"${bc}" AND page.url:"download" ${excl}`,
    ];
  }

  /* ── HOMOGLYPH ───────────────────────────────────────────── */
  let homoglyphQueries = [];
  if (includeHomoglyph) {
    homoglyphQueries = generateHomoglyphs(bc).map(v =>
      `page.url:"${v}" AND page.title:"${bn}" ${excl}`
    );
  }

  /* ── DEDUP ───────────────────────────────────────────────── */
  const dedup = arr => [...new Set(arr)];
  coreQueries      = dedup(coreQueries);
  productQueries   = dedup(productQueries);
  tldQueries       = dedup(tldQueries);
  apkQueries       = dedup(apkQueries);
  homoglyphQueries = dedup(homoglyphQueries);

  /* ── CAP ─────────────────────────────────────────────────── */
  const total = coreQueries.length+productQueries.length+tldQueries.length+
                apkQueries.length+homoglyphQueries.length;
  if (total>MAX_QUERIES) {
    const budget   = Math.max(0,MAX_QUERIES-coreQueries.length);
    const optTotal = productQueries.length+tldQueries.length+apkQueries.length+homoglyphQueries.length;
    if (optTotal>0 && budget<optTotal) {
      const r = budget/optTotal;
      productQueries   = productQueries.slice(0,  Math.max(1,Math.floor(productQueries.length*r)));
      tldQueries       = tldQueries.slice(0,      Math.max(1,Math.floor(tldQueries.length*r)));
      apkQueries       = apkQueries.slice(0,      Math.max(1,Math.floor(apkQueries.length*r)));
      homoglyphQueries = homoglyphQueries.slice(0,Math.max(1,Math.floor(homoglyphQueries.length*r)));
    }
  }

  return {core:coreQueries,products:productQueries,tld:tldQueries,apk:apkQueries,homoglyph:homoglyphQueries};
}

/* ══════════════════════════════════════════════════════════════
   5. CONFIDENCE SCORING
   ══════════════════════════════════════════════════════════════ */

function scoreQuery(query, brandCore) {
  const q = query.toLowerCase();
  let score = 0;
  if (q.includes(brandCore.toLowerCase()))            score+=2;
  if (PHISHING_TRIGGERS.some(t=>q.includes(t)))       score+=2;
  if (STRONG_TITLES.some(t=>q.includes(t)))           score+=2;
  if (q.includes('filename:'))                         score+=1;
  if (q.includes('page.url:'))                         score+=1;
  if (score>=5) return {level:'high',  label:'HIGH'};
  if (score>=3) return {level:'medium',label:'MED'};
  return             {level:'low',   label:'LOW'};
}

/* ══════════════════════════════════════════════════════════════
   6. AI SUGGESTIONS
   ══════════════════════════════════════════════════════════════ */

let activeKeywords = new Set();

function getSuggestions(brandName) {
  const lc = brandName.toLowerCase();
  for (const [key,kws] of Object.entries(BRAND_PRODUCTS))
    if (lc.includes(key)) return kws;
  return GENERIC_PRODUCTS;
}

function renderChips(container, keywords) {
  container.innerHTML='';
  keywords.forEach(kw => {
    const chip = el('button',{
      class:`chip${activeKeywords.has(kw)?' active':''}`,
      type:'button',
      'aria-pressed':activeKeywords.has(kw)?'true':'false',
      'aria-label':`Toggle keyword ${kw}`,
      role:'listitem',
    },kw);
    chip.addEventListener('click',()=>{
      const on = activeKeywords.has(kw);
      if(on){activeKeywords.delete(kw);chip.classList.remove('active');chip.setAttribute('aria-pressed','false');}
      else  {activeKeywords.add(kw);  chip.classList.add('active');   chip.setAttribute('aria-pressed','true'); }
    });
    container.appendChild(chip);
  });
}

function showSuggestions(brandName) {
  if (!brandName.trim()) return;
  const s = getSuggestions(brandName);
  $id('suggestions-brand-name').textContent = brandName;
  $id('inline-brand-name').textContent      = brandName;
  renderChips($id('suggestions-chips'),s);
  renderChips($id('inline-chips'),s);
  $id('suggestions-panel').classList.remove('hidden');
  $id('inline-suggestions').classList.remove('hidden');
}

/* ══════════════════════════════════════════════════════════════
   7. CAMPAIGN MODE
   ══════════════════════════════════════════════════════════════ */

function applyCampaignMode(mode) {
  const cfg = CAMPAIGN_CONFIGS[mode]||CAMPAIGN_CONFIGS.custom;
  for (const [key,val] of Object.entries(cfg)) {
    if (val===null) continue;
    const t=$id(`toggle-${key}`);
    if (t) t.checked=val;
  }
}

/* ══════════════════════════════════════════════════════════════
   8. OUTPUT RENDERING
   ══════════════════════════════════════════════════════════════ */

let lastGeneratedData = null;

function renderOutput(groups, brandCore, typingReveal) {
  const sections = [
    {id:'core',     label:'01 / Core Phishing Queries',  queries:groups.core},
    {id:'products', label:'02 / Product Impersonation',  queries:groups.products},
    {id:'tld',      label:'03 / TLD Abuse Queries',      queries:groups.tld},
    {id:'apk',      label:'04 / APK / Malware Delivery', queries:groups.apk},
    {id:'homoglyph',label:'05 / Homoglyph / Lookalike',  queries:groups.homoglyph},
  ].filter(s=>s.queries.length>0);

  const totalCount = sections.reduce((a,s)=>a+s.queries.length,0);
  $id('total-count').textContent = `${totalCount} quer${totalCount===1?'y':'ies'}`;

  const groupsEl   = $id('query-groups');
  groupsEl.innerHTML = '';
  const typingQueue = [];

  sections.forEach(section => {
    const groupEl = el('article',{class:'query-group',role:'listitem'});
    const header  = el('button',{
      class:'query-group-header',type:'button',
      'aria-expanded':'true','aria-controls':`group-body-${section.id}`,
    });
    const copyBtn = el('button',{
      class:'btn btn-outline btn-xs group-copy-btn',type:'button',
      'aria-label':`Copy all queries in ${section.label}`,
    },'⎘ Copy Section');
    const toggleIcon = el('span',{class:'group-toggle-icon','aria-hidden':'true'},'▾');

    copyBtn.addEventListener('click',e=>{
      e.stopPropagation();
      copyToClipboard(section.queries.join('\n'),`${section.queries.length} queries copied`);
    });
    header.addEventListener('click',()=>{
      const exp = header.getAttribute('aria-expanded')==='true';
      header.setAttribute('aria-expanded',String(!exp));
      groupEl.classList.toggle('is-collapsed',exp);
    });
    header.append(
      el('span',{class:'group-title'},section.label),
      el('span',{class:'group-count'},String(section.queries.length)),
      copyBtn,toggleIcon
    );

    const body = el('div',{class:'query-group-body',id:`group-body-${section.id}`,role:'list'});

    section.queries.forEach((query,idx)=>{
      const conf     = scoreQuery(query,brandCore);
      const row      = el('div',{class:'query-row',role:'listitem'});
      const textEl   = el('code',{class:'query-text','aria-label':`Query: ${query}`});
      const confChip = el('span',{class:`conf-chip conf-${conf.level}`,title:`Confidence: ${conf.label}`},conf.label);
      const cpBtn    = el('button',{class:'row-btn',type:'button','aria-label':'Copy this query'},'⎘ Copy');
      const srchBtn  = el('a',{
        class:'row-btn',
        href:`https://urlscan.io/search/#${encodeURIComponent(query)}`,
        target:'_blank',rel:'noopener noreferrer',
        'aria-label':'Open in urlscan.io search',role:'button',
      },'⌕ Search');
      cpBtn.addEventListener('click',()=>copyToClipboard(query,'Query copied'));
      row.append(textEl,confChip,cpBtn,srchBtn);
      body.appendChild(row);
      if (typingReveal) typingQueue.push({el:textEl,text:query,delay:idx*90});
      else textEl.textContent=query;
    });

    groupEl.append(header,body);
    groupsEl.appendChild(groupEl);
  });

  $id('output-section').classList.remove('hidden');
  $id('empty-state').classList.add('hidden');
  $id('empty-state').setAttribute('aria-hidden','true');
  $id('export-json-btn').disabled=false;
  $id('export-txt-btn').disabled=false;
  if (typingReveal) runTypingQueue(typingQueue);
}

function runTypingQueue(queue) {
  queue.forEach(({el:textEl,text,delay})=>{
    let i=0;
    const cursor=el('span',{class:'typing-cursor','aria-hidden':'true'});
    setTimeout(()=>{
      textEl.textContent='';
      textEl.appendChild(cursor);
      const iv=setInterval(()=>{
        if(i<text.length) textEl.insertBefore(document.createTextNode(text[i++]),cursor);
        else { cursor.remove(); clearInterval(iv); }
      },10);
    },delay);
  });
}

/* ══════════════════════════════════════════════════════════════
   9. CLIPBOARD & EXPORT
   ══════════════════════════════════════════════════════════════ */

async function copyToClipboard(text, msg='Copied!') {
  try {
    await navigator.clipboard.writeText(text);
    showToast(msg,'success');
  } catch {
    const ta=Object.assign(document.createElement('textarea'),{
      value:text,style:'position:fixed;opacity:0;top:0;left:0;pointer-events:none',
    });
    document.body.appendChild(ta); ta.select();
    try   { document.execCommand('copy'); showToast(msg,'success'); }
    catch { showToast('Copy failed — select manually.','error'); }
    document.body.removeChild(ta);
  }
}

function collectAllQueries() {
  return [...document.querySelectorAll('.query-text')]
    .map(e=>e.textContent.trim()).filter(Boolean);
}

function downloadFile(content,filename,mime) {
  const a=Object.assign(document.createElement('a'),{
    href:URL.createObjectURL(new Blob([content],{type:mime})),
    download:filename,
  });
  document.body.appendChild(a); a.click(); document.body.removeChild(a);
}

function exportJSON() {
  if (!lastGeneratedData) return;
  downloadFile(JSON.stringify({
    generated_at:new Date().toISOString(),
    inputs:lastGeneratedData.inputs,
    queries:lastGeneratedData.groups,
    total:lastGeneratedData.total,
  },null,2),'urlscan-queries.json','application/json');
  showToast('JSON downloaded','success');
}

function exportTXT() {
  if (!lastGeneratedData) return;
  const lines=[
    '# URLScan Cyborg Query Forge',
    `# Generated : ${new Date().toISOString()}`,
    `# Target    : ${lastGeneratedData.inputs.targetDomain}`,
    `# Brand     : ${lastGeneratedData.inputs.brandName}`,
    `# Operators : page.url / page.title / filename / AND / NOT  (FREE plan only)`,
    '',
  ];
  for (const [sec,queries] of Object.entries(lastGeneratedData.groups)) {
    if (!queries.length) continue;
    lines.push(`## ${sec.toUpperCase()}`);
    queries.forEach(q=>lines.push(q));
    lines.push('');
  }
  downloadFile(lines.join('\n'),'urlscan-queries.txt','text/plain');
  showToast('TXT downloaded','success');
}

/* ══════════════════════════════════════════════════════════════
   10. TOAST NOTIFICATIONS
   ══════════════════════════════════════════════════════════════ */

function showToast(message, type='info', duration=2800) {
  const icons={success:'✔',info:'◈',error:'✕'};
  const toast=el('div',{class:`toast toast-${type}`,role:'status'});
  // Sanitise message before inserting as HTML
  const icon = document.createElement('span');
  icon.setAttribute('aria-hidden','true');
  icon.textContent = icons[type]||'◈';
  const text = document.createTextNode(' '+message);
  toast.appendChild(icon);
  toast.appendChild(text);
  $id('toast-container').appendChild(toast);
  setTimeout(()=>toast.remove(),duration+100);
}

/* ══════════════════════════════════════════════════════════════
   11. SELF-TEST / DIAGNOSTICS
   ══════════════════════════════════════════════════════════════ */

/**
 * Tokenises a query string respecting quoted strings.
 * Returns operator-level tokens (outside quotes) only.
 *
 * Example:
 *   page.url:"google" AND page.title:"Google Login" NOT page.url:"google.com"
 *   → ['page.url:"google"', 'AND', 'page.title:"Google Login"', 'NOT', 'page.url:"google.com"']
 *
 * This avoids false positives on words INSIDE quoted title values
 * (e.g. the words "in" or "with" inside "Sign in with Google" are not tokens).
 */
function tokeniseQuery(q) {
  const tokens = [];
  let current  = '';
  let inQuote  = false;

  for (let i=0; i<q.length; i++) {
    const ch = q[i];
    if (ch==='"') {
      current += ch;
      inQuote  = !inQuote;
      if (!inQuote) { tokens.push(current.trim()); current=''; }
    } else if (!inQuote && ch===' ') {
      if (current.trim()) tokens.push(current.trim());
      current='';
    } else {
      current += ch;
    }
  }
  if (current.trim()) tokens.push(current.trim());
  return tokens;
}

function runSelfTest(allQueries, targetDomain) {
  const failures = [];
  const ALLOWED_PREFIXES = ['page.url:','page.title:','filename:'];
  const FORBIDDEN        = ['page.domain:','page.body:',' OR '];

  allQueries.forEach((q,i) => {
    const num = i+1;

    // 1. Forbidden substrings
    FORBIDDEN.forEach(f => {
      if (q.includes(f))
        failures.push(`Query ${num}: Forbidden token "${f.trim()}" found.`);
    });

    // 2. Classify each operator token
    const tokens = tokeniseQuery(q);
    tokens.forEach(token => {
      const ok = token==='AND' || token==='NOT'
        || ALLOWED_PREFIXES.some(p=>token.startsWith(p))
        || (token.startsWith('"') && token.endsWith('"'));
      if (!ok) failures.push(`Query ${num}: Unexpected token "${token}"`);
    });

    // 3. Required exclusion present
    const req = `NOT page.url:"${targetDomain}"`;
    if (!q.includes(req))
      failures.push(`Query ${num}: Missing required exclusion: ${req}`);
  });

  // 4. No duplicates
  const seen=new Set();
  allQueries.forEach((q,i)=>{
    if (seen.has(q)) failures.push(`Query ${i+1}: Duplicate detected.`);
    seen.add(q);
  });

  return failures;
}

function showDiagnostics(failures) {
  const list=$id('diag-list');
  list.innerHTML='';
  failures.forEach(msg=>list.appendChild(el('li',{},msg)));
  $id('diagnostics-panel').classList.remove('hidden');
}

function hideDiagnostics() {
  $id('diagnostics-panel').classList.add('hidden');
}

/* ══════════════════════════════════════════════════════════════
   12. EVENT WIRING & INIT
   ══════════════════════════════════════════════════════════════ */

function clearErrors() {
  ['target-domain','brand-name'].forEach(id=>{
    $id(`${id}-error`).textContent='';
    $id(id).classList.remove('is-error');
  });
}

function resetUI() {
  clearErrors(); hideDiagnostics();
  $id('target-domain').value=''; $id('brand-name').value='';
  $id('extra-exclusions').value=''; $id('campaign-mode').value='custom';
  $id('toggle-tld').checked=false;   $id('toggle-apk').checked=false;
  $id('toggle-products').checked=false; $id('toggle-homoglyph').checked=false;
  $id('toggle-noise').checked=false; $id('toggle-typing').checked=true;
  $id('query-groups').innerHTML='';
  $id('output-section').classList.add('hidden');
  $id('empty-state').classList.remove('hidden');
  $id('empty-state').setAttribute('aria-hidden','false');
  $id('suggestions-panel').classList.add('hidden');
  $id('inline-suggestions').classList.add('hidden');
  $id('export-json-btn').disabled=true; $id('export-txt-btn').disabled=true;
  $id('total-count').textContent='';
  activeKeywords.clear(); lastGeneratedData=null;
  showToast('Reset complete','info');
}

function handleGenerate() {
  clearErrors(); hideDiagnostics();

  const rawDomain=$id('target-domain').value.trim();
  const rawBrand =$id('brand-name').value.trim();
  let hasError=false;

  const dr=validateDomain(rawDomain);
  if (!dr.valid) { $id('target-domain-error').textContent=dr.error; $id('target-domain').classList.add('is-error'); hasError=true; }
  if (!rawBrand) { $id('brand-name-error').textContent='Brand name is required.'; $id('brand-name').classList.add('is-error'); hasError=true; }
  if (hasError) return;

  const targetDomain=dr.domain, brandName=rawBrand, brandCore=extractBrandCore(targetDomain);
  $id('target-domain').value=targetDomain;

  const includeTLD      =$id('toggle-tld').checked;
  const includeAPK      =$id('toggle-apk').checked;
  const includeProducts =$id('toggle-products').checked;
  const includeHomoglyph=$id('toggle-homoglyph').checked;
  const noiseReduction  =$id('toggle-noise').checked;
  const typingReveal    =$id('toggle-typing').checked;
  const campaignMode    =$id('campaign-mode').value;

  const extraExclusions=$id('extra-exclusions').value.split('\n').map(s=>s.trim()).filter(Boolean);

  let keywords=[...activeKeywords];
  if (includeProducts && keywords.length===0) {
    keywords=getSuggestions(brandName);
    keywords.forEach(kw=>activeKeywords.add(kw));
    renderChips($id('suggestions-chips'),keywords);
    renderChips($id('inline-chips'),keywords);
  }

  const groups=generateQueries({
    targetDomain,brandName,brandCore,
    includeTLD,includeAPK,includeProducts,includeHomoglyph,
    noiseReduction,extraExclusions,activeKeywords:keywords,campaignMode,
  });

  const allQueries=[...groups.core,...groups.products,...groups.tld,...groups.apk,...groups.homoglyph];

  const failures=runSelfTest(allQueries,targetDomain);
  if (failures.length>0) showDiagnostics(failures);

  lastGeneratedData={
    inputs:{targetDomain,brandName,brandCore,campaignMode},
    groups:{core:groups.core,products:groups.products,tld:groups.tld,apk:groups.apk,homoglyph:groups.homoglyph},
    total:allQueries.length,
  };

  renderOutput(groups,brandCore,typingReveal);
  showToast(`${allQueries.length} quer${allQueries.length===1?'y':'ies'} generated`,'success');
}

let suggestionTimer=null;
function handleBrandInput() {
  clearTimeout(suggestionTimer);
  suggestionTimer=setTimeout(()=>{
    const brand=$id('brand-name').value.trim();
    if (brand.length>=2) showSuggestions(brand);
  },400);
}

function setAllGroupsExpanded(expand) {
  document.querySelectorAll('.query-group').forEach(group=>{
    const h=group.querySelector('.query-group-header');
    group.classList.toggle('is-collapsed',!expand);
    if(h) h.setAttribute('aria-expanded',String(expand));
  });
}

function wireEvents() {
  $id('generate-btn').addEventListener('click',handleGenerate);
  $id('reset-btn').addEventListener('click',resetUI);
  $id('brand-name').addEventListener('input',handleBrandInput);
  [$id('target-domain'),$id('brand-name')].forEach(inp=>
    inp.addEventListener('keydown',e=>{ if(e.key==='Enter') handleGenerate(); })
  );
  $id('target-domain').addEventListener('blur',function(){
    const n=normalizeDomain(this.value); if(n) this.value=n;
  });
  $id('dismiss-suggestions').addEventListener('click',()=>$id('suggestions-panel').classList.add('hidden'));
  $id('dismiss-inline').addEventListener('click',()=>$id('inline-suggestions').classList.add('hidden'));
  $id('campaign-mode').addEventListener('change',e=>applyCampaignMode(e.target.value));
  $id('copy-all-global-btn').addEventListener('click',()=>{
    const q=collectAllQueries();
    if(!q.length){showToast('No queries to copy','info');return;}
    copyToClipboard(q.join('\n'),`${q.length} queries copied`);
  });
  $id('expand-all-btn').addEventListener('click',()=>setAllGroupsExpanded(true));
  $id('collapse-all-btn').addEventListener('click',()=>setAllGroupsExpanded(false));
  $id('export-json-btn').addEventListener('click',exportJSON);
  $id('export-txt-btn').addEventListener('click',exportTXT);
  $id('diag-close-btn').addEventListener('click',hideDiagnostics);
}

document.addEventListener('DOMContentLoaded',wireEvents);
