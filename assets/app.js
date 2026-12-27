(function () {
  'use strict';

  var MODEL_DEFAULTS = {
    'whisper-1': 0.006,
    'gpt-4o-mini-transcribe': 0.003,
    'gpt-4o-transcribe': 0.006
  };

  var SAMPLE_CODE = [
    '// Synthetic OpenAI Speech-to-Text audit sample (never real API keys)',
    'const OPENAI_KEY = "DEMO_KEY_NOT_REAL";',
    '',
    '// 2027-01-20 shutdown (separate from Feb 26!)',
    'const earlyMini = { model: "gpt-4o-mini-transcribe-2025-03-20" };',
    '',
    '// 2027-02-26 shutdowns + feature dependencies',
    'await openai.audio.transcriptions.create({',
    '  file: audioStream,',
    '  model: "whisper-1",',
    '  response_format: "verbose_json",',
    '  timestamp_granularities: ["word"]',
    '});',
    'await openai.audio.transcriptions.create({',
    '  file: meetingStream,',
    '  model: "gpt-4o-transcribe-diarize",',
    '  response_format: "diarized_json"',
    '});',
    'fetch("https://api.openai.com/v1/audio/translations", {',
    '  method: "POST",',
    '  body: JSON.stringify({ model: "whisper-1", response_format: "srt" })',
    '});'
  ].join('\n');

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function redactSecrets(line) {
    return String(line || '')
      .replace(/\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{16,}\b/g, 'sk-[REDACTED]')
      .replace(/\bBearer\s+[A-Za-z0-9._-]{12,}\b/gi, 'Bearer [REDACTED]');
  }

  function scanOneFile(filename, content) {
    var findings = [];
    var lines = String(content || '').split(/\r?\n/);

    for (var i = 0; i < lines.length; i++) {
      var raw = lines[i];
      var lineNum = i + 1;
      var snippet = redactSecrets(raw.trim()).slice(0, 140);

      // 1. 2027-01-20 early shutdown
      if (/\bgpt-4o-mini-transcribe-2025-03-20\b/.test(raw)) {
        findings.push({
          file: filename,
          line: lineNum,
          bucket: '2027-01-20',
          rule: 'Early shutdown: gpt-4o-mini-transcribe-2025-03-20',
          snippet: snippet,
          remediation: 'Shuts down 2027-01-20 (NOT Feb 26). Recommended replacement on the deprecation schedule is gpt-4o-mini-transcribe-2025-12-15 (which itself shuts down 2027-02-26) or move directly to gpt-transcribe / gpt-live-transcribe.'
        });
      }

      // 2. 2027-02-26 translation endpoint
      if (/\/v1\/audio\/translations\b|\baudio\.translations\.create\b/.test(raw)) {
        findings.push({
          file: filename,
          line: lineNum,
          bucket: '2027-02-26',
          rule: 'Deprecated endpoint: /v1/audio/translations',
          snippet: snippet,
          remediation: 'Shuts down 2027-02-26. Official replacement is /v1/realtime/translations using gpt-realtime-translate for streaming translation (do NOT swap to gpt-transcribe for translation).'
        });
      }

      // 3. 2027-02-26 transcription models
      if (/\bgpt-4o-transcribe-diarize\b/.test(raw)) {
        findings.push({
          file: filename,
          line: lineNum,
          bucket: '2027-02-26',
          rule: 'Deprecated diarization model: gpt-4o-transcribe-diarize',
          snippet: snippet,
          remediation: 'Shuts down 2027-02-26. Speaker diarization is tied to this model; gpt-transcribe uses json and does not support diarized_json. Check feature requirements before switching.'
        });
      } else if (/\b(?:whisper-1|gpt-4o-transcribe|gpt-4o-mini-transcribe-2025-12-15|gpt-4o-mini-transcribe)\b/.test(raw) && !/\bgpt-4o-mini-transcribe-2025-03-20\b/.test(raw)) {
        var m = raw.match(/\b(whisper-1|gpt-4o-transcribe|gpt-4o-mini-transcribe-2025-12-15|gpt-4o-mini-transcribe)\b/);
        findings.push({
          file: filename,
          line: lineNum,
          bucket: '2027-02-26',
          rule: 'Deprecated transcription model: ' + m[1],
          snippet: snippet,
          remediation: 'Shuts down 2027-02-26. Recommended transcription replacements: gpt-transcribe ($0.0045/min) or gpt-live-transcribe. Verify whether you rely on timestamps, SRT/VTT, or verbose_json before swapping.'
        });
      }

      // 4. Feature-gap flags (verbose_json, diarized_json, srt, vtt, timestamp_granularities)
      if (/\b(?:verbose_json|diarized_json|timestamp_granularities)\b/.test(raw) || /response_format["']?\s*[:=]\s*["'](?:srt|vtt)["']/i.test(raw)) {
        findings.push({
          file: filename,
          line: lineNum,
          bucket: 'FEATURE GAP',
          rule: 'Output format / timestamp / diarization dependency',
          snippet: snippet,
          remediation: 'gpt-transcribe uses json and does not support verbose_json or diarized_json; word timestamps & srt/vtt subtitles are tied to whisper-1. OpenAI has not listed a drop-in post-Feb-26 replacement preserving all of these outputs as-is.'
        });
      }
    }

    return findings;
  }

  function scanFiles(entries) {
    var findings = [];
    (entries || []).forEach(function (e) {
      findings = findings.concat(scanOneFile(e.name || 'pasted-code', e.content || ''));
    });
    var jan20 = findings.filter(function (f) { return f.bucket === '2027-01-20'; }).length;
    var feb26 = findings.filter(function (f) { return f.bucket === '2027-02-26'; }).length;
    var gaps = findings.filter(function (f) { return f.bucket === 'FEATURE GAP'; }).length;
    return { findings: findings, counts: { total: findings.length, jan20: jan20, feb26: feb26, gaps: gaps } };
  }

  function calculateCost(input) {
    var hours = Math.max(0, Number(input.monthlyHours) || 0);
    var mins = hours * 60;
    var curRate = Math.max(0, Number(input.currentRatePerMin) || 0);
    var tgtRate = Math.max(0, Number(input.targetRatePerMin) || 0);
    var curMonthly = mins * curRate;
    var tgtMonthly = mins * tgtRate;
    var deltaMonthly = tgtMonthly - curMonthly;
    var pctChange = curMonthly > 0 ? ((deltaMonthly / curMonthly) * 100) : 0;
    return {
      monthlyHours: hours,
      monthlyMinutes: mins,
      currentRatePerMin: curRate,
      targetRatePerMin: tgtRate,
      currentMonthly: curMonthly,
      targetMonthly: tgtMonthly,
      deltaMonthly: deltaMonthly,
      deltaAnnual: deltaMonthly * 12,
      pctChange: pctChange
    };
  }

  function buildMarkdownReport(scanRes, costRes, currentModel) {
    var lines = [
      '# WhisperExit — Offline OpenAI Audio Deprecation Audit (Redacted)',
      '',
      '- **Generated locally (zero upload)**: ' + new Date().toISOString().slice(0, 10),
      '- **2027-01-20 Early Shutdown Hits**: ' + scanRes.counts.jan20,
      '- **2027-02-26 Shutdown Hits**: ' + scanRes.counts.feb26,
      '- **Feature-Gap Flags (`verbose_json` / `srt` / `vtt` / timestamps / diarization)**: ' + scanRes.counts.gaps,
      '- **Cost Estimate (' + currentModel + ' -> gpt-transcribe @ $' + costRes.targetRatePerMin + '/min)**: $' + costRes.currentMonthly.toFixed(2) + '/mo -> $' + costRes.targetMonthly.toFixed(2) + '/mo (' + (costRes.deltaMonthly >= 0 ? '+' : '') + costRes.pctChange.toFixed(1) + '%)',
      '',
      '> Scope note: Static code/workflow scanning locates model IDs, endpoints, and response_format flags only; it cannot prove production will break. Swapping to gpt-transcribe is not automatically drop-in compatible for timestamps, SRT/VTT, or diarization.',
      '',
      '## Official Primary Sources',
      '- https://developers.openai.com/api/docs/deprecations',
      '- https://developers.openai.com/api/docs/guides/speech-to-text',
      '- https://developers.openai.com/cookbook/examples/migrating_from_whisper_to_gpt_transcribe',
      '- https://developers.openai.com/api/docs/models/gpt-transcribe'
    ];
    return lines.join('\n');
  }

  function buildIcsCalendar() {
    return [
      'BEGIN:VCALENDAR',
      'VERSION:2.0',
      'PRODID:-//WhisperExit//Offline Audio Deprecation Pack//EN',
      'CALSCALE:GREGORIAN',
      'BEGIN:VEVENT',
      'UID:whex-20270120@whisperexit.local',
      'DTSTAMP:20261227T000000Z',
      'DTSTART;VALUE=DATE:20270120',
      'DTEND;VALUE=DATE:20270121',
      'SUMMARY:OpenAI gpt-4o-mini-transcribe-2025-03-20 Shutdown',
      'DESCRIPTION:Early shutdown date for gpt-4o-mini-transcribe-2025-03-20 (separate from Feb 26, 2027).',
      'END:VEVENT',
      'BEGIN:VEVENT',
      'UID:whex-20270226@whisperexit.local',
      'DTSTAMP:20261227T000000Z',
      'DTSTART;VALUE=DATE:20270226',
      'DTEND;VALUE=DATE:20270227',
      'SUMMARY:OpenAI whisper-1, gpt-4o-transcribe*, diarize & /v1/audio/translations Shutdown',
      'DESCRIPTION:Shutdown of whisper-1, gpt-4o-transcribe, gpt-4o-mini-transcribe, gpt-4o-mini-transcribe-2025-12-15, gpt-4o-transcribe-diarize, and /v1/audio/translations.',
      'END:VEVENT',
      'END:VCALENDAR',
      ''
    ].join('\r\n');
  }

  function downloadFile(filename, content, mimeType) {
    var blob = new Blob([content], { type: mimeType });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function initBrowser() {
    if (typeof document === 'undefined') return;
    var cfg = window.APP_CONFIG || {
      productName: 'WhisperExit',
      priceUsd: 19,
      priceProvisional: true,
      proPreunlocked: false,
      checkoutUrl: 'https://soldevtools.sell.app',
      unlockPrefix: 'WHEX-PRO-'
    };
    var aff = window.APP_AFFILIATES || { disclosure: '' };
    var el = function (id) { return document.getElementById(id); };

    var proUnlocked = Boolean(cfg.proPreunlocked);
    var storageKey = 'whex_pro_unlocked_v1';
    try {
      if (window.localStorage && window.localStorage.getItem(storageKey) === '1') proUnlocked = true;
    } catch (_) {}

    if (el('affiliateDisclosure') && aff.disclosure) el('affiliateDisclosure').textContent = aff.disclosure;
    if (el('checkoutLink') && cfg.checkoutUrl) el('checkoutLink').href = cfg.checkoutUrl;
    if (el('proPriceBadge')) {
      el('proPriceBadge').textContent = 'Pro $' + cfg.priceUsd + ' one-time' + (cfg.priceProvisional ? ' (provisional)' : '');
    }

    function updateProUi() {
      var disabled = !proUnlocked;
      el('btnExportMd').disabled = disabled;
      el('btnExportJson').disabled = disabled;
      el('btnExportIcs').disabled = disabled;
      if (proUnlocked) {
        el('proStatus').textContent = 'Pro Offline Migration Pack unlocked — redacted .md, .json, and Jan 20 / Feb 26 .ics exports are ready.';
        if (el('proUnlockRow')) el('proUnlockRow').style.display = 'none';
      } else {
        el('proStatus').textContent = 'Enter unlock code (' + cfg.unlockPrefix + 'XXXX) to enable offline .md, .json, and .ics exports.';
      }
    }

    var uploadedFiles = [];
    var latest = null;

    el('currentModel').addEventListener('change', function () {
      var def = MODEL_DEFAULTS[el('currentModel').value];
      if (def !== undefined) el('currentRatePerMin').value = def;
      render();
    });

    function render() {
      var entries = uploadedFiles.slice();
      var pasted = el('codeInput').value;
      if (pasted.trim()) entries.unshift({ name: 'pasted-code', content: pasted });
      var scanRes = scanFiles(entries);

      el('scanKpiGrid').innerHTML =
        '<div class="kpi"><div class="label">2027-01-20 Early</div><div class="val ' + (scanRes.counts.jan20 ? 'danger' : 'ok') + '">' + scanRes.counts.jan20 + '</div><div class="sub">mini-transcribe-2025-03-20</div></div>' +
        '<div class="kpi"><div class="label">2027-02-26 Shutdown</div><div class="val ' + (scanRes.counts.feb26 ? 'warn' : 'ok') + '">' + scanRes.counts.feb26 + '</div><div class="sub">whisper-1, 4o-transcribe*, /translations</div></div>' +
        '<div class="kpi"><div class="label">Feature-Gap Flags</div><div class="val ' + (scanRes.counts.gaps ? 'danger' : 'ok') + '">' + scanRes.counts.gaps + '</div><div class="sub">verbose_json, srt/vtt, diarize, timestamps</div></div>';

      if (!entries.length) {
        el('findingsBody').innerHTML = '<tr><td colspan="5" class="muted">Paste code or click "Load Sample Audio API Code" to run the offline scan.</td></tr>';
      } else if (!scanRes.findings.length) {
        el('findingsBody').innerHTML = '<tr><td colspan="5" class="muted">Clean scan — 0 deprecated OpenAI audio models or feature-gap flags found.</td></tr>';
      } else {
        el('findingsBody').innerHTML = scanRes.findings.map(function (f) {
          var pill = f.bucket === '2027-01-20' || f.bucket === 'FEATURE GAP' ? 'billable' : 'batch';
          return '<tr>' +
            '<td class="mono">' + escapeHtml(f.file) + ':' + f.line + '</td>' +
            '<td><span class="pill ' + pill + '">' + escapeHtml(f.bucket) + '</span></td>' +
            '<td><strong>' + escapeHtml(f.rule) + '</strong></td>' +
            '<td class="mono">' + escapeHtml(f.snippet) + '</td>' +
            '<td>' + escapeHtml(f.remediation) + '</td>' +
          '</tr>';
        }).join('');
      }

      var costRes = calculateCost({
        monthlyHours: el('monthlyHours').value,
        currentRatePerMin: el('currentRatePerMin').value,
        targetRatePerMin: el('targetRatePerMin').value
      });

      el('costKpiGrid').innerHTML =
        '<div class="kpi"><div class="label">Current Monthly</div><div class="val">$' + costRes.currentMonthly.toFixed(2) + '</div><div class="sub">$' + (costRes.currentRatePerMin * 60).toFixed(2) + '/hr</div></div>' +
        '<div class="kpi"><div class="label">Target gpt-transcribe</div><div class="val info">$' + costRes.targetMonthly.toFixed(2) + '</div><div class="sub">$' + (costRes.targetRatePerMin * 60).toFixed(2) + '/hr</div></div>' +
        '<div class="kpi"><div class="label">Monthly Delta</div><div class="val ' + (costRes.deltaMonthly > 0 ? 'danger' : 'ok') + '">' + (costRes.deltaMonthly >= 0 ? '+' : '-') + '$' + Math.abs(costRes.deltaMonthly).toFixed(2) + '</div><div class="sub">' + (costRes.pctChange >= 0 ? '+' : '') + costRes.pctChange.toFixed(1) + '%</div></div>' +
        '<div class="kpi"><div class="label">Annual Delta</div><div class="val ' + (costRes.deltaAnnual > 0 ? 'danger' : 'ok') + '">' + (costRes.deltaAnnual >= 0 ? '+' : '-') + '$' + Math.abs(costRes.deltaAnnual).toFixed(2) + '</div><div class="sub">12-month projection</div></div>';

      if (costRes.deltaMonthly > 0) {
        el('costAlert').innerHTML = '<div class="alert warn"><strong>Cost Increase Alert:</strong> Moving from $' + costRes.currentRatePerMin + '/min (e.g., <code>gpt-4o-mini-transcribe</code>) to <code>gpt-transcribe</code> ($' + costRes.targetRatePerMin + '/min) increases monthly spend by <strong>+$' + costRes.deltaMonthly.toFixed(2) + '</strong> (+' + costRes.pctChange.toFixed(1) + '%). Only <code>whisper-1</code> ($0.006/min) sees the ~25% reduction.</div>';
      } else {
        el('costAlert').innerHTML = '<div class="alert ok"><strong>Estimated Savings:</strong> Moving from $' + costRes.currentRatePerMin + '/min to <code>gpt-transcribe</code> ($' + costRes.targetRatePerMin + '/min) reduces monthly spend by <strong>$' + Math.abs(costRes.deltaMonthly).toFixed(2) + '</strong> (' + costRes.pctChange.toFixed(1) + '%), provided you do not rely on whisper-1-only outputs.</div>';
      }

      latest = { scan: scanRes, cost: costRes, currentModel: el('currentModel').value };
    }

    ['codeInput', 'monthlyHours', 'currentRatePerMin', 'targetRatePerMin'].forEach(function (id) {
      var node = el(id);
      if (!node) return;
      node.addEventListener('input', render);
      node.addEventListener('change', render);
    });

    el('btnLoadSample').addEventListener('click', function () {
      el('codeInput').value = SAMPLE_CODE;
      render();
    });
    el('btnClearFiles').addEventListener('click', function () {
      el('codeInput').value = '';
      uploadedFiles = [];
      el('fileStatus').textContent = '';
      render();
    });
    el('fileInput').addEventListener('change', function (e) {
      var files = Array.prototype.slice.call(e.target.files || []);
      if (!files.length) return;
      uploadedFiles = [];
      var left = files.length;
      files.forEach(function (file) {
        var r = new FileReader();
        r.onload = function () {
          uploadedFiles.push({ name: file.name, content: String(r.result || '') });
          left--;
          if (left === 0) {
            el('fileStatus').textContent = 'Loaded ' + uploadedFiles.length + ' local file(s) (zero upload).';
            render();
          }
        };
        r.readAsText(file);
      });
    });

    el('btnUnlockPro').addEventListener('click', function () {
      var val = (el('unlockCode').value || '').trim().toUpperCase();
      var prefix = (cfg.unlockPrefix || 'WHEX-PRO-').toUpperCase();
      if (val.startsWith(prefix) && val.length >= prefix.length + 4) {
        proUnlocked = true;
        try { if (window.localStorage) window.localStorage.setItem(storageKey, '1'); } catch (_) {}
        updateProUi();
      } else {
        el('proStatus').textContent = 'Invalid code format. Expected ' + prefix + 'XXXX.';
      }
    });

    el('btnExportMd').addEventListener('click', function () {
      if (!proUnlocked || !latest) return;
      downloadFile('whisperexit-audit.md', buildMarkdownReport(latest.scan, latest.cost, latest.currentModel), 'text/markdown;charset=utf-8');
    });
    el('btnExportJson').addEventListener('click', function () {
      if (!proUnlocked || !latest) return;
      downloadFile('whisperexit-findings.json', JSON.stringify(latest, null, 2), 'application/json;charset=utf-8');
    });
    el('btnExportIcs').addEventListener('click', function () {
      if (!proUnlocked) return;
      downloadFile('openai-audio-2027-deadlines.ics', buildIcsCalendar(), 'text/calendar;charset=utf-8');
    });

    updateProUi();
    render();
  }

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
      redactSecrets: redactSecrets,
      scanFiles: scanFiles,
      calculateCost: calculateCost,
      buildMarkdownReport: buildMarkdownReport,
      buildIcsCalendar: buildIcsCalendar
    };
  } else {
    initBrowser();
  }
})();
