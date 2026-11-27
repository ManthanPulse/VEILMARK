/**
 * VEILMARK Application Logic
 * Orchestrates UI, event listeners, file handlers, synchronized scrolling,
 * and zero-leak privacy activity logging.
 */

(function (global) {
  'use strict';
  const window = global;

  // Instantiate Core Engine
  const sanitizer = new window.PIISanitizer();

  // App State
  const state = {
    mode: 'full', // 'full' | 'partial' | 'pseudo'
    uploadedFileName: null,
    uploadedFileType: 'text/plain',
    syncScroll: true,
    showOriginalHighlights: false,
    showSanitizedBadges: false,
    lastResult: null,
    isSyncingScroll: false
  };

  // DOM Elements
  const originalInput = document.getElementById('originalInput');
  const originalHighlightView = document.getElementById('originalHighlightView');
  const originalPaneBody = document.getElementById('originalPaneBody');
  const sanitizedOutput = document.getElementById('sanitizedOutput');
  const sanitizedHighlightView = document.getElementById('sanitizedHighlightView');
  const sanitizedPaneBody = document.getElementById('sanitizedPaneBody');
  const dropOverlay = document.getElementById('dropOverlay');

  const fileUploadInput = document.getElementById('fileUploadInput');
  const fileUploadInfo = document.getElementById('fileUploadInfo');
  const originalCharCount = document.getElementById('originalCharCount');
  const sanitizedCharCount = document.getElementById('sanitizedCharCount');

  // Stats Elements
  const countTotal = document.getElementById('countTotal');
  const countEmail = document.getElementById('countEmail');
  const countPhone = document.getElementById('countPhone');
  const countCard = document.getElementById('countCard');
  const countPAN = document.getElementById('countPAN');
  const countAadhaar = document.getElementById('countAadhaar');
  const countIP = document.getElementById('countIP');

  // Buttons & Controls
  const modeTabs = document.querySelectorAll('.mode-tab');
  const btnLoadSampleText = document.getElementById('btnLoadSampleText');
  const btnLoadSampleCsv = document.getElementById('btnLoadSampleCsv');
  const btnClearInput = document.getElementById('btnClearInput');
  const btnSessionReset = document.getElementById('btnSessionReset');
  const btnSyncScrollToggle = document.getElementById('btnSyncScrollToggle');
  const btnToggleOriginalView = document.getElementById('btnToggleOriginalView');
  const btnToggleSanitizedView = document.getElementById('btnToggleSanitizedView');
  const btnCopySanitized = document.getElementById('btnCopySanitized');
  const btnDownloadSanitized = document.getElementById('btnDownloadSanitized');
  const btnThemeToggle = document.getElementById('btnThemeToggle');
  const btnClearLog = document.getElementById('btnClearLog');
  const logTerminal = document.getElementById('logTerminal');

  // Modal Elements
  const btnRulesModal = document.getElementById('btnRulesModal');
  const rulesModalBackdrop = document.getElementById('rulesModalBackdrop');
  const btnCloseModal = document.getElementById('btnCloseModal');
  const btnModalAcknowledge = document.getElementById('btnModalAcknowledge');
  const toastContainer = document.getElementById('toastContainer');

  // --- Helper: Zero-Leak Privacy Logger ---
  function addLog(message, type = 'info') {
    const now = new Date();
    const timeStr = now.toTimeString().split(' ')[0];
    const entry = document.createElement('div');
    entry.className = 'log-entry';

    const timeSpan = document.createElement('span');
    timeSpan.className = 'log-time';
    timeSpan.textContent = `[${timeStr}]`;

    const msgSpan = document.createElement('span');
    msgSpan.className = `log-msg ${type}`;
    msgSpan.textContent = message;

    entry.appendChild(timeSpan);
    entry.appendChild(msgSpan);
    logTerminal.appendChild(entry);
    logTerminal.scrollTop = logTerminal.scrollHeight;
  }

  // --- Helper: Toast Notification ---
  function showToast(message, duration = 3000) {
    const toast = document.createElement('div');
    toast.className = 'toast';
    toast.textContent = message;
    toastContainer.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = '0';
      toast.style.transform = 'translateY(10px)';
      toast.style.transition = 'all 0.2s ease';
      setTimeout(() => {
        if (toast.remove) {
          toast.remove();
        } else if (toast.parentNode) {
          toast.parentNode.removeChild(toast);
        }
      }, 200);
    }, duration);
  }

  // --- Escape HTML for Highlights ---
  function escapeHTML(str) {
    return str
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  // --- Highlight Renderers ---
  function renderOriginalHighlights(text, matches) {
    if (!matches || matches.length === 0) {
      return escapeHTML(text);
    }
    let html = '';
    let lastIndex = 0;
    for (const m of matches) {
      html += escapeHTML(text.slice(lastIndex, m.start));
      const cat = window.PII_CATEGORIES[m.type] || { label: m.type };
      const escapedVal = escapeHTML(m.raw);
      html += `<mark class="pii-match pii-${m.type}" data-tooltip="${cat.label}: ${escapedVal}">${escapedVal}</mark>`;
      lastIndex = m.end;
    }
    html += escapeHTML(text.slice(lastIndex));
    return html;
  }

  function renderSanitizedBadges(sanitizedText, highlightRanges) {
    if (!highlightRanges || highlightRanges.length === 0) {
      return escapeHTML(sanitizedText);
    }
    let html = '';
    let lastIndex = 0;
    for (const h of highlightRanges) {
      const [start, end] = h.sanitizedRange;
      html += escapeHTML(sanitizedText.slice(lastIndex, start));
      const modeClass = state.mode === 'pseudo' ? 'mode-pseudo' : '';
      const tooltip = `${h.category.label} (${state.mode.toUpperCase()})`;
      html += `<span class="pii-redacted ${modeClass}" data-tooltip="${tooltip}">${escapeHTML(h.replacement)}</span>`;
      lastIndex = end;
    }
    html += escapeHTML(sanitizedText.slice(lastIndex));
    return html;
  }

  // --- Main Processing Function ---
  function processInput(options = { logDetection: false }) {
    const text = originalInput.value;
    const result = sanitizer.sanitize(text, state.mode);
    state.lastResult = result;

    // Update sanitized textarea
    sanitizedOutput.value = result.sanitizedText;

    // Update interactive highlight views if visible
    if (state.showOriginalHighlights) {
      originalHighlightView.innerHTML = renderOriginalHighlights(text, result.matches);
    }
    if (state.showSanitizedBadges) {
      sanitizedHighlightView.innerHTML = renderSanitizedBadges(result.sanitizedText, result.highlightRanges);
    }

    // Update Category Counts
    const counts = result.counts;
    countTotal.textContent = counts.TOTAL;
    countEmail.textContent = counts.EMAIL;
    countPhone.textContent = counts.PHONE;
    countCard.textContent = counts.CREDIT_CARD;
    countPAN.textContent = counts.PAN;
    countAadhaar.textContent = counts.AADHAAR;
    countIP.textContent = counts.IP_ADDRESS;

    // Highlight chips with active counts
    const chips = [
      { el: 'chipEmail', c: counts.EMAIL },
      { el: 'chipPhone', c: counts.PHONE },
      { el: 'chipCard', c: counts.CREDIT_CARD },
      { el: 'chipPAN', c: counts.PAN },
      { el: 'chipAadhaar', c: counts.AADHAAR },
      { el: 'chipIP', c: counts.IP_ADDRESS }
    ];
    chips.forEach(item => {
      const el = document.getElementById(item.el);
      if (item.c > 0) el.classList.add('has-detections');
      else el.classList.remove('has-detections');
    });

    // Update Character & Line Counts
    const origChars = text.length;
    const origLines = text ? text.split('\n').length : 0;
    originalCharCount.textContent = `${origChars.toLocaleString()} chars • ${origLines.toLocaleString()} lines`;

    const sanChars = result.sanitizedText.length;
    sanitizedCharCount.textContent = `${sanChars.toLocaleString()} chars`;

    if (options.logDetection && origChars > 0) {
      addLog(
        `Scanned ${origChars} chars: Detected ${counts.TOTAL} PII items (${counts.EMAIL} Emails, ${counts.PHONE} Phones, ${counts.CREDIT_CARD} Cards, ${counts.PAN} PANs, ${counts.AADHAAR} Aadhaars, ${counts.IP_ADDRESS} IPs).`,
        'detection'
      );
    }
  }

  // --- Synchronized Scrolling ---
  function setupScrollSync() {
    function sync(source, target) {
      if (!state.syncScroll || state.isSyncingScroll) return;
      state.isSyncingScroll = true;
      const pct = source.scrollTop / (source.scrollHeight - source.clientHeight || 1);
      target.scrollTop = pct * (target.scrollHeight - target.clientHeight);
      state.isSyncingScroll = false;
    }

    // Pair editors
    originalInput.addEventListener('scroll', () => sync(originalInput, sanitizedOutput));
    sanitizedOutput.addEventListener('scroll', () => sync(sanitizedOutput, originalInput));

    // Pair highlight views
    originalHighlightView.addEventListener('scroll', () => sync(originalHighlightView, sanitizedHighlightView));
    sanitizedHighlightView.addEventListener('scroll', () => sync(sanitizedHighlightView, originalHighlightView));
  }

  // --- Mode Switching Handler ---
  function setMode(newMode) {
    if (state.mode === newMode) return;
    state.mode = newMode;
    modeTabs.forEach(tab => {
      const isActive = tab.getAttribute('data-mode') === newMode;
      tab.classList.toggle('active', isActive);
      tab.setAttribute('aria-checked', isActive ? 'true' : 'false');
    });

    const modeLabels = {
      full: 'Full Mask ([REDACTED])',
      partial: 'Partial Mask (Context Preserved)',
      pseudo: 'Consistent Pseudonymization (e.g. EMAIL_01)'
    };

    addLog(`Redaction mode switched to: ${modeLabels[newMode]}`, 'action');
    processInput({ logDetection: false });
  }

  // --- File Upload Handler ---
  function handleFile(file) {
    if (!file) return;

    const validExtensions = ['.txt', '.csv'];
    const lowerName = file.name.toLowerCase();
    const isValidExt = validExtensions.some(ext => lowerName.endsWith(ext));

    if (!isValidExt) {
      showToast('⚠️ Unsupported file type. Please upload a .txt or .csv file.');
      addLog(`Upload rejected: "${file.name}" is not a .txt or .csv file.`, 'action');
      return;
    }

    // Check size limit: 10MB
    const maxSizeBytes = 10 * 1024 * 1024;
    if (file.size > maxSizeBytes) {
      showToast('⚠️ File exceeds the 10MB client processing limit.');
      addLog(`Upload rejected: "${file.name}" exceeds 10MB limit.`, 'action');
      return;
    }

    state.uploadedFileName = file.name;
    state.uploadedFileType = lowerName.endsWith('.csv') ? 'text/csv' : 'text/plain';

    const reader = new FileReader();
    reader.onload = function (e) {
      const content = e.target.result;
      originalInput.value = content;
      fileUploadInfo.textContent = `Loaded: ${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
      addLog(`Loaded local file: "${file.name}" (${(file.size / 1024).toFixed(1)} KB, Client-side only)`, 'action');
      processInput({ logDetection: true });
      showToast(`✓ Loaded ${file.name} successfully`);
    };

    reader.onerror = function () {
      showToast('❌ Error reading file locally.');
      addLog(`Error reading local file: ${file.name}`, 'action');
    };

    reader.readAsText(file);
  }

  // --- Drag and Drop Setup ---
  function setupDragAndDrop() {
    ['dragenter', 'dragover'].forEach(eventName => {
      originalPaneBody.addEventListener(eventName, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropOverlay.classList.add('active');
      });
    });

    ['dragleave', 'drop'].forEach(eventName => {
      originalPaneBody.addEventListener(eventName, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropOverlay.classList.remove('active');
      });
    });

    originalPaneBody.addEventListener('drop', (e) => {
      const dt = e.dataTransfer;
      const files = dt.files;
      if (files.length > 0) {
        handleFile(files[0]);
      }
    });
  }

  // --- Download Sanitized Result ---
  function downloadResult() {
    const text = sanitizedOutput.value;
    if (!text) {
      showToast('⚠️ Output is empty. Nothing to download.');
      return;
    }

    let downloadName = 'sanitized_output.txt';
    let mimeType = 'text/plain;charset=utf-8';

    if (state.uploadedFileName) {
      const dotIdx = state.uploadedFileName.lastIndexOf('.');
      if (dotIdx !== -1) {
        const base = state.uploadedFileName.slice(0, dotIdx);
        const ext = state.uploadedFileName.slice(dotIdx);
        downloadName = `${base}.sanitized${ext}`;
        if (ext.toLowerCase() === '.csv') {
          mimeType = 'text/csv;charset=utf-8';
        }
      } else {
        downloadName = `${state.uploadedFileName}.sanitized.txt`;
      }
    }

    const blob = new Blob([text], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = downloadName;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    addLog(`Exported sanitized file: "${downloadName}" (${(blob.size / 1024).toFixed(1)} KB)`, 'export');
    showToast(`✓ Downloaded ${downloadName}`);
  }

  // --- Copy Sanitized Result ---
  function copyResult() {
    const text = sanitizedOutput.value;
    if (!text) {
      showToast('⚠️ Output is empty.');
      return;
    }

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => {
        showToast('✓ Copied sanitized text to clipboard!');
        addLog('Sanitized output copied to system clipboard.', 'action');
      }).catch(() => fallbackCopy(text));
    } else {
      fallbackCopy(text);
    }
  }

  function fallbackCopy(text) {
    sanitizedOutput.select();
    document.execCommand('copy');
    showToast('✓ Copied sanitized text to clipboard!');
    addLog('Sanitized output copied to clipboard via fallback.', 'action');
  }

  // --- Toggle Highlight Views ---
  function toggleOriginalView() {
    state.showOriginalHighlights = !state.showOriginalHighlights;
    if (state.showOriginalHighlights) {
      originalHighlightView.innerHTML = renderOriginalHighlights(originalInput.value, state.lastResult?.matches || []);
      originalInput.style.display = 'none';
      originalHighlightView.style.display = 'block';
      btnToggleOriginalView.textContent = '✏️ Edit Raw Text';
      btnToggleOriginalView.classList.add('btn-primary');
    } else {
      originalHighlightView.style.display = 'none';
      originalInput.style.display = 'block';
      originalInput.focus();
      btnToggleOriginalView.textContent = '👁️ View Highlights';
      btnToggleOriginalView.classList.remove('btn-primary');
    }
  }

  function toggleSanitizedView() {
    state.showSanitizedBadges = !state.showSanitizedBadges;
    if (state.showSanitizedBadges) {
      sanitizedHighlightView.innerHTML = renderSanitizedBadges(sanitizedOutput.value, state.lastResult?.highlightRanges || []);
      sanitizedOutput.style.display = 'none';
      sanitizedHighlightView.style.display = 'block';
      btnToggleSanitizedView.textContent = '📄 Plain Text View';
      btnToggleSanitizedView.classList.add('btn-primary');
    } else {
      sanitizedHighlightView.style.display = 'none';
      sanitizedOutput.style.display = 'block';
      btnToggleSanitizedView.textContent = '👁️ View Badges';
      btnToggleSanitizedView.classList.remove('btn-primary');
    }
  }

  // --- Event Listeners Setup ---
  function initListeners() {
    // Input Event on Original Textarea
    let debounceTimer;
    originalInput.addEventListener('input', () => {
      clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => {
        processInput({ logDetection: false });
      }, 120);
    });

    // Mode Tabs
    modeTabs.forEach(tab => {
      tab.addEventListener('click', () => {
        const mode = tab.getAttribute('data-mode');
        setMode(mode);
      });
    });

    // Sample Loaders
    btnLoadSampleText.addEventListener('click', () => {
      if (window.SAMPLE_TEXT) {
        state.uploadedFileName = 'sample_compliance_audit.txt';
        fileUploadInfo.textContent = 'Loaded: sample_compliance_audit.txt';
        originalInput.value = window.SAMPLE_TEXT;
        addLog('Loaded sample dataset: "Incident Report & Customer Compliance Audit" (Contains all 6 PII types & repeats)', 'action');
        processInput({ logDetection: true });
        showToast('✓ Loaded rich sample text with all 6 PII types');
      }
    });

    btnLoadSampleCsv.addEventListener('click', () => {
      if (window.SAMPLE_CSV) {
        state.uploadedFileName = 'customer_records.csv';
        fileUploadInfo.textContent = 'Loaded: customer_records.csv';
        originalInput.value = window.SAMPLE_CSV;
        addLog('Loaded sample dataset: "Customer Records CSV" (Tabular dataset with repeat rows)', 'action');
        processInput({ logDetection: true });
        showToast('✓ Loaded sample CSV records');
      }
    });

    // Clear Input
    btnClearInput.addEventListener('click', () => {
      if (!originalInput.value) return;
      originalInput.value = '';
      sanitizedOutput.value = '';
      state.uploadedFileName = null;
      fileUploadInfo.textContent = 'Supported: .txt, .csv (UTF-8, max 10MB)';
      sanitizer.resetSession();
      processInput({ logDetection: false });
      addLog('Workspace cleared and session counters reset.', 'action');
      showToast('Cleared input');
    });

    // Session Reset (Pseudonym counter reset)
    btnSessionReset.addEventListener('click', () => {
      sanitizer.resetSession();
      processInput({ logDetection: false });
      addLog('Pseudonym session mapping reset (EMAIL_01, PHONE_01, etc. restarted).', 'action');
      showToast('✓ Pseudonym session restarted');
    });

    // File Upload Input
    fileUploadInput.addEventListener('change', (e) => {
      if (e.target.files && e.target.files.length > 0) {
        handleFile(e.target.files[0]);
      }
    });

    // Scroll Sync Toggle
    btnSyncScrollToggle.addEventListener('click', () => {
      state.syncScroll = !state.syncScroll;
      btnSyncScrollToggle.setAttribute('aria-pressed', state.syncScroll ? 'true' : 'false');
      btnSyncScrollToggle.innerHTML = `<span>🔗 Sync Scroll: ${state.syncScroll ? 'ON' : 'OFF'}</span>`;
      showToast(`Scroll synchronization: ${state.syncScroll ? 'ON' : 'OFF'}`);
    });

    // View Toggles
    btnToggleOriginalView.addEventListener('click', toggleOriginalView);
    btnToggleSanitizedView.addEventListener('click', toggleSanitizedView);

    // Copy & Download
    btnCopySanitized.addEventListener('click', copyResult);
    btnDownloadSanitized.addEventListener('click', downloadResult);

    // Clear Log
    btnClearLog.addEventListener('click', () => {
      logTerminal.innerHTML = '';
      addLog('Activity log cleared.', 'action');
    });

    // Theme Toggle
    btnThemeToggle.addEventListener('click', () => {
      document.body.classList.toggle('light-theme');
      const isLight = document.body.classList.contains('light-theme');
      localStorage.setItem('pii_theme', isLight ? 'light' : 'dark');
      addLog(`Interface theme switched to ${isLight ? 'Light' : 'Dark'}.`, 'action');
    });

    // Modal Events
    btnRulesModal.addEventListener('click', () => {
      rulesModalBackdrop.classList.add('open');
      btnRulesModal.setAttribute('aria-expanded', 'true');
    });

    const closeModal = () => {
      rulesModalBackdrop.classList.remove('open');
      btnRulesModal.setAttribute('aria-expanded', 'false');
    };

    btnCloseModal.addEventListener('click', closeModal);
    btnModalAcknowledge.addEventListener('click', closeModal);
    rulesModalBackdrop.addEventListener('click', (e) => {
      if (e.target === rulesModalBackdrop) closeModal();
    });

    // Keyboard Shortcuts
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && rulesModalBackdrop.classList.contains('open')) {
        closeModal();
      }
    });
  }

  // --- App Initialization ---
  function init() {
    // Check saved theme preference
    const savedTheme = localStorage.getItem('pii_theme');
      if (savedTheme === 'light') {
        document.body.classList.add('light-theme');
      }

      initListeners();
      setupScrollSync();
      setupDragAndDrop();

      // Initial log entry
      addLog('VEILMARK Engine initialized (100% Client-side sandbox).', 'action');
      addLog('Ready for text paste or .txt/.csv file upload.', 'info');

      // Auto-load sample text on first launch to make the interface immediately vibrant and demonstrative!
      if (window.SAMPLE_TEXT) {
        state.uploadedFileName = 'sample_compliance_audit.txt';
        fileUploadInfo.textContent = 'Loaded: sample_compliance_audit.txt';
        originalInput.value = window.SAMPLE_TEXT;
        addLog('Initial sample loaded: "Incident Report & Customer Compliance Audit"', 'action');
        processInput({ logDetection: true });
      }
  }

  // Start when DOM ready
  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', init);
    } else {
      init();
    }
  }

})(typeof window !== 'undefined' ? window : global);
