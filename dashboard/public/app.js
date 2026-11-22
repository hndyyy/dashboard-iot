/**
 * HealthGuard IoT · Clinical Admin Workspace Controller
 * Mengelola autentikasi, navigasi sidebar & breadcrumb, menu pengaturan pojok kanan atas,
 * pemantauan sesi real-time, riwayat per pasien (master-detail), daftar pasien, dan akun pengguna.
 */

const ADD_NEW_PATIENT_VALUE = '__add_new__';

const state = {
  authToken: localStorage.getItem('healthguard_token') || null,
  currentUser: JSON.parse(localStorage.getItem('healthguard_user') || 'null'),
  theme: localStorage.getItem('healthguard_theme') || 'dark',
  activeView: 'monitor',
  activeSession: null,
  lastSummary: null,
  patients: [],
  lastSelectedPatientId: '',
  selectedHistoryPatientId: null,
  selectedPatientSessions: [],
  selectedPatientMeasurements: [],
  isSimulatorOn: false,
  isStripPaused: false,
  timerInterval: null,
  sessionStartTime: null,
  sessionDuration: 30,
  logoutArmedTimer: null,
  wsClient: null,
  wsReconnectTimer: null,
  stripSamples: [],
  metrics: {
    hr: { min: null, max: null, sum: 0, count: 0 },
    spo2: { min: null, max: null, sum: 0, count: 0 }
  }
};

const el = {
  // Screens & Shell
  loginView: document.getElementById('login-view'),
  dashboardView: document.getElementById('dashboard-view'),
  sidebar: document.getElementById('app-sidebar'),
  sidebarBackdrop: document.getElementById('sidebar-backdrop'),
  btnSidebarToggle: document.getElementById('btn-sidebar-toggle'),
  btnCloseSidebar: document.getElementById('btn-close-sidebar'),
  navItems: Array.from(document.querySelectorAll('.nav-item[data-view]')),
  navAdminGroup: document.getElementById('nav-admin-group'),

  // Breadcrumb
  breadcrumbCurrent: document.getElementById('breadcrumb-current'),
  breadcrumbSubSep: document.getElementById('breadcrumb-sub-sep'),
  breadcrumbSub: document.getElementById('breadcrumb-sub'),

  // Top-Right Account & Settings Dropdown
  accountMenuWrap: document.getElementById('account-menu-wrap'),
  btnAccountMenu: document.getElementById('btn-account-menu'),
  accountDropdown: document.getElementById('account-dropdown'),
  navUserInitials: document.getElementById('nav-user-initials'),
  navUserName: document.getElementById('nav-user-name'),
  navUserRole: document.getElementById('nav-user-role'),
  dropdownUserFullname: document.getElementById('dropdown-user-fullname'),
  dropdownUserMeta: document.getElementById('dropdown-user-meta'),
  simToggle: document.getElementById('simulator-toggle'),
  btnThemeToggle: document.getElementById('btn-theme-toggle'),
  themeToggleText: document.getElementById('theme-toggle-text'),
  dropdownAdminSection: document.getElementById('dropdown-admin-section'),
  btnMenuUsers: document.getElementById('btn-menu-users'),
  btnLogout: document.getElementById('btn-logout'),
  logoutLabel: document.getElementById('logout-label'),

  // Login Form
  loginForm: document.getElementById('login-form'),
  loginUsername: document.getElementById('login-username'),
  loginPassword: document.getElementById('login-password'),
  loginAlert: document.getElementById('login-alert'),
  btnTogglePw: document.getElementById('btn-toggle-pw'),
  eyeLabel: document.getElementById('eye-label'),
  btnLoginSubmit: document.getElementById('btn-login-submit'),
  loginBtnText: document.getElementById('login-btn-text'),

  // Page Views
  viewMonitor: document.getElementById('view-monitor'),
  viewHistory: document.getElementById('view-history'),
  viewPatients: document.getElementById('view-patients'),
  viewUsers: document.getElementById('view-users'),

  // Sidebar Hardware Status
  mqttDot: document.getElementById('mqtt-dot'),
  mqttText: document.getElementById('mqtt-text'),
  deviceDot: document.getElementById('device-dot'),
  deviceText: document.getElementById('device-text'),

  // Monitor View Elements
  esp32DetailMsg: document.getElementById('esp32-detail-msg'),
  sessionStateMarker: document.getElementById('session-state-marker'),
  sessionBadge: document.getElementById('session-badge'),
  sessionCountdown: document.getElementById('session-countdown'),
  sessionActionAlert: document.getElementById('session-action-alert'),

  patientSelect: document.getElementById('patient-select'),
  durationSelect: document.getElementById('session-duration-select'),
  deviceIdInput: document.getElementById('device-id-input'),
  btnStart: document.getElementById('btn-start-session'),
  btnStartLabel: document.getElementById('btn-start-label'),
  btnStop: document.getElementById('btn-stop-session'),

  currentSessionId: document.getElementById('current-session-id'),
  currentPatientName: document.getElementById('current-patient-name'),
  sessionProgressPercent: document.getElementById('session-progress-percent'),
  paperProgressBar: document.getElementById('paper-progressbar'),
  sessionProgressFill: document.getElementById('session-progress-fill'),

  btnPauseStrip: document.getElementById('btn-pause-strip'),
  btnClearChart: document.getElementById('btn-clear-chart'),
  vitalsCanvas: document.getElementById('vitalsChart'),

  // Understated Readouts
  readoutModeSubtitle: document.getElementById('readout-mode-subtitle'),
  hrValue: document.getElementById('hr-value'),
  hrStatus: document.getElementById('hr-status-label'),
  hrValidBadge: document.getElementById('hr-valid-badge'),
  hrMin: document.getElementById('hr-min'),
  hrAvg: document.getElementById('hr-avg'),
  hrMax: document.getElementById('hr-max'),

  spo2Value: document.getElementById('spo2-value'),
  spo2Status: document.getElementById('spo2-status-label'),
  spo2ValidBadge: document.getElementById('spo2-valid-badge'),
  spo2Min: document.getElementById('spo2-min'),
  spo2Avg: document.getElementById('spo2-avg'),
  spo2Max: document.getElementById('spo2-max'),

  fingerMarker: document.getElementById('finger-marker'),
  fingerTag: document.getElementById('finger-tag'),
  fingerDesc: document.getElementById('finger-status-desc'),
  lastPacketTime: document.getElementById('last-packet-time'),

  // Inline Last Summary
  btnReopenReceipt: document.getElementById('btn-reopen-receipt'),
  inlineReceiptEmpty: document.getElementById('inline-receipt-empty'),
  inlineReceiptSlip: document.getElementById('inline-receipt-slip'),
  inlineSlipDiagnosis: document.getElementById('inline-slip-diagnosis'),
  inlineSlipHr: document.getElementById('inline-slip-hr'),
  inlineSlipSpo2: document.getElementById('inline-slip-spo2'),
  inlineSlipMeta: document.getElementById('inline-slip-meta'),

  // History View (Per Patient)
  btnRefreshPatientList: document.getElementById('btn-refresh-patient-list'),
  historyPatientSearch: document.getElementById('history-patient-search'),
  historyPatientList: document.getElementById('history-patient-list'),
  historyEmptyPrompt: document.getElementById('history-empty-prompt'),
  historySelectedContent: document.getElementById('history-selected-content'),
  selectedPatientTitle: document.getElementById('selected-patient-title'),
  selectedPatientMeta: document.getElementById('selected-patient-meta'),
  csvFeedback: document.getElementById('csv-feedback'),
  btnRefreshHistory: document.getElementById('btn-refresh-history'),
  btnExportCsv: document.getElementById('btn-export-csv'),
  tabBtnSessions: document.getElementById('tab-btn-sessions'),
  tabBtnRaw: document.getElementById('tab-btn-raw'),
  viewSessionsTable: document.getElementById('view-sessions-table'),
  viewRawTable: document.getElementById('view-raw-table'),
  sessionsHistoryTbody: document.getElementById('sessions-history-tbody'),
  historyTbody: document.getElementById('history-tbody'),

  // Patients View (Collapsible KTP Dropdown Sheet + Detail Modal)
  btnTogglePatientForm: document.getElementById('btn-toggle-patient-form'),
  togglePatientFormLabel: document.getElementById('toggle-patient-form-label'),
  btnClosePatientForm: document.getElementById('btn-close-patient-form'),
  btnCancelPatientForm: document.getElementById('btn-cancel-patient-form'),
  patientCreateDrawer: document.getElementById('patient-create-drawer'),
  patientFormTitle: document.getElementById('patient-form-title'),
  patientFormSubtitle: document.getElementById('patient-form-subtitle'),
  patientFormAlert: document.getElementById('patient-form-alert'),
  formCreatePatient: document.getElementById('form-create-patient'),
  newPatientId: document.getElementById('new-patient-id'),
  newPatientNik: document.getElementById('new-patient-nik'),
  newPatientName: document.getElementById('new-patient-name'),
  newPatientBirthPlace: document.getElementById('new-patient-birthplace'),
  newPatientBirthDate: document.getElementById('new-patient-birthdate'),
  newPatientGender: document.getElementById('new-patient-gender'),
  newPatientBlood: document.getElementById('new-patient-blood'),
  newPatientReligion: document.getElementById('new-patient-religion'),
  newPatientMarital: document.getElementById('new-patient-marital'),
  newPatientOccupation: document.getElementById('new-patient-occupation'),
  newPatientPhone: document.getElementById('new-patient-phone'),
  newPatientAddress: document.getElementById('new-patient-address'),
  newPatientVillage: document.getElementById('new-patient-village'),
  newPatientCity: document.getElementById('new-patient-city'),
  btnSavePatient: document.getElementById('btn-save-patient'),
  btnReloadPatients: document.getElementById('btn-reload-patients'),
  patientsTbody: document.getElementById('patients-tbody'),

  // Patient Identity Detail Modal
  patientDetailModal: document.getElementById('patient-detail-modal'),
  patientDetailTitle: document.getElementById('patient-detail-title'),
  patientDetailSub: document.getElementById('patient-detail-sub'),
  btnClosePatientDetail: document.getElementById('btn-close-patient-detail'),
  btnDetailOpenHistory: document.getElementById('btn-detail-open-history'),
  btnDetailEditPatient: document.getElementById('btn-detail-edit-patient'),
  detailNik: document.getElementById('detail-nik'),
  detailTtl: document.getElementById('detail-ttl'),
  detailGender: document.getElementById('detail-gender'),
  detailBlood: document.getElementById('detail-blood'),
  detailAddress: document.getElementById('detail-address'),
  detailVillage: document.getElementById('detail-village'),
  detailCity: document.getElementById('detail-city'),
  detailReligion: document.getElementById('detail-religion'),
  detailMarital: document.getElementById('detail-marital'),
  detailOccupation: document.getElementById('detail-occupation'),
  detailPhone: document.getElementById('detail-phone'),

  // Users View (Admin)
  adminUserAlert: document.getElementById('admin-user-alert'),
  formCreateUser: document.getElementById('form-create-user'),
  newUsername: document.getElementById('new-username'),
  newFullName: document.getElementById('new-fullname'),
  newPassword: document.getElementById('new-password'),
  newRole: document.getElementById('new-role'),
  btnSaveUser: document.getElementById('btn-save-user'),
  btnReloadUsers: document.getElementById('btn-reload-users'),
  usersTbody: document.getElementById('users-tbody'),

  // Summary Dialog
  summaryModal: document.getElementById('summary-modal'),
  btnCloseSummaryModal: document.getElementById('btn-close-summary-modal'),
  btnDoneSummary: document.getElementById('btn-done-summary'),
  summaryMetaText: document.getElementById('summary-meta-text'),
  summaryEvalMarker: document.getElementById('summary-eval-marker'),
  summaryDiagnosisTitle: document.getElementById('summary-diagnosis-title'),
  summaryDiagnosisDesc: document.getElementById('summary-diagnosis-desc'),
  summaryAvgHr: document.getElementById('summary-avg-hr'),
  summaryHrRange: document.getElementById('summary-hr-range'),
  summaryAvgSpo2: document.getElementById('summary-avg-spo2'),
  summarySpo2Status: document.getElementById('summary-spo2-status'),
  summaryDuration: document.getElementById('summary-duration'),
  summarySamples: document.getElementById('summary-samples'),

  // Quick Add Patient Dialog (From Dropdown)
  quickPatientModal: document.getElementById('quick-patient-modal'),
  btnCloseQuickPatient: document.getElementById('btn-close-quick-patient'),
  btnCancelQuickPatient: document.getElementById('btn-cancel-quick-patient'),
  formQuickPatient: document.getElementById('form-quick-patient'),
  quickPatientAlert: document.getElementById('quick-patient-alert'),
  quickPatientExtra: document.getElementById('quick-patient-extra'),
  quickPatientName: document.getElementById('quick-patient-name'),
  quickPatientNik: document.getElementById('quick-patient-nik'),
  quickPatientId: document.getElementById('quick-patient-id'),
  quickPatientBirthDate: document.getElementById('quick-patient-birthdate'),
  quickPatientGender: document.getElementById('quick-patient-gender'),
  quickPatientBlood: document.getElementById('quick-patient-blood'),
  quickPatientPhone: document.getElementById('quick-patient-phone'),
  quickPatientBirthPlace: document.getElementById('quick-patient-birthplace'),
  quickPatientOccupation: document.getElementById('quick-patient-occupation'),
  quickPatientReligion: document.getElementById('quick-patient-religion'),
  quickPatientMarital: document.getElementById('quick-patient-marital'),
  quickPatientAddress: document.getElementById('quick-patient-address'),
  quickPatientVillage: document.getElementById('quick-patient-village'),
  quickPatientCity: document.getElementById('quick-patient-city'),
  btnSaveQuickPatient: document.getElementById('btn-save-quick-patient')
};

// ==================== 1. Theme, Sidebar & Account Dropdown ====================

function applyTheme(theme) {
  state.theme = theme === 'light' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', state.theme);
  localStorage.setItem('healthguard_theme', state.theme);
  if (el.themeToggleText) {
    el.themeToggleText.textContent = state.theme === 'dark' ? 'Mode terang' : 'Mode gelap';
  }
  drawTelemetryPlot();
}

el.btnThemeToggle.addEventListener('click', () => {
  applyTheme(state.theme === 'dark' ? 'light' : 'dark');
});

function isMobileViewport() {
  return window.innerWidth < 1024;
}

function closeMobileSidebar() {
  el.sidebar.classList.remove('mobile-open');
  el.sidebarBackdrop.hidden = true;
  el.btnSidebarToggle.setAttribute('aria-expanded', 'false');
}

el.btnSidebarToggle.addEventListener('click', () => {
  if (isMobileViewport()) {
    const opening = !el.sidebar.classList.contains('mobile-open');
    el.sidebar.classList.toggle('mobile-open', opening);
    el.sidebarBackdrop.hidden = !opening;
    el.btnSidebarToggle.setAttribute('aria-expanded', String(opening));
  } else {
    const collapsed = el.dashboardView.classList.toggle('sidebar-collapsed');
    el.btnSidebarToggle.setAttribute('aria-expanded', String(!collapsed));
    setTimeout(drawTelemetryPlot, 200);
  }
});

el.btnCloseSidebar.addEventListener('click', closeMobileSidebar);
el.sidebarBackdrop.addEventListener('click', closeMobileSidebar);

function setAccountDropdown(open) {
  el.accountDropdown.hidden = !open;
  el.btnAccountMenu.setAttribute('aria-expanded', String(open));
}

el.btnAccountMenu.addEventListener('click', (e) => {
  e.stopPropagation();
  setAccountDropdown(el.accountDropdown.hidden);
});

document.addEventListener('click', (e) => {
  if (!el.accountDropdown.hidden && !el.accountMenuWrap.contains(e.target)) {
    setAccountDropdown(false);
  }
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    if (!el.accountDropdown.hidden) {
      setAccountDropdown(false);
      el.btnAccountMenu.focus();
    }
    if (el.sidebar.classList.contains('mobile-open')) {
      closeMobileSidebar();
      el.btnSidebarToggle.focus();
    }
    if (el.patientCreateDrawer && !el.patientCreateDrawer.hidden && !el.patientDetailModal.open) {
      setPatientDrawer(false);
      el.btnTogglePatientForm.focus();
    }
  }
});

// ==================== 2. View Navigation & Breadcrumbs ====================

const VIEW_LABELS = {
  monitor: 'Pemantauan',
  history: 'Riwayat Pemeriksaan',
  patients: 'Daftar Pasien',
  users: 'Pengguna'
};

function updateBreadcrumb(viewName, subLabel = '') {
  el.breadcrumbCurrent.textContent = VIEW_LABELS[viewName] || 'Pemantauan';
  if (subLabel) {
    el.breadcrumbSubSep.hidden = false;
    el.breadcrumbSub.hidden = false;
    el.breadcrumbSub.textContent = subLabel;
  } else {
    el.breadcrumbSubSep.hidden = true;
    el.breadcrumbSub.hidden = true;
    el.breadcrumbSub.textContent = '';
  }
}

function switchView(viewName) {
  if (viewName === 'users' && (!state.currentUser || state.currentUser.role !== 'admin')) {
    viewName = 'monitor';
  }
  state.activeView = viewName;

  el.viewMonitor.hidden = viewName !== 'monitor';
  el.viewHistory.hidden = viewName !== 'history';
  el.viewPatients.hidden = viewName !== 'patients';
  el.viewUsers.hidden = viewName !== 'users';

  el.navItems.forEach(item => {
    const active = item.dataset.view === viewName;
    item.classList.toggle('active', active);
    if (active) item.setAttribute('aria-current', 'page');
    else item.removeAttribute('aria-current');
  });

  if (viewName === 'history' && state.selectedHistoryPatientId) {
    const p = state.patients.find(pt => pt.patient_id === state.selectedHistoryPatientId);
    updateBreadcrumb(viewName, p ? p.display_name : state.selectedHistoryPatientId);
  } else {
    updateBreadcrumb(viewName);
  }

  closeMobileSidebar();
  setAccountDropdown(false);

  if (viewName === 'monitor') {
    setTimeout(drawTelemetryPlot, 40);
  } else if (viewName === 'history') {
    loadPatients();
    if (state.selectedHistoryPatientId) {
      loadSelectedPatientHistory(state.selectedHistoryPatientId);
    }
  } else if (viewName === 'patients') {
    loadPatients();
  } else if (viewName === 'users') {
    loadUsers();
  }
}

el.navItems.forEach(item => {
  item.addEventListener('click', () => switchView(item.dataset.view));
});

el.btnMenuUsers.addEventListener('click', () => switchView('users'));

// ==================== 3. Dialog & Fetch Helpers ====================

function openDialog(dialogEl) {
  if (!dialogEl) return;
  if (typeof dialogEl.showModal === 'function') {
    if (!dialogEl.open) dialogEl.showModal();
  } else {
    dialogEl.setAttribute('open', 'open');
  }
}

function closeDialog(dialogEl) {
  if (!dialogEl) return;
  if (typeof dialogEl.close === 'function') {
    if (dialogEl.open) dialogEl.close();
  } else {
    dialogEl.removeAttribute('open');
  }
}

[el.summaryModal, el.patientDetailModal, el.quickPatientModal].forEach(dlg => {
  if (!dlg) return;
  dlg.addEventListener('click', (e) => {
    if (e.target === dlg) closeDialog(dlg);
  });
});

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function getInitials(name) {
  const parts = String(name || 'OP').trim().split(/\s+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return String(parts[0] || 'OP').slice(0, 2).toUpperCase();
}

async function authFetch(url, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (state.authToken) {
    headers.Authorization = `Bearer ${state.authToken}`;
  }
  const res = await fetch(url, { ...options, headers });
  if (res.status === 401) {
    logoutUser(false);
    showLoginAlert('Sesi otorisasi telah berakhir. Masuk kembali untuk melanjutkan.');
    throw new Error('Unauthorized');
  }
  return res;
}

// ==================== 4. Operator Authentication ====================

function showLoginAlert(msg) {
  el.loginAlert.hidden = false;
  el.loginAlert.textContent = msg;
}

function hideLoginAlert() {
  el.loginAlert.hidden = true;
  el.loginAlert.textContent = '';
}

function showLoginView() {
  el.loginView.hidden = false;
  el.dashboardView.hidden = true;
  el.loginPassword.value = '';
  setAccountDropdown(false);
}

function showDashboardView(user) {
  el.loginView.hidden = true;
  el.dashboardView.hidden = false;

  const displayName = user.full_name || user.username;
  el.navUserInitials.textContent = getInitials(displayName);
  el.navUserName.textContent = displayName;
  el.navUserRole.textContent = user.role || 'operator';
  el.dropdownUserFullname.textContent = displayName;
  el.dropdownUserMeta.textContent = `@${user.username} · ${user.role || 'operator'}`;

  const isAdmin = user.role === 'admin';
  el.navAdminGroup.hidden = !isAdmin;
  el.dropdownAdminSection.hidden = !isAdmin;

  switchView('monitor');
  loadPatients();
  initPlotCanvas();
  connectRealtime();
}

async function checkAuth() {
  if (!state.authToken) {
    showLoginView();
    return;
  }
  try {
    const res = await authFetch('/api/auth/me');
    const data = await res.json();
    if (data.success && data.user) {
      state.currentUser = data.user;
      localStorage.setItem('healthguard_user', JSON.stringify(data.user));
      showDashboardView(data.user);
    } else {
      logoutUser(false);
    }
  } catch (err) {
    showLoginView();
  }
}

async function loginUser(username, password) {
  hideLoginAlert();
  el.btnLoginSubmit.disabled = true;
  el.loginBtnText.textContent = 'Memeriksa akun...';

  try {
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    const data = await res.json();

    if (data.success && data.token) {
      state.authToken = data.token;
      state.currentUser = data.user;
      localStorage.setItem('healthguard_token', data.token);
      localStorage.setItem('healthguard_user', JSON.stringify(data.user));
      showDashboardView(data.user);
    } else {
      showLoginAlert(data.error || 'Username atau kata sandi tidak cocok.');
    }
  } catch (err) {
    showLoginAlert(`Tidak dapat menghubungi server (${err.message}).`);
  } finally {
    el.btnLoginSubmit.disabled = false;
    el.loginBtnText.textContent = 'Masuk ke dashboard';
  }
}

async function logoutUser(notifyBackend = true) {
  if (notifyBackend && state.authToken) {
    try {
      await fetch('/api/auth/logout', {
        method: 'POST',
        headers: { Authorization: `Bearer ${state.authToken}` }
      });
    } catch (e) {
      // Abaikan gangguan jaringan saat keluar
    }
  }

  state.authToken = null;
  state.currentUser = null;
  state.selectedHistoryPatientId = null;
  localStorage.removeItem('healthguard_token');
  localStorage.removeItem('healthguard_user');
  closeDialog(el.summaryModal);
  closeDialog(el.patientDetailModal);
  closeDialog(el.quickPatientModal);
  showLoginView();
}

el.btnTogglePw.addEventListener('click', () => {
  const isPw = el.loginPassword.type === 'password';
  el.loginPassword.type = isPw ? 'text' : 'password';
  el.btnTogglePw.setAttribute('aria-pressed', String(isPw));
  el.eyeLabel.textContent = isPw ? 'Sembunyikan' : 'Tampilkan';
});

el.loginForm.addEventListener('submit', (e) => {
  e.preventDefault();
  const username = el.loginUsername.value.trim();
  const password = el.loginPassword.value;
  if (!username || !password) {
    showLoginAlert('Masukkan username dan kata sandi terlebih dahulu.');
    return;
  }
  loginUser(username, password);
});

el.btnLogout.addEventListener('click', () => {
  if (el.btnLogout.dataset.armed === 'true') {
    clearTimeout(state.logoutArmedTimer);
    el.btnLogout.dataset.armed = 'false';
    el.logoutLabel.textContent = 'Keluar';
    logoutUser(true);
    return;
  }

  el.btnLogout.dataset.armed = 'true';
  el.logoutLabel.textContent = 'Klik lagi untuk keluar';
  state.logoutArmedTimer = setTimeout(() => {
    el.btnLogout.dataset.armed = 'false';
    el.logoutLabel.textContent = 'Keluar';
  }, 3000);
});

// ==================== 5. Telemetry Plot Canvas ====================

let plotResizeObserver = null;

function cssVar(name, fallback) {
  const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return v || fallback;
}

function initPlotCanvas() {
  if (!el.vitalsCanvas) return;
  drawTelemetryPlot();

  if (!plotResizeObserver && typeof ResizeObserver !== 'undefined') {
    plotResizeObserver = new ResizeObserver(() => drawTelemetryPlot());
    plotResizeObserver.observe(el.vitalsCanvas.parentElement);
  } else {
    window.addEventListener('resize', drawTelemetryPlot);
  }
}

function drawTelemetryPlot() {
  const canvas = el.vitalsCanvas;
  if (!canvas || !canvas.parentElement || el.viewMonitor.hidden) return;

  const rect = canvas.parentElement.getBoundingClientRect();
  if (rect.width < 10 || rect.height < 10) return;

  const width = Math.floor(rect.width);
  const height = Math.floor(rect.height);
  const dpr = window.devicePixelRatio || 1;

  if (canvas.width !== width * dpr || canvas.height !== height * dpr) {
    canvas.width = width * dpr;
    canvas.height = height * dpr;
  }

  const ctx = canvas.getContext('2d');
  ctx.save();
  ctx.scale(dpr, dpr);
  ctx.clearRect(0, 0, width, height);

  const colorGrid = cssVar('--plot-grid', 'rgba(154,181,185,0.14)');
  const colorRule = cssVar('--plot-rule', 'rgba(154,181,185,0.3)');
  const colorHr = cssVar('--line-hr', '#e2919a');
  const colorSpo2 = cssVar('--line-spo2', '#9cced5');
  const colorBg = cssVar('--background', '#0e191b');
  const colorMuted = cssVar('--text-muted', '#9ab5b9');

  const padTop = 10;
  const padBottom = 22;
  const padLeft = 8;
  const padRight = 8;
  const plotW = Math.max(60, width - padLeft - padRight);
  const plotH = Math.max(60, height - padTop - padBottom);

  const yForHr = (hr) => padTop + plotH - ((Math.min(180, Math.max(40, hr)) - 40) / 140) * plotH;
  const yForSpo2 = (spo2) => padTop + plotH - ((Math.min(100, Math.max(75, spo2)) - 75) / 25) * plotH;

  // Quiet reference grid
  ctx.strokeStyle = colorGrid;
  ctx.lineWidth = 1;
  ctx.beginPath();
  for (let i = 0; i <= 4; i++) {
    const y = padTop + (plotH / 4) * i;
    ctx.moveTo(padLeft, y);
    ctx.lineTo(padLeft + plotW, y);
  }
  ctx.stroke();

  // Subtle dashed reference lines (60, 100 BPM & 95% SpO2)
  ctx.strokeStyle = colorRule;
  ctx.setLineDash([4, 4]);
  ctx.beginPath();
  ctx.moveTo(padLeft, yForHr(100));
  ctx.lineTo(padLeft + plotW, yForHr(100));
  ctx.moveTo(padLeft, yForHr(60));
  ctx.lineTo(padLeft + plotW, yForHr(60));
  ctx.moveTo(padLeft, yForSpo2(95));
  ctx.lineTo(padLeft + plotW, yForSpo2(95));
  ctx.stroke();
  ctx.setLineDash([]);

  const maxSlots = 30;
  const samples = state.stripSamples;

  if (samples.length === 0) {
    ctx.fillStyle = colorMuted;
    ctx.font = '500 13px "Miranda Sans", sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText(
      'Belum ada sampel masuk. Mulai sesi untuk menampilkan aliran sinyal.',
      padLeft + plotW / 2,
      padTop + plotH / 2
    );
    ctx.restore();
    return;
  }

  const xStep = plotW / Math.max(1, maxSlots - 1);

  // SpO2 Line
  ctx.strokeStyle = colorSpo2;
  ctx.lineWidth = 2;
  ctx.beginPath();
  let downSpo2 = false;
  samples.forEach((pt, idx) => {
    const x = padLeft + idx * xStep;
    if (pt.spo2Valid && typeof pt.spo2 === 'number') {
      const y = yForSpo2(pt.spo2);
      if (!downSpo2) {
        ctx.moveTo(x, y);
        downSpo2 = true;
      } else {
        ctx.lineTo(x, y);
      }
    } else {
      downSpo2 = false;
    }
  });
  ctx.stroke();

  samples.forEach((pt, idx) => {
    if (pt.spo2Valid && typeof pt.spo2 === 'number') {
      const x = padLeft + idx * xStep;
      const y = yForSpo2(pt.spo2);
      ctx.fillStyle = colorBg;
      ctx.strokeStyle = colorSpo2;
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.arc(x, y, 3, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
    }
  });

  // Heart Rate Line
  ctx.strokeStyle = colorHr;
  ctx.lineWidth = 2;
  ctx.beginPath();
  let downHr = false;
  samples.forEach((pt, idx) => {
    const x = padLeft + idx * xStep;
    if (pt.hrValid && typeof pt.hr === 'number') {
      const y = yForHr(pt.hr);
      if (!downHr) {
        ctx.moveTo(x, y);
        downHr = true;
      } else {
        ctx.lineTo(x, y);
      }
    } else {
      downHr = false;
    }
  });
  ctx.stroke();

  samples.forEach((pt, idx) => {
    const x = padLeft + idx * xStep;
    if (pt.hrValid && typeof pt.hr === 'number') {
      const y = yForHr(pt.hr);
      ctx.fillStyle = colorHr;
      ctx.fillRect(x - 2.5, y - 2.5, 5, 5);
    }

    if (idx % 5 === 0 || idx === samples.length - 1) {
      ctx.fillStyle = colorMuted;
      ctx.font = '400 10.5px ui-monospace, monospace';
      ctx.textAlign = idx === 0 ? 'left' : (idx === maxSlots - 1 ? 'right' : 'center');
      ctx.fillText(pt.time || '', x, height - 5);
    }
  });

  ctx.restore();
}

function addStripPoint(sample) {
  if (state.isStripPaused) return;
  state.stripSamples.push(sample);
  if (state.stripSamples.length > 30) state.stripSamples.shift();
  drawTelemetryPlot();
}

el.btnPauseStrip.addEventListener('click', () => {
  state.isStripPaused = !state.isStripPaused;
  el.btnPauseStrip.setAttribute('aria-pressed', String(state.isStripPaused));
  el.btnPauseStrip.textContent = state.isStripPaused ? 'Lanjutkan' : 'Jeda';
});

el.btnClearChart.addEventListener('click', () => {
  state.stripSamples = [];
  drawTelemetryPlot();
});

// ==================== 6. WebSocket Real-Time Handling ====================

function connectRealtime() {
  if (state.wsClient && (state.wsClient.readyState === WebSocket.OPEN || state.wsClient.readyState === WebSocket.CONNECTING)) {
    return;
  }

  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsUrl = `${protocol}//${window.location.host}/ws`;

  try {
    const ws = new WebSocket(wsUrl);
    state.wsClient = ws;

    ws.onopen = () => setMqttStatus(true, 'Terhubung');
    ws.onmessage = (event) => {
      try {
        handleIncomingMessage(JSON.parse(event.data));
      } catch (e) {
        console.error('Gagal membaca pesan WebSocket:', e);
      }
    };
    ws.onclose = () => {
      setMqttStatus(false, 'Terputus');
      if (state.wsReconnectTimer) clearTimeout(state.wsReconnectTimer);
      state.wsReconnectTimer = setTimeout(connectRealtime, 3000);
    };
    ws.onerror = () => setMqttStatus(false, 'Gangguan');
  } catch (e) {
    setMqttStatus(false, 'Offline');
  }
}

function handleIncomingMessage(msg) {
  if (!msg || !msg.type) return;

  switch (msg.type) {
    case 'init':
      if (msg.data) {
        setMqttStatus(Boolean(msg.data.mqtt_connected), msg.data.mqtt_connected ? 'Terhubung' : 'Menunggu');
        el.simToggle.checked = Boolean(msg.data.simulator_enabled);
        state.isSimulatorOn = Boolean(msg.data.simulator_enabled);
        if (msg.data.device_status) {
          updateDeviceStatus(msg.data.device_status);
        } else {
          updateDeviceStatus({ status: 'standby' });
        }
        if (msg.data.active_session) {
          updateSessionUI(msg.data.active_session);
        }
      }
      break;
    case 'vitals':
      updateVitals(msg.data);
      break;
    case 'status':
      updateDeviceStatus(msg.data);
      break;
    case 'session_update':
      updateSessionUI(msg.data);
      break;
    case 'session_completed':
      handleSessionCompleted(msg.data);
      break;
    case 'mqtt_status': {
      const connected = msg.data ? msg.data.connected : msg.connected;
      setMqttStatus(connected, connected ? 'Terhubung' : 'Terputus');
      break;
    }
    case 'simulator_status': {
      const enabled = msg.data ? msg.data.enabled : msg.enabled;
      el.simToggle.checked = Boolean(enabled);
      state.isSimulatorOn = Boolean(enabled);
      break;
    }
  }
}

function setMqttStatus(connected, text) {
  el.mqttDot.className = `status-dot ${connected ? 'dot-ok' : 'dot-muted'}`;
  el.mqttText.textContent = text || (connected ? 'Terhubung' : 'Offline');
}

function updateDeviceStatus(data) {
  const status = (data && data.status) || 'standby';
  const isHealthy = ['online', 'ready_for_measurement', 'measuring', 'completed'].includes(status);
  const isMuted = ['offline', 'disconnected', 'standby'].includes(status);
  const isError = ['error', 'security_error'].includes(status);
  const dotClass = isHealthy
    ? 'dot-ok'
    : (isMuted ? 'dot-muted' : (isError ? 'dot-crit' : 'dot-warn'));
  el.deviceDot.className = `status-dot ${dotClass}`;

  const statusMap = {
    online: 'Terhubung',
    ready_for_measurement: 'Siap mengukur',
    measuring: 'Merekam',
    completed: 'Selesai',
    session_stopped: 'Dihentikan',
    finger_not_detected: 'Tanpa jari',
    offline: 'Terputus',
    disconnected: 'Terputus',
    standby: 'Standby',
    error: 'Gangguan',
    security_error: 'Ditolak'
  };
  el.deviceText.textContent = statusMap[status] || status;

  if (status === 'finger_not_detected') {
    setFingerDetected(false);
  } else if (status === 'ready_for_measurement') {
    el.esp32DetailMsg.textContent = 'Sesi aktif. Letakkan ujung jari pada sensor MAX30102.';
  } else if (status === 'session_stopped') {
    el.esp32DetailMsg.textContent = 'Sesi pengukuran dihentikan oleh operator.';
    setFingerDetected(false);
  } else if (status === 'offline' || status === 'disconnected') {
    setFingerDetected(false);
    if (!state.activeSession) {
      el.esp32DetailMsg.textContent = 'Pilih pasien dan durasi untuk memulai pengambilan sampel dari perangkat ESP32.';
    }
  }
}

// ==================== 7. Live Readouts (Understated) ====================

function updateVitals(data) {
  const hr = data.heart_rate_bpm;
  const spo2 = data.spo2_percent;
  const hrValid = Boolean(data.hr_valid && typeof hr === 'number' && hr > 0);
  const spo2Valid = Boolean(data.spo2_valid && typeof spo2 === 'number' && spo2 > 0);
  const finger = Boolean(data.finger_detected);
  const timeStr = new Date().toLocaleTimeString('id-ID');

  el.lastPacketTime.textContent = timeStr;
  el.readoutModeSubtitle.textContent = 'Pembacaan langsung dari sensor';
  setFingerDetected(finger);

  if (finger && hrValid) {
    el.hrValue.textContent = hr;
    calcMetric('hr', hr);
    if (hr < 60) {
      el.hrValidBadge.className = 'inline-state state-warn';
      el.hrValidBadge.textContent = 'Rendah';
      el.hrStatus.textContent = 'Di bawah 60 BPM';
    } else if (hr > 100) {
      el.hrValidBadge.className = 'inline-state state-crit';
      el.hrValidBadge.textContent = 'Tinggi';
      el.hrStatus.textContent = 'Di atas 100 BPM';
    } else {
      el.hrValidBadge.className = 'inline-state state-ok';
      el.hrValidBadge.textContent = 'Normal';
      el.hrStatus.textContent = 'Rentang normal 60 s.d. 100 BPM';
    }
  } else {
    el.hrValue.textContent = '--';
    el.hrValidBadge.className = 'inline-state';
    el.hrValidBadge.textContent = finger ? 'Menstabilkan' : 'Standby';
  }

  if (finger && spo2Valid) {
    el.spo2Value.textContent = spo2;
    calcMetric('spo2', spo2);
    if (spo2 < 90) {
      el.spo2ValidBadge.className = 'inline-state state-crit';
      el.spo2ValidBadge.textContent = 'Kritis';
      el.spo2Status.textContent = 'Di bawah 90%';
    } else if (spo2 < 95) {
      el.spo2ValidBadge.className = 'inline-state state-warn';
      el.spo2ValidBadge.textContent = 'Waspada';
      el.spo2Status.textContent = 'Rentang 90% s.d. 94%';
    } else {
      el.spo2ValidBadge.className = 'inline-state state-ok';
      el.spo2ValidBadge.textContent = 'Optimal';
      el.spo2Status.textContent = 'Rentang optimal 95% s.d. 100%';
    }
  } else {
    el.spo2Value.textContent = '--';
    el.spo2ValidBadge.className = 'inline-state';
    el.spo2ValidBadge.textContent = finger ? 'Menstabilkan' : 'Standby';
  }

  addStripPoint({
    time: timeStr,
    hr: finger && hrValid ? hr : null,
    spo2: finger && spo2Valid ? spo2 : null,
    hrValid: finger && hrValid,
    spo2Valid: finger && spo2Valid,
    finger
  });

  // If operator is currently inspecting this patient's history, append live raw row
  if (state.selectedHistoryPatientId && data.patient_id === state.selectedHistoryPatientId) {
    prependRawMeasurementRow({
      time: timeStr,
      session_id: data.session_id,
      patient_id: data.patient_id,
      heart_rate_bpm: hrValid ? hr : null,
      spo2_percent: spo2Valid ? spo2 : null,
      finger_detected: finger,
      hr_valid: hrValid,
      spo2_valid: spo2Valid
    });
  }
}

function setFingerDetected(detected) {
  if (detected) {
    el.fingerMarker.className = 'status-dot dot-ok';
    el.fingerTag.textContent = 'Terdeteksi';
    el.fingerDesc.textContent = 'Kontak optik stabil pada sensor MAX30102';
  } else {
    el.fingerMarker.className = 'status-dot dot-muted';
    el.fingerTag.textContent = 'Tanpa kontak';
    el.fingerDesc.textContent = 'Sensor MAX30102 (ambang IR >= 20000)';
  }
}

function calcMetric(type, val) {
  const m = state.metrics[type];
  if (m.min === null || val < m.min) m.min = val;
  if (m.max === null || val > m.max) m.max = val;
  m.sum += val;
  m.count++;
  const avg = Math.round(m.sum / m.count);

  if (type === 'hr') {
    el.hrMin.textContent = String(m.min);
    el.hrAvg.textContent = String(avg);
    el.hrMax.textContent = String(m.max);
  } else {
    el.spo2Min.textContent = `${m.min}%`;
    el.spo2Avg.textContent = `${avg}%`;
    el.spo2Max.textContent = `${m.max}%`;
  }
}

// ==================== 8. Timed Session Controls ====================

let sessionAlertTimer = null;

function showSessionError(msg) {
  if (sessionAlertTimer) clearTimeout(sessionAlertTimer);
  el.sessionActionAlert.hidden = false;
  el.sessionActionAlert.className = 'alert-box alert-error';
  el.sessionActionAlert.textContent = msg;
}

function showSessionNotice(msg) {
  if (sessionAlertTimer) clearTimeout(sessionAlertTimer);
  el.sessionActionAlert.hidden = false;
  el.sessionActionAlert.className = 'alert-box alert-success';
  el.sessionActionAlert.textContent = msg;
  sessionAlertTimer = setTimeout(() => {
    if (el.sessionActionAlert.textContent === msg) hideSessionError();
  }, 4500);
}

function hideSessionError() {
  if (sessionAlertTimer) {
    clearTimeout(sessionAlertTimer);
    sessionAlertTimer = null;
  }
  el.sessionActionAlert.hidden = true;
  el.sessionActionAlert.textContent = '';
}

function updateStartButtonLabel() {
  if (state.activeSession) return;
  const dur = parseInt(el.durationSelect.value, 10) || 30;
  el.btnStartLabel.textContent = `Mulai sesi (${dur}s)`;
}

el.durationSelect.addEventListener('change', updateStartButtonLabel);

function startCountdown(durationSeconds) {
  state.sessionDuration = durationSeconds;
  state.sessionStartTime = Date.now();
  if (state.timerInterval) clearInterval(state.timerInterval);

  el.sessionCountdown.classList.add('countdown-active');

  const tick = () => {
    const elapsed = (Date.now() - state.sessionStartTime) / 1000;
    const remaining = Math.max(0, Math.ceil(state.sessionDuration - elapsed));
    const percent = Math.min(100, Math.max(0, (elapsed / state.sessionDuration) * 100));

    el.sessionCountdown.textContent = `${remaining}s tersisa`;
    el.btnStartLabel.textContent = `Merekam (${remaining}s)`;
    el.sessionProgressFill.style.width = `${percent}%`;
    el.sessionProgressPercent.textContent = `${Math.round(percent)}%`;
    el.paperProgressBar.setAttribute('aria-valuenow', String(Math.round(percent)));

    if (remaining <= 0) {
      clearInterval(state.timerInterval);
      state.timerInterval = null;
      el.sessionCountdown.textContent = 'Menghitung...';
    }
  };

  tick();
  state.timerInterval = setInterval(tick, 200);
}

function stopCountdown() {
  if (state.timerInterval) {
    clearInterval(state.timerInterval);
    state.timerInterval = null;
  }
  el.sessionCountdown.classList.remove('countdown-active');
  el.sessionCountdown.textContent = 'Siap';
  el.sessionProgressFill.style.width = '0%';
  el.sessionProgressPercent.textContent = '0%';
  el.paperProgressBar.setAttribute('aria-valuenow', '0');
  updateStartButtonLabel();
}

function resetSessionMetrics() {
  state.metrics = {
    hr: { min: null, max: null, sum: 0, count: 0 },
    spo2: { min: null, max: null, sum: 0, count: 0 }
  };
  el.hrMin.textContent = '--';
  el.hrAvg.textContent = '--';
  el.hrMax.textContent = '--';
  el.spo2Min.textContent = '--';
  el.spo2Avg.textContent = '--';
  el.spo2Max.textContent = '--';
  state.stripSamples = [];
  drawTelemetryPlot();
}

function updateSessionUI(session) {
  hideSessionError();
  if (session && session.status === 'authorized') {
    const isNew = !state.activeSession || state.activeSession.session_id !== session.session_id;
    state.activeSession = session;
    if (isNew) resetSessionMetrics();

    const dur = session.duration_seconds || 30;
    el.sessionStateMarker.className = 'status-dot dot-recording';
    el.sessionBadge.textContent = 'Merekam';
    el.btnStart.disabled = true;
    el.btnStop.disabled = false;
    el.durationSelect.disabled = true;
    el.patientSelect.disabled = true;

    el.currentSessionId.textContent = session.session_id;
    const p = state.patients.find(pt => pt.patient_id === session.patient_id);
    el.currentPatientName.textContent = p ? p.display_name : session.patient_id;
    el.esp32DetailMsg.textContent = `Sesi berdurasi ${dur} detik berjalan untuk ${p ? p.display_name : session.patient_id}.`;
    startCountdown(dur);
  } else {
    state.activeSession = null;
    el.sessionStateMarker.className = 'status-dot dot-muted';
    el.sessionBadge.textContent = 'Standby';
    el.btnStart.disabled = false;
    el.btnStop.disabled = true;
    el.durationSelect.disabled = false;
    el.patientSelect.disabled = false;

    el.currentSessionId.textContent = 'belum-aktif';
    el.currentPatientName.textContent = 'Belum dipilih';
    el.esp32DetailMsg.textContent = 'Pilih pasien dan durasi untuk memulai pengambilan sampel dari perangkat ESP32.';
    stopCountdown();
  }
}

function getSeverityDotClass(diagnosis, avgHr, avgSpo2) {
  if (typeof avgHr !== 'number' || typeof avgSpo2 !== 'number') return 'dot-muted';
  if (avgSpo2 < 90 || avgHr > 120 || avgHr < 50) return 'dot-crit';
  if (avgSpo2 < 95 || avgHr > 100 || avgHr < 60) return 'dot-warn';
  if (diagnosis && diagnosis.toLowerCase().includes('normal')) return 'dot-ok';
  return 'dot-ok';
}

function handleSessionCompleted(summary) {
  stopCountdown();
  updateSessionUI(null);

  if (summary) {
    state.lastSummary = summary;
    el.readoutModeSubtitle.textContent = `Rata-rata sesi terakhir (${summary.total_samples || 0} sampel)`;

    if (typeof summary.avg_heart_rate === 'number') {
      el.hrValue.textContent = summary.avg_heart_rate;
      el.hrAvg.textContent = String(summary.avg_heart_rate);
      if (summary.min_heart_rate) el.hrMin.textContent = String(summary.min_heart_rate);
      if (summary.max_heart_rate) el.hrMax.textContent = String(summary.max_heart_rate);
    }

    if (typeof summary.avg_spo2 === 'number') {
      el.spo2Value.textContent = summary.avg_spo2;
      el.spo2Avg.textContent = `${summary.avg_spo2}%`;
    }

    el.sessionStateMarker.className = 'status-dot dot-ok';
    el.sessionBadge.textContent = 'Sesi selesai';
    populateSummaryViews(summary);
    openDialog(el.summaryModal);
  }

  loadPatients();
  if (state.selectedHistoryPatientId && summary && summary.patient_id === state.selectedHistoryPatientId) {
    loadSelectedPatientHistory(state.selectedHistoryPatientId);
  }
}

function populateSummaryViews(s) {
  const dur = s.duration_seconds || 30;
  const samples = s.total_samples || 0;
  const hrStr = typeof s.avg_heart_rate === 'number' ? `${s.avg_heart_rate} BPM` : '--';
  const spo2Str = typeof s.avg_spo2 === 'number' ? `${s.avg_spo2}%` : '--';
  const dotClass = getSeverityDotClass(s.diagnosis, s.avg_heart_rate, s.avg_spo2);
  const p = state.patients.find(pt => pt.patient_id === s.patient_id);
  const patientLabel = p ? p.display_name : (s.display_name || s.patient_id || '-');

  el.inlineReceiptEmpty.hidden = true;
  el.inlineReceiptSlip.hidden = false;
  el.btnReopenReceipt.hidden = false;
  el.inlineSlipDiagnosis.textContent = s.diagnosis || 'Sesi selesai';
  el.inlineSlipHr.textContent = hrStr;
  el.inlineSlipSpo2.textContent = spo2Str;
  el.inlineSlipMeta.textContent = `${patientLabel} (${dur}s · ${samples} sampel)`;

  el.summaryMetaText.textContent = `${patientLabel} · Sesi ${s.session_id} (${dur} detik)`;
  el.summaryEvalMarker.className = `status-dot ${dotClass}`;
  el.summaryDiagnosisTitle.textContent = s.diagnosis || 'Pemeriksaan selesai';

  if (typeof s.avg_heart_rate === 'number' && typeof s.avg_spo2 === 'number') {
    el.summaryDiagnosisDesc.textContent =
      `Berdasarkan ${samples} sampel valid selama ${dur} detik, rata-rata denyut nadi ${s.avg_heart_rate} BPM dan saturasi oksigen ${s.avg_spo2}%.`;
  } else {
    el.summaryDiagnosisDesc.textContent =
      'Belum cukup sampel valid selama sesi berlangsung. Pastikan ujung jari menempel pada sensor atau aktifkan Simulator ESP32 di menu kanan atas.';
  }

  el.summaryAvgHr.textContent = typeof s.avg_heart_rate === 'number' ? s.avg_heart_rate : '--';
  el.summaryHrRange.textContent = (s.min_heart_rate && s.max_heart_rate)
    ? `${s.min_heart_rate} s.d. ${s.max_heart_rate} BPM`
    : 'belum ada rentang';

  el.summaryAvgSpo2.textContent = typeof s.avg_spo2 === 'number' ? s.avg_spo2 : '--';
  if (typeof s.avg_spo2 === 'number') {
    if (s.avg_spo2 >= 95) el.summarySpo2Status.textContent = 'Optimal';
    else if (s.avg_spo2 >= 90) el.summarySpo2Status.textContent = 'Waspada';
    else el.summarySpo2Status.textContent = 'Kritis';
  } else {
    el.summarySpo2Status.textContent = 'tidak terukur';
  }

  el.summaryDuration.textContent = `${dur} detik`;
  el.summarySamples.textContent = `${samples} paket`;
}

el.btnCloseSummaryModal.addEventListener('click', () => closeDialog(el.summaryModal));
el.btnDoneSummary.addEventListener('click', () => closeDialog(el.summaryModal));
el.btnReopenReceipt.addEventListener('click', () => {
  if (state.lastSummary) openDialog(el.summaryModal);
});

el.btnStart.addEventListener('click', async () => {
  hideSessionError();
  const patientId = el.patientSelect.value;
  if (!patientId || patientId === ADD_NEW_PATIENT_VALUE) {
    showSessionError('Pilih pasien terlebih dahulu atau tambahkan pasien baru dari daftar Pasien.');
    el.patientSelect.focus();
    return;
  }
  const deviceId = el.deviceIdInput.value.trim() || 'device01';
  const duration = parseInt(el.durationSelect.value, 10) || 30;

  try {
    const res = await authFetch('/api/sessions/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ patient_id: patientId, device_id: deviceId, duration_seconds: duration })
    });
    const data = await res.json();
    if (data.success) {
      updateSessionUI(data.session);
    } else {
      showSessionError(data.error || 'Gagal memulai sesi pengukuran.');
    }
  } catch (e) {
    if (e.message !== 'Unauthorized') {
      showSessionError(`Server tidak dapat dihubungi (${e.message}).`);
    }
  }
});

el.btnStop.addEventListener('click', async () => {
  hideSessionError();
  const deviceId = el.deviceIdInput.value.trim() || 'device01';
  try {
    const res = await authFetch('/api/sessions/stop', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ device_id: deviceId })
    });
    const data = await res.json();
    if (data.success && data.summary) {
      handleSessionCompleted(data.summary);
    } else {
      updateSessionUI(null);
    }
  } catch (e) {
    if (e.message !== 'Unauthorized') {
      showSessionError(`Gagal menghentikan sesi: ${e.message}`);
    }
  }
});

el.simToggle.addEventListener('change', async (e) => {
  const enabled = e.target.checked;
  try {
    const res = await authFetch('/api/simulator/toggle', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled })
    });
    const data = await res.json();
    if (!res.ok || !data.success) {
      el.simToggle.checked = state.isSimulatorOn;
    } else {
      state.isSimulatorOn = Boolean(data.simulator_enabled);
      el.simToggle.checked = state.isSimulatorOn;
    }
  } catch (err) {
    el.simToggle.checked = state.isSimulatorOn;
    console.error('Gagal mengubah status simulator:', err);
  }
});

// ==================== 9. Patients & Per-Patient History ====================

async function loadPatients(preferredPatientId = null) {
  try {
    const res = await authFetch('/api/patients');
    const data = await res.json();
    if (data.success && Array.isArray(data.patients)) {
      state.patients = data.patients;
      renderPatientSelect(preferredPatientId);
      renderHistoryPatientList();
      renderPatientsTable();
    }
  } catch (err) {
    if (err.message !== 'Unauthorized') {
      el.historyPatientList.innerHTML = `<li class="list-state-item">Gagal memuat daftar pasien (${escapeHtml(err.message)}).</li>`;
      el.patientsTbody.innerHTML = `<tr><td colspan="6" class="table-state-cell">Gagal memuat daftar pasien (${escapeHtml(err.message)}).</td></tr>`;
    }
  }
}

function renderPatientSelect(preferredPatientId = null) {
  const current = (preferredPatientId && preferredPatientId !== ADD_NEW_PATIENT_VALUE)
    ? preferredPatientId
    : (el.patientSelect.value !== ADD_NEW_PATIENT_VALUE ? el.patientSelect.value : state.lastSelectedPatientId);

  el.patientSelect.innerHTML = '';
  if (state.patients.length === 0) {
    const emptyOpt = document.createElement('option');
    emptyOpt.value = '';
    emptyOpt.textContent = 'Belum ada pasien terdaftar';
    el.patientSelect.appendChild(emptyOpt);
  } else {
    state.patients.forEach(p => {
      const opt = document.createElement('option');
      opt.value = p.patient_id;
      opt.textContent = `${p.display_name} (${p.patient_id})`;
      el.patientSelect.appendChild(opt);
    });
  }

  const actionGroup = document.createElement('optgroup');
  actionGroup.label = 'Tindakan';
  const addOpt = document.createElement('option');
  addOpt.value = ADD_NEW_PATIENT_VALUE;
  addOpt.textContent = '+ Tambah pasien baru...';
  actionGroup.appendChild(addOpt);
  el.patientSelect.appendChild(actionGroup);

  if (current && state.patients.some(p => p.patient_id === current)) {
    el.patientSelect.value = current;
  } else if (state.patients.length > 0) {
    el.patientSelect.value = state.patients[0].patient_id;
  } else {
    el.patientSelect.value = '';
  }
  state.lastSelectedPatientId = el.patientSelect.value;
}

function showQuickPatientAlert(msg) {
  el.quickPatientAlert.hidden = false;
  el.quickPatientAlert.textContent = msg;
}

function hideQuickPatientAlert() {
  el.quickPatientAlert.hidden = true;
  el.quickPatientAlert.textContent = '';
}

function openQuickPatientModal() {
  hideQuickPatientAlert();
  el.formQuickPatient.reset();
  if (el.quickPatientExtra) el.quickPatientExtra.open = false;
  openDialog(el.quickPatientModal);
  setTimeout(() => el.quickPatientName.focus(), 20);
}

function closeQuickPatientModal() {
  closeDialog(el.quickPatientModal);
  el.patientSelect.focus();
}

el.patientSelect.addEventListener('change', () => {
  if (el.patientSelect.value === ADD_NEW_PATIENT_VALUE) {
    el.patientSelect.value = state.lastSelectedPatientId || '';
    openQuickPatientModal();
    return;
  }
  state.lastSelectedPatientId = el.patientSelect.value;
});

el.btnCloseQuickPatient.addEventListener('click', closeQuickPatientModal);
el.btnCancelQuickPatient.addEventListener('click', closeQuickPatientModal);

el.formQuickPatient.addEventListener('submit', async (e) => {
  e.preventDefault();
  hideQuickPatientAlert();

  const payload = {
    display_name: el.quickPatientName.value.trim(),
    nik: el.quickPatientNik.value.trim(),
    patient_id: el.quickPatientId.value.trim(),
    birth_place: el.quickPatientBirthPlace.value.trim(),
    birth_date: el.quickPatientBirthDate.value.trim(),
    gender: el.quickPatientGender.value,
    blood_type: el.quickPatientBlood.value,
    religion: el.quickPatientReligion.value,
    marital_status: el.quickPatientMarital.value,
    occupation: el.quickPatientOccupation.value.trim(),
    phone: el.quickPatientPhone.value.trim(),
    address: el.quickPatientAddress.value.trim(),
    village_district: el.quickPatientVillage.value.trim(),
    city_province: el.quickPatientCity.value.trim()
  };

  if (!payload.display_name) {
    showQuickPatientAlert('Nama lengkap pasien wajib diisi.');
    el.quickPatientName.focus();
    return;
  }

  el.btnSaveQuickPatient.disabled = true;
  el.btnSaveQuickPatient.textContent = 'Menyimpan...';

  try {
    const res = await authFetch('/api/patients', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (data.success && data.patient) {
      el.formQuickPatient.reset();
      closeDialog(el.quickPatientModal);
      await loadPatients(data.patient.patient_id);
      showSessionNotice(`Pasien ${data.patient.display_name} (${data.patient.patient_id}) berhasil ditambahkan dan dipilih.`);
      el.patientSelect.focus();
    } else {
      showQuickPatientAlert(data.error || 'Gagal menyimpan data pasien.');
    }
  } catch (err) {
    if (err.message !== 'Unauthorized') {
      showQuickPatientAlert(`Gagal menghubungi server: ${err.message}`);
    }
  } finally {
    el.btnSaveQuickPatient.disabled = false;
    el.btnSaveQuickPatient.textContent = 'Simpan & pilih pasien';
  }
});

function renderHistoryPatientList() {
  const query = (el.historyPatientSearch.value || '').trim().toLowerCase();
  const filtered = state.patients.filter(p =>
    p.display_name.toLowerCase().includes(query) ||
    p.patient_id.toLowerCase().includes(query)
  );

  if (filtered.length === 0) {
    el.historyPatientList.innerHTML = query
      ? '<li class="list-state-item">Tidak ada pasien yang cocok dengan pencarian.</li>'
      : '<li class="list-state-item">Belum ada pasien terdaftar. Tambahkan pasien di menu Daftar Pasien.</li>';
    return;
  }

  el.historyPatientList.innerHTML = '';
  filtered.forEach(p => {
    const li = document.createElement('li');
    const isSelected = state.selectedHistoryPatientId === p.patient_id;
    const count = Number(p.total_sessions || 0);

    li.innerHTML = `
      <button
        type="button"
        class="patient-picker-btn ${isSelected ? 'selected' : ''}"
        data-patient-id="${escapeHtml(p.patient_id)}"
        aria-pressed="${String(isSelected)}"
      >
        <span class="picker-main">
          <span class="picker-name">${escapeHtml(p.display_name)}</span>
          <span class="picker-id mono">${escapeHtml(p.patient_id)}${p.birth_year ? ` · ${p.birth_year}` : ''}</span>
        </span>
        <span class="picker-count tabular">${count} sesi</span>
      </button>
    `;
    el.historyPatientList.appendChild(li);
  });

  el.historyPatientList.querySelectorAll('.patient-picker-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const pid = btn.getAttribute('data-patient-id');
      if (pid) selectHistoryPatient(pid);
    });
  });
}

el.historyPatientSearch.addEventListener('input', renderHistoryPatientList);
el.btnRefreshPatientList.addEventListener('click', () => loadPatients());

function formatPatientTtl(p) {
  const place = p.birth_place ? p.birth_place.trim() : '';
  let dateLabel = '';
  if (p.birth_date) {
    const dt = new Date(`${p.birth_date}T00:00:00`);
    dateLabel = isNaN(dt.getTime())
      ? p.birth_date
      : dt.toLocaleDateString('id-ID', { day: '2-digit', month: 'short', year: 'numeric' });
  } else if (p.birth_year) {
    dateLabel = String(p.birth_year);
  }
  if (place && dateLabel) return `${place}, ${dateLabel}`;
  return place || dateLabel || '-';
}

function selectHistoryPatient(patientId) {
  state.selectedHistoryPatientId = patientId;
  renderHistoryPatientList();

  const p = state.patients.find(pt => pt.patient_id === patientId);
  const name = p ? p.display_name : patientId;
  const metaParts = [`ID: ${patientId}`];
  if (p && p.gender) metaParts.push(p.gender);
  const ttl = p ? formatPatientTtl(p) : '-';
  if (ttl !== '-') metaParts.push(`TTL: ${ttl}`);
  if (p && p.address) metaParts.push(p.address);

  el.historyEmptyPrompt.hidden = true;
  el.historySelectedContent.hidden = false;
  el.selectedPatientTitle.textContent = name;
  el.selectedPatientMeta.textContent = metaParts.join(' · ');

  if (state.activeView === 'history') {
    updateBreadcrumb('history', name);
  }

  loadSelectedPatientHistory(patientId);
}

async function loadSelectedPatientHistory(patientId) {
  el.sessionsHistoryTbody.innerHTML = '<tr><td colspan="7" class="table-state-cell">Memuat riwayat sesi pasien...</td></tr>';
  el.historyTbody.innerHTML = '<tr><td colspan="6" class="table-state-cell">Memuat log telemetri pasien...</td></tr>';

  try {
    const [sessRes, measRes] = await Promise.all([
      authFetch(`/api/sessions/history?patient_id=${encodeURIComponent(patientId)}&limit=50`),
      authFetch(`/api/measurements?patient_id=${encodeURIComponent(patientId)}&limit=50`)
    ]);
    const sessData = await sessRes.json();
    const measData = await measRes.json();

    if (sessData.success && Array.isArray(sessData.sessions)) {
      state.selectedPatientSessions = sessData.sessions;
      renderSelectedSessions(sessData.sessions);
    } else {
      el.sessionsHistoryTbody.innerHTML = '<tr><td colspan="7" class="table-state-cell">Gagal memuat riwayat sesi pasien.</td></tr>';
    }

    if (measData.success && Array.isArray(measData.measurements)) {
      state.selectedPatientMeasurements = measData.measurements;
      renderSelectedMeasurements(measData.measurements);
    } else {
      el.historyTbody.innerHTML = '<tr><td colspan="6" class="table-state-cell">Gagal memuat log telemetri pasien.</td></tr>';
    }
  } catch (err) {
    if (err.message !== 'Unauthorized') {
      el.sessionsHistoryTbody.innerHTML = `<tr><td colspan="7" class="table-state-cell">Gangguan saat memuat riwayat (${escapeHtml(err.message)}). Tekan Muat ulang.</td></tr>`;
      el.historyTbody.innerHTML = `<tr><td colspan="6" class="table-state-cell">Gangguan saat memuat log (${escapeHtml(err.message)}).</td></tr>`;
    }
  }
}

function renderSelectedSessions(sessions) {
  if (!sessions || sessions.length === 0) {
    el.sessionsHistoryTbody.innerHTML =
      '<tr><td colspan="7" class="table-state-cell">Pasien ini belum memiliki riwayat sesi pengukuran. Mulai sesi baru di menu Pemantauan.</td></tr>';
    return;
  }

  el.sessionsHistoryTbody.innerHTML = '';
  sessions.forEach((s, idx) => {
    const tr = document.createElement('tr');
    const timeStr = s.ended_at
      ? new Date(s.ended_at).toLocaleString('id-ID')
      : (s.started_at ? new Date(s.started_at).toLocaleString('id-ID') : '-');
    const dotClass = getSeverityDotClass(s.diagnosis, s.avg_heart_rate, s.avg_spo2);
    const hrAvg = typeof s.avg_heart_rate === 'number' ? `${s.avg_heart_rate} BPM` : '-';
    const hrRange = (typeof s.min_heart_rate === 'number' && typeof s.max_heart_rate === 'number')
      ? `${s.min_heart_rate}..${s.max_heart_rate} BPM`
      : '-';
    const spo2Avg = typeof s.avg_spo2 === 'number' ? `${s.avg_spo2}%` : '-';

    tr.innerHTML = `
      <td><code>${escapeHtml(timeStr)}</code></td>
      <td>
        <span class="cell-inline">
          <span class="status-dot ${dotClass}" aria-hidden="true"></span>
          <span>${escapeHtml(s.diagnosis || s.status || 'Selesai')}</span>
        </span>
      </td>
      <td><strong>${escapeHtml(hrAvg)}</strong></td>
      <td>${escapeHtml(hrRange)}</td>
      <td><strong>${escapeHtml(spo2Avg)}</strong></td>
      <td>${s.duration_seconds || 30}s · ${s.total_samples || 0} sampel</td>
      <td>
        <button type="button" class="btn btn-secondary btn-sm btn-open-session-detail" data-idx="${idx}">
          Rincian
        </button>
      </td>
    `;
    el.sessionsHistoryTbody.appendChild(tr);
  });

  el.sessionsHistoryTbody.querySelectorAll('.btn-open-session-detail').forEach(btn => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.getAttribute('data-idx'));
      const item = state.selectedPatientSessions[idx];
      if (item) {
        populateSummaryViews(item);
        openDialog(el.summaryModal);
      }
    });
  });
}

function renderSelectedMeasurements(measurements) {
  if (!measurements || measurements.length === 0) {
    el.historyTbody.innerHTML =
      '<tr><td colspan="6" class="table-state-cell">Belum ada log telemetri mentah untuk pasien ini.</td></tr>';
    return;
  }

  el.historyTbody.innerHTML = '';
  measurements.forEach(m => {
    const timeStr = m.measured_at ? new Date(m.measured_at).toLocaleString('id-ID') : '-';
    el.historyTbody.appendChild(createRawRowElement({
      time: timeStr,
      session_id: m.session_id,
      heart_rate_bpm: m.heart_rate_bpm,
      spo2_percent: m.spo2_percent,
      finger_detected: m.finger_detected,
      hr_valid: m.hr_valid,
      spo2_valid: m.spo2_valid
    }));
  });
}

function createRawRowElement(item) {
  const isValid = Boolean(item.finger_detected && item.hr_valid && item.spo2_valid);
  const dotClass = isValid ? 'dot-ok' : (item.finger_detected ? 'dot-warn' : 'dot-muted');
  const word = isValid ? 'Valid' : (item.finger_detected ? 'Menstabilkan' : 'Tanpa kontak');
  const hrText = typeof item.heart_rate_bpm === 'number' ? `${item.heart_rate_bpm} BPM` : '-';
  const spo2Text = typeof item.spo2_percent === 'number' ? `${item.spo2_percent}%` : '-';

  const tr = document.createElement('tr');
  tr.innerHTML = `
    <td><code>${escapeHtml(item.time)}</code></td>
    <td>
      <span class="cell-inline">
        <span class="status-dot ${dotClass}" aria-hidden="true"></span>
        <span>${word}</span>
      </span>
    </td>
    <td>${escapeHtml(hrText)}</td>
    <td>${escapeHtml(spo2Text)}</td>
    <td>${item.finger_detected ? 'Terdeteksi' : 'Lepas'}</td>
    <td><code>${escapeHtml(item.session_id || '-')}</code></td>
  `;
  return tr;
}

function prependRawMeasurementRow(item) {
  const emptyCell = el.historyTbody.querySelector('.table-state-cell');
  if (emptyCell) emptyCell.parentElement.remove();
  el.historyTbody.insertBefore(createRawRowElement(item), el.historyTbody.firstChild);
  while (el.historyTbody.children.length > 50) {
    el.historyTbody.removeChild(el.historyTbody.lastChild);
  }
}

// History Tabs (Click & Arrow Keys)
function activateHistoryTab(tabName) {
  const isSessions = tabName === 'sessions';
  el.tabBtnSessions.classList.toggle('active', isSessions);
  el.tabBtnSessions.setAttribute('aria-selected', String(isSessions));
  el.tabBtnSessions.setAttribute('tabindex', isSessions ? '0' : '-1');

  el.tabBtnRaw.classList.toggle('active', !isSessions);
  el.tabBtnRaw.setAttribute('aria-selected', String(!isSessions));
  el.tabBtnRaw.setAttribute('tabindex', !isSessions ? '0' : '-1');

  el.viewSessionsTable.hidden = !isSessions;
  el.viewRawTable.hidden = isSessions;
}

el.tabBtnSessions.addEventListener('click', () => activateHistoryTab('sessions'));
el.tabBtnRaw.addEventListener('click', () => activateHistoryTab('raw'));

[el.tabBtnSessions, el.tabBtnRaw].forEach(btn => {
  btn.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
      e.preventDefault();
      const nextIsSessions = btn === el.tabBtnRaw;
      activateHistoryTab(nextIsSessions ? 'sessions' : 'raw');
      (nextIsSessions ? el.tabBtnSessions : el.tabBtnRaw).focus();
    }
  });
});

function showCsvFeedback(msg) {
  el.csvFeedback.textContent = msg;
  setTimeout(() => {
    if (el.csvFeedback.textContent === msg) el.csvFeedback.textContent = '';
  }, 3000);
}

el.btnRefreshHistory.addEventListener('click', () => {
  if (state.selectedHistoryPatientId) {
    loadSelectedPatientHistory(state.selectedHistoryPatientId);
    showCsvFeedback('Data diperbarui');
  }
});

el.btnExportCsv.addEventListener('click', () => {
  if (!state.selectedHistoryPatientId) return;
  const isSessionsTab = !el.viewSessionsTable.hidden;
  let csv = '';
  let filename = '';

  if (isSessionsTab) {
    if (state.selectedPatientSessions.length === 0) {
      showCsvFeedback('Belum ada sesi untuk diunduh');
      return;
    }
    csv = 'ID_Sesi,ID_Pasien,Durasi_Detik,Rata_Rata_BPM,Min_BPM,Maks_BPM,Rata_Rata_SpO2,Total_Sampel,Evaluasi,Waktu_Selesai\n';
    state.selectedPatientSessions.forEach(s => {
      csv += `"${s.session_id || ''}","${s.patient_id || ''}",${s.duration_seconds || 30},${s.avg_heart_rate ?? ''},${s.min_heart_rate ?? ''},${s.max_heart_rate ?? ''},${s.avg_spo2 ?? ''},${s.total_samples || 0},"${(s.diagnosis || s.status || '').replace(/"/g, '""')}","${s.ended_at || s.started_at || ''}"\n`;
    });
    filename = `riwayat_sesi_${state.selectedHistoryPatientId}_${Date.now()}.csv`;
  } else {
    if (state.selectedPatientMeasurements.length === 0) {
      showCsvFeedback('Belum ada log telemetri untuk diunduh');
      return;
    }
    csv = 'Waktu,ID_Sesi,ID_Pasien,Heart_Rate_BPM,SpO2_Percent,Jari_Terdeteksi,Valid\n';
    state.selectedPatientMeasurements.forEach(m => {
      csv += `"${m.measured_at || ''}","${m.session_id || ''}","${m.patient_id || ''}",${m.heart_rate_bpm ?? ''},${m.spo2_percent ?? ''},${Boolean(m.finger_detected)},${Boolean(m.hr_valid && m.spo2_valid)}\n`;
    });
    filename = `telemetri_${state.selectedHistoryPatientId}_${Date.now()}.csv`;
  }

  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
  showCsvFeedback('CSV diunduh');
});

// ==================== 10. Patients Management View (Collapsible KTP Form + Edit + Detail) ====================

let activeDetailPatientId = null;
let editingPatientId = null;

function resetPatientFormMode() {
  editingPatientId = null;
  el.formCreatePatient.reset();
  el.newPatientId.disabled = false;
  if (el.patientFormTitle) {
    el.patientFormTitle.textContent = 'Formulir Data Diri Pasien';
  }
  if (el.patientFormSubtitle) {
    el.patientFormSubtitle.textContent = 'Lengkapi identitas pasien sesuai KTP. Kolom bertanda * wajib diisi.';
  }
  el.btnSavePatient.textContent = 'Simpan data pasien';
}

function setPatientDrawer(open) {
  el.patientCreateDrawer.hidden = !open;
  el.btnTogglePatientForm.setAttribute('aria-expanded', String(open));
  el.togglePatientFormLabel.textContent = open ? 'Tutup formulir' : '+ Tambah pasien';
  if (open) {
    hidePatientAlert();
    el.newPatientName.focus();
  } else {
    resetPatientFormMode();
  }
}

function openEditPatientForm(patient) {
  if (!patient) return;
  editingPatientId = patient.patient_id;
  hidePatientAlert();

  el.newPatientName.value = patient.display_name || '';
  el.newPatientNik.value = patient.nik || '';
  el.newPatientId.value = patient.patient_id || '';
  el.newPatientId.disabled = true;
  el.newPatientBirthPlace.value = patient.birth_place || '';
  el.newPatientBirthDate.value = patient.birth_date || '';
  el.newPatientGender.value = patient.gender || '';
  el.newPatientBlood.value = patient.blood_type || '';
  el.newPatientReligion.value = patient.religion || '';
  el.newPatientMarital.value = patient.marital_status || '';
  el.newPatientOccupation.value = patient.occupation || '';
  el.newPatientPhone.value = patient.phone || '';
  el.newPatientAddress.value = patient.address || '';
  el.newPatientVillage.value = patient.village_district || '';
  el.newPatientCity.value = patient.city_province || '';

  if (el.patientFormTitle) {
    el.patientFormTitle.textContent = `Edit Data Pasien · ${patient.display_name}`;
  }
  if (el.patientFormSubtitle) {
    el.patientFormSubtitle.textContent = `Perbarui identitas pasien (${patient.patient_id}). ID pasien bersifat tetap.`;
  }
  el.btnSavePatient.textContent = 'Simpan perubahan';

  el.patientCreateDrawer.hidden = false;
  el.btnTogglePatientForm.setAttribute('aria-expanded', 'true');
  el.togglePatientFormLabel.textContent = 'Tutup formulir';
  el.patientCreateDrawer.scrollIntoView({ behavior: 'smooth', block: 'start' });
  el.newPatientName.focus();
}

el.btnTogglePatientForm.addEventListener('click', () => {
  if (el.patientCreateDrawer.hidden) {
    resetPatientFormMode();
    setPatientDrawer(true);
  } else {
    setPatientDrawer(false);
  }
});

el.btnClosePatientForm.addEventListener('click', () => setPatientDrawer(false));
el.btnCancelPatientForm.addEventListener('click', () => setPatientDrawer(false));

function openPatientDetail(patient) {
  activeDetailPatientId = patient.patient_id;
  el.patientDetailTitle.textContent = patient.display_name;
  el.patientDetailSub.textContent = `ID Pasien: ${patient.patient_id} · ${Number(patient.total_sessions || 0)} sesi pemeriksaan`;
  el.detailNik.textContent = patient.nik || '-';
  el.detailTtl.textContent = formatPatientTtl(patient);
  el.detailGender.textContent = patient.gender || '-';
  el.detailBlood.textContent = patient.blood_type || '-';
  el.detailAddress.textContent = patient.address || '-';
  el.detailVillage.textContent = patient.village_district || '-';
  el.detailCity.textContent = patient.city_province || '-';
  el.detailReligion.textContent = patient.religion || '-';
  el.detailMarital.textContent = patient.marital_status || '-';
  el.detailOccupation.textContent = patient.occupation || '-';
  el.detailPhone.textContent = patient.phone || '-';
  openDialog(el.patientDetailModal);
}

el.btnClosePatientDetail.addEventListener('click', () => closeDialog(el.patientDetailModal));
el.btnDetailOpenHistory.addEventListener('click', () => {
  const pid = activeDetailPatientId;
  closeDialog(el.patientDetailModal);
  if (pid) {
    switchView('history');
    selectHistoryPatient(pid);
  }
});
el.btnDetailEditPatient.addEventListener('click', () => {
  const pid = activeDetailPatientId;
  closeDialog(el.patientDetailModal);
  const patient = state.patients.find(pt => pt.patient_id === pid);
  if (patient) {
    if (state.activeView !== 'patients') switchView('patients');
    openEditPatientForm(patient);
  }
});

function showPatientAlert(msg, isSuccess = false) {
  el.patientFormAlert.hidden = false;
  el.patientFormAlert.className = `alert-box ${isSuccess ? 'alert-success' : 'alert-error'}`;
  el.patientFormAlert.textContent = msg;
}

function hidePatientAlert() {
  el.patientFormAlert.hidden = true;
  el.patientFormAlert.textContent = '';
}

function renderPatientsTable() {
  if (state.patients.length === 0) {
    el.patientsTbody.innerHTML = '<tr><td colspan="6" class="table-state-cell">Belum ada pasien terdaftar. Klik "+ Tambah pasien" untuk mendaftarkan pasien pertama.</td></tr>';
    return;
  }

  el.patientsTbody.innerHTML = '';
  state.patients.forEach((p, idx) => {
    const tr = document.createElement('tr');
    const ttl = formatPatientTtl(p);
    const fullAddr = [p.address, p.village_district, p.city_province].filter(Boolean).join(', ') || '-';

    tr.innerHTML = `
      <td>
        <div class="patient-cell-stack">
          <strong>${escapeHtml(p.display_name)}</strong>
          <span class="patient-cell-sub mono">${escapeHtml(p.patient_id)}${p.nik ? ` · NIK ${escapeHtml(p.nik)}` : ''}</span>
        </div>
      </td>
      <td>${escapeHtml(ttl)}</td>
      <td>${escapeHtml(p.gender || '-')}</td>
      <td><div class="address-cell" title="${escapeHtml(fullAddr)}">${escapeHtml(fullAddr)}</div></td>
      <td>${Number(p.total_sessions || 0)} sesi</td>
      <td>
        <div class="row-actions">
          <button type="button" class="btn btn-secondary btn-sm btn-view-patient-detail" data-idx="${idx}">
            Detail
          </button>
          <button type="button" class="btn btn-secondary btn-sm btn-edit-patient" data-idx="${idx}">
            Edit
          </button>
          <button type="button" class="btn btn-secondary btn-sm btn-view-patient-history" data-patient-id="${escapeHtml(p.patient_id)}">
            Riwayat
          </button>
          <button type="button" class="btn btn-secondary btn-sm btn-delete-patient" data-patient-id="${escapeHtml(p.patient_id)}">
            Hapus
          </button>
        </div>
      </td>
    `;
    el.patientsTbody.appendChild(tr);
  });

  el.patientsTbody.querySelectorAll('.btn-view-patient-detail').forEach(btn => {
    btn.addEventListener('click', () => {
      const item = state.patients[Number(btn.getAttribute('data-idx'))];
      if (item) openPatientDetail(item);
    });
  });

  el.patientsTbody.querySelectorAll('.btn-edit-patient').forEach(btn => {
    btn.addEventListener('click', () => {
      const item = state.patients[Number(btn.getAttribute('data-idx'))];
      if (item) openEditPatientForm(item);
    });
  });

  el.patientsTbody.querySelectorAll('.btn-view-patient-history').forEach(btn => {
    btn.addEventListener('click', () => {
      const pid = btn.getAttribute('data-patient-id');
      if (pid) {
        switchView('history');
        selectHistoryPatient(pid);
      }
    });
  });

  el.patientsTbody.querySelectorAll('.btn-delete-patient').forEach(btn => {
    let resetTimer = null;
    btn.addEventListener('click', () => {
      const pid = btn.getAttribute('data-patient-id');
      if (btn.dataset.armed === 'true') {
        clearTimeout(resetTimer);
        btn.dataset.armed = 'false';
        btn.disabled = true;
        btn.textContent = 'Menghapus...';
        deletePatient(pid);
        return;
      }
      btn.dataset.armed = 'true';
      btn.textContent = 'Konfirmasi hapus?';
      btn.classList.add('btn-danger-armed');
      resetTimer = setTimeout(() => {
        btn.dataset.armed = 'false';
        btn.textContent = 'Hapus';
        btn.classList.remove('btn-danger-armed');
      }, 3000);
    });
  });
}

el.formCreatePatient.addEventListener('submit', async (e) => {
  e.preventDefault();
  hidePatientAlert();
  const isEditing = Boolean(editingPatientId);
  const targetId = editingPatientId;
  const payload = {
    display_name: el.newPatientName.value.trim(),
    nik: el.newPatientNik.value.trim(),
    patient_id: el.newPatientId.value.trim(),
    birth_place: el.newPatientBirthPlace.value.trim(),
    birth_date: el.newPatientBirthDate.value.trim(),
    gender: el.newPatientGender.value,
    blood_type: el.newPatientBlood.value,
    religion: el.newPatientReligion.value,
    marital_status: el.newPatientMarital.value,
    occupation: el.newPatientOccupation.value.trim(),
    phone: el.newPatientPhone.value.trim(),
    address: el.newPatientAddress.value.trim(),
    village_district: el.newPatientVillage.value.trim(),
    city_province: el.newPatientCity.value.trim()
  };

  if (!payload.display_name) {
    showPatientAlert('Nama lengkap pasien wajib diisi.');
    el.newPatientName.focus();
    return;
  }

  el.btnSavePatient.disabled = true;
  el.btnSavePatient.textContent = isEditing ? 'Memperbarui...' : 'Menyimpan...';

  try {
    const url = isEditing ? `/api/patients/${encodeURIComponent(targetId)}` : '/api/patients';
    const method = isEditing ? 'PUT' : 'POST';
    const res = await authFetch(url, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (data.success && data.patient) {
      setPatientDrawer(false);
      showPatientAlert(
        isEditing
          ? `Data pasien ${data.patient.display_name} (${data.patient.patient_id}) berhasil diperbarui.`
          : `Data pasien ${data.patient.display_name} (${data.patient.patient_id}) berhasil disimpan.`,
        true
      );
      await loadPatients();
      if (state.selectedHistoryPatientId === data.patient.patient_id) {
        selectHistoryPatient(data.patient.patient_id);
      }
      if (state.activeSession && state.activeSession.patient_id === data.patient.patient_id) {
        el.currentPatientName.textContent = data.patient.display_name;
      }
    } else {
      showPatientAlert(data.error || (isEditing ? 'Gagal memperbarui data pasien.' : 'Gagal menyimpan data pasien.'));
    }
  } catch (err) {
    if (err.message !== 'Unauthorized') {
      showPatientAlert(`Gagal menghubungi server: ${err.message}`);
    }
  } finally {
    el.btnSavePatient.disabled = false;
    el.btnSavePatient.textContent = editingPatientId ? 'Simpan perubahan' : 'Simpan data pasien';
  }
});

async function deletePatient(patientId) {
  hidePatientAlert();
  try {
    const res = await authFetch(`/api/patients/${encodeURIComponent(patientId)}`, { method: 'DELETE' });
    const data = await res.json();
    if (data.success) {
      showPatientAlert(`Pasien ${patientId} berhasil dihapus.`, true);
      if (state.selectedHistoryPatientId === patientId) {
        state.selectedHistoryPatientId = null;
        el.historyEmptyPrompt.hidden = false;
        el.historySelectedContent.hidden = true;
      }
    } else {
      showPatientAlert(data.error || 'Gagal menghapus pasien.');
    }
  } catch (err) {
    if (err.message !== 'Unauthorized') {
      showPatientAlert(`Gagal menghapus pasien: ${err.message}`);
    }
  } finally {
    loadPatients();
  }
}

el.btnReloadPatients.addEventListener('click', () => loadPatients());

// ==================== 11. Users Management View (Admin Only) ====================

function showAdminAlert(msg, isSuccess = false) {
  el.adminUserAlert.hidden = false;
  el.adminUserAlert.className = `alert-box ${isSuccess ? 'alert-success' : 'alert-error'}`;
  el.adminUserAlert.textContent = msg;
}

function hideAdminAlert() {
  el.adminUserAlert.hidden = true;
  el.adminUserAlert.textContent = '';
}

async function loadUsers() {
  el.usersTbody.innerHTML = '<tr><td colspan="6" class="table-state-cell">Memuat daftar akun pengguna...</td></tr>';
  try {
    const res = await authFetch('/api/admin/users');
    const data = await res.json();
    if (data.success && Array.isArray(data.users)) {
      renderUsersTable(data.users);
    } else {
      el.usersTbody.innerHTML = `<tr><td colspan="6" class="table-state-cell">${escapeHtml(data.error || 'Gagal memuat daftar pengguna.')}</td></tr>`;
    }
  } catch (err) {
    if (err.message !== 'Unauthorized') {
      el.usersTbody.innerHTML = `<tr><td colspan="6" class="table-state-cell">Gagal menghubungi server (${escapeHtml(err.message)}).</td></tr>`;
    }
  }
}

function renderUsersTable(users) {
  if (users.length === 0) {
    el.usersTbody.innerHTML = '<tr><td colspan="6" class="table-state-cell">Belum ada pengguna terdaftar.</td></tr>';
    return;
  }

  el.usersTbody.innerHTML = '';
  users.forEach(u => {
    const tr = document.createElement('tr');
    const isSelf = Boolean(state.currentUser && state.currentUser.id === u.id);
    const dateStr = u.created_at ? new Date(u.created_at).toLocaleString('id-ID') : '-';

    tr.innerHTML = `
      <td><code>#${u.id}</code></td>
      <td><code>${escapeHtml(u.username)}</code>${isSelf ? ' <span class="muted-note">(aktif)</span>' : ''}</td>
      <td>${escapeHtml(u.full_name)}</td>
      <td>${escapeHtml(u.role)}</td>
      <td>${escapeHtml(dateStr)}</td>
      <td>
        <button
          type="button"
          class="btn btn-secondary btn-sm btn-delete-user"
          data-user-id="${u.id}"
          ${isSelf ? 'disabled title="Akun aktif tidak dapat dihapus"' : ''}
        >
          ${isSelf ? 'Akun aktif' : 'Hapus'}
        </button>
      </td>
    `;
    el.usersTbody.appendChild(tr);
  });

  el.usersTbody.querySelectorAll('.btn-delete-user').forEach(btn => {
    let resetTimer = null;
    btn.addEventListener('click', () => {
      if (btn.disabled) return;
      const uid = btn.getAttribute('data-user-id');
      if (btn.dataset.armed === 'true') {
        clearTimeout(resetTimer);
        btn.dataset.armed = 'false';
        btn.disabled = true;
        btn.textContent = 'Menghapus...';
        deleteUser(uid);
        return;
      }
      btn.dataset.armed = 'true';
      btn.textContent = 'Konfirmasi hapus?';
      btn.classList.add('btn-danger-armed');
      resetTimer = setTimeout(() => {
        btn.dataset.armed = 'false';
        btn.textContent = 'Hapus';
        btn.classList.remove('btn-danger-armed');
      }, 3000);
    });
  });
}

el.formCreateUser.addEventListener('submit', async (e) => {
  e.preventDefault();
  hideAdminAlert();
  const username = el.newUsername.value.trim();
  const full_name = el.newFullName.value.trim();
  const password = el.newPassword.value;
  const role = el.newRole.value;

  if (!username || !full_name || !password) {
    showAdminAlert('Lengkapi username, nama lengkap, dan kata sandi (minimal 6 karakter).');
    return;
  }

  el.btnSaveUser.disabled = true;
  el.btnSaveUser.textContent = 'Menyimpan...';

  try {
    const res = await authFetch('/api/admin/users', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, full_name, password, role })
    });
    const data = await res.json();
    if (data.success) {
      showAdminAlert(`Akun ${data.user.username} (${data.user.role}) berhasil disimpan.`, true);
      el.formCreateUser.reset();
      loadUsers();
    } else {
      showAdminAlert(data.error || 'Gagal menyimpan pengguna baru.');
    }
  } catch (err) {
    if (err.message !== 'Unauthorized') {
      showAdminAlert(`Gagal menghubungi server: ${err.message}`);
    }
  } finally {
    el.btnSaveUser.disabled = false;
    el.btnSaveUser.textContent = 'Simpan pengguna baru';
  }
});

async function deleteUser(userId) {
  hideAdminAlert();
  try {
    const res = await authFetch(`/api/admin/users/${userId}`, { method: 'DELETE' });
    const data = await res.json();
    if (data.success) {
      showAdminAlert('Akun pengguna berhasil dihapus.', true);
    } else {
      showAdminAlert(data.error || 'Gagal menghapus pengguna.');
    }
  } catch (err) {
    if (err.message !== 'Unauthorized') {
      showAdminAlert(`Gagal menghapus pengguna: ${err.message}`);
    }
  } finally {
    loadUsers();
  }
}

el.btnReloadUsers.addEventListener('click', () => loadUsers());

// ==================== Bootstrap ====================
applyTheme(state.theme);
updateStartButtonLabel();
checkAuth();
