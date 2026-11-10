/**
 * HealthGuard IoT - Frontend Dashboard Controller
 * Mengelola Autentikasi Pengguna, Manajemen Akun Admin, Koneksi Real-Time (WebSocket/SSE),
 * Kontrol Sesi, Grafik Chart.js, dan Telemetri MAX30102.
 */

// State Aplikasi
const state = {
  authToken: localStorage.getItem('healthguard_token') || null,
  currentUser: JSON.parse(localStorage.getItem('healthguard_user') || 'null'),
  activeSession: null,
  selectedPatient: 'patient001',
  deviceId: 'device01',
  isSimulatorOn: false,
  timerInterval: null,
  sessionStartTime: null,
  vitalsHistory: [],
  metrics: {
    hr: { min: null, max: null, sum: 0, count: 0 },
    spo2: { min: null, max: null, sum: 0, count: 0 }
  }
};

// Elemen DOM
const el = {
  // Views
  loginView: document.getElementById('login-view'),
  dashboardView: document.getElementById('dashboard-view'),

  // Login Form
  loginForm: document.getElementById('login-form'),
  loginUsername: document.getElementById('login-username'),
  loginPassword: document.getElementById('login-password'),
  loginAlert: document.getElementById('login-alert'),
  btnTogglePw: document.getElementById('btn-toggle-pw'),
  eyeIcon: document.getElementById('eye-icon'),
  btnLoginSubmit: document.getElementById('btn-login-submit'),

  // User Profile di Nav Header
  navUserName: document.getElementById('nav-user-name'),
  navUserRole: document.getElementById('nav-user-role'),
  btnOpenUserModal: document.getElementById('btn-open-user-modal'),
  btnLogout: document.getElementById('btn-logout'),

  // Modal Admin User
  adminUserModal: document.getElementById('admin-user-modal'),
  btnCloseUserModal: document.getElementById('btn-close-user-modal'),
  formCreateUser: document.getElementById('form-create-user'),
  newUsername: document.getElementById('new-username'),
  newFullName: document.getElementById('new-fullname'),
  newPassword: document.getElementById('new-password'),
  newRole: document.getElementById('new-role'),
  adminUserAlert: document.getElementById('admin-user-alert'),
  btnReloadUsers: document.getElementById('btn-reload-users'),
  usersTbody: document.getElementById('users-tbody'),

  // MQTT & Hardware Status
  mqttPill: document.getElementById('mqtt-status-pill'),
  mqttDot: document.getElementById('mqtt-dot'),
  mqttText: document.getElementById('mqtt-text'),

  devicePill: document.getElementById('device-status-pill'),
  deviceDot: document.getElementById('device-dot'),
  deviceText: document.getElementById('device-text'),

  simToggle: document.getElementById('simulator-toggle'),
  patientSelect: document.getElementById('patient-select'),
  durationSelect: document.getElementById('session-duration-select'),
  deviceIdInput: document.getElementById('device-id-input'),

  btnStart: document.getElementById('btn-start-session'),
  btnStop: document.getElementById('btn-stop-session'),
  sessionBadge: document.getElementById('session-badge'),

  currentSessionId: document.getElementById('current-session-id'),
  currentPatientName: document.getElementById('current-patient-name'),
  sessionCountdown: document.getElementById('session-countdown'),
  esp32DetailMsg: document.getElementById('esp32-detail-msg'),

  sessionProgressWrapper: document.getElementById('session-progress-wrapper'),
  sessionProgressFill: document.getElementById('session-progress-fill'),
  sessionProgressPercent: document.getElementById('session-progress-percent'),

  // Modal Ringkasan Rata-Rata
  summaryModal: document.getElementById('summary-modal'),
  btnCloseSummaryModal: document.getElementById('btn-close-summary-modal'),
  btnDoneSummary: document.getElementById('btn-done-summary'),
  summaryMetaText: document.getElementById('summary-meta-text'),
  summaryDiagnosisCard: document.getElementById('summary-diagnosis-card'),
  summaryDiagnosisTitle: document.getElementById('summary-diagnosis-title'),
  summaryDiagnosisDesc: document.getElementById('summary-diagnosis-desc'),
  summaryAvgHr: document.getElementById('summary-avg-hr'),
  summaryHrRange: document.getElementById('summary-hr-range'),
  summaryAvgSpo2: document.getElementById('summary-avg-spo2'),
  summarySpo2Status: document.getElementById('summary-spo2-status'),
  summaryDuration: document.getElementById('summary-duration'),
  summarySamples: document.getElementById('summary-samples'),

  // Tabs & Tabel Riwayat
  tabBtnSessions: document.getElementById('tab-btn-sessions'),
  tabBtnRaw: document.getElementById('tab-btn-raw'),
  viewSessionsTable: document.getElementById('view-sessions-table'),
  viewRawTable: document.getElementById('view-raw-table'),
  sessionsHistoryTbody: document.getElementById('sessions-history-tbody'),

  hrValue: document.getElementById('hr-value'),
  hrStatus: document.getElementById('hr-status-label'),
  hrBar: document.getElementById('hr-bar'),
  hrMin: document.getElementById('hr-min'),
  hrAvg: document.getElementById('hr-avg'),
  hrMax: document.getElementById('hr-max'),
  hrValidBadge: document.getElementById('hr-valid-badge'),
  pulseIcon: document.querySelector('.pulse-icon'),

  spo2Value: document.getElementById('spo2-value'),
  spo2Status: document.getElementById('spo2-status-label'),
  spo2Bar: document.getElementById('spo2-bar'),
  spo2Min: document.getElementById('spo2-min'),
  spo2Avg: document.getElementById('spo2-avg'),
  spo2Max: document.getElementById('spo2-max'),
  spo2ValidBadge: document.getElementById('spo2-valid-badge'),

  fingerTag: document.getElementById('finger-tag'),
  fingerIconWrapper: document.getElementById('finger-icon-wrapper'),
  fingerTitle: document.getElementById('finger-status-title'),
  fingerDesc: document.getElementById('finger-status-desc'),
  lastPacketTime: document.getElementById('last-packet-time'),

  historyTbody: document.getElementById('history-tbody'),
  btnClearChart: document.getElementById('btn-clear-chart'),
  btnRefreshHistory: document.getElementById('btn-refresh-history'),
  btnExportCsv: document.getElementById('btn-export-csv')
};

// Helper Fetch dengan Token Otorisasi
async function authFetch(url, options = {}) {
  const headers = options.headers || {};
  if (state.authToken) {
    headers['Authorization'] = `Bearer ${state.authToken}`;
  }
  options.headers = headers;

  const res = await fetch(url, options);
  if (res.status === 401) {
    // Sesi kedaluwarsa atau token tidak valid
    logoutUser(false);
    showLoginAlert('Sesi telah berakhir. Silakan masuk kembali.', 'error');
    throw new Error('Unauthorized');
  }
  return res;
}

// ==================== Autentikasi Frontend ====================

function showLoginAlert(msg, type = 'error') {
  el.loginAlert.style.display = 'flex';
  el.loginAlert.className = `alert-box alert-${type}`;
  el.loginAlert.innerHTML = `<i class="fa-solid fa-circle-exclamation"></i> <span>${msg}</span>`;
}

function hideLoginAlert() {
  el.loginAlert.style.display = 'none';
}

function showLoginView() {
  el.loginView.style.display = 'flex';
  el.dashboardView.style.display = 'none';
  el.loginPassword.value = '';
}

function showDashboardView(user) {
  el.loginView.style.display = 'none';
  el.dashboardView.style.display = 'block';

  // Perbarui UI User di Header
  el.navUserName.textContent = user.full_name || user.username;
  el.navUserRole.textContent = (user.role || 'operator').toUpperCase();
  el.navUserRole.className = `role-badge role-${user.role}`;

  // Tampilkan tombol admin jika peran adalah admin
  if (user.role === 'admin') {
    el.btnOpenUserModal.style.display = 'inline-flex';
  } else {
    el.btnOpenUserModal.style.display = 'none';
  }

  // Muat data awal dashboard
  loadPatients();
  loadInitialMeasurements();
  loadSessionsHistory();
  if (!vitalsChart) {
    initChart();
  }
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
  el.btnLoginSubmit.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Memproses Masuk...';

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
    showLoginAlert('Gagal tersambung ke backend: ' + err.message);
  } finally {
    el.btnLoginSubmit.disabled = false;
    el.btnLoginSubmit.innerHTML = '<i class="fa-solid fa-right-to-bracket"></i> Masuk ke Dashboard';
  }
}

async function logoutUser(notifyBackend = true) {
  if (notifyBackend && state.authToken) {
    try {
      await fetch('/api/auth/logout', {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${state.authToken}` }
      });
    } catch (e) {}
  }

  state.authToken = null;
  state.currentUser = null;
  localStorage.removeItem('healthguard_token');
  localStorage.removeItem('healthguard_user');
  showLoginView();
}

// Toggle Visibility Password Login
el.btnTogglePw.addEventListener('click', () => {
  const isPw = el.loginPassword.type === 'password';
  el.loginPassword.type = isPw ? 'text' : 'password';
  el.eyeIcon.className = isPw ? 'fa-solid fa-eye-slash' : 'fa-solid fa-eye';
});

// Event Submit Login Form
el.loginForm.addEventListener('submit', (e) => {
  e.preventDefault();
  const username = el.loginUsername.value.trim();
  const password = el.loginPassword.value;
  if (!username || !password) return;
  loginUser(username, password);
});

// Event Tombol Logout
el.btnLogout.addEventListener('click', () => {
  if (confirm('Apakah Anda yakin ingin keluar dari sesi ini?')) {
    logoutUser(true);
  }
});

// ==================== Manajemen Pengguna Admin ====================

function showAdminAlert(msg, type = 'error') {
  el.adminUserAlert.style.display = 'flex';
  el.adminUserAlert.className = `alert-box alert-${type}`;
  el.adminUserAlert.innerHTML = `<i class="fa-solid fa-circle-info"></i> <span>${msg}</span>`;
}

function hideAdminAlert() {
  el.adminUserAlert.style.display = 'none';
}

async function loadUsers() {
  el.usersTbody.innerHTML = `<tr><td colspan="6" class="text-center text-muted"><i class="fa-solid fa-spinner fa-spin"></i> Memuat daftar pengguna...</td></tr>`;

  try {
    const res = await authFetch('/api/admin/users');
    const data = await res.json();

    if (data.success && Array.isArray(data.users)) {
      renderUsersTable(data.users);
    } else {
      el.usersTbody.innerHTML = `<tr><td colspan="6" class="text-center text-muted">Gagal memuat pengguna: ${data.error || 'Unknown error'}</td></tr>`;
    }
  } catch (err) {
    el.usersTbody.innerHTML = `<tr><td colspan="6" class="text-center text-muted">Error memuat data: ${err.message}</td></tr>`;
  }
}

function renderUsersTable(users) {
  if (users.length === 0) {
    el.usersTbody.innerHTML = `<tr><td colspan="6" class="text-center text-muted">Belum ada pengguna terdaftar.</td></tr>`;
    return;
  }

  el.usersTbody.innerHTML = '';
  users.forEach(u => {
    const tr = document.createElement('tr');
    const isSelf = state.currentUser && state.currentUser.id === u.id;
    const roleClass = u.role === 'admin' ? 'badge-admin' : 'badge-operator';
    const dateStr = u.created_at ? new Date(u.created_at).toLocaleString('id-ID') : '-';

    tr.innerHTML = `
      <td><strong>#${u.id}</strong></td>
      <td><code>${u.username}</code> ${isSelf ? '<span class="table-role-badge badge-operator" style="font-size:0.6rem;">Anda</span>' : ''}</td>
      <td>${u.full_name}</td>
      <td><span class="table-role-badge ${roleClass}">${u.role.toUpperCase()}</span></td>
      <td><small class="text-muted">${dateStr}</small></td>
      <td>
        <button class="btn-danger-sm" data-user-id="${u.id}" data-username="${u.username}" ${isSelf ? 'disabled title="Tidak bisa menghapus akun sendiri"' : 'title="Hapus Pengguna"'}>
          <i class="fa-solid fa-trash-can"></i> Hapus
        </button>
      </td>
    `;
    el.usersTbody.appendChild(tr);
  });

  // Pasang listener delete button
  el.usersTbody.querySelectorAll('.btn-danger-sm').forEach(btn => {
    btn.addEventListener('click', (e) => {
      const target = e.currentTarget;
      const uid = target.getAttribute('data-user-id');
      const uname = target.getAttribute('data-username');
      if (confirm(`Yakin ingin menghapus pengguna '${uname}' dari database?`)) {
        deleteUser(uid);
      }
    });
  });
}

async function createUser(userData) {
  hideAdminAlert();
  const btn = document.getElementById('btn-save-user');
  btn.disabled = true;
  btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Menyimpan ke Database...';

  try {
    const res = await authFetch('/api/admin/users', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(userData)
    });
    const data = await res.json();

    if (data.success) {
      showAdminAlert(`Pengguna <strong>${data.user.username}</strong> (${data.user.role}) berhasil disimpan ke database!`, 'success');
      el.formCreateUser.reset();
      loadUsers();
    } else {
      showAdminAlert(data.error || 'Gagal menambahkan pengguna.');
    }
  } catch (err) {
    showAdminAlert('Terjadi error saat menghubungi server: ' + err.message);
  } finally {
    btn.disabled = false;
    btn.innerHTML = '<i class="fa-solid fa-user-check"></i> Simpan Pengguna ke Database';
  }
}

async function deleteUser(userId) {
  try {
    const res = await authFetch(`/api/admin/users/${userId}`, { method: 'DELETE' });
    const data = await res.json();
    if (data.success) {
      showAdminAlert('Pengguna berhasil dihapus.', 'success');
      loadUsers();
    } else {
      showAdminAlert(data.error || 'Gagal menghapus pengguna.');
    }
  } catch (err) {
    showAdminAlert('Error saat menghapus pengguna: ' + err.message);
  }
}

// Buka Modal Admin
el.btnOpenUserModal.addEventListener('click', () => {
  hideAdminAlert();
  el.adminUserModal.style.display = 'flex';
  loadUsers();
});

// Tutup Modal Admin
el.btnCloseUserModal.addEventListener('click', () => {
  el.adminUserModal.style.display = 'none';
});

// Klik di luar box untuk menutup modal
el.adminUserModal.addEventListener('click', (e) => {
  if (e.target === el.adminUserModal) {
    el.adminUserModal.style.display = 'none';
  }
});

// Muat Ulang Daftar User
el.btnReloadUsers.addEventListener('click', () => {
  loadUsers();
});

// Submit Form Buat Pengguna Baru
el.formCreateUser.addEventListener('submit', (e) => {
  e.preventDefault();
  const username = el.newUsername.value.trim();
  const fullName = el.newFullName.value.trim();
  const password = el.newPassword.value;
  const role = el.newRole.value;

  if (!username || !fullName || !password) return;
  createUser({ username, full_name: fullName, password, role });
});

// Inisialisasi Chart.js
let vitalsChart;
function initChart() {
  const ctx = document.getElementById('vitalsChart').getContext('2d');
  vitalsChart = new Chart(ctx, {
    type: 'line',
    data: {
      labels: [],
      datasets: [
        {
          label: 'Heart Rate (BPM)',
          data: [],
          borderColor: '#f43f5e',
          backgroundColor: 'rgba(244, 63, 94, 0.1)',
          borderWidth: 2,
          pointRadius: 3,
          tension: 0.35,
          yAxisID: 'y'
        },
        {
          label: 'SpO2 (%)',
          data: [],
          borderColor: '#22d3ee',
          backgroundColor: 'rgba(34, 211, 238, 0.1)',
          borderWidth: 2,
          pointRadius: 3,
          tension: 0.35,
          yAxisID: 'y1'
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      interaction: {
        mode: 'index',
        intersect: false
      },
      plugins: {
        legend: {
          labels: { color: '#e2e8f0', font: { family: 'Segoe UI' } }
        },
        tooltip: {
          backgroundColor: '#1a1d27',
          titleColor: '#22d3ee',
          bodyColor: '#f1f5f9',
          borderColor: '#2a2e3d',
          borderWidth: 1
        }
      },
      scales: {
        x: {
          grid: { color: '#1e2230' },
          ticks: { color: '#94a3b8', maxRotation: 0 }
        },
        y: {
          type: 'linear',
          display: true,
          position: 'left',
          min: 40,
          max: 180,
          grid: { color: '#1e2230' },
          ticks: { color: '#f43f5e' },
          title: { display: true, text: 'BPM', color: '#f43f5e' }
        },
        y1: {
          type: 'linear',
          display: true,
          position: 'right',
          min: 75,
          max: 100,
          grid: { drawOnChartArea: false },
          ticks: { color: '#22d3ee' },
          title: { display: true, text: 'SpO2 %', color: '#22d3ee' }
        }
      }
    }
  });
}

// Koneksi Real-Time (SSE dengan fallback WebSocket)
function connectRealtime() {
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsUrl = `${protocol}//${window.location.host}/ws`;

  let ws;
  try {
    ws = new WebSocket(wsUrl);
    ws.onopen = () => {
      setMqttStatus(true, 'Terhubung');
    };
    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        handleIncomingMessage(msg);
      } catch (e) {
        console.error('Error parsing WS message:', e);
      }
    };
    ws.onclose = () => {
      setMqttStatus(false, 'Terputus (mencoba ulang...)');
      setTimeout(connectRealtime, 3000);
    };
    ws.onerror = () => {
      setMqttStatus(false, 'Error Koneksi');
    };
  } catch (e) {
    // Fallback SSE
    fallbackSSE();
  }
}

function fallbackSSE() {
  const evtSource = new EventSource('/api/stream');
  evtSource.onmessage = (e) => {
    try {
      const msg = JSON.parse(e.data);
      handleIncomingMessage(msg);
    } catch (err) {
      console.error(err);
    }
  };
  evtSource.onerror = () => {
    setMqttStatus(false, 'SSE Offline');
  };
}

// Router Pesan Masuk
function handleIncomingMessage(msg) {
  if (!msg || !msg.type) return;

  switch (msg.type) {
    case 'init':
      if (msg.data) {
        setMqttStatus(Boolean(msg.data.mqtt_connected), msg.data.mqtt_connected ? 'Terhubung (MQTT Broker)' : 'Menunggu Broker MQTT');
        el.simToggle.checked = Boolean(msg.data.simulator_enabled);
        state.isSimulatorOn = Boolean(msg.data.simulator_enabled);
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
      const message = msg.data ? msg.data.message : msg.message;
      setMqttStatus(connected, message);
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

// Pembaruan Status MQTT
function setMqttStatus(connected, text) {
  if (connected) {
    el.mqttDot.className = 'status-dot connected';
    el.mqttText.textContent = text || 'Online (Port 1883)';
  } else {
    el.mqttDot.className = 'status-dot disconnected';
    el.mqttText.textContent = text || 'Offline';
  }
}

// Pembaruan Status Perangkat ESP32
function updateDeviceStatus(data) {
  const status = data.status || 'unknown';
  const detail = data.detail || '-';

  el.deviceDot.className = 'status-dot online';
  el.deviceText.textContent = status.toUpperCase();
  el.esp32DetailMsg.textContent = detail;

  if (status === 'finger_not_detected') {
    setFingerDetected(false);
  } else if (status === 'ready_for_measurement') {
    el.esp32DetailMsg.textContent = 'Sesi aktif: silakan tempelkan jari pada sensor MAX30102';
  } else if (status === 'session_stopped') {
    el.esp32DetailMsg.textContent = 'Sesi dihentikan oleh operator';
    setFingerDetected(false);
  }
}

// Pembaruan Telemetri Vitals
function updateVitals(data) {
  const hr = data.heart_rate_bpm;
  const spo2 = data.spo2_percent;
  const hrValid = data.hr_valid;
  const spo2Valid = data.spo2_valid;
  const finger = data.finger_detected;
  const now = new Date();
  const timeStr = now.toLocaleTimeString('id-ID');

  el.lastPacketTime.textContent = timeStr;
  setFingerDetected(finger);

  // Heart Rate
  if (finger && hrValid && hr > 0) {
    el.hrValue.textContent = hr;
    el.pulseIcon.classList.add('pulse-active');
    setTimeout(() => el.pulseIcon.classList.remove('pulse-active'), 600);

    // Bar & Status Label
    const hrPct = Math.min(Math.max(((hr - 40) / 140) * 100, 0), 100);
    el.hrBar.style.width = hrPct + '%';

    if (hr < 60) {
      el.hrStatus.innerHTML = '<span style="color: #f59e0b;">Bradikardia (&lt; 60 BPM)</span>';
      el.hrValidBadge.className = 'validity-badge invalid';
      el.hrValidBadge.textContent = 'Rendah';
    } else if (hr > 100) {
      el.hrStatus.innerHTML = '<span style="color: #ef4444;">Takikardia (&gt; 100 BPM)</span>';
      el.hrValidBadge.className = 'validity-badge invalid';
      el.hrValidBadge.textContent = 'Tinggi';
    } else {
      el.hrStatus.innerHTML = '<span style="color: #10b981;">Normal (60 - 100 BPM)</span>';
      el.hrValidBadge.className = 'validity-badge valid';
      el.hrValidBadge.textContent = 'Valid';
    }

    // Hitung Min/Max/Avg
    calcMetric('hr', hr);
  } else {
    el.hrValue.textContent = '--';
    el.hrBar.style.width = '0%';
    el.hrValidBadge.className = 'validity-badge invalid';
    el.hrValidBadge.textContent = finger ? 'Kalkulasi...' : 'Lepas';
    el.hrStatus.textContent = finger ? 'Menstabilkan sensor...' : 'Jari belum diletakkan';
  }

  // SpO2
  if (finger && spo2Valid && spo2 > 0) {
    el.spo2Value.textContent = spo2;
    const spo2Pct = Math.min(Math.max(((spo2 - 75) / 25) * 100, 0), 100);
    el.spo2Bar.style.width = spo2Pct + '%';

    if (spo2 < 90) {
      el.spo2Status.innerHTML = '<span style="color: #ef4444; font-weight: bold;">Hipoksia Kritis (&lt; 90%)</span>';
      el.spo2ValidBadge.className = 'validity-badge invalid';
      el.spo2ValidBadge.textContent = 'Bahaya';
    } else if (spo2 < 95) {
      el.spo2Status.innerHTML = '<span style="color: #f59e0b;">Peringatan (90 - 94%)</span>';
      el.spo2ValidBadge.className = 'validity-badge invalid';
      el.spo2ValidBadge.textContent = 'Waspada';
    } else {
      el.spo2Status.innerHTML = '<span style="color: #10b981;">Optimal (&ge; 95%)</span>';
      el.spo2ValidBadge.className = 'validity-badge valid';
      el.spo2ValidBadge.textContent = 'Optimal';
    }

    calcMetric('spo2', spo2);
  } else {
    el.spo2Value.textContent = '--';
    el.spo2Bar.style.width = '0%';
    el.spo2ValidBadge.className = 'validity-badge invalid';
    el.spo2ValidBadge.textContent = finger ? 'Kalkulasi...' : 'Lepas';
    el.spo2Status.textContent = finger ? 'Menstabilkan sinyal optik...' : 'Jari belum diletakkan';
  }

  // Tambahkan ke Grafik
  if (finger && (hrValid || spo2Valid)) {
    addChartPoint(timeStr, hrValid ? hr : null, spo2Valid ? spo2 : null);
  }

  // Tambahkan ke Tabel Riwayat
  addHistoryRow({
    time: timeStr,
    session_id: data.session_id,
    patient_id: data.patient_id,
    heart_rate_bpm: hrValid ? hr : '-',
    spo2_percent: spo2Valid ? spo2 : '-',
    finger_detected: finger,
    hr_valid: hrValid,
    spo2_valid: spo2Valid
  });
}

function setFingerDetected(isDetected) {
  if (isDetected) {
    el.fingerTag.className = 'sensor-tag detected';
    el.fingerTag.textContent = 'JARI TERDETEKSI';
    el.fingerIconWrapper.className = 'sensor-icon-wrapper active';
    el.fingerTitle.textContent = 'Sensor Aktif Mengukur';
    el.fingerDesc.textContent = 'Sinyal infra merah & lampu merah diterima baik oleh MAX30102. Pengukuran sedang berlangsung.';
  } else {
    el.fingerTag.className = 'sensor-tag';
    el.fingerTag.textContent = 'JARI BELUM TERDETEKSI';
    el.fingerIconWrapper.className = 'sensor-icon-wrapper';
    el.fingerTitle.textContent = 'Silakan Letakkan Jari';
    el.fingerDesc.textContent = 'Pastikan ujung jari diletakkan menutupi LED merah dan detektor IR MAX30102 dengan tekanan lembut.';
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
    el.hrMin.textContent = m.min + ' BPM';
    el.hrMax.textContent = m.max + ' BPM';
    el.hrAvg.textContent = avg + ' BPM';
  } else {
    el.spo2Min.textContent = m.min + '%';
    el.spo2Max.textContent = m.max + '%';
    el.spo2Avg.textContent = avg + '%';
  }
}

// Penambahan Titik Grafik
function addChartPoint(time, hr, spo2) {
  if (!vitalsChart) return;
  const labels = vitalsChart.data.labels;
  const hrDataset = vitalsChart.data.datasets[0].data;
  const spo2Dataset = vitalsChart.data.datasets[1].data;

  labels.push(time);
  hrDataset.push(hr);
  spo2Dataset.push(spo2);

  // Batasi 20 titik di grafik agar rapi
  if (labels.length > 20) {
    labels.shift();
    hrDataset.shift();
    spo2Dataset.shift();
  }

  vitalsChart.update('none'); // Update tanpa animasi berat
}

// Penambahan Baris Riwayat
function addHistoryRow(item) {
  state.vitalsHistory.unshift(item);
  if (state.vitalsHistory.length > 50) state.vitalsHistory.pop();

  const emptyRow = el.historyTbody.querySelector('.text-muted');
  if (emptyRow) emptyRow.remove();

  const tr = document.createElement('tr');
  const hrColor = (typeof item.heart_rate_bpm === 'number' && item.heart_rate_bpm >= 60 && item.heart_rate_bpm <= 100) ? '#10b981' : '#f59e0b';
  const spo2Color = (typeof item.spo2_percent === 'number' && item.spo2_percent >= 95) ? '#10b981' : '#f59e0b';

  tr.innerHTML = `
    <td><code>${item.time}</code></td>
    <td><code>${item.session_id ? item.session_id.substring(0, 16) + '...' : '-'}</code></td>
    <td><strong style="color: #22d3ee;">${item.patient_id}</strong></td>
    <td style="color: ${hrColor}; font-weight: bold;">${item.heart_rate_bpm} BPM</td>
    <td style="color: ${spo2Color}; font-weight: bold;">${item.spo2_percent} %</td>
    <td>${item.finger_detected ? '<span class="badge active" style="font-size:0.7rem;">Terdeteksi</span>' : '<span class="badge" style="font-size:0.7rem;">Lepas</span>'}</td>
    <td>${item.hr_valid && item.spo2_valid ? '<span style="color: #10b981;"><i class="fa-solid fa-check"></i> Valid</span>' : '<span style="color: #f59e0b;"><i class="fa-solid fa-clock"></i> Estimasi</span>'}</td>
  `;

  el.historyTbody.insertBefore(tr, el.historyTbody.firstChild);
}

// Hitung Mundur & Progress Bar Sesi
function startCountdown(durationSeconds) {
  state.sessionDuration = durationSeconds;
  state.sessionStartTime = Date.now();
  if (state.timerInterval) clearInterval(state.timerInterval);

  el.sessionProgressWrapper.style.display = 'block';
  el.sessionCountdown.classList.add('countdown-active');

  const updateTick = () => {
    const elapsed = (Date.now() - state.sessionStartTime) / 1000;
    const remaining = Math.max(0, Math.ceil(state.sessionDuration - elapsed));
    const percent = Math.min(100, Math.max(0, (elapsed / state.sessionDuration) * 100));

    el.sessionCountdown.textContent = `${remaining}s tersisa`;
    el.sessionProgressFill.style.width = `${percent}%`;
    el.sessionProgressPercent.textContent = `${Math.round(percent)}%`;

    if (remaining <= 0) {
      clearInterval(state.timerInterval);
      state.timerInterval = null;
      el.sessionCountdown.textContent = 'Menghitung rata-rata...';
    }
  };

  updateTick();
  state.timerInterval = setInterval(updateTick, 200);
}

function stopCountdown() {
  if (state.timerInterval) {
    clearInterval(state.timerInterval);
    state.timerInterval = null;
  }
  el.sessionProgressWrapper.style.display = 'none';
  el.sessionCountdown.classList.remove('countdown-active');
  el.sessionCountdown.textContent = 'Standby';
  el.sessionProgressFill.style.width = '0%';
  el.sessionProgressPercent.textContent = '0%';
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
  if (vitalsChart) {
    vitalsChart.data.labels = [];
    vitalsChart.data.datasets[0].data = [];
    vitalsChart.data.datasets[1].data = [];
    vitalsChart.update('none');
  }
}

// Pembaruan Sesi di UI
function updateSessionUI(session) {
  if (session && session.status === 'authorized') {
    const isNewSession = !state.activeSession || state.activeSession.session_id !== session.session_id;
    state.activeSession = session;
    if (isNewSession) {
      resetSessionMetrics();
    }
    el.sessionBadge.className = 'badge active';
    el.sessionBadge.textContent = 'MENGAMBIL DATA';
    el.btnStart.disabled = true;
    el.btnStop.disabled = false;

    el.currentSessionId.textContent = session.session_id;
    el.currentPatientName.textContent = session.patient_id;
    el.esp32DetailMsg.textContent = `Perintah dikirim ke ESP32 [${session.device_id || 'device01'}]. Mengumpulkan data telemetri (${session.duration_seconds || 30}s)...`;
    startCountdown(session.duration_seconds || 30);
  } else {
    state.activeSession = null;
    el.sessionBadge.className = 'badge';
    el.sessionBadge.textContent = 'STANDBY';
    el.btnStart.disabled = false;
    el.btnStop.disabled = true;

    el.currentSessionId.textContent = '-';
    el.currentPatientName.textContent = '-';
    el.esp32DetailMsg.textContent = 'Perangkat standby. Klik tombol untuk mulai mengambil data.';
    stopCountdown();
  }
}

// Penanganan Ketika Sesi Selesai & Rata-Rata Telah Dihitung
function handleSessionCompleted(summary) {
  stopCountdown();
  updateSessionUI(null);

  if (summary) {
    // Tampilkan hasil rata-rata akhir pada kartu utama dashboard
    if (typeof summary.avg_heart_rate === 'number') {
      el.hrValue.textContent = summary.avg_heart_rate;
      el.hrAvg.textContent = `${summary.avg_heart_rate} BPM`;
      if (summary.min_heart_rate) el.hrMin.textContent = `${summary.min_heart_rate} BPM`;
      if (summary.max_heart_rate) el.hrMax.textContent = `${summary.max_heart_rate} BPM`;
      el.hrValidBadge.className = 'validity-badge valid';
      el.hrValidBadge.textContent = `Rata-Rata (${summary.duration_seconds || 30}s)`;
    }
    if (typeof summary.avg_spo2 === 'number') {
      el.spo2Value.textContent = summary.avg_spo2;
      el.spo2Avg.textContent = `${summary.avg_spo2}%`;
      el.spo2ValidBadge.className = 'validity-badge valid';
      el.spo2ValidBadge.textContent = `Rata-Rata (${summary.duration_seconds || 30}s)`;
    }
    el.esp32DetailMsg.textContent = `Sesi selesai (${summary.total_samples || 0} sampel). Rata-rata: ${summary.avg_heart_rate ?? '--'} BPM | SpO2: ${summary.avg_spo2 ?? '--'}%`;

    showSummaryModal(summary);
  }

  loadSessionsHistory();
}

// Tampilkan Modal Ringkasan Rata-Rata
function showSummaryModal(s) {
  el.summaryModal.style.display = 'flex';
  el.summaryMetaText.textContent = `Pemeriksaan selesai pada pasien ${s.patient_id} selama ${s.duration_seconds || 30} detik`;

  el.summaryAvgHr.textContent = (typeof s.avg_heart_rate === 'number') ? s.avg_heart_rate : '--';
  el.summaryHrRange.textContent = (s.min_heart_rate && s.max_heart_rate) ? `${s.min_heart_rate} - ${s.max_heart_rate} BPM` : 'Stabil';

  el.summaryAvgSpo2.textContent = (typeof s.avg_spo2 === 'number') ? s.avg_spo2 : '--';
  if (s.avg_spo2 >= 95) {
    el.summarySpo2Status.innerHTML = '<span style="color:#10b981;">Optimal (&ge;95%)</span>';
  } else if (s.avg_spo2 >= 90) {
    el.summarySpo2Status.innerHTML = '<span style="color:#f59e0b;">Waspada (90-94%)</span>';
  } else if (s.avg_spo2 > 0) {
    el.summarySpo2Status.innerHTML = '<span style="color:#ef4444;">Hipoksia (<90%)</span>';
  } else {
    el.summarySpo2Status.textContent = 'Belum terukur';
  }

  el.summaryDuration.textContent = `${s.duration_seconds || 30} Detik`;
  el.summarySamples.textContent = `${s.total_samples || 0} paket data`;

  el.summaryDiagnosisTitle.textContent = s.diagnosis || 'Pemeriksaan Selesai';
  if (s.avg_heart_rate && s.avg_spo2) {
    el.summaryDiagnosisDesc.textContent = `Berdasarkan ${s.total_samples} sampel data valid selama ${s.duration_seconds || 30} detik, denyut nadi rata-rata tercatat ${s.avg_heart_rate} BPM dan saturasi oksigen darah rata-rata ${s.avg_spo2}%.`;
  } else {
    el.summaryDiagnosisDesc.textContent = 'Sensor tidak mendeteksi cukup kontak jari selama durasi pemeriksaan berlangsung.';
  }
}

// Tutup Modal Ringkasan
el.btnCloseSummaryModal.addEventListener('click', () => {
  el.summaryModal.style.display = 'none';
});
el.btnDoneSummary.addEventListener('click', () => {
  el.summaryModal.style.display = 'none';
});
el.summaryModal.addEventListener('click', (e) => {
  if (e.target === el.summaryModal) {
    el.summaryModal.style.display = 'none';
  }
});

// Ganti Tampilan Tab Riwayat
el.tabBtnSessions.addEventListener('click', () => {
  el.tabBtnSessions.classList.add('active');
  el.tabBtnRaw.classList.remove('active');
  el.viewSessionsTable.style.display = 'block';
  el.viewRawTable.style.display = 'none';
});

el.tabBtnRaw.addEventListener('click', () => {
  el.tabBtnRaw.classList.add('active');
  el.tabBtnSessions.classList.remove('active');
  el.viewRawTable.style.display = 'block';
  el.viewSessionsTable.style.display = 'none';
});

// Update Label Tombol Mulai saat Durasi Dipilih
el.durationSelect.addEventListener('change', () => {
  const dur = el.durationSelect.value;
  el.btnStart.innerHTML = `<i class="fa-solid fa-play"></i> Mulai Pengambilan Data (${dur}s)`;
});

// Muat Riwayat Rata-Rata Sesi dari Database
async function loadSessionsHistory() {
  try {
    const res = await authFetch('/api/sessions/history');
    const data = await res.json();
    if (data.success && Array.isArray(data.sessions)) {
      renderSessionsHistory(data.sessions);
    }
  } catch (err) {
    console.warn('Gagal memuat riwayat sesi:', err.message);
  }
}

function renderSessionsHistory(sessions) {
  if (sessions.length === 0) {
    el.sessionsHistoryTbody.innerHTML = `<tr><td colspan="8" class="text-center text-muted">Belum ada riwayat sesi pengukuran yang selesai.</td></tr>`;
    return;
  }

  el.sessionsHistoryTbody.innerHTML = '';
  sessions.forEach(s => {
    const tr = document.createElement('tr');
    const timeStr = s.ended_at ? new Date(s.ended_at).toLocaleTimeString('id-ID') : (s.started_at ? new Date(s.started_at).toLocaleTimeString('id-ID') : '-');
    const avgBpmStr = (typeof s.avg_heart_rate === 'number') ? `${s.avg_heart_rate} BPM` : '-';
    const avgSpo2Str = (typeof s.avg_spo2 === 'number') ? `${s.avg_spo2}%` : '-';

    const bpmColor = (s.avg_heart_rate >= 60 && s.avg_heart_rate <= 100) ? '#10b981' : '#f59e0b';
    const spo2Color = (s.avg_spo2 >= 95) ? '#10b981' : '#f59e0b';

    tr.innerHTML = `
      <td><code>${timeStr}</code></td>
      <td><code>${s.session_id ? s.session_id.substring(0, 16) + '...' : '-'}</code></td>
      <td><strong style="color: #22d3ee;">${s.patient_id}</strong></td>
      <td><span class="badge" style="font-size:0.7rem;">${s.duration_seconds || 30}s</span></td>
      <td style="color: ${bpmColor}; font-weight: bold;">${avgBpmStr}</td>
      <td style="color: ${spo2Color}; font-weight: bold;">${avgSpo2Str}</td>
      <td>${s.total_samples || 0}</td>
      <td><span class="table-role-badge badge-operator" style="font-size:0.7rem;">${s.diagnosis || s.status}</span></td>
    `;
    el.sessionsHistoryTbody.appendChild(tr);
  });
}

// Muat Daftar Pasien dari Database
async function loadPatients() {
  try {
    const res = await authFetch('/api/patients');
    const data = await res.json();
    if (data.success && Array.isArray(data.patients)) {
      el.patientSelect.innerHTML = '';
      data.patients.forEach(p => {
        const opt = document.createElement('option');
        opt.value = p.patient_id;
        opt.textContent = `${p.patient_id} — ${p.display_name} (Lahir: ${p.birth_year || '-'})`;
        el.patientSelect.appendChild(opt);
      });
    }
  } catch (err) {
    console.warn('Gagal memuat pasien:', err.message);
  }
}

// Muat Riwayat Pengukuran Database Awal
async function loadInitialMeasurements() {
  try {
    const res = await authFetch('/api/measurements?limit=15');
    const data = await res.json();
    if (data.success && Array.isArray(data.measurements) && data.measurements.length > 0) {
      el.historyTbody.innerHTML = '';
      data.measurements.reverse().forEach(m => {
        const timeStr = m.measured_at ? new Date(m.measured_at).toLocaleTimeString('id-ID') : '-';
        addHistoryRow({
          time: timeStr,
          session_id: m.session_id,
          patient_id: m.patient_id,
          heart_rate_bpm: m.heart_rate_bpm || '-',
          spo2_percent: m.spo2_percent || '-',
          finger_detected: m.finger_detected,
          hr_valid: m.hr_valid,
          spo2_valid: m.spo2_valid
        });
      });
    }
  } catch (err) {
    console.warn('Gagal memuat riwayat pengukuran:', err.message);
  }
}

// Event Listeners Kontrol Sesi
el.btnStart.addEventListener('click', async () => {
  const patientId = el.patientSelect.value;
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
      alert('Gagal memulai sesi: ' + (data.error || 'Unknown error'));
    }
  } catch (e) {
    if (e.message !== 'Unauthorized') {
      alert('Gagal menghubungi backend: ' + e.message);
    }
  }
});

el.btnStop.addEventListener('click', async () => {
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
    console.error(e);
  }
});

// Event Listener Simulator Switch
el.simToggle.addEventListener('change', async (e) => {
  const enabled = e.target.checked;
  try {
    await authFetch('/api/simulator/toggle', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled })
    });
  } catch (err) {
    console.error(err);
  }
});

// Tombol Muat Ulang Riwayat
el.btnRefreshHistory.addEventListener('click', () => {
  loadSessionsHistory();
  loadInitialMeasurements();
});

// Bersihkan Grafik
el.btnClearChart.addEventListener('click', () => {
  if (vitalsChart) {
    vitalsChart.data.labels = [];
    vitalsChart.data.datasets[0].data = [];
    vitalsChart.data.datasets[1].data = [];
    vitalsChart.update();
  }
});

// Export CSV
el.btnExportCsv.addEventListener('click', () => {
  if (state.vitalsHistory.length === 0) {
    alert('Belum ada data pengukuran untuk diunduh.');
    return;
  }
  let csv = 'Waktu,ID_Sesi,ID_Pasien,Heart_Rate_BPM,SpO2_Percent,Jari_Terdeteksi,Valid\n';
  state.vitalsHistory.forEach(r => {
    csv += `"${r.time}","${r.session_id}","${r.patient_id}",${r.heart_rate_bpm},${r.spo2_percent},${r.finger_detected},${r.hr_valid && r.spo2_valid}\n`;
  });

  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `vitals_measurement_${Date.now()}.csv`;
  a.click();
  URL.revokeObjectURL(url);
});

// Inisialisasi saat Halaman Dimuat
window.addEventListener('DOMContentLoaded', () => {
  checkAuth();
});
