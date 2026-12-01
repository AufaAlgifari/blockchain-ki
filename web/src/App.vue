<template>
  <div class="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
    <!-- Navbar -->
    <header class="border-b border-slate-800 bg-slate-900/80 backdrop-blur sticky top-0 z-20">
      <div class="max-w-6xl mx-auto px-4 py-3 flex flex-wrap items-center justify-between gap-3">
        <div class="flex items-center gap-3">
          <div class="w-9 h-9 rounded-lg bg-indigo-600 flex items-center justify-center font-bold text-white shadow">
            SC
          </div>
          <div>
            <h1 class="font-bold text-lg leading-tight">SertiChain</h1>
            <p class="text-xs text-slate-400">Verifikasi Sertifikat Digital Anti-Pemalsuan (PoA Blockchain)</p>
          </div>
        </div>

        <nav class="flex flex-wrap items-center gap-2 text-sm">
          <button @click="tab = 'verify'" :class="navCls('verify')">Verifikasi Publik</button>
          <button v-if="user" @click="tab = 'certs'; loadCerts()" :class="navCls('certs')">Sertifikat</button>
          <button v-if="user" @click="tab = 'explorer'; loadChain()" :class="navCls('explorer')">Block Explorer</button>
          <button v-if="user?.role === 'SUPER_ADMIN'" @click="tab = 'admin'; loadAdmin()" :class="navCls('admin')">Admin & Keamanan</button>
          <button v-if="!user" @click="tab = 'login'" :class="navCls('login')">Login</button>
          <div v-if="user" class="flex items-center gap-2 pl-2 border-l border-slate-700">
            <span class="text-xs px-2 py-1 rounded bg-slate-800 text-indigo-300 font-medium">
              {{ user.name }} ({{ user.role }})
            </span>
            <button @click="logout" class="text-xs px-2.5 py-1 rounded bg-rose-600/20 text-rose-300 hover:bg-rose-600/30">
              Keluar
            </button>
          </div>
        </nav>
      </div>
    </header>

    <main class="flex-1 max-w-6xl w-full mx-auto px-4 py-6">
      <!-- Alert Toast -->
      <div v-if="toast.msg" :class="toast.err ? 'bg-rose-950/80 border-rose-700 text-rose-200' : 'bg-emerald-950/80 border-emerald-700 text-emerald-200'"
        class="mb-5 p-3.5 rounded-lg border text-sm flex items-center justify-between">
        <span>{{ toast.msg }}</span>
        <button @click="toast.msg = ''" class="text-xs opacity-75 hover:opacity-100">Tutup</button>
      </div>

      <!-- TAB: PUBLIC VERIFY -->
      <section v-if="tab === 'verify'" class="max-w-2xl mx-auto space-y-6">
        <div class="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-lg">
          <h2 class="text-xl font-semibold mb-1">Verifikasi Keaslian Sertifikat</h2>
          <p class="text-sm text-slate-400 mb-4">Masukkan kode sertifikat atau pindai QR Code untuk memverifikasi integritas data terhadap blockchain.</p>
          <form @submit.prevent="verifyCert" class="flex gap-2">
            <input v-model="verifyCode" type="text" placeholder="Contoh: CERT-2026-000001-XXXX"
              class="flex-1 bg-slate-950 border border-slate-700 rounded-lg px-3.5 py-2.5 text-sm focus:outline-none focus:border-indigo-500" />
            <button type="submit" :disabled="loading"
              class="px-5 py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 font-medium text-sm disabled:opacity-50">
              {{ loading ? 'Memeriksa...' : 'Verifikasi' }}
            </button>
          </form>
        </div>

        <div v-if="verifyResult" class="bg-slate-900 border rounded-xl p-6 space-y-4" :class="verifyBorderCls(verifyResult.status)">
          <div class="flex items-center justify-between">
            <span class="text-xs uppercase tracking-wider text-slate-400">Hasil Verifikasi</span>
            <span class="px-3 py-1 rounded-full text-xs font-bold" :class="verifyBadgeCls(verifyResult.status)">
              {{ verifyResult.status }}
            </span>
          </div>
          <p class="text-sm text-slate-200">{{ verifyResult.message }}</p>

          <div v-if="verifyResult.certificate" class="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2 border-t border-slate-800 text-sm">
            <div><span class="text-slate-400 block text-xs">Kode Sertifikat</span>{{ verifyResult.certificate.cert_code }}</div>
            <div><span class="text-slate-400 block text-xs">Pemegang (Masked)</span>{{ verifyResult.certificate.holder_name }}</div>
            <div><span class="text-slate-400 block text-xs">Judul</span>{{ verifyResult.certificate.title }}</div>
            <div><span class="text-slate-400 block text-xs">Penerbit</span>{{ verifyResult.certificate.issuer }}</div>
            <div><span class="text-slate-400 block text-xs">Tanggal Terbit</span>{{ verifyResult.certificate.issue_date }}</div>
          </div>

          <div v-if="verifyResult.blockchain_proof" class="bg-slate-950 rounded-lg p-3.5 border border-slate-800 text-xs space-y-1 font-mono">
            <div class="text-indigo-400 font-sans font-semibold mb-1">Bukti Blockchain (On-Chain Proof)</div>
            <div>Block Index : #{{ verifyResult.blockchain_proof.block_index }}</div>
            <div class="truncate">Block Hash  : {{ verifyResult.blockchain_proof.block_hash }}</div>
            <div class="truncate">Tx ID       : {{ verifyResult.blockchain_proof.tx_id }}</div>
            <div>Timestamp   : {{ verifyResult.blockchain_proof.timestamp }}</div>
            <div>Hash Match  : <span :class="verifyResult.blockchain_proof.hash_match ? 'text-emerald-400' : 'text-rose-400'">{{ verifyResult.blockchain_proof.hash_match }}</span></div>
            <div>Chain Valid : <span :class="verifyResult.blockchain_proof.chain_valid ? 'text-emerald-400' : 'text-rose-400'">{{ verifyResult.blockchain_proof.chain_valid }}</span></div>
          </div>
        </div>
      </section>

      <!-- TAB: LOGIN / REGISTER -->
      <section v-if="tab === 'login'" class="max-w-md mx-auto bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5">
        <div class="flex gap-2 border-b border-slate-800 pb-3">
          <button @click="authMode = 'login'" :class="authMode === 'login' ? 'text-indigo-400 font-semibold' : 'text-slate-400'" class="text-sm">Login</button>
          <span class="text-slate-700">|</span>
          <button @click="authMode = 'register'" :class="authMode === 'register' ? 'text-indigo-400 font-semibold' : 'text-slate-400'" class="text-sm">Registrasi Holder</button>
        </div>

        <form v-if="authMode === 'login'" @submit.prevent="login" class="space-y-3">
          <div>
            <label class="text-xs text-slate-400">Email</label>
            <input v-model="loginForm.email" type="email" required class="w-full mt-1 bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm" />
          </div>
          <div>
            <label class="text-xs text-slate-400">Password</label>
            <input v-model="loginForm.password" type="password" required class="w-full mt-1 bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm" />
          </div>
          <button type="submit" class="w-full py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-sm font-medium">Masuk</button>

          <div class="pt-3 border-t border-slate-800">
            <p class="text-xs text-slate-400 mb-2">Akun Demo Cepat:</p>
            <div class="grid grid-cols-3 gap-2 text-xs">
              <button type="button" @click="fillDemo('admin@sertichain.ac.id', 'Admin@SertiChain2026!')" class="py-1.5 px-2 rounded bg-slate-800 hover:bg-slate-700">Super Admin</button>
              <button type="button" @click="fillDemo('issuer@unsoed.ac.id', 'Issuer@SertiChain2026!')" class="py-1.5 px-2 rounded bg-slate-800 hover:bg-slate-700">Penerbit</button>
              <button type="button" @click="fillDemo('aufa@student.unsoed.ac.id', 'Holder@SertiChain2026!')" class="py-1.5 px-2 rounded bg-slate-800 hover:bg-slate-700">Holder</button>
            </div>
          </div>
        </form>

        <form v-else @submit.prevent="register" class="space-y-3">
          <div>
            <label class="text-xs text-slate-400">Nama Lengkap</label>
            <input v-model="regForm.name" type="text" required class="w-full mt-1 bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm" />
          </div>
          <div>
            <label class="text-xs text-slate-400">Email</label>
            <input v-model="regForm.email" type="email" required class="w-full mt-1 bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm" />
          </div>
          <div>
            <label class="text-xs text-slate-400">Password (min 8 karakter)</label>
            <input v-model="regForm.password" type="password" minlength="8" required class="w-full mt-1 bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm" />
          </div>
          <button type="submit" class="w-full py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-sm font-medium">Daftar</button>
        </form>
      </section>

      <!-- TAB: CERTIFICATES -->
      <section v-if="tab === 'certs' && user" class="space-y-6">
        <!-- Issue Form (ISSUER only) -->
        <div v-if="user.role === 'ISSUER'" class="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h2 class="text-lg font-semibold mb-3">Terbitkan Sertifikat Baru</h2>
          <form @submit.prevent="issueCert" class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-sm">
            <input v-model="issueForm.holder_name" placeholder="Nama Pemegang (mis. Aufa)" required class="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2" />
            <input v-model="issueForm.holder_identifier" placeholder="NIM / NIK (mis. H1D024042)" required class="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2" />
            <input v-model="issueForm.holder_email" type="email" placeholder="Email Pemegang" required class="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2" />
            <input v-model="issueForm.title" placeholder="Judul Sertifikat" required class="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 sm:col-span-2" />
            <input v-model="issueForm.issue_date" type="date" required class="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2" />
            <button type="submit" class="sm:col-span-2 lg:col-span-3 py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 font-medium">
              Terbitkan & Catat ke Blockchain
            </button>
          </form>
        </div>

        <!-- Cert List -->
        <div class="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <div class="flex items-center justify-between mb-4">
            <h2 class="text-lg font-semibold">Daftar Sertifikat</h2>
            <button @click="loadCerts" class="text-xs px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700">Refresh</button>
          </div>
          <div v-if="certs.length === 0" class="text-sm text-slate-400">Belum ada sertifikat.</div>
          <div v-else class="space-y-3">
            <div v-for="c in certs" :key="c.id" class="p-4 rounded-lg bg-slate-950 border border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-3">
              <div class="space-y-1">
                <div class="flex items-center gap-2">
                  <span class="font-mono text-xs text-indigo-400">{{ c.cert_code }}</span>
                  <span class="text-xs px-2 py-0.5 rounded font-semibold" :class="c.status === 'REVOKED' ? 'bg-rose-900/60 text-rose-300' : 'bg-emerald-900/60 text-emerald-300'">
                    {{ c.status }}
                  </span>
                </div>
                <div class="font-medium">{{ c.title }}</div>
                <div class="text-xs text-slate-400">
                  Pemegang: {{ c.payload?.holder_name || '-' }} ({{ c.payload?.holder_identifier || '-' }}) · Penerbit: {{ c.organization }} · Blok #{{ c.block_index }}
                </div>
              </div>
              <div class="flex flex-wrap gap-2 text-xs">
                <button @click="quickVerify(c.cert_code)" class="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700">Verifikasi</button>
                <button @click="showQR(c.cert_code)" class="px-3 py-1.5 rounded bg-indigo-600/20 text-indigo-300 hover:bg-indigo-600/30">QR Code</button>
                <button @click="downloadPDF(c.id, c.cert_code)" class="px-3 py-1.5 rounded bg-emerald-600/20 text-emerald-300 hover:bg-emerald-600/30">Unduh PDF</button>
                <button v-if="user.role === 'ISSUER' && c.status !== 'REVOKED'" @click="revokeCert(c.id)" class="px-3 py-1.5 rounded bg-rose-600/20 text-rose-300 hover:bg-rose-600/30">Cabut</button>
              </div>
            </div>
          </div>
        </div>
      </section>

      <!-- TAB: BLOCK EXPLORER -->
      <section v-if="tab === 'explorer' && user" class="space-y-6">
        <div v-if="chainSummary" class="grid grid-cols-2 sm:grid-cols-4 gap-3">
          <div class="bg-slate-900 border border-slate-800 rounded-xl p-4">
            <div class="text-xs text-slate-400">Total Blok</div>
            <div class="text-2xl font-bold">{{ chainSummary.block_count }}</div>
          </div>
          <div class="bg-slate-900 border border-slate-800 rounded-xl p-4">
            <div class="text-xs text-slate-400">Total Transaksi</div>
            <div class="text-2xl font-bold">{{ chainSummary.tx_count }}</div>
          </div>
          <div class="bg-slate-900 border border-slate-800 rounded-xl p-4">
            <div class="text-xs text-slate-400">Authority Nodes</div>
            <div class="text-2xl font-bold">{{ chainSummary.authorities }} (PoA)</div>
          </div>
          <div class="bg-slate-900 border border-slate-800 rounded-xl p-4">
            <div class="text-xs text-slate-400">Latest Hash</div>
            <div class="text-xs font-mono truncate mt-2 text-indigo-300">{{ chainSummary.latest_hash }}</div>
          </div>
        </div>

        <div class="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
          <h2 class="text-lg font-semibold">Daftar Blok</h2>
          <div v-for="b in blocks" :key="b.index" class="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-2 text-xs font-mono">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <span class="text-sm font-sans font-bold text-indigo-400">Block #{{ b.index }} <span v-if="b.index === 0">(Genesis)</span></span>
              <span class="text-slate-400">Validator: {{ b.validator }} · {{ b.timestamp }}</span>
            </div>
            <div class="truncate">Hash      : {{ b.hash }}</div>
            <div class="truncate">PrevHash  : {{ b.prev_hash }}</div>
            <div class="truncate">MerkleRoot: {{ b.merkle_root }}</div>
            <div v-if="b.transactions?.length" class="pt-2 border-t border-slate-800 space-y-1">
              <div class="text-slate-400 font-sans">Transaksi ({{ b.transactions.length }}):</div>
              <div v-for="tx in b.transactions" :key="tx.tx_id" class="pl-3 border-l-2 border-indigo-600/50 py-1">
                <div><span class="text-emerald-400">[{{ tx.type }}]</span> {{ tx.cert_id }} · Issuer: {{ tx.issuer_id }}</div>
                <div class="truncate text-slate-400">TxID: {{ tx.tx_id }}</div>
              </div>
            </div>
          </div>
        </div>
      </section>

      <!-- TAB: ADMIN & SECURITY -->
      <section v-if="tab === 'admin' && user?.role === 'SUPER_ADMIN'" class="space-y-6">
        <!-- Chain Validation + Tamper Demo -->
        <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div class="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
            <h2 class="text-lg font-semibold">Validasi Integritas Rantai Blok</h2>
            <p class="text-xs text-slate-400">Memeriksa hash chain, block hash, Merkle root, dan signature validator pada seluruh blok.</p>
            <button @click="validateChain" class="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-sm font-medium">
              Jalankan ValidateChain()
            </button>
            <div v-if="validationReport" class="p-3 rounded-lg text-xs border" :class="validationReport.valid ? 'bg-emerald-950/60 border-emerald-700 text-emerald-200' : 'bg-rose-950/60 border-rose-700 text-rose-200'">
              <div>Status: <strong>{{ validationReport.valid ? 'VALID' : 'INVALID' }}</strong> ({{ validationReport.block_count }} blok)</div>
              <div v-if="validationReport.error_message">Error: {{ validationReport.error_message }}</div>
            </div>
          </div>

          <div class="bg-slate-900 border border-rose-900/50 rounded-xl p-5 space-y-3">
            <h2 class="text-lg font-semibold text-rose-300">Simulasi Serangan (Demo Tampering)</h2>
            <p class="text-xs text-slate-400">Untuk demonstrasi deteksi manipulasi data (ST-01 & ST-02).</p>
            <div class="flex gap-2">
              <input v-model="tamperCertCode" placeholder="Kode sertifikat (ST-01)" class="flex-1 bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-xs" />
              <button @click="tamperDB" class="px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-xs font-medium">Tamper DB</button>
            </div>
            <div class="flex gap-2">
              <input v-model.number="tamperBlockIdx" type="number" min="1" placeholder="Index blok (ST-02)" class="flex-1 bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-xs" />
              <button @click="tamperBlock" class="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-xs font-medium">Tamper Blok</button>
            </div>
          </div>
        </div>

        <!-- Register Issuer -->
        <div class="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
          <h2 class="text-lg font-semibold">Kelola Penerbit</h2>
          <form @submit.prevent="createIssuer" class="grid grid-cols-1 sm:grid-cols-3 gap-2 text-sm">
            <input v-model="issuerForm.name" placeholder="Nama Operator" required class="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2" />
            <input v-model="issuerForm.email" type="email" placeholder="Email Operator" required class="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2" />
            <input v-model="issuerForm.password" type="password" placeholder="Password (min 8)" required class="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2" />
            <input v-model="issuerForm.issuer_code" placeholder="Kode (mis. ISS-LAB-01)" required class="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2" />
            <input v-model="issuerForm.organization" placeholder="Nama Lembaga" required class="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2" />
            <button type="submit" class="rounded-lg bg-indigo-600 hover:bg-indigo-500 font-medium">Daftarkan Penerbit</button>
          </form>
          <div class="space-y-2 pt-2">
            <div v-for="iss in issuers" :key="iss.id" class="p-3 rounded bg-slate-950 border border-slate-800 flex items-center justify-between text-xs">
              <div>
                <span class="font-bold text-indigo-300">{{ iss.issuer_code }}</span> — {{ iss.organization }}
                <span :class="iss.is_active ? 'text-emerald-400' : 'text-rose-400'" class="ml-2">[{{ iss.is_active ? 'Aktif' : 'Nonaktif' }}]</span>
              </div>
              <button v-if="iss.is_active" @click="deactivateIssuer(iss.id)" class="px-2.5 py-1 rounded bg-rose-600/20 text-rose-300">Nonaktifkan</button>
            </div>
          </div>
        </div>

        <!-- Audit Logs -->
        <div class="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h2 class="text-lg font-semibold mb-3">Audit Log Ter-Hash</h2>
          <div class="max-h-72 overflow-y-auto space-y-1.5 text-xs font-mono">
            <div v-for="log in auditLogs" :key="log.id" class="p-2 rounded bg-slate-950 border border-slate-800 flex flex-wrap justify-between gap-2">
              <div><span class="text-indigo-400">[{{ log.action }}]</span> {{ log.details }}</div>
              <div class="text-slate-500">{{ log.ip_address }} · {{ log.created_at }}</div>
            </div>
          </div>
        </div>
      </section>
    </main>

    <!-- QR Modal -->
    <div v-if="qrModal.open" class="fixed inset-0 bg-black/70 flex items-center justify-center z-50 p-4" @click.self="qrModal.open = false">
      <div class="bg-slate-900 border border-slate-700 rounded-xl p-6 max-w-sm w-full text-center space-y-4">
        <h3 class="font-semibold">QR Verifikasi Sertifikat</h3>
        <img :src="qrModal.dataUrl" alt="QR Code" class="mx-auto rounded-lg bg-white p-2 w-52 h-52" />
        <p class="text-xs font-mono text-indigo-300 break-all">{{ qrModal.url }}</p>
        <button @click="qrModal.open = false" class="w-full py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-sm">Tutup</button>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import QRCode from 'qrcode'

const API = '/api/v1'
const tab = ref('verify')
const authMode = ref('login')
const loading = ref(false)
const toast = ref({ msg: '', err: false })

const token = ref(localStorage.getItem('sc_token') || '')
const refreshToken = ref(localStorage.getItem('sc_refresh') || '')
const user = ref(JSON.parse(localStorage.getItem('sc_user') || 'null'))

const verifyCode = ref('')
const verifyResult = ref(null)

const loginForm = ref({ email: '', password: '' })
const regForm = ref({ name: '', email: '', password: '' })
const issueForm = ref({
  holder_name: '',
  holder_identifier: '',
  holder_email: '',
  title: '',
  issue_date: new Date().toISOString().slice(0, 10),
})
const issuerForm = ref({ name: '', email: '', password: '', issuer_code: '', organization: '' })

const certs = ref([])
const chainSummary = ref(null)
const blocks = ref([])
const issuers = ref([])
const auditLogs = ref([])
const validationReport = ref(null)
const tamperCertCode = ref('')
const tamperBlockIdx = ref(1)
const qrModal = ref({ open: false, dataUrl: '', url: '' })

function notify(msg, err = false) {
  toast.value = { msg, err }
}

function navCls(name) {
  return tab.value === name
    ? 'px-3 py-1.5 rounded-lg bg-indigo-600 text-white font-medium'
    : 'px-3 py-1.5 rounded-lg text-slate-300 hover:bg-slate-800'
}

function verifyBorderCls(status) {
  if (status === 'VALID') return 'border-emerald-700'
  if (status === 'DICABUT') return 'border-amber-700'
  return 'border-rose-700'
}

function verifyBadgeCls(status) {
  if (status === 'VALID') return 'bg-emerald-600 text-white'
  if (status === 'DICABUT') return 'bg-amber-600 text-white'
  return 'bg-rose-600 text-white'
}

async function apiFetch(path, opts = {}) {
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) }
  if (token.value) headers.Authorization = `Bearer ${token.value}`
  const res = await fetch(API + path, { ...opts, headers })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.message || `HTTP ${res.status}`)
  return data
}

function fillDemo(email, password) {
  loginForm.value = { email, password }
}

async function login() {
  try {
    const res = await apiFetch('/auth/login', { method: 'POST', body: JSON.stringify(loginForm.value) })
    token.value = res.data.access_token
    refreshToken.value = res.data.refresh_token
    user.value = res.data.user
    localStorage.setItem('sc_token', token.value)
    localStorage.setItem('sc_refresh', refreshToken.value)
    localStorage.setItem('sc_user', JSON.stringify(user.value))
    notify(`Selamat datang, ${user.value.name}!`)
    tab.value = user.value.role === 'SUPER_ADMIN' ? 'admin' : 'certs'
    if (tab.value === 'certs') loadCerts()
    if (tab.value === 'admin') loadAdmin()
  } catch (e) {
    notify(e.message, true)
  }
}

async function register() {
  try {
    await apiFetch('/auth/register', { method: 'POST', body: JSON.stringify(regForm.value) })
    notify('Registrasi berhasil! Silakan login.')
    authMode.value = 'login'
  } catch (e) {
    notify(e.message, true)
  }
}

async function logout() {
  try {
    await apiFetch('/auth/logout', { method: 'POST', body: JSON.stringify({ refresh_token: refreshToken.value }) })
  } catch {}
  token.value = ''
  refreshToken.value = ''
  user.value = null
  localStorage.removeItem('sc_token')
  localStorage.removeItem('sc_refresh')
  localStorage.removeItem('sc_user')
  tab.value = 'verify'
}

async function verifyCert() {
  if (!verifyCode.value.trim()) return
  loading.value = true
  try {
    verifyResult.value = await apiFetch(`/verify/${encodeURIComponent(verifyCode.value.trim())}`)
  } catch (e) {
    notify(e.message, true)
  } finally {
    loading.value = false
  }
}

function quickVerify(code) {
  verifyCode.value = code
  tab.value = 'verify'
  verifyCert()
}

async function loadCerts() {
  try {
    const res = await apiFetch('/certificates')
    certs.value = res.data || []
  } catch (e) {
    notify(e.message, true)
  }
}

async function issueCert() {
  try {
    const res = await apiFetch('/certificates', { method: 'POST', body: JSON.stringify(issueForm.value) })
    notify(`Sertifikat ${res.data.cert_code} diterbitkan di Blok #${res.data.block_index}!`)
    issueForm.value.holder_name = ''
    issueForm.value.holder_identifier = ''
    issueForm.value.holder_email = ''
    issueForm.value.title = ''
    await loadCerts()
  } catch (e) {
    notify(e.message, true)
  }
}

async function revokeCert(id) {
  const reason = prompt('Alasan pencabutan sertifikat:', 'Kesalahan data penerbitan')
  if (!reason) return
  try {
    await apiFetch(`/certificates/${id}/revoke`, { method: 'POST', body: JSON.stringify({ reason }) })
    notify('Sertifikat berhasil dicabut dan dicatat ke blockchain.')
    await loadCerts()
  } catch (e) {
    notify(e.message, true)
  }
}

async function showQR(code) {
  const url = `${window.location.origin}/verify/${code}`
  qrModal.value = {
    open: true,
    url,
    dataUrl: await QRCode.toDataURL(url, { width: 256, margin: 1 }),
  }
}

async function downloadPDF(id, code) {
  try {
    const res = await fetch(`${API}/certificates/${id}/pdf`, {
      headers: { Authorization: `Bearer ${token.value}` },
    })
    if (!res.ok) throw new Error('Gagal mengunduh PDF')
    const blob = await res.blob()
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = `${code}.pdf`
    a.click()
  } catch (e) {
    notify(e.message, true)
  }
}

async function loadChain() {
  try {
    const [sum, blk] = await Promise.all([apiFetch('/chain'), apiFetch('/chain/blocks?limit=20')])
    chainSummary.value = sum.data
    blocks.value = blk.data.blocks || []
  } catch (e) {
    notify(e.message, true)
  }
}

async function loadAdmin() {
  try {
    const [iss, logs] = await Promise.all([apiFetch('/issuers'), apiFetch('/audit-logs')])
    issuers.value = iss.data || []
    auditLogs.value = logs.data || []
  } catch (e) {
    notify(e.message, true)
  }
}

async function createIssuer() {
  try {
    await apiFetch('/issuers', { method: 'POST', body: JSON.stringify(issuerForm.value) })
    notify('Penerbit baru berhasil didaftarkan on-chain!')
    issuerForm.value = { name: '', email: '', password: '', issuer_code: '', organization: '' }
    await loadAdmin()
  } catch (e) {
    notify(e.message, true)
  }
}

async function deactivateIssuer(id) {
  try {
    await apiFetch(`/issuers/${id}/deactivate`, { method: 'PATCH' })
    notify('Penerbit dinonaktifkan.')
    await loadAdmin()
  } catch (e) {
    notify(e.message, true)
  }
}

async function validateChain() {
  try {
    const res = await apiFetch('/chain/validate')
    validationReport.value = res.data
  } catch (e) {
    notify(e.message, true)
  }
}

async function tamperDB() {
  try {
    const res = await apiFetch('/demo/tamper', {
      method: 'POST',
      body: JSON.stringify({ target: 'db', cert_code: tamperCertCode.value }),
    })
    notify(res.message)
  } catch (e) {
    notify(e.message, true)
  }
}

async function tamperBlock() {
  try {
    const res = await apiFetch('/demo/tamper', {
      method: 'POST',
      body: JSON.stringify({ target: 'block', block_index: tamperBlockIdx.value }),
    })
    notify(res.message)
  } catch (e) {
    notify(e.message, true)
  }
}

onMounted(() => {
  const m = window.location.pathname.match(/^\/verify\/([^/]+)/)
  if (m) {
    verifyCode.value = decodeURIComponent(m[1])
    verifyCert()
  }
})
</script>
