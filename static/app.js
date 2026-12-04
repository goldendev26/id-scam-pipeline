(() => {
  "use strict";

  const PAGE_SIZE = 15;
  const REFILL_THRESHOLD = 6;
  const PRELOAD_AHEAD = 3;

  const I18N = {
    id: {
      pageTitle: "id-scam-pipeline — Dashboard",
      navDashboard: "Dashboard",
      navCollect: "Kumpulkan",
      navReview: "Review",
      navExport: "Ekspor & Lapor",
      portalLink: "Portal Target",
      portalTitle: "Buka portal target pelaporan",
      reviewerTitle: "Identitas reviewer aktif",
      guideBtn: "Panduan",
      refreshBtn: "Muat Ulang",
      logoutBtn: "Keluar",
      heroEyebrow: "Total Situs Terpantau",
      dashStartReview: "Mulai Review",
      btnExportShort: "Salin 20 Tautan",
      dashPipelineReady: "Pipeline Siap",
      dashPipelineRunning: "Pipeline Berjalan",
      recentBatchesTitle: "Aktivitas Batch Terbaru",
      recentBatchesSub: "Daftar batch ekspor terakhir beserta status pelaporannya",
      seeAllBtn: "Lihat Semua →",
      colBatch: "Batch",
      colDate: "Tanggal",
      colLinks: "Jumlah",
      colStatus: "Status",
      colAction: "Aksi",
      chartTitle: "Distribusi Status",
      chartSub: "Proporsi seluruh tautan di database",
      totalLabel: "Total",
      funnelTitle: "Alur Progres Pipeline",
      funnelSub: "Perbandingan setiap tahap dari masuk hingga lapor",
      btnReverifyShort: "Cek Ulang Siap Ekspor",
      pctOfTotal: "{p}% dari total",
      stNew: "Baru",
      stNewLower: "baru",
      stUnscored: "Belum Dinilai AI",
      stUnscoredLower: "belum dinilai",
      stAiScored: "Sudah Dinilai AI",
      stReadyReview: "Siap Review",
      stSkipped: "Dilewati",
      stReadyExport: "Siap Ekspor",
      stNotSubmitted: "Belum Dilaporkan",
      stSubmitted: "Sudah Dilaporkan",
      stClaimed: "Diklaim Pihak Lain",
      stDead: "Mati / Terblokir",
      stDropped: "Mati / Dilewati",
      autoPipelineTitle: "Pipeline Otomatis",
      autoStatusReady: "Siap menjalankan siklus otomatis (Cari Domain → Verifikasi → Nilai AI).",
      modeLabel: "Mode",
      modeReviewFirst: "Review Dulu",
      modeFullAuto: "Kirim Otomatis (AI)",
      intervalLabel: "Jeda",
      aiApiToggle: "AI API",
      runOnceBtn: "Jalankan 1x",
      startAutoBtn: "Mulai Otomatis",
      stopAutoBtn: "Hentikan Otomatis",
      manualToolsTitle: "Alat Manual",
      manualToolsSub: "Jalankan setiap tahap secara terpisah bila diperlukan",
      tool1Title: "1. Cari Domain Baru",
      tool1Desc: "Tangkap domain mencurigakan secara pasif ke status Baru.",
      tool1Badge: "Pasif",
      srcCtLogs: "CT Logs (Cloudflare + DigiCert)",
      srcFeeds: "Umpan Publik (OpenPhish + PhishingDB)",
      srcCrtsh: "crt.sh (7 hari terakhir)",
      maxLabel: "Maks",
      durationLabel: "Durasi",
      btnCollect: "Cari Domain Baru",
      tool2Title: "2. Tambah Tautan Manual",
      tool2Desc: "Normalisasi dan deduplikasi otomatis (1 tautan per baris).",
      tool2Badge: "1 / baris",
      ingestPlaceholder: "contoh-slot88.id\nhttps://pinjol-ilegal.com/daftar",
      btnIngest: "Masukkan ke Antrean",
      tool3Title: "3. Verifikasi Browser & Tangkapan Layar",
      tool3Desc: "Buka situs berstatus Baru di browser terisolasi dan ambil tangkapan layar.",
      batchSizeLabel: "Jumlah",
      urlUnit: "tautan",
      btnVerify: "Verifikasi & Ambil Gambar",
      btnReverify: "Cek Ulang Daftar Siap Ekspor",
      tool4Title: "4. Klasifikasi AI",
      tool4Desc: "Beri kategori, skor keyakinan, dan alasan singkat pada situs terverifikasi.",
      btnTriageApi: "Nilai via API",
      btnTriageExport: "Salin Prompt 30",
      triagePlaceholder: "Tempel JSON hasil klasifikasi dari web-chat AI...",
      btnTriageImport: "Impor Hasil AI",
      reviewQueueTitle: "Antrean Review",
      filterAll: "Semua",
      filterIllegal: "Ilegal",
      filterJudol: "Judol",
      filterUnscored: "Belum Dinilai",
      btnLoadMore: "Muat Lebih Banyak (+30)",
      loadingMore: "Memuat...",
      emptyQueueUnscored: "Tidak ada situs Belum Dinilai AI saat ini. Semua situs terverifikasi sudah dinilai AI.",
      goExportBtn: "Ke Ekspor & Lapor →",
      inspectorEmpty: "Pilih kartu di galeri atau buka tab Kumpulkan untuk mengambil situs baru.",
      zoomHint: "Klik untuk memperbesar gambar",
      metaStatus: "Status",
      metaUrl: "Tautan",
      metaFinal: "Tujuan",
      metaTitle: "Judul",
      metaAi: "Penilaian AI",
      metaLock: "Kunci",
      lockOpen: "Terbuka",
      noteLabel: "Catatan (tekan N lalu Enter)",
      notePlaceholder: "Alasan singkat maks 140 karakter...",
      btnApprove: "Setujui",
      btnApproveNote: "+ Catatan",
      btnSkip: "Lewati",
      approveHint: "Setujui memindahkan situs ke antrean Siap Ekspor di tab Ekspor & Lapor.",
      pageTextSummary: "Teks halaman",
      noSnippet: "(Tidak ada teks terekstrak)",
      noTitle: "Tanpa judul",
      noShot: "Tanpa tangkapan layar",
      noAiNote: "Belum ada catatan AI",
      scApprove: "Setujui",
      scNote: "Catatan",
      scSkip: "Lewati",
      scNav: "Navigasi",
      scClose: "Tutup",
      exportHeroTitle: "Ekspor Batch & Pelaporan",
      exportHeroDesc: "Tautan yang disetujui masuk ke daftar Siap Ekspor. Buat batch baru berisi 20 tautan, lalu salin atau kirim otomatis ke portal target.",
      btnExport: "Salin 20 Tautan Berikutnya",
      btnAutoSubmit: "Kirim Otomatis Batch",
      batchHistoryTitle: "Riwayat Batch",
      closeBtn: "Tutup",
      exportModalDesc: "Batch ini berstatus Belum Dilaporkan. Setelah dikirim di portal resmi, klik Tandai Sudah Dilaporkan.",
      markSubmittedBtn: "Tandai Sudah Dilaporkan",
      markClaimedBtn: "Diklaim Pihak Lain",
      copyClipboardBtn: "Salin ke Papan Klip",
      copyShortBtn: "Salin",
      autoSubmitShortBtn: "Kirim Otomatis",
      submittedShortBtn: "Dilaporkan",
      claimedShortBtn: "Diklaim",
      viewLinks: "Lihat {n} tautan",
      linkCount: "{n} tautan",
      batchCount: "{n} batch",
      batchCountFiltered: "{shown} dari {total} batch",
      emptyBatchAll: "Belum ada riwayat batch ekspor.",
      emptyBatchFilter: "Tidak ada batch yang cocok dengan filter ini.",
      emptyQueueAll: "Antrean review kosong. Buka tab Kumpulkan untuk mencari dan memverifikasi situs baru.",
      emptyQueueIllegal: "Semua {n} situs saat ini berkategori legal. Klik Semua untuk menampilkannya.",
      hiddenBenign: "{shown} tampil · {hidden} legal disembunyikan",
      helpModalTitle: "Panduan Alur Status & Pintasan",
      helpStep1: "1. Kumpulkan: Domain baru masuk sebagai Baru, diverifikasi browser menjadi Belum Dinilai AI (atau dibuang jika mati/terblokir), lalu diklasifikasi menjadi Sudah Dinilai AI.",
      helpStep2: "2. Review: Periksa tangkapan layar lalu tekan A/N untuk Setujui (masuk ke Siap Ekspor) atau X untuk Lewati.",
      helpStep3: "3. Ekspor & Lapor: Klik Salin 20 Tautan Berikutnya untuk membuat batch berstatus Belum Dilaporkan. Setelah dikirim ke portal, ubah status menjadi Sudah Dilaporkan atau Diklaim Pihak Lain.",
      helpShortcutsTitle: "Pintasan di Tab Review",
      toastStopped: "Mode otomatis dihentikan.",
      toastStarted: "Mode otomatis dimulai.",
      toastCopiedBatch: "Batch #{id} ({n} tautan) disalin ke papan klip.",
      toastCopiedClip: "Daftar tautan disalin ke papan klip.",
      toastNoApproved: "Belum ada tautan Siap Ekspor (Setujui situs dulu di tab Review).",
      toastNotePrompt: "Tulis catatan (maks 140 karakter), lalu tekan Enter untuk menyetujui.",
      btnMakeDossier: "Buat Dossier 303 (PDF + JSON)",
      dossierTitle: "Dossier Hackathon 303 (1 Domain = Metadata + JSON + PDF)",
      dossierSub: "Kumpulkan bukti pasif, analisis AI Netra, lalu unduh paket siap submit (cap 20 poin/klaster, jeda 5 menit).",
      cooldownReady: "Siap Submit",
      seedDomainLabel: "Seed Domain",
      catClaimLabel: "Kategori Klaim",
      teamNameLabel: "Nama Tim",
      contactEmailLabel: "Email Ketua",
      btnEnrichDossier: "Kumpulkan Bukti & Buat Dossier",
    },
    en: {
      pageTitle: "id-scam-pipeline — Dashboard",
      navDashboard: "Dashboard",
      navCollect: "Collect",
      navReview: "Review",
      navExport: "Export & Submit",
      portalLink: "Target Portal",
      portalTitle: "Open reporting target portal",
      reviewerTitle: "Active reviewer identity",
      guideBtn: "Guide",
      refreshBtn: "Refresh",
      logoutBtn: "Sign Out",
      heroEyebrow: "Total Tracked Sites",
      dashStartReview: "Start Review",
      btnExportShort: "Copy Next 20",
      dashPipelineReady: "Pipeline Ready",
      dashPipelineRunning: "Pipeline Running",
      recentBatchesTitle: "Recent Batch Activity",
      recentBatchesSub: "Latest exported batches and their submission status",
      seeAllBtn: "See All →",
      colBatch: "Batch",
      colDate: "Date",
      colLinks: "Links",
      colStatus: "Status",
      colAction: "Action",
      chartTitle: "Status Distribution",
      chartSub: "Share of all URLs across pipeline stages",
      totalLabel: "Total",
      funnelTitle: "Pipeline Progress",
      funnelSub: "Volume comparison across each stage",
      btnReverifyShort: "Re-verify Ready",
      pctOfTotal: "{p}% of total",
      stNew: "New",
      stNewLower: "new",
      stUnscored: "Unscored",
      stUnscoredLower: "unscored",
      stAiScored: "AI Scored",
      stReadyReview: "Review Queue",
      stSkipped: "Skipped",
      stReadyExport: "Ready to Export",
      stNotSubmitted: "Not Submitted",
      stSubmitted: "Submitted",
      stClaimed: "Claimed External",
      stDead: "Dead / Blocked",
      stDropped: "Dead / Skipped",
      autoPipelineTitle: "Auto Pipeline",
      autoStatusReady: "Ready to run automated cycles (Discover → Verify → AI Score).",
      modeLabel: "Mode",
      modeReviewFirst: "Review First",
      modeFullAuto: "Auto Submit (AI)",
      intervalLabel: "Interval",
      aiApiToggle: "AI API",
      runOnceBtn: "Run 1x",
      startAutoBtn: "Start Auto",
      stopAutoBtn: "Stop Auto",
      manualToolsTitle: "Manual Tools",
      manualToolsSub: "Run individual pipeline stages on demand",
      tool1Title: "1. Discover New Domains",
      tool1Desc: "Passively capture suspicious domains into the New queue.",
      tool1Badge: "Passive",
      srcCtLogs: "CT Logs (Cloudflare + DigiCert)",
      srcFeeds: "Public Feeds (OpenPhish + PhishingDB)",
      srcCrtsh: "crt.sh (last 7 days)",
      maxLabel: "Max",
      durationLabel: "Duration",
      btnCollect: "Discover Domains",
      tool2Title: "2. Add Manual URLs",
      tool2Desc: "Automatic normalization and deduplication (1 URL per line).",
      tool2Badge: "1 / line",
      ingestPlaceholder: "example-slot88.id\nhttps://illegal-loan.com/register",
      btnIngest: "Add to Queue",
      tool3Title: "3. Browser Verify & Capture",
      tool3Desc: "Open New URLs in an isolated browser and capture screenshots.",
      batchSizeLabel: "Batch",
      urlUnit: "URLs",
      btnVerify: "Verify & Capture",
      btnReverify: "Re-verify Ready to Export",
      tool4Title: "4. AI Classification",
      tool4Desc: "Assign category, confidence score, and concise reason to verified sites.",
      btnTriageApi: "Score via API",
      btnTriageExport: "Copy Prompt 30",
      triagePlaceholder: "Paste JSON classification response from AI web-chat...",
      btnTriageImport: "Import AI Results",
      reviewQueueTitle: "Review Queue",
      filterAll: "All",
      filterIllegal: "Illegal Only",
      filterJudol: "Gambling",
      filterUnscored: "Unscored",
      btnLoadMore: "Load More (+30)",
      loadingMore: "Loading...",
      emptyQueueUnscored: "No unscored sites right now. All verified sites have already been scored by AI.",
      goExportBtn: "Go to Export →",
      inspectorEmpty: "Select a card from the gallery or open the Collect tab to fetch new sites.",
      zoomHint: "Click to zoom image",
      metaStatus: "Status",
      metaUrl: "URL",
      metaFinal: "Final URL",
      metaTitle: "Title",
      metaAi: "AI Score",
      metaLock: "Lock",
      lockOpen: "Unlocked",
      noteLabel: "Note (press N then Enter)",
      notePlaceholder: "Short reason up to 140 characters...",
      btnApprove: "Approve",
      btnApproveNote: "+ Note",
      btnSkip: "Skip",
      approveHint: "Approve moves this site to Ready to Export in the Export tab.",
      pageTextSummary: "Page text",
      noSnippet: "(No extracted text)",
      noTitle: "Untitled",
      noShot: "No screenshot",
      noAiNote: "No AI note yet",
      scApprove: "Approve",
      scNote: "Note",
      scSkip: "Skip",
      scNav: "Navigate",
      scClose: "Close",
      exportHeroTitle: "Batch Export & Submission",
      exportHeroDesc: "Approved links queue up in Ready to Export. Create a 20-link batch, then copy or auto-submit to the target portal.",
      btnExport: "Copy Next 20 Links",
      btnAutoSubmit: "Auto Submit Batch",
      batchHistoryTitle: "Batch History",
      closeBtn: "Close",
      exportModalDesc: "This batch is marked Not Submitted. After submitting on the portal, click Mark Submitted.",
      markSubmittedBtn: "Mark Submitted",
      markClaimedBtn: "Claimed External",
      copyClipboardBtn: "Copy to Clipboard",
      copyShortBtn: "Copy",
      autoSubmitShortBtn: "Auto Submit",
      submittedShortBtn: "Submitted",
      claimedShortBtn: "Claimed",
      viewLinks: "View {n} links",
      linkCount: "{n} links",
      batchCount: "{n} batches",
      batchCountFiltered: "{shown} of {total} batches",
      emptyBatchAll: "No export batches yet.",
      emptyBatchFilter: "No batches match this filter.",
      emptyQueueAll: "Review queue is empty. Open Collect to discover and verify sites.",
      emptyQueueIllegal: "All {n} sites are currently benign. Click All to show them.",
      hiddenBenign: "{shown} shown · {hidden} benign hidden",
      helpModalTitle: "Status Flow & Shortcuts Guide",
      helpStep1: "1. Collect: New domains enter as New, get verified into Unscored (or dropped if dead/blocked), then classified into AI Scored.",
      helpStep2: "2. Review: Inspect screenshots, press A/N to Approve (moves to Ready to Export) or X to Skip.",
      helpStep3: "3. Export & Submit: Click Copy Next 20 Links to create a Not Submitted batch. After reporting, mark as Submitted or Claimed External.",
      helpShortcutsTitle: "Shortcuts in Review Tab",
      toastStopped: "Auto mode stopped.",
      toastStarted: "Auto mode started.",
      toastCopiedBatch: "Batch #{id} ({n} links) copied to clipboard.",
      toastCopiedClip: "Links copied to clipboard.",
      toastNoApproved: "No Ready to Export links yet (approve sites in Review first).",
      toastNotePrompt: "Edit note (max 140 chars), then press Enter to Approve.",
      btnMakeDossier: "Build 303 Dossier (PDF + JSON)",
      dossierTitle: "Hackathon 303 Dossier (1 Domain = Metadata + JSON + PDF)",
      dossierSub: "Collect passive evidence, run Netra AI analysis, and download the submission bundle (20-pt cap/cluster, 5-min gap).",
      cooldownReady: "Ready to Submit",
      seedDomainLabel: "Seed Domain",
      catClaimLabel: "Category Claim",
      teamNameLabel: "Team Name",
      contactEmailLabel: "Lead Email",
      btnEnrichDossier: "Collect Evidence & Build Dossier",
    },
  };

  const state = {
    lang: localStorage.getItem("ui_lang") === "en" ? "en" : "id",
    counts: {},
    items: [],
    batches: [],
    lastExportBatchId: null,
    selectedIndex: -1,
    activeTab: localStorage.getItem("active_tab") || "dashboard",
    filterMode: localStorage.getItem("gallery_filter") || "all",
    batchFilter: "all",
    autoLoop: false,
    autoRunning: false,
    autoCycle: 0,
    autoTimer: null,
    loading: true,
    fetching: false,
    exhausted: false,
    epoch: 0,
    lockTimer: null,
    pending: new Map(),
    preloaded: new Set(),
    preloadRefs: [],
  };

  function t(key, vars = {}) {
    const dict = I18N[state.lang] || I18N.id;
    let text = dict[key] ?? I18N.id[key] ?? key;
    for (const [k, v] of Object.entries(vars)) {
      text = text.replace(`{${k}}`, String(v));
    }
    return text;
  }

  function friendlyStatus(st) {
    const map = {
      new: "stNew",
      verified: "stUnscored",
      triaged: "stAiScored",
      ai_scored: "stAiScored",
      approved: "stReadyExport",
      skipped: "stSkipped",
      exported: "stNotSubmitted",
      submitted: "stSubmitted",
      claimed_external: "stClaimed",
      dead_or_blocked: "stDead",
    };
    const key = map[String(st || "").toLowerCase()];
    return key ? t(key) : String(st || "unknown");
  }

  function fmtNum(n) {
    const locale = state.lang === "en" ? "en-US" : "id-ID";
    return Number(n || 0).toLocaleString(locale);
  }

  const els = {
    gallery: document.getElementById("gallery"),
    reviewer: document.getElementById("reviewerInput"),
    reviewerAvatar: document.getElementById("reviewerAvatar"),
    dashHeroReviewer: document.getElementById("dashHeroReviewer"),
    dashTotal: document.getElementById("dashTotal"),
    dashQueue: document.getElementById("dashQueue"),
    dashQueueSub: document.getElementById("dashQueueSub"),
    dashApproved: document.getElementById("dashApproved"),
    dashApprovedSub: document.getElementById("dashApprovedSub"),
    dashExported: document.getElementById("dashExported"),
    dashExportedSub: document.getElementById("dashExportedSub"),
    dashSubmitted: document.getElementById("dashSubmitted"),
    dashSubmittedSub: document.getElementById("dashSubmittedSub"),
    dashAutoDot: document.getElementById("dashAutoDot"),
    dashAutoLabel: document.getElementById("dashAutoLabel"),
    dashRecentBatches: document.getElementById("dashRecentBatches"),
    donutSvg: document.getElementById("donutSvg"),
    donutCenterVal: document.getElementById("donutCenterVal"),
    donutLegend: document.getElementById("donutLegend"),
    chartTotalChip: document.getElementById("chartTotalChip"),
    dashFunnel: document.getElementById("dashFunnel"),
    cntNewInline: document.getElementById("cntNewInline"),
    cntVerifiedInline: document.getElementById("cntVerifiedInline"),
    cntQueue: document.getElementById("cntQueue"),
    cntApprovedNav: document.getElementById("cntApprovedNav"),
    cntApprovedInline: document.getElementById("cntApprovedInline"),
    cntApprovedExport: document.getElementById("cntApprovedExport"),
    cntExportedExport: document.getElementById("cntExportedExport"),
    cntSubmittedExport: document.getElementById("cntSubmittedExport"),
    cntClaimed: document.getElementById("cntClaimed"),
    bfCntAll: document.getElementById("bfCntAll"),
    bfCntUnsubmitted: document.getElementById("bfCntUnsubmitted"),
    bfCntSubmitted: document.getElementById("bfCntSubmitted"),
    bfCntClaimed: document.getElementById("bfCntClaimed"),
    autoDot: document.getElementById("autoDot"),
    autoDotNav: document.getElementById("autoDotNav"),
    autoSubmitMode: document.getElementById("autoSubmitMode"),
    autoInterval: document.getElementById("autoInterval"),
    autoIncludeAi: document.getElementById("autoIncludeAi"),
    btnAutoOnce: document.getElementById("btnAutoOnce"),
    btnAutoLoop: document.getElementById("btnAutoLoop"),
    btnAutoSubmitNow: document.getElementById("btnAutoSubmitNow"),
    statusAuto: document.getElementById("statusAuto"),
    collectMode: document.getElementById("collectMode"),
    collectLimit: document.getElementById("collectLimit"),
    collectDuration: document.getElementById("collectDuration"),
    statusCollect: document.getElementById("statusCollect"),
    ingestInput: document.getElementById("ingestInput"),
    statusIngest: document.getElementById("statusIngest"),
    verifyLimit: document.getElementById("verifyLimit"),
    statusVerify: document.getElementById("statusVerify"),
    triageImportInput: document.getElementById("triageImportInput"),
    statusTriage: document.getElementById("statusTriage"),
    batchesList: document.getElementById("batchesList"),
    batchTotalLabel: document.getElementById("batchTotalLabel"),
    inspEmpty: document.getElementById("inspectorEmpty"),
    inspContent: document.getElementById("inspectorContent"),
    inspImg: document.getElementById("inspImg"),
    inspIdStatus: document.getElementById("inspIdStatus"),
    inspUrl: document.getElementById("inspUrl"),
    inspFinalUrl: document.getElementById("inspFinalUrl"),
    inspTitle: document.getElementById("inspTitle"),
    inspAi: document.getElementById("inspAi"),
    inspLock: document.getElementById("inspLock"),
    inspSnippet: document.getElementById("inspSnippet"),
    inspSkel: document.getElementById("inspectorSkeleton"),
    noteInput: document.getElementById("noteInput"),
    noteCounter: document.getElementById("noteCounter"),
    exportModal: document.getElementById("exportModal"),
    exportTitle: document.getElementById("exportTitle"),
    exportTextarea: document.getElementById("exportTextarea"),
    zoomModal: document.getElementById("zoomModal"),
    zoomImg: document.getElementById("zoomImg"),
    helpModal: document.getElementById("helpModal"),
    toast: document.getElementById("toast"),
    filterSummary: document.getElementById("filterSummary"),
    btnFilterAll: document.getElementById("btnFilterAll"),
    btnFilterIllegal: document.getElementById("btnFilterIllegal"),
    btnFilterJudol: document.getElementById("btnFilterJudol"),
    btnFilterUnscored: document.getElementById("btnFilterUnscored"),
    galleryFooter: document.getElementById("galleryFooter"),
    btnLoadMore: document.getElementById("btnLoadMore"),
    btnTheme: document.getElementById("btnTheme"),
    themeIconSun: document.getElementById("themeIconSun"),
    themeIconMoon: document.getElementById("themeIconMoon"),
  };

  /* Helpers */
  function getReviewer() {
    return (els.reviewer.value || "").trim() || "member-1";
  }

  function syncReviewerAvatar() {
    const rev = getReviewer();
    if (els.reviewerAvatar) els.reviewerAvatar.textContent = rev.charAt(0).toUpperCase() || "R";
    if (els.dashHeroReviewer) els.dashHeroReviewer.textContent = `@${rev}`;
  }

  const isAuthLocked = els.reviewer.hasAttribute("readonly");
  if (!isAuthLocked) {
    const savedReviewer = localStorage.getItem("reviewer_name");
    if (savedReviewer) els.reviewer.value = savedReviewer;
  }
  syncReviewerAvatar();
  els.reviewer.addEventListener("change", () => {
    if (isAuthLocked) return;
    localStorage.setItem("reviewer_name", getReviewer());
    syncReviewerAvatar();
    state.items = [];
    state.exhausted = false;
    loadQueue();
  });

  const btnLogout = document.getElementById("btnLogout");
  if (btnLogout) {
    btnLogout.addEventListener("click", async () => {
      try {
        await fetch("/api/auth/logout", { method: "POST" });
      } finally {
        window.location.href = "/login";
      }
    });
  }

  let toastTimer = null;
  function showToast(msg) {
    els.toast.textContent = msg;
    els.toast.style.display = "block";
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { els.toast.style.display = "none"; }, 3200);
  }

  function escapeHtml(str) {
    return String(str ?? "").replace(/[&<>"']/g, (ch) => (
      { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]
    ));
  }

  function categoryClass(cat) {
    const c = String(cat || "unsure").toLowerCase();
    return `cat-${c.replace(/[^a-z]/g, "") || "unsure"}`;
  }

  function formatConfidence(val) {
    if (val === null || val === undefined || Number.isNaN(Number(val))) return "-";
    return `${Math.round(Number(val) * 100)}%`;
  }

  function formatTime(iso) {
    if (!iso) return "-";
    const d = new Date(iso);
    const locale = state.lang === "en" ? "en-US" : "id-ID";
    return Number.isNaN(d.getTime())
      ? String(iso)
      : d.toLocaleString(locale, { dateStyle: "short", timeStyle: "short" });
  }

  function setText(el, val) {
    if (el) el.textContent = String(val);
  }

  function bumpCount(el, delta) {
    if (!el) return;
    el.textContent = String(Math.max(0, (Number(el.textContent) || 0) + delta));
  }

  function updateNoteCounter() {
    els.noteCounter.textContent = `${els.noteInput.value.length}/140`;
  }
  els.noteInput.addEventListener("input", updateNoteCounter);

  function visibleItems() {
    if (state.filterMode === "unscored") {
      return state.items.filter((item) => item.status === "verified" || item.ai_confidence == null);
    }
    if (state.filterMode === "judol") {
      return state.items.filter((item) => String(item.ai_category || "").toLowerCase() === "judol");
    }
    if (state.filterMode === "illegal") {
      return state.items.filter((item) => {
        const cat = String(item.ai_category || "").toLowerCase();
        return cat !== "benign" && cat !== "legit";
      });
    }
    return state.items;
  }

  function queueScopeParam() {
    return state.filterMode === "unscored" ? "&scope=unscored" : "";
  }

  function currentItem() {
    const list = visibleItems();
    return list[state.selectedIndex] || null;
  }

  async function copyText(text) {
    if (!text) return false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_) { }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  }

  async function postJson(url, body) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    return { res, data };
  }

  /* Theme & Language */
  function syncThemeIcon() {
    const isLight = document.documentElement.dataset.theme === "light";
    if (els.themeIconSun) els.themeIconSun.style.display = isLight ? "none" : "block";
    if (els.themeIconMoon) els.themeIconMoon.style.display = isLight ? "block" : "none";
  }

  function applyLanguage(lang) {
    state.lang = lang === "en" ? "en" : "id";
    localStorage.setItem("ui_lang", state.lang);
    document.documentElement.lang = state.lang;
    document.title = t("pageTitle");

    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = t(el.dataset.i18n);
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      el.placeholder = t(el.dataset.i18nPlaceholder);
    });
    document.querySelectorAll("[data-i18n-title]").forEach((el) => {
      el.title = t(el.dataset.i18nTitle);
    });
    document.querySelectorAll("#langToggle button[data-lang]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.lang === state.lang);
    });

    syncThemeIcon();
    updateAutoUi();
    renderDashboard(state.counts);
    renderGallery(true);
    renderBatches();
  }

  /* Dashboard Renderers (Donut Chart, Funnel, Recent Batches Table) */
  function renderDonutChart(segments, total) {
    if (!els.donutSvg || !els.donutLegend) return;
    const r = 52;
    const cx = 70;
    const cy = 70;
    const circ = 2 * Math.PI * r;

    setText(els.donutCenterVal, fmtNum(total));
    setText(els.chartTotalChip, fmtNum(total));

    if (!total) {
      els.donutSvg.innerHTML = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="var(--track-bg)" stroke-width="18" />`;
      els.donutLegend.innerHTML = "";
      return;
    }

    let offset = 0;
    const arcs = segments
      .filter((s) => s.value > 0)
      .map((s) => {
        const len = (s.value / total) * circ;
        const gap = segments.filter((x) => x.value > 0).length > 1 ? 2 : 0;
        const dash = `${Math.max(1, len - gap)} ${circ}`;
        const html = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${s.color}" stroke-width="18" stroke-dasharray="${dash}" stroke-dashoffset="${-offset}" stroke-linecap="butt"><title>${escapeHtml(s.label)}: ${fmtNum(s.value)}</title></circle>`;
        offset += len;
        return html;
      })
      .join("");

    els.donutSvg.innerHTML = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="var(--track-bg)" stroke-width="18" />${arcs}`;
    els.donutLegend.innerHTML = segments.map((s) => {
      const pct = total ? Math.round((s.value / total) * 100) : 0;
      return `
        <li>
          <span class="legend-left"><span class="legend-dot" style="background:${s.color}"></span><span>${escapeHtml(s.label)}</span></span>
          <span class="legend-val tabular">${fmtNum(s.value)} <span style="color:var(--ink-3);font-weight:400;">(${pct}%)</span></span>
        </li>`;
    }).join("");
  }

  function renderFunnel(rows) {
    if (!els.dashFunnel) return;
    const maxVal = Math.max(1, ...rows.map((r) => r.value));
    els.dashFunnel.innerHTML = rows.map((r) => {
      const pct = Math.max(r.value > 0 ? 4 : 0, Math.round((r.value / maxVal) * 100));
      return `
        <div class="funnel-row">
          <div class="funnel-meta">
            <span>${escapeHtml(r.label)}</span>
            <strong class="tabular">${fmtNum(r.value)}</strong>
          </div>
          <div class="funnel-track">
            <div class="funnel-fill" style="width:${pct}%;background:${r.color};"></div>
          </div>
        </div>`;
    }).join("");
  }

  function renderDashboard(counts = {}) {
    const nNew = counts.new ?? 0;
    const nQueue = counts.review_queue ?? state.items.length;
    const nApp = counts.approved ?? 0;
    const nExp = counts.exported ?? 0;
    const nSub = counts.submitted ?? 0;
    const nClm = counts.claimed_external ?? 0;
    const nSkp = counts.skipped ?? 0;
    const nDead = counts.dead_or_blocked ?? 0;
    const total = counts.total ?? (nNew + nQueue + nApp + nExp + nSub + nClm + nSkp + nDead);

    setText(els.dashTotal, fmtNum(total));
    setText(els.dashQueue, fmtNum(nQueue));
    setText(els.dashApproved, fmtNum(nApp));
    setText(els.dashExported, fmtNum(nExp));
    setText(els.dashSubmitted, fmtNum(nSub));

    const pct = (v) => (total ? ((v / total) * 100).toFixed(1) : "0.0");
    setText(els.dashQueueSub, t("pctOfTotal", { p: pct(nQueue) }));
    setText(els.dashApprovedSub, t("pctOfTotal", { p: pct(nApp) }));
    setText(els.dashExportedSub, t("pctOfTotal", { p: pct(nExp) }));
    setText(els.dashSubmittedSub, t("pctOfTotal", { p: pct(nSub) }));

    renderDonutChart([
      { label: t("stReadyReview"), value: nQueue, color: "#8b7cff" },
      { label: t("stReadyExport"), value: nApp, color: "#22c58b" },
      { label: t("stNotSubmitted"), value: nExp, color: "#f5a623" },
      { label: t("stSubmitted"), value: nSub, color: "#38bdf8" },
      { label: t("stClaimed"), value: nClm, color: "#f45873" },
      { label: t("stDropped"), value: nDead + nSkp, color: "#475569" },
    ], total);

    renderFunnel([
      { label: t("stNew"), value: nNew, color: "#94a3b8" },
      { label: t("stReadyReview"), value: nQueue, color: "#8b7cff" },
      { label: t("stReadyExport"), value: nApp, color: "#22c58b" },
      { label: t("stNotSubmitted"), value: nExp, color: "#f5a623" },
      { label: t("stSubmitted"), value: nSub, color: "#38bdf8" },
    ]);
  }

  function renderDashRecentBatches() {
    if (!els.dashRecentBatches) return;
    const recent = [...state.batches].sort((a, b) => Number(a.id) - Number(b.id));
    if (!recent.length) {
      els.dashRecentBatches.innerHTML = `<tr><td colspan="5" style="text-align:center;color:var(--ink-3);padding:26px;">${escapeHtml(t("emptyBatchAll"))}</td></tr>`;
      return;
    }
    els.dashRecentBatches.innerHTML = recent.map((b) => {
      const sc = b.status_counts || {};
      const primarySt = (sc.exported || 0) > 0
        ? "exported"
        : (sc.claimed_external || 0) > 0
          ? "claimed_external"
          : "submitted";
      return `
        <tr>
          <td>
            <div class="act-cell-main">
              <span class="act-icon" aria-hidden="true">
                <svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z"/></svg>
              </span>
              <div>
                <div class="act-primary mono">Batch #${b.id}</div>
                <div class="act-secondary">@${escapeHtml(b.reviewer)}</div>
              </div>
            </div>
          </td>
          <td class="tabular" style="color:var(--ink-2);">${escapeHtml(formatTime(b.created_at))}</td>
          <td class="tabular mono">${escapeHtml(t("linkCount", { n: b.url_count }))}</td>
          <td><span class="st-pill st-${escapeHtml(primarySt)}">${escapeHtml(friendlyStatus(primarySt))}</span></td>
          <td style="text-align:right;">
            <button type="button" class="btn btn-secondary btn-sm" data-dash-copy="${b.id}">${escapeHtml(t("copyShortBtn"))}</button>
          </td>
        </tr>`;
    }).join("");
  }

  /* Counters & Auto Pipeline */
  function renderCounts(counts = {}) {
    state.counts = counts;
    const nNew = counts.new ?? 0;
    const nVer = counts.verified ?? 0;
    const nQueue = counts.review_queue ?? state.items.length;
    const nApp = counts.approved ?? 0;
    const nExp = counts.exported ?? 0;
    const nSub = counts.submitted ?? 0;
    const nClm = counts.claimed_external ?? 0;

    setText(els.cntNewInline, nNew);
    setText(els.cntVerifiedInline, nVer);
    setText(els.cntQueue, nQueue);
    setText(els.cntApprovedNav, nApp);
    setText(els.cntApprovedInline, nApp);
    setText(els.cntApprovedExport, nApp);
    setText(els.cntExportedExport, nExp);
    setText(els.cntSubmittedExport, nSub);
    setText(els.cntClaimed, nClm);

    renderDashboard(counts);
  }

  function updateAutoUi() {
    const active = state.autoLoop || state.autoRunning;
    if (els.autoDot) els.autoDot.classList.toggle("running", active);
    if (els.autoDotNav) els.autoDotNav.classList.toggle("running", active);
    if (els.dashAutoDot) els.dashAutoDot.classList.toggle("running", active);
    if (els.dashAutoLabel) els.dashAutoLabel.textContent = active ? t("dashPipelineRunning") : t("dashPipelineReady");
    els.btnAutoOnce.disabled = state.autoRunning;
    if (state.autoLoop) {
      els.btnAutoLoop.textContent = t("stopAutoBtn");
      els.btnAutoLoop.className = "btn btn-danger btn-md";
    } else {
      els.btnAutoLoop.textContent = t("startAutoBtn");
      els.btnAutoLoop.className = "btn btn-primary btn-md";
    }
  }

  async function runAutoCycle() {
    if (state.autoRunning) return;
    state.autoRunning = true;
    state.autoCycle += 1;
    const cycle = state.autoCycle;
    updateAutoUi();

    try {
      els.statusAuto.textContent = `#${cycle} · ${t("btnCollect")} (${els.collectMode.value})...`;
      const { res: colRes, data: colData } = await postJson("/api/pipeline/collect", {
        mode: els.collectMode.value,
        limit: Number(els.collectLimit.value) || 10,
        duration: Number(els.collectDuration.value) || 15,
      });
      if (!colRes.ok) throw new Error(`Collect: ${colData.detail || colRes.status}`);
      els.statusCollect.textContent = `+${colData.inserted_count} (${colData.found_count})`;

      els.statusAuto.textContent = `#${cycle} · ${t("btnVerify")} (+${colData.inserted_count})...`;
      const { res: verRes, data: verData } = await postJson("/api/pipeline/verify", {
        limit: Number(els.verifyLimit.value) || 5,
        concurrency: 3,
      });
      if (!verRes.ok) throw new Error(`Verify: ${verData.detail || verRes.status}`);
      els.statusVerify.textContent = `${verData.verified} OK · ${verData.dead_or_blocked} dead`;

      let aiSummary = "AI skip";
      if (els.autoIncludeAi.checked) {
        els.statusAuto.textContent = `#${cycle} · ${t("tool4Title")}...`;
        const { res: aiRes, data: aiData } = await postJson("/api/pipeline/triage/api", { limit: 10 });
        if (aiRes.ok) {
          aiSummary = `AI ${aiData.triaged_count}`;
        } else if (aiRes.status === 400) {
          aiSummary = "No API key";
          els.autoIncludeAi.checked = false;
        } else {
          aiSummary = `AI err ${aiRes.status}`;
        }
      }

      let submitSummary = t("modeReviewFirst");
      if (els.autoSubmitMode.value === "full_auto") {
        els.statusAuto.textContent = `#${cycle} · ${t("btnAutoSubmit")}...`;
        const { res: subRes, data: subData } = await postJson("/api/pipeline/auto-submit", {
          reviewer: getReviewer(),
          mode: "full_auto",
          limit: 20,
        });
        if (subRes.ok && subData.submit && subData.submit.ok) {
          submitSummary = `Submit #${subData.batch_id} (${subData.count})`;
        } else if (subRes.ok && !subData.count) {
          submitSummary = "Submit 0";
        } else {
          submitSummary = `Submit: ${(subData.submit && subData.submit.detail) || subData.detail || subRes.status}`;
        }
      }

      await Promise.all([loadQueue(), loadBatches()]);
      els.statusAuto.textContent = `#${cycle} · +${colData.inserted_count} URL · ${verData.verified} OK · ${aiSummary} · ${submitSummary}`;
      showToast(`#${cycle}: +${colData.inserted_count} URL, ${verData.verified} OK, ${submitSummary}.`);
    } catch (err) {
      els.statusAuto.textContent = `#${cycle} error: ${err.message}`;
      showToast(`Auto pipeline error: ${err.message}`);
    } finally {
      state.autoRunning = false;
      updateAutoUi();
      if (state.autoLoop) scheduleNextAutoCycle();
    }
  }

  function scheduleNextAutoCycle() {
    clearTimeout(state.autoTimer);
    let left = Math.max(10, Number(els.autoInterval.value) || 30);
    const tick = () => {
      if (!state.autoLoop) return;
      if (left <= 0) {
        runAutoCycle();
        return;
      }
      els.statusAuto.textContent = state.lang === "en"
        ? `Auto loop active · next cycle in ${left}s`
        : `Siklus otomatis aktif · berikutnya dalam ${left} detik`;
      left -= 1;
      state.autoTimer = setTimeout(tick, 1000);
    };
    tick();
  }

  function toggleAutoLoop() {
    if (state.autoLoop) {
      state.autoLoop = false;
      clearTimeout(state.autoTimer);
      els.statusAuto.textContent = t("toastStopped");
      showToast(t("toastStopped"));
      updateAutoUi();
    } else {
      state.autoLoop = true;
      updateAutoUi();
      showToast(t("toastStarted"));
      runAutoCycle();
    }
  }

  /* Manual Tool Actions */
  async function runCollect() {
    const btn = document.getElementById("btnCollect");
    btn.disabled = true;
    els.statusCollect.textContent = "...";
    try {
      const { res, data } = await postJson("/api/pipeline/collect", {
        mode: els.collectMode.value,
        limit: Number(els.collectLimit.value) || 10,
        duration: Number(els.collectDuration.value) || 15,
      });
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      els.statusCollect.textContent = `+${data.inserted_count} / ${data.found_count}`;
      showToast(`+${data.inserted_count} URL (${data.found_count})`);
      await loadQueue();
    } catch (err) {
      els.statusCollect.textContent = err.message;
      showToast(err.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function runIngest() {
    const text = els.ingestInput.value.trim();
    if (!text) return;
    const btn = document.getElementById("btnIngest");
    btn.disabled = true;
    els.statusIngest.textContent = "...";
    try {
      const { res, data } = await postJson("/api/pipeline/ingest", {
        urls_text: text,
        source: "manual_ui",
      });
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      els.ingestInput.value = "";
      els.statusIngest.textContent = `+${data.inserted_count} (dup/skip: ${data.skipped_or_dup})`;
      showToast(`+${data.inserted_count} URL`);
      await loadQueue();
    } catch (err) {
      els.statusIngest.textContent = err.message;
      showToast(err.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function runVerifyQueue() {
    const btn = document.getElementById("btnVerify");
    btn.disabled = true;
    els.statusVerify.textContent = "...";
    try {
      const { res, data } = await postJson("/api/pipeline/verify", {
        limit: Number(els.verifyLimit.value) || 5,
        concurrency: 3,
      });
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      els.statusVerify.textContent = `${data.verified} OK · ${data.dead_or_blocked} dead`;
      showToast(`${data.verified} OK · ${data.dead_or_blocked} dead`);
      await loadQueue();
    } catch (err) {
      els.statusVerify.textContent = err.message;
      showToast(err.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function runReverifyApproved() {
    const btn = document.getElementById("btnReverifyApproved");
    const limit = Math.max(1, Math.min(20, Number(els.verifyLimit.value) || 5));
    btn.disabled = true;
    els.statusVerify.textContent = "...";
    try {
      const { res, data } = await postJson("/api/pipeline/reverify-approved", {
        limit,
        concurrency: 4,
        timeout_ms: 9000,
      });
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      els.statusVerify.textContent = `${data.still_approved} OK · ${data.dead_or_blocked} dead`;
      showToast(`${data.still_approved} OK · ${data.dead_or_blocked} dead`);
      await loadQueue();
    } catch (err) {
      els.statusVerify.textContent = err.message;
      showToast(err.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function runTriageApi() {
    const btn = document.getElementById("btnTriageApi");
    btn.disabled = true;
    els.statusTriage.textContent = "...";
    try {
      const { res, data } = await postJson("/api/pipeline/triage/api", { limit: 10 });
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      els.statusTriage.textContent = `AI: ${data.triaged_count}`;
      showToast(`AI: ${data.triaged_count}`);
      await loadQueue();
    } catch (err) {
      els.statusTriage.textContent = err.message;
      showToast(err.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function runTriageExportPrompts() {
    try {
      const { res, data } = await postJson("/api/pipeline/triage/export-prompts", {
        limit: 30,
        batch_size: 30,
      });
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      if (!data.prompts || !data.prompts.length) {
        els.statusTriage.textContent = "0";
        return;
      }
      await copyText(data.prompts[0]);
      els.statusTriage.textContent = `Prompt (${data.site_count})`;
      showToast(t("toastCopiedClip"));
    } catch (err) {
      showToast(err.message);
    }
  }

  async function runTriageImport() {
    const raw = els.triageImportInput.value.trim();
    if (!raw) return;
    const btn = document.getElementById("btnTriageImport");
    btn.disabled = true;
    try {
      const { res, data } = await postJson("/api/pipeline/triage/import", { raw_text: raw });
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      els.triageImportInput.value = "";
      els.statusTriage.textContent = `+${data.imported_count}`;
      showToast(`+${data.imported_count}`);
      await loadQueue();
    } catch (err) {
      els.statusTriage.textContent = err.message;
      showToast(err.message);
    } finally {
      btn.disabled = false;
    }
  }

  /* Batch History & 4-Group Filtering */
  function isBatchUnsubmitted(b) { return (b.status_counts?.exported || 0) > 0; }
  function isBatchClaimed(b) { return (b.status_counts?.claimed_external || 0) > 0; }
  function isBatchSubmittedOnly(b) {
    return (b.status_counts?.submitted || 0) > 0 && !isBatchUnsubmitted(b) && !isBatchClaimed(b);
  }

  function filteredBatches() {
    if (state.batchFilter === "unsubmitted") return state.batches.filter(isBatchUnsubmitted);
    if (state.batchFilter === "submitted") return state.batches.filter(isBatchSubmittedOnly);
    if (state.batchFilter === "claimed") return state.batches.filter(isBatchClaimed);
    return state.batches;
  }

  function renderBatches() {
    renderDashRecentBatches();
    setText(els.bfCntAll, state.batches.length);
    setText(els.bfCntUnsubmitted, state.batches.filter(isBatchUnsubmitted).length);
    setText(els.bfCntSubmitted, state.batches.filter(isBatchSubmittedOnly).length);
    setText(els.bfCntClaimed, state.batches.filter(isBatchClaimed).length);

    const list = filteredBatches();
    els.batchTotalLabel.textContent = list.length === state.batches.length
      ? t("batchCount", { n: state.batches.length })
      : t("batchCountFiltered", { shown: list.length, total: state.batches.length });

    if (!list.length) {
      const emptyMsg = state.batches.length ? t("emptyBatchFilter") : t("emptyBatchAll");
      els.batchesList.innerHTML = `<div style="padding:28px 16px;text-align:center;color:var(--ink-2);font-size:12.5px;">${escapeHtml(emptyMsg)}</div>`;
      return;
    }

    els.batchesList.innerHTML = list.map((b) => {
      const sc = b.status_counts || {};
      const badges = Object.entries(sc)
        .map(([st, cnt]) => `<span class="st-pill st-${escapeHtml(st)}" title="DB: ${escapeHtml(st)}">${escapeHtml(friendlyStatus(st))} · ${cnt}</span>`)
        .join("");

      const itemRows = (b.items || []).map((u) => `
        <div class="batch-item-row">
          <div style="display:flex;align-items:center;gap:8px;min-width:0;">
            <span class="url-text">${escapeHtml(u.normalized_url)}</span>
            <span class="st-pill st-${escapeHtml(u.status)}" title="DB: ${escapeHtml(u.status)}">${escapeHtml(friendlyStatus(u.status))}</span>
          </div>
          <div style="display:flex;gap:4px;">
            <button type="button" class="btn btn-ghost btn-sm" data-url-id="${u.id}" data-url-status="submitted">${escapeHtml(t("submittedShortBtn"))}</button>
            <button type="button" class="btn btn-ghost btn-sm" data-url-id="${u.id}" data-url-status="claimed_external">${escapeHtml(t("claimedShortBtn"))}</button>
          </div>
        </div>
      `).join("");

      return `
        <div class="batch-row" data-batch-id="${b.id}">
          <div class="batch-top">
            <div class="batch-meta">
              <strong class="mono">#${b.id}</strong>
              <span style="color:var(--ink-2);">@${escapeHtml(b.reviewer)}</span>
              <span class="tabular" style="color:var(--ink-3);">${escapeHtml(t("linkCount", { n: b.url_count }))}</span>
              <span class="tabular" style="color:var(--ink-3);">${escapeHtml(formatTime(b.created_at))}</span>
              ${badges}
            </div>
            <div class="batch-actions">
              <button type="button" class="btn btn-secondary btn-sm" data-batch-copy="${b.id}">${escapeHtml(t("copyShortBtn"))}</button>
              <button type="button" class="btn btn-secondary btn-sm" data-batch-autosubmit="${b.id}">${escapeHtml(t("autoSubmitShortBtn"))}</button>
              <button type="button" class="btn btn-success btn-sm" data-batch-status="submitted" data-batch-id="${b.id}">${escapeHtml(t("markSubmittedBtn"))}</button>
              <button type="button" class="btn btn-danger btn-sm" data-batch-status="claimed_external" data-batch-id="${b.id}">${escapeHtml(t("markClaimedBtn"))}</button>
            </div>
          </div>
          <details>
            <summary class="details-summary">${escapeHtml(t("viewLinks", { n: (b.items || []).length }))}</summary>
            <div class="batch-items">${itemRows || '<span style="color:var(--ink-3);font-size:12px;">-</span>'}</div>
          </details>
        </div>
      `;
    }).join("");
  }

  async function loadBatches() {
    try {
      const res = await fetch("/api/batches?limit=20");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      state.batches = data.batches || [];
      renderBatches();
    } catch (err) {
      showToast(err.message);
    }
  }

  async function markBatchStatus(batchId, status) {
    try {
      const { res, data } = await postJson(`/api/batches/${batchId}/status`, {
        status,
        reviewer: getReviewer(),
      });
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      showToast(`#${batchId} (${data.updated_count}) → ${friendlyStatus(status)}`);
      await Promise.all([loadQueue(), loadBatches()]);
    } catch (err) {
      showToast(err.message);
    }
  }

  async function markUrlStatus(urlId, status) {
    try {
      const { res, data } = await postJson(`/api/urls/${urlId}/status`, {
        status,
        reviewer: getReviewer(),
      });
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      showToast(`#${urlId} → ${friendlyStatus(status)}`);
      await Promise.all([loadQueue(), loadBatches()]);
    } catch (err) {
      showToast(err.message);
    }
  }

  /* Review Gallery & Inspector */
  function syncLoadMoreUi() {
    if (!els.galleryFooter || !els.btnLoadMore) return;
    const show = !state.loading && !state.exhausted && state.items.length > 0;
    els.galleryFooter.hidden = !show;
    els.btnLoadMore.disabled = state.fetching;
    els.btnLoadMore.textContent = state.fetching ? t("loadingMore") : t("btnLoadMore");
  }

  function syncFilterUi() {
    if (els.btnFilterAll) els.btnFilterAll.classList.toggle("active", state.filterMode === "all");
    if (els.btnFilterIllegal) els.btnFilterIllegal.classList.toggle("active", state.filterMode === "illegal");
    if (els.btnFilterJudol) els.btnFilterJudol.classList.toggle("active", state.filterMode === "judol");
    if (els.btnFilterUnscored) els.btnFilterUnscored.classList.toggle("active", state.filterMode === "unscored");
    if (els.filterSummary) {
      const shown = visibleItems().length;
      const totalQ = state.filterMode === "unscored"
        ? (state.counts?.verified ?? shown)
        : (Number(els.cntQueue?.textContent) || shown);
      els.filterSummary.textContent = `${shown}/${totalQ}`;
    }
    syncLoadMoreUi();
  }

  function skeletonCards(n) {
    return Array.from({ length: n }, () => `
      <article class="card skeleton-card" aria-hidden="true">
        <div class="thumb-wrap skel"></div>
        <div class="card-body">
          <div class="skel skel-line w70"></div>
          <div class="skel skel-line w40"></div>
          <div class="skel skel-line w90"></div>
        </div>
      </article>`).join("");
  }

  function cardHtml(item, idx, me) {
    const active = idx === state.selectedIndex ? "active" : "";
    const lockedOther = item.locked_by && item.locked_by !== me ? "locked-other" : "";
    const cat = item.ai_category || "unsure";
    const confPct = item.ai_confidence != null ? Math.round(Number(item.ai_confidence) * 100) : 0;
    const shot = item.screenshot_url
      ? `<img src="${escapeHtml(item.screenshot_url)}" alt="${escapeHtml(item.normalized_url)}" loading="lazy" decoding="async" />`
      : `<span class="no-shot">${escapeHtml(t("noShot"))}</span>`;
    const lockBadge = item.locked_by
      ? `<span class="tag lock-tag">@${escapeHtml(item.locked_by)}</span>`
      : "";
    return `
      <article class="card ${active} ${lockedOther}" data-idx="${idx}">
        <div class="thumb-wrap">
          ${shot}
          <div class="thumb-overlay">
            <span class="tag ${categoryClass(cat)}"><span class="tag-dot"></span>${escapeHtml(cat)} <span class="tabular">${formatConfidence(item.ai_confidence)}</span></span>
            ${lockBadge}
          </div>
        </div>
        <div class="card-body">
          <div class="url-text" title="${escapeHtml(item.normalized_url)}">${escapeHtml(item.normalized_url)}</div>
          <div class="title-text" title="${escapeHtml(item.page_title || t("noTitle"))}">${escapeHtml(item.page_title || t("noTitle"))}</div>
          <div class="conf-track"><div class="conf-fill" style="width:${Math.min(100, Math.max(0, confPct))}%"></div></div>
          <div class="ai-note">${escapeHtml(item.ai_note || t("noAiNote"))}</div>
          <div class="card-actions">
            <button type="button" data-act="approve" data-idx="${idx}"><span class="kbd">A</span>${escapeHtml(t("scApprove"))}</button>
            <button type="button" data-act="approve_note" data-idx="${idx}"><span class="kbd">N</span>${escapeHtml(t("scNote"))}</button>
            <button type="button" data-act="skip" data-idx="${idx}"><span class="kbd">X</span>${escapeHtml(t("scSkip"))}</button>
          </div>
        </div>
      </article>`;
  }

  function renderGallery(withInspector = true) {
    syncFilterUi();
    const list = visibleItems();
    if (state.loading || (!list.length && state.fetching)) {
      els.gallery.innerHTML = skeletonCards(6);
      if (withInspector) renderInspector();
      return;
    }
    if (!list.length) {
      const msg = state.filterMode === "unscored"
        ? t("emptyQueueUnscored")
        : (state.items.length
          ? t("emptyQueueIllegal", { n: state.items.length })
          : t("emptyQueueAll"));
      els.gallery.innerHTML = `<div class="empty-state">${escapeHtml(msg)}</div>`;
      if (withInspector) renderInspector();
      return;
    }
    const me = getReviewer();
    els.gallery.innerHTML = list.map((item, idx) => cardHtml(item, idx, me)).join("");
    const activeEl = els.gallery.querySelector(".card.active");
    if (activeEl) activeEl.scrollIntoView({ block: "nearest", behavior: "smooth" });
    if (withInspector) renderInspector();
  }

  function highlightActive() {
    els.gallery.querySelectorAll(".card.active").forEach((c) => c.classList.remove("active"));
    const el = els.gallery.querySelector(`.card[data-idx="${state.selectedIndex}"]`);
    if (el) {
      el.classList.add("active");
      el.scrollIntoView({ block: "nearest", behavior: "smooth" });
    }
  }

  function renderInspector() {
    els.inspSkel.style.display = state.loading ? "flex" : "none";
    if (state.loading) {
      els.inspEmpty.style.display = "none";
      els.inspContent.style.display = "none";
      return;
    }
    const item = currentItem();
    if (!item) {
      els.inspEmpty.style.display = "block";
      els.inspContent.style.display = "none";
      return;
    }
    els.inspEmpty.style.display = "none";
    els.inspContent.style.display = "flex";
    if (item.screenshot_url) {
      if (els.inspImg.getAttribute("src") !== item.screenshot_url) {
        els.inspImg.decoding = "async";
        els.inspImg.src = item.screenshot_url;
      }
      els.inspImg.style.display = "block";
    } else {
      els.inspImg.removeAttribute("src");
      els.inspImg.style.display = "none";
    }
    els.inspIdStatus.textContent = `#${item.id} · ${friendlyStatus(item.status)} · HTTP ${item.http_status ?? "—"}`;
    els.inspUrl.textContent = item.normalized_url || "—";
    els.inspFinalUrl.textContent = item.final_normalized_url || item.normalized_url || "—";
    els.inspTitle.textContent = item.page_title || "—";
    els.inspAi.innerHTML = `<span class="tag ${categoryClass(item.ai_category)}"><span class="tag-dot"></span>${escapeHtml(item.ai_category || "unsure")} ${formatConfidence(item.ai_confidence)}</span>`;
    els.inspLock.textContent = item.locked_by ? `@${item.locked_by}` : t("lockOpen");
    els.noteInput.value = (item.ai_note || "").slice(0, 140);
    updateNoteCounter();
    els.inspSnippet.textContent = item.clean_text || t("noSnippet");
  }

  function preloadAhead() {
    const list = visibleItems();
    for (let i = 0; i <= PRELOAD_AHEAD; i++) {
      const it = list[state.selectedIndex + i];
      if (!it || !it.screenshot_url || state.preloaded.has(it.screenshot_url)) continue;
      state.preloaded.add(it.screenshot_url);
      const img = new Image();
      img.decoding = "async";
      img.src = it.screenshot_url;
      state.preloadRefs.push(img);
      if (state.preloadRefs.length > 16) state.preloadRefs.shift();
    }
  }

  function scheduleLock(itemId) {
    clearTimeout(state.lockTimer);
    state.lockTimer = setTimeout(() => lockItem(itemId), 150);
  }

  function lockItem(itemId) {
    fetch("/api/review/lock", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reviewer: getReviewer(), url_id: itemId }),
    }).then(async (res) => {
      if (res.status === 409 || !res.ok) return;
      const data = await res.json();
      const target = state.items.find((i) => i.id === itemId);
      if (target && data.locked) {
        target.locked_by = data.locked.locked_by;
        target.locked_at = data.locked.locked_at;
        const cur = currentItem();
        if (cur && cur.id === itemId) els.inspLock.textContent = `@${target.locked_by}`;
      }
    }).catch((err) => console.warn("Lock failed:", err));
  }

  function selectIndex(idx, shouldLock = true) {
    const list = visibleItems();
    if (!list.length) {
      state.selectedIndex = -1;
      renderGallery();
      return;
    }
    state.selectedIndex = Math.max(0, Math.min(idx, list.length - 1));
    highlightActive();
    renderInspector();
    preloadAhead();
    maybeRefill();
    const cur = currentItem();
    if (shouldLock && cur) scheduleLock(cur.id);
  }

  async function loadQueue() {
    const epoch = ++state.epoch;
    state.loading = state.items.length === 0;
    if (state.loading) renderGallery();
    try {
      const res = await fetch(
        `/api/review/queue?limit=${PAGE_SIZE}&reviewer=${encodeURIComponent(getReviewer())}${queueScopeParam()}`
      );
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (epoch !== state.epoch) return;
      const fetched = data.items || [];
      state.items = fetched.filter((i) => !state.pending.has(i.id));
      state.exhausted = fetched.length < PAGE_SIZE;
      state.loading = false;
      const list = visibleItems();
      state.selectedIndex = list.length ? 0 : -1;
      renderCounts(data.counts);
      renderGallery();
      if (list.length) {
        preloadAhead();
        if (state.activeTab === "review") scheduleLock(list[0].id);
      }
      maybeRefill();
    } catch (err) {
      if (epoch !== state.epoch) return;
      state.loading = false;
      renderGallery();
      showToast(err.message);
    }
  }

  async function maybeRefill(force = false, batchSize = PAGE_SIZE) {
    if (state.loading || state.fetching || state.exhausted) return;
    if (!force && visibleItems().length > REFILL_THRESHOLD) return;
    const epoch = state.epoch;
    const heldIds = [...state.items.map((i) => i.id), ...state.pending.keys()];
    const useOffset = force || heldIds.length > 150;
    const pageParam = useOffset
      ? `&offset=${state.items.length + state.pending.size}`
      : `&exclude=${encodeURIComponent(heldIds.slice(-150).join(","))}`;
    state.fetching = true;
    syncLoadMoreUi();
    const prevVisibleCount = visibleItems().length;
    if (!prevVisibleCount) renderGallery(false);
    try {
      const res = await fetch(
        `/api/review/queue?limit=${batchSize}&counts=false&reviewer=${encodeURIComponent(getReviewer())}${pageParam}${queueScopeParam()}`
      );
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (epoch !== state.epoch) return;
      state.fetching = false;
      const fetched = data.items || [];
      const known = new Set(state.items.map((i) => i.id));
      const fresh = fetched.filter((i) => !known.has(i.id) && !state.pending.has(i.id));
      state.exhausted = fetched.length < batchSize;
      if (fresh.length) {
        const startIdx = state.items.length;
        state.items.push(...fresh);
        const listAfter = visibleItems();
        if (prevVisibleCount === 0) {
          state.selectedIndex = listAfter.length ? 0 : -1;
          renderGallery();
          if (listAfter.length && state.activeTab === "review") scheduleLock(listAfter[0].id);
        } else if (state.filterMode === "all" || state.filterMode === "unscored") {
          const me = getReviewer();
          els.gallery.insertAdjacentHTML(
            "beforeend",
            fresh.map((item, k) => cardHtml(item, startIdx + k, me)).join("")
          );
          syncFilterUi();
        } else {
          renderGallery();
        }
        preloadAhead();
      } else if (!visibleItems().length) {
        renderGallery();
      } else {
        syncFilterUi();
      }
    } catch (err) {
      state.fetching = false;
      if (!visibleItems().length) renderGallery();
    } finally {
      state.fetching = false;
      syncLoadMoreUi();
    }
  }

  function submitDecision(action, customNote = null) {
    const item = currentItem();
    if (!item || state.pending.has(item.id)) return;
    const payload = { reviewer: getReviewer(), action };
    if (action === "approve_note") {
      payload.note = (customNote !== null ? customNote : els.noteInput.value).trim().slice(0, 140);
    }
    const visIdx = state.selectedIndex;
    const masterIdx = state.items.findIndex((r) => r.id === item.id);
    if (masterIdx === -1) return;

    const isSkip = action === "skip";
    const label = isSkip ? t("stSkipped") : t("stReadyExport");
    state.pending.set(item.id, item);
    state.items.splice(masterIdx, 1);
    bumpCount(els.cntQueue, -1);
    if (!isSkip) {
      bumpCount(els.cntApprovedNav, 1);
      bumpCount(els.cntApprovedInline, 1);
      bumpCount(els.cntApprovedExport, 1);
    }
    showToast(`${label}: ${item.normalized_url}`);
    els.noteInput.blur();
    const nextList = visibleItems();
    state.selectedIndex = nextList.length ? Math.min(visIdx, nextList.length - 1) : -1;
    renderGallery();
    const next = currentItem();
    if (next) {
      preloadAhead();
      scheduleLock(next.id);
    }
    maybeRefill();

    fetch(`/api/review/${item.id}/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }).then(async (res) => {
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.detail || `HTTP ${res.status}`);
      }
      state.pending.delete(item.id);
    }).catch((err) => {
      state.pending.delete(item.id);
      const at = Math.min(masterIdx, state.items.length);
      state.items.splice(at, 0, item);
      bumpCount(els.cntQueue, 1);
      if (!isSkip) {
        bumpCount(els.cntApprovedNav, -1);
        bumpCount(els.cntApprovedInline, -1);
        bumpCount(els.cntApprovedExport, -1);
      }
      const restoredIdx = visibleItems().findIndex((r) => r.id === item.id);
      if (restoredIdx !== -1) state.selectedIndex = restoredIdx;
      renderGallery();
      preloadAhead();
      showToast(err.message);
    });
  }

  /* Export & Auto-Submit */
  async function exportNext20() {
    try {
      const { res, data } = await postJson("/api/export-next-20", {
        reviewer: getReviewer(),
        limit: 20,
      });
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      if (!data.count) {
        showToast(t("toastNoApproved"));
        return;
      }
      state.lastExportBatchId = data.batch_id;
      els.exportTitle.textContent = `Batch #${data.batch_id} · ${t("linkCount", { n: data.count })} (@${data.reviewer})`;
      els.exportTextarea.value = data.text;
      els.exportModal.classList.add("open");
      await copyText(data.text);
      showToast(t("toastCopiedBatch", { id: data.batch_id, n: data.count }));
      await Promise.all([loadQueue(), loadBatches()]);
    } catch (err) {
      showToast(err.message);
    }
  }

  async function runAutoSubmitNow() {
    const mode = els.autoSubmitMode.value;
    els.btnAutoSubmitNow.disabled = true;
    try {
      const { res, data } = await postJson("/api/pipeline/auto-submit", {
        reviewer: getReviewer(),
        mode,
        limit: 20,
      });
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      if (!data.count) {
        showToast(t("toastNoApproved"));
        return;
      }
      const sub = data.submit || {};
      showToast(sub.ok
        ? `Batch #${data.batch_id} → ${t("stSubmitted")}`
        : `Batch #${data.batch_id}: ${sub.detail || "failed"}`);
      await Promise.all([loadQueue(), loadBatches()]);
    } catch (err) {
      showToast(err.message);
    } finally {
      els.btnAutoSubmitNow.disabled = false;
    }
  }

  async function autoSubmitBatchById(batchId) {
    try {
      const { res, data } = await postJson(`/api/batches/${batchId}/auto-submit`, {
        reviewer: getReviewer(),
      });
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      const sub = data.submit || {};
      showToast(sub.ok
        ? `Batch #${batchId} → ${t("stSubmitted")}`
        : `Batch #${batchId}: ${sub.detail || "failed"}`);
      await Promise.all([loadQueue(), loadBatches()]);
    } catch (err) {
      showToast(err.message);
    }
  }

  /* Navigation */
  function setActiveTab(tab) {
    const valid = ["dashboard", "collect", "review", "export"].includes(tab) ? tab : "dashboard";
    state.activeTab = valid;
    localStorage.setItem("active_tab", valid);
    document.querySelectorAll(".nav-pill[data-tab]").forEach((btn) => {
      const isAct = btn.dataset.tab === valid;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-selected", String(isAct));
    });
    document.querySelectorAll(".tab-panel[data-panel]").forEach((panel) => {
      const isAct = panel.dataset.panel === valid;
      panel.hidden = !isAct;
      panel.classList.toggle("active", isAct);
    });
    if (valid === "review") {
      const cur = currentItem();
      if (cur) scheduleLock(cur.id);
    }
  }

  document.querySelectorAll(".nav-pill[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => setActiveTab(btn.dataset.tab));
  });
  document.querySelectorAll("[data-jump-tab]").forEach((el) => {
    el.addEventListener("click", () => setActiveTab(el.dataset.jumpTab));
  });
  const brandHome = document.getElementById("brandHome");
  if (brandHome) brandHome.addEventListener("click", (ev) => { ev.preventDefault(); setActiveTab("dashboard"); });
  const btnDashStartReview = document.getElementById("btnDashStartReview");
  if (btnDashStartReview) btnDashStartReview.addEventListener("click", () => setActiveTab("review"));
  const btnDashExport20 = document.getElementById("btnDashExport20");
  if (btnDashExport20) btnDashExport20.addEventListener("click", exportNext20);
  const btnDashGoCollect = document.getElementById("btnDashGoCollect");
  if (btnDashGoCollect) btnDashGoCollect.addEventListener("click", () => setActiveTab("collect"));
  const btnDashSeeAllBatches = document.getElementById("btnDashSeeAllBatches");
  if (btnDashSeeAllBatches) btnDashSeeAllBatches.addEventListener("click", () => setActiveTab("export"));
  const btnDashRunOnce = document.getElementById("btnDashRunOnce");
  if (btnDashRunOnce) btnDashRunOnce.addEventListener("click", runAutoCycle);
  const btnDashReverify = document.getElementById("btnDashReverify");
  if (btnDashReverify) btnDashReverify.addEventListener("click", runReverifyApproved);
  const btnGoExport = document.getElementById("btnGoExport");
  if (btnGoExport) btnGoExport.addEventListener("click", () => setActiveTab("export"));

  if (els.dashRecentBatches) {
    els.dashRecentBatches.addEventListener("click", async (ev) => {
      const copyBtn = ev.target.closest("button[data-dash-copy]");
      if (!copyBtn) return;
      const bid = Number(copyBtn.dataset.dashCopy);
      const batch = state.batches.find((b) => Number(b.id) === bid);
      if (batch && batch.text) {
        await copyText(batch.text);
        showToast(t("toastCopiedBatch", { id: bid, n: batch.links.length }));
      }
    });
  }

  /* Event Delegation & Controls */
  els.batchesList.addEventListener("click", async (ev) => {
    const copyBtn = ev.target.closest("button[data-batch-copy]");
    if (copyBtn) {
      const bid = Number(copyBtn.dataset.batchCopy);
      const batch = state.batches.find((b) => Number(b.id) === bid);
      if (batch && batch.text) {
        await copyText(batch.text);
        showToast(t("toastCopiedBatch", { id: bid, n: batch.links.length }));
      }
      return;
    }
    const autoSubBtn = ev.target.closest("button[data-batch-autosubmit]");
    if (autoSubBtn) {
      await autoSubmitBatchById(Number(autoSubBtn.dataset.batchAutosubmit));
      return;
    }
    const batchStatusBtn = ev.target.closest("button[data-batch-status]");
    if (batchStatusBtn) {
      await markBatchStatus(Number(batchStatusBtn.dataset.batchId), batchStatusBtn.dataset.batchStatus);
      return;
    }
    const urlStatusBtn = ev.target.closest("button[data-url-id]");
    if (urlStatusBtn) {
      await markUrlStatus(Number(urlStatusBtn.dataset.urlId), urlStatusBtn.dataset.urlStatus);
    }
  });

  els.gallery.addEventListener("click", async (ev) => {
    const btn = ev.target.closest("button[data-act]");
    if (btn) {
      ev.stopPropagation();
      const idx = Number(btn.dataset.idx);
      const act = btn.dataset.act;
      if (idx !== state.selectedIndex) await selectIndex(idx, false);
      if (act === "approve_note") {
        els.noteInput.focus();
        els.noteInput.select();
      } else {
        await submitDecision(act);
      }
      return;
    }
    const card = ev.target.closest(".card[data-idx]");
    if (card) await selectIndex(Number(card.dataset.idx), true);
  });

  document.querySelectorAll("#langToggle button[data-lang]").forEach((btn) => {
    btn.addEventListener("click", () => applyLanguage(btn.dataset.lang));
  });

  els.btnTheme.addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
    document.documentElement.dataset.theme = next;
    localStorage.setItem("theme", next);
    syncThemeIcon();
  });

  document.querySelectorAll("button[data-batch-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.batchFilter = btn.dataset.batchFilter || "all";
      document.querySelectorAll("button[data-batch-filter]").forEach((b) => {
        b.classList.toggle("active", b === btn);
      });
      renderBatches();
    });
  });

  const btnHelp = document.getElementById("btnHelp");
  const btnCloseHelp = document.getElementById("btnCloseHelp");
  if (btnHelp && els.helpModal) btnHelp.addEventListener("click", () => els.helpModal.classList.add("open"));
  if (btnCloseHelp && els.helpModal) btnCloseHelp.addEventListener("click", () => els.helpModal.classList.remove("open"));
  if (els.helpModal) {
    els.helpModal.addEventListener("click", (ev) => {
      if (ev.target === els.helpModal) els.helpModal.classList.remove("open");
    });
  }

  els.btnAutoOnce.addEventListener("click", runAutoCycle);
  els.btnAutoLoop.addEventListener("click", toggleAutoLoop);
  els.btnAutoSubmitNow.addEventListener("click", runAutoSubmitNow);
  document.getElementById("btnCollect").addEventListener("click", runCollect);
  document.getElementById("btnIngest").addEventListener("click", runIngest);
  document.getElementById("btnVerify").addEventListener("click", runVerifyQueue);
  document.getElementById("btnReverifyApproved").addEventListener("click", runReverifyApproved);
  document.getElementById("btnTriageApi").addEventListener("click", runTriageApi);
  document.getElementById("btnTriageExport").addEventListener("click", runTriageExportPrompts);
  document.getElementById("btnTriageImport").addEventListener("click", runTriageImport);

  function setFilterMode(mode) {
    const nextMode = (mode === "illegal" || mode === "judol" || mode === "unscored") ? mode : "all";
    const scopeChanged = (state.filterMode === "unscored") !== (nextMode === "unscored");
    state.filterMode = nextMode;
    localStorage.setItem("gallery_filter", state.filterMode);
    if (scopeChanged) {
      state.items = [];
      state.exhausted = false;
      state.selectedIndex = -1;
      loadQueue();
      return;
    }
    const list = visibleItems();
    state.selectedIndex = list.length ? 0 : -1;
    renderGallery();
    if (list.length) {
      preloadAhead();
      scheduleLock(list[0].id);
    }
    maybeRefill();
  }
  if (els.btnFilterAll) els.btnFilterAll.addEventListener("click", () => setFilterMode("all"));
  if (els.btnFilterIllegal) els.btnFilterIllegal.addEventListener("click", () => setFilterMode("illegal"));
  if (els.btnFilterJudol) els.btnFilterJudol.addEventListener("click", () => setFilterMode("judol"));
  if (els.btnFilterUnscored) els.btnFilterUnscored.addEventListener("click", () => setFilterMode("unscored"));
  if (els.btnLoadMore) els.btnLoadMore.addEventListener("click", () => maybeRefill(true, 30));

  document.getElementById("btnRefresh").addEventListener("click", () => Promise.all([loadQueue(), loadBatches()]));
  document.getElementById("btnRefreshBatches").addEventListener("click", loadBatches);
  document.getElementById("btnExport").addEventListener("click", exportNext20);
  document.getElementById("btnApprove").addEventListener("click", () => submitDecision("approve"));
  document.getElementById("btnApproveNote").addEventListener("click", () => submitDecision("approve_note"));
  document.getElementById("btnSkip").addEventListener("click", () => submitDecision("skip"));
  document.getElementById("btnCloseExport").addEventListener("click", () => els.exportModal.classList.remove("open"));
  document.getElementById("btnCopyExport").addEventListener("click", async () => {
    await copyText(els.exportTextarea.value);
    showToast(t("toastCopiedClip"));
  });
  document.getElementById("btnModalSubmitted").addEventListener("click", async () => {
    if (state.lastExportBatchId) {
      await markBatchStatus(state.lastExportBatchId, "submitted");
      els.exportModal.classList.remove("open");
    }
  });
  document.getElementById("btnModalClaimed").addEventListener("click", async () => {
    if (state.lastExportBatchId) {
      await markBatchStatus(state.lastExportBatchId, "claimed_external");
      els.exportModal.classList.remove("open");
    }
  });

  function openZoom() {
    if (!els.inspImg.src) return;
    els.zoomImg.src = els.inspImg.src;
    els.zoomModal.classList.add("open");
  }
  els.inspImg.addEventListener("click", openZoom);
  const btnInspZoom = document.getElementById("btnInspZoom");
  if (btnInspZoom) btnInspZoom.addEventListener("click", openZoom);
  const btnInspCopyUrl = document.getElementById("btnInspCopyUrl");
  if (btnInspCopyUrl) {
    btnInspCopyUrl.addEventListener("click", async () => {
      const item = currentItem();
      if (!item) return;
      const target = item.final_normalized_url || item.normalized_url || "";
      if (target) {
        await copyText(target);
        showToast(`${t("copyShortBtn")}: ${target}`);
      }
    });
  }
  els.zoomModal.addEventListener("click", () => els.zoomModal.classList.remove("open"));

  /* Keyboard Shortcuts (Active Only in Review Tab) */
  document.addEventListener("keydown", async (ev) => {
    const tag = (ev.target && ev.target.tagName) ? ev.target.tagName.toLowerCase() : "";
    const isTyping = tag === "input" || tag === "textarea" || tag === "select";

    if (ev.key === "Escape") {
      els.exportModal.classList.remove("open");
      els.zoomModal.classList.remove("open");
      if (els.helpModal) els.helpModal.classList.remove("open");
      if (isTyping) ev.target.blur();
      return;
    }

    if (ev.target === els.noteInput && ev.key === "Enter" && !ev.shiftKey) {
      ev.preventDefault();
      await submitDecision("approve_note");
      return;
    }

    const modalOpen = els.exportModal.classList.contains("open")
      || els.zoomModal.classList.contains("open")
      || (els.helpModal && els.helpModal.classList.contains("open"));
    if (state.activeTab !== "review" || modalOpen || isTyping || ev.ctrlKey || ev.metaKey || ev.altKey) return;

    const key = ev.key.toLowerCase();
    if (key === "a") {
      ev.preventDefault();
      await submitDecision("approve");
    } else if (key === "n") {
      ev.preventDefault();
      if (currentItem()) {
        els.noteInput.focus();
        els.noteInput.select();
        showToast(t("toastNotePrompt"));
      }
    } else if (key === "x") {
      ev.preventDefault();
      await submitDecision("skip");
    } else if (key === "arrowright" || key === "j") {
      ev.preventDefault();
      await selectIndex(state.selectedIndex + 1, true);
    } else if (key === "arrowleft" || key === "k") {
      ev.preventDefault();
      await selectIndex(state.selectedIndex - 1, true);
    }
  });

  /* Hackathon 303 Dossier Builder */
  const dossierEls = {
    seed: document.getElementById("dossierSeedInput"),
    cat: document.getElementById("dossierCatSelect"),
    team: document.getElementById("dossierTeamInput"),
    contact: document.getElementById("dossierContactInput"),
    status: document.getElementById("statusDossier"),
    list: document.getElementById("submissionsList"),
    btnEnrich: document.getElementById("btnEnrichDossier"),
    btnRefresh: document.getElementById("btnRefreshSubmissions"),
    cooldown: document.getElementById("submitCooldownBadge"),
  };

  if (dossierEls.team) {
    dossierEls.team.value = localStorage.getItem("h303_team") || "";
    dossierEls.team.addEventListener("change", () => localStorage.setItem("h303_team", dossierEls.team.value.trim()));
  }
  if (dossierEls.contact) {
    dossierEls.contact.value = localStorage.getItem("h303_contact") || "";
    dossierEls.contact.addEventListener("change", () => localStorage.setItem("h303_contact", dossierEls.contact.value.trim()));
  }

  let cooldownTimer = null;
  function updateCooldownBadge() {
    if (!dossierEls.cooldown) return;
    const until = Number(localStorage.getItem("h303_cooldown_until") || 0);
    const remSec = Math.ceil((until - Date.now()) / 1000);
    if (remSec <= 0) {
      dossierEls.cooldown.textContent = t("cooldownReady");
      dossierEls.cooldown.className = "badge-neutral tabular";
      clearInterval(cooldownTimer);
      cooldownTimer = null;
      return;
    }
    const mm = String(Math.floor(remSec / 60)).padStart(2, "0");
    const ss = String(remSec % 60).padStart(2, "0");
    dossierEls.cooldown.textContent = state.lang === "en" ? `Wait ${mm}:${ss}` : `Jeda ${mm}:${ss}`;
    dossierEls.cooldown.className = "st-pill st-exported tabular";
  }
  function startSubmitCooldown() {
    localStorage.setItem("h303_cooldown_until", String(Date.now() + 5 * 60 * 1000));
    clearInterval(cooldownTimer);
    updateCooldownBadge();
    cooldownTimer = setInterval(updateCooldownBadge, 1000);
  }
  updateCooldownBadge();
  if (Number(localStorage.getItem("h303_cooldown_until") || 0) > Date.now()) {
    cooldownTimer = setInterval(updateCooldownBadge, 1000);
  }

  let submissionsCache = [];

  function renderSubmissions() {
    if (!dossierEls.list) return;
    if (!submissionsCache.length) {
      dossierEls.list.innerHTML = `<div style="padding:16px;text-align:center;color:var(--ink-3);font-size:12px;">Belum ada dossier. Masukkan <strong>seed_domain</strong> di atas atau klik <strong>Buat Dossier 303</strong> dari tab Review.</div>`;
      return;
    }
    dossierEls.list.innerHTML = submissionsCache.map((s) => {
      const score = s.score || { raw_score: s.raw_score || 0, capped_score: s.capped_score || 0, cap: 20 };
      const checks = (s.checklist || []).map((c) => `
        <span class="chk-pill ${c.ok ? "chk-ok" : "chk-warn"}" title="${escapeHtml(c.label)}">${c.ok ? "✓" : "!"} ${escapeHtml(c.key)}</span>
      `).join("");
      const stCls = s.status === "submitted" ? "st-submitted" : "st-exported";
      const claimCount = (s.claims_json?.claims || []).length;
      return `
        <div class="sub-card" data-sub-id="${s.id}">
          <div class="sub-top">
            <div class="sub-meta">
              <strong class="mono">${escapeHtml(s.submission_code)}</strong>
              <span class="url-text">${escapeHtml(s.seed_domain)}</span>
              <span class="badge-neutral">${escapeHtml(s.category_claim)}</span>
              <span class="st-pill ${stCls}">${escapeHtml(s.status)}</span>
              <span class="badge-neutral tabular" title="Total klaim: ${score.raw_score} · Cap 20/klaster">Skor: <strong>${score.capped_score}/20</strong> (${claimCount} klaim · ${s.page_count || 3} hal)</span>
            </div>
            <div class="sub-actions">
              <button type="button" class="btn btn-secondary btn-sm" data-sub-copy="${s.id}">Salin Metadata</button>
              <a class="btn btn-secondary btn-sm" href="/api/submissions/${s.id}/claims.json" download>claims.json</a>
              <a class="btn btn-secondary btn-sm" href="/api/submissions/${s.id}/dossier.pdf" download>dossier.pdf</a>
              <a class="btn btn-primary btn-sm" href="/api/submissions/${s.id}/bundle.zip" download>Paket .zip</a>
              <button type="button" class="btn btn-success btn-sm" data-sub-submit="${s.id}">Tandai Submitted</button>
            </div>
          </div>
          <div class="sub-checks">${checks}</div>
          <form class="ticket-row" data-ticket-form="${s.id}">
            <select name="item_code" aria-label="Jenis tindakan">
              <option value="ACT_TICKET">ACT_TICKET (Abuse)</option>
              <option value="ACT_ADUAN">ACT_ADUAN (Komdigi)</option>
              <option value="ACT_ACK">ACT_ACK (Balasan)</option>
            </select>
            <input name="target" type="text" placeholder="Tujuan (mis. Namecheap / Komdigi)" style="flex:1;min-width:140px;" />
            <input name="ref_id" type="text" class="mono" placeholder="Nomor Tiket / Aduan asli" required style="flex:1;min-width:140px;" />
            <button type="submit" class="btn btn-secondary btn-sm">+ Tambah Tiket</button>
          </form>
        </div>
      `;
    }).join("");
  }

  async function loadSubmissions() {
    if (!dossierEls.list) return;
    try {
      const res = await fetch("/api/submissions?limit=30");
      if (!res.ok) return;
      const data = await res.json();
      submissionsCache = data.submissions || [];
      renderSubmissions();
    } catch (_) {}
  }

  async function runEnrichDossier() {
    if (!dossierEls.seed || !dossierEls.btnEnrich) return;
    const rawDomain = dossierEls.seed.value.trim();
    if (!rawDomain) {
      showToast("Masukkan seed_domain terlebih dahulu.");
      return;
    }
    dossierEls.btnEnrich.disabled = true;
    if (dossierEls.status) dossierEls.status.textContent = "Mengumpulkan bukti (DNS, RDAP, crt.sh, screenshot + timestamp WIB, AI Netra)...";
    try {
      const { res, data } = await postJson("/api/submissions/enrich", {
        seed_domain: rawDomain,
        category_claim: dossierEls.cat ? dossierEls.cat.value : "judol",
        team_name: dossierEls.team ? dossierEls.team.value.trim() : "",
        contact_email: dossierEls.contact ? dossierEls.contact.value.trim() : "",
      });
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      dossierEls.seed.value = "";
      if (dossierEls.status) {
        dossierEls.status.textContent = `Dossier ${data.claims.submission_id} siap (${data.score.capped_score}/20 poin, ${data.page_count} halaman).`;
      }
      showToast(`Dossier ${data.claims.submission_id} berhasil dibuat!`);
      await loadSubmissions();
    } catch (err) {
      if (dossierEls.status) dossierEls.status.textContent = err.message;
      showToast(`Gagal membuat dossier: ${err.message}`);
    } finally {
      dossierEls.btnEnrich.disabled = false;
    }
  }

  if (dossierEls.btnEnrich) dossierEls.btnEnrich.addEventListener("click", runEnrichDossier);
  if (dossierEls.btnRefresh) dossierEls.btnRefresh.addEventListener("click", loadSubmissions);

  const btnInspMakeDossier = document.getElementById("btnInspMakeDossier");
  if (btnInspMakeDossier) {
    btnInspMakeDossier.addEventListener("click", () => {
      const item = currentItem();
      if (!item || !dossierEls.seed) return;
      const raw = item.final_normalized_url || item.normalized_url || "";
      dossierEls.seed.value = raw.split("/")[0].replace(/^www\./i, "");
      setActiveTab("export");
      dossierEls.seed.focus();
      showToast(`Domain ${dossierEls.seed.value} siap dibuat dossier.`);
    });
  }

  if (dossierEls.list) {
    dossierEls.list.addEventListener("click", async (ev) => {
      const copyBtn = ev.target.closest("button[data-sub-copy]");
      if (copyBtn) {
        const sub = submissionsCache.find((x) => Number(x.id) === Number(copyBtn.dataset.subCopy));
        if (sub && sub.claims_json) {
          const c = sub.claims_json;
          const meta = `seed_domain: ${c.seed_domain}\ncategory_claim: ${c.category_claim}\nfound_at: ${c.found_at}`;
          await copyText(meta);
          showToast(`Metadata ${c.seed_domain} disalin.`);
        }
        return;
      }
      const subBtn = ev.target.closest("button[data-sub-submit]");
      if (subBtn) {
        const sid = Number(subBtn.dataset.subSubmit);
        const res = await fetch(`/api/submissions/${sid}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ status: "submitted" }),
        });
        if (res.ok) {
          startSubmitCooldown();
          showToast("Submission ditandai submitted. Timer jeda 5 menit dimulai!");
          await loadSubmissions();
        }
      }
    });

    dossierEls.list.addEventListener("submit", async (ev) => {
      const form = ev.target.closest("form[data-ticket-form]");
      if (!form) return;
      ev.preventDefault();
      const sid = Number(form.dataset.ticketForm);
      const sub = submissionsCache.find((x) => Number(x.id) === sid);
      const fd = new FormData(form);
      const refId = String(fd.get("ref_id") || "").trim();
      if (!refId || !sub) return;
      const tickets = [...(sub.abuse_tickets || []), {
        item_code: String(fd.get("item_code") || "ACT_TICKET"),
        target: String(fd.get("target") || "").trim() || "Abuse Desk",
        ref_id: refId,
        status: "Terkirim",
      }];
      const res = await fetch(`/api/submissions/${sid}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ abuse_tickets: tickets }),
      });
      if (res.ok) {
        showToast(`Tiket ${refId} ditambahkan ke dossier.`);
        await loadSubmissions();
      }
    });
  }

  setActiveTab(state.activeTab);
  applyLanguage(state.lang);
  loadQueue();
  loadBatches();
  loadSubmissions();
})();
