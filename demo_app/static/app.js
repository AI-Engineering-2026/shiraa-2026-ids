(() => {
  "use strict";

  const I18N = {
    en: {
      proto_banner:
        "HACKATHON PROTOTYPE — Network flow threat detection — file analysis + live monitoring (60-s micro-batches)",
      sidebar_kicker: "Flow Threat Agent",
      sidebar_brand: "Threat Matrix SOC",
      nav_overview: "Command Overview",
      nav_live: "Live Monitoring",
      nav_flows: "Threats & Flow Logs",
      nav_schema: "83-Feature Validator",
      nav_calib: "Calibration & Engine",
      lbl_quick_samples: "Built-In Synthetic Samples (RFC-5737)",
      synthetic_badge: "Synthetic demo data — hand-built feature vectors, not captured traffic",
      synthetic_badge_short: "Synthetic sample",
      sys_status_lbl: "Engine Status",
      sys_active: "Active",
      badge_prototype: "Hackathon Prototype",
      subtitle:
        "Network flow threat detection — file analysis + live monitoring (60-s micro-batches) • Causal TCN + Patch Transformer + LightGBM B2 on 83 Flow Features",
      upload_title: "Drop CSV or Parquet Network Flow File Here (Max 25 MB)",
      upload_hint:
        "Validates 83 modified-CICFlowMeter features, column order & timestamps • Defaults to Server 2 v2 calibration",
      btn_browse: "Select CSV / Parquet",
      lbl_profile: "Calibration Profile",
      lbl_budget: "Operating Threshold",
      empty_title: "Ready for Network Flow File Analysis or Live Monitoring",
      empty_desc:
        "Upload a real CSV/Parquet capture above (evaluated with Server 2 v2 calibration), inspect live 60-second micro-batch detections on Server 2, or run a synthetic test sample.",
      btn_open_live: "Open Live Monitoring (60-s Micro-Batches)",
      btn_launch_demo: "Run 300-Flow Synthetic Sample",
      btn_launch_shuf: "Test Shuffled 83-Column Validator",
      kpi_flows: "Analyzed Network Flows",
      kpi_consensus: "Flagged Threat Flows",
      kpi_models_split: "Model Alerts (NN / B2)",
      tag_real_infer: "Real model · synthetic input",
      kpi_peak: "Peak NN Score",
      sec_cores: "Detection Pipeline Cores Status",
      sec_cores_sub: "Telemetry from the 4 internal stages of the flow threat engine",
      chart_timeline_title: "Temporal Flow Detection Score Timeline",
      chart_timeline_sub:
        "Hover over chart to inspect 3-seed ensemble probabilities vs. active NN threshold",
      leg_nn: "NN Mean",
      leg_b2: "LightGBM B2 (Score)",
      leg_th: "NN Threshold",
      chart_hosts_title: "Source Host Behavioral Risk",
      chart_hosts_sub: "Click any source IP to filter threats & inspect its flows",
      sec_threat_feed: "Active Threat Detections Monitor",
      sec_threat_feed_sub: "Highest-scoring suspicious flows detected under active calibration",
      btn_open_full_table: "Open Full Flow Table & Export",
      sec_dist_title: "Ensemble Score Distribution",
      sec_dist_sub: "Distribution of 3-seed NN and B2 probabilities across analyzed flows",
      sec_table: "Flow-Level Detection Results & 3-Seed Verification",
      btn_dl_csv: "Download Results (CSV)",
      btn_dl_parquet: "Download Results (Parquet)",
      flt_all: "All Flows",
      flt_consensus: "Primary Alerts",
      flt_any: "Any Alert",
      flt_benign: "Benign Only",
      sec_validation: "83-Feature Schema, Canonical Order & Data Health Verification",
      perf_prep: "Preprocessing Latency",
      perf_prep_sub: "log1p + StandardScaler + 128-window",
      perf_infer: "Ensemble Inference",
      perf_infer_sub: "3× ONNX Neural + 3× LightGBM B2",
      perf_tput: "Engine Throughput",
      perf_tput_sub: "Flows analyzed per second",
      perf_sha: "Bundle Integrity",
      perf_sha_sub: "Cryptographic SHA-256 verified",
      calib_matrix_title: "Calibration Profiles & Legacy CIC Thresholds",
      calib_matrix_sub:
        "Server 2 v2 calibration is recommended for real traffic; CIC entries reflect original v1 calibration copied unchanged into the v2 bundle",
      sha_ledger_title: "Unmodified Model Bundle SHA-256 Ledger",
      sha_ledger_sub:
        "Verified at startup against BUNDLE_SHA256.txt (zero weight or runtime modifications)",
      verified_res_title: "Verified Evaluation Results & Known Limitations (Server 2)",
      verified_res_sub:
        "Exact measured outcomes and conditions on real internet traffic without synthetic extrapolation",
      th_vres_metric: "Result",
      th_vres_val: "Value",
      th_vres_src: "Source / conditions",
      live_explain:
        "Traffic is processed in 60-second micro-batches; an alert appears about 1–1.5 minutes after the activity starts.",
      live_mask_ip: "Mask IPs for Screen Recording (203.0.113.x)",
      live_show_suppressed: "Show allow-listed rows",
      live_btn_refresh: "Refresh Now",
      live_kpi_service: "Capture & Scoring Service",
      live_kpi_batch: "Last 60-s Batch",
      live_kpi_lag: "Batch Pipeline Lag",
      live_kpi_alerts: "Active Source Alerts Today",
      live_kpi_types: "Count by Alert Type",
      live_sec_alerts: "Current Source Alerts (alerts_current.csv)",
      live_sec_events: "Latest Alert & System Event Stream (alerts.jsonl)",
      live_sec_events_sub: "Tail of the newest 100 new / update / system events (newest first)",
      th_live_src: "Src IP",
      th_live_type: "Alert Type",
      th_live_sev: "Severity",
      th_live_reasons: "Reasons",
      th_live_nn: "nn_max",
      th_live_flows: "Flows",
      th_live_nports: "n_ports",
      th_live_topport: "top_port",
      th_live_first: "first_seen",
      th_live_last: "last_seen",
      nav_sensors: "Connected Servers",
      live_lbl_server: "Server:",
      sensor_calib_tag: "Server 2 threshold",
      sensor_calib_notice:
        "Threshold 0.0431 is calibrated on Server 2 traffic and is reused here without recalibration.",
      sensors_title: "Connected Servers — Push-Only Remote Capture Sensors",
      sensors_sub:
        "Connect any owned or authorised Linux host over outbound TLS (60-s classic PCAP chunks). The central server stores zero SSH keys or host passwords.",
      btn_add_server: "+ Connect a Server",
      sensors_table_title: "Registered Capture Sensors & Built-In Central Node",
      sensors_table_sub:
        "Up to 3 active remote sensor processors run concurrently alongside built-in Server 2 live capture",
      th_sen_name: "Name",
      th_sen_status: "Status",
      th_sen_upload: "Last Upload",
      th_sen_batch: "Last Batch",
      th_sen_lag: "Lag",
      th_sen_alerts: "High / Med Alerts",
      th_sen_actions: "Actions",
      modal_add_title: "Connect a Remote Server",
      warn_auth_only: "Install only on servers you own or are authorised to monitor.",
      warn_deps: "Needs root, tcpdump, Docker is NOT needed on the monitored server.",
      warn_lan_span:
        "For other machines on a LAN, install the sensor on each machine, or on a host connected to a switch mirror (SPAN) port.",
      lbl_sen_name: "Server Name / ID",
      lbl_sen_ips: "Server Public IP(s) (comma-separated)",
      btn_cancel: "Cancel",
      btn_create_sensor: "Generate Sensor Token & Install Command",
      btn_creating_sensor: "Registering...",
      btn_delete_sensor: "Delete",
      msg_token_once:
        "Sensor registered! Save or run the command now — the token is shown ONCE and only its SHA-256 hash is stored on the server.",
      msg_token_hidden_record:
        "Sensor registered! One-time token is hidden because Record Mode (Mask IPs) is active.",
      err_sensor_name_req: "Please enter a server name or ID (e.g., srv1).",
      err_sensor_ips_req: "Please enter at least one server IP address (IPv4 or IPv6).",
      lbl_token_once: "One-Time Bearer Token",
      lbl_install_cmd: "Run on the Monitored Server",
      btn_copy_cmd: "Copy Command",
      btn_done: "Done",
      footer_note:
        "Hackathon Prototype • Powered by Unmodified IDSRuntime (ONNX QualityAwareDetector + LightGBM B2) • File Analysis + 60-s Live Micro-Batches",
      ph_flow_search: "Filter by IP, Port, Protocol, Verdict...",
      ph_schema_search: "Search 83 canonical feature names...",
      lang_btn_next: "العربية (RTL)",
    },
    ar: {
      proto_banner:
        "نسخة نموذج أولي للهاكثون (HACKATHON PROTOTYPE) — كشف التهديدات في تدفقات الشبكة — تحليل الملفات + المراقبة الحيّة (دفعات مصغّرة كل 60 ثانية)",
      sidebar_kicker: "وكيل كشف تدفقات الشبكة",
      sidebar_brand: "مركز رصد التهديدات",
      nav_overview: "لوحة القيادة العامة",
      nav_live: "المراقبة الحيّة",
      nav_sensors: "الخوادم المتصلة",
      nav_flows: "التهديدات وسجل التدفقات",
      nav_schema: "فاحص الـ 83 خاصية",
      nav_calib: "المعايرة وسلامة المحرك",
      lbl_quick_samples: "عينات عرض اصطناعية مدمجة (RFC-5737)",
      synthetic_badge: "بيانات عرض اصطناعية — قيم خصائص مبنية يدوياً، ليست ترافيك ملتقطاً",
      synthetic_badge_short: "بيانات اصطناعية",
      sys_status_lbl: "حالة المحرك",
      sys_active: "نشط",
      badge_prototype: "نسخة Prototype للهاكثون",
      subtitle:
        "كشف التهديدات في تدفقات الشبكة — تحليل الملفات + المراقبة الحيّة (دفعات كل 60 ثانية) • Causal TCN + Patch Transformer + LightGBM B2 على 83 خاصية تدفق",
      upload_title: "اسحب وأفلت ملف التدفقات بصيغة CSV أو Parquet هنا (بحد أقصى 25 ميجابايت)",
      upload_hint:
        "يتحقق من الـ 83 خاصية وترتيب الأعمدة والتوقيت • يستخدم افتراضياً معايرة سيرفر 2 (موديول v2)",
      btn_browse: "اختر ملف CSV / Parquet",
      lbl_profile: "ملف معايرة العتبات",
      lbl_budget: "عتبة التشغيل",
      empty_title: "جاهز لتحليل ملفات التدفقات أو المراقبة الحيّة",
      empty_desc:
        "ارفع ملف CSV أو Parquet حقيقي بالأعلى (يُفحص بمعايرة سيرفر 2 لموديول v2)، أو افتح المراقبة الحيّة لدفعات الـ 60 ثانية على السيرفر، أو شغّل عينة اختبار اصطناعية.",
      btn_open_live: "فتح المراقبة الحيّة (دفعات كل 60 ثانية)",
      btn_launch_demo: "تشغيل العينة الاصطناعية (300 تدفق)",
      btn_launch_shuf: "اختبار فاحص ترتيب الـ 83 عموداً",
      kpi_flows: "إجمالي التدفقات المحللة",
      kpi_consensus: "التدفقات المشبوهة المرصودة",
      kpi_models_split: "تنبيهات النموذجين (NN / B2)",
      tag_real_infer: "موديول حقيقي · مدخلات اصطناعية",
      kpi_peak: "أعلى درجة NN مسجلة",
      sec_cores: "حالة أنوية خط الكشف الداخلي",
      sec_cores_sub: "قياسات من المراحل الأربع الداخلية لمحرك كشف تهديدات التدفقات",
      chart_timeline_title: "الخط الزمني لدرجات كشف التهديدات عبر التدفقات",
      chart_timeline_sub:
        "مرّر المؤشر فوق الرسم لفحص احتمالات البذور الثلاث مقارنةً بعتبة NN النشطة",
      leg_nn: "متوسط NN",
      leg_b2: "درجة LightGBM B2",
      leg_th: "عتبة NN",
      chart_hosts_title: "المخاطر السلوكية حسب عنوان المصدر",
      chart_hosts_sub: "انقر على أي عنوان مصدر لتصفية التهديدات وجدول التدفقات",
      sec_threat_feed: "راصد التهديدات النشطة المكتشفة",
      sec_threat_feed_sub: "أعلى التدفقات المشبوهة درجةً وفق ملف المعايرة النشط",
      btn_open_full_table: "فتح الجدول الكامل وتنزيل النتائج",
      sec_dist_title: "توزيع درجات الاستدلال للنموذجين",
      sec_dist_sub: "توزيع احتمالات البذور الثلاث لكل من NN وB2 عبر التدفقات",
      sec_table: "جدول نتائج التدفقات والتحقق من البذور الثلاث",
      btn_dl_csv: "تنزيل النتائج (CSV)",
      btn_dl_parquet: "تنزيل النتائج (Parquet)",
      flt_all: "كل التدفقات",
      flt_consensus: "الإنذارات المعتمدة",
      flt_any: "أي تنبيه",
      flt_benign: "سليمة فقط (Benign)",
      sec_validation: "فحص مخطط الـ 83 خاصية والترتيب القياسي وصحة البيانات",
      perf_prep: "زمن المعالجة المسبقة",
      perf_prep_sub: "تحويل log1p + التقييس + نافذة 128 تدفقاً",
      perf_infer: "زمن الاستدلال المجمّع",
      perf_infer_sub: "3 بذور ONNX NN + 3 بذور LightGBM B2",
      perf_tput: "سرعة معالجة التدفقات",
      perf_tput_sub: "معدل التدفقات المحللة في الثانية",
      perf_sha: "سلامة حزمة النماذج",
      perf_sha_sub: "تحقق تشفيري SHA-256 بدون أي تعديل",
      calib_matrix_title: "ملفات المعايرة وعتبات CIC المرجعية",
      calib_matrix_sub:
        "معايرة سيرفر 2 (v2) هي الإعداد الموصى به للترافيك الحقيقي؛ ميزانيات CIC تعكس معايرة v1 الأصلية غير المعادة لـ v2",
      sha_ledger_title: "سجل بصمات SHA-256 لحزمة النماذج الأصلية",
      sha_ledger_sub:
        "تم التحقق عند بدء التشغيل مقابل BUNDLE_SHA256.txt (صفر تعديل على الأوزان أو الكود)",
      verified_res_title: "نتائج التقييم الموثّقة والقيود المعروفة (سيرفر 2)",
      verified_res_sub:
        "القياسات الفعلية وشروط الاختبار على ترافيك الإنترنت الحقيقي دون أي أرقام تقريبية مختلقة",
      th_vres_metric: "النتيجة",
      th_vres_val: "القيمة المسجّلة",
      th_vres_src: "المصدر / شروط الاختبار",
      live_explain:
        "تُعالج حركة الشبكة في دفعات مصغّرة كل 60 ثانية؛ يظهر التنبيه بعد نحو 1 إلى 1.5 دقيقة من بدء النشاط.",
      live_mask_ip: "إخفاء عناوين IP لتسجيل الشاشة (203.0.113.x)",
      live_show_suppressed: "إظهار المصادر المسموحة (allow-listed)",
      live_btn_refresh: "تحديث الآن",
      live_kpi_service: "حالة خدمة الرصد الحي",
      live_kpi_batch: "آخر دفعة (60 ثانية)",
      live_kpi_lag: "تأخر المعالجة (Lag)",
      live_kpi_alerts: "تنبيهات المصادر النشطة اليوم",
      live_kpi_types: "العدد حسب نوع التنبيه",
      live_sec_alerts: "جدول التنبيهات الحالية (alerts_current.csv)",
      live_sec_events: "سجل أحدث التنبيهات وأحداث النظام (alerts.jsonl)",
      live_sec_events_sub: "آخر 100 حدث (new / update / system) مرتبة من الأحدث للأقدم",
      th_live_src: "المصدر (src)",
      th_live_type: "نوع التنبيه",
      th_live_sev: "الخطورة",
      th_live_reasons: "الأسباب (reasons)",
      th_live_nn: "nn_max",
      th_live_flows: "التدفقات",
      th_live_nports: "n_ports",
      th_live_topport: "top_port",
      th_live_first: "أول ظهور",
      th_live_last: "آخر ظهور",
      live_lbl_server: "الخادم:",
      sensor_calib_tag: "عتبة سيرفر 2",
      sensor_calib_notice:
        "العتبة 0.0431 مُعايَرة على حركة سيرفر 2 ويُعاد استخدامها هنا دون إعادة معايرة.",
      sensors_title: "الخوادم المتصلة — مستشعرات التقاط بعيدة بنظام الدفع فقط (Push-Only)",
      sensors_sub:
        "اربط أي خادم Linux تملكه أو تملك تصريحاً بمراقبته عبر اتصال TLS صادر (دفعات PCAP كل 60 ثانية). لا يخزن الخادم المركزي أي مفاتيح SSH أو كلمات مرور.",
      btn_add_server: "+ ربط خادم جديد",
      sensors_table_title: "مستشعرات الالتقاط المسجّلة والعقدة المركزية المدمجة",
      sensors_table_sub:
        "يعمل بحد أقصى 3 معالجات لمستشعرات بعيدة بالتوازي مع الرصد الحي المدمج على سيرفر 2",
      th_sen_name: "الخادم",
      th_sen_status: "الحالة",
      th_sen_upload: "آخر رفع",
      th_sen_batch: "آخر دفعة",
      th_sen_lag: "التأخر (Lag)",
      th_sen_alerts: "تنبيهات عالية / متوسطة",
      th_sen_actions: "الإجراءات",
      modal_add_title: "ربط خادم بعيد للمراقبة",
      warn_auth_only: "ثبّت المستشعر فقط على الخوادم التي تملكها أو تملك تصريحاً رسمياً بمراقبتها.",
      warn_deps: "يتطلب صلاحية root وأداة tcpdump فقط؛ لا حاجة لتثبيت Docker على الخادم المُراقَب.",
      warn_lan_span:
        "لمراقبة أجهزة أخرى على الشبكة المحلية (LAN)، ثبّت المستشعر على كل جهاز، أو على مضيف متصل بمنفذ مرآة السويتش (SPAN).",
      lbl_sen_name: "اسم الخادم / المعرّف",
      lbl_sen_ips: "عناوين IP العامة للخادم (مفصولة بفواصل)",
      btn_cancel: "إلغاء",
      btn_create_sensor: "توليد رمز المستشعر وأمر التثبيت",
      btn_creating_sensor: "جارٍ التسجيل...",
      btn_delete_sensor: "حذف (Delete)",
      msg_token_once:
        "تم تسجيل المستشعر! انسخ الأمر الآن — يظهر الرمز السري مرة واحدة فقط ويُحفظ تجزئة SHA-256 فقط على الخادم.",
      msg_token_hidden_record:
        "تم تسجيل المستشعر! تم إخفاء رمز Bearer لأن وضع تسجيل الشاشة (إخفاء IP) مفعّل.",
      err_sensor_name_req: "يرجى إدخال اسم أو معرّف الخادم (مثال: srv1).",
      err_sensor_ips_req: "يرجى إدخال عنوان IP صالح واحد على الأقل (IPv4 أو IPv6).",
      lbl_token_once: "رمز Bearer (يُعرض مرة واحدة)",
      lbl_install_cmd: "نفّذ الأمر التالي على الخادم المُراقَب",
      btn_copy_cmd: "نسخ الأمر",
      btn_done: "تم",
      footer_note:
        "نسخة Prototype للهاكثون • تعمل بمحرك IDSRuntime الأصلي دون تعديل (ONNX QualityAwareDetector + LightGBM B2) • تحليل الملفات + مراقبة حيّة كل 60 ثانية",
      ph_flow_search: "ابحث بعنوان IP أو المنفذ أو البروتوكول أو النتيجة...",
      ph_schema_search: "ابحث في أسماء الخصائص الـ 83 القياسية...",
      lang_btn_next: "English (LTR)",
    },
  };

  const DEFAULT_CALIB_CATALOG = {
    default_upload_profile: "server2_v2",
    default_sample_profile: "cic_2017",
    default_sample_budget: "0.001",
    profiles: {
      server2_v2: {
        id: "server2_v2",
        has_budgets: false,
        nn_mean: 0.0431,
        b2_mean: null,
        b2_calibrated: false,
        label_en: "Server 2 calibration (v2)",
        label_ar: "معايرة سيرفر 2 (v2)",
        note_en:
          "NN threshold = 99th percentile of NN scores on the server's own outbound traffic (2026-11-28, 13,208 flows): about 1% of flows. B2 is not calibrated for this network and does not raise alarms in this profile.",
        note_ar:
          "عتبة NN = المئين 99 لدرجات الموديول على ترافيك السيرفر الصادر (2026-11-28، 13,208 تدفّق): حوالي 1% من التدفّقات. B2 غير معاير لهذه الشبكة ولا يطلق إنذارات في هذا الملف.",
        budgets: {},
      },
    },
  };

  const urlParams = new URLSearchParams(window.location.search);
  let currentLang = "en";
  let activeTab = "overview";
  let healthInfo = null;
  let currentData = null;
  let lastValidation = null;
  let lastValidationSource = "";
  let lastSource = null; // { type: 'sample', id } | { type: 'file', file }
  let userSelectedProfile = false;
  let activeFilter = "all";
  let selectedHost = null;
  const expandedRows = new Set();

  // Role detection: server injects <meta name="ids-view-role" content="admin|public">
  const roleMeta = document.querySelector('meta[name="ids-view-role"]');
  const isAdminView = Boolean(roleMeta && roleMeta.getAttribute("content") === "admin");
  document.body.classList.toggle("admin-view", isAdminView);
  document.body.classList.toggle("public-view", !isAdminView);

  function apiUrl(path) {
    const clean = String(path || "").replace(/^\/+/, "");
    return isAdminView ? `/admin/${clean}` : `/${clean}`;
  }

  // Live monitoring & connected sensors state
  const isRecordUrlMode = urlParams.get("record") === "1";
  let maskIpEnabled = isRecordUrlMode || !isAdminView;
  let showSuppressedRows = false;
  let selectedSensorId = urlParams.get("sensor") || "live";
  let sensorsList = [];
  let liveStatusData = null;
  let liveAlertsData = null;
  let liveEventsData = null;
  let liveRefreshTimer = null;

  // DOM Elements
  const adminLoginLink = document.getElementById("adminLoginLink");
  const fileControlStrip = document.getElementById("fileControlStrip");
  const activeSyntheticBanner = document.getElementById("activeSyntheticBanner");
  const dropZone = document.getElementById("dropZone");
  const fileInput = document.getElementById("fileInput");
  const browseBtn = document.getElementById("browseBtn");
  const profileSelect = document.getElementById("profileSelect");
  const budgetSelect = document.getElementById("budgetSelect");
  const calibProfileLabelText = document.getElementById("calibProfileLabelText");
  const calibProfileNoteText = document.getElementById("calibProfileNoteText");
  const statusAlert = document.getElementById("statusAlert");
  const emptyStateCard = document.getElementById("emptyStateCard");
  const navAlertBadge = document.getElementById("navAlertBadge");
  const navLiveBadge = document.getElementById("navLiveBadge");
  const navSensorsBadge = document.getElementById("navSensorsBadge");
  const navSchemaBadge = document.getElementById("navSchemaBadge");
  const rerunBtn = document.getElementById("rerunBtn");
  const jumpAllFlowsBtn = document.getElementById("jumpAllFlowsBtn");
  const openLiveFromHeroBtn = document.getElementById("openLiveFromHeroBtn");
  const langToggleBtn = document.getElementById("langToggleBtn");
  const langToggleLabel = document.getElementById("langToggleLabel");

  const valBadgesGrid = document.getElementById("valBadgesGrid");
  const valWarnings = document.getElementById("valWarnings");
  const sourceFileLabel = document.getElementById("sourceFileLabel");
  const schemaSearchBox = document.getElementById("schemaSearchBox");
  const manifestBody = document.getElementById("manifestBody");

  const flowsTableBody = document.getElementById("flowsTableBody");
  const tableCountLabel = document.getElementById("tableCountLabel");
  const searchBox = document.getElementById("searchBox");
  const sortSelect = document.getElementById("sortSelect");
  const exportCsvBtn = document.getElementById("exportCsvBtn");
  const exportParquetBtn = document.getElementById("exportParquetBtn");

  // Live & Sensors DOM Elements
  const liveSensorSelect = document.getElementById("liveSensorSelect");
  const liveRemoteCalibNotice = document.getElementById("liveRemoteCalibNotice");
  const liveActiveSensorTag = document.getElementById("liveActiveSensorTag");
  const liveMaskIpToggle = document.getElementById("liveMaskIpToggle");
  const sensorsMaskIpToggle = document.getElementById("sensorsMaskIpToggle");
  const liveShowSuppressedToggle = document.getElementById("liveShowSuppressedToggle");
  const liveRefreshNowBtn = document.getElementById("liveRefreshNowBtn");
  const liveRefreshStamp = document.getElementById("liveRefreshStamp");
  const liveRefreshStampText = document.getElementById("liveRefreshStampText");
  const liveUnavailableBox = document.getElementById("liveUnavailableBox");

  const sensorsTableBody = document.getElementById("sensorsTableBody");
  const sensorsActiveQuotaBadge = document.getElementById("sensorsActiveQuotaBadge");
  const sensorsRefreshBtn = document.getElementById("sensorsRefreshBtn");
  const openAddSensorModalBtn = document.getElementById("openAddSensorModalBtn");
  const addSensorModal = document.getElementById("addSensorModal");
  const closeAddSensorTopBtn = document.getElementById("closeAddSensorTopBtn");
  const cancelAddSensorBtn = document.getElementById("cancelAddSensorBtn");
  const addSensorForm = document.getElementById("addSensorForm");
  const sensorNameInput = document.getElementById("sensorNameInput");
  const sensorIpsInput = document.getElementById("sensorIpsInput");
  const addSensorError = document.getElementById("addSensorError");
  const submitAddSensorBtn = document.getElementById("submitAddSensorBtn");
  const sensorCreatedResult = document.getElementById("sensorCreatedResult");
  const createdTokenNotice = document.getElementById("createdTokenNotice");
  const createdSensorToken = document.getElementById("createdSensorToken");
  const toggleTokenBtn = document.getElementById("toggleTokenBtn");
  const createdInstallCmd = document.getElementById("createdInstallCmd");
  const copyInstallCmdBtn = document.getElementById("copyInstallCmdBtn");
  const doneSensorModalBtn = document.getElementById("doneSensorModalBtn");
  const toastRegion = document.getElementById("toastRegion");

  let isSubmittingSensor = false;
  let lastCreatedSensorModalData = null;
  let isTokenRevealed = false;

  function syncAdminLinkUi() {
    if (!adminLoginLink) return;
    const isAr = currentLang === "ar";
    if (isAdminView) {
      adminLoginLink.href = "/";
      adminLoginLink.classList.add("is-admin-active");
      adminLoginLink.textContent = isAr ? "المسؤول ✓" : "Admin ✓";
      adminLoginLink.title = isAr ? "العودة إلى العرض العام للقراءة فقط" : "Switch to public read-only view";
    } else {
      adminLoginLink.href = "/admin";
      adminLoginLink.classList.remove("is-admin-active");
      adminLoginLink.textContent = isAr ? "دخول المسؤول" : "Admin";
      adminLoginLink.title = isAr ? "تسجيل دخول المسؤول" : "Admin login";
    }
  }
  syncAdminLinkUi();

  if (liveMaskIpToggle) liveMaskIpToggle.checked = maskIpEnabled;
  if (sensorsMaskIpToggle) sensorsMaskIpToggle.checked = maskIpEnabled;
  if ((isRecordUrlMode || !isAdminView) && liveShowSuppressedToggle) {
    if (isRecordUrlMode) {
      liveShowSuppressedToggle.checked = false;
      liveShowSuppressedToggle.disabled = true;
    }
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function pillBadge(tone, text, extraCls = "") {
    const cls = extraCls ? `sev-pill sev-${tone} ${extraCls}` : `sev-pill sev-${tone}`;
    return `<span class="${cls}"><span class="pill-dot" aria-hidden="true"></span><span>${escapeHtml(text)}</span></span>`;
  }

  function formatTimeParts(rawTs) {
    const raw = String(rawTs ?? "").trim();
    if (!raw || raw === "—") return { short: "—", full: "" };
    const full = raw.replace("T", " ").replace("Z", " UTC");
    const m = /(\d{2}:\d{2}:\d{2})/.exec(raw);
    return { short: m ? m[1] : full, full };
  }

  function timeSpanHtml(rawTs) {
    const { short, full } = formatTimeParts(rawTs);
    if (!full) return "—";
    return `<span class="cell-mono ltr-token" title="${escapeHtml(full)}">${escapeHtml(short)}</span>`;
  }

  function prefersReducedMotion() {
    return Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  }

  function animateKpiNumber(el, targetValue, formatter) {
    if (!el) return;
    const num = Number(targetValue);
    if (!Number.isFinite(num)) {
      if (el._kpiRaf) cancelAnimationFrame(el._kpiRaf);
      delete el.dataset.kpiVal;
      el.textContent = String(targetValue);
      return;
    }
    const prevAttr = el.dataset.kpiVal;
    const prevNum = prevAttr !== undefined ? Number(prevAttr) : 0;
    el.dataset.kpiVal = String(num);

    if ((prevAttr !== undefined && Math.abs(prevNum - num) < 1e-9) || prefersReducedMotion()) {
      if (el._kpiRaf) cancelAnimationFrame(el._kpiRaf);
      el.textContent = formatter(num);
      return;
    }

    if (el._kpiRaf) cancelAnimationFrame(el._kpiRaf);
    const startVal = Number.isFinite(prevNum) ? prevNum : 0;
    const startTs = performance.now();
    const durMs = 400;

    function tick(now) {
      const t = Math.min(1, Math.max(0, (now - startTs) / durMs));
      if (t >= 1) {
        el.textContent = formatter(num);
        el._kpiRaf = null;
        return;
      }
      const eased = 1 - Math.pow(1 - t, 3);
      const cur = startVal + (num - startVal) * eased;
      el.textContent = formatter(cur);
      el._kpiRaf = requestAnimationFrame(tick);
    }

    el._kpiRaf = requestAnimationFrame(tick);
  }

  function setBtnSpinning(btn, loading) {
    if (!btn) return;
    btn.classList.toggle("is-spinning", Boolean(loading));
  }

  function renderTableSkeleton(tbody, colCount, rows = 4) {
    if (!tbody) return;
    const html = [];
    for (let i = 0; i < rows; i += 1) {
      html.push(
        `<tr class="skeleton-tr"><td colspan="${colCount}"><div class="skeleton-line"></div></td></tr>`
      );
    }
    tbody.innerHTML = html.join("");
  }

  function renderEventsSkeleton(container, count = 4) {
    if (!container) return;
    const html = [];
    for (let i = 0; i < count; i += 1) {
      html.push(
        `<div class="skeleton-event"><div class="skeleton-line" style="width:45%;"></div><div class="skeleton-line" style="width:82%;"></div></div>`
      );
    }
    container.innerHTML = html.join("");
  }

  function setAnalysisShimmer(active) {
    ["tab-overview", "tab-flows"].forEach((id) => {
      const pane = document.getElementById(id);
      if (pane) pane.classList.toggle("is-loading-shimmer", Boolean(active));
    });
    setBtnSpinning(rerunBtn, active);
  }

  function showToast(msg) {
    if (!toastRegion || !msg) return;
    const item = document.createElement("div");
    item.className = "toast-item";
    item.textContent = msg;
    toastRegion.appendChild(item);
    setTimeout(() => {
      if (item.parentNode) item.parentNode.removeChild(item);
    }, 3000);
  }

  const seenLiveEventKeys = new Map();
  const seenLiveAlertSrcs = new Map();

  // ==================== DETERMINISTIC 203.0.113.0/24 RECORD-MODE IP MASKER ====================
  const _fakeIpCache = new Map();
  const _OMITTED_RECORD_IP_DIGESTS = new Set([
    "5aa460a5:4a8eb57c",
    "2415a33a:0fa2ce07",
  ]);

  function _recordOmitDigest32(salt, v4Canon) {
    const input = `${salt}|v4:${v4Canon}`;
    let h = 0x811c9dc5;
    for (let i = 0; i < input.length; i += 1) {
      h ^= input.charCodeAt(i);
      h = Math.imul(h, 0x01000193);
    }
    h ^= h >>> 16;
    h = Math.imul(h, 0x85ebca6b);
    h ^= h >>> 13;
    h = Math.imul(h, 0xc2b2ae35);
    h ^= h >>> 16;
    return (h >>> 0).toString(16).padStart(8, "0");
  }

  function _parseIpv4Octets(s) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
    if (!m) return null;
    const octs = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
    for (const n of octs) {
      if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    }
    return octs;
  }

  function _canonicalizeIpv6(raw) {
    let s = raw;
    if (!s.includes(":") || !/^[0-9a-fA-F:.]+$/.test(s)) return null;
    // Do not mistake HH:MM:SS timestamps (e.g. 08:42:39) for IPv6
    if (/^\d{1,2}:\d{2}:\d{2}$/.test(s)) return null;

    // Normalize IPv4-mapped / IPv4-compatible IPv6 suffixes
    const lastColon = s.lastIndexOf(":");
    if (lastColon !== -1 && s.indexOf(".", lastColon) !== -1) {
      const v4Part = s.slice(lastColon + 1);
      const octs = _parseIpv4Octets(v4Part);
      if (!octs) return null;
      const prefix = s.slice(0, lastColon).toLowerCase();
      if (prefix === "::ffff" || prefix === "0:0:0:0:0:ffff") {
        if (octs[0] === 203 && octs[1] === 0 && octs[2] === 113) {
          return `passthru:203.0.113.${octs[3]}`;
        }
        return `v4:${octs.join(".")}`;
      }
      const hi = ((octs[0] << 8) | octs[1]).toString(16);
      const lo = ((octs[2] << 8) | octs[3]).toString(16);
      s = `${s.slice(0, lastColon)}:${hi}:${lo}`;
    }

    const dbl = s.split("::");
    if (dbl.length > 2) return null;
    const left = dbl[0] ? dbl[0].split(":") : [];
    const right = dbl.length === 2 && dbl[1] ? dbl[1].split(":") : [];
    if (dbl.length === 1 && left.length !== 8) return null;
    if (dbl.length === 2 && left.length + right.length > 7) return null;
    const validGroup = (g) => /^[0-9a-fA-F]{1,4}$/.test(g);
    if (!left.every(validGroup) || !right.every(validGroup)) return null;
    const missing = dbl.length === 2 ? 8 - (left.length + right.length) : 0;
    const full = dbl.length === 2 ? [...left, ...Array(missing).fill("0"), ...right] : left;
    if (full.length !== 8) return null;
    return `v6:${full.map((g) => g.toLowerCase().padStart(4, "0")).join(":")}`;
  }

  function shouldOmitRecordIp(raw) {
    if (!maskIpEnabled) return false;
    const s = String(raw ?? "").trim();
    if (!s) return false;
    if (s === "[redacted]") return true;
    const octs = _parseIpv4Octets(s);
    if (octs) {
      const v4Canon = octs.join(".");
      return _OMITTED_RECORD_IP_DIGESTS.has(
        `${_recordOmitDigest32("ids-omit-a", v4Canon)}:${_recordOmitDigest32("ids-omit-b", v4Canon)}`
      );
    }
    const v6Key = _canonicalizeIpv6(s);
    if (v6Key && v6Key.startsWith("v4:")) {
      const v4Canon = v6Key.slice(3);
      return _OMITTED_RECORD_IP_DIGESTS.has(
        `${_recordOmitDigest32("ids-omit-a", v4Canon)}:${_recordOmitDigest32("ids-omit-b", v4Canon)}`
      );
    }
    return false;
  }

  function _fakeIpv4FromCanonicalKey(canonKey) {
    if (canonKey.startsWith("passthru:")) {
      return canonKey.slice("passthru:".length);
    }
    const hit = _fakeIpCache.get(canonKey);
    if (hit) return hit;

    // FNV-1a + MurmurHash3 32-bit finalizer -> stable 203.0.113.<1..254>
    const input = `ids-record-net3:${canonKey}`;
    let h = 0x811c9dc5;
    for (let i = 0; i < input.length; i += 1) {
      h ^= input.charCodeAt(i);
      h = Math.imul(h, 0x01000193);
    }
    h ^= h >>> 16;
    h = Math.imul(h, 0x85ebca6b);
    h ^= h >>> 13;
    h = Math.imul(h, 0xc2b2ae35);
    h ^= h >>> 16;
    const hostOctet = ((h >>> 0) % 254) + 1;
    const fakeIp = `203.0.113.${hostOctet}`;
    _fakeIpCache.set(canonKey, fakeIp);
    return fakeIp;
  }

  function maskSingleIp(raw) {
    const s = String(raw ?? "").trim();
    if (!maskIpEnabled || !s) return s;
    if (shouldOmitRecordIp(s)) return "[redacted]";

    const octs = _parseIpv4Octets(s);
    if (octs) {
      if (octs[0] === 203 && octs[1] === 0 && octs[2] === 113) {
        return `203.0.113.${octs[3]}`;
      }
      return _fakeIpv4FromCanonicalKey(`v4:${octs.join(".")}`);
    }

    const v6Key = _canonicalizeIpv6(s);
    if (v6Key) {
      return _fakeIpv4FromCanonicalKey(v6Key);
    }

    return s;
  }

  const _COMBINED_IP_TOKEN_RE =
    /(?<![0-9A-Za-z:])(?:[0-9a-fA-F]{0,4}:){2,6}\d{1,3}(?:\.\d{1,3}){3}(?![0-9.])|(?<![0-9A-Za-z:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![0-9A-Za-z:])|(?<![0-9.])\d{1,3}(?:\.\d{1,3}){3}(?![0-9.])/g;

  function containsOmittedRecordIp(text) {
    if (!maskIpEnabled || !text) return false;
    const str = String(text);
    if (str.includes("[redacted]")) return true;
    const matches = str.match(_COMBINED_IP_TOKEN_RE);
    if (!matches) return false;
    return matches.some((tok) => shouldOmitRecordIp(tok));
  }

  function maskIpsInText(text) {
    const str = String(text ?? "");
    if (!maskIpEnabled || !str) return str;
    return str.replace(_COMBINED_IP_TOKEN_RE, (tok) => maskSingleIp(tok));
  }

  function maskDashIpSlug(rawSlug) {
    const str = String(rawSlug ?? "");
    if (!maskIpEnabled || !str) return str;
    return str.replace(/(?<![0-9])(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})(?![0-9])/g, (full, a, b, c, d) => {
      const octs = _parseIpv4Octets(`${a}.${b}.${c}.${d}`);
      if (!octs) return full;
      return maskSingleIp(octs.join(".")).replace(/\./g, "-");
    });
  }

  function showStatus(msg, kind = "loading", onRetry = null) {
    statusAlert.className = `alert alert-${kind}`;
    if (kind === "error" && typeof onRetry === "function") {
      const retryLbl = currentLang === "ar" ? "إعادة المحاولة" : "Retry";
      statusAlert.innerHTML = `
        <div class="alert-row">
          <span class="alert-row-msg">${escapeHtml(msg)}</span>
          <button type="button" class="btn btn-secondary btn-sm alert-retry-btn">${escapeHtml(retryLbl)}</button>
        </div>`;
      const btn = statusAlert.querySelector(".alert-retry-btn");
      if (btn) btn.addEventListener("click", onRetry);
    } else {
      statusAlert.textContent = msg;
    }
    statusAlert.classList.remove("hidden");
  }

  function hideStatus() {
    statusAlert.classList.add("hidden");
  }

  function getCalibCatalog() {
    return (healthInfo && healthInfo.calibration_catalog) || DEFAULT_CALIB_CATALOG;
  }

  function syncCalibrationSelectors(preferredProfile, preferredBudget) {
    const isAr = currentLang === "ar";
    const cat = getCalibCatalog();
    const profiles = cat.profiles || {};
    const targetProf =
      preferredProfile && profiles[preferredProfile]
        ? preferredProfile
        : profiles[profileSelect.value]
        ? profileSelect.value
        : cat.default_upload_profile || "server2_v2";

    profileSelect.innerHTML = Object.entries(profiles)
      .map(([pid, pobj]) => {
        const lbl = isAr ? pobj.label_ar || pobj.label_en : pobj.label_en;
        const sel = pid === targetProf ? " selected" : "";
        return `<option value="${escapeHtml(pid)}"${sel}>${escapeHtml(lbl)}</option>`;
      })
      .join("");
    profileSelect.value = targetProf;

    const pObj = profiles[targetProf];
    if (pObj && pObj.has_budgets && pObj.budgets) {
      budgetSelect.disabled = false;
      const budEntries = Object.entries(pObj.budgets);
      const curBud =
        preferredBudget && pObj.budgets[preferredBudget]
          ? preferredBudget
          : pObj.budgets[budgetSelect.value]
          ? budgetSelect.value
          : cat.default_sample_budget || "0.001";
      budgetSelect.innerHTML = budEntries
        .map(([bkey, bobj]) => {
          const blbl = isAr ? bobj.label_ar || bobj.label_en : bobj.label_en;
          const sel = bkey === curBud ? " selected" : "";
          return `<option value="${escapeHtml(bkey)}"${sel}>${escapeHtml(blbl)}</option>`;
        })
        .join("");
      budgetSelect.value = curBud;
    } else {
      budgetSelect.disabled = true;
      const nnVal = pObj && pObj.nn_mean != null ? Number(pObj.nn_mean).toFixed(4) : "0.0431";
      const msg = isAr
        ? `NN ≥ ${nnVal} (~1%) · بدون B2`
        : `NN ≥ ${nnVal} (~1%) · B2 off`;
      budgetSelect.innerHTML = `<option value="">${escapeHtml(msg)}</option>`;
    }

    const selProfOpt = profileSelect.options[profileSelect.selectedIndex];
    if (selProfOpt) profileSelect.title = selProfOpt.textContent;
    const selBudOpt = budgetSelect.options[budgetSelect.selectedIndex];
    if (selBudOpt) budgetSelect.title = selBudOpt.textContent;

    if (pObj) {
      if (calibProfileLabelText) {
        calibProfileLabelText.textContent = isAr ? pObj.label_ar || pObj.label_en : pObj.label_en;
      }
      if (calibProfileNoteText) {
        calibProfileNoteText.textContent = isAr ? pObj.note_ar || pObj.note_en : pObj.note_en;
      }
    }
  }

  // ==================== SPA TAB NAVIGATION ====================
  function switchTab(tabId) {
    activeTab = tabId;
    document.querySelectorAll(".nav-item[data-tab]").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-tab") === tabId);
    });

    const panes = ["overview", "live", "sensors", "flows", "schema", "calibration"];
    const hideFileStrip = tabId === "live" || tabId === "sensors";

    if (fileControlStrip) {
      fileControlStrip.classList.toggle("hidden", hideFileStrip);
    }
    if (activeSyntheticBanner) {
      const showSyn = !hideFileStrip && Boolean(currentData && currentData.is_synthetic_sample);
      activeSyntheticBanner.classList.toggle("hidden", !showSyn);
    }
    if (hideFileStrip) {
      hideStatus();
    }

    const needsAnalysis = tabId === "overview" || tabId === "flows";
    if (needsAnalysis && !currentData) {
      emptyStateCard.classList.remove("hidden");
      panes.forEach((p) => {
        const el = document.getElementById(`tab-${p}`);
        if (el) el.classList.add("hidden");
      });
      return;
    }

    emptyStateCard.classList.add("hidden");
    panes.forEach((p) => {
      const el = document.getElementById(`tab-${p}`);
      if (!el) return;
      el.classList.toggle("hidden", p !== tabId);
    });

    if (tabId === "overview" && currentData) {
      renderTimelineChart(currentData);
    } else if (tabId === "live") {
      refreshSensorsList();
      refreshLiveMonitoring();
    } else if (tabId === "sensors") {
      refreshSensorsList();
    }
  }

  document.querySelectorAll(".nav-item[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      switchTab(btn.getAttribute("data-tab"));
    });
  });

  if (jumpAllFlowsBtn) {
    jumpAllFlowsBtn.addEventListener("click", () => switchTab("flows"));
  }
  if (openLiveFromHeroBtn) {
    openLiveFromHeroBtn.addEventListener("click", () => switchTab("live"));
  }

  // ==================== BILINGUAL RTL / LTR SWITCHER ====================
  function applyLanguage(lang) {
    currentLang = lang;
    const dict = I18N[lang];
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";

    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (dict[key]) {
        el.textContent = dict[key];
      }
    });

    if (langToggleLabel) langToggleLabel.textContent = dict.lang_btn_next;
    if (searchBox) searchBox.placeholder = dict.ph_flow_search;
    if (schemaSearchBox) schemaSearchBox.placeholder = dict.ph_schema_search;
    syncAdminLinkUi();

    syncCalibrationSelectors(profileSelect.value, budgetSelect.value);

    if (healthInfo) {
      renderThresholdsMatrix();
      renderShaLedger();
      if (!lastValidation) {
        renderCanonicalPreviewManifest();
      }
    }
    if (lastValidation) {
      renderValidation(lastValidationSource, lastValidation);
    }
    if (currentData) {
      renderKPIs(currentData);
      renderPipelineCores(currentData);
      renderTimelineChart(currentData);
      renderHostSummary(currentData);
      renderThreatFeed(currentData);
      renderHistogram(currentData);
      renderFlowsTable();
    }
    syncLiveSensorSelector();
    renderSensorsTable();
    renderLiveMonitoring();
    renderCreatedSensorResult();
  }

  langToggleBtn.addEventListener("click", () => {
    applyLanguage(currentLang === "en" ? "ar" : "en");
  });

  // ==================== ENGINE HEALTH & CALIBRATION LEDGER ====================
  async function loadHealth() {
    try {
      const res = await fetch(apiUrl("api/health"), { credentials: "same-origin", cache: "no-store" });
      const info = await res.json();
      healthInfo = info;

      const bText = document.getElementById("backendText");
      const sText = document.getElementById("bundleStatusText");
      const sideMeta = document.getElementById("sidebarEngineMeta");
      const sideSha = document.getElementById("sidebarShaMeta");
      const perfSha = document.getElementById("perfShaCount");

      bText.textContent = `Engine: ${info.backend} (${info.nn_seeds}× NN + ${info.b2_seeds}× B2)`;
      if (sideMeta) {
        sideMeta.textContent = `${String(info.backend).toUpperCase()} (${info.nn_seeds}× NN + ${info.b2_seeds}× B2)`;
      }

      if (info.bundle_integrity && info.bundle_integrity.verified) {
        const cnt = info.bundle_integrity.file_count;
        sText.textContent = `SHA-256 Verified (${cnt}/${cnt})`;
        if (sideSha) sideSha.textContent = `SHA-256: ${cnt}/${cnt} Verified`;
        if (perfSha) perfSha.textContent = `${cnt} / ${cnt}`;
      }

      syncCalibrationSelectors(profileSelect.value, budgetSelect.value);
      renderThresholdsMatrix();
      renderShaLedger();
      if (!lastValidation) {
        renderCanonicalPreviewManifest();
      }
    } catch (_err) {
      document.getElementById("backendText").textContent = "Engine: Offline";
    }
  }

  function renderCanonicalPreviewManifest() {
    if (!healthInfo || !Array.isArray(healthInfo.feature_names)) return;
    const isAr = currentLang === "ar";
    sourceFileLabel.textContent = isAr
      ? "المخطط المرجعي: 83 خاصية تدفق قياسية مطلوبة قبل الاستدلال"
      : "Reference Schema: 83 canonical flow features required for inference";

    valBadgesGrid.innerHTML = `
      <div class="val-item ok">
        <span class="val-title">${isAr ? "الخصائص القياسية" : "Canonical Features"}</span>
        <span class="val-value">83 Required</span>
        <span class="val-detail">${isAr ? "ارفع ملفاً لفحص التطابق والترتيب" : "Upload a file to verify match & order"}</span>
      </div>
      <div class="val-item ok">
        <span class="val-title">${isAr ? "مفاتيح السياق السلوكي" : "Behavioral Context Keys"}</span>
        <span class="val-value">Src IP • Timestamp • Duration</span>
        <span class="val-detail">${isAr ? "تُستخدم لبناء تسلسل المضيف واليوم" : "Used to build host-day flow sequences"}</span>
      </div>`;

    const q = (schemaSearchBox.value || "").trim().toLowerCase();
    const feats = healthInfo.feature_names
      .map((name, idx) => ({ idx: idx + 1, name }))
      .filter((f) => !q || f.name.toLowerCase().includes(q) || String(f.idx) === q);

    manifestBody.innerHTML = feats
      .map(
        (f) => `
        <tr>
          <td class="num">${f.idx}</td>
          <td class="cell-mono">${escapeHtml(f.name)}</td>
          <td>—</td>
          <td class="num">—</td>
          <td>${pillBadge("success", `Expected #${f.idx}`)}</td>
          <td class="num">—</td>
        </tr>`
      )
      .join("");
  }

  function renderThresholdsMatrix() {
    const tbody = document.getElementById("thresholdsMatrixBody");
    if (!tbody) return;
    const isAr = currentLang === "ar";
    const cat = getCalibCatalog();
    const profiles = cat.profiles || {};
    const activeProf = profileSelect.value;
    const activeBud = budgetSelect.value;

    const rowsHtml = [];
    for (const [profKey, profObj] of Object.entries(profiles)) {
      const profLabel = isAr ? profObj.label_ar || profObj.label_en : profObj.label_en;
      if (!profObj.has_budgets) {
        const isCurrent = profKey === activeProf;
        const actionBtn = isCurrent
          ? pillBadge("success", isAr ? "نشط حالياً" : "Active")
          : `<button type="button" class="seed-btn apply-calib-btn" data-prof="${escapeHtml(profKey)}" data-bud="">${
              isAr ? "تطبيق" : "Apply"
            }</button>`;
        const b2Cell =
          profObj.b2_mean == null
            ? `<span class="b2-uncalib-tag">${isAr ? "غير معاير لهذه الشبكة" : "not calibrated for this network"}</span>`
            : `<span class="cell-mono">${Number(profObj.b2_mean).toExponential(4)}</span>`;
        rowsHtml.push(`
          <tr>
            <td><strong>${escapeHtml(profLabel)}</strong></td>
            <td>${isAr ? "المئين 99 لترافيك السيرفر الصادر (~1%)" : "99th pct outbound (~1% of flows)"}</td>
            <td class="num">${Number(profObj.nn_mean).toFixed(6)}</td>
            <td class="num">${b2Cell}</td>
            <td>${actionBtn}</td>
          </tr>`);
      } else {
        const budgets = profObj.budgets || {};
        for (const [budKey, th] of Object.entries(budgets)) {
          const isCurrent = profKey === activeProf && budKey === activeBud;
          const budLbl = isAr ? th.label_ar || th.label_en : th.label_en;
          const actionBtn = isCurrent
            ? pillBadge("success", isAr ? "نشط حالياً" : "Active")
            : `<button type="button" class="seed-btn apply-calib-btn" data-prof="${escapeHtml(profKey)}" data-bud="${escapeHtml(budKey)}">${
                isAr ? "تطبيق" : "Apply"
              }</button>`;
          rowsHtml.push(`
            <tr>
              <td><strong>${escapeHtml(profKey.toUpperCase())}</strong> <span class="b2-uncalib-tag">(v1)</span></td>
              <td>${escapeHtml(budLbl)}</td>
              <td class="num">${Number(th.nn_mean).toFixed(6)}</td>
              <td class="num">${Number(th.b2_mean).toExponential(4)}</td>
              <td>${actionBtn}</td>
            </tr>`);
        }
      }
    }
    tbody.innerHTML = rowsHtml.join("");

    tbody.querySelectorAll(".apply-calib-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        userSelectedProfile = true;
        const p = btn.getAttribute("data-prof");
        const b = btn.getAttribute("data-bud");
        syncCalibrationSelectors(p, b);
        renderThresholdsMatrix();
        if (lastSource) {
          rerunLastSource();
        }
      });
    });
  }

  function renderShaLedger() {
    const tbody = document.getElementById("shaLedgerBody");
    if (!tbody || !healthInfo || !healthInfo.bundle_integrity) return;
    const isAr = currentLang === "ar";
    const files = healthInfo.bundle_integrity.files || [];
    tbody.innerHTML = files
      .map(
        (f) => `
        <tr>
          <td class="cell-mono"><strong>${escapeHtml(f.file)}</strong></td>
          <td class="cell-mono"><code>${escapeHtml(f.sha256_prefix)}…</code></td>
          <td>${pillBadge("success", isAr ? "مطابق SHA-256" : "SHA-256 verified")}</td>
        </tr>`
      )
      .join("");
  }

  // ==================== UPLOAD & SAMPLE HANDLERS ====================
  browseBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    fileInput.click();
  });

  dropZone.addEventListener("click", () => fileInput.click());

  dropZone.addEventListener("keydown", (e) => {
    if (e.target === dropZone && (e.key === "Enter" || e.key === " ")) {
      e.preventDefault();
      fileInput.click();
    }
  });

  dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropZone.classList.add("drag-over");
  });

  dropZone.addEventListener("dragleave", () => {
    dropZone.classList.remove("drag-over");
  });

  dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropZone.classList.remove("drag-over");
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      runFileAnalysis(e.dataTransfer.files[0]);
    }
  });

  fileInput.addEventListener("change", () => {
    if (fileInput.files && fileInput.files.length > 0) {
      runFileAnalysis(fileInput.files[0]);
      fileInput.value = "";
    }
  });

  document.querySelectorAll(".sample-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const sampleId = btn.getAttribute("data-sample");
      runSampleAnalysis(sampleId);
    });
  });

  profileSelect.addEventListener("change", () => {
    userSelectedProfile = true;
    syncCalibrationSelectors(profileSelect.value);
    renderThresholdsMatrix();
    rerunLastSource();
  });

  budgetSelect.addEventListener("change", () => {
    userSelectedProfile = true;
    renderThresholdsMatrix();
    rerunLastSource();
  });

  rerunBtn.addEventListener("click", () => {
    if (activeTab === "live") {
      refreshLiveMonitoring();
      return;
    }
    if (lastSource) {
      rerunLastSource();
    } else {
      runSampleAnalysis("demo_csv");
    }
  });

  function rerunLastSource() {
    if (!lastSource) return;
    if (lastSource.type === "sample") {
      runSampleAnalysis(lastSource.id, true);
    } else if (lastSource.type === "file") {
      runFileAnalysis(lastSource.file, true);
    }
  }

  async function runFileAnalysis(file, keepCurrentTab = false) {
    if (!isAdminView) return;
    lastSource = { type: "file", file };
    selectedHost = null;
    expandedRows.clear();

    // Change 1: Default to server2_v2 for uploaded files unless user manually chose a profile
    if (!userSelectedProfile) {
      const cat = getCalibCatalog();
      syncCalibrationSelectors(cat.default_upload_profile || "server2_v2");
      renderThresholdsMatrix();
    }

    setAnalysisShimmer(true);
    showStatus(
      currentLang === "ar"
        ? `جارٍ فحص الـ 83 خاصية وتشغيل الاستدلال الفعلي (NN + LightGBM) على "${maskIpsInText(file.name)}"...`
        : `Validating 83 features & running NN + LightGBM inference on "${maskIpsInText(file.name)}"...`,
      "loading"
    );

    const fd = new FormData();
    fd.append("file", file);
    fd.append("profile", profileSelect.value);
    fd.append("budget", budgetSelect.value || "0.001");

    try {
      const res = await fetch(apiUrl("api/analyze"), {
        method: "POST",
        credentials: "same-origin",
        body: fd,
      });
      const payload = await res.json();
      handleAnalysisPayload(payload, keepCurrentTab);
    } catch (err) {
      showStatus(maskIpsInText(`Request error: ${err.message}`), "error", () =>
        runFileAnalysis(file, keepCurrentTab)
      );
    } finally {
      setAnalysisShimmer(false);
    }
  }

  async function runSampleAnalysis(sampleId, keepCurrentTab = false) {
    lastSource = { type: "sample", id: sampleId };
    selectedHost = null;
    expandedRows.clear();

    // Change 1: Built-in synthetic samples may use CIC v1 budget (honestly labelled as v1 calibration)
    if (!userSelectedProfile) {
      const cat = getCalibCatalog();
      syncCalibrationSelectors(
        cat.default_sample_profile || "cic_2017",
        cat.default_sample_budget || "0.001"
      );
      renderThresholdsMatrix();
    }

    setAnalysisShimmer(true);
    showStatus(
      currentLang === "ar"
        ? `جارٍ تحميل العينة الاصطناعية "${sampleId}" وتشغيل الاستدلال عبر النماذج الستة...`
        : `Loading synthetic sample "${sampleId}" & running 3-seed NN + LightGBM inference...`,
      "loading"
    );

    const qs = new URLSearchParams({
      profile: profileSelect.value,
      budget: budgetSelect.value || "0.001",
    });
    try {
      const res = await fetch(apiUrl(`api/sample/${encodeURIComponent(sampleId)}?${qs}`), {
        method: "GET",
        credentials: "same-origin",
      });
      const payload = await res.json();
      handleAnalysisPayload(payload, keepCurrentTab);
    } catch (err) {
      showStatus(maskIpsInText(`Sample load failed: ${err.message}`), "error", () =>
        runSampleAnalysis(sampleId, keepCurrentTab)
      );
    } finally {
      setAnalysisShimmer(false);
    }
  }

  function handleAnalysisPayload(payload, keepCurrentTab = false) {
    if (payload.validation) {
      lastValidation = payload.validation;
      lastValidationSource = payload.source_name || "uploaded_file";
      renderValidation(lastValidationSource, payload.validation);

      navSchemaBadge.textContent = `${payload.validation.present_feature_count}/${payload.validation.expected_feature_count}`;
      navSchemaBadge.classList.remove("hidden");
      navSchemaBadge.classList.toggle("nav-badge-ok", Boolean(payload.validation.valid));
    }

    if (!payload.ok) {
      currentData = null;
      navAlertBadge.classList.add("hidden");
      if (activeSyntheticBanner) activeSyntheticBanner.classList.add("hidden");
      const errMsg =
        payload.error ||
        (payload.validation && payload.validation.errors
          ? payload.validation.errors.join(" | ")
          : "Validation failed.");
      showStatus(maskIpsInText(errMsg), "error");
      if (payload.validation) {
        switchTab("schema");
      } else {
        switchTab("overview");
      }
      return;
    }

    hideStatus();
    currentData = payload;

    if (activeSyntheticBanner) {
      activeSyntheticBanner.classList.toggle("hidden", !payload.is_synthetic_sample || activeTab === "live");
    }

    navAlertBadge.textContent = String(payload.summary.consensus_threats);
    navAlertBadge.classList.remove("hidden");

    renderKPIs(payload);
    renderPipelineCores(payload);
    renderTimelineChart(payload);
    renderHostSummary(payload);
    renderThreatFeed(payload);
    renderHistogram(payload);
    renderPerformanceMetrics(payload);
    renderThresholdsMatrix();
    renderFlowsTable();

    if (!keepCurrentTab || (activeTab !== "flows" && activeTab !== "schema" && activeTab !== "calibration")) {
      switchTab("overview");
    } else {
      switchTab(activeTab);
    }
  }

  // ==================== TAB 1: KPIs & 4 INTERNAL PIPELINE CORES ====================
  function renderKPIs(d) {
    const isAr = currentLang === "ar";
    const s = d.summary;
    const c = d.calibration;
    const t = d.timing;
    const b2Calib = Boolean(c.b2_calibrated);
    const ext = String(d.source_name || "CSV").toLowerCase().endsWith(".parquet") ? "Parquet" : "CSV";

    document.getElementById("kpiSourceBadge").textContent = d.is_synthetic_sample ? `${ext} · Synthetic` : ext;
    animateKpiNumber(document.getElementById("kpiTotalFlows"), s.total_flows, (v) =>
      Math.round(v).toLocaleString()
    );
    document.getElementById(
      "kpiFlowsMeta"
    ).textContent = `${s.unique_hosts} hosts • ${s.benign_flows.toLocaleString()} benign`;

    const modeTag = document.getElementById("kpiAlertModeTag");
    if (modeTag) {
      modeTag.textContent = b2Calib
        ? isAr
          ? "اتفاق NN و B2 (عتبات CIC v1)"
          : "NN + B2 agree (CIC v1 thresholds)"
        : isAr
        ? "إنذار NN"
        : "NN alert";
    }

    const kpiConsEl = document.getElementById("kpiConsensus");
    if (kpiConsEl) {
      animateKpiNumber(kpiConsEl, s.consensus_threats, (v) => Math.round(v).toLocaleString());
      kpiConsEl.classList.toggle("text-red", s.consensus_threats > 0);
    }
    document.getElementById("kpiConsensusMeta").textContent = b2Calib
      ? `${s.consensus_rate_pct.toFixed(1)}% of traffic (${s.any_suspicious} any-alert)`
      : `${s.consensus_rate_pct.toFixed(1)}% of traffic (NN ≥ ${c.nn_threshold.toFixed(4)})`;

    if (b2Calib) {
      document.getElementById("kpiFprTag").textContent = `${c.profile.toUpperCase()} (${c.budget}) [v1]`;
      document.getElementById(
        "kpiModelSplit"
      ).textContent = `${s.nn_alerts.toLocaleString()} / ${s.b2_alerts.toLocaleString()}`;
      document.getElementById(
        "kpiThresholdsMeta"
      ).textContent = `NN ≥ ${c.nn_threshold.toFixed(4)} • B2 ≥ ${Number(c.b2_threshold).toExponential(2)}`;
    } else {
      document.getElementById("kpiFprTag").textContent = "Server 2 (v2)";
      document.getElementById("kpiModelSplit").textContent = `${s.nn_alerts.toLocaleString()} / —`;
      const uncalibTxt = isAr ? c.b2_status_ar || "غير معاير لهذه الشبكة" : c.b2_status_en || "not calibrated for this network";
      document.getElementById("kpiThresholdsMeta").textContent = `NN ≥ ${c.nn_threshold.toFixed(4)} • B2: ${uncalibTxt}`;
    }

    const inferTag = document.getElementById("kpiInferModeTag");
    if (inferTag) {
      if (d.is_synthetic_sample) {
        inferTag.textContent = isAr ? "موديول حقيقي · مدخلات اصطناعية" : "Real model · synthetic input";
        inferTag.className = "stat-tag tag-amber";
      } else {
        inferTag.textContent = isAr ? "موديول حقيقي · ملف مرفوع" : "Real model · uploaded file";
        inferTag.className = "stat-tag tag-emerald";
      }
    }

    animateKpiNumber(document.getElementById("kpiPeakScore"), s.max_nn_score, (v) => v.toFixed(4));
    document.getElementById(
      "kpiTimingMeta"
    ).textContent = `${t.total_ms.toFixed(0)} ms (${t.throughput_flows_per_sec.toLocaleString()} flows/s)`;
  }

  function renderPipelineCores(d) {
    const grid = document.getElementById("pipelineCoresGrid");
    if (!grid) return;
    const isAr = currentLang === "ar";
    const v = d.validation;
    const dh = v.data_health || {};
    const s = d.summary;
    const t = d.timing;
    const c = d.calibration;
    const b2Calib = Boolean(c.b2_calibrated);
    const win = (healthInfo && healthInfo.windows) || { short: 32, medium: 64, long: 128 };

    const canonicalOrder = Boolean(v.is_canonical_order);
    const orderPct = Math.round((100 * v.in_order_feature_count) / Math.max(v.expected_feature_count, 1));
    const prepShare = Math.min(96, Math.max(14, Math.round((100 * t.preprocess_ms) / Math.max(t.total_ms, 0.1))));
    const nnPeakPct = Math.min(100, Math.max(6, Math.round(s.max_nn_score * 100)));
    const b2PeakPct = Math.min(100, Math.max(6, Math.round(s.max_b2_score * 100)));

    const cores = [
      {
        warn: !canonicalOrder,
        name: isAr ? "بوابة فحص الـ 83 خاصية" : "83-Feature Schema Gate",
        desc: isAr ? "التحقق من الأعمدة وترتيبها القياسي" : "Column presence, order & NaN/Inf check",
        status: canonicalOrder
          ? isAr
            ? "ترتيب قياسي"
            : "Canonical"
          : isAr
          ? "أُعيد ترتيبه"
          : "Reordered",
        meterLbl: isAr ? "تطابق المواضع القياسية" : "In-Slot Column Order",
        meterVal: `${v.in_order_feature_count} / ${v.expected_feature_count} (${orderPct}%)`,
        barPct: canonicalOrder ? 100 : Math.max(25, orderPct),
        barCls: canonicalOrder ? "fill-emerald" : "fill-amber",
        foot: `NaN: ${dh.total_nan_cells || 0} • ±Inf: ${dh.total_inf_cells || 0} • Exact: ${v.exact_name_matches}/83`,
        svg: '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/>',
      },
      {
        warn: false,
        name: isAr ? "باني النوافذ السلوكية" : "Host-Day Sequence Builder",
        desc: isAr ? "تجميع التدفقات زمنياً لكل مصدر" : "Causal chronological host-day windows",
        status: isAr ? "متزامن" : "Synced",
        meterLbl: isAr ? "المضيفون والمقاطع" : "Hosts & Segments",
        meterVal: `${s.unique_hosts} IP • ${s.unique_segments} Seg`,
        barPct: prepShare,
        barCls: "fill-blue",
        foot: `Windows W=[${win.short}, ${win.medium}, ${win.long}] • Prep: ${t.preprocess_ms.toFixed(1)} ms`,
        svg: '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>',
      },
      {
        warn: false,
        name: isAr ? "كاشف التسلسل العصبي (NN)" : "QualityAware Neural (NN)",
        desc: isAr ? "3 بذور ONNX (TCN + Patch Transformer)" : "3× ONNX Seeds (Causal TCN + Transformer)",
        status: `${s.nn_alerts} ${isAr ? "تنبيه" : "alerts"}`,
        meterLbl: isAr ? "أعلى / وسيط NN" : "Peak / Median NN Score",
        meterVal: `${s.max_nn_score.toFixed(4)} / ${s.median_nn_score.toFixed(4)}`,
        barPct: nnPeakPct,
        barCls: "fill-blue",
        foot: `Flagged: ${s.nn_alerts.toLocaleString()} flows (${s.suspicious_nn_rate_pct.toFixed(1)}%)`,
        svg: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
      },
      {
        warn: !b2Calib,
        name: isAr ? "معزز السياق (LightGBM B2)" : "Multi-Window Booster (B2)",
        desc: isAr ? "3 بذور شجرية على 432 خاصية سياقية" : "3× GBDT Seeds on 432 context features",
        status: b2Calib
          ? `${s.consensus_threats} · ${
              isAr ? "اتفاق NN و B2 (عتبات CIC v1)" : "NN + B2 agree (CIC v1 thresholds)"
            }`
          : isAr
          ? "غير معاير"
          : "Not calibrated",
        meterLbl: isAr ? "أعلى / وسيط B2" : "Peak / Median B2 Score",
        meterVal: `${s.max_b2_score.toFixed(4)} / ${s.median_b2_score.toFixed(4)}`,
        barPct: b2PeakPct,
        barCls: !b2Calib ? "fill-amber" : "fill-neutral",
        foot: b2Calib
          ? `B2 alerts: ${s.b2_alerts.toLocaleString()} • Infer: ${t.inference_ms.toFixed(1)} ms`
          : isAr
          ? "غير معاير لهذه الشبكة (لا يطلق إنذارات)"
          : "not calibrated for this network (alarms disabled)",
        svg: '<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>',
      },
    ];

    grid.innerHTML = cores
      .map(
        (cr) => `
        <article class="core-card ${cr.warn ? "core-warn" : ""}">
          <div class="core-head">
            <div class="core-title-wrap">
              <div class="core-icon">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">${cr.svg}</svg>
              </div>
              <div>
                <div class="core-name">${escapeHtml(cr.name)}</div>
                <div class="core-desc">${escapeHtml(cr.desc)}</div>
              </div>
            </div>
            <span class="core-status-pill">
              <span class="pulse-dot ${cr.warn ? "pulse-amber" : "pulse-emerald"}"></span>
              <span>${escapeHtml(cr.status)}</span>
            </span>
          </div>
          <div>
            <div class="core-meter-row">
              <span class="core-meter-lbl">${escapeHtml(cr.meterLbl)}</span>
              <span class="core-meter-val ltr-token">${escapeHtml(cr.meterVal)}</span>
            </div>
            <div class="bar-track">
              <div class="bar-fill ${cr.barCls}" style="width:${cr.barPct}%"></div>
            </div>
          </div>
          <div class="core-foot ltr-token">${escapeHtml(cr.foot)}</div>
        </article>`
      )
      .join("");
  }

  // ==================== INTERACTIVE TIMELINE CHART ====================
  let _chartResizeTimer = null;
  window.addEventListener("resize", () => {
    if (!currentData || activeTab !== "overview") return;
    if (_chartResizeTimer) clearTimeout(_chartResizeTimer);
    _chartResizeTimer = setTimeout(() => {
      if (currentData && activeTab === "overview") {
        renderTimelineChart(currentData);
      }
    }, 120);
  });

  function renderTimelineChart(d) {
    const wrap = document.getElementById("timelineChartWrap");
    const tooltip = document.getElementById("timelineTooltip");
    if (!wrap || !tooltip) return;
    const pts = (d.charts && d.charts.timeline) || [];
    if (pts.length === 0) {
      wrap.innerHTML = "";
      return;
    }

    const isAr = currentLang === "ar";
    const measuredW = wrap.clientWidth ? wrap.clientWidth - 16 : 760;
    const W = Math.max(520, Math.round(measuredW));
    const H = 238;
    const padL = 44;
    const padR = 16;
    const padT = 14;
    const padB = 26;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;

    const xOf = (i) =>
      pts.length === 1 ? padL + plotW / 2 : padL + (i / (pts.length - 1)) * plotW;
    const yOf = (val) => padT + (1 - Math.max(0, Math.min(1, val))) * plotH;

    const nnPath = pts
      .map((p, i) => `${i === 0 ? "M" : "L"}${xOf(i).toFixed(1)},${yOf(p.nn).toFixed(1)}`)
      .join(" ");
    const b2Path = pts
      .map((p, i) => `${i === 0 ? "M" : "L"}${xOf(i).toFixed(1)},${yOf(p.b2).toFixed(1)}`)
      .join(" ");

    const nnArea = `${nnPath} L${xOf(pts.length - 1).toFixed(1)},${(padT + plotH).toFixed(
      1
    )} L${xOf(0).toFixed(1)},${(padT + plotH).toFixed(1)} Z`;

    const thVal = Number(d.calibration.nn_threshold || 0);
    const thYNum = yOf(thVal);
    const thY = thYNum.toFixed(1);
    const thLabelY = (thYNum < padT + 16 ? thYNum + 13 : thYNum - 5).toFixed(1);
    const thLabelText = isAr
      ? `Threshold ${thVal.toFixed(4)}`
      : `Threshold ${thVal.toFixed(4)}`;

    const gridLevels = [0.0, 0.25, 0.5, 0.75, 1.0];
    const gridSvg = gridLevels
      .map((gv) => {
        const y = yOf(gv).toFixed(1);
        return `
          <line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="var(--border)" stroke-width="1" />
          <text x="${padL - 8}" y="${Number(y) + 3.5}" text-anchor="end" fill="var(--text-faint)" font-size="11" font-family="var(--mono)">${gv.toFixed(
          2
        )}</text>`;
      })
      .join("");

    wrap.innerHTML = `
      <svg id="timelineSvg" viewBox="0 0 ${W} ${H}" width="100%" height="100%" preserveAspectRatio="xMidYMid meet">
        ${gridSvg}
        <path d="${nnArea}" fill="var(--accent-area)" />
        <line x1="${padL}" y1="${thY}" x2="${W - padR}" y2="${thY}" stroke="var(--danger)" stroke-width="1" stroke-dasharray="4,3" />
        <text class="chart-th-label" x="${W - padR - 4}" y="${thLabelY}" text-anchor="end" fill="var(--danger)" font-size="11" font-weight="600" font-family="var(--mono)">${escapeHtml(
      thLabelText
    )}</text>
        <path d="${b2Path}" fill="none" stroke="var(--neutral-data)" stroke-width="1.5" stroke-dasharray="4,3" stroke-linecap="round" stroke-linejoin="round" />
        <path d="${nnPath}" fill="none" stroke="var(--accent)" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" />
        <line id="hoverGuideLine" x1="0" y1="${padT}" x2="0" y2="${padT + plotH}" stroke="var(--text-faint)" stroke-width="1" stroke-dasharray="3,3" visibility="hidden" />
        <circle id="hoverDotNn" cx="0" cy="0" r="3.5" fill="var(--accent)" stroke="var(--bg)" stroke-width="1.5" visibility="hidden" />
        <circle id="hoverDotB2" cx="0" cy="0" r="3.5" fill="var(--neutral-data)" stroke="var(--bg)" stroke-width="1.5" visibility="hidden" />
        <text x="${padL}" y="${H - 6}" fill="var(--text-faint)" font-size="11" font-family="var(--mono)">Flow #1</text>
        <text x="${W - padR}" y="${H - 6}" text-anchor="end" fill="var(--text-faint)" font-size="11" font-family="var(--mono)">Flow #${
      d.summary.total_flows
    }</text>
      </svg>`;

    const svgEl = document.getElementById("timelineSvg");
    const guideLine = document.getElementById("hoverGuideLine");
    const dotNn = document.getElementById("hoverDotNn");
    const dotB2 = document.getElementById("hoverDotB2");

    svgEl.addEventListener("mousemove", (ev) => {
      const rect = svgEl.getBoundingClientRect();
      const relX = ((ev.clientX - rect.left) / Math.max(rect.width, 1)) * W;
      const clampedRatio = Math.max(0, Math.min(1, (relX - padL) / Math.max(plotW, 1)));
      const i = Math.round(clampedRatio * (pts.length - 1));
      const pt = pts[i];
      if (!pt) return;

      const cx = xOf(i);
      const cyNn = yOf(pt.nn);
      const cyB2 = yOf(pt.b2);

      guideLine.setAttribute("x1", cx.toFixed(1));
      guideLine.setAttribute("x2", cx.toFixed(1));
      guideLine.setAttribute("visibility", "visible");

      dotNn.setAttribute("cx", cx.toFixed(1));
      dotNn.setAttribute("cy", cyNn.toFixed(1));
      dotNn.setAttribute("visibility", "visible");

      dotB2.setAttribute("cx", cx.toFixed(1));
      dotB2.setAttribute("cy", cyB2.toFixed(1));
      dotB2.setAttribute("visibility", "visible");

      const b2Note = d.calibration.b2_calibrated
        ? ""
        : isAr
        ? " (غير معاير)"
        : " (uncalibrated)";
      const tsParts = formatTimeParts(pt.ts);
      tooltip.innerHTML = `
        <div class="tt-head">
          <strong class="cell-mono ltr-token">Flow #${pt.idx}</strong>
          ${verdictBadge(pt.verdict)}
        </div>
        <div class="tt-row"><span class="tt-lbl">Src IP</span><strong class="ltr-token">${escapeHtml(
          maskSingleIp(pt.host)
        )}</strong></div>
        <div class="tt-row"><span class="tt-lbl">NN Mean</span><strong class="text-blue ltr-token">${pt.nn.toFixed(
          5
        )}</strong></div>
        <div class="tt-row"><span class="tt-lbl">B2 Mean</span><span class="text-neutral ltr-token">${pt.b2.toFixed(
          5
        )}${escapeHtml(b2Note)}</span></div>
        <div class="tt-foot ltr-token">${escapeHtml(tsParts.full || pt.ts)}</div>`;
      tooltip.classList.remove("hidden");

      const cardRect = wrap.parentElement.getBoundingClientRect();
      const ttWidth = tooltip.offsetWidth || 220;
      const leftPx = Math.min(
        Math.max(12, ev.clientX - cardRect.left + 14),
        Math.max(12, cardRect.width - ttWidth - 12)
      );
      const topPx = Math.max(48, ev.clientY - cardRect.top - 40);
      tooltip.style.right = "auto";
      tooltip.style.left = `${leftPx}px`;
      tooltip.style.top = `${topPx}px`;
    });

    svgEl.addEventListener("mouseleave", () => {
      guideLine.setAttribute("visibility", "hidden");
      dotNn.setAttribute("visibility", "hidden");
      dotB2.setAttribute("visibility", "hidden");
      tooltip.classList.add("hidden");
    });
  }

  // ==================== HOST RISK SUMMARY ====================
  function renderHostSummary(d) {
    const wrap = document.getElementById("hostSummaryWrap");
    const hosts = d.host_summary || [];
    const isAr = currentLang === "ar";
    const b2Calib = Boolean(d.calibration && d.calibration.b2_calibrated);

    wrap.innerHTML = hosts
      .map((h, idx) => {
        const alertRatio = h.flow_count > 0 ? (100 * h.nn_alerts) / h.flow_count : 0;
        const isThreat = h.consensus_alerts > 0 || h.nn_alerts > 0;
        const barCls = isThreat ? "fill-red" : "fill-emerald";
        const activeCls = selectedHost === h.host ? "active-host" : "";
        const dispHost = maskSingleIp(h.host);
        const rowTitle = isAr
          ? `تصفية التدفقات للمصدر ${dispHost}`
          : `Filter flows for ${dispHost}`;
        const badge = isThreat
          ? b2Calib
            ? pillBadge(
                "danger",
                isAr
                  ? `${h.consensus_alerts} اتفاق NN و B2 (عتبات CIC v1)`
                  : `${h.consensus_alerts} NN + B2 agree (CIC v1 thresholds)`
              )
            : pillBadge("danger", isAr ? `${h.nn_alerts} تنبيه NN` : `${h.nn_alerts} NN alerts`)
          : pillBadge("success", `${isAr ? "سليم" : "Clean"} (${h.flow_count})`);

        return `
          <div class="host-row ${activeCls}" tabindex="0" role="button" data-host-idx="${idx}" title="${escapeHtml(rowTitle)}">
            <div class="host-top">
              <span class="host-ip ltr-token">${escapeHtml(dispHost)}</span>
              ${badge}
            </div>
            <div class="bar-track">
              <div class="bar-fill ${barCls}" style="width:${Math.max(4, alertRatio).toFixed(1)}%;"></div>
            </div>
            <div class="host-stats ltr-token">
              <span>Flows: ${h.flow_count}</span>
              <span>Max NN: ${h.max_nn_score.toFixed(4)}</span>
              <span>Max B2: ${h.max_b2_score.toFixed(4)}</span>
            </div>
          </div>`;
      })
      .join("");

    wrap.querySelectorAll(".host-row").forEach((el) => {
      const toggleHost = () => {
        const idx = Number(el.getAttribute("data-host-idx"));
        const hObj = hosts[idx];
        if (!hObj) return;
        selectedHost = selectedHost === hObj.host ? null : hObj.host;
        renderHostSummary(currentData);
        renderThreatFeed(currentData);
        renderFlowsTable();
      };
      el.addEventListener("click", toggleHost);
      el.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          toggleHost();
        }
      });
    });
  }

  // ==================== ACTIVE THREAT DETECTIONS MONITOR ====================
  function renderThreatFeed(d) {
    const wrap = document.getElementById("overviewThreatFeed");
    if (!wrap) return;
    const isAr = currentLang === "ar";
    const b2Calib = Boolean(d.calibration && d.calibration.b2_calibrated);

    let alerts = (d.table.rows || []).filter((r) => r.any_alert);
    if (selectedHost) {
      alerts = alerts.filter((r) => r.src_ip === selectedHost);
    }
    alerts.sort(
      (a, b) =>
        Number(b.consensus_alert) - Number(a.consensus_alert) ||
        b.nn_mean - a.nn_mean ||
        b.b2_mean - a.b2_mean
    );

    if (alerts.length === 0) {
      wrap.innerHTML = `
        <div class="val-item ok">
          <span class="val-title">${isAr ? "حالة الرصد" : "Monitor Status"}</span>
          <span class="val-value">${
            isAr ? "لا توجد تدفقات مشبوهة ضمن الفلتر الحالي" : "Zero Suspicious Flows Under Active Filter"
          }</span>
          <span class="val-detail">${
            selectedHost
              ? `Filtered Src IP: ${escapeHtml(maskSingleIp(selectedHost))}`
              : isAr
              ? "جميع التدفقات المفحوصة دون عتبة الإنذار النشطة"
              : "All analyzed flows scored below the active operating threshold"
          }</span>
        </div>`;
      return;
    }

    const b2Suffix = b2Calib ? "" : ` (${isAr ? "غير معاير" : "uncalibrated"})`;
    wrap.innerHTML = alerts
      .slice(0, 6)
      .map(
        (r) => `
        <article class="threat-card">
          <div class="threat-card-top">
            <div class="threat-main">
              <div class="threat-alert-icon" aria-hidden="true">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/>
                  <line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>
                </svg>
              </div>
              <div>
                <div class="threat-title">
                  <span class="ltr-token">Flow #${r.row_num}</span> •
                  <span>${
                    b2Calib && r.consensus_alert
                      ? isAr
                        ? "اتفاق NN و B2 (عتبات CIC v1)"
                        : "NN + B2 agree (CIC v1 thresholds)"
                      : isAr
                      ? "إنذار الشبكة العصبية (NN)"
                      : "Neural sequence alert (NN)"
                  }</span>
                </div>
                <div class="threat-Endpoints ltr-token">
                  ${escapeHtml(maskSingleIp(r.src_ip))} → ${escapeHtml(maskSingleIp(r.dst_ip))}:${r.dst_port} (${escapeHtml(r.protocol)}) • ${timeSpanHtml(r.timestamp)}
                </div>
              </div>
            </div>
            ${verdictBadge(r.verdict)}
          </div>
          <div class="threat-card-foot ltr-token">
            <span>NN: <strong class="text-blue">${r.nn_mean.toFixed(5)}</strong> &nbsp;|&nbsp; B2: <strong class="text-neutral">${r.b2_mean.toFixed(5)}</strong>${b2Suffix}</span>
            <button type="button" class="seed-btn inspect-threat-btn" data-row="${r.row_num}">
              ${isAr ? "فحص البذور 3×" : "Inspect 3-Seed →"}
            </button>
          </div>
        </article>`
      )
      .join("");

    wrap.querySelectorAll(".inspect-threat-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const rn = Number(btn.getAttribute("data-row"));
        expandedRows.add(rn);
        activeFilter = "suspicious";
        document.querySelectorAll("#verdictTabs .pill").forEach((p) => {
          p.classList.toggle("active", p.getAttribute("data-filter") === "suspicious");
        });
        renderFlowsTable();
        switchTab("flows");
      });
    });
  }

  // ==================== SCORE DISTRIBUTION HISTOGRAM ====================
  function renderHistogram(d) {
    const wrap = document.getElementById("overviewHistWrap");
    if (!wrap || !d.charts) return;
    const bins = d.charts.histogram_bins || [];
    const nnHist = d.charts.nn_histogram || [];
    const b2Hist = d.charts.b2_histogram || [];
    const total = Math.max(1, d.summary.total_flows);

    wrap.innerHTML = bins
      .map((label, idx) => {
        const nnCount = nnHist[idx] || 0;
        const b2Count = b2Hist[idx] || 0;
        const nnPct = Math.min(100, (100 * nnCount) / total);
        const b2Pct = Math.min(100, (100 * b2Count) / total);
        return `
          <div class="hist-row ltr-token">
            <span class="hist-bin">${escapeHtml(label)}</span>
            <div class="hist-bars">
              <div class="hist-track" title="NN flows in ${escapeHtml(label)}: ${nnCount}">
                <div class="bar-fill fill-blue" style="width:${
          nnCount > 0 ? Math.max(3, nnPct).toFixed(1) : 0
        }%"></div>
              </div>
              <div class="hist-track" title="LightGBM B2 flows in ${escapeHtml(label)}: ${b2Count}">
                <div class="bar-fill fill-neutral" style="width:${
          b2Count > 0 ? Math.max(3, b2Pct).toFixed(1) : 0
        }%"></div>
              </div>
            </div>
            <span class="hist-counts">${nnCount} / ${b2Count}</span>
          </div>`;
      })
      .join("");
  }

  // ==================== TAB 4: REAL TIMING GAUGES ====================
  function renderPerformanceMetrics(d) {
    const t = d.timing;
    if (!t) return;
    const total = Math.max(t.total_ms, 0.1);
    const prepPct = Math.min(95, Math.max(8, (100 * t.preprocess_ms) / total));
    const inferPct = Math.min(95, Math.max(8, (100 * t.inference_ms) / total));

    document.getElementById("perfPrepMs").textContent = `${t.preprocess_ms.toFixed(1)} ms`;
    document.getElementById("perfPrepBar").style.width = `${prepPct.toFixed(1)}%`;

    document.getElementById("perfInferMs").textContent = `${t.inference_ms.toFixed(1)} ms`;
    document.getElementById("perfInferBar").style.width = `${inferPct.toFixed(1)}%`;

    document.getElementById(
      "perfTput"
    ).textContent = `${t.throughput_flows_per_sec.toLocaleString()} /s`;
  }

  // ==================== TAB 3: 83-FEATURE VALIDATOR ====================
  function renderValidation(sourceName, v) {
    const isAr = currentLang === "ar";
    const dispSrc = maskIpsInText(maskDashIpSlug(sourceName));
    sourceFileLabel.textContent = `Source: ${dispSrc} • ${(v.row_count || 0).toLocaleString()} rows × ${
      v.column_count || 0
    } columns`;

    const featOk = v.present_feature_count === v.expected_feature_count;
    const orderOk = Boolean(v.is_canonical_order);
    const dh = v.data_health || {};
    const healthClean = (dh.unparseable_timestamps || 0) === 0;
    const idCols = v.matched_id_columns || {};
    const idsOk = Boolean(idCols["src ip"] && idCols["timestamp"] && idCols["flow duration"]);

    const items = [
      {
        cls: featOk ? "ok" : "err",
        title: isAr ? "خصائص النموذج الـ 83" : "83 Model Features",
        value: `${v.present_feature_count} / ${v.expected_feature_count} Present`,
        detail: featOk
          ? `Exact header match: ${v.exact_name_matches}/83`
          : `Missing: ${(v.missing_features || []).slice(0, 4).join(", ")}`,
      },
      {
        cls: featOk ? (orderOk ? "ok" : "warn") : "err",
        title: isAr ? "ترتيب الأعمدة القياسي" : "Feature Column Order",
        value: orderOk ? "Exact Canonical [1..83]" : `Reordered (${v.in_order_feature_count}/83 in slot)`,
        detail: orderOk
          ? isAr
            ? "يطابق ترتيب التدريب الأصلي مباشرةً"
            : "Matches training feature sequence directly"
          : isAr
          ? "تمت إعادة ربطه وترتيبه تلقائياً إلى [1..83] بأمان"
          : "Safely mapped & reordered to canonical [1..83]",
      },
      {
        cls: idsOk ? "ok" : "err",
        title: isAr ? "مفاتيح سياق التدفق" : "Flow Context Keys",
        value: idsOk ? "Verified (3 / 3)" : "Missing Key(s)",
        detail: `IP: ${idCols["src ip"] || "—"} | Time: ${idCols["timestamp"] || "—"}`,
      },
      {
        cls: healthClean ? "ok" : "err",
        title: isAr ? "صحة البيانات والمقاطع" : "Data Health & Segments",
        value: healthClean ? `${dh.unique_hosts} Hosts • ${dh.unique_segments} Segments` : "Invalid Timestamps",
        detail: `NaN cells: ${dh.total_nan_cells || 0} | ±Inf cells: ${dh.total_inf_cells || 0}`,
      },
    ];

    valBadgesGrid.innerHTML = items
      .map(
        (it) => `
        <div class="val-item ${it.cls}">
          <span class="val-title">${escapeHtml(it.title)}</span>
          <span class="val-value ltr-token">${escapeHtml(it.value)}</span>
          <span class="val-detail">${escapeHtml(it.detail)}</span>
        </div>`
      )
      .join("");

    const msgs = [...(v.errors || []), ...(v.warnings || [])];
    if (msgs.length > 0) {
      valWarnings.innerHTML = msgs.map((m) => `<div>• ${escapeHtml(maskIpsInText(m))}</div>`).join("");
      valWarnings.classList.remove("hidden");
    } else {
      valWarnings.classList.add("hidden");
    }

    renderManifestRows(v.feature_manifest || []);
  }

  function renderManifestRows(manifest) {
    const isAr = currentLang === "ar";
    const q = (schemaSearchBox.value || "").trim().toLowerCase();
    const filtered = manifest.filter(
      (f) =>
        !q ||
        f.feature_name.toLowerCase().includes(q) ||
        (f.matched_column && f.matched_column.toLowerCase().includes(q)) ||
        String(f.canonical_index) === q
    );

    manifestBody.innerHTML = filtered
      .map((f) => {
        const orderBadge = !f.present
          ? pillBadge("danger", isAr ? "مفقود" : "Missing")
          : f.in_canonical_relative_order
          ? pillBadge("success", isAr ? "قياسي" : "Canonical")
          : pillBadge("warning", `${isAr ? "أُعيد ترتيبه" : "Reordered"} → #${f.canonical_index}`);
        return `
          <tr>
            <td class="num">${f.canonical_index}</td>
            <td class="cell-mono"><strong>${escapeHtml(f.feature_name)}</strong></td>
            <td class="cell-mono">${f.matched_column ? escapeHtml(f.matched_column) : "—"}</td>
            <td class="num">${f.input_column_index ?? "—"}</td>
            <td>${orderBadge}</td>
            <td class="num">${f.nan_count} / ${f.inf_count}</td>
          </tr>`;
      })
      .join("");
  }

  schemaSearchBox.addEventListener("input", () => {
    if (lastValidation && lastValidation.feature_manifest) {
      renderManifestRows(lastValidation.feature_manifest);
    } else {
      renderCanonicalPreviewManifest();
    }
  });

  // ==================== TAB 2: FLOWS TABLE & EXPORT ====================
  document.querySelectorAll("#verdictTabs .pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("#verdictTabs .pill").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      activeFilter = btn.getAttribute("data-filter");
      renderFlowsTable();
    });
  });

  searchBox.addEventListener("input", renderFlowsTable);
  sortSelect.addEventListener("change", renderFlowsTable);

  function verdictBadge(verdict) {
    const isAr = currentLang === "ar";
    if (verdict === "HIGH_THREAT") return pillBadge("danger", isAr ? "مرتفع" : "High");
    if (verdict === "SUSPICIOUS") return pillBadge("warning", isAr ? "مشبوه" : "Suspicious");
    if (verdict === "REVIEW_B2") return pillBadge("warning", isAr ? "مراجعة (B2)" : "Review (B2)");
    return pillBadge("success", isAr ? "سليم" : "Benign");
  }

  function scoreBar(val, isAlert) {
    const pct = Math.max(2, Math.min(100, val * 100));
    const col = isAlert ? "var(--danger)" : "var(--accent)";
    return `
      <div class="score-cell">
        <div class="mini-bar"><span style="width:${pct.toFixed(1)}%;background:${col};"></span></div>
        <span>${val.toFixed(5)}</span>
      </div>`;
  }

  function b2ScoreCell(val, isAlert, b2Calibrated, isAr) {
    if (b2Calibrated) {
      const pct = Math.max(2, Math.min(100, val * 100));
      const col = isAlert ? "var(--warning)" : "var(--neutral-data)";
      return `
        <div class="score-cell">
          <div class="mini-bar"><span style="width:${pct.toFixed(1)}%;background:${col};"></span></div>
          <span>${val.toFixed(5)}</span>
        </div>`;
    }
    const label = isAr ? "غير معاير لهذه الشبكة" : "not calibrated for this network";
    return `
      <div class="b2-uncalib-cell">
        <span>${val.toFixed(5)}</span>
        <span class="b2-uncalib-tag">${escapeHtml(label)}</span>
      </div>`;
  }

  function renderFlowsTable() {
    if (!currentData) return;
    const isAr = currentLang === "ar";
    const b2Calib = Boolean(currentData.calibration && currentData.calibration.b2_calibrated);

    const thB2 = document.getElementById("thB2ColHeader");
    if (thB2) {
      thB2.textContent = b2Calib
        ? "B2 Score (3-Seed Mean)"
        : isAr
        ? "درجة B2 (غير معاير لهذه الشبكة)"
        : "B2 Score (not calibrated for this network)";
    }
    const pillCons = document.getElementById("pillConsensusBtn");
    const pillAny = document.getElementById("pillAnyBtn");
    if (pillCons) {
      pillCons.textContent = b2Calib
        ? isAr
          ? "اتفاق NN و B2 (عتبات CIC v1)"
          : "NN + B2 agree (CIC v1 thresholds)"
        : isAr
        ? "تنبيهات NN"
        : "Flagged (NN)";
    }
    if (pillAny) {
      pillAny.textContent = b2Calib
        ? isAr
          ? "أي تنبيه (NN ∪ B2)"
          : "Any Alert (NN ∪ B2)"
        : isAr
        ? "كل المشبوهة (NN)"
        : "All Alerts (NN)";
    }

    let rows = [...(currentData.table.rows || [])];

    if (selectedHost) {
      rows = rows.filter((r) => r.src_ip === selectedHost);
    }
    if (activeFilter === "consensus") {
      rows = rows.filter((r) => r.consensus_alert);
    } else if (activeFilter === "suspicious") {
      rows = rows.filter((r) => r.any_alert);
    } else if (activeFilter === "benign") {
      rows = rows.filter((r) => !r.any_alert);
    }

    const q = searchBox.value.trim().toLowerCase();
    if (q) {
      rows = rows.filter((r) => {
        const srcCandidate = maskSingleIp(r.src_ip).toLowerCase();
        const dstCandidate = maskSingleIp(r.dst_ip).toLowerCase();
        return (
          srcCandidate.includes(q) ||
          dstCandidate.includes(q) ||
          String(r.dst_port).includes(q) ||
          r.protocol.toLowerCase().includes(q) ||
          r.verdict.toLowerCase().includes(q)
        );
      });
    }

    const sortMode = sortSelect.value;
    if (sortMode === "nn_desc") {
      rows.sort((a, b) => b.nn_mean - a.nn_mean || b.b2_mean - a.b2_mean);
    } else if (sortMode === "b2_desc") {
      rows.sort((a, b) => b.b2_mean - a.b2_mean || b.nn_mean - a.nn_mean);
    } else {
      rows.sort((a, b) => a.row_num - b.row_num);
    }

    const hostTag = selectedHost
      ? ` • Filtered by Src IP: ${maskSingleIp(selectedHost)} (click host card to clear)`
      : "";
    tableCountLabel.textContent = `Showing ${rows.length.toLocaleString()} of ${currentData.table.total_rows.toLocaleString()} analyzed flows${hostTag}`;

    const htmlParts = [];
    for (const r of rows.slice(0, 500)) {
      const isExp = expandedRows.has(r.row_num);
      htmlParts.push(`
        <tr>
          <td class="num">${r.row_num}</td>
          <td class="cell-mono"><strong class="ltr-token">${escapeHtml(maskSingleIp(r.src_ip))}</strong></td>
          <td class="cell-mono"><span class="ltr-token">${escapeHtml(maskSingleIp(r.dst_ip))}:${r.dst_port}</span></td>
          <td class="cell-mono">${escapeHtml(r.protocol)}</td>
          <td>${timeSpanHtml(r.timestamp)}</td>
          <td class="num">${r.duration_us.toLocaleString()}</td>
          <td class="num">${scoreBar(r.nn_mean, r.alarm_nn)}</td>
          <td class="num">${b2ScoreCell(r.b2_mean, r.alarm_b2, b2Calib, isAr)}</td>
          <td>${verdictBadge(r.verdict)}</td>
          <td><button type="button" class="seed-btn" data-row="${r.row_num}">${isExp ? "Hide" : "3-Seed"}</button></td>
        </tr>`);

      if (isExp) {
        const b2Note = b2Calib
          ? ""
          : ` <em>(${isAr ? "غير معاير لهذه الشبكة" : "not calibrated for this network"})</em>`;
        htmlParts.push(`
          <tr class="seed-detail-row">
            <td colspan="10">
              <div class="seed-chips-wrap">
                <span>Flow ID: <strong>${escapeHtml(maskIpsInText(r.flow_id))}</strong></span>
                <span>NN Seeds: <strong>[${r.nn_seeds.map((v) => v.toFixed(6)).join(", ")}]</strong></span>
                <span>LightGBM B2 Seeds: <strong>[${r.b2_seeds.map((v) => v.toFixed(6)).join(", ")}]</strong>${b2Note}</span>
                <span>First Flow of Host Segment: <strong>${r.first_flow ? "Yes" : "No"}</strong></span>
              </div>
            </td>
          </tr>`);
      }
    }

    flowsTableBody.innerHTML =
      htmlParts.join("") ||
      '<tr><td colspan="10" style="text-align:center;padding:20px;">No flows match the active filter.</td></tr>';

    flowsTableBody.querySelectorAll(".seed-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const rn = Number(btn.getAttribute("data-row"));
        if (expandedRows.has(rn)) expandedRows.delete(rn);
        else expandedRows.add(rn);
        renderFlowsTable();
      });
    });
  }

  function triggerExport(fmt) {
    if (!currentData || !currentData.run_id) return;
    const flt = activeFilter === "consensus" || activeFilter === "suspicious" ? activeFilter : "all";
    const url = apiUrl(`api/export/${encodeURIComponent(currentData.run_id)}?format=${fmt}&filter=${flt}`);
    window.location.href = url;
  }

  exportCsvBtn.addEventListener("click", () => triggerExport("csv"));
  exportParquetBtn.addEventListener("click", () => triggerExport("parquet"));

  // ==================== LIVE MONITORING & CONNECTED SERVERS ====================
  function setMaskIpEnabled(val) {
    if (!isAdminView && !val) return;
    maskIpEnabled = Boolean(val);
    if (liveMaskIpToggle) liveMaskIpToggle.checked = maskIpEnabled;
    if (sensorsMaskIpToggle) sensorsMaskIpToggle.checked = maskIpEnabled;
    const tlTooltip = document.getElementById("timelineTooltip");
    if (tlTooltip) tlTooltip.classList.add("hidden");
    syncLiveSensorSelector();
    renderSensorsTable();
    renderLiveMonitoring();
    renderCreatedSensorResult();
    if (lastValidation) {
      renderValidation(lastValidationSource, lastValidation);
    }
    if (currentData) {
      renderHostSummary(currentData);
      renderThreatFeed(currentData);
      renderFlowsTable();
    }
  }

  if (liveMaskIpToggle) {
    liveMaskIpToggle.addEventListener("change", () => setMaskIpEnabled(liveMaskIpToggle.checked));
  }
  if (sensorsMaskIpToggle) {
    sensorsMaskIpToggle.addEventListener("change", () => setMaskIpEnabled(sensorsMaskIpToggle.checked));
  }

  if (liveShowSuppressedToggle) {
    liveShowSuppressedToggle.addEventListener("change", () => {
      if (isRecordUrlMode) {
        liveShowSuppressedToggle.checked = false;
        showSuppressedRows = false;
        return;
      }
      showSuppressedRows = liveShowSuppressedToggle.checked;
      refreshLiveMonitoring();
    });
  }

  if (liveRefreshNowBtn) {
    liveRefreshNowBtn.addEventListener("click", () => {
      refreshSensorsList();
      refreshLiveMonitoring();
    });
  }

  if (liveSensorSelect) {
    liveSensorSelect.addEventListener("change", () => {
      selectedSensorId = liveSensorSelect.value || "live";
      refreshLiveMonitoring();
    });
  }

  function formatSensorDisplayName(sensorObj) {
    const isAr = currentLang === "ar";
    if (!sensorObj || sensorObj.id === "live" || sensorObj.builtin) {
      return isAr ? "سيرفر 2 (مدمج)" : "Server 2 (built-in)";
    }
    const rawName = maskIpsInText(maskDashIpSlug(sensorObj.name || sensorObj.id));
    const dispId = maskIpsInText(maskDashIpSlug(sensorObj.id));
    const revSuffix = sensorObj.revoked ? (isAr ? " [ملغى]" : " [revoked]") : "";
    return rawName !== dispId ? `${rawName} (${dispId})${revSuffix}` : `${rawName}${revSuffix}`;
  }

  function syncLiveSensorSelector() {
    if (!liveSensorSelect) return;
    const isAr = currentLang === "ar";
    const items =
      sensorsList && sensorsList.length > 0
        ? sensorsList
        : [{ id: "live", name: "Server 2 (built-in)", builtin: true, revoked: false }];

    const hasSelected = items.some((s) => s.id === selectedSensorId);
    if (!hasSelected && !urlParams.get("sensor")) {
      selectedSensorId = "live";
    }

    liveSensorSelect.innerHTML = items
      .map((s) => {
        const lbl = formatSensorDisplayName(s);
        const sel = s.id === selectedSensorId ? " selected" : "";
        return `<option value="${escapeHtml(s.id)}"${sel}>${escapeHtml(lbl)}</option>`;
      })
      .join("");

    if (items.some((s) => s.id === selectedSensorId)) {
      liveSensorSelect.value = selectedSensorId;
    }
    const selOpt = liveSensorSelect.options[liveSensorSelect.selectedIndex];
    if (selOpt) {
      liveSensorSelect.title = selOpt.textContent;
    }

    if (liveRemoteCalibNotice) {
      liveRemoteCalibNotice.classList.toggle("hidden", selectedSensorId === "live");
    }
    if (liveActiveSensorTag) {
      if (selectedSensorId === "live") {
        liveActiveSensorTag.textContent = isAr ? "سيرفر 2" : "Server 2";
      } else {
        const found = items.find((s) => s.id === selectedSensorId);
        liveActiveSensorTag.textContent = maskIpsInText(
          maskDashIpSlug(found ? found.name || found.id : selectedSensorId)
        );
      }
    }
  }

  let sensorsLoadedOnce = false;

  async function refreshSensorsList() {
    setBtnSpinning(sensorsRefreshBtn, true);
    if (!sensorsLoadedOnce && sensorsTableBody && (!sensorsList || sensorsList.length === 0)) {
      renderTableSkeleton(sensorsTableBody, 7, 3);
    }
    try {
      const res = await fetch(apiUrl("api/sensors"), { credentials: "same-origin", cache: "no-store" });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = await res.json();
      sensorsList = Array.isArray(data) ? data : data.sensors || [];
      sensorsLoadedOnce = true;

      if (navSensorsBadge) {
        const activeTotal = sensorsList.filter((s) => !s.revoked).length;
        navSensorsBadge.textContent = String(activeTotal);
        navSensorsBadge.classList.remove("hidden");
      }

      syncLiveSensorSelector();
      renderSensorsTable();
    } catch (err) {
      if (!sensorsLoadedOnce && sensorsTableBody) {
        const isAr = currentLang === "ar";
        const errTxt = maskIpsInText(
          isAr
            ? `تعذّر تحميل قائمة السيرفرات المتصلة (${err.message})`
            : `Failed to load connected servers (${err.message})`
        );
        const retryLbl = isAr ? "إعادة المحاولة" : "Retry";
        sensorsTableBody.innerHTML = `
          <tr>
            <td colspan="7">
              <div class="alert-row" style="padding:8px 0;">
                <span class="alert-row-msg text-red">${escapeHtml(errTxt)}</span>
                <button type="button" class="btn btn-secondary btn-sm sensors-retry-btn">${escapeHtml(retryLbl)}</button>
              </div>
            </td>
          </tr>`;
        const rBtn = sensorsTableBody.querySelector(".sensors-retry-btn");
        if (rBtn) rBtn.addEventListener("click", () => refreshSensorsList());
      }
    } finally {
      setBtnSpinning(sensorsRefreshBtn, false);
    }
  }

  function formatUtcShort(isoStr) {
    if (!isoStr) return "—";
    return String(isoStr).replace("T", " ").replace("Z", " UTC");
  }

  function sensorStatusBadge(status, revoked, isAr) {
    if (revoked) {
      return `<span class="sensor-status-pill"><span class="sdot sdot-offline"></span><span>${
        isAr ? "ملغى" : "offline (revoked)"
      }</span></span>`;
    }
    const st = String(status || "waiting").toLowerCase();
    if (st === "online") {
      return `<span class="sensor-status-pill"><span class="sdot sdot-online"></span><span>${
        isAr ? "متصل" : "online"
      }</span></span>`;
    }
    if (st === "waiting") {
      return `<span class="sensor-status-pill"><span class="sdot sdot-waiting"></span><span>${
        isAr ? "بانتظار الرفع" : "waiting"
      }</span></span>`;
    }
    return `<span class="sensor-status-pill"><span class="sdot sdot-offline"></span><span>${
      isAr ? "منقطع" : "offline"
    }</span></span>`;
  }

  async function _readJsonSafe(res) {
    const rawText = await res.text();
    if (!rawText) {
      return { ok: false, error: `HTTP ${res.status}` };
    }
    try {
      return JSON.parse(rawText);
    } catch (_parseErr) {
      if (res.status === 401) {
        return { ok: false, error: "HTTP 401 Unauthorized — refresh session credentials and try again." };
      }
      const snippet = rawText.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim().slice(0, 140);
      return { ok: false, error: snippet ? `HTTP ${res.status}: ${snippet}` : `HTTP ${res.status}` };
    }
  }

  async function _postJsonWithAuthRetry(url, payload) {
    const targetUrl = apiUrl(url);
    const reqInit = {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(payload !== undefined ? payload : {}),
    };
    let res = await fetch(targetUrl, reqInit);
    if (res.status === 401) {
      await fetch(apiUrl("api/sensors"), {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store",
      }).catch(() => null);
      res = await fetch(targetUrl, reqInit);
    }
    const data = await _readJsonSafe(res);
    return { res, data };
  }

  function renderSensorsTable() {
    if (!sensorsTableBody) return;
    const isAr = currentLang === "ar";
    const items = sensorsList || [];

    const remoteActive = items.filter((s) => !s.builtin && s.id !== "live" && !s.revoked).length;
    if (sensorsActiveQuotaBadge) {
      sensorsActiveQuotaBadge.textContent = isAr
        ? `المستشعرات البعيدة النشطة: ${remoteActive} / 3`
        : `Active remote: ${remoteActive} / 3`;
    }
    if (openAddSensorModalBtn) {
      openAddSensorModalBtn.disabled = remoteActive >= 3;
      openAddSensorModalBtn.title =
        remoteActive >= 3
          ? isAr
            ? "الحد الأقصى 3 مستشعرات نشطة؛ ألغِ مستشعراً غير مستخدم أولاً"
            : "Maximum 3 active sensors reached; revoke an unused sensor first"
          : "";
    }

    if (items.length === 0) {
      sensorsTableBody.innerHTML = `<tr><td colspan="7" style="text-align:center;padding:18px;">—</td></tr>`;
      return;
    }

    sensorsTableBody.innerHTML = items
      .map((s) => {
        const isBuiltin = Boolean(s.builtin || s.id === "live");
        const dispName = isBuiltin
          ? isAr
            ? "سيرفر 2 (مدمج)"
            : "Server 2 (built-in)"
          : maskIpsInText(maskDashIpSlug(s.name || s.id));
        const maskedSid = maskIpsInText(maskDashIpSlug(s.id));
        const idChip =
          !isBuiltin && s.name !== s.id
            ? ` <span class="cell-mono ltr-token text-muted">(${escapeHtml(maskedSid)})</span>`
            : "";
        const ipsTxt = (s.sensor_ips || []).map((ip) => maskSingleIp(ip)).join(", ") || "—";

        const uploadCell = isBuiltin
          ? `<span class="text-muted">${isAr ? "التقاط محلي مباشر" : "Local capture"}</span>`
          : s.last_upload_at
          ? timeSpanHtml(s.last_upload_at)
          : `<span class="text-muted">${isAr ? "لم يُرفع بعد" : "Waiting for first chunk"}</span>`;

        const batchCell = s.last_batch ? timeSpanHtml(s.last_batch) : "—";

        const lagCell = s.lag != null ? `<span class="ltr-token">${s.lag} s</span>` : "—";

        const hi = Number(s.alerts_high || 0);
        const md = Number(s.alerts_med || 0);
        const alertsCell = `${pillBadge(hi > 0 ? "danger" : "neutral", `High: ${hi}`)}${pillBadge(
          md > 0 ? "warning" : "neutral",
          `Med: ${md}`,
          "pill-gap-start"
        )}`;

        const viewBtn = `<button type="button" class="btn btn-secondary btn-sm view-sensor-btn" data-sensor-id="${escapeHtml(
          s.id
        )}">${isAr ? "عرض" : "View"}</button>`;

        const revokeBtn = !isAdminView || isBuiltin
          ? ""
          : `<button type="button" class="btn btn-danger-outline btn-sm revoke-sensor-btn" data-sensor-id="${escapeHtml(
              s.id
            )}"${s.revoked ? " disabled" : ""}>${
              s.revoked ? (isAr ? "ملغى" : "Revoked") : isAr ? "إلغاء" : "Revoke"
            }</button>`;

        const deleteBtn =
          isAdminView && !isBuiltin && Boolean(s.revoked)
            ? `<button type="button" class="btn btn-danger btn-sm delete-sensor-btn" data-sensor-id="${escapeHtml(
                s.id
              )}">${escapeHtml(isAr ? I18N.ar.btn_delete_sensor : I18N.en.btn_delete_sensor)}</button>`
            : "";

        return `
          <tr${s.revoked ? ' class="row-suppressed"' : ""}>
            <td>
              <div class="sensor-name-cell">
                <div><strong>${escapeHtml(dispName)}</strong>${idChip}</div>
                <div class="sensor-ip-list ltr-token">${escapeHtml(ipsTxt)}</div>
              </div>
            </td>
            <td>${sensorStatusBadge(s.status, s.revoked, isAr)}</td>
            <td>${uploadCell}</td>
            <td>${batchCell}</td>
            <td class="num">${lagCell}</td>
            <td><span class="ltr-token">${alertsCell}</span></td>
            <td><div class="sensor-actions-cell">${viewBtn}${revokeBtn}${deleteBtn}</div></td>
          </tr>`;
      })
      .join("");

    sensorsTableBody.querySelectorAll(".view-sensor-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const sid = btn.getAttribute("data-sensor-id") || "live";
        selectedSensorId = sid;
        syncLiveSensorSelector();
        switchTab("live");
      });
    });

    sensorsTableBody.querySelectorAll(".revoke-sensor-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const sid = btn.getAttribute("data-sensor-id");
        if (!sid || sid === "live") return;
        const dispSid = maskIpsInText(maskDashIpSlug(sid));
        const msg = isAr
          ? `هل تريد إلغاء رمز المستشعر "${dispSid}" وإيقاف معالجه فوراً؟ ستبقى البيانات السابقة محفوظة.`
          : `Revoke sensor "${dispSid}" and stop its processor? Existing alert logs will be preserved.`;
        if (!window.confirm(msg)) return;
        btn.disabled = true;
        try {
          const { res, data } = await _postJsonWithAuthRetry(`/api/sensors/${encodeURIComponent(sid)}/revoke`);
          if (!res.ok || !data.ok) {
            window.alert(maskIpsInText(data.error || `Failed to revoke ${dispSid}`));
          }
          await refreshSensorsList();
          if (selectedSensorId === sid) {
            await refreshLiveMonitoring();
          }
        } catch (err) {
          window.alert(maskIpsInText(`Revoke failed: ${err.message}`));
        }
      });
    });

    sensorsTableBody.querySelectorAll(".delete-sensor-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const sid = btn.getAttribute("data-sensor-id");
        if (!sid || sid === "live") return;
        const dispSid = maskIpsInText(maskDashIpSlug(sid));
        const msg = isAr
          ? `هل تريد حذف المستشعر الملغى "${dispSid}"؟ سيُزال من القائمة ويُنقل مجلده إلى الأرشيف (_archive).`
          : `Delete revoked sensor "${dispSid}"? It will be removed from the registry and moved to _archive.`;
        if (!window.confirm(msg)) return;
        btn.disabled = true;
        try {
          const { res, data } = await _postJsonWithAuthRetry(`/api/sensors/${encodeURIComponent(sid)}/delete`);
          if (!res.ok || !data.ok) {
            window.alert(maskIpsInText(data.error || `Failed to delete ${dispSid}`));
            btn.disabled = false;
            return;
          }
          if (selectedSensorId === sid) {
            selectedSensorId = "live";
          }
          await refreshSensorsList();
          await refreshLiveMonitoring();
        } catch (err) {
          window.alert(maskIpsInText(`Delete failed: ${err.message}`));
          btn.disabled = false;
        }
      });
    });
  }

  // ==================== ADD SERVER DIALOG ====================
  function renderCreatedSensorResult() {
    if (!lastCreatedSensorModalData) return;
    const isAr = currentLang === "ar";
    const dict = I18N[currentLang] || I18N.en;
    if (maskIpEnabled) {
      if (createdTokenNotice) {
        createdTokenNotice.className = "alert alert-warn";
        createdTokenNotice.textContent = dict.msg_token_hidden_record;
      }
      if (createdSensorToken) {
        createdSensorToken.textContent = "[HIDDEN IN RECORD MODE]";
      }
      if (toggleTokenBtn) {
        toggleTokenBtn.classList.add("hidden");
        toggleTokenBtn.disabled = true;
      }
      if (createdInstallCmd) {
        const redactedCmd = String(lastCreatedSensorModalData.install_command || "").replace(
          /TOKEN=\S+/g,
          "TOKEN=<HIDDEN_IN_RECORD_MODE>"
        );
        createdInstallCmd.textContent = maskIpsInText(maskDashIpSlug(redactedCmd));
      }
      if (copyInstallCmdBtn) {
        copyInstallCmdBtn.disabled = true;
      }
    } else {
      if (createdTokenNotice) {
        createdTokenNotice.className = "alert alert-ok";
        createdTokenNotice.textContent = dict.msg_token_once;
      }
      if (toggleTokenBtn) {
        toggleTokenBtn.classList.remove("hidden");
        toggleTokenBtn.disabled = false;
        toggleTokenBtn.textContent = isTokenRevealed
          ? isAr
            ? "إخفاء"
            : "Hide"
          : isAr
          ? "إظهار مرة واحدة"
          : "Show once";
      }
      if (createdSensorToken) {
        const rawTok = lastCreatedSensorModalData.token || "";
        createdSensorToken.textContent = isTokenRevealed ? rawTok : "••••••••••••••••••••••••••••••••";
      }
      if (createdInstallCmd) {
        createdInstallCmd.textContent = lastCreatedSensorModalData.install_command || "";
      }
      if (copyInstallCmdBtn) {
        copyInstallCmdBtn.disabled = false;
      }
    }
  }

  let lastFocusedBeforeModal = null;

  function openAddSensorModal() {
    if (!isAdminView || !addSensorModal) return;
    lastFocusedBeforeModal = document.activeElement;
    const dict = I18N[currentLang] || I18N.en;
    isSubmittingSensor = false;
    lastCreatedSensorModalData = null;
    isTokenRevealed = false;
    if (addSensorForm) {
      addSensorForm.reset();
      addSensorForm.classList.remove("hidden");
    }
    if (submitAddSensorBtn) {
      submitAddSensorBtn.disabled = false;
      submitAddSensorBtn.textContent = dict.btn_create_sensor;
    }
    if (sensorCreatedResult) {
      sensorCreatedResult.classList.add("hidden");
    }
    if (createdSensorToken) createdSensorToken.textContent = "—";
    if (createdInstallCmd) createdInstallCmd.textContent = "";
    if (addSensorError) {
      addSensorError.textContent = "";
      addSensorError.classList.add("hidden");
    }
    addSensorModal.classList.remove("hidden");
    if (sensorNameInput) sensorNameInput.focus();
  }

  function closeAddSensorModal() {
    if (!addSensorModal) return;
    // Wipe one-time token from memory and DOM on close
    isSubmittingSensor = false;
    lastCreatedSensorModalData = null;
    isTokenRevealed = false;
    if (createdSensorToken) createdSensorToken.textContent = "—";
    if (createdInstallCmd) createdInstallCmd.textContent = "";
    if (addSensorError) {
      addSensorError.textContent = "";
      addSensorError.classList.add("hidden");
    }
    addSensorModal.classList.add("hidden");
    if (lastFocusedBeforeModal && typeof lastFocusedBeforeModal.focus === "function") {
      lastFocusedBeforeModal.focus();
    }
    lastFocusedBeforeModal = null;
  }

  document.addEventListener("keydown", (ev) => {
    if (!addSensorModal || addSensorModal.classList.contains("hidden")) return;
    if (ev.key === "Escape") {
      ev.preventDefault();
      closeAddSensorModal();
      return;
    }
    if (ev.key === "Tab") {
      const focusables = Array.from(
        addSensorModal.querySelectorAll(
          'button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])'
        )
      ).filter((el) => el.offsetParent !== null && !el.closest(".hidden"));
      if (focusables.length === 0) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (ev.shiftKey && document.activeElement === first) {
        ev.preventDefault();
        last.focus();
      } else if (!ev.shiftKey && document.activeElement === last) {
        ev.preventDefault();
        first.focus();
      }
    }
  });

  async function submitAddSensorDialog(ev) {
    if (ev) ev.preventDefault();
    if (!isAdminView || isSubmittingSensor) return;

    const dict = I18N[currentLang] || I18N.en;
    if (addSensorError) {
      addSensorError.textContent = "";
      addSensorError.classList.add("hidden");
    }

    const nameVal = (sensorNameInput ? sensorNameInput.value : "").trim();
    const rawIps = (sensorIpsInput ? sensorIpsInput.value : "")
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);

    isSubmittingSensor = true;
    if (submitAddSensorBtn) {
      submitAddSensorBtn.disabled = true;
      submitAddSensorBtn.textContent = dict.btn_creating_sensor || dict.btn_create_sensor;
    }

    try {
      const { res, data } = await _postJsonWithAuthRetry("/api/sensors", {
        name: nameVal,
        sensor_ips: rawIps,
      });
      if (!res.ok || !data || !data.ok) {
        const errMsg = (data && (data.error || data.detail)) || `HTTP ${res.status}`;
        throw new Error(String(errMsg));
      }

      lastCreatedSensorModalData = {
        id: data.id || "",
        token: data.token || "",
        install_command: data.install_command || "",
      };
      isTokenRevealed = false;
      if (addSensorForm) addSensorForm.classList.add("hidden");
      renderCreatedSensorResult();
      if (sensorCreatedResult) sensorCreatedResult.classList.remove("hidden");
      if (doneSensorModalBtn) doneSensorModalBtn.focus();
      await refreshSensorsList();
    } catch (err) {
      if (addSensorError) {
        addSensorError.textContent = maskIpsInText(err && err.message ? err.message : String(err));
        addSensorError.classList.remove("hidden");
      }
    } finally {
      isSubmittingSensor = false;
      if (submitAddSensorBtn) {
        submitAddSensorBtn.disabled = false;
        submitAddSensorBtn.textContent = dict.btn_create_sensor;
      }
    }
  }

  if (toggleTokenBtn) {
    toggleTokenBtn.addEventListener("click", () => {
      if (maskIpEnabled || !lastCreatedSensorModalData) return;
      isTokenRevealed = !isTokenRevealed;
      renderCreatedSensorResult();
    });
  }

  if (sensorsRefreshBtn) {
    sensorsRefreshBtn.addEventListener("click", () => refreshSensorsList());
  }
  if (openAddSensorModalBtn) {
    openAddSensorModalBtn.addEventListener("click", openAddSensorModal);
  }
  if (closeAddSensorTopBtn) {
    closeAddSensorTopBtn.addEventListener("click", closeAddSensorModal);
  }
  if (cancelAddSensorBtn) {
    cancelAddSensorBtn.addEventListener("click", closeAddSensorModal);
  }
  if (doneSensorModalBtn) {
    doneSensorModalBtn.addEventListener("click", () => {
      closeAddSensorModal();
      refreshSensorsList();
    });
  }
  if (addSensorModal) {
    addSensorModal.addEventListener("click", (ev) => {
      if (ev.target === addSensorModal && sensorCreatedResult && sensorCreatedResult.classList.contains("hidden")) {
        closeAddSensorModal();
      }
    });
  }

  if (submitAddSensorBtn) {
    submitAddSensorBtn.addEventListener("click", submitAddSensorDialog);
  }
  if (addSensorForm) {
    addSensorForm.addEventListener("submit", submitAddSensorDialog);
  }
  [sensorNameInput, sensorIpsInput].forEach((inp) => {
    if (!inp) return;
    inp.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        submitAddSensorDialog(ev);
      }
    });
  });

  if (copyInstallCmdBtn) {
    copyInstallCmdBtn.addEventListener("click", async () => {
      if (maskIpEnabled) return;
      const cmdText = createdInstallCmd ? createdInstallCmd.textContent : "";
      if (!cmdText) return;
      const isAr = currentLang === "ar";
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(cmdText);
        } else {
          const ta = document.createElement("textarea");
          ta.value = cmdText;
          document.body.appendChild(ta);
          ta.select();
          document.execCommand("copy");
          document.body.removeChild(ta);
        }
        showToast(isAr ? "تم نسخ أمر التثبيت" : "Copied");
      } catch (_e) {
        // Fallback selection
      }
    });
  }

  async function refreshLiveMonitoring() {
    setBtnSpinning(liveRefreshNowBtn, true);
    if (activeTab === "live") setBtnSpinning(rerunBtn, true);
    const alertsBodyInit = document.getElementById("liveAlertsBody");
    const eventsFeedInit = document.getElementById("liveEventsFeed");
    if (!liveAlertsData && alertsBodyInit && alertsBodyInit.children.length === 0) {
      renderTableSkeleton(alertsBodyInit, 10, 4);
    }
    if (!liveEventsData && eventsFeedInit && eventsFeedInit.children.length === 0) {
      renderEventsSkeleton(eventsFeedInit, 4);
    }
    try {
      const sid = encodeURIComponent(selectedSensorId || "live");
      const qsAlerts = showSuppressedRows ? "?include_suppressed=true" : "?include_suppressed=false";
      const fetchOpts = { credentials: "same-origin", cache: "no-store" };
      const [stRes, alRes, evRes] = await Promise.all([
        fetch(apiUrl(`api/sensors/${sid}/status`), fetchOpts),
        fetch(apiUrl(`api/sensors/${sid}/alerts${qsAlerts}`), fetchOpts),
        fetch(apiUrl(`api/sensors/${sid}/events?limit=100`), fetchOpts),
      ]);
      liveStatusData = await stRes.json();
      liveAlertsData = await alRes.json();
      liveEventsData = await evRes.json();

      if (selectedSensorId === "live" && liveAlertsData && liveAlertsData.available && navLiveBadge) {
        navLiveBadge.textContent = String(liveAlertsData.active_alert_count ?? 0);
        navLiveBadge.classList.remove("hidden");
      }

      const stampEl = liveRefreshStampText || liveRefreshStamp;
      if (stampEl) {
        const nowStr = new Date().toLocaleTimeString([], { hour12: false });
        stampEl.textContent =
          currentLang === "ar" ? `تحديث 15ث • ${nowStr}` : `Auto 15s • ${nowStr}`;
      }

      syncLiveSensorSelector();
      renderLiveMonitoring();
    } catch (err) {
      if (liveUnavailableBox) {
        const isAr = currentLang === "ar";
        const errMsg = maskIpsInText(
          isAr
            ? `خطأ في جلب بيانات الرصد الحي: ${err.message}`
            : `Live monitoring fetch error: ${err.message}`
        );
        const retryLbl = isAr ? "إعادة المحاولة" : "Retry";
        liveUnavailableBox.innerHTML = `
          <div class="alert-row">
            <span class="alert-row-msg">${escapeHtml(errMsg)}</span>
            <button type="button" class="btn btn-secondary btn-sm alert-retry-btn">${escapeHtml(retryLbl)}</button>
          </div>`;
        const rBtn = liveUnavailableBox.querySelector(".alert-retry-btn");
        if (rBtn) rBtn.addEventListener("click", () => refreshLiveMonitoring());
        liveUnavailableBox.classList.remove("hidden");
      }
    } finally {
      setBtnSpinning(liveRefreshNowBtn, false);
      if (activeTab === "live") setBtnSpinning(rerunBtn, false);
    }
  }

  function liveSeverityBadge(sev) {
    const isAr = currentLang === "ar";
    const s = String(sev || "").toLowerCase();
    if (s === "high" || s === "critical") {
      return pillBadge("danger", isAr ? "مرتفع" : s === "critical" ? "Critical" : "High");
    }
    if (s === "medium") {
      return pillBadge("warning", isAr ? "متوسط" : "Medium");
    }
    return pillBadge("accent", isAr ? "منخفض" : "Low");
  }

  function renderLiveMonitoring() {
    const isAr = currentLang === "ar";
    const st = liveStatusData;
    const al = liveAlertsData;
    const ev = liveEventsData;

    if (liveRemoteCalibNotice) {
      liveRemoteCalibNotice.classList.toggle("hidden", selectedSensorId === "live");
    }

    if (!st && !al && !ev) return;

    const statusCard = document.getElementById("liveStatusCard");
    const sysTag = document.getElementById("liveSystemdTag");
    const srvState = document.getElementById("liveServiceState");
    const batches10m = document.getElementById("liveBatches10m");
    const procTag = document.getElementById("liveProcTag");
    const lastBatchAt = document.getElementById("liveLastBatchAt");
    const lastBatchMeta = document.getElementById("liveLastBatchMeta");
    const lagVal = document.getElementById("liveLagVal");
    const batchLineMeta = document.getElementById("liveBatchLineMeta");
    const alertsTodayVal = document.getElementById("liveAlertsTodayVal");
    const sevBreakTag = document.getElementById("liveSeverityBreakdownTag");
    const supMeta = document.getElementById("liveSuppressedMeta");
    const typeCountsWrap = document.getElementById("liveTypeCountsWrap");
    const alertsSub = document.getElementById("liveAlertsSubLabel");
    const alertsBody = document.getElementById("liveAlertsBody");
    const eventsFeed = document.getElementById("liveEventsFeed");

    // Availability banner if live directory/files are missing (e.g. local dev machine)
    const unavailReasons = [];
    if (st && st.available === false && st.reason) unavailReasons.push(st.reason);
    else if (st && st.error) unavailReasons.push(st.error);
    else if (al && al.available === false && al.reason) unavailReasons.push(al.reason);
    if (unavailReasons.length > 0 && liveUnavailableBox) {
      const prefix = isAr ? "بيانات الخدمة الحيّة غير متاحة حالياً: " : "Live feed unavailable: ";
      liveUnavailableBox.textContent = prefix + maskIpsInText(unavailReasons[0]);
      liveUnavailableBox.classList.remove("hidden");
    } else if (liveUnavailableBox) {
      liveUnavailableBox.classList.add("hidden");
    }

    // 1. Service Status & Batch KPIs
    if (st && st.available) {
      const senStatus = st.sensor_status || (st.running ? "online" : "offline");
      const isWaiting = senStatus === "waiting" && !st.revoked;
      const isRun = !st.revoked && (Boolean(st.running) || senStatus === "online");

      if (statusCard) {
        statusCard.className = "stat-glow-card";
      }
      if (sysTag) {
        sysTag.textContent = `systemd: ${st.systemd_state || "n/a"}`;
        sysTag.className = `stat-tag ltr-token ${
          isRun ? "tag-emerald" : isWaiting ? "tag-amber" : "tag-red"
        }`;
      }
      if (srvState) {
        srvState.className = "stat-number ltr-token";
        if (st.revoked) {
          srvState.textContent = isAr ? "ملغى" : "Revoked";
        } else if (isRun) {
          srvState.textContent = isAr ? "متصل" : "Online";
        } else if (isWaiting) {
          srvState.textContent = isAr ? "بانتظار الرفع" : "Waiting";
        } else {
          srvState.textContent = isAr ? "منقطع" : "Offline";
        }
      }
      if (batches10m) {
        batches10m.textContent = isAr
          ? `دفعات آخر 10 دقائق: ${st.batches_last_10min}`
          : `Batches (last 10m): ${st.batches_last_10min}`;
      }
      if (procTag) {
        procTag.textContent = st.last_proc_s != null ? `proc: ${st.last_proc_s}s` : "proc: —";
      }
      if (lastBatchAt) {
        const shortAt = st.last_batch_at ? st.last_batch_at.slice(11, 19) : "—";
        lastBatchAt.textContent = shortAt;
        if (st.last_batch_at) lastBatchAt.title = st.last_batch_at.replace("T", " ").replace("Z", " UTC");
      }
      if (lastBatchMeta) {
        const ageTxt = st.last_batch_age_s != null ? `${st.last_batch_age_s}s ago` : "";
        const flTxt = st.last_batch_flows != null ? `flows=${st.last_batch_flows}` : "";
        const upTxt =
          !st.builtin && st.last_upload_at
            ? `upload=${st.last_upload_at.slice(11, 19)}Z`
            : "";
        lastBatchMeta.textContent = [ageTxt, flTxt, upTxt].filter(Boolean).join(" • ") || "—";
      }
      if (lagVal) {
        lagVal.textContent = st.last_lag_s != null ? `${st.last_lag_s} s` : "—";
      }
      if (batchLineMeta) {
        batchLineMeta.textContent = st.last_batch_line ? maskIpsInText(st.last_batch_line) : "—";
        batchLineMeta.title = st.last_batch_line ? maskIpsInText(st.last_batch_line) : "";
      }
    } else {
      if (srvState) {
        srvState.className = "stat-number ltr-token";
        srvState.textContent = isAr ? "غير متاح" : "Unavailable";
      }
      if (sysTag) sysTag.textContent = "systemd: —";
      if (batches10m) batches10m.textContent = "—";
      if (lastBatchAt) lastBatchAt.textContent = "—";
      if (lastBatchMeta) lastBatchMeta.textContent = "—";
      if (lagVal) lagVal.textContent = "—";
      if (batchLineMeta) batchLineMeta.textContent = "—";
    }

    // 2. Alerts KPIs & Table
    if (al && al.available) {
      const activeCnt = Number(al.active_alert_count ?? al.count ?? 0);
      if (alertsTodayVal) {
        animateKpiNumber(alertsTodayVal, activeCnt, (v) => String(Math.round(v)));
        alertsTodayVal.classList.toggle("text-red", activeCnt > 0);
      }
      const sevMap = al.counts_by_severity || {};
      if (sevBreakTag) {
        sevBreakTag.textContent = `high: ${sevMap.high || 0} • med: ${sevMap.medium || 0}`;
      }
      if (supMeta) {
        supMeta.textContent = isAr
          ? `${al.suppressed_count || 0} مصدر مسموح (allow-listed)`
          : `${al.suppressed_count || 0} allow-listed (suppressed)`;
      }

      const byType = al.counts_by_type || {};
      const psCount = byType.port_scan || 0;
      const sshCount = byType.ssh_bruteforce_suspected || 0;
      let modelPortCount = 0;
      for (const [k, v] of Object.entries(byType)) {
        if (k.startsWith("model_alert_port_")) modelPortCount += v;
      }
      if (typeCountsWrap) {
        typeCountsWrap.innerHTML = `
          <div>port_scan: <strong>${psCount}</strong></div>
          <div>ssh_bruteforce_suspected: <strong>${sshCount}</strong></div>
          <div>model_alert_port_*: <strong>${modelPortCount}</strong></div>`;
      }

      const rows = (al.rows || []).filter(
        (r) =>
          (showSuppressedRows || !r.suppressed) &&
          !shouldOmitRecordIp(r.src) &&
          !containsOmittedRecordIp(r.reasons || "")
      );
      if (alertsSub) {
        alertsSub.textContent = isAr
          ? `يعرض ${rows.length} مصدراً من أصل ${al.total_rows_in_file} في alerts_current.csv`
          : `Showing ${rows.length} of ${al.total_rows_in_file} sources in alerts_current.csv`;
      }

      if (alertsBody) {
        if (rows.length === 0) {
          alertsBody.innerHTML = `<tr><td colspan="10" style="text-align:center;padding:20px;">${
            isAr ? "لا توجد تنبيهات نشطة حالياً." : "No active source alerts right now."
          }</td></tr>`;
        } else {
          const sensorKey = selectedSensorId || "live";
          const hadSeenSrcs = seenLiveAlertSrcs.has(sensorKey);
          const seenSrcSet = seenLiveAlertSrcs.get(sensorKey) || new Set();
          alertsBody.innerHTML = rows
            .map((r) => {
              const srcKey = `${r.src || ""}|${r.alert_type || ""}`;
              const isNewRow = hadSeenSrcs && !seenSrcSet.has(srcKey);
              seenSrcSet.add(srcKey);
              const rowClasses = [];
              if (r.suppressed) rowClasses.push("row-suppressed");
              if (isNewRow) rowClasses.push("row-new-flash");
              const rowClsAttr = rowClasses.length ? ` class="${rowClasses.join(" ")}"` : "";
              const supPill = r.suppressed
                ? pillBadge("neutral", isAr ? "مسموح" : "allow-listed", "pill-gap-start")
                : "";
              const maskedReasons = maskIpsInText(r.reasons || "");
              const nnVal = Number(r.nn_max);
              const nnTone = nnVal >= 0.0431 ? "text-red" : "text-blue";
              return `
                <tr${rowClsAttr}>
                  <td class="cell-mono"><strong class="ltr-token">${escapeHtml(maskSingleIp(r.src))}</strong>${supPill}</td>
                  <td class="cell-mono"><span class="ltr-token">${escapeHtml(r.alert_type)}</span></td>
                  <td>${liveSeverityBadge(r.severity)}</td>
                  <td class="cell-mono cell-truncate" title="${escapeHtml(maskedReasons)}"><span class="ltr-token">${escapeHtml(maskedReasons)}</span></td>
                  <td class="num"><strong class="${nnTone} ltr-token">${nnVal.toFixed(3)}</strong></td>
                  <td class="num">${Number(r.flows).toLocaleString()}</td>
                  <td class="num">${Number(r.n_ports).toLocaleString()}</td>
                  <td class="num">${r.top_port}</td>
                  <td>${timeSpanHtml(r.first_seen)}</td>
                  <td>${timeSpanHtml(r.last_seen)}</td>
                </tr>`;
            })
            .join("");
          seenLiveAlertSrcs.set(sensorKey, seenSrcSet);
        }
      }
    } else {
      if (alertsTodayVal) alertsTodayVal.textContent = "—";
      if (alertsSub) alertsSub.textContent = isAr ? "ملف alerts_current.csv غير متاح" : "alerts_current.csv unavailable";
      if (alertsBody) {
        alertsBody.innerHTML = `<tr><td colspan="10" style="text-align:center;padding:20px;">${
          isAr ? "بيانات التنبيهات الحيّة غير متوفرة في هذا المسار." : "Live alert file is not present in LIVE_DIR."
        }</td></tr>`;
      }
    }

    // 3. Events Feed (alerts.jsonl) — compact timeline
    if (eventsFeed) {
      if (ev && ev.available) {
        const list = (ev.events || []).filter(
          (item) =>
            (showSuppressedRows || !item.suppressed) &&
            !shouldOmitRecordIp(item.src) &&
            !containsOmittedRecordIp(JSON.stringify(item))
        );
        if (list.length === 0) {
          eventsFeed.innerHTML = `<div class="val-item ok"><span class="val-detail">${
            isAr ? "لا توجد أحداث مسجّلة في alerts.jsonl بعد." : "No events recorded in alerts.jsonl yet."
          }</span></div>`;
        } else {
          const sensorKey = selectedSensorId || "live";
          const hadSeenEvs = seenLiveEventKeys.has(sensorKey);
          const seenEvSet = seenLiveEventKeys.get(sensorKey) || new Set();
          eventsFeed.innerHTML = list
            .map((item) => {
              const evType = String(item.event || "info").toLowerCase();
              const ts = item.at || item.ts || item.time || "";
              const evKey = `${evType}|${ts}|${item.src || ""}|${item.alert_type || ""}|${item.flows ?? ""}`;
              const isNewEv = hadSeenEvs && !seenEvSet.has(evKey);
              seenEvSet.add(evKey);
              const flashCls = isNewEv ? " is-new-flash" : "";

              if (evType === "system") {
                const msg = maskIpsInText(
                  item.message || item.msg || item.detail || item.reason || JSON.stringify(item)
                );
                return `
                  <article class="live-event-card${flashCls}">
                    <div class="live-event-top">
                      ${pillBadge("neutral", isAr ? "نظام" : "System")}
                      ${timeSpanHtml(ts)}
                    </div>
                    <div class="live-event-meta cell-truncate ltr-token" title="${escapeHtml(msg)}" style="max-width:100%;">${escapeHtml(msg)}</div>
                  </article>`;
              }
              const evPill =
                evType === "new"
                  ? pillBadge("danger", isAr ? "جديد" : "New")
                  : evType === "update"
                  ? pillBadge("accent", isAr ? "تحديث" : "Update")
                  : pillBadge("neutral", evType);
              const srcTxt = maskSingleIp(item.src || "—");
              const nnTxt = item.nn_max != null ? `nn_max=${Number(item.nn_max).toFixed(3)}` : "";
              const flTxt = item.flows != null ? `flows=${item.flows}` : "";
              const prtTxt = item.n_ports != null ? `ports=${item.n_ports}` : "";
              const rsnTxt = maskIpsInText(item.reasons || "");
              const metaLine = [item.severity ? `sev=${item.severity}` : "", nnTxt, flTxt, prtTxt, rsnTxt]
                .filter(Boolean)
                .join(" • ");
              return `
                <article class="live-event-card${flashCls}">
                  <div class="live-event-top">
                    <div class="ltr-token" style="display:inline-flex;align-items:center;gap:6px;min-width:0;">
                      ${evPill}
                      <strong class="cell-mono">${escapeHtml(srcTxt)}</strong>
                      <span class="cell-mono text-muted">${escapeHtml(item.alert_type || "")}</span>
                    </div>
                    ${timeSpanHtml(ts)}
                  </div>
                  <div class="live-event-meta cell-truncate ltr-token" title="${escapeHtml(metaLine)}" style="max-width:100%;">
                    ${escapeHtml(metaLine)}
                  </div>
                </article>`;
            })
            .join("");
          seenLiveEventKeys.set(sensorKey, seenEvSet);
        }
      } else {
        eventsFeed.innerHTML = `<div class="val-item warn"><span class="val-detail">${
          isAr ? "ملف alerts.jsonl غير متاح حالياً." : "alerts.jsonl stream is not available in LIVE_DIR."
        }</span></div>`;
      }
    }
  }

  function startLiveAutoRefresh() {
    if (liveRefreshTimer) clearInterval(liveRefreshTimer);
    liveRefreshTimer = setInterval(() => {
      refreshSensorsList();
      refreshLiveMonitoring();
    }, 15000);
  }

  // ==================== BOOT ====================
  syncCalibrationSelectors("server2_v2");
  loadHealth().then(async () => {
    await refreshSensorsList();
    await refreshLiveMonitoring();
    startLiveAutoRefresh();

    const initTab = urlParams.get("tab");
    if (initTab && ["overview", "live", "sensors", "flows", "schema", "calibration"].includes(initTab)) {
      switchTab(initTab);
    } else if (urlParams.get("sensor")) {
      switchTab("live");
    }

    const auto = urlParams.get("autoload");
    if (auto) {
      runSampleAnalysis(auto);
    }
  });
})();
