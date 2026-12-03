# AI-Powered Network Threat Detection Agent — SHIRAA 2026

## English Summary

**AI-Powered Network Threat Detection Agent** is a near-real-time network intrusion detection system (flow-based) developed during the **SHIRAA 2026 Hackathon** by team AI Engineering. It combines:

1. **Temporal Context Neural Network (`TCN + Patch Transformer`, 3-seed ONNX ensemble)**: Fine-tuned on real server traffic, scoring each flow within its per-source sliding history window (`W_L = 128` flows) across 83 canonical CICFlowMeter features.
2. **Source-Level Behavioural Scan Layer (`ids/scan_layer.py`)**: Aggregates per-flow neural scores into one actionable alert per source per day and adds multi-window (`1h` / `1d`) low-packet port-scan and SSH brute-force detection that single-flow classifiers cannot observe from 1–2 packet probes.
3. **60-Second Micro-Batch Pipeline & Remote Sensor Ingest (`ids/ids_live.py` + `sensor/ids_sensor.sh` + `demo_app/`)**: Captures local traffic via `tcpdump`, extracts flows via `CICFlowMeter` (`cicflowmeter:cns2022`), scores micro-batches every 60 seconds, accepts compressed `.pcap.gz` uploads over HTTPS (per-sensor Bearer token) from lightweight remote Linux sensors, and serves a bilingual (Arabic/English) read-only live dashboard with server-side RFC 5737 IP pseudonymization for public visitors.

- **Live Public Demo (Read-Only, Pseudonymized)**: [https://a.blue5858.org](https://a.blue5858.org)
- **Demo Video**: [Watch on Google Drive](https://drive.google.com/drive/folders/18_uclEDGK0ZIS3N1JiCV2vswLLUkQFYH?usp=sharing)
---

## نظرة عامة على النظام (العربية)

**وكيل كشف التهديدات الشبكية المدعوم بالذكاء الاصطناعي** هو نظام كشف تسلل شبكي قائم على التدفقات يعمل في الزمن شبه الحقيقي عبر دفعات مصغّرة مدتها **60 ثانية**، طُوِّر بالكامل خلال **هاكاثون شراع 2026 (SHIRAA 2026)**. يتكوّن النظام من طبقتين متكاملتين:

1. **الشبكة العصبية السياقية (`TCN + Patch Transformer` بصيغة ONNX من 3 بذور)**: نموذج تعلّم عميق مُدرَّب على بيانات `CIC-IDS2017 Improved` و`CSE-CIC-IDS2018 Improved` ثم مُحسَّن بالمواءمة الدقيقة (**Fine-tuning**) على ترافيك سيرفر حقيقي؛ يقرأ **83 خاصية قياسية** لتدفقات الشبكة مع نافذة سياق زمني لآخر `128` تدفقاً لكل عنوان مصدر (بالإضافة إلى حزمة `LightGBM` السياقية `B2` للمقارنة عند فحص الملفات).
2. **طبقة كشف المسح وتجميع المصادر (`ids/scan_layer.py`)**: تحوّل درجات التدفقات المفردة إلى تنبيه موحّد لكل مصدر يومياً، وتضيف كشفاً سلوكياً لعمليات المسح الضوئي للمنافذ (`port_scan`) وتخمين `SSH` (`ssh_bruteforce_suspected`) عبر نوافذ الساعة واليوم للتدفقات ذات الحزم القليلة التي لا تحمل إحصاءات تدفق كافية بمفردها.

### الروابط المباشرة
- **العرض الحي العام (للقراءة فقط مع تعمية عناوين IP من جهة الخادم)**: [https://a.blue5858.org](https://a.blue5858.org)
- **الفيديو التوضيحي**: [مشاهدة على Google Drive](https://drive.google.com/drive/folders/18_uclEDGK0ZIS3N1JiCV2vswLLUkQFYH?usp=sharing)
---

## المعمارية وتدفق البيانات (Architecture)

```mermaid
flowchart LR
    subgraph LocalHost["السيرفر الرئيسي (Local Capture)"]
        TCP["tcpdump (60s pcap)"]
    end

    subgraph RemoteHost["سيرفرات بعيدة (Remote Sensors)"]
        SENS["ids_sensor.sh (60s pcap.gz)"]
    end

    ING["FastAPI HTTPS Ingest (Bearer Token)"]
    CFM["CICFlowMeter (Docker: cns2022)"]
    NN["ONNX NN Ensemble (3 Seeds: TCN + Patch Transformer)"]
    SCAN["Scan Layer (Source Aggregation + Port Scan Rules)"]
    ALERTS["Alerts Store (alerts_current.csv + JSONL)"]
    DASH["Web Dashboard (Public Pseudonymized / Admin Auth)"]

    SENS -->|"HTTPS POST"| ING
    ING --> CFM
    TCP --> CFM
    CFM -->|"83 Flow Features"| NN
    NN -->|"Per-Flow Scores"| SCAN
    SCAN --> ALERTS
    ALERTS --> DASH
```

---

## هيكل المستودع (Repository Structure)

- [`ids/`](ids/) — حلقة المراقبة اللحظية بالدفعات المصغّرة ([`ids_live.py`](ids/ids_live.py)) وطبقة كشف المسح وتجميع التنبيهات على مستوى المصدر ([`scan_layer.py`](ids/scan_layer.py)).
- [`sensor/`](sensor/) — سكربت المستشعر البعيد خفيف الوزن ([`ids_sensor.sh`](sensor/ids_sensor.sh)) لإرسال مقاطع `pcap.gz` كل 60 ثانية عبر HTTPS.
- [`demo_app/`](demo_app/) — خادم `FastAPI` وواجهة المستخدم الثنائية اللغة (عربي/إنجليزي)، وفاحص الـ 83 خاصية، ومستقبل المستشعرات البعيدة، وطبقة التعمية التلقائية للعناوين للزوار العموميين (`203.0.113.0/24`).
- [`ids_bundle_v2_ft/`](ids_bundle_v2_ft/) — حزمة النموذج النهائي بعد الـ Fine-tuning (`nn_ensemble.onnx` لثلاث بذور، وأشجار `b2_seed0..2.txt`، وملف الإعدادات والعتبات [`config.json`](ids_bundle_v2_ft/config.json)، ووقت التشغيل [`ids_runtime.py`](ids_bundle_v2_ft/ids_runtime.py)، وبصمات [`BUNDLE_SHA256.txt`](ids_bundle_v2_ft/BUNDLE_SHA256.txt)).
- [`training/`](training/) — دفاتر وسكربتات التدريب والمواءمة الدقيقة مرتبةً زمنياً في [`training/README.md`](training/README.md).
- [`results/`](results/) — نتائج التقييمات غير المتصلة (Offline) والتقييم المخبري ومقارنة قبل/بعد الـ Fine-tuning مع شرحها في [`results/README.md`](results/README.md).
- [`deploy/`](deploy/) — قوالب جاهزة للنشر الآمن تشمل [`.env.example`](deploy/.env.example) و[`live_config.json.example`](deploy/live_config.json.example) ووحدات `systemd` وقالب `Nginx`.
- [`sample_data/`](sample_data/) — عينات تدفقات اصطناعية قياسية (تستخدم نطاقات التوثيق `RFC 5737` فقط) لتجربة الفاحص والواجهة مباشرةً.
- [`scripts/`](scripts/) — مجموعة اختبارات التحقق الشاملة ([`verify_all.py`](scripts/verify_all.py)) وتوليد العينات الاصطناعية.
- [`docs/`](docs/) — سيناريو العرض العملي للهاكاثون ([`HACKATHON_DEMO_SCENARIO_AR.md`](docs/HACKATHON_DEMO_SCENARIO_AR.md)).

---

## طريقة التشغيل والنشر (How to Run)

### 1. المتطلبات الأساسية
- `Python 3.10+`
- لتشغيل لوحة العرض وفحص الملفات محلياً: الحزم المذكورة في [`requirements.txt`](requirements.txt) فقط.
- لتشغيل حلقة الالتقاط اللحظي (`ids/ids_live.py`) على خادم Linux: أداة `tcpdump` ومحرّك `Docker` مع صورة `cicflowmeter:cns2022`.

```bash
python -m venv .venv
source .venv/bin/activate   # في ويندوز: .venv\Scripts\activate
pip install -r requirements.txt
```

### 2. تشغيل الواجهة والاختبارات محلياً
```bash
# تشغيل فحوص التحقق الشاملة (تكامل SHA-256، الاستدلال، التعمية العامة، وصلاحيات المسؤول)
python scripts/verify_all.py

# تشغيل خادم العرض محلياً على 127.0.0.1:8769
python run_server.py
```
*(وعلى نظام Windows يمكن تشغيل `./run_demo.ps1` مباشرةً).*

### 3. إعداد البيئة وخدمات `systemd` و`Nginx` على السيرفر
1. انسخ ملف المتغيرات البيئية [`deploy/.env.example`](deploy/.env.example) إلى `/etc/ids/ids.env` بصلاحيات `600` وعدّل القيم بما يناسب خادمك، وانسخ [`deploy/live_config.json.example`](deploy/live_config.json.example) إلى `/etc/ids/live_config.json`.
2. ثبّت قوالب الخدمة من [`deploy/systemd/ids-live.service.example`](deploy/systemd/ids-live.service.example) (للالتقاط المحلي) و[`deploy/systemd/ids-sensor-proc@.service.example`](deploy/systemd/ids-sensor-proc@.service.example) (لمعالجة مستشعرات السيرفرات البعيدة).
3. لنشر الواجهة خلف `Nginx` مع فتح القراءة العامة المعماة وحماية مسارات الإدارة بـ Basic Auth، استخدم القالب [`deploy/nginx/ids-demo.conf.example`](deploy/nginx/ids-demo.conf.example) وسكربت [`deploy/setup_server_pm2.sh.example`](deploy/setup_server_pm2.sh.example).

### 4. تثبيت المستشعر البعيد (`ids_sensor.sh`)
من تبويب **Remote Sensors** في وضع المسؤول (`/admin`)، أنشئ مستشعراً جديداً للحصول على أمر التثبيت المجهّز برمز `Bearer` مخصّص، أو شغّل [`sensor/ids_sensor.sh`](sensor/ids_sensor.sh) على الخادم البعيد لالتقاط دفعات 60 ثانية وضغطها ورفعها تلقائياً عبر HTTPS.

---

## النتائج الميدانية (Results)
قِسنا الأداء على ترافيك حقيقي لسيرفرنا العام، وتحقّقنا من المصادر الخبيثة بقوائم تهديد مستقلة (ipsum و blocklist.de). ضُبطت العتبة (0.0431) على يوم 28 نوفمبر بحيث تعطي نحو 1% إنذارات خاطئة على التدفّقات، واختُبرت على يوم 29 نوفمبر.
- **تخمين SSH (لكل مصدر):** اكتشاف **26 من 29 مصدراً (90%)** عند 1% إنذارات خاطئة على التدفّقات (28 نوفمبر 2026، يوم المعايرة).
- **المصادر الخبيثة النشطة:** **37** من 262 بالموديول وحده (14.1%)، و**85** مع قاعدة المسح الساعية (32.4%)، و**97** مع القاعدة اليومية (37.0%). وبقيت الإنذارات الخاطئة **10 من 154** مصدراً سليماً في الحالات الثلاث (29 نوفمبر 2026).
- **دقة إنذارات المسح:** **97.3%** على مصادر مدرجة في قوائم التهديد، وصفر إنذارات على المضيفين السليمين (29 نوفمبر 2026).
- **زمن الاستجابة:** دفعة كل 60 ثانية بتأخير معالجة نحو 8 ثوانٍ، ويظهر الإنذار بعد نحو 1–1.5 دقيقة من بدء النشاط.

للاطلاع على تقييمات المجموعات المعيارية (Offline) والتقييم المخبري ومقارنات الـ Fine-tuning، راجع [`results/`](results/README.md). هذه تجارب مختلفة البيانات والشروط، ولا تُقارن أرقامها مباشرةً بالأرقام أعلاه.

---

## الحدود والقيود التشغيلية (Limitations)

نلتزم بالشفافية العلمية والهندسية حول حدود النظام الحالي:
- **ضرورة إعادة معايرة العتبة لكل شبكة جديدة**: يجب إعادة معايرة عتبة القرار عند نقل النموذج إلى شبكة جديدة لاختلاف التوزيع الطبيعي لحركة المرور السليمة بين بيئة وأخرى.
- **حساسية لوحات المراقبة ذات التحديث كل ثانية قبل المعايرة**: لوحات المتابعة أو الخدمات التي تُجري طلبات تحديث مستمرة كل ثانية قد تبدو للنظام كنشاط مشبوه إلى أن تتم معايرة الشبكة عليها أو إضافتها إلى قائمة السماح.
- التخمين البطيء جداً على SSH يفلت غالباً.
- المسح الموزّع من عناوين كثيرة لا يُجمَّع بعد.
- لم نختبر هجمات الحرمان من الخدمة والويب على ترافيك حقيقي.
- حالة الإنذارات في الذاكرة وتُفقد عند إعادة التشغيل.
- نموذج LightGBM (B2) غير معاير لهذه الشبكة، ويظهر كدرجة فقط ولا يُعتمد عليه في الإنذارات.

---

## البيانات والمصادر (Data)

- CIC-IDS2017 و CSE-CIC-IDS2018 من معهد الأمن السيبراني الكندي (UNB/CIC): للتدريب. البيانات غير مضمّنة في المستودع.
- ترافيك سيرفرنا: لم يُنشر منه أي ملف أو عنوان.
- قوائم ipsum و blocklist.de: للتحقق المستقل فقط.

---

## فريق العمل والأدوار (Team & Roles)

- **آلاء عادل الشومي**: صاحبة الفكرة، وصمّمت هيكلية الموديول، وجهّزت سيناريو التدريب، وطوّرت طبقة كشف المسح وتخمين SSH
- **رجاء محمد العمارة**: بحثت عن بيانات التدريب وجهّزتها، وصمّمت الفيديو التوضيحي بأدوات الذكاء الاصطناعي
- **محمد علي الشرفي**: درّب الموديول وحوّله إلى ONNX، وطوّر ميزة ربط السيرفرات البعيدة
- **آيات محمد صلح**: راجعت النظام وصحّحت أخطاءه، وحسّنت الموديول بالـ Fine-tuning على ترافيك حقيقي، وحوّلته إلى مراقبة لحظية
- **عمار ياسر الحطامي**: صمّم واجهات الوكيل الأمامية والخلفية، وجهّز سيرفرين لاختبار الوكيل

---

## الإفصاح عن أدوات الذكاء الاصطناعي وأصالة العمل

- **إفصاح أدوات الذكاء الاصطناعي**: استُخدمت خلال تطوير المشروع وتوثيقه ومراجعته الهندسية أداتا **Claude** ووكيل البرمجة **Gemini**. أما الكشف نفسه فيقوم به موديولنا المدرّب، ولم ندخل أي بيانات شخصية في هذه الأدوات.
- **بيان الهاكاثون**: تم إنجاز جميع أعمال هذا المشروع وتدريب نماذجه ومواءمتها وبناء واجهاته واختباراته الميدانية خلال فترة **هاكاثون شراع 2026 (SHIRAA 2026)**.

---

## الترخيص (License)

يُوزَّع كود هذا المشروع بموجب رخصة **MIT** ([`LICENSE`](LICENSE) — `Copyright (c) 2026 AI Engineering team — SHIRAA Hackathon`)، وتخضع الخطوط المضمّنة في `demo_app/static/fonts/` لرخصة `SIL Open Font License 1.1` ([`OFL.txt`](demo_app/static/fonts/OFL.txt)).
