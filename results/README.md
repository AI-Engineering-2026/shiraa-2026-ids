# Offline & Lab Evaluation Artifacts | ملفات التقييم المرجعي والمخبري

## Short English Overview

This directory holds the frozen protocol definitions and aggregate evaluation tables from offline benchmark campaigns, preprocessing sensitivity checks, controlled lab captures, and domain-adaptation fine-tuning. Refer directly to the CSV and JSON files in each folder for exact figures.

- **[`v52_forward/`](v52_forward/)**:
  - **What it measures**: Flow-level ranking (ROC-AUC / PR-AUC), per-family recall, training histories, and neural-vs-LightGBM comparisons at fixed false-positive budgets under a forward split.
  - **Data it ran on**: Offline CIC-IDS2017 Improved and CSE-CIC-IDS2018 Improved forward temporal splits.
  - **How it differs from main README headline results**: Evaluates per-flow offline benchmark splits rather than live source-level server traffic captured on Nov 28/29.
  - **Files**: [`protocol_v5_2.json`](v52_forward/protocol_v5_2.json), [`test_auc_all_seeds.csv`](v52_forward/test_auc_all_seeds.csv), [`test_family_recall_all_seeds.csv`](v52_forward/test_family_recall_all_seeds.csv), [`test_overall_all_seeds.csv`](v52_forward/test_overall_all_seeds.csv), [`compare_NN_B2_auc.csv`](v52_forward/compare_NN_B2_auc.csv), [`compare_NN_B2_family.csv`](v52_forward/compare_NN_B2_family.csv), [`compare_NN_B2_overall.csv`](v52_forward/compare_NN_B2_overall.csv), [`train_history_seed0.csv`](v52_forward/train_history_seed0.csv), [`train_history_seed1.csv`](v52_forward/train_history_seed1.csv), [`train_history_seed2.csv`](v52_forward/train_history_seed2.csv).

- **[`v7_lofo/`](v7_lofo/)**:
  - **What it measures**: Unseen attack-family generalization under Leave-One-Family-Out (LOFO) cross-validation with fold-strict train-only preprocessing.
  - **Data it ran on**: Offline CIC-IDS2017 Improved and CSE-CIC-IDS2018 Improved LOFO folds.
  - **How it differs from main README headline results**: Measures zero-day holdout recall across offline benchmark folds rather than live server traffic and scan-layer alerting on Nov 28/29.
  - **Files**: [`protocol_lofo_v2.json`](v7_lofo/protocol_lofo_v2.json), [`lofo_macro.csv`](v7_lofo/lofo_macro.csv), [`lofo_auc.csv`](v7_lofo/lofo_auc.csv), [`lofo_decisions.csv`](v7_lofo/lofo_decisions.csv), [`lofo_recall_by_test_day.csv`](v7_lofo/lofo_recall_by_test_day.csv), [`lofo_labels.csv`](v7_lofo/lofo_labels.csv).

- **[`x4_preprocessing_sensitivity/`](x4_preprocessing_sensitivity/)**:
  - **What it measures**: Sensitivity of fold rankings, recall, false-positive rates, and pairwise model verdicts before versus after enforcing per-fold train-only feature scaling.
  - **Data it ran on**: Offline CIC-IDS2017 Improved and CSE-CIC-IDS2018 Improved target and control LOFO folds.
  - **How it differs from main README headline results**: Audits offline benchmark preprocessing methodology rather than evaluating live server traffic on Nov 28/29.
  - **Files**: [`x4_summary.json`](x4_preprocessing_sensitivity/x4_summary.json), [`criteria_evaluation.csv`](x4_preprocessing_sensitivity/criteria_evaluation.csv), [`2_fold_table_before_after.csv`](x4_preprocessing_sensitivity/2_fold_table_before_after.csv), [`2_verdicts_before_after.csv`](x4_preprocessing_sensitivity/2_verdicts_before_after.csv), [`x4_checks.csv`](x4_preprocessing_sensitivity/x4_checks.csv).

- **[`lab_eval/`](lab_eval/)**:
  - **What it measures**: Initial deployment threshold calibration, benign false-positive behavior, and benign-vs-attack score separation prior to fine-tuning.
  - **Data it ran on**: Controlled lab captures combining clean background server flows with scheduled controlled attack sessions.
  - **How it differs from main README headline results**: Evaluates the pre-fine-tuned model on controlled lab captures rather than the fine-tuned model and scan layer on open server traffic (Nov 28/29).
  - **Files**: [`summary.json`](lab_eval/summary.json), [`T1_detection.csv`](lab_eval/T1_detection.csv), [`T2_benign_fpr.csv`](lab_eval/T2_benign_fpr.csv), [`T3_score_separation.csv`](lab_eval/T3_score_separation.csv).

- **[`finetune/`](finetune/)**:
  - **What it measures**: Flow-level false positives and per-attack detection before versus after domain-adaptation fine-tuning, plus ONNX/PyTorch parity and non-leakage checks.
  - **Data it ran on**: Held-out benign server flows and labelled controlled attack flows before and after fine-tuning.
  - **How it differs from main README headline results**: Compares held-out per-flow fine-tuning splits rather than live micro-batch source alerting on Nov 28/29 server traffic.
  - **Files**: [`finetune_before_after.csv`](finetune/finetune_before_after.csv), [`finetune_checks.csv`](finetune/finetune_checks.csv).

---

## دليل مجلدات النتائج (العربية)

يضم هذا المجلد البروتوكولات المجمدة وجداول المقاييس المجمّعة لتجارب التقييم المرجعي والمخبري ومراحل المواءمة الدقيقة، دون أي بيانات تدفقات خام أو عناوين حقيقية. للاطلاع على الأرقام التفصيلية يُرجع مباشرةً إلى ملفات CSV وJSON المذكورة أدناه:

### 1. [`v52_forward/`](v52_forward/)
- **ماذا يقيس**: جودة الترتيب والاستدعاء ومعدل الإنذار الكاذب على مستوى التدفق ومقارنة الشبكة العصبية مع نموذج LightGBM السياقي عند ميزانيات إنذار كاذب محددة مسبقاً.
- **البيانات التي شُغِّل عليها**: التقسيم الزمني الأمامي غير المتصل (Offline) لمجموعتَي CIC-IDS2017 Improved وCSE-CIC-IDS2018 Improved.
- **الفرق عن النتائج الميدانية الرئيسية في README الرئيسي**: يقيس الأداء على مستوى التدفق في مجموعات بيانات معيارية غير متصلة، وليس على مستوى المصادر الفاعلة في ترافيك السيرفر الحي يومَي Nov 28/29.
- **الملفات**: [`protocol_v5_2.json`](v52_forward/protocol_v5_2.json)، [`test_auc_all_seeds.csv`](v52_forward/test_auc_all_seeds.csv)، [`test_family_recall_all_seeds.csv`](v52_forward/test_family_recall_all_seeds.csv)، [`test_overall_all_seeds.csv`](v52_forward/test_overall_all_seeds.csv)، [`compare_NN_B2_auc.csv`](v52_forward/compare_NN_B2_auc.csv)، [`compare_NN_B2_family.csv`](v52_forward/compare_NN_B2_family.csv)، [`compare_NN_B2_overall.csv`](v52_forward/compare_NN_B2_overall.csv)، [`train_history_seed0.csv`](v52_forward/train_history_seed0.csv)، [`train_history_seed1.csv`](v52_forward/train_history_seed1.csv)، [`train_history_seed2.csv`](v52_forward/train_history_seed2.csv).

### 2. [`v7_lofo/`](v7_lofo/)
- **ماذا يقيس**: قدرة النموذج على التعميم واكتشاف عائلات هجومية مستبعدة بالكامل من التدريب والتحقق (Leave-One-Family-Out) مع تطبيع صارم محسوب من بيانات تدريب كل طية فقط.
- **البيانات التي شُغِّل عليها**: طيات الاختبار غير المتصلة (Offline) المبنية من CIC-IDS2017 Improved وCSE-CIC-IDS2018 Improved.
- **الفرق عن النتائج الميدانية الرئيسية في README الرئيسي**: يختبر التعميم على عائلات محجوبة في بيانات معيارية غير متصلة، وليس الكشف الميداني المعاير مع طبقة كشف المسح على ترافيك السيرفر الحي يومَي Nov 28/29.
- **الملفات**: [`protocol_lofo_v2.json`](v7_lofo/protocol_lofo_v2.json)، [`lofo_macro.csv`](v7_lofo/lofo_macro.csv)، [`lofo_auc.csv`](v7_lofo/lofo_auc.csv)، [`lofo_decisions.csv`](v7_lofo/lofo_decisions.csv)، [`lofo_recall_by_test_day.csv`](v7_lofo/lofo_recall_by_test_day.csv)، [`lofo_labels.csv`](v7_lofo/lofo_labels.csv).

### 3. [`x4_preprocessing_sensitivity/`](x4_preprocessing_sensitivity/)
- **ماذا يقيس**: حساسية الترتيب والاستدعاء ومعدل الإنذار الكاذب وقرارات المقارنة قبل وبعد تطبيق التطبيع الخاص بكل طية على حدة.
- **البيانات التي شُغِّل عليها**: طيات الهدف وطيات الضبط غير المتصلة من بيانات CIC-IDS2017 Improved وCSE-CIC-IDS2018 Improved.
- **الفرق عن النتائج الميدانية الرئيسية في README الرئيسي**: يدقّق منهجية المعالجة المسبقة على البيانات المعيارية غير المتصلة، ولا يمثّل تقييماً لترافيك السيرفر الحي يومَي Nov 28/29.
- **الملفات**: [`x4_summary.json`](x4_preprocessing_sensitivity/x4_summary.json)، [`criteria_evaluation.csv`](x4_preprocessing_sensitivity/criteria_evaluation.csv)، [`2_fold_table_before_after.csv`](x4_preprocessing_sensitivity/2_fold_table_before_after.csv)، [`2_verdicts_before_after.csv`](x4_preprocessing_sensitivity/2_verdicts_before_after.csv)، [`x4_checks.csv`](x4_preprocessing_sensitivity/x4_checks.csv).

### 4. [`lab_eval/`](lab_eval/)
- **ماذا يقيس**: معايرة عتبة التشغيل وسلوك الإنذارات الكاذبة وفصل الدرجات للنموذج الأولي قبل إجراء المواءمة الدقيقة (Fine-tuning).
- **البيانات التي شُغِّل عليها**: التقاط مخبري مضبوط يجمع حركة خلفية نظيفة للسيرفر مع جلسات اختبار هجومية مضبوطة.
- **الفرق عن النتائج الميدانية الرئيسية في README الرئيسي**: يقيّم نسخة النموذج قبل الـ Fine-tuning في جلسات مخبرية مضبوطة، وليس النسخة المواءَمة مع طبقة كشف المسح على الترافيك الميداني الحي يومَي Nov 28/29.
- **الملفات**: [`summary.json`](lab_eval/summary.json)، [`T1_detection.csv`](lab_eval/T1_detection.csv)، [`T2_benign_fpr.csv`](lab_eval/T2_benign_fpr.csv)، [`T3_score_separation.csv`](lab_eval/T3_score_separation.csv).

### 5. [`finetune/`](finetune/)
- **ماذا يقيس**: مقارنة الكشف والإنذارات الكاذبة قبل وبعد المواءمة الدقيقة (Fine-tuning)، مع فحوص تطابق ONNX/PyTorch وعدم تسرب بيانات المعايرة أو الاختبار.
- **البيانات التي شُغِّل عليها**: بيانات قبل/بعد المواءمة الدقيقة على يوم اختبار سليم محجوب وجلسات هجوم معنونة.
- **الفرق عن النتائج الميدانية الرئيسية في README الرئيسي**: يقارن أداء التدفقات على تقسيمات المواءمة المحجوبة قبل/بعد التحديث، وليس تنبيهات المصادر اللحظية على ترافيك السيرفر الحي يومَي Nov 28/29.
- **الملفات**: [`finetune_before_after.csv`](finetune/finetune_before_after.csv)، [`finetune_checks.csv`](finetune/finetune_checks.csv).
