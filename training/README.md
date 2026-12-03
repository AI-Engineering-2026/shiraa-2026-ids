# Training & Fine-Tuning Execution Order | ترتيب تشغيل دفاتر التدريب والمواءمة

## English Summary

The notebooks and scripts in `training/` were executed in the following strict sequence:

1. [`cic_project_v5_2.ipynb`](cic_project_v5_2.ipynb) — Forward temporal-split training, architecture ablations, and contextual LightGBM (`B2`) baseline comparison on CIC-IDS2017 Improved and CSE-CIC-IDS2018 Improved.
2. [`cic_project_v6_lofo.ipynb`](cic_project_v6_lofo.ipynb) — Leave-One-Family-Out (LOFO) cross-family generalization campaign holding out one attack family per fold.
3. [`v7/v7_corrective_replication.ipynb`](v7/v7_corrective_replication.ipynb) (using [`v7/v7_preprocessing.py`](v7/v7_preprocessing.py)) — Corrective LOFO replication recomputing per-fold train-only preprocessing statistics from raw Parquet files.
4. [`deploy_final_model.ipynb`](deploy_final_model.ipynb) — Full-corpus training of the initial 3-seed deployment bundle (`v1`) under the frozen `v7` configuration and export to ONNX + LightGBM + `ids_runtime.py`.
5. [`prep_finetune.py`](prep_finetune.py) followed by [`finetune_model.ipynb`](finetune_model.ipynb) — Preparation of real server flows into model space and domain-adaptation fine-tuning to produce the deployed `ids_bundle_v2_ft` bundle without forgetting CIC attack families.

Standalone diagnostic utility: [`cfm_version_check.py`](cfm_version_check.py) (verifies CICFlowMeter feature extraction fingerprints on Layer-1 Parquet files).

---

## الترتيب التسلسلي للتشغيل (العربية)

شُغِّلت دفاتر وسكربتات التدريب في هذا المجلد بالترتيب التالي حصراً:

1. [`cic_project_v5_2.ipynb`](cic_project_v5_2.ipynb) — التدريب والتقييم بالتقسيم الزمني الأمامي (Forward Split) وتجارب الاستئصال ومقارنة خط الأساس السياقي (`B2`) على مجموعتَي CIC-IDS2017 Improved وCSE-CIC-IDS2018 Improved.
2. [`cic_project_v6_lofo.ipynb`](cic_project_v6_lofo.ipynb) — حملة التعميم عبر العائلات المجهولة وفق بروتوكول استبعاد عائلة هجومية كاملة في كل طية (Leave-One-Family-Out).
3. [`v7/v7_corrective_replication.ipynb`](v7/v7_corrective_replication.ipynb) (بالاعتماد على الوحدة [`v7/v7_preprocessing.py`](v7/v7_preprocessing.py)) — الإعادة التصحيحية لحملة LOFO مع حساب إحصاءات التطبيع واختيار الخصائص الثابتة من بيانات تدريب كل طية فقط.
4. [`deploy_final_model.ipynb`](deploy_final_model.ipynb) — تدريب حزمة النشر الأولية (`v1`) بثلاث بذور على كامل بيانات CIC بإعدادات `v7` المجمدة وتصديرها إلى ONNX وLightGBM و`ids_runtime.py` (انظر [`README_DEPLOY_AR.md`](README_DEPLOY_AR.md)).
5. [`prep_finetune.py`](prep_finetune.py) ثم [`finetune_model.ipynb`](finetune_model.ipynb) — تجهيز تدفقات السيرفر الحقيقية في فضاء النموذج ثم إجراء المواءمة الدقيقة (Fine-tuning) لإنتاج الحزمة النهائية المنشورة `ids_bundle_v2_ft` دون نسيان عائلات CIC.

أداة فحص مستقلة: [`cfm_version_check.py`](cfm_version_check.py) للتحقق من بصمة نسخة CICFlowMeter على ملفات Parquet الخام.
