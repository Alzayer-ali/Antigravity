# Antigravity Clean for Android

تطبيق Android نظيف، مفتوح المصدر، ومشدد أمنياً لتشغيل **Google Antigravity** محلياً على أجهزة Android ARM64، يُبنى بشفافية 100% عبر **GitHub Actions** من الكود المصدري + حزم Google و Debian الرسمية فقط — بدون أي ملفات ثنائية من أطراف ثالثة.

> **تنويه مهم:** هذا مشروع تغليف شخصي غير رسمي. محرك `language_server` مملوك لـ Google ومغلق المصدر، ويتم جلبه مباشرةً أثناء البناء من خوادم Google الرسمية (`storage.googleapis.com`) فقط مع توثيق بصمات `SHA-256` في ملف `runtime-manifest.json`.

---

## الضمانات الأمنية (Security Guarantees)

| الميزة | حالتها في هذا المشروع |
|---|---|
| **صفر ملفات ثنائية في Git** | المستودع يحتوي على كود مصدري مقروء 100% فقط (Java / XML / Python / YAML). |
| **مصادر رسمية فقط في CI** | `scripts/fetch_official_runtime.py` يقبل فقط HTTPS من `antigravity.google` و `storage.googleapis.com` و `deb.debian.org` مع التحقق من `SHA-256` ورأس `ELF64 AArch64`. |
| **لا يوجد محدّث تلقائي صامت (OTA)** | لا يتم تحميل أو تثبيت أي APK تلقائياً في الخلفية. |
| **لا يوجد تنفيذ سكربتات إضافات** | لا يوجد تحميل ZIP خارجي أو تشغيل `install-plugin.sh`. |
| **صلاحيات أندرويد بالحد الأدنى** | فقط `INTERNET` و `ACCESS_NETWORK_STATE` و `FOREGROUND_SERVICE` و `POST_NOTIFICATIONS`. ممنوع تماماً: `REQUEST_INSTALL_PACKAGES`، `MANAGE_EXTERNAL_STORAGE`، `CAMERA`، `RECORD_AUDIO`، `RECEIVE_BOOT_COMPLETED`، و `Shizuku`. |
| **تسجيل دخول Google OAuth خارج WebView** | يتم توجيه تسجيل الدخول وجميع الروابط الخارجية حصراً إلى **Chrome Custom Tab** عبر `OAuthRouter.java`. |
| **عزل WebView وحماية SSL** | Safe Browsing مفعّل، Mixed Content ممنوع، الوصول لملفات `file://` معطّل، وتجاوز شهادة TLS محصور فقط بـ `127.0.0.1` / `localhost` على منفذ المحرك النشط. |
| **حماية `JavascriptInterface`** | اسم عشوائي يتغير مع كل تشغيل + توكن `SecureRandom` (24 بايت) بمقارنة زمن ثابت `MessageDigest.isEqual`، ودوال واجهة آمنة فقط (بدون تنفيذ أوامر شِل). |
| **بوابة فحص أمني تلقائية في CI** | `scripts/verify_apk_security.py` يفحص `AndroidManifest.xml` والكود المصدري في كل بناء ويفشل البناء فوراً عند أي مخالفة. |

---

## طريقة البناء وتحميل الـ APK

1. افتح تبويب **Actions** في هذا المستودع على GitHub.
2. اختر Workflow باسم **Build Hardened Antigravity APK** واضغط **Run workflow** (أو سيُبنى تلقائياً عند كل `push` على `main`).
3. بعد اكتمال البناء، راجع:
   - ملخص البناء وبصمة **SHA-256** للـ APK.
   - ملف **`runtime-manifest.json`** المرفق ضمن Artifacts للتحقق من روابط Google و Debian الرسمية وبصمات SHA-256 لكل ملف مدمج.
4. حمّل ملف الـ APK من **Artifacts** وثبّته على جهاز Android ARM64.

---

## البنية البرمجية

- `app/src/main/java/com/alzayer/antigravity/`
  - `MainActivity.java`: واجهة التطبيق وربط الـ WebView بالخدمة المحلية.
  - `EngineService.java`: خدمة Foreground تحافظ على تشغيل المحرك المحلي على `127.0.0.1`.
  - `RuntimeInstaller.java`: فك أصول التشغيل داخل `filesDir` مع حماية ZipSlip وحدود حجم وعدد ملفات.
  - `EngineProcessManager.java`: تشغيل `language_server` الرسمي عبر `ld-linux-aarch64.so.1` الرسمي من Debian على `127.0.0.1`.
  - `HardenedWebViewFactory.java` و `HardenedWebViewClient.java`: إعدادات WebView المشددة وسياسة SSL المحصورة بـ loopback.
  - `OAuthRouter.java`: تحويل Google OAuth والروابط الخارجية إلى Chrome Custom Tab.
  - `SecureAndroidBridge.java`: جسر محدود ومؤمّن بتوكن عشوائي.
  - `LogBuffer.java`: سجل تشخيصي ينقّح التوكنات تلقائياً قبل العرض.
- `scripts/fetch_official_runtime.py`: جلب والتحقق من الحزم الرسمية من Google و Debian.
- `scripts/verify_apk_security.py`: بوابة الأمان التلقائية في GitHub Actions.
- `.github/workflows/build-apk.yml`: مسار البناء الشفاف الكامل.
