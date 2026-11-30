# -*- coding: utf-8 -*-
"""v1.0.23 tooltip repair + enrichment.

Root cause of "English panel shows Persian tooltips": the v1.0.22 i18n script
assigned (vals[0], vals[1]) = (EN label, FA label) to en-US/fa-IR, so every
en-US hint became the Persian label and every fa-IR label stayed English.

This script rewrites the 19 affected pages.vpnProtocols.fields.* keys with
purpose + suggested values + cross-field notes (image-1 quality), fixes the 4
pre-existing English labels in fa-IR, and appends example/suggested values to
the other 12 locales' hints.
"""
import json

B = 'internal/web/translation/'

# key: (en_label, en_hint, fa_label, fa_hint)
FIELDS = {
    'adtagEnable': (
        'Sponsored channel',
        'Credit this inbound\u2019s traffic to a sponsored Telegram channel. Paste the 32-character hex tag @MTProxybot gives you in the field below; the core then runs in middle-proxy mode, so keep this inbound out of custom Xray routing rules. Used by every client that has no tag of its own.',
        'کانال اسپانسری',
        'ترافیک این اینباند به کانال اسپانسری تلگرام واریز می‌شود. تگ ۳۲ کاراکتری hex که ربات @MTProxybot می‌دهد را در فیلد زیر وارد کنید؛ هسته در حالت middle-proxy اجرا می‌شود، پس این اینباند را از قواعد روتینگ سفارشی Xray کنار بگذارید. برای هر کلاینتی که تگ اختصاصی ندارد اعمال می‌شود.',
    ),
    'adtag': (
        'Ad tag',
        'The ad tag from the @MTProxybot bot — exactly 32 hex characters, e.g. 0123456789abcdef0123456789abcdef. Telegram credits the traffic to the channel tied to this tag; letter case does not matter.',
        'تگ تبلیغاتی',
        'تگ تبلیغاتی از ربات @MTProxybot — دقیقاً ۳۲ کاراکتر hex، مثلاً 0123456789abcdef0123456789abcdef. تلگرام ترافیک را به کانال متصل به همین تگ واریز می‌کند؛ بزرگ/کوچکی حروف مهم نیست.',
    ),
    'keepaliveInterval': (
        'Keepalive interval',
        'Seconds between server-side keepalive probes; 0 disables keepalives (OpenSSH default). 15–60 keeps NAT mappings alive — suggest 30 on lossy or mobile links, 0 on clean datacenter paths.',
        'فاصلهٔ keepalive',
        'فاصلهٔ ثانیه‌ای بین پیام‌های keepalive سمت سرور؛ 0 غیرفعال می‌کند (پیش‌فرض OpenSSH). بازهٔ 15–60 نگاشت NAT را زنده نگه می‌دارد — روی لینک‌های موبایل یا ناپایدار 30 پیشنهاد می‌شود، روی مسیرهای تمیز دیتاسنتر 0.',
    ),
    'keepaliveCountMax': (
        'Keepalive count max',
        'Missed keepalive replies before the session is dropped; 0 = OpenSSH default (3). With a 30s interval, 3 means a dead client is reaped after ~90 seconds.',
        'حداکثر شمارش keepalive',
        'تعداد پاسخ‌های ازدست‌رفتهٔ keepalive قبل از قطع جلسه؛ 0 = پیش‌فرض OpenSSH (3). با فاصلهٔ ۳۰ ثانیه، مقدار 3 یعنی کلاینت مرده بعد از حدود ۹۰ ثانیه پاک می‌شود.',
    ),
    'maxSessions': (
        'Max sessions',
        'Cap on concurrent SSH sessions per client connection; 0 = unlimited. Suggest 10 for normal users; set 2–3 for jump-hosts you want to keep light.',
        'حداکثر جلسات',
        'سقف جلسات همزمان SSH به‌ازای هر اتصال کلاینت؛ 0 = نامحدود. برای کاربر عادی 10 پیشنهاد می‌شود؛ برای jump-host سبک 2–3 کافی است.',
    ),
    'idleTimeout': (
        'Idle timeout',
        'Seconds of inactivity before the session is force-closed; 0 disables the idle deadline. 1800 (30 minutes) is a good balance against orphaned sessions.',
        'مهلت بی‌کاری',
        'ثانیه‌های بی‌فعالیتی قبل از بستن اجباری جلسه؛ 0 یعنی بدون مهلت. مقدار 1800 (۳۰ دقیقه) تعادل خوبی برای جلوگیری از جلسات بی‌صاحب است.',
    ),
    'loginGraceTime': (
        'Login grace time',
        'Seconds to complete authentication before the pre-auth connection is dropped; 0 = OpenSSH default (30). 15–30 is right; raising it widens the unauthenticated window.',
        'مهلت ورود',
        'ثانیه‌های مجاز برای تکمیل احراز هویت قبل از بستن اتصالِ پیش از ورود؛ 0 = پیش‌فرض OpenSSH (30). بازهٔ 15–30 مناسب است؛ بیشتر کردنش پنجرهٔ احراز-نشده را بازتر می‌کند.',
    ),
    'bannerEnable': (
        'Pre-login banner',
        'Show a text banner before authentication (legal notices, maintenance windows). Turn on, then fill the text below; keep it under 20 lines — some clients truncate longer banners.',
        'بنر پیش از ورود',
        'نمایش متن بنر قبل از احراز هویت (اعلان‌های حقوقی یا تعمیرات). روشن کنید و متن زیر را پر کنید؛ زیر ۲۰ خط نگه دارید — برخی کلاینت‌ها بنر طولانی را کوتاه می‌کنند.',
    ),
    'banner': (
        'Banner text',
        'Banner text shown pre-login when the switch above is on, e.g. “Authorized access only. Activity is logged.” Plain text; line breaks are kept.',
        'متن بنر',
        'متن بنرِ پیش از ورود وقتی کلید بالا روشن است، مثل «دسترسی فقط برای افراد مجاز؛ فعالیت‌ها ثبت می‌شود». متن ساده؛ خطوط جدید حفظ می‌شوند.',
    ),
    'port': (
        'Web proxy port',
        'Public port users put in the proxy link. Leave 0 to mirror this inbound\u2019s listen port — Telegram assumes 443 when the link omits the port, so 443 behind a NAT/port-forward is the common setup.',
        'پورت پروکسی وب',
        'پورت عمومی که کاربران در لینک پروکسی وارد می‌کنند. 0 بگذارید تا پورت گوش‌دادن همین اینباند به‌کار رود — وقتی لینک پورت نداشته باشد تلگرام 443 را فرض می‌کند، پس 443 پشت NAT/پورت‌فوروارد رایج است.',
    ),
    'host': (
        'Web proxy host',
        'Canonical hostname for the share link; the bridge page\u2019s capability HMAC and CSP key on it, e.g. tg.example.com. Leave empty to fall back to the panel\u2019s share address. Must be a DNS name — Telegram\u2019s WEB proxy does not accept raw IPs.',
        'هاست پروکسی وب',
        'نام میزبان مرجع برای لینک اشتراک؛ امضای capability و CSP صفحهٔ bridge به آن وابسته‌اند، مثل tg.example.com. خالی بگذارید تا به آدرس اشتراک پنل برگردد. باید نام DNS باشد — پروکسی WEB تلگرام IP خام نمی‌پذیرد.',
    ),
    'secretMode': (
        'Secret mode',
        'plain stores the secret as 32 hex characters; dd adds the random-padding prefix (dd…) some clients prefer. The mode is documentation only — the share link carries the stored value verbatim.',
        'حالت رمز',
        'در حالت plain راز به‌صورت ۳۲ کاراکتر hex ذخیره می‌شود؛ حالت dd پیشوند padding تصادفی (dd…) را اضافه می‌کند که برخی کلاینت‌ها ترجیح می‌دهند. این گزینه فقط توصیفی است — لینک اشتراک همان مقدار ذخیره‌شده را می‌برد.',
    ),
    'secret': (
        'Secret',
        'The MTProxy secret as bare hex — 32 characters (plain) or dd + 32 (padded). Click the dice to generate one; rotating it invalidates existing proxy links and users must re-add the proxy.',
        'رمز',
        'راز MTProxy به‌صورت hex خام — ۳۲ کاراکتر (plain) یا dd + ۳۲ (padded). با دکمهٔ تاس یک مقدار بسازید؛ تعویض آن لینک‌های قبلی را باطل می‌کند و کاربران باید پروکسی را دوباره اضافه کنند.',
    ),
    'carrierMode': (
        'Carrier',
        'How browsers reach the relay: https serves the bridge over HTTPS long-poll lanes (the spec\u2019s original mode); websocket upgrades to a persistent WS channel — lower overhead behind Cloudflare. Suggest https unless your CDN prefers WS.',
        'حامل',
        'نحوهٔ رسیدن مرورگر به رِلی: https صفحهٔ bridge را روی مسیرهای long-poll سرو می‌کند (حالت اصلی اسپک)؛ websocket به کانال WS پایدار ارتقا می‌دهد — سربار کمتر پشت Cloudflare. مگر آن‌که CDN شما WS را ترجیح دهد، https پیشنهاد می‌شود.',
    ),
    'tlsEnable': (
        'TLS on relay',
        'Terminate TLS on the relay itself. On, fill the cert/key paths below; off, the relay serves plain HTTP and you front TLS yourself (NGINX/CDN). t.me/webproxy links expect an HTTPS origin.',
        'TLS روی رِلی',
        'پایان‌دادن TLS روی خودِ رِلی. روشن: مسیرهای cert/key زیر را پر کنید؛ خاموش: رِلی HTTP ساده سرو می‌کند و خودتان TLS جلو می‌گذارید (NGINX/CDN). لینک‌های t.me/webproxy مبدأ HTTPS می‌خواهند.',
    ),
    'certFile': (
        'Certificate file',
        'Full path to the PEM certificate chain, e.g. /etc/letsencrypt/live/tg.example.com/fullchain.pem. Must be readable by the panel process; reloaded on restart.',
        'فایل گواهی',
        'مسیر کامل زنجیرهٔ گواهی PEM، مثل /etc/letsencrypt/live/tg.example.com/fullchain.pem. باید برای پروسهٔ پنل خوانا باشد و با ری‌استارت بازخوانی می‌شود.',
    ),
    'keyFile': (
        'Private key file',
        'Full path to the PEM private key, e.g. /etc/letsencrypt/live/tg.example.com/privkey.pem. Keep it chmod 600 and owned by the panel user.',
        'فایل کلید خصوصی',
        'مسیر کامل کلید خصوصی PEM، مثل /etc/letsencrypt/live/tg.example.com/privkey.pem. دسترسی را 600 و مالک را کاربر پنل بگذارید.',
    ),
    'backendPort': (
        'Backend port',
        'Loopback port every open connection dials — the panel\u2019s own mtproto (mtg) listener. 0 resolves automatically to the lowest-id enabled mtproto inbound; set it only to pin a specific backend.',
        'پورت بک‌اند',
        'پورت لوپ‌بکی که هر اتصال باز به آن وصل می‌شود — لیسنر mtproto (mtg) خود پنل. مقدار 0 به‌طور خودکار کمترین-id اینباندهای فعال mtproto را برمی‌گزیند؛ فقط برای قفل‌کردن یک بک‌اند خاص مقدار بدهید.',
    ),
    'maskTitle': (
        'Mask page title',
        'Browser tab title of the mask page shown to unauthenticated visitors, e.g. “Maintenance”. Keep it boring — the page should look like routine infrastructure, not a proxy.',
        'عنوان صفحهٔ ماسک',
        'عنوان تب مرورگر برای صفحهٔ ماسکی که بازدیدکنندگانِ احراز-نشده می‌بینند، مثل «تعمیرات». ساده نگهش دارید — صفحه باید شبیه زیرساخت معمولی به‌نظر برسد، نه پروکسی.',
    ),
}

# Short label fixups: the 4 fa-IR labels that were still English before v1.0.22.
FA_LABEL_FIX = {
    'mtu': 'اندازهٔ MTU',
    'tlsCryptEnable': 'TLS-Crypt (رمزنگاری لایهٔ TLS)',
    'psk': 'کلید ازپیش‌مشترک (PSK)',
    'ttl': 'مدت اعتبار (TTL)',
}

# Compact example/suggested-value sentence appended to the other 12 locales'
# existing hints (one per key per locale; the en/fa strings above are the
# canonical rich text).
EXTRA = {
    'ru-RU': {
        'adtagEnable': 'Пример тега: 0123456789abcdef0123456789abcdef; ядро работает в режиме middle-proxy.',
        'adtag': 'Ровно 32 hex-символа от бота @MTProxybot, например 0123456789abcdef0123456789abcdef.',
        'keepaliveInterval': 'Рекомендуется 30 на нестабильных каналах; 0 — отключено (по умолчанию OpenSSH).',
        'keepaliveCountMax': '0 = по умолчанию OpenSSH (3); при интервале 30 с мёртвый клиент убирается за ~90 с.',
        'maxSessions': 'Рекомендуется 10 для обычных пользователей, 2–3 для лёгких jump-host; 0 = без лимита.',
        'idleTimeout': 'Рекомендуется 1800 (30 минут); 0 — без ограничения.',
        'loginGraceTime': '0 = по умолчанию OpenSSH (30); 15–30 — разумный диапазон.',
        'bannerEnable': 'Включите и заполните текст ниже; держите короче 20 строк.',
        'banner': 'Например: «Доступ только для авторизованных. Активность фиксируется.»',
        'port': '0 — повторяет порт инбаунда; при отсутствии порта в ссылке Telegram считает его 443.',
        'host': 'Например tg.example.com; пусто — адрес из настроек публикации. Только DNS-имя, не IP.',
        'secretMode': 'plain — 32 hex-символа; dd — префикс случайного дополнения (dd…).',
        'secret': '32 hex-символа (plain) или dd + 32 (padded); смена ключа делает старые ссылки недействительными.',
        'carrierMode': 'https — режим по спецификации; websocket — постоянный канал, меньше накладных расходов за Cloudflare.',
        'tlsEnable': 'Вкл — укажите cert/key ниже; выкл — релей отдаёт HTTP, TLS завершаете сами (NGINX/CDN).',
        'certFile': 'Полный путь PEM, например /etc/letsencrypt/live/tg.example.com/fullchain.pem.',
        'keyFile': 'Полный путь к ключу PEM, например /etc/letsencrypt/live/tg.example.com/privkey.pem (chmod 600).',
        'backendPort': '0 — автоматически берётся первый включённый mtproto-инбаунд; иначе укажите порт вручную.',
        'maskTitle': 'Например «Maintenance» — страница должна выглядеть как обычная инфраструктура.',
    },
    'zh-CN': {
        'adtagEnable': '示例标签：0123456789abcdef0123456789abcdef；开启后核心以 middle-proxy 模式运行。',
        'adtag': '来自 @MTProxybot 的 32 位十六进制字符，例如 0123456789abcdef0123456789abcdef。',
        'keepaliveInterval': '建议不稳定线路上设为 30；0 = 关闭（OpenSSH 默认）。',
        'keepaliveCountMax': '0 = OpenSSH 默认（3）；间隔 30 秒时，3 表示约 90 秒后清理死连接。',
        'maxSessions': '普通用户建议 10，轻量跳板机 2–3；0 = 不限制。',
        'idleTimeout': '建议 1800（30 分钟）；0 = 不启用。',
        'loginGraceTime': '0 = OpenSSH 默认（30）；15–30 比较合理。',
        'bannerEnable': '开启后请在下方填写文本；建议不超过 20 行。',
        'banner': '例如：“仅限授权访问，所有活动均被记录。”',
        'port': '0 = 跟随入站监听端口；链接省略端口时 Telegram 按 443 处理。',
        'host': '例如 tg.example.com；留空则回落到面板共享地址。必须是 DNS 域名，不能是 IP。',
        'secretMode': 'plain = 32 位 hex；dd = 随机填充前缀（dd…）。',
        'secret': '32 位 hex（plain）或 dd + 32（padded）；更换后旧链接全部失效。',
        'carrierMode': 'https = 规范原始模式；websocket = 持久通道，Cloudflare 后开销更低。',
        'tlsEnable': '开启 = 在下方填证书/私钥路径；关闭 = 中继走纯 HTTP，由你自建 TLS（NGINX/CDN）。',
        'certFile': 'PEM 证书链完整路径，例如 /etc/letsencrypt/live/tg.example.com/fullchain.pem。',
        'keyFile': 'PEM 私钥完整路径，例如 /etc/letsencrypt/live/tg.example.com/privkey.pem（chmod 600）。',
        'backendPort': '0 = 自动使用最小 ID 的已启用 mtproto 入站；仅固定后端时才手动填写。',
        'maskTitle': '例如“维护中”——页面应看起来像普通基础设施。',
    },
    'zh-TW': {
        'adtagEnable': '範例標籤：0123456789abcdef0123456789abcdef；開啟後核心以 middle-proxy 模式執行。',
        'adtag': '來自 @MTProxybot 的 32 位十六進位字元，例如 0123456789abcdef0123456789abcdef。',
        'keepaliveInterval': '建議不穩定線路設 30；0 = 關閉（OpenSSH 預設）。',
        'keepaliveCountMax': '0 = OpenSSH 預設（3）；間隔 30 秒時，3 表示約 90 秒後清掉斷線工作階段。',
        'maxSessions': '一般使用者建議 10，輕量跳板機 2–3；0 = 不限制。',
        'idleTimeout': '建議 1800（30 分鐘）；0 = 不啟用。',
        'loginGraceTime': '0 = OpenSSH 預設（30）；15–30 較合理。',
        'bannerEnable': '開啟後請在下方填寫文字；建議不超過 20 行。',
        'banner': '例如：「僅限授權存取，所有活動均會記錄。」',
        'port': '0 = 跟隨入站監聽埠；連結省略埠時 Telegram 以 443 計。',
        'host': '例如 tg.example.com；留空則回落到面板共享位址。必須是 DNS 名稱，不可用 IP。',
        'secretMode': 'plain = 32 位 hex；dd = 隨機填充前綴（dd…）。',
        'secret': '32 位 hex（plain）或 dd + 32（padded）；更換後舊連結全部失效。',
        'carrierMode': 'https = 規範原始模式；websocket = 持久通道，Cloudflare 後負擔更低。',
        'tlsEnable': '開啟 = 在下方填憑證/私鑰路徑；關閉 = 中繼走純 HTTP，由你自行處理 TLS（NGINX/CDN）。',
        'certFile': 'PEM 憑證鏈完整路徑，例如 /etc/letsencrypt/live/tg.example.com/fullchain.pem。',
        'keyFile': 'PEM 私鑰完整路徑，例如 /etc/letsencrypt/live/tg.example.com/privkey.pem（chmod 600）。',
        'backendPort': '0 = 自動使用最小 ID 的已啟用 mtproto 入站；僅在固定後端時才手動填。',
        'maskTitle': '例如「維護中」——頁面應看起來像一般基礎設施。',
    },
    'tr-TR': {
        'adtagEnable': 'Örnek etiket: 0123456789abcdef0123456789abcdef; çekirdek middle-proxy modunda çalışır.',
        'adtag': '@MTProxybot botundan tam 32 hex karakter, örn. 0123456789abcdef0123456789abcdef.',
        'keepaliveInterval': 'Kararsız hatlarda 30 önerilir; 0 = kapalı (OpenSSH varsayılanı).',
        'keepaliveCountMax': '0 = OpenSSH varsayılanı (3); 30 sn aralıkla ölü istemci ~90 sn’de temizlenir.',
        'maxSessions': 'Normal kullanıcı için 10, hafif jump-host için 2–3 önerilir; 0 = sınırsız.',
        'idleTimeout': '1800 (30 dakika) önerilir; 0 = devre dışı.',
        'loginGraceTime': '0 = OpenSSH varsayılanı (30); 15–30 makul.',
        'bannerEnable': 'Açın ve aşağıdaki metni doldurun; 20 satırın altında tutun.',
        'banner': 'Örn. “Yalnızca yetkili erişim. Etkinlikler kaydedilir.”',
        'port': '0 = inbound dinleme portu; bağlantıda bağlantı noktası yoksa Telegram 443 varsayar.',
        'host': 'Örn. tg.example.com; boş bırakılırsa panel paylaşım adresine döner. IP değil DNS adı olmalı.',
        'secretMode': 'plain = 32 hex karakter; dd = rastgele dolgu öneki (dd…).',
        'secret': '32 hex karakter (plain) veya dd + 32 (padded); değiştirmek eski bağlantıları geçersiz kılar.',
        'carrierMode': 'https = belirtimdeki özgün mod; websocket = kalıcı kanal, Cloudflare arkasında daha düşük ek yük.',
        'tlsEnable': 'Açık = aşağıya cert/key yolunu girin; kapalı = röle düz HTTP sunar, TLS’i kendiniz önler (NGINX/CDN).',
        'certFile': 'Tam PEM yolu, örn. /etc/letsencrypt/live/tg.example.com/fullchain.pem.',
        'keyFile': 'Tam PEM anahtar yolu, örn. /etc/letsencrypt/live/tg.example.com/privkey.pem (chmod 600).',
        'backendPort': '0 = etkin en düşük ID’li mtproto inbound’ı otomatik seçilir; yalnızca sabitlemek için girin.',
        'maskTitle': 'Örn. “Bakım” — sayfa sıradan bir altyapı gibi görünmeli.',
    },
    'ar-EG': {
        'adtagEnable': 'مثال للوسم: 0123456789abcdef0123456789abcdef؛ يعمل النواة بوضع middle-proxy.',
        'adtag': '‏32 حرفًا سداسيًا عشريًا من بوت @MTProxybot، مثل 0123456789abcdef0123456789abcdef.',
        'keepaliveInterval': '‏30 مستحسن على الروابط غير المستقرة؛ 0 = معطل (افتراضي OpenSSH).',
        'keepaliveCountMax': '‏0 = افتراضي OpenSSH (3)؛ مع فاصل 30 ثانية يُزال العميل الميت بعد ~90 ثانية.',
        'maxSessions': '‏10 للمستخدم العادي و2–3 للقفز الخفيف؛ 0 = بلا حد.',
        'idleTimeout': '‏1800 (30 دقيقة) مستحسن؛ 0 = بلا مهلة.',
        'loginGraceTime': '‏0 = افتراضي OpenSSH (30)؛ 15–30 معقول.',
        'bannerEnable': 'شغّلها واملأ النص أدناه؛ أبقِه أقل من 20 سطرًا.',
        'banner': 'مثل: «الدخول للمصرح لهم فقط. تُسجَّل كل الأنشطة.»',
        'port': '‏0 = منفذ الاستماع نفسه؛ إن غاب المنفذ من الرابط افترض تلغرام 443.',
        'host': 'مثل tg.example.com؛ فارغ = يعود لعنوان المشاركة. اسم DNS وليس IP.',
        'secretMode': 'plain = 32 حرفًا سداسيًا؛ dd = بادئة حشو عشوائي (dd…).',
        'secret': '‏32 حرفًا سداسيًا (plain) أو dd + 32 (padded)؛ تغييره يُبطل الروابط القديمة.',
        'carrierMode': 'https = الوضع الأصلي؛ websocket = قناة دائمة بحمل أقل خلف Cloudflare.',
        'tlsEnable': 'مفعّل = املأ مسارَي cert/key أدناه؛ معطل = يقدّم HTTP ويأتي TLS من عندك (NGINX/CDN).',
        'certFile': 'مسار PEM كامل، مثل /etc/letsencrypt/live/tg.example.com/fullchain.pem.',
        'keyFile': 'مسار المفتاح PEM كامل، مثل /etc/letsencrypt/live/tg.example.com/privkey.pem (chmod 600).',
        'backendPort': '‏0 = يُختار تلقائيًا أول inbound مفعّل mtproto؛ حدّده فقط لتثبيت الخلفية.',
        'maskTitle': 'مثل «صيانة» — يجب أن تبدو الصفحة كبنية تحتية عادية.',
    },
    'es-ES': {
        'adtagEnable': 'Ejemplo de etiqueta: 0123456789abcdef0123456789abcdef; el núcleo pasa a modo middle-proxy.',
        'adtag': 'Exactamente 32 caracteres hex del bot @MTProxybot, p. ej. 0123456789abcdef0123456789abcdef.',
        'keepaliveInterval': 'Se sugiere 30 en enlaces inestables; 0 = desactivado (predeterminado de OpenSSH).',
        'keepaliveCountMax': '0 = predeterminado de OpenSSH (3); con 30 s, un cliente muerto se elimina en ~90 s.',
        'maxSessions': 'Se sugiere 10 para usuarios normales, 2–3 para jump-hosts ligeros; 0 = sin límite.',
        'idleTimeout': 'Se sugiere 1800 (30 minutos); 0 = sin límite.',
        'loginGraceTime': '0 = predeterminado de OpenSSH (30); 15–30 es razonable.',
        'bannerEnable': 'Actívalo y rellena el texto de abajo; menos de 20 líneas.',
        'banner': 'P. ej.: «Acceso solo para autorizados. La actividad queda registrada.»',
        'port': '0 = el puerto de escucha del inbound; si el enlace omite el puerto, Telegram asume 443.',
        'host': 'P. ej. tg.example.com; vacío = vuelve a la dirección de compartir. Debe ser nombre DNS, no IP.',
        'secretMode': 'plain = 32 hex; dd = prefijo de relleno aleatorio (dd…).',
        'secret': '32 hex (plain) o dd + 32 (padded); cambiarlo invalida los enlaces existentes.',
        'carrierMode': 'https = modo original del estándar; websocket = canal persistente, menos overhead tras Cloudflare.',
        'tlsEnable': 'Activado = rellena cert/key abajo; desactivado = el relé sirve HTTP y el TLS lo pones tú (NGINX/CDN).',
        'certFile': 'Ruta PEM completa, p. ej. /etc/letsencrypt/live/tg.example.com/fullchain.pem.',
        'keyFile': 'Ruta PEM de la clave, p. ej. /etc/letsencrypt/live/tg.example.com/privkey.pem (chmod 600).',
        'backendPort': '0 = se resuelve al inbound mtproto activo de menor ID; fíjalo solo para anclar el backend.',
        'maskTitle': 'P. ej. «Mantenimiento» — debe parecer infraestructura corriente.',
    },
    'id-ID': {
        'adtagEnable': 'Contoh tag: 0123456789abcdef0123456789abcdef; core berjalan dalam mode middle-proxy.',
        'adtag': 'Tepat 32 karakter hex dari bot @MTProxybot, mis. 0123456789abcdef0123456789abcdef.',
        'keepaliveInterval': 'Disarankan 30 pada link tidak stabil; 0 = nonaktif (default OpenSSH).',
        'keepaliveCountMax': '0 = default OpenSSH (3); dengan interval 30 dtk, klien mati dibersihkan ~90 dtk.',
        'maxSessions': 'Disarankan 10 untuk pengguna normal, 2–3 untuk jump-host ringan; 0 = tanpa batas.',
        'idleTimeout': 'Disarankan 1800 (30 menit); 0 = tanpa batas waktu.',
        'loginGraceTime': '0 = default OpenSSH (30); 15–30 wajar.',
        'bannerEnable': 'Aktifkan lalu isi teks di bawah; jaga di bawah 20 baris.',
        'banner': 'Mis. “Akses hanya untuk yang berwenang. Aktivitas dicatat.”',
        'port': '0 = mengikuti port listen inbound; jika link tanpa port, Telegram mengasumsikan 443.',
        'host': 'Mis. tg.example.com; kosong = fallback ke alamat share panel. Harus nama DNS, bukan IP.',
        'secretMode': 'plain = 32 karakter hex; dd = prefiks padding acak (dd…).',
        'secret': '32 hex (plain) atau dd + 32 (padded); menggantinya membatalkan link lama.',
        'carrierMode': 'https = mode asli spesifikasi; websocket = kanal persisten, overhead lebih rendah di belakang Cloudflare.',
        'tlsEnable': 'Aktif = isi path cert/key di bawah; nonaktif = relay melayani HTTP murni, TLS Anda sendiri (NGINX/CDN).',
        'certFile': 'Path penuh PEM, mis. /etc/letsencrypt/live/tg.example.com/fullchain.pem.',
        'keyFile': 'Path kunci PEM penuh, mis. /etc/letsencrypt/live/tg.example.com/privkey.pem (chmod 600).',
        'backendPort': '0 = otomatis inbound mtproto aktif dengan ID terkecil; isi hanya untuk mengunci backend.',
        'maskTitle': 'Mis. “Pemeliharaan” — halaman harus terlihat seperti infrastruktur biasa.',
    },
    'ja-JP': {
        'adtagEnable': 'タグ例：0123456789abcdef0123456789abcdef。有効化するとコアは middle-proxy モードで動作します。',
        'adtag': '@MTProxybot が発行するちょうど 32 文字の hex。例：0123456789abcdef0123456789abcdef。',
        'keepaliveInterval': '不安定な回線では 30 を推奨。0 = 無効（OpenSSH の既定）。',
        'keepaliveCountMax': '0 = OpenSSH 既定（3）。30 秒間隔なら約 90 秒で死んだクライアントを回収。',
        'maxSessions': '通常ユーザーは 10、軽量ジャンプホストは 2〜3 を推奨。0 = 無制限。',
        'idleTimeout': '1800（30 分）を推奨。0 = 無効。',
        'loginGraceTime': '0 = OpenSSH 既定（30）。15〜30 が妥当です。',
        'bannerEnable': 'オンにして下のテキストを入力。20 行以内を推奨。',
        'banner': '例：「許可された利用者のみ。活動は記録されます。」',
        'port': '0 = 当該 inbound のリッスンポート。リンクにポートが無い場合 Telegram は 443 を仮定します。',
        'host': '例：tg.example.com。空欄でパネルの共有アドレスにフォールバック。IP ではなく DNS 名が必要。',
        'secretMode': 'plain = 32 文字の hex。dd = ランダムパディング接頭辞（dd…）。',
        'secret': '32 文字の hex（plain）または dd + 32（padded）。変更すると既存リンクは無効化されます。',
        'carrierMode': 'https = 仕様の元のモード。websocket = 持続チャネルで Cloudflare 背後のオーバーヘッドが低減。',
        'tlsEnable': 'オン = 下に cert/key パスを入力。オフ = リレーは素の HTTP で応答し TLS はご自身で（NGINX/CDN）。',
        'certFile': 'PEM 証明書チェーンのフルパス。例：/etc/letsencrypt/live/tg.example.com/fullchain.pem。',
        'keyFile': 'PEM 秘密鍵のフルパス。例：/etc/letsencrypt/live/tg.example.com/privkey.pem（chmod 600）。',
        'backendPort': '0 = 有効な最小 ID の mtproto inbound を自動解決。固定したい場合のみ入力。',
        'maskTitle': '例：「メンテナンス」——ページは普通のインフラに見えるべきです。',
    },
    'pt-BR': {
        'adtagEnable': 'Exemplo de tag: 0123456789abcdef0123456789abcdef; o core roda em modo middle-proxy.',
        'adtag': 'Exatamente 32 caracteres hex do bot @MTProxybot, ex.: 0123456789abcdef0123456789abcdef.',
        'keepaliveInterval': 'Sugere-se 30 em links instáveis; 0 = desativado (padrão do OpenSSH).',
        'keepaliveCountMax': '0 = padrão do OpenSSH (3); com intervalo de 30 s, um cliente morto é removido em ~90 s.',
        'maxSessions': 'Sugere-se 10 para usuários normais, 2–3 para jump-hosts leves; 0 = ilimitado.',
        'idleTimeout': 'Sugere-se 1800 (30 minutos); 0 = sem limite.',
        'loginGraceTime': '0 = padrão do OpenSSH (30); 15–30 é razoável.',
        'bannerEnable': 'Ative e preencha o texto abaixo; mantenha abaixo de 20 linhas.',
        'banner': 'Ex.: “Acesso somente para autorizados. A atividade é registrada.”',
        'port': '0 = porta de escuta do inbound; se o link omitir a porta, o Telegram assume 443.',
        'host': 'Ex.: tg.example.com; vazio = volta ao endereço de compartilhamento do painel. Deve ser nome DNS, não IP.',
        'secretMode': 'plain = 32 caracteres hex; dd = prefixo de padding aleatório (dd…).',
        'secret': '32 hex (plain) ou dd + 32 (padded); trocá-lo invalida os links existentes.',
        'carrierMode': 'https = modo original da especificação; websocket = canal persistente, menos overhead atrás da Cloudflare.',
        'tlsEnable': 'Ativado = preencha cert/key abaixo; desativado = o relay serve HTTP puro e o TLS é seu (NGINX/CDN).',
        'certFile': 'Caminho PEM completo, ex.: /etc/letsencrypt/live/tg.example.com/fullchain.pem.',
        'keyFile': 'Caminho PEM da chave, ex.: /etc/letsencrypt/live/tg.example.com/privkey.pem (chmod 600).',
        'backendPort': '0 = resolve para o inbound mtproto ativo de menor ID; preencha só para fixar o backend.',
        'maskTitle': 'Ex.: “Manutenção” — a página deve parecer infraestrutura comum.',
    },
    'sk-SK': {
        'adtagEnable': 'Príklad tagu: 0123456789abcdef0123456789abcdef; jadro beží v režime middle-proxy.',
        'adtag': 'Presne 32 hex znakov od bota @MTProxybot, napr. 0123456789abcdef0123456789abcdef.',
        'keepaliveInterval': 'Na nestabilných linkách sa odporúča 30; 0 = vypnuté (predvolené OpenSSH).',
        'keepaliveCountMax': '0 = predvolené OpenSSH (3); pri intervale 30 s sa mŕtvy klient odstráni za ~90 s.',
        'maxSessions': 'Pre bežných používateľov 10, pre ľahké jump-hosty 2–3; 0 = bez limitu.',
        'idleTimeout': 'Odporúča sa 1800 (30 minút); 0 = bez limitu.',
        'loginGraceTime': '0 = predvolené OpenSSH (30); 15–30 je rozumné.',
        'bannerEnable': 'Zapnite a vyplňte text nižšie; udržujte pod 20 riadkami.',
        'banner': 'Napr. „Prístup len pre autorizovaných. Aktivita sa zaznamenáva.“',
        'port': '0 = port inboundu; ak linka port vynechá, Telegram predpokladá 443.',
        'host': 'Napr. tg.example.com; prázdne = vráti sa na zdieľanú adresu panelu. Musí byť DNS názov, nie IP.',
        'secretMode': 'plain = 32 hex znakov; dd = predpona náhodného vypĺňania (dd…).',
        'secret': '32 hex znakov (plain) alebo dd + 32 (padded); zmena zneplatní existujúce odkazy.',
        'carrierMode': 'https = pôvodný režim špecifikácie; websocket = trvalý kanál, menšia réžia za Cloudflare.',
        'tlsEnable': 'Zapnuté = vyplňte cert/key nižšie; vypnuté = relé slúži čisté HTTP, TLS riešite sami (NGINX/CDN).',
        'certFile': 'Úplná cesta k PEM, napr. /etc/letsencrypt/live/tg.example.com/fullchain.pem.',
        'keyFile': 'Úplná cesta ku kľúču PEM, napr. /etc/letsencrypt/live/tg.example.com/privkey.pem (chmod 600).',
        'backendPort': '0 = automaticky prvý zapnutý mtproto inbound; vyplňte len na ukotvenie backendu.',
        'maskTitle': 'Napr. „Údržba“ — stránka má vyzerať ako bežná infraštruktúra.',
    },
    'uk-UA': {
        'adtagEnable': 'Приклад тегу: 0123456789abcdef0123456789abcdef; ядро працює в режимі middle-proxy.',
        'adtag': 'Рівно 32 hex-символи від бота @MTProxybot, напр. 0123456789abcdef0123456789abcdef.',
        'keepaliveInterval': 'На нестабільних каналах рекомендовано 30; 0 = вимкнено (типово OpenSSH).',
        'keepaliveCountMax': '0 = типово OpenSSH (3); з інтервалом 30 с мертвий клієнт прибирається за ~90 с.',
        'maxSessions': 'Для звичайних користувачів 10, для легких jump-host 2–3; 0 = без обмежень.',
        'idleTimeout': 'Рекомендовано 1800 (30 хвилин); 0 = без обмеження.',
        'loginGraceTime': '0 = типово OpenSSH (30); 15–30 розумно.',
        'bannerEnable': 'Увімкніть і заповніть текст нижче; тримайте до 20 рядків.',
        'banner': 'Напр.: «Доступ лише для авторизованих. Активність фіксується.»',
        'port': '0 = порт прослуховування inbound; якщо посилання без порту, Telegram вважає 443.',
        'host': 'Напр. tg.example.com; порожньо = повертається до адреси поширення панелі. Лише DNS-ім’я, не IP.',
        'secretMode': 'plain = 32 hex-символи; dd = префікс випадкового доповнення (dd…).',
        'secret': '32 hex-символи (plain) або dd + 32 (padded); зміна анулює наявні посилання.',
        'carrierMode': 'https = початковий режим специфікації; websocket = постійний канал, менше накладних за Cloudflare.',
        'tlsEnable': 'Увімкнено = заповніть шляхи cert/key нижче; вимкнено = ретранслятор віддає чистий HTTP, TLS свій (NGINX/CDN).',
        'certFile': 'Повний шлях PEM, напр. /etc/letsencrypt/live/tg.example.com/fullchain.pem.',
        'keyFile': 'Повний шлях до ключа PEM, напр. /etc/letsencrypt/live/tg.example.com/privkey.pem (chmod 600).',
        'backendPort': '0 = автоматично перший увімкнений mtproto inbound; заповнюйте лише для фіксації бекенда.',
        'maskTitle': 'Напр. «Обслуговування» — сторінка має виглядати як звичайна інфраструктура.',
    },
    'vi-VN': {
        'adtagEnable': 'Ví dụ tag: 0123456789abcdef0123456789abcdef; core chạy ở chế độ middle-proxy.',
        'adtag': 'Đúng 32 ký tự hex từ bot @MTProxybot, ví dụ 0123456789abcdef0123456789abcdef.',
        'keepaliveInterval': 'Khuyến nghị 30 trên đường truyền không ổn định; 0 = tắt (mặc định OpenSSH).',
        'keepaliveCountMax': '0 = mặc định OpenSSH (3); với chu kỳ 30 giây, client chết được dọn sau ~90 giây.',
        'maxSessions': 'Khuyến nghị 10 cho người dùng thường, 2–3 cho jump-host nhẹ; 0 = không giới hạn.',
        'idleTimeout': 'Khuyến nghị 1800 (30 phút); 0 = không giới hạn.',
        'loginGraceTime': '0 = mặc định OpenSSH (30); 15–30 là hợp lý.',
        'bannerEnable': 'Bật và điền văn bản bên dưới; giữ dưới 20 dòng.',
        'banner': 'Ví dụ: “Chỉ dành cho truy cập được phép. Hoạt động được ghi lại.”',
        'port': '0 = theo cổng listen của inbound; nếu link thiếu cổng, Telegram hiểu là 443.',
        'host': 'Ví dụ tg.example.com; để trống sẽ dùng địa chỉ share của panel. Phải là tên DNS, không dùng IP.',
        'secretMode': 'plain = 32 ký tự hex; dd = tiền tố padding ngẫu nhiên (dd…).',
        'secret': '32 hex (plain) hoặc dd + 32 (padded); đổi secret sẽ vô hiệu các link cũ.',
        'carrierMode': 'https = chế độ gốc của đặc tả; websocket = kênh liên tục, chi phí thấp sau Cloudflare.',
        'tlsEnable': 'Bật = điền đường dẫn cert/key bên dưới; tắt = relay phục vụ HTTP thuần, TLS do bạn tự đặt (NGINX/CDN).',
        'certFile': 'Đường dẫn PEM đầy đủ, ví dụ /etc/letsencrypt/live/tg.example.com/fullchain.pem.',
        'keyFile': 'Đường dẫn khóa PEM đầy đủ, ví dụ /etc/letsencrypt/live/tg.example.com/privkey.pem (chmod 600).',
        'backendPort': '0 = tự chọn inbound mtproto đang bật có ID nhỏ nhất; chỉ đặt khi cần ghim backend.',
        'maskTitle': 'Ví dụ “Bảo trì” — trang nên trông như hạ tầng bình thường.',
    },
}

ORDER = ['en-US', 'fa-IR']  # handled specially

for code in ['en-US', 'fa-IR', 'ar-EG', 'es-ES', 'id-ID', 'ja-JP', 'pt-BR',
             'ru-RU', 'sk-SK', 'tr-TR', 'uk-UA', 'vi-VN', 'zh-CN', 'zh-TW']:
    path = B + code + '.json'
    data = json.load(open(path, encoding='utf-8'))
    fields = data['pages']['vpnProtocols']['fields']
    for key, (en_label, en_hint, fa_label, fa_hint) in FIELDS.items():
        hint_key = key + 'Hint'
        if code == 'en-US':
            fields[key] = en_label
            fields[hint_key] = en_hint
        elif code == 'fa-IR':
            fields[key] = fa_label
            fields[hint_key] = fa_hint
        else:
            extra = EXTRA[code][key]
            cur = fields.get(hint_key, '')
            if cur and not cur.endswith(extra):
                fields[hint_key] = cur.rstrip() + ' ' + extra
            elif not cur:
                fields[hint_key] = extra
    if code == 'fa-IR':
        for k, v in FA_LABEL_FIX.items():
            fields[k] = v
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write('\n')
    print('rewrote', path)

# ---- verification pass -------------------------------------------------
def is_fa(s):
    return any(0x600 <= ord(c) <= 0x6FF for c in s)

en = json.load(open(B + 'en-US.json', encoding='utf-8'))['pages']['vpnProtocols']['fields']
fa = json.load(open(B + 'fa-IR.json', encoding='utf-8'))['pages']['vpnProtocols']['fields']
bad_en = [k for k in en if not k.endswith('Hint') and k + 'Hint' in en and is_fa(en[k + 'Hint'])]
bad_fa_label = [k for k in fa if not k.endswith('Hint') and k + 'Hint' in fa and not is_fa(fa[k])]
bad_fa_hint = [k for k in fa if not k.endswith('Hint') and k + 'Hint' in fa and not is_fa(fa[k + 'Hint'])]
print('en hints in Persian:', bad_en)
print('fa labels not Persian:', bad_fa_label)
print('fa hints not Persian:', bad_fa_hint)
assert not bad_en and not bad_fa_label and not bad_fa_hint

# whole-file sweep: no Persian anywhere in en-US except nothing; no English-only hints in fa fields
import re
en_all = json.load(open(B + 'en-US.json', encoding='utf-8'))
persian_in_en = []
ALLOWED_PERSIAN_IN_EN = {'en.pages.settings.calendarJalalian'}
def walk(o, p):
    if isinstance(o, dict):
        for k, v in o.items():
            walk(v, p + '.' + k)
    elif isinstance(o, str):
        if is_fa(o):
            persian_in_en.append(p)
walk(en_all, 'en')
print('Persian strings remaining in en-US.json:', persian_in_en)
unexpected = [p for p in persian_in_en if p not in ALLOWED_PERSIAN_IN_EN]
assert not unexpected, unexpected
print('I18N-TOOLTIP-FIX-OK')
