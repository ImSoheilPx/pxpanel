# -*- coding: utf-8 -*-
"""v1.0.24 i18n: coreNames keys for the derived/new cores + the sponsored warning.

- pages.core.coreNames gains ipsec / mtproto-c / mtproto-web in every locale
  (the FE renders t('pages.core.coreNames.' + row.name) for every
  CoreSettings card, so a missing key showed the raw key on screen).
- pages.vpnProtocols.fields.adtagWarning (+ Alert copy) and an upgraded
  adtagEnableHint: the @MTProxybot tag must be registered FOR THIS SERVER and
  middle-proxy mode makes an unregistered tag a dead proxy (verified live).
"""
import json

B = 'internal/web/translation/'

CORE_NAMES = {
    'en-US': {'ipsec': 'IPsec (charon)', 'mtproto-c': 'MTProto-C (telemt)', 'mtproto-web': 'MTProto-Web'},
    'fa-IR': {'ipsec': 'آی‌پسک (charon)', 'mtproto-c': 'ام‌تی‌پروتو-C (telemt)', 'mtproto-web': 'ام‌تی‌پروتو-وب'},
    'ru-RU': {'ipsec': 'IPsec (charon)', 'mtproto-c': 'MTProto-C (telemt)', 'mtproto-web': 'MTProto-Web'},
    'zh-CN': {'ipsec': 'IPsec (charon)', 'mtproto-c': 'MTProto-C (telemt)', 'mtproto-web': 'MTProto-Web'},
    'zh-TW': {'ipsec': 'IPsec (charon)', 'mtproto-c': 'MTProto-C (telemt)', 'mtproto-web': 'MTProto-Web'},
    'tr-TR': {'ipsec': 'IPsec (charon)', 'mtproto-c': 'MTProto-C (telemt)', 'mtproto-web': 'MTProto-Web'},
    'ar-EG': {'ipsec': 'IPsec (charon)', 'mtproto-c': 'MTProto-C (telemt)', 'mtproto-web': 'MTProto-Web'},
    'es-ES': {'ipsec': 'IPsec (charon)', 'mtproto-c': 'MTProto-C (telemt)', 'mtproto-web': 'MTProto-Web'},
    'id-ID': {'ipsec': 'IPsec (charon)', 'mtproto-c': 'MTProto-C (telemt)', 'mtproto-web': 'MTProto-Web'},
    'ja-JP': {'ipsec': 'IPsec (charon)', 'mtproto-c': 'MTProto-C (telemt)', 'mtproto-web': 'MTProto-Web'},
    'pt-BR': {'ipsec': 'IPsec (charon)', 'mtproto-c': 'MTProto-C (telemt)', 'mtproto-web': 'MTProto-Web'},
    'sk-SK': {'ipsec': 'IPsec (charon)', 'mtproto-c': 'MTProto-C (telemt)', 'mtproto-web': 'MTProto-Web'},
    'uk-UA': {'ipsec': 'IPsec (charon)', 'mtproto-c': 'MTProto-C (telemt)', 'mtproto-web': 'MTProto-Web'},
    'vi-VN': {'ipsec': 'IPsec (charon)', 'mtproto-c': 'MTProto-C (telemt)', 'mtproto-web': 'MTProto-Web'},
}

# The sponsored-section warning rendered as an Alert when adtagEnable is on.
WARNING = {
    'en-US': 'The tag must come from @MTProxybot REGISTERED FOR THIS SERVER — the bot connects to the running proxy to verify it before issuing the tag. Enabling it switches the core to middle-proxy mode: clients are routed through Telegram\u2019s middle proxies, and an unregistered or mismatched tag makes the proxy unreachable for everyone. Test with a real client right after enabling.',
    'fa-IR': 'تگ باید از @MTProxybot و برای همین سرور ثبت شده باشد — ربات پیش از صدور تگ به خود پروکسیِ در حال اجرا وصل می‌شود تا آن را تأیید کند. با فعال‌سازی، هسته در حالت middle-proxy اجرا می‌شود: کلاینت‌ها از طریق میدل‌پروکسی‌های تلگرام عبور می‌کنند و تگ ثبت‌نشده یا ناهمخوان، پروکسی را برای همه کاملاً از کار می‌اندازد. بلافاصله بعد از فعال‌سازی با یک کلاینت واقعی تست بگیرید.',
    'ru-RU': 'Тег должен быть выдан ботом @MTProxybot, зарегистрированным для ЭТОГО сервера — бот подключается к работающему прокси для проверки. Включение переводит ядро в режим middle-proxy: клиенты идут через мидл-прокси Telegram, а незарегистрированный или чужой тег делает прокси недоступным для всех. Сразу после включения проверьте реальным клиентом.',
    'zh-CN': '标签必须来自为本服务器注册的 @MTProxybot——机器人会连接正在运行的代理进行验证。开启后核心以 middle-proxy 模式运行：客户端经由 Telegram 中间代理转发，未注册或不匹配的标签会让代理对所有人完全不可用。开启后请立即用真实客户端测试。',
    'zh-TW': '標籤必須來自為本伺服器註冊的 @MTProxybot——機器人會連線到執行中的代理進行驗證。開啟後核心以 middle-proxy 模式執行：用戶端經由 Telegram 中間代理轉發，未註冊或不符的標籤會讓代理對所有人完全無法使用。開啟後請立即用真實用戶端測試。',
    'tr-TR': 'Etiket, BU SUNUCU için kayıtlı @MTProxybot’tan alınmalıdır — bot, etiketi vermeden önce çalışan proxy’ye bağlanıp doğrular. Etkinleştirmek çekirdeği middle-proxy moduna geçirir: istemciler Telegram’ın ara proxy’lerinden geçer; kayıtsız veya uyuşmayan bir etiket proxy’yi herkes için kullanılamaz hale getirir. Etkinleştirdikten hemen sonra gerçek bir istemciyle test edin.',
    'ar-EG': 'يجب أن يأتي الوسم من @MTProxybot مُسجَّلاً لهذا الخادم — يتصل البوت بالبروكسي العامل للتحقق قبل إصدار الوسم. التفعيل يُشغّل النواة بوضع middle-proxy: يمر العملاء عبر ميدل-بروكسي تلغرام، والوسم غير المسجّل أو غير المطابق يجعل البروكسي غير متاح للجميع. اختبره بعميل حقيقي فور التفعيل.',
    'es-ES': 'La etiqueta debe provenir de @MTProxybot REGISTRADO PARA ESTE SERVIDOR — el bot se conecta al proxy en marcha para verificarlo. Al activarlo el núcleo pasa a modo middle-proxy: los clientes se enrutan por los proxies intermedios de Telegram y una etiqueta sin registrar o equivocada deja el proxy inaccesible para todos. Prueba con un cliente real justo después de activarlo.',
    'id-ID': 'Tag harus berasal dari @MTProxybot yang TERDAFTAR UNTUK SERVER INI — bot terhubung ke proxy yang berjalan untuk memverifikasinya. Mengaktifkannya mengubah core ke mode middle-proxy: klien dirutekan melalui middle proxy Telegram, dan tag yang tidak terdaftar atau tidak cocok membuat proxy tidak dapat diakses siapa pun. Uji dengan klien nyata segera setelah mengaktifkan.',
    'ja-JP': 'タグはこのサーバー用に登録した @MTProxybot が発行したものが必要です——ボットは検証のため稼働中のプロキシに接続します。有効化するとコアは middle-proxy モードになり、クライアントは Telegram の中間プロキシ経由になります。未登録や不一致のタグではプロキシは全員に対して到達不能になります。有効化後すぐに実クライアントで確認してください。',
    'pt-BR': 'A tag deve vir do @MTProxybot REGISTRADO PARA ESTE SERVIDOR — o bot conecta-se ao proxy em execução para verificá-la. Ao ativar, o core passa ao modo middle-proxy: os clientes são roteados pelos proxies intermediários do Telegram e uma tag não registrada ou incorreta deixa o proxy inacessível para todos. Teste com um cliente real logo após ativar.',
    'sk-SK': 'Tag musí prísť od bota @MTProxybot ZAREGISTROVANÉHO PRE TENTO SERVER — bot sa pred vydaním tagu pripojí na bežiaci proxy a overí ho. Zapnutie prepne jadro do režimu middle-proxy: klienti idú cez middle-proxy Telegramu a neregistrovaný alebo nesúhlasný tag robí proxy nedostupným pre všetkých. Hneď po zapnutí otestujte reálnym klientom.',
    'uk-UA': 'Тег має бути виданий ботом @MTProxybot, ЗАРЕЄСТРОВАНИМ ДЛЯ ЦЬОГО СЕРВЕРА — бот підключається до працюючого проксі для перевірки. Увімкнення перемикає ядро в режим middle-proxy: клієнти йдуть через мідл-проксі Telegram, а незареєстрований чи чужий тег робить проксі недоступним для всіх. Одразу після увімкнення перевірте реальним клієнтом.',
    'vi-VN': 'Tag phải đến từ @MTProxybot ĐÃ ĐĂNG KÝ CHO CHÍNH MÁY CHỦ NÀY — bot sẽ kết nối tới proxy đang chạy để xác minh trước khi cấp tag. Bật chế độ này chuyển core sang middle-proxy: client được định tuyến qua các middle proxy của Telegram, và tag chưa đăng ký hoặc không khớp sẽ khiến proxy không thể truy cập với tất cả mọi người. Hãy thử bằng client thật ngay sau khi bật.',
}

# Extra sentence appended to the adtagEnableHint everywhere (the registration
# requirement + the real-client test).
HINT_APPEND = {
    'en-US': 'The tag must be issued by @MTProxybot for THIS server — register the running proxy with the bot first, then paste the tag.',
    'fa-IR': 'تگ باید از @MTProxybot برای همین سرور صادر شده باشد — ابتدا پروکسیِ در حال اجرا را با ربات ثبت کنید، سپس تگ را وارد کنید.',
    'ru-RU': 'Тег должен быть выдан @MTProxybot для этого сервера — сначала зарегистрируйте работающий прокси у бота, затем вставьте тег.',
    'zh-CN': '标签必须由 @MTProxybot 为本服务器签发——先用机器人注册运行中的代理，再粘贴标签。',
    'zh-TW': '標籤必須由 @MTProxybot 為本伺服器簽發——先用機器人註冊執行中的代理，再貼上標籤。',
    'tr-TR': 'Etiket @MTProxybot tarafından bu sunucu için verilmiş olmalı — önce çalışan proxy’yi botla kaydedin, sonra etiketi girin.',
    'ar-EG': 'يجب أن يصدر الوسم من @MTProxybot لهذا الخادم — سجّل البروكسي العامل لدى البوت أولاً ثم الصق الوسم.',
    'es-ES': 'La etiqueta debe emitirla @MTProxybot para este servidor: registre primero el proxy en ejecución con el bot y pegue la etiqueta.',
    'id-ID': 'Tag harus diterbitkan @MTProxybot untuk server ini — daftarkan proxy yang berjalan ke bot terlebih dahulu, lalu tempel tag.',
    'ja-JP': 'タグは @MTProxybot がこのサーバー向けに発行したものである必要があります。まず稼働中のプロキシをボットに登録してからタグを貼り付けてください。',
    'pt-BR': 'A tag deve ser emitida pelo @MTProxybot para este servidor: registre primeiro o proxy em execução com o bot e cole a tag.',
    'sk-SK': 'Tag musí vydať @MTProxybot pre tento server — najprv zaregistrujte bežiaci proxy u bota a potom tag vložte.',
    'uk-UA': 'Тег має видати @MTProxybot для цього сервера — спочатку зареєструйте працюючий проксі у бота, потім вставте тег.',
    'vi-VN': 'Tag phải do @MTProxybot cấp cho máy chủ này — hãy đăng ký proxy đang chạy với bot trước, rồi dán tag vào.',
}

for code in CORE_NAMES:
    path = B + code + '.json'
    data = json.load(open(path, encoding='utf-8'))
    cn = data['pages']['core'].setdefault('coreNames', {})
    for k, v in CORE_NAMES[code].items():
        cn[k] = v
    fields = data['pages']['vpnProtocols']['fields']
    fields['adtagWarning'] = WARNING[code]
    hint_key = 'adtagEnableHint'
    cur = fields.get(hint_key, '')
    extra = HINT_APPEND[code]
    if extra not in cur:
        fields[hint_key] = (cur.rstrip() + ' ' + extra).strip() if cur else extra
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write('\n')
    print('rewrote', path)

# verification: every locale now has the three coreNames + the warning key
for code in CORE_NAMES:
    d = json.load(open(B + code + '.json', encoding='utf-8'))
    cn = d['pages']['core']['coreNames']
    missing = [k for k in ('ipsec', 'mtproto-c', 'mtproto-web') if k not in cn]
    w = d['pages']['vpnProtocols']['fields'].get('adtagWarning', '')
    assert not missing, (code, missing)
    assert w, (code, 'adtagWarning missing')
print('CORENAMES-AND-WARNING-OK')
