/* Turkish strings for every [data-i18n] element (English is read from the HTML at start-up)
   and the EN/TR strings written by app.js. Values are trusted, static markup. */
window.I18N = {
  tr: {
    skip: 'İçeriğe geç',
    menu: 'Menü',
    'nav.product': 'Ürün', 'nav.depth': 'Sonar', 'nav.screens': 'Ekranlar', 'nav.download': 'İndir', 'nav.faq': 'SSS', 'nav.docs': 'Belgeler',
    'bar.download': 'v1.3 indir',
    'hero.kicker': 'MailSonar · v1.3.0 · önce yerel',
    'hero.title': 'Yüzeyin altındaki tehditleri bulun.',
    'hero.lead': 'Kendi bilgisayarınızda çalışan bir e-posta adli bilişim ve olay müdahale tezgâhı. Ayrıştırma, tespit ve korelasyon <b>yapay zekâ olmadan</b> çalışır; HELM ajanı kanıta atıf yapan yanıtlar ekler.',
    'hero.cta1': 'Ücretsiz indirin <span class="arr">→</span>',
    'hero.cta2': 'Kaynak kodu görün',
    'hero.meta': 'MIT · Rust + Tauri 2 · Windows · Linux · macOS · Arayüz EN / DE / TR',
    'stage.input': 'Kanıtınız', 'stage.answer': 'HELM yanıtı', 'stage.synthetic': 'sentetik vaka',
    'stage.foot': '4 atıf · 6 kanıt dosyası · COR-004', 'stage.demo': 'demo · hiçbir şey gönderilmez',
    'sub.helm': 'HELM ajanı', 'sub.email': 'E-posta analizi', 'sub.corr': 'Korelasyon', 'sub.large': 'Büyük soruşturmalar', 'sub.ai': 'Yerel yapay zekâ',
    'helm.name': 'HELM ajanı',
    'helm.title': ': plan yapar, bir oyun kitabı yükler, salt okunur araçları çalıştırır ve her iddiaya atıf verir.',
    'helm.cta': 'HELM nasıl çalışır',
    'helm.c1': 'Oltalama triyajından olay raporuna 10 yerleşik Markdown skill.',
    'helm.c2': 'Salt okunur araçlar: arama, toplama, e-posta izleme, zaman çizelgesi, grafik, IOC eşleşmeleri.',
    'helm.c3': 'Her yanıtta kanıt kimlikleri; rapor taslakları onayınızı bekler.',
    'helm.c4': 'Kendi skill\'lerinizi yazın veya <code>.md</code> dosyası içe aktarın; mesajı <code>/skill-adı</code> ile başlatın.',
    'helm.c5': 'Yerel fonksiyon çağırma ya da desteklemeyen modeller için metin tabanlı araç protokolü.',
    'flow.q': 'Soru', 'flow.skills': 'Skill\'ler', 'flow.tools': 'Araçlar', 'flow.model': 'Model', 'flow.out': 'Atıflı yanıt',
    'email.h': 'E-posta analizi',
    'email.sub': 'Her ileti alttan üste okunur, asla çalıştırılmaz.',
    'email.note': 'Kaynak IP\'li Received zinciri, SPF/DKIM/DMARC, From – Return-Path – Reply-To karşılaştırması, benzer alan adları, URL\'ler ve ekler (SHA-256, sihirli baytlar, çift uzantı, makrolar).',
    'email.cta': 'E-posta adli bilişimi',
    'email.lookalike': 'From alan adı · bilinen bir markanın benzeri', 'email.origin': 'kaynak IP · ters ad kaydı yok',
    'cap.synthetic': 'sentetik BEC vakası · RFC 5737 IP\'leri', 'cap.illustration': 'temsili',
    'corr.h': 'Korelasyon',
    'corr.sub': 'Tek bir oltalama e-postasından dolandırıcılığa, hesap bazında.',
    'corr.note': '30 yerleşik kural (MAIL-001…030), Sigma alt kümesi ve IOC eşleştirme; ardından COR-001…004 log kaynakları arasında bağlantıyı kurar.',
    'corr.cta': 'Tespit ve korelasyon',
    'corr.s1': 'Oltalama alındı', 'corr.s2': 'Şüpheli oturum', 'corr.s3': 'Kural + yönlendirme', 'corr.s4': 'Ödeme değişikliği',
    'corr.verdict': '24 saat içinde tam saldırı zinciri → kritik bulgu',
    'large.h': 'Büyük soruşturmalar',
    'large.sub': 'Milyonlarca olay, diske akıtılır ve kaldığı yerden sürer.',
    'large.note': 'Vaka başına SQLite deposu, her biri kontrol noktalı uyarlanabilir partiler ve ardından tüm partiler ile dosyalar arasında korelasyon.',
    'large.cta': 'Kıyaslamalar',
    'large.r1': 'parti boyutu', 'large.r2': 'işçi', 'large.r3': 'kontrol noktası', 'large.v3': 'her partide', 'large.r4': 'kopyalar', 'large.v4': 'bir kez saklanır', 'large.r5': 'ilerleme',
    'ai.h': 'Yerel yapay zekâ',
    'ai.sub': 'Bilgisayarınızdaki modelleri kendisi bulur.',
    'ai.note': 'Yerel sunucuları yoklar, GGUF dosyalarını tarar; sohbeti, hızı ve araç çağırmayı test eder ya da önerilen bir Hugging Face modelini indirir. Uzak sağlayıcılar her çalıştırmada onay ister ve takma adlı veri alır.',
    'ai.cta': 'Yapay zekâ gizlilik modeli',
    'depth.kicker': 'Sonar · derinlik taraması',
    'depth.title': 'Konu satırının altındaki her katman.',
    'depth.lead': 'Sentetik BEC vakası, katman katman taranıyor. Her yankı, konu satırından hesaba kadar MailSonar\'ın raporladığı bir bulgudur.',
    'depth.btn': 'Ping gönder <span class="arr">↓</span>',
    'screens.kicker': 'Ekranlar',
    'screens.title': 'Analistin masası için yapıldı',
    'screens.lead': 'Başlangıç sayfasından ilişki grafiğine: tek pencere, üç adım — kanıt, yapay zekâ modeli, soruşturma.',
    'screens.fine': 'Ekran görüntüleri tarayıcı önizlemesindeki sentetik örnek vakayı gösterir.',
    'dl.title': 'İlk vakanızı<br>beş dakikada açın.',
    'dl.lead': 'Kurun, <b>Örnek BEC vakasını yükle</b>\'yi seçin ve saldırı zincirini izleyin. Yapay zekâ modeli isteğe bağlıdır.',
    'dl.fine': 'v1.3.0 · MSI, .deb ve .rpm sürümler sayfasında. Derlemeler kod imzalı değildir: Windows\'ta “Ek bilgi → Yine de çalıştır”; macOS\'ta bir kez <code>xattr -dr com.apple.quarantine /Applications/MailSonar.app</code> çalıştırın.',
    'dl.l1': 'Tüm sürümler', 'dl.l2': 'Değişiklik günlüğü', 'dl.l3': 'Test sonuçları', 'dl.l4': 'Güvenlik denetimi', 'dl.l5': 'Kaynaktan derleme',
    'faq.title': 'Sıkça sorulan sorular',
    'faq.q1': 'MailSonar kanıtlarımı bir yere gönderiyor mu?',
    'faq.a1': 'Hayır. Ayrıştırma, tespit ve korelasyon bilgisayarınızda çalışır. Yerel yapay zekâ sağlayıcıları her şeyi cihazda tutar. Uzak bir sağlayıcı, sunucu adını gösteren bir çalıştırma onayı ister; gönderen, alıcı, IP ve ileti kimlikleri yerine <code>entity-N</code> takma adları alır, ham kayıt almaz. Bu anonimleştirme değil, takma adlandırmadır.',
    'faq.q2': 'Bir yapay zekâ modeline ihtiyacım var mı?',
    'faq.a2': 'Hayır. Tüm kurallar, korelasyon, Received zinciri analizi ve raporlar yapay zekâ olmadan çalışır. HELM, soruları kanıt kimlikleriyle yanıtlayan bir eklentidir; çıktısı doğrulanmamıştır ve analist incelemesi gerektirir.',
    'faq.q3': 'Hangi dosyaları içe aktarabilirim?',
    'faq.a3': 'EML, MBOX, MSG, CSV, JSON, JSONL, XML, TXT, LOG, EVTX, XLSX, ZIP ve GZIP. Kaynaklar otomatik tanınır; örneğin Microsoft 365 denetim günlüğü, Exchange ileti izleme, Entra ID oturumları, Google Workspace, Postfix, Exim, Proofpoint veya Mimecast.',
    'faq.q4': 'Bir vaka ne kadar büyük olabilir?',
    'faq.a4': 'Bellek içi çalışma alanı 100.000 kayda ve dosya başına 64 MiB\'a kadar tutar. Daha büyük kanıtlar Büyük soruşturma\'ya gider: diskte bir SQLite deposu, 1 binden 1 milyon olaya kadar ölçülmüştür.',
    'faq.q5': 'Doğrulanmış bir adli bilişim ürünü mü?',
    'faq.a5': 'Henüz değil. Kaynak derlemesi ve tüm testler Windows\'ta geçer; Linux ve macOS derlemeleri CI\'dan gelir ve elle test edilmemiştir. Kanıt kasası SHA-256 ile doğrulanır ve hash zincirlidir, ancak şifreli veya harici olarak sabitlenmiş değildir.',
    'faq.q6': 'Sistemim neden kurulum dosyası için uyarıyor?',
    'faq.a6': 'Derlemeler henüz kod imzalı değil. Yukarıdaki indirme bölümü Windows ve macOS için tek seferlik adımı gösterir. Rust, Node.js 22 ve Tauri 2 ile kaynaktan da derleyebilirsiniz.',
    'foot.about': 'Oltalama, BEC, hesap ele geçirme ve veri sızdırma için önce yerel e-posta adli bilişimi ve olay müdahalesi.',
    'foot.h1': 'Ürün', 'foot.h2': 'Proje', 'foot.h3': 'Kalite', 'foot.contrib': 'Katkıda bulunma', 'foot.ai': 'Yapay zekâ değerlendirmesi', 'foot.perf': 'Kıyaslamalar',
    'foot.sig': 'Bağımsız olarak doğrulanmış bir adli bilişim ürünü değildir. Demo verileri sentetiktir.'
  },

  /* strings written by app.js */
  js: {
    en: {
      tabs: { skill: 'HELM skill', eml: 'EML headers', cli: 'Build' },
      copy: 'Copy example', copied: 'Copied',
      soundOn: 'Sonar sound: on', soundOff: 'Sonar sound: off',
      answer: [
        'elif.kaya@northwind.test was taken over after the 08:45 fake Microsoft 365 mail ', 1,
        '. A sign-in from new IP 203.0.113.66 at 09:02 ', 2,
        ' was followed by a hidden inbox rule and external forwarding ', 3,
        ', and at 09:30 a bank-details change request went to finance with an external Reply-To ', 4, '.'
      ],
      batch: 'batch',
      screens: [
        ['start.jpg', 'Start', 'Evidence → AI model → investigate, with log sources and attack chains'],
        ['email-analysis.jpg', 'E-mail analysis', 'Risk-sorted messages, SPF/DKIM/DMARC, Received chain, look-alikes'],
        ['ai-analysis.jpg', 'AI analysis', 'One-click HELM profiles, free questions, saved queries'],
        ['relationship-graph.jpg', 'Relationship graph', 'Filters for scope, entity type, time, connections and search'],
        ['training-mode.jpg', 'Training mode', '9 lessons and 20 questions with answer checking'],
        ['ai-model.jpg', 'AI model', 'Local discovery, self-test, one-click Hugging Face models']
      ],
      screenChip: 'Screen',
      layers: [
        ['Surface', 'From · Subject', '“Microsoft 365 Güvenlik” ≠ micr0soft-365.example.net', 'display name vs sender domain'],
        ['Headers', 'Authentication-Results', 'SPF fail · DKIM none · DMARC fail', 'authentication failed'],
        ['Received', 'chain, bottom-up', 'origin 198.51.100.20 · HELO "unknown"', 'origin IP found'],
        ['URLs', 'text vs target', 'micr0soft-365.example.net/auth/login', 'credential-phishing link'],
        ['Attachments', 'parallel campaign', 'Odeme_Dekontu.pdf.exe · Fatura_2026_11.docm', 'double extension · macro'],
        ['Account', 'COR-004', 'elif.kaya → rule, forwarding, payment change', 'kill chain within 24 h']
      ]
    },
    tr: {
      tabs: { skill: 'HELM skill', eml: 'EML başlıkları', cli: 'Derleme' },
      copy: 'Örneği kopyala', copied: 'Kopyalandı',
      soundOn: 'Sonar sesi: açık', soundOff: 'Sonar sesi: kapalı',
      answer: [
        'elif.kaya@northwind.test, 08:45\'teki sahte Microsoft 365 e-postasından sonra ele geçirildi ', 1,
        '. 09:02\'de yeni IP 203.0.113.66\'dan açılan oturumu ', 2,
        ' gizli bir gelen kutusu kuralı ve dış yönlendirme izledi ', 3,
        '; 09:30\'da ise finans ekibine dış Reply-To ile banka hesabı değişikliği talebi gitti ', 4, '.'
      ],
      batch: 'parti',
      screens: [
        ['start.jpg', 'Başla', 'Kanıt → yapay zekâ modeli → soruşturma; log kaynakları ve saldırı zincirleri'],
        ['email-analysis.jpg', 'E-posta analizi', 'Riske göre sıralı iletiler, SPF/DKIM/DMARC, Received zinciri, benzer alan adları'],
        ['ai-analysis.jpg', 'AI analizi', 'Tek tıkla HELM profilleri, serbest sorular, kayıtlı sorgular'],
        ['relationship-graph.jpg', 'İlişki grafiği', 'Kapsam, varlık türü, zaman, bağlantı ve arama filtreleri'],
        ['training-mode.jpg', 'Eğitim modu', 'Cevap kontrollü 9 ders ve 20 soru'],
        ['ai-model.jpg', 'AI modeli', 'Yerel keşif, kendi kendine test, tek tıkla Hugging Face modelleri']
      ],
      screenChip: 'Ekran',
      layers: [
        ['Yüzey', 'From · Konu', '“Microsoft 365 Güvenlik” ≠ micr0soft-365.example.net', 'görünen ad ile gönderen alan adı farklı'],
        ['Başlıklar', 'Authentication-Results', 'SPF fail · DKIM none · DMARC fail', 'kimlik doğrulama başarısız'],
        ['Received', 'zincir, alttan üste', 'kaynak 198.51.100.20 · HELO "unknown"', 'kaynak IP bulundu'],
        ['URL\'ler', 'metin ile hedef', 'micr0soft-365.example.net/auth/login', 'kimlik bilgisi oltalama bağlantısı'],
        ['Ekler', 'paralel kampanya', 'Odeme_Dekontu.pdf.exe · Fatura_2026_11.docm', 'çift uzantı · makro'],
        ['Hesap', 'COR-004', 'elif.kaya → kural, yönlendirme, ödeme değişikliği', '24 saat içinde saldırı zinciri']
      ]
    }
  }
};
