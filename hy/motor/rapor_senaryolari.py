"""Rapor senaryoları: Rapor Atölyesi ve Deneme Sınavı için ortak kaynak.

Her senaryo bir sızma testi raporunun ham girdisidir: hedef, bağlam, yönetici özeti modeli ve
bulgular (gözlem, risk derecesi + nedeni, model çözüm). Serbest metinler puanlanmaz (rapor yazımı
beceridir); risk seçimleri kontrol edilir ve her bölümden sonra model cevap gösterilir.
"""
from __future__ import annotations

import time

# TSE risk derecelendirme ölçeği (a en yüksek). Sınavdaki ölçekle birebir.
RISKLER = [
    ("a", "🔴 Aşırı Yüksek (13-15)"),
    ("b", "🟠 Yüksek (10-12)"),
    ("c", "🟡 Yükselmiş (7-9)"),
    ("d", "🔵 Orta (4-6)"),
    ("e", "🟢 Düşük (1-3)"),
]
RISK_AD = dict(RISKLER)

SENARYOLAR = [
    {
        "hedef": "saglik-portal.lab",
        "alan": "Web Uygulaması ve Veritabanları",
        "baglam": "Küçük bir sağlık kuruluşunun hasta portalı (gri kutu). Hasta kişisel/sağlık verisi işliyor.",
        "ozet_model": "Portalda biri kritik üç açık bulundu. Varsayılan yönetici parolası hâlâ "
                      "aktif ve tüm hasta kayıtlarına erişim veriyor; acilen kapatılmalı. Uygulama "
                      "bu açık giderilmeden kullanılmamalıdır.",
        "bulgular": [
            {"baslik": "Varsayılan yönetici parolası aktif",
             "gozlem": "admin / admin ile yönetici paneline girildi; tüm hasta kayıtları görüntülendi.",
             "risk": "a",
             "risk_neden": "Doğrudan tüm hasta (kişisel + sağlık) verisine erişim = felaket düzeyi etki.",
             "cozum_model": "Varsayılan parolayı güçlü ve benzersiz bir parolayla değiştir; ilk girişte "
                            "parola değişimini zorunlu kıl; yönetici paneline çok-faktörlü doğrulama ekle."},
            {"baslik": "/uploads dizininde veritabanı yedeği açık",
             "gozlem": "Dizin listeleme açık; 'uploads/yedek_2027.sql' kimlik doğrulama olmadan indirildi.",
             "risk": "b",
             "risk_neden": "Yedek hassas veri içerir, ancak erişim için dosyayı bulmak gerekir; yine de yüksek.",
             "cozum_model": "Dizin listelemeyi kapat; yedekleri web kök dizininin dışında sakla; erişimi "
                            "kimlik doğrulamayla sınırla."},
            {"baslik": "Giriş ekranında deneme sınırı (rate-limit) yok",
             "gozlem": "100 hatalı giriş denemesi engellenmedi; otomatik parola denemesi mümkün.",
             "risk": "d",
             "risk_neden": "Saldırıyı kolaylaştırır ama tek başına doğrudan erişim sağlamaz.",
             "cozum_model": "Başarısız denemeye hız sınırı + geçici hesap kilidi + CAPTCHA ekle; şüpheli "
                            "giriş denemelerini logla."},
        ],
    },
    {
        "hedef": "depo-sunucu.lab",
        "alan": "Ağ ve Sistem Altyapısı",
        "baglam": "Bir lojistik firmasının iç depo sunucusu (ağ/sistem sızma testi).",
        "ozet_model": "Sunucuda zayıf SSH parolası kırılarak root erişimi elde edildi; bu, sunucunun "
                      "tamamen ele geçirilmesi demektir ve acil müdahale gerektirir. Ayrıca güncellenmemiş "
                      "bir servis ve gereksiz açık bir servis tespit edildi.",
        "bulgular": [
            {"baslik": "Zayıf SSH parolası → root",
             "gozlem": "'yonetici' kullanıcısının parolası sözlük saldırısıyla kırıldı; sudo ile root'a yükseltildi.",
             "risk": "a",
             "risk_neden": "Sunucunun tam kontrolü ele geçirildi = en yüksek etki.",
             "cozum_model": "Güçlü parola politikası + SSH anahtarıyla kimlik doğrulama; parola girişini kapat; "
                            "fail2ban kur; sudo yetkisini sınırla."},
            {"baslik": "Güncellenmemiş servis (bilinen CVE)",
             "gozlem": "Açık bir serviste, bilinen bir güvenlik açığına sahip eski bir sürüm tespit edildi.",
             "risk": "b",
             "risk_neden": "İstismar edilebilir bilinen açık, ancak hemen root vermedi.",
             "cozum_model": "Servisi güncel sürüme yükselt; düzenli bir yama yönetimi süreci kur."},
            {"baslik": "Anonim FTP açık",
             "gozlem": "Anonim FTP erişimi açık; yalnızca genel, hassas olmayan dosyalar görüldü.",
             "risk": "e",
             "risk_neden": "Hassas veri yok; yine de gereksiz bir saldırı yüzeyi.",
             "cozum_model": "Gerekmiyorsa anonim FTP'yi kapat; gerekiyorsa salt-okunur ve izole bir dizinle sınırla."},
        ],
    },
    {
        "hedef": "ferahbank-api.lab",
        "alan": "Web Uygulaması ve Veritabanları",
        "baglam": "Bir bankanın açık bankacılık API'si (gri kutu). Hesap ve ödeme uçları test edildi.",
        "ozet_model": "API'de bir müşterinin başka müşterilerin hesap özetini görebildiği kritik bir "
                      "erişim kontrolü açığı bulundu; müşteri verisi doğrudan sızabilir ve acil kapatılmalıdır. "
                      "Ayrıca iptal edilmeyen erişim belirteçleri ve istemci tarafı tutulan limit tespit edildi.",
        "bulgular": [
            {"baslik": "Hesap özeti ucu başka müşterinin verisini döndürüyor (IDOR)",
             "gozlem": "İstekteki hesap numarası değiştirildiğinde sunucu sahipliği doğrulamadan başka "
                       "müşterinin hesap özetini döndürdü.",
             "risk": "a",
             "risk_neden": "Kimlik doğrulaması olan herhangi bir müşteri tüm hesaplara erişebilir = kritik veri sızıntısı.",
             "cozum_model": "Her istekte kaynağın sahibini sunucuda, oturumdaki kimliğe göre doğrula; "
                            "doğrudan nesne referansları yerine yetki kontrolü uygula."},
            {"baslik": "Çıkışta erişim belirteci (token) iptal edilmiyor",
             "gozlem": "Kullanıcı çıkış yaptıktan sonra eski belirteçle yapılan istekler kabul edilmeye devam etti.",
             "risk": "b",
             "risk_neden": "Çalınan ya da eski belirteç uzun süre geçerli kalır; etki yüksek ama erişim gerekir.",
             "cozum_model": "Çıkışta belirteci sunucuda geçersiz kıl; kısa ömürlü belirteç + yenileme (refresh) "
                            "akışı kullan; belirteç kara listesi tut."},
            {"baslik": "İşlem limiti yalnızca istemci tarafında kontrol ediliyor",
             "gozlem": "Mobil istemcideki limit kaldırıldığında sunucu limit üstü işlemi kabul etti.",
             "risk": "c",
             "risk_neden": "Para hareketini etkiler ama istismar için isteği değiştirmek gerekir.",
             "cozum_model": "Limit ve iş kuralı kontrollerini sunucuda uygula; istemci kontrolünü yalnızca "
                            "kullanıcı deneyimi için kabul et, güvenlik sınırı sayma."},
        ],
    },
    {
        "hedef": "ofis-ag.lab",
        "alan": "Ağ ve Sistem Altyapısı",
        "baglam": "Orta ölçekli bir şirketin iç ağı ve Active Directory ortamı (ağ/sistem sızma testi).",
        "ozet_model": "İç ağda bir servis hesabının zayıf parolası ele geçirilerek etki alanında geniş "
                      "yetkiye ulaşıldı; bu, ağın büyük bölümünün ele geçirilmesi anlamına gelir ve acil "
                      "müdahale gerektirir. Ayrıca eski bir ağ protokolü ve aşırı paylaşım izni bulundu.",
        "bulgular": [
            {"baslik": "Zayıf parolalı servis hesabı → geniş etki alanı yetkisi",
             "gozlem": "Bir servis hesabının zayıf parolası çevrimdışı kırıldı; hesap gereğinden fazla yetkiliydi.",
             "risk": "a",
             "risk_neden": "Etki alanında geniş yetki = ağın büyük bölümünün kontrolü.",
             "cozum_model": "Servis hesaplarına uzun, yönetilen parola (gMSA) kullan; yetkiyi en aza indir; "
                            "ayrıcalıklı hesapları ayır ve izle."},
            {"baslik": "Eski ad çözümleme protokolü (LLMNR) açık",
             "gozlem": "Ağda LLMNR açık; kimlik bilgisi yakalama (poisoning) için elverişli bir ortam var.",
             "risk": "b",
             "risk_neden": "Kimlik bilgisi yakalamayı kolaylaştırır ama ek adım gerektirir.",
             "cozum_model": "LLMNR/NBT-NS'i grup ilkesiyle kapat; ağ bölümleme ve izleme uygula."},
            {"baslik": "Herkese açık dosya paylaşımı",
             "gozlem": "Bir paylaşım, kimlik doğrulaması olmadan okunabiliyordu; yalnızca genel dosyalar vardı.",
             "risk": "d",
             "risk_neden": "Doğrudan ciddi veri yok; yine de gereksiz erişim ve bilgi sızıntısı riski.",
             "cozum_model": "Paylaşım izinlerini en az yetkiyle yeniden düzenle; anonim erişimi kapat."},
        ],
    },
    {
        "hedef": "yedek-depo.lab",
        "alan": "Web Uygulaması ve Veritabanları",
        "baglam": "Bir SaaS firmasının bulut nesne depolama (object storage) yapılandırması incelendi.",
        "ozet_model": "Bir depolama kovası herkese açık durumda ve müşteri yedeklerini kimlik doğrulaması "
                      "olmadan sunuyor; bu kritik bir veri sızıntısıdır ve acil kapatılmalıdır. Ayrıca süresiz "
                      "imzalı bağlantılar ve kapalı erişim günlüğü tespit edildi.",
        "bulgular": [
            {"baslik": "Herkese açık depolama kovası (müşteri yedekleri)",
             "gozlem": "Kova listelemeye ve indirmeye açık; müşteri yedek dosyaları kimlik sorulmadan indirildi.",
             "risk": "a",
             "risk_neden": "Kimlik doğrulaması olmadan tüm müşteri yedeğine erişim = kritik veri sızıntısı.",
             "cozum_model": "Kovayı varsayılan olarak kapat; genel erişimi engelle; erişimi en az yetkili "
                            "kimlik/rol ile sınırla; genel erişim denetimi (public access block) aç."},
            {"baslik": "Süresiz imzalı (pre-signed) bağlantılar",
             "gozlem": "Dosya paylaşımı için üretilen imzalı bağlantıların son kullanma süresi yoktu.",
             "risk": "b",
             "risk_neden": "Sızan bir bağlantı süresiz geçerli kalır; etki yüksek ama bağlantıyı ele geçirmek gerekir.",
             "cozum_model": "İmzalı bağlantılara kısa son kullanma süresi koy; mümkünse tek kullanımlık yap; "
                            "paylaşımı loglayarak izle."},
            {"baslik": "Erişim günlüğü (access log) kapalı",
             "gozlem": "Depolama erişim günlükleri kapalıydı; bir sızıntı sonradan tespit edilemezdi.",
             "risk": "d",
             "risk_neden": "Doğrudan erişim vermez ama olay tespitini ve müdahaleyi imkânsızlaştırır.",
             "cozum_model": "Erişim günlüğünü aç; günlükleri ayrı ve değiştirilemez bir yerde sakla; uyarı kur."},
        ],
    },
]


def _genel_risk(harfler: list) -> str:
    sira = "abcde"
    return min((h for h in harfler if h in sira), key=sira.index, default="e")


def rapor_olustur(sen: dict, cevaplar: dict) -> str:
    """Oyuncunun girdilerinden dolu bir rapor metni (markdown) üretir. Saf fonksiyon."""
    genel = _genel_risk([b["risk"] for b in cevaplar["bulgular"]])
    satirlar = [
        f"# Sızma Testi Raporu — {sen['hedef']}",
        f"_(Rapor Atölyesi provası · {time.strftime('%Y-%m-%d')})_",
        "",
        "## A. Yönetici Özeti",
        f"- Hedef / alan: {sen['hedef']} ({sen['alan']})",
        f"- Genel Risk: {RISK_AD.get(genel, genel)}",
        f"- Genel değerlendirme: {cevaplar.get('ozet') or '(boş)'}",
        "",
        "## B. Bulgular",
    ]
    for i, (b, c) in enumerate(zip(sen["bulgular"], cevaplar["bulgular"]), 1):
        satirlar += [
            f"### {i}. {b['baslik']}",
            f"- Risk: {RISK_AD.get(c['risk'], c['risk'])}",
            f"- Gözlem / etki: {b['gozlem']}",
            f"- Çözüm önerisi: {c['cozum'] or '(boş)'}",
            "",
        ]
    return "\n".join(satirlar)
