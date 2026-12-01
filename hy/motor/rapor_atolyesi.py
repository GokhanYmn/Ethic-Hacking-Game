"""Rapor Atölyesi: TSE pratik sınavının (senaryo → sızma testi raporu doldurma) provası.

Oyuncuya bir senaryo + ham bulgular verilir; oyuncu raporu bölüm bölüm doldurur. Serbest
metinler puanlanmaz (rapor yazımı beceridir) ama her bölümden sonra ÖRNEK cevap gösterilir;
risk seviyesi seçimleri kontrol edilir. Dolu rapor dosyaya kaydedilir. Amaç: yatkınlık.
"""
from __future__ import annotations

import random
import time

from hy.motor import arayuz as ui
from hy.motor.kayit import lab_koku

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


def _kaydet(metin: str, sen: dict):
    dizin = lab_koku().parent / "raporlarim"
    dizin.mkdir(parents=True, exist_ok=True)
    ad = f"rapor_{sen['hedef'].replace('.', '_')}_{time.strftime('%Y%m%d_%H%M%S')}.md"
    yol = dizin / ad
    yol.write_text(metin, encoding="utf-8")
    return yol


def atolye(kayit) -> None:
    """Etkileşimli rapor yazma provası: senaryo → raporu doldur → örnekle karşılaştır → kaydet."""
    sen = random.choice(SENARYOLAR)
    ui.temizle()
    print(ui.baslik_cubugu("Rapor Atölyesi", "mor"))
    print(ui.md("""
TSE pratik sınavının provası. Sana bir senaryo + ham bulgular vereceğim; sen **raporu**
dolduracaksın. Her bölümde önce sen yaz, sonra örnek cevabı göstereceğim — karşılaştır.
Serbest metinler puanlanmaz (rapor yazımı beceridir); **risk seçimlerin** kontrol edilir."""))
    print(ui.kutu("SENARYO", f"**Hedef:** {sen['hedef']}  ·  _{sen['alan']}_\n\n{sen['baglam']}"))
    print(ui.r("  Ham bulgular (rapora dökeceğin gözlemler):", "kalin"))
    for i, b in enumerate(sen["bulgular"], 1):
        print(ui.md(f"- **{i}. {b['baslik']}** — {b['gozlem']}"))
    if not ui.bekle("Rapora başlamak için Enter"):
        return

    cevaplar = {"bulgular": []}

    # Yönetici özeti
    ui.temizle()
    print(ui.baslik_cubugu("Yönetici Özeti", "mor"))
    print(ui.md("Teknik olmayan bir yönetici okuyacak. 1-2 cümlede genel durumu yaz."))
    cevaplar["ozet"] = ui.sor("\n  Özetin: ")
    print("\n" + ui.kutu("ÖRNEK CEVAP", sen["ozet_model"], "yesil"))
    if not ui.bekle():
        return

    # Bulgular
    dogru_risk = 0
    for i, b in enumerate(sen["bulgular"], 1):
        ui.temizle()
        print(ui.baslik_cubugu(f"Bulgu {i}/{len(sen['bulgular'])} — {b['baslik']}", "mor"))
        print(ui.md(f"**Gözlem:** {b['gozlem']}"))
        print("\n  Bu bulguya hangi risk seviyesini verirsin?")
        for harf, ad in RISKLER:
            print(f"    {harf}) {ad}")
        secim = (ui.sor("\n  Seçimin (a-e): ").lower() + " ")[0]
        if secim == b["risk"]:
            dogru_risk += 1
            print(ui.basari(f"Doğru — {RISK_AD[b['risk']]}."))
        else:
            print(ui.hata(f"Doğrusu: {RISK_AD[b['risk']]}."))
        print(ui.md(f"  _Neden:_ {b['risk_neden']}"))
        cozum = ui.sor("\n  Çözüm önerini yaz: ")
        print("\n" + ui.kutu("ÖRNEK ÇÖZÜM", b["cozum_model"], "yesil"))
        cevaplar["bulgular"].append({"risk": secim if secim in RISK_AD else b["risk"], "cozum": cozum})
        if not ui.bekle("Sonraki için Enter"):
            cevaplar["bulgular"] += [{"risk": x["risk"], "cozum": ""} for x in sen["bulgular"][i:]]
            break

    # Kök neden mini-soru
    ui.temizle()
    print(ui.baslik_cubugu("Kök Neden", "mor"))
    kn = (ui.sor("  Bir açığın kök nedeni HER ZAMAN bir yama eksiği midir? (e/h): ").lower() + " ")[0]
    if kn == "h":
        print(ui.basari("Doğru. Kök neden çoğu zaman güvenli kodlama ya da yapılandırma eksikliğidir."))
    else:
        print(ui.hata("Hayır — kök neden çoğu zaman güvenli kodlama/yapılandırma eksikliğidir, yama değil."))

    # Raporu kaydet + XP
    metin = rapor_olustur(sen, cevaplar)
    yol = _kaydet(metin, sen)
    xp = 30 + dogru_risk * 5
    kayit.veri["xp"] += xp
    kayit.veri["rapor_atolyesi"] = kayit.veri.get("rapor_atolyesi", 0) + 1
    kayit.kaydet()

    ui.temizle()
    print(ui.baslik_cubugu("Atölye bitti", "mor"))
    print(ui.kutu("SONUÇ", f"Risk seçimi: **{dogru_risk}/{len(sen['bulgular'])}** doğru\n\n"
                           f"Doldurduğun rapor kaydedildi:\n`{yol}`\n\n**+{xp} XP**", "yesil"))
    print(ui.md(f"Bugüne dek **{kayit.veri['rapor_atolyesi']}** rapor provası yaptın. "
                "Gerçek sınavdan önce 3+ tam prova hedefle — kas hafızası böyle oturur."))
    ui.bekle()
