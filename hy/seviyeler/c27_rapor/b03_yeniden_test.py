"""Cilt 27 · Bölüm 3 — Yeniden Test ve İletişim.

Beceri: bir müşteri "düzelttik" dediğinde bunu kanıt saymayıp yeniden test (retest /
remediation verification) ile doğrulamak; her bulgunun gerçek durumunu (Düzeltildi /
Düzeltilmedi / Kısmen) ayırt etmek; şablona uygun bir yeniden test notu yazmak; ve aynı
bulguyu iki ayrı kitleye — risk odaklı yöneticiye ve teknik mühendise — farklı dille anlatmak.

Vakalar: kargo takip portalı, e-belediye borç sorgulama, ödeme sağlayıcı paneli, üyelik
sitesi. Her vakada bulgular, varlıklar ve durumlar tohuma göre değişir. Bütün müşteriler
kurgusaldır (`.lab`); hiçbir bölüm saldırı yükü ya da çalışır saldırı kodu içermez.
"""
from __future__ import annotations

from pathlib import Path

from hy.motor.kontrol import Durum, Kume, Metin, Sayi, Secmeli, Serbest, Sonuc
from hy.motor.seviye import Adim, Gorev, Seviye
from hy.seviyeler.c08_meslek import ortak as o

# Her bulgu: (başlık, alt_ad, önem, çözüm önerisi, müşterinin düzeltme iddiası)
VAKALAR = {
    "kuzgun": {
        "ad": "Kuzgun Lojistik — kargo takip portalı yeniden testi",
        "musteri": "Kuzgun Lojistik", "alan": "kuzgun.lab",
        "kisi": "Serdar Bey (IT sorumlusu)",
        "sahne": "Kuzgun Lojistik'in kargo takip portalını geçen ay test etmiştik; Serdar Bey "
                 "bulguları düzelttiklerini yazıp yeniden testini istiyor.",
        "bulgular": [
            ("Kargo takip kodu değiştirilince başka alıcının adresi görünüyor", "takip", "Yüksek",
             "takip kodunun sahibi her istekte sunucuda oturumla doğrulanmalı", "takip sayfasına oturum kontrolü ekledik"),
            ("Depo paneli varsayılan parolayı kabul ediyor", "panel", "Kritik",
             "varsayılan parola değiştirilmeli ve çok faktörlü doğrulama açılmalı", "panel parolasını değiştirdik"),
            ("Sunucu sürüm bilgisini yanıt başlığında veriyor", "www", "Düşük",
             "sürüm bilgisi yanıt başlıklarından kaldırılmalı", "Server başlığını kapattık"),
            ("Sevkiyat raporu bağlantıları kimlik sormadan açılıyor", "rapor", "Yüksek",
             "bağlantılar kimlik doğrulaması ve kısa ömürlü imza ile korunmalı", "rapor bağlantılarına imzalı anahtar ekledik"),
            ("Giriş sayfasında başarısız denemeye hız sınırı yok", "giris", "Orta",
             "başarısız girişlere hız sınırı ve geçici kilit uygulanmalı", "giriş denemelerine sınır koyduk"),
            ("Hata sayfası veritabanı yolunu gösteriyor", "api", "Orta",
             "hata ayrıntıları gizlenip yalnızca sunucuda loglanmalı", "hata mesajlarını sadeleştirdik"),
        ],
    },
    "yesiltepe": {
        "ad": "Yeşiltepe Belediyesi — e-belediye yeniden testi",
        "musteri": "Yeşiltepe Belediyesi", "alan": "yesiltepe.lab",
        "kisi": "Nurcan Hanım (bilgi işlem müdürü)",
        "sahne": "Yeşiltepe Belediyesi'nin e-belediye sistemini geçen ay test etmiştik; Nurcan Hanım "
                 "düzeltmeleri yaptıklarını yazdı ve raporun kapanışı için yeniden test bekliyor.",
        "bulgular": [
            ("Borç sorgulama başka vatandaşın sicil numarasıyla bilgi döndürüyor", "ebelediye", "Yüksek",
             "sicil sahibi oturumla eşleştirilip her istekte sunucuda doğrulanmalı", "sorguyu oturumdaki sicile bağladık"),
            ("Yönetim paneli zayıf parolaya izin veriyor", "yonetim", "Yüksek",
             "güçlü parola politikası ve çok faktörlü doğrulama uygulanmalı", "parola politikasını sıkılaştırdık"),
            ("Eski site yedeği web kökünden indirilebiliyor", "www", "Kritik",
             "yedek web kökünden kaldırılıp erişimi kapatılmalı", "yedek dosyasını sunucudan sildik"),
            ("Duyuru formu girdiyi süzmeden sayfada gösteriyor", "duyuru", "Orta",
             "çıktı kodlanmalı ve girdi sunucuda doğrulanmalı", "duyuru alanına filtre ekledik"),
            ("Oturum çıkışta sunucuda sonlandırılmıyor", "giris", "Orta",
             "çıkışta oturum sunucuda geçersiz kılınmalı", "çıkış işlemini düzelttik"),
            ("Hata sayfası veritabanı adını gösteriyor", "portal", "Düşük",
             "hata ayrıntıları gizlenip loglanmalı", "hata sayfasını güncelledik"),
        ],
    },
    "paramix": {
        "ad": "Paramix — üye işyeri paneli yeniden testi",
        "musteri": "Paramix", "alan": "paramix.lab",
        "kisi": "Ece Hanım (CTO)",
        "sahne": "Paramix'in üye işyeri panelini geçen ay test etmiştik; Ece Hanım ekibin düzeltmeleri "
                 "uyguladığını bildirdi ve denetim öncesi yeniden test istiyor.",
        "bulgular": [
            ("Ödeme detay uç noktası başka üye işyerinin işlemini döndürüyor", "api", "Kritik",
             "işlem sahibi üye işyeri her istekte sunucuda doğrulanmalı", "API'ye yetki kontrolü ekledik"),
            ("İade tutarı sunucuda doğrulanmadan kabul ediliyor", "odeme", "Yüksek",
             "iade tutarı sunucuda asıl işlem tutarıyla karşılaştırılmalı", "iade tutarına kontrol koyduk"),
            ("Panel oturumu çok uzun süre geçerli kalıyor", "panel", "Orta",
             "oturum ömrü kısaltılmalı ve hareketsizlikte sonlandırılmalı", "oturum süresini kısalttık"),
            ("Örnek dokümanda gerçek API anahtarı görünüyor", "docs", "Yüksek",
             "dokümandaki gerçek anahtar iptal edilip örnek değerle değiştirilmeli", "dokümandaki anahtarı değiştirdik"),
            ("Giriş uç noktasında hız sınırı yok", "login", "Orta",
             "başarısız girişlere hız sınırı uygulanmalı", "giriş denemelerine sınır ekledik"),
            ("Yanıt başlığı sunucu sürümünü açıklıyor", "www", "Düşük",
             "sürüm bilgisi yanıt başlıklarından kaldırılmalı", "sürüm başlığını gizledik"),
        ],
    },
    "atolye": {
        "ad": "Atölye Kahve — üyelik sitesi yeniden testi",
        "musteri": "Atölye Kahve", "alan": "atolye.lab",
        "kisi": "Berk (kafenin sahibi)",
        "sahne": "Atölye Kahve'nin üyelik sitesini geçen ay test etmiştik; Berk bulguları kendi "
                 "kapattığını söyleyip kontrol etmemizi istedi.",
        "bulgular": [
            ("Üyelik profili numara değiştirilince başka üyenin e-postasını gösteriyor", "uye", "Yüksek",
             "profil sahibi oturumla eşleştirilip sunucuda doğrulanmalı", "profili oturuma bağladık"),
            ("Yönetim girişi varsayılan parolayı kabul ediyor", "yonetim", "Kritik",
             "varsayılan parola değiştirilmeli ve yönetim paneli IP ile kısıtlanmalı", "yönetim parolasını değiştirdik"),
            ("Yapılandırma yedeği web kökünden indirilebiliyor", "www", "Kritik",
             "yedek dosyası web kökünden kaldırılmalı ve erişimi kapatılmalı", "yedek dosyasını kaldırdık"),
            ("İletişim formu girdiyi süzmeden kaydediyor", "form", "Orta",
             "girdi sunucuda doğrulanmalı ve çıktı kodlanmalı", "forma doğrulama ekledik"),
            ("Parola sıfırlama bağlantısı süresiz geçerli", "hesap", "Orta",
             "sıfırlama bağlantıları kısa ömürlü ve tek kullanımlık olmalı", "sıfırlama bağlantısına süre koyduk"),
            ("Sunucu dizin listelemeyi açık bırakıyor", "statik", "Düşük",
             "dizin listeleme kapatılmalı", "dizin listelemeyi kapattık"),
        ],
    },
    "medora": {
        "ad": "Medora Sağlık — hasta portalı yeniden testi",
        "musteri": "Medora Sağlık", "alan": "medora.lab",
        "kisi": "Dr. Aslı Hanım (bilgi işlem sorumlusu)",
        "sahne": "Medora Sağlık'ın hasta portalını geçen ay test etmiştik; Dr. Aslı Hanım düzeltmelerin "
                 "yapıldığını bildirdi ve yönetim kuruluna sunmadan önce yeniden test istiyor.",
        "bulgular": [
            ("Randevu numarası değiştirilince başka hastanın randevusu görünüyor", "randevu", "Yüksek",
             "randevu sahibi oturumla eşleştirilip her istekte sunucuda doğrulanmalı", "randevuyu oturumdaki hastaya bağladık"),
            ("Doktor paneli zayıf parolaya izin veriyor", "doktor", "Yüksek",
             "güçlü parola politikası ve çok faktörlü doğrulama uygulanmalı", "parola kurallarını sıkılaştırdık"),
            ("Tahlil sonucu bağlantıları kimlik sormadan açılıyor", "sonuc", "Kritik",
             "bağlantılar kimlik doğrulaması ve kısa ömürlü imza ile korunmalı", "sonuç bağlantılarına imzalı anahtar ekledik"),
            ("Hata sayfası veritabanı adını gösteriyor", "portal", "Düşük",
             "hata ayrıntıları gizlenip yalnızca sunucuda loglanmalı", "hata sayfasını sadeleştirdik"),
            ("Oturum çıkışta sunucuda sonlandırılmıyor", "giris", "Orta",
             "çıkışta oturum sunucuda geçersiz kılınmalı", "çıkış işlemini düzelttik"),
            ("Misafir Wi-Fi ile klinik ağı arasında ayrım yok", "ag", "Orta",
             "misafir ağı klinik ağdan ayrılıp güvenlik duvarıyla kısıtlanmalı", "misafir ağını ayırdık"),
        ],
    },
}

DURUMLAR = ("Düzeltildi", "Düzeltilmedi", "Kısmen")
GOZLEM = {
    "Düzeltildi": "Aynı test tekrar edildi; sorun artık tetiklenmiyor.",
    "Düzeltilmedi": "Aynı test tekrar edildi; açık hâlâ ilk testteki gibi tetikleniyor.",
    "Kısmen": "Düzeltme bir bölümünü kapatmış; belirli koşullarda açık hâlâ tetikleniyor.",
}


def uret(rng):
    kod = rng.choice(list(VAKALAR))
    v = VAKALAR[kod]
    n = len(v["bulgular"])
    idx = list(range(n))
    rng.shuffle(idx)
    kismen_i = idx[0]                     # tam olarak bir bulgu "Kısmen" olacak (yeniden test notu bunun için yazılır)
    kalan = idx[1:]
    rng.shuffle(kalan)
    k = rng.randint(2, 4)                 # kalan 5 bulgudan 2-4'ü Düzeltildi, gerisi (1-3) Düzeltilmedi
    duzeltildi = set(kalan[:k])
    durumlar = {}
    for i in range(n):
        if i == kismen_i:
            durumlar[i] = "Kısmen"
        elif i in duzeltildi:
            durumlar[i] = "Düzeltildi"
        else:
            durumlar[i] = "Düzeltilmedi"
    kartlar = []
    for i, (baslik, sub, onem, cozum, musteri_notu) in enumerate(v["bulgular"]):
        kartlar.append({
            "id": f"B{i + 1}", "baslik": baslik, "varlik": f"{sub}.{v['alan']}",
            "onem": onem, "cozum": cozum, "musteri_notu": musteri_notu,
            "durum": durumlar[i], "gozlem": GOZLEM[durumlar[i]],
        })
    f = kartlar[kismen_i]
    acik = [kartlar[i]["id"] for i in range(n) if durumlar[i] == "Düzeltilmedi"]
    kapanan = sum(1 for i in range(n) if durumlar[i] == "Düzeltildi")
    return {
        "vaka": v["ad"], "v": v, "kartlar": kartlar, "f": f,
        "metin": {
            "sahne": v["sahne"], "musteri": v["musteri"], "kisi": v["kisi"],
            "f_id": f["id"], "f_baslik": f["baslik"], "f_varlik": f["varlik"], "f_durum": f["durum"],
        },
        "cevaplar": {
            "acik": acik,          # Düzeltilmedi (hiç kapanmamış) bulgu kimlikleri
            "kapanan": kapanan,    # Düzeltildi (doğrulanıp kapanmış) bulgu sayısı
            "kismen": f["id"],     # tek Kısmen bulgu
        },
    }


SABLON = """# Yeniden test notu şablonu — kopyala ve doldur: yeniden_test_notu.md
Bulgu: <bulgunun adı ve etkilenen varlık>
Durum: <Düzeltildi | Düzeltilmedi | Kısmen>
Doğrulama: <yeniden testte ne yaptın, ne gözlemledin — tek bir değer değil, nasıl test ettiğin>
Kalan risk: <düzeltme tam değilse ne hâlâ açık; tamsa neden kapandı>
"""


def yaz(lab: Path, s: dict) -> None:
    v = s["v"]
    rapor = [f"# {v['ad'].rsplit(' —', 1)[0]} — İlk sızma testi raporu (bulgu özeti)",
             "",
             "İlk test geçen ay yapıldı. Bulgular aşağıda. Müşteri bunları düzelttiğini bildirdi;",
             "senin işin her bulguyu **yeniden test edip** (retest) gerçekten kapanıp kapanmadığını",
             "doğrulamak. Yeniden testin güncel sonucu: `yeniden_test_durumu.csv`.", ""]
    for k in s["kartlar"]:
        rapor += [f"## {k['id']} — {k['baslik']}",
                  f"Önem: {k['onem']}",
                  f"Varlık: {k['varlik']}",
                  f"Öneri: {k['cozum']}", ""]
    lab.mkdir(parents=True, exist_ok=True)
    (lab / "onceki_rapor.md").write_text("\n".join(rapor), encoding="utf-8")

    notlar = [f"{v['musteri']} düzeltme notları — {v['kisi']}:",
              '"Aşağıdaki değişiklikleri yaptık; bize göre hepsi tamam."', ""]
    for k in s["kartlar"]:
        notlar.append(f"{k['id']}: {k['musteri_notu']}.")
    (lab / "musteri_duzeltme_notlari.txt").write_text("\n".join(notlar) + "\n", encoding="utf-8")

    csv = ["id;baslik;varlik;onem;durum;gozlem"]
    for k in s["kartlar"]:
        csv.append(f"{k['id']};{k['baslik']};{k['varlik']};{k['onem']};{k['durum']};{k['gozlem']}")
    (lab / "yeniden_test_durumu.csv").write_text("\n".join(csv) + "\n", encoding="utf-8")

    (lab / "sablon_yeniden_test.md").write_text(SABLON, encoding="utf-8")

    (lab / "OKUBENI.txt").write_text(
        f"{v['ad']}\n\n"
        "onceki_rapor.md               ilk testin bulgu özeti ve önerileri\n"
        "musteri_duzeltme_notlari.txt  müşterinin 'düzelttik' notları (yalnızca İDDİA)\n"
        "yeniden_test_durumu.csv       her bulgunun yeniden test sonucu (durum sütunu)\n"
        "sablon_yeniden_test.md        yeniden test notu şablonu\n"
        "yeniden_test_notu.md          SENİN yazacağın dosya (görev 4)\n", encoding="utf-8")


# --- görev 4 kontrolü: yeniden test notu ---------------------------------------------------

def _durum_sinifla(metin: str):
    """Serbest yazılmış bir Durum alanını üç durumdan birine sınıflar; belirsizse None."""
    m = o.ascii_norm(metin)
    toplam = ("kismen" in m) + ("duzeltilmedi" in m) + ("duzeltildi" in m)
    if toplam >= 3:          # şablondaki "<Düzeltildi | Düzeltilmedi | Kısmen>" gibi; doldurulmamış
        return None
    if "kismen" in m:
        return "Kısmen"
    if "duzeltilmedi" in m:
        return "Düzeltilmedi"
    if "duzeltildi" in m:
        return "Düzeltildi"
    return None


def _yeniden_test_yazildi(b) -> Sonuc:
    s = b.senaryo
    f = s["f"]
    yol = b.lab / "yeniden_test_notu.md"
    if not yol.exists():
        return Sonuc(False, "Lab klasöründe `yeniden_test_notu.md` yok. Şablonu kopyalayıp doldur: "
                            "`cp sablon_yeniden_test.md yeniden_test_notu.md`.")
    alanlar = o.alan_oku(yol.read_text(encoding="utf-8", errors="replace"),
                         ["Bulgu", "Durum", "Doğrulama", "Kalan risk"])
    eksik = [a for a in ("bulgu", "durum", "dogrulama", "kalan risk") if a not in alanlar]
    if eksik:
        return Sonuc(False, "Şablonda şu alanlar eksik: " + ", ".join(eksik) +
                     ". Her alan `Alan: değer` biçiminde olmalı.", yakin=True)
    for ad in ("bulgu", "dogrulama", "kalan risk"):
        deger = alanlar[ad]
        if not deger or deger.startswith("<") or len(deger) < 12:
            return Sonuc(False, f"`{ad}` alanı boş ya da şablon metni gibi duruyor. Kendi cümlelerinle "
                                "doldur (en az bir cümle).", yakin=True)
    if alanlar["durum"].startswith("<"):
        return Sonuc(False, "`Durum` alanını doldurmamışsın. Yeniden test sonucunu yaz: "
                            "Düzeltildi, Düzeltilmedi ya da Kısmen.", yakin=True)
    sinif = _durum_sinifla(alanlar["durum"])
    if sinif is None:
        return Sonuc(False, "`Durum` tek bir değer olmalı: Düzeltildi, Düzeltilmedi ya da Kısmen.", yakin=True)
    if sinif != f["durum"]:
        return Sonuc(False, f"`Durum` yeniden test sonucuyla tutarsız. {f['id']} için gerçek durumu "
                            "`yeniden_test_durumu.csv`'den oku ve onu yaz.", yakin=True)
    metin = " ".join(alanlar[k] for k in ("bulgu", "dogrulama")).casefold()
    if f["varlik"].casefold() not in metin:
        return Sonuc(False, f"Not yanlış bulguya ait görünüyor: etkilenen varlık (`{f['varlik']}`) "
                            "`Bulgu` ya da `Doğrulama` alanında geçmeli.", yakin=True)
    if f["durum"] != "Düzeltildi":
        kr = o.ascii_norm(alanlar["kalan risk"]).split()
        if len(kr) < 4 or any(x in kr for x in ("yok", "yoktur", "kalmadi", "sifir")):
            return Sonuc(False, "Bulgu tam kapanmadı; `Kalan risk` kısmında neyin hâlâ açık olduğunu "
                                "somut yaz — 'risk yok' diyemezsin.", yakin=True)
    return Sonuc(True, "Yeniden test notun eksiksiz: durumu yeniden test sonucuyla tutarlı, kalan riski "
                       "açık ve doğru bulguya ait. Müşteriye bu şekilde bir not güven verir.")


# --- sık hata geri bildirimleri ------------------------------------------------------------

def _acik_hata(g, beklenen, b):
    verilen = set(g.split())
    s = b.senaryo
    dogru = {x.casefold() for x in s["cevaplar"]["acik"]}
    kismen = str(s["cevaplar"]["kismen"]).casefold()
    if verilen == dogru | {kismen}:
        return ("Kısmen düzeltilen bulgu 'hiç düzeltilmemiş' değildir; onu buraya katma. "
                "Burada yalnızca Durum sütunu `Düzeltilmedi` olanları yaz.")
    return None


def _kapanan_hata(g, beklenen, b):
    try:
        n = int(g)
    except ValueError:
        return None
    s = b.senaryo
    acik = len(s["cevaplar"]["acik"])
    toplam = acik + int(s["cevaplar"]["kapanan"]) + 1   # +1: tek Kısmen bulgu
    if n == toplam:
        return "Bu toplam bulgu sayısı. Yalnızca yeniden testte doğrulanıp kapanan (`Düzeltildi`) olanları say."
    if n == acik:
        return "Bu, hâlâ açık (`Düzeltilmedi`) bulguların sayısı. Soru kapanan (`Düzeltildi`) bulguları istiyor."
    if n == int(s["cevaplar"]["kapanan"]) + 1:
        return "Kısmen düzeltilen bulgu tam kapanmış sayılmaz; onu kapananlara ekleme."
    return None


def _kismen_hata(g, beklenen, b):
    s = b.senaryo
    if g.upper() in {x.upper() for x in s["cevaplar"]["acik"]}:
        return "O bulgu hiç düzeltilmemiş (Durum: Düzeltilmedi). Durumu tam olarak `Kısmen` olan bulguyu ara."
    return None


def coz(lab: Path, s: dict) -> dict:
    csv = "yeniden_test_durumu.csv"
    acik = o.sh("awk -F';' 'NR>1 && $5==\"Düzeltilmedi\"{print $1}' " + csv, lab)
    kapanan = o.sh("awk -F';' 'NR>1 && $5==\"Düzeltildi\"{c++} END{print c+0}' " + csv, lab)
    kismen = o.sh("awk -F';' 'NR>1 && $5==\"Kısmen\"{print $1}' " + csv, lab)
    f = s["f"]
    (lab / "yeniden_test_notu.md").write_text(
        f"Bulgu: {f['baslik']} ({f['varlik']})\n"
        f"Durum: {f['durum']}\n"
        f"Doğrulama: {f['varlik']} üzerinde ilk testteki aynı istek tekrar denendi ve yanıt karşılaştırıldı; "
        f"müşterinin uyguladığı değişikliğin yalnızca bir bölümü kapattığı gözlendi.\n"
        f"Kalan risk: Düzeltme kısmi olduğu için belirli koşullarda açık hâlâ tetikleniyor; "
        f"tam düzeltme yapılana kadar yetkisiz erişim riski sürüyor, bu yüzden bulgu kapatılmadı.\n",
        encoding="utf-8")
    cozum = {
        1: acik,
        2: kapanan,
        3: kismen,
        4: "",
        6: ("Bu açık yalnızca kısmen giderildiği için müşteri verisine ulaşma riski tamamen ortadan "
            "kalkmadı; veri sızması ve itibar kaybı ihtimali sürdüğünden kalan düzeltmeyi öncelikli iş "
            "olarak öneriyoruz."),
    }
    return o.sec_doldur(cozum, GOREVLER, lab, s)


ADIMLAR = [
    Adim("Yeniden test: iddiayı kanıta çevirmek", """
İlk testi teslim ettin, müşteri bulguları düzeltti ve "tamam, kapatın" diyor. Bir pentester'ın
buradaki işi **yeniden test** (retest / remediation verification): müşterinin "düzelttik" demesini
kanıt saymadan, aynı testi tekrar yapıp bulgunun **gerçekten** kapanıp kapanmadığını doğrulamak.
Önce ilk raporun bulgularına bak:
""", komut="head -8 onceki_rapor.md"),
    Adim("Müşterinin düzeltme notları — iddia, kanıt değil", """
Müşteri her bulgu için ne yaptığını yazmış. Bu notlar **iddiadır**: yararlı bir başlangıç ama tek
başına yeterli değil. "Parolayı değiştirdik" demek, panelin artık varsayılan parolayı reddettiği
anlamına gelmez; bunu **sen** doğrularsın.
""", komut="cat musteri_duzeltme_notlari.txt"),
    Adim("Yeniden test sonuç tablosu ve üç durum", """
Yeniden testi yaptıktan sonra her bulguyu üç durumdan birine koyarsın:

- **Düzeltildi**: tekrar denedin, açık artık yok. Kapatılır.
- **Düzeltilmedi**: tekrar denedin, açık hâlâ aynı. Açık kalır.
- **Kısmen**: düzeltme bir kısmını kapatmış ama bir yol hâlâ açık. Kalan risk yazılır.

Sonuçlar `durum` sütununda:
""", komut="cat yeniden_test_durumu.csv"),
    Adim("Durumları süzmek", """
`awk` bir sütuna göre satır süzer. Alanlar `;` ile ayrılır: `$1` kimlik, `$5` durum. Her bulgunun
kimliğini ve durumunu yan yana gör:
""", komut="awk -F';' 'NR>1{print $1, $5}' yeniden_test_durumu.csv", sonra="""
Aynı kalıpla tek bir duruma göre de süzebilirsin, örn. yalnızca açık kalanlar için
`$5=="Düzeltilmedi"`. Görevlerde bunu kullanacaksın.
"""),
    Adim("Yeniden test notu şablonu", """
Her yeniden test bulgusu kısa bir nota dönüşür. Ekibin şablonu dört alanlıdır: **Bulgu**, **Durum**,
**Doğrulama** (neyi nasıl test ettin), **Kalan risk** (tam kapanmadıysa ne hâlâ açık). Şablona bak:
""", komut="cat sablon_yeniden_test.md", sonra="""
Şablonu `cp sablon_yeniden_test.md yeniden_test_notu.md` ile kopyalayıp `nano` ile doldurursun.
**Kalan risk** alanı özellikle kritiktir: "Kısmen" bir bulguyu "düzeltildi" gibi kapatırsan müşteri
açık bir sistemi güvenli sanır — yeniden testin asıl değeri bunu önlemektir.
"""),
    Adim("Aynı bulgu, iki kitle", """
Aynı bulgu iki ayrı kişiye yazılır. **Yönetici** parametre ya da uç nokta bilmez; ne oluyor, kime
zarar veriyor, ne kadar acil — teknik terimsiz, risk ve para diliyle. **Mühendis** ise açığı
düzeltecek kişidir: tam uç nokta, örnek istek/yanıt, somut düzeltme adımı ister.

**Hacker gözüyle:** İyi yeniden test notu, saldırganın kapalı sandığın ama hâlâ aralık duran kapıyı
görmesini engeller. "Kısmen" dediğin yerde saldırgan tam da o kalan boşluğu kullanır.
""", calistir=False),
]

GOREVLER = [
    Gorev("`yeniden_test_durumu.csv`'ye göre **hiç düzeltilmemiş** (Durum: `Düzeltilmedi`) bulguların "
          "kimlikleri nelerdir? (örn. `B2 B5`)",
          Kume("acik", bicim="bulgu kimlikleri (örn. B2 B5)", sik_hatalar=_acik_hata),
          ("`durum` sütunu (5. alan) `Düzeltilmedi` olan satırları ara.",
           "`awk -F';'` ile 5. alana göre süz: eğitimdeki `$1, $5` kalıbını `$5==\"Düzeltilmedi\"` ile daralt.",
           "`awk -F';' 'NR>1 && $5==\"Düzeltilmedi\"{print $1}' yeniden_test_durumu.csv` — çıkan kimlikler cevabın."),
          puan=40, baslik="Hâlâ açık bulgular"),
    Gorev("Yeniden testte **doğrulanıp kapanan** (Durum: `Düzeltildi`) **kaç** bulgu var?",
          Sayi("kapanan", sik_hatalar=_kapanan_hata),
          ("Toplamı değil, yalnızca `Düzeltildi` olanları say.",
           "`$5==\"Düzeltildi\"` olan satırları sayabilirsin.",
           "`awk -F';' 'NR>1 && $5==\"Düzeltildi\"{c++} END{print c+0}' yeniden_test_durumu.csv`"),
          puan=30, baslik="Kapanan bulgu sayısı"),
    Gorev("Bir bulgu yalnızca **kısmen** düzeltildi (Durum: `Kısmen`) — bu yüzden yeniden test notunda "
          "**kalan risk** yazman gereken bulgu bu. Kimliği nedir? (örn. `B3`)",
          Metin("kismen", bicim="bulgu kimliği (örn. B3)", sik_hatalar=_kismen_hata),
          ("`durum` sütunu `Kısmen` olan tek bir satır var.",
           "`$5==\"Kısmen\"` olan satırın `$1` alanını al.",
           "`awk -F';' 'NR>1 && $5==\"Kısmen\"{print $1}' yeniden_test_durumu.csv`"),
          puan=30, baslik="Kısmen düzeltilen bulgu"),
    Gorev("**Yaz:** <<f_id>> bulgusu (`<<f_varlik>>`) için `sablon_yeniden_test.md` biçiminde "
          "`yeniden_test_notu.md` dosyasına bir yeniden test notu yaz. `Durum` alanı yeniden test "
          "sonucuyla tutarlı olmalı, `Doğrulama` ve `Kalan risk` alanları kendi cümlelerinle dolu "
          "olmalı. Bitince `cevap 4` yaz.",
          Durum(_yeniden_test_yazildi,
                cozum="`cp sablon_yeniden_test.md yeniden_test_notu.md` yapıp dört alanı doldur; "
                      "<<f_id>> için Durum **<<f_durum>>** olmalı, Kalan risk'te neyin hâlâ açık "
                      "olduğunu yaz."),
          ("Şablonu kopyala, sonra `csv`'den <<f_id>> bulgusunun durumunu al ve notu ona göre yaz.",
           "`Doğrulama` alanına 'aynı testi tekrar yaptım, şunu gözledim' diye nasıl test ettiğini yaz; "
           "`Bulgu` ya da `Doğrulama`'da `<<f_varlik>>` varlığını geçir.",
           "`cp sablon_yeniden_test.md yeniden_test_notu.md && nano yeniden_test_notu.md`; Durum satırına "
           "<<f_durum>> yaz, Kalan risk'te hangi yolun hâlâ açık kaldığını somut anlat."),
          puan=70, baslik="Yeniden test notu yaz"),
    Gorev("Müşteri \"hepsini düzelttik, kapatın\" dedi. Yeniden test neden yine de **gerekli**?",
          Secmeli([
              ("'Düzelttik' demek bir kanıt değildir; düzeltmeyi yeniden test edip kendin doğrularsın",
               "Doğru: yeniden testin amacı iddiayı kanıta çevirmektir; doğrulanmayan bir düzeltme müşteriyi güvende sanmaya iter."),
              ("Düzeltme notu gelen her bulgu otomatik kapanır; yeniden test yalnızca bir formalitedir",
               "Yanlış: tam da bu 'kapandı varsay' yaklaşımı yeniden testin önlemek istediği hatadır."),
              ("Yeniden test yalnızca kritik bulgular için gereklidir; düşük ve orta önemdekiler yeniden bakılmadan güvenle kapatılabilir",
               "Yanlış: önemden bağımsız olarak kapatılmadan önce her düzeltme doğrulanmalı; 'düşük' bir bulgu yanlış düzeltilmiş olabilir."),
              ("Yeniden test, esas olarak müşteriye ikinci bir fatura çıkarmak için yapılan bir adımdır",
               "Yanlış: amaç gelir değil, düzeltmenin gerçekten işe yaradığını doğrulamaktır."),
          ], dogru=0),
          ("Müşterinin notu bir iddia mı yoksa kanıt mı?",
           "Eğitimdeki 'iddia, kanıt değil' fikrini hatırla.",
           "Doğru şık, 'düzelttik demek kanıt değildir' diyen şık."),
          puan=20, baslik="Neden yeniden test"),
    Gorev("**Yönetici özeti:** <<f_id>> bulgusunu (`<<f_baslik>>`) **teknik olmayan** bir yöneticiye, "
          "risk ve iş etkisi odaklı, bir-iki cümleyle anlat. Bu bulgu yalnızca kısmen düzeltildi — "
          "bunu da belirt. Cevabını tırnak içinde yaz.",
          Serbest("<<f_baslik>> sorunu yalnızca kısmen düzeltildi; yani bu açıktan <<musteri>> "
                  "bilgilerine ulaşma riski tamamen ortadan kalkmadı. İş etkisi olarak veri sızması ve "
                  "itibar kaybı ihtimali sürüyor, bu yüzden kalan düzeltmeyi bir sonraki öncelik olarak "
                  "öneriyoruz.", min_kelime=10),
          ("Yönetici uç nokta, parametre ya da başlık bilmez. O neyi anlamak ister?",
           "Üç soruya teknik terimsiz cevap ver: Ne oluyor? Kime zarar veriyor? Ne kadar acil?",
           "Örnek yapı: \"[Veri/işlem] hâlâ [kim tarafından] erişilebilir; bu [parasal/itibar] zarar "
           "doğurabilir; düzeltme [kısmi/acil] olduğundan şunu öneriyoruz.\""),
          puan=30, baslik="İki kitle: yönetici"),
    Gorev("Aynı <<f_id>> bulgusunu şimdi **mühendise** iletmen gerekiyor. Mühendise doğru iletişim "
          "hangisidir?",
          Secmeli([
              ("Tam uç noktayı, örnek istek/yanıtı ve somut düzeltme adımını verirsin",
               "Doğru: mühendis açığı düzeltecek kişidir; yeniden üretilebilir teknik ayrıntı ve net bir düzeltme adımı ister."),
              ("Yöneticiye verdiğin kısa risk cümlesini aynen iletirsin; teknik ayrıntı kafa karıştırır",
               "Yanlış: risk cümlesi yönetici içindir; mühendis onunla açığı bulup düzeltemez."),
              ("Yalnızca bulgunun önem derecesini söylersin, nasıl tetiklendiğini kendisi bulsun",
               "Yanlış: tek başına önem derecesi yeniden üretilebilir değildir; mühendis adımları ve kanıtı bekler."),
              ("Bütün bulguları tek bir uzun paragrafta birleştirip gönderirsin, böylece bağlam bir arada durur",
               "Yanlış: bulgular ayrı ayrı, kendi adımları ve düzeltmeleriyle yazılır; birleştirmek düzeltmeyi zorlaştırır."),
          ], dogru=0),
          ("Mühendisin bir bulguyla yapması gereken şey ne: anlamak mı, düzeltmek mi?",
           "Mühendis bulguyu kendi ortamında yeniden üretebilmeli. Bunun için ne gerekir?",
           "Doğru şık, 'uç nokta + istek/yanıt + düzeltme adımı' veren şık."),
          puan=20, baslik="İki kitle: mühendis"),
]


def _kapanis():
    return """
Yeniden test, bir işin **gerçekten bittiğini** söyleyen adımdır: "düzelttik" bir iddiadır, yeniden
test onu kanıta çevirir. Her bulguyu üç durumdan birine koyarsın — Düzeltildi, Düzeltilmedi, Kısmen —
ve en tehlikeli olan **Kısmen**'dir: yarısı kapanmış bir açık, "tamam" diye kapatılırsa müşteri açık
bir sistemi güvenli sanır. Aynı bulguyu iki dille anlatırsın: yöneticiye risk ve parayla, mühendise
uç nokta ve düzeltme adımıyla. Saldırgan gözüyle: kapanmamış ya da yarım kapanmış her bulgu, bir
sonraki ziyarette ilk denenecek kapıdır; iyi bir yeniden test o kapıyı kapanana kadar açık işaretler.
"""


SEVIYE = Seviye(
    kimlik="c27b03",
    cilt=27,
    bolum=3,
    baslik="Yeniden Test ve İletişim",
    brifing="""
<<sahne>> Selin dosyayı önüne koyuyor: "İlk testi biz yapmıştık. Şimdi <<kisi>> 'hepsini düzelttik'
diyor. Bizim işimiz bu cümleyi doğrulamak — yeniden test."

Sana üç şey bırakıyor: ilk raporun bulguları (`onceki_rapor.md`), müşterinin düzeltme notları
(`musteri_duzeltme_notlari.txt`) ve yeniden testin güncel sonucu (`yeniden_test_durumu.csv`).

"Önce hâlâ açık olanları ve kapananları ayır," diyor Selin. "Sonra yalnızca **kısmen** düzeltilen
bulgu için şablona bir yeniden test notu yaz; 'kalan risk'i atlama. En sonunda aynı bulguyu bir
yöneticiye, bir de mühendise anlat — ikisi ayrı dildir."

Mert ekliyor: "'Düzelttik' demek düzeldi demek değildir. Biz kapatana kadar o kapı aralık sayılır."
""",
    adimlar=ADIMLAR,
    gorevler=GOREVLER,
    uret=uret,
    yaz=yaz,
    coz=coz,
    kapanis=_kapanis(),
    gercek_hayat="""
- **Yeniden test standart bir aşamadır:** PTES (Penetration Testing Execution Standard) ve OWASP
  Web Security Testing Guide gibi yaygın çerçeveler, raporun yönetici özeti + teknik bulgular
  yapısını ve düzeltmelerin doğrulanmasını (remediation verification / retest) sürecin doğal bir
  parçası sayar. Pek çok sızma testi sözleşmesi ve zafiyet ödül (bug bounty) programı, bir bulguyu
  "kapandı" saymadan önce yeniden test ister.
- **Önem derecesi ortak bir dile oturur:** Bulguların önemi için CVSS (Common Vulnerability Scoring
  System, FIRST.org tarafından sürdürülür) gibi ortak puanlama sistemleri kullanılır; böylece
  "Kritik/Yüksek" herkes için aynı şeyi ifade eder ve yönetici özeti ile teknik bulgular aynı
  ölçeğe dayanır.
- **İki kitleye yazmak bir kalite işidir:** Raporun değerini artıran uygulamalar — yönetici özetini
  teknik olmayan dille yazmak, teknik bulguyu yeniden üretilebilir adımlarla vermek ve ikinci bir
  uzmanın raporu okuması (çapraz inceleme) — tutarsız ve "kapandı sanılan ama açık" bulguların
  müşteriye ulaşmasını önler.
""",
    sure_hedef_dk=30,
    on_kosul=("c27b02",),
)
