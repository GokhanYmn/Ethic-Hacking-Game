"""Cilt 27 · Bölüm 2 — Mükerrer ve Tutarlılık: ham bulgu listesini raporlanabilir hale getirmek.

Beceri (örnekli): iki ayrı testçinin derlediği ham bir bulgu listesinde (1) aynı kök sorunun
farklı varlıklardaki **mükerrer** kayıtlarını bulup tek bulguda birleştirmek (etkilenen bütün
varlıkları yazıp önemi ikisinin yükseğine çekerek) ve (2) aynı açık sınıfına farklı önem verilmiş
**tutarsızlığı** bulup düzeltmek. Tutarlılık, raporun güvenilirliğidir.

Vakalar: e-ticaret, hastane, lojistik ve belediye. Her vakada bulgular, varlık adları ve dosya
içerikleri farklıdır; her tohumda bulgu sırası (ve kimlikleri) değişir. Bütün bulgular kurgusaldır,
saldırı yükü içermez.
"""
from __future__ import annotations

from pathlib import Path

from hy.motor.kontrol import Durum, Kume, Metin, Sayi, Secmeli, Sonuc
from hy.motor.seviye import Adim, Gorev, Seviye
from hy.ortak import uretec as u
from hy.seviyeler.c08_meslek import ortak as o

ONEMLER = ["Düşük", "Orta", "Yüksek", "Kritik"]   # sıra = şiddet derecesi (0..3)


def _rank(onem: str) -> int:
    return ONEMLER.index(onem)


# Her vakada aynı YAPI vardır:
#   mukerrer : aynı başlık + aynı tür, iki farklı varlık, iki farklı önem  -> TEK bulguda birleştirilir
#   tutarsiz : aynı tür ama FARKLI başlıklı iki ayrı bulgu, iki farklı önem -> önem hizalanır (yükseğe)
#   digerleri: her biri kendine özgü tür ve başlıkta iki dolgu bulgu
VAKALAR = {
    "pazarix": {
        "ad": "Pazarix — e-ticaret sitesi bulgu listesi", "musteri": "Pazarix", "alan": "pazarix.lab",
        "kisi": "Tuncay Bey (sistem yöneticisi)",
        "sahne": "Pazarix testi bitti; Selin'le Mert bulguları ayrı ayrı girmiş ve listeyi birleştirmen gerekiyor.",
        "mukerrer": {
            "baslik": "Dizin listeleme açık", "tur": "dizin_listeleme",
            "varliklar": ["web01", "web02"], "onemler": ["Orta", "Düşük"],
            "aciklama": "Sunucu, bir klasörde dizin içeriğini listeliyor; dosya adları dışarıdan görülebiliyor",
            "cozum": "Dizin listelemeyi kapat (Apache'de `Options -Indexes`, Nginx'te `autoindex off`) ve gereksiz dosyaları kökten kaldır",
        },
        "tutarsiz": {
            "tur": "varsayilan_kimlik",
            "bulgular": [
                {"baslik": "Yönetim paneli varsayılan parolayı kabul ediyor", "varlik": "panel", "onem": "Kritik"},
                {"baslik": "Depo arayüzü varsayılan parolayla açılıyor", "varlik": "depo", "onem": "Yüksek"},
            ],
        },
        "digerleri": [
            {"baslik": "TLS 1.0 hâlâ etkin", "varlik": "posta", "tur": "tls_eski", "onem": "Orta"},
            {"baslik": "Hata sayfası yığın izini gösteriyor", "varlik": "odeme", "tur": "bilgi_sizinti", "onem": "Orta"},
        ],
    },
    "medora": {
        "ad": "Medora Sağlık — hasta portalı bulgu listesi", "musteri": "Medora Sağlık", "alan": "medora.lab",
        "kisi": "Dr. Aslı Hanım (bilgi işlem sorumlusu)",
        "sahne": "Medora portal testi sona erdi; iki testçinin kayıtları tek bir denetim dosyasında toplanacak.",
        "mukerrer": {
            "baslik": "Belge klasörü kimlik sormadan açılıyor", "tur": "yetkisiz_dosya",
            "varliklar": ["portal", "arsiv"], "onemler": ["Yüksek", "Orta"],
            "aciklama": "Hasta belgelerinin tutulduğu klasör, oturum açılmadan doğrudan indirilebiliyor",
            "cozum": "Belge bağlantılarını kimlik doğrulaması ve kısa ömürlü imzayla koru, klasörü web kökünden çıkar",
        },
        "tutarsiz": {
            "tur": "zayif_parola",
            "bulgular": [
                {"baslik": "Doktor paneli zayıf parola politikasına izin veriyor", "varlik": "doktor", "onem": "Yüksek"},
                {"baslik": "Laborant paneli zayıf parolaya izin veriyor", "varlik": "lab", "onem": "Orta"},
            ],
        },
        "digerleri": [
            {"baslik": "Oturum çıkışta sonlandırılmıyor", "varlik": "giris", "tur": "oturum_yonetimi", "onem": "Orta"},
            {"baslik": "Hata sayfası veritabanı adını gösteriyor", "varlik": "rapor", "tur": "bilgi_sizinti", "onem": "Düşük"},
        ],
    },
    "kuzgun": {
        "ad": "Kuzgun Lojistik — takip portalı bulgu listesi", "musteri": "Kuzgun Lojistik", "alan": "kuzgun.lab",
        "kisi": "Serkan Bey (bilgi güvenliği sorumlusu)",
        "sahne": "Kuzgun'un kargo takip portalı testi bitti; Deniz'in de eklediği bulgularla liste karışmış durumda.",
        "mukerrer": {
            "baslik": "Takip API anahtarı istemci kodunda açıkta", "tur": "acik_anahtar",
            "varliklar": ["web", "mobilapi"], "onemler": ["Yüksek", "Orta"],
            "aciklama": "Takip servisinin API anahtarı, tarayıcıya giden kaynak kodun içinde düz metin olarak bulunuyor",
            "cozum": "Anahtarı istemciden kaldır, isteği sunucu tarafından yetkilendir ve sızan anahtarı iptal edip yenile",
        },
        "tutarsiz": {
            "tur": "yetki_dogrulama",
            "bulgular": [
                {"baslik": "Sevkiyat sorgusu başka müşterinin kaydını döndürüyor", "varlik": "sevkiyat", "onem": "Kritik"},
                {"baslik": "Fatura sorgusu başka müşterinin faturasını döndürüyor", "varlik": "fatura", "onem": "Yüksek"},
            ],
        },
        "digerleri": [
            {"baslik": "Yönetim arayüzü internete açık", "varlik": "yonetim", "tur": "maruziyet", "onem": "Orta"},
            {"baslik": "Eski bir bileşen sürümü kullanımda", "varlik": "depo", "tur": "eski_bilesen", "onem": "Düşük"},
        ],
    },
    "yesiltepe": {
        "ad": "Yeşiltepe Belediyesi — e-belediye bulgu listesi", "musteri": "Yeşiltepe Belediyesi", "alan": "yesiltepe.lab",
        "kisi": "Hande Hanım (bilgi işlem müdürü)",
        "sahne": "Yeşiltepe e-belediye testi tamamlandı; ekipten iki kişi aynı sistemi test etmiş, kayıtlar birleşecek.",
        "mukerrer": {
            "baslik": "Belge arşivi dizini kimlik sormadan listeleniyor", "tur": "acik_dizin",
            "varliklar": ["ebelediye", "arsiv"], "onemler": ["Orta", "Düşük"],
            "aciklama": "Resmi belge arşivi klasörü, giriş yapılmadan dizin içeriği olarak taranabiliyor",
            "cozum": "Dizin listelemeyi kapat, arşiv erişimini oturuma ve role bağla, gereksiz belgeleri kaldır",
        },
        "tutarsiz": {
            "tur": "yetki_atlatma",
            "bulgular": [
                {"baslik": "Borç sorgusu başka vatandaşın borcunu gösteriyor", "varlik": "borc", "onem": "Yüksek"},
                {"baslik": "Ruhsat sorgusu başka başvuranın belgesini gösteriyor", "varlik": "ruhsat", "onem": "Orta"},
            ],
        },
        "digerleri": [
            {"baslik": "Yönetim paneli internete açık", "varlik": "panel", "tur": "maruziyet", "onem": "Orta"},
            {"baslik": "Form sayfası hata ayrıntısı döküyor", "varlik": "form", "tur": "bilgi_sizinti", "onem": "Düşük"},
        ],
    },
}
# Sıra önemli: 4 vaka ile tohum 1, 2, 3 üç farklı vaka seçer (testte çeşitlilik için).
KOD_LISTE = ["pazarix", "medora", "kuzgun", "yesiltepe"]


def uret(rng):
    kod = rng.choice(KOD_LISTE)
    v = VAKALAR[kod]
    alan = v["alan"]

    satirlar = []
    m = v["mukerrer"]
    for sub, onem in zip(m["varliklar"], m["onemler"]):
        satirlar.append({"baslik": m["baslik"], "varlik": f"{sub}.{alan}", "tur": m["tur"], "onem": onem,
                         "aciklama": m["aciklama"], "cozum": m["cozum"]})
    t = v["tutarsiz"]
    for b in t["bulgular"]:
        satirlar.append({"baslik": b["baslik"], "varlik": f"{b['varlik']}.{alan}", "tur": t["tur"], "onem": b["onem"],
                         "aciklama": "", "cozum": ""})
    for d in v["digerleri"]:
        satirlar.append({"baslik": d["baslik"], "varlik": f"{d['varlik']}.{alan}", "tur": d["tur"], "onem": d["onem"],
                         "aciklama": "", "cozum": ""})

    rng.shuffle(satirlar)
    for i, r in enumerate(satirlar, 1):
        r["id"] = f"B{i}"

    dup = sorted((r for r in satirlar if r["baslik"] == m["baslik"]), key=lambda r: r["id"])
    dup_ids = [r["id"] for r in dup]
    dup_varliklar = [r["varlik"] for r in dup]
    birlesik_sev = max((r["onem"] for r in dup), key=_rank)

    tut = [r for r in satirlar if r["tur"] == t["tur"]]
    tutarsiz_id = min(tut, key=lambda r: _rank(r["onem"]))["id"]
    dogru_sev = max((r["onem"] for r in tut), key=_rank)

    kalan = len({r["baslik"] for r in satirlar})   # mükerrer başlık birleşince kalan ayrı bulgu sayısı

    s = {
        "vaka": v["ad"], "satirlar": satirlar,
        "dup_ids": dup_ids, "dup_baslik": m["baslik"], "dup_varliklar": dup_varliklar,
        "dup_aciklama": m["aciklama"], "dup_cozum": m["cozum"], "birlesik_sev": birlesik_sev,
        "tutarsiz_tur": t["tur"], "tutarsiz_id": tutarsiz_id, "dogru_sev": dogru_sev, "kalan": kalan,
        "metin": {
            "sahne": v["sahne"], "kisi": v["kisi"], "musteri": v["musteri"], "dosya": "bulgular.csv",
            "dup_baslik": m["baslik"], "dup_v1": dup_varliklar[0], "dup_v2": dup_varliklar[1],
            "birlesik_sev": birlesik_sev, "tutarsiz_id": tutarsiz_id, "dogru_sev": dogru_sev,
        },
        "cevaplar": {
            "mukerrer": dup_ids,         # Kume (görev 1)
            "tutarsiz_id": tutarsiz_id,  # Metin (görev 4)
            "kalan": kalan,              # Sayi (görev 6)
        },
    }
    return s


SABLON = """# Birleşik bulgu şablonu — bunu kopyalayıp doldur: birlesik_bulgu.md
# Mükerrer iki kaydı TEK bulguda topla: etkilenen BÜTÜN varlıkları yaz, önemi ikisinin YÜKSEĞİ yap.
Başlık: <bulgunun adı ve etkilenen varlıklar>
Önem: <Kritik | Yüksek | Orta | Düşük  (iki kaydın yükseği)>
Açıklama: <açık nedir, hangi varlıklarda bulundu>
Kanıt: <nasıl doğrulandı: her iki varlıkta istek/yanıt, adımlar>
Etki: <istismar edilirse ne olur>
Çözüm: <somut düzeltme adımları>
"""


def yaz(lab: Path, s: dict) -> None:
    satirlar = s["satirlar"]
    u.yaz(lab / "bulgular.csv", "id;baslik;varlik;tur;onem\n" + "".join(
        f"{r['id']};{r['baslik']};{r['varlik']};{r['tur']};{r['onem']}\n" for r in satirlar))
    u.yaz(lab / "sablon.md", SABLON)
    u.yaz(lab / "siddet_notu.txt",
          "RAPOR KALİTESİ NOTU (ekibin ortak kuralı)\n\n"
          "sütunlar: id;baslik;varlik;tur;onem\n"
          "  tur  : açığın sınıfı (aynı kök sorunu paylaşan bulgular aynı türdedir)\n"
          "  onem : Kritik > Yüksek > Orta > Düşük\n\n"
          "1) MÜKERRER: Aynı başlık (aynı kök sorun) birden çok varlıkta ayrı ayrı girilmişse bu TEK\n"
          "   bulgudur. Tek bulguda topla, etkilenen bütün varlıkları yaz, önemi kayıtların YÜKSEĞİ yap.\n\n"
          "2) TUTARSIZLIK: Aynı tür (aynı sınıf) açık iki ayrı bulguda farklı önemle derecelendirilmişse\n"
          "   bu bir çelişkidir. Önemi hizala; kuşkuda YÜKSEK olana çek — ciddi bir açığı küçük göstermek\n"
          "   (az derecelendirme) en tehlikeli hatadır.\n\n"
          "3) Önem kişisel görüş değildir: CVSS gibi ortak bir ölçekle gerekçelendirilir ve rapor\n"
          "   teslimden önce ikinci bir uzmana okutulur (çapraz inceleme). Mükerrer ve tutarsızlık bu\n"
          "   adımda yakalanır.\n")
    u.yaz(lab / "OKUBENI.txt",
          f"{s['vaka']}\n\n"
          "bulgular.csv      iki testçinin derlediği ham bulgu listesi (mükerrer + tutarsızlık içerir)\n"
          "siddet_notu.txt   ekibin birleştirme ve tutarlılık kuralı\n"
          "sablon.md         birleşik bulgu şablonu\n"
          "birlesik_bulgu.md SENİN yazacağın dosya (görev 3)\n"
          "duzeltilmis.csv   SENİN üreteceğin düzeltilmiş liste (görev 5)\n")


# --- görev 1-6 detection komutları (mawk uyumlu: SUBSEP, split, for-in; gawk'a özel özellik yok) ---
_AWK_ITUR = ("awk -F';' 'NR>1{if(!(($4 SUBSEP $2) in st)){st[$4,$2]=1; tc[$4]++} "
             "if(!(($4 SUBSEP $5) in so)){so[$4,$5]=1; oc[$4]++} allt[$4]=1} "
             "END{for(k in allt) if(tc[k]>1 && oc[k]>1) print k}' bulgular.csv")
_AWK_RANK = ('BEGIN{n=split("Düşük Orta Yüksek Kritik",a," "); for(i=1;i<=n;i++) r[a[i]]=i}')


def _birlesik_yazildi(b) -> Sonuc:
    s = b.senaryo
    yol = b.lab / "birlesik_bulgu.md"
    if not yol.exists():
        return Sonuc(False, "Lab klasöründe `birlesik_bulgu.md` yok. `sablon.md`'yi kopyalayıp doldur: "
                            "`cp sablon.md birlesik_bulgu.md`.")
    alanlar = o.alan_oku(yol.read_text(encoding="utf-8", errors="replace"),
                         ["Başlık", "Önem", "Açıklama", "Kanıt", "Etki", "Çözüm"])
    eksik = [a for a in ("baslik", "onem", "aciklama", "kanit", "etki", "cozum") if a not in alanlar]
    if eksik:
        return Sonuc(False, "Şablondaki şu alanlar eksik: " + ", ".join(eksik) + ". Her alan `Alan: değer` biçiminde olmalı.",
                     yakin=True)
    for ad, deger in alanlar.items():
        if (ad != "onem" and len(deger) < 15) or deger.startswith("<") or not deger:
            return Sonuc(False, f"`{ad}` alanı boş ya da şablon metni gibi duruyor. Kendi cümlelerinle doldur.", yakin=True)
    onem = o.ascii_norm(alanlar["onem"])
    dogru = s["birlesik_sev"]
    if o.ascii_norm(dogru) not in onem or any(o.ascii_norm(x) in onem for x in ONEMLER if x != dogru):
        return Sonuc(False, f"Birleşik önem, iki kaydın yükseği olmalı: `{dogru}`. Tek bir önem derecesi yaz.", yakin=True)
    metin = " ".join(alanlar[k] for k in ("baslik", "aciklama", "kanit", "etki")).casefold()
    eksik_varlik = [v for v in s["dup_varliklar"] if v.casefold() not in metin]
    if eksik_varlik:
        return Sonuc(False, "Birleştirme tam değil: etkilenen varlıkların ikisi de geçmeli, ama şu eksik: "
                            + ", ".join(f"`{v}`" for v in eksik_varlik) + ". Mükerrer kayıtları tek bulguda topla.",
                     yakin=True)
    if len(alanlar["cozum"].split()) < 4:
        return Sonuc(False, "Çözüm çok kısa; mühendisin uygulayabileceği somut bir adım yaz (en az 4 kelime).", yakin=True)
    return Sonuc(True, "İki mükerrer kayıt tek bulguda birleşti: her iki varlık yazılı ve önem ikisinin yükseğinde. "
                       "Rapor artık bu sorunu bir kez, doğru ağırlıkta anlatıyor.")


def _satirlari_oku(metin: str) -> dict:
    """duzeltilmis.csv'yi {id: (tur, onem)} sözlüğüne çevirir."""
    sonuc = {}
    for satir in metin.splitlines()[1:]:
        p = satir.split(";")
        if len(p) >= 5 and p[0].strip():
            sonuc[p[0].strip()] = (p[3].strip(), p[4].strip())
    return sonuc


def _onem_duzeltildi(b) -> Sonuc:
    s = b.senaryo
    yol = b.lab / "duzeltilmis.csv"
    if not yol.exists():
        return Sonuc(False, "Lab klasöründe `duzeltilmis.csv` yok. Önce kopyala: `cp bulgular.csv duzeltilmis.csv`, "
                            "sonra tutarsız önemi düzelt.")
    dosya = _satirlari_oku(yol.read_text(encoding="utf-8", errors="replace"))
    orijinal = {r["id"] for r in s["satirlar"]}
    if set(dosya) != orijinal:
        return Sonuc(False, "`duzeltilmis.csv` satır kümesi değişmiş. Satır ekleme/silme değil, yalnızca tutarsız "
                            "önemi düzelt; kimlikler aynı kalsın.", yakin=True)
    tut_ids = [r["id"] for r in s["satirlar"] if r["tur"] == s["tutarsiz_tur"]]
    onemler = {o.ascii_norm(dosya[i][1]) for i in tut_ids}
    dogru = o.ascii_norm(s["dogru_sev"])
    if len(onemler) > 1:
        return Sonuc(False, f"`{s['tutarsiz_tur']}` sınıfındaki bulgular hâlâ farklı önemlerde. Aynı sınıf tek bir "
                            "önemde olmalı.", yakin=True)
    if onemler != {dogru}:
        return Sonuc(False, "Tutarlı yaptın ama önemi düşük tarafa çekmişsin. Ciddi açığı küçük göstermek riskli; "
                            f"sınıfı YÜKSEK olana (`{s['dogru_sev']}`) hizala.", yakin=True)
    return Sonuc(True, f"`{s['tutarsiz_tur']}` sınıfı artık tutarlı ve yüksek olana ({s['dogru_sev']}) hizalı. "
                       "Aynı kurala uyan rapor, müşterinin gözünde güvenilirdir.")


def coz(lab: Path, s: dict) -> dict:
    # Görev 1: mükerrer kimlikler (aynı başlık birden çok kez)
    dup_ids = o.sh("t=$(awk -F';' 'NR>1{print $2}' bulgular.csv | sort | uniq -d); "
                   "awk -F';' -v t=\"$t\" 'NR>1 && $2==t{print $1}' bulgular.csv | sort", lab).split()
    # Görev 4: tutarsız sınıf ve o sınıftaki düşük derecelendirilmiş (düzeltilecek) bulgu kimliği
    itur = o.sh(_AWK_ITUR, lab)
    uid = o.sh("itur=$(" + _AWK_ITUR + "); "
               "awk -F';' -v t=\"$itur\" '" + _AWK_RANK + " NR>1 && $4==t{print r[$5], $1}' bulgular.csv "
               "| sort -n | head -1 | cut -d' ' -f2", lab)
    # Görev 6: mükerrer birleşince kalan ayrı bulgu sayısı (ayrı başlık sayısı)
    kalan = o.sh("awk -F';' 'NR>1{print $2}' bulgular.csv | sort -u | wc -l", lab)
    # birleşik önem (mükerrerin yükseği) ve doğru önem (tutarsız sınıfın yükseği)
    bsev = o.sh("t=$(awk -F';' 'NR>1{print $2}' bulgular.csv | sort | uniq -d); "
                "awk -F';' -v t=\"$t\" '" + _AWK_RANK + " NR>1 && $2==t{print r[$5], $5}' bulgular.csv "
                "| sort -nr | head -1 | cut -d' ' -f2", lab)
    dogru = o.sh("itur=$(" + _AWK_ITUR + "); "
                 "awk -F';' -v t=\"$itur\" '" + _AWK_RANK + " NR>1 && $4==t{print r[$5], $5}' bulgular.csv "
                 "| sort -nr | head -1 | cut -d' ' -f2", lab)

    # Görev 3: mükerrerleri tek bulguda birleştir (iki varlık + yüksek önem + dolu alanlar)
    o.sh("cp sablon.md birlesik_bulgu.md", lab)
    v1, v2 = s["dup_varliklar"]
    (lab / "birlesik_bulgu.md").write_text(
        f"Başlık: {s['dup_baslik']} — iki varlıkta birden ({v1} ve {v2})\n"
        f"Önem: {bsev}\n"
        f"Açıklama: Aynı kök sorun iki ayrı varlıkta saptandı: {v1} ve {v2}. {s['dup_aciklama']}.\n"
        f"Kanıt: Her iki adreste de ({v1} ve {v2}) aynı istek yapıldı ve aynı yanıt alındı; kayıtlar ekte.\n"
        f"Etki: Saldırgan bu sorunu her iki varlıkta da kullanabilir; birleşik önem {bsev} olarak değerlendirildi.\n"
        f"Çözüm: {s['dup_cozum']}.\n", encoding="utf-8")

    # Görev 5: tutarsız önemi düzelt (düşük derecelendirilen kaydı yüksek olana çek)
    o.sh("awk -F';' -v OFS=';' -v id='" + uid + "' -v sev='" + dogru + "' "
         "'NR==1{print;next} $1==id{$5=sev} {print}' bulgular.csv > duzeltilmis.csv", lab)

    assert sorted(dup_ids) == sorted(s["dup_ids"]), (dup_ids, s["dup_ids"])
    assert itur == s["tutarsiz_tur"], (itur, s["tutarsiz_tur"])
    assert uid == s["tutarsiz_id"], (uid, s["tutarsiz_id"])
    assert bsev == s["birlesik_sev"], (bsev, s["birlesik_sev"])
    assert dogru == s["dogru_sev"], (dogru, s["dogru_sev"])
    assert kalan == str(s["kalan"]), (kalan, s["kalan"])

    cozum = {1: " ".join(dup_ids), 3: "", 4: uid, 5: "", 6: kalan}
    return o.sec_doldur(cozum, GOREVLER, lab, s)


ADIMLAR = [
    Adim("Ham bulgu listesi", """
Bir sızma testini çoğu zaman birden fazla kişi yürütür; herkes bulgularını kendi notuna yazar.
Rapordan önce bu notlar **tek listede** birleştirilir. İşte iki testçinin derlediği ham liste —
raporlanmadan önce temizlenmesi gerekiyor. Sütunlar: `id;baslik;varlik;tur;onem`. `tur`, açığın
**sınıfıdır** (aynı kök sorunu paylaşan bulgular aynı türdedir). Önce listeye bak:
""", komut="cat bulgular.csv"),
    Adim("Mükerrer: aynı sorun iki kez", """
İki kişi aynı açığı iki ayrı sunucuda bulduğunda, liste **aynı başlığı iki kez** taşır. Bu mükerrer
(tekrar) kayıttır: aslında **tek bulgudur**, iki varlıkta görülmüştür. Aynı başlıktan birden fazla
olanı bulmak için başlık sütununu sıralayıp tekrar edeni çıkar (`uniq -d` sadece tekrar eden satırı
yazar; o yüzden önce `sort` şart):
""", komut="awk -F';' 'NR>1{print $2}' bulgular.csv | sort | uniq -d", sonra="""
Çıkan başlık, iki kez girilmiş olandır. O başlığı taşıyan **kimlikler** mükerrer çifttir.
"""),
    Adim("Birleştirme kuralı", """
Mükerreri silip bir tanesini bırakmak **yanlış** olur: diğer varlık kaybolur. Doğrusu **birleştirmek**:
tek bulgu, ama etkilenen **bütün varlıkları** yaz ve önemi kayıtların **yükseğine** çek (bir varlıkta
Orta, ötekinde Düşük görülmüşse birleşik önem Orta'dır — en kötü durum esastır). Şablonu gör:
""", komut="cat sablon.md", sonra="""
`cp sablon.md birlesik_bulgu.md` ile kopyalayıp dolduracaksın: başlıkta iki varlık, tek önem, dolu
alanlar.
"""),
    Adim("Tutarsız önem", """
İkinci kusur daha sinsi: **aynı tür** (aynı sınıf) açık, iki ayrı bulguda **farklı önemle** yazılmış.
Bu, bulguları değil kayıtları birleştirmez; önemi **hizalamayı** gerektirir. Her türün hangi önemlerle
geçtiğine bak — bir tür iki farklı önemde görünüyorsa çelişki vardır:
""", komut="awk -F';' 'NR>1{print $4, $5}' bulgular.csv | sort | uniq", sonra="""
Aynı `tur` iki satırda iki ayrı önemle çıkıyorsa, o sınıf tutarsız derecelendirilmiştir. Kuşkuda
**yüksek olana** hizala: ciddi bir açığı küçük göstermek (az derecelendirme) en pahalı hatadır, çünkü
müşteri onu ertelemeye karar verir.

**Hacker gözüyle:** Saldırgan, "Düşük" etiketli ama aslında ciddi olan bulguyu sever; o bulgu
genelde en son yamalanır. Tutarlı önem, saldırganın bu boşluğunu kapatır.
"""),
    Adim("Tutarlılık = güvenilirlik", """
İki mükerrer ve bir tutarsız önem küçük görünür; ama müşteri bunu fark ettiğinde raporun **tamamına**
olan güveni sarsılır: "Bu sayıları saydılar mı, yoksa gelişigüzel mi yazdılar?" Bu yüzden ekipler önemi
kişisel görüşe değil ortak bir ölçeğe (örn. **CVSS**) bağlar ve raporu teslimden önce ikinci bir uzmana
okutur (**çapraz inceleme**). Senin bu bölümdeki işin, tam da o incelemenin yakaladığı iki hatayı
temizlemek: mükerreri birleştir, tutarsızı hizala.
"""),
]

GOREVLER = [
    Gorev("`<<dosya>>` listesinde aynı kök sorun (aynı başlık) iki ayrı varlıkta iki kez girilmiş. Bu "
          "**mükerrer çiftin** kimlikleri nelerdir? (örn. `B1 B4`)",
          Kume("mukerrer", bicim="bulgu kimlikleri (örn. B1 B4)"),
          ("Aynı **başlığı** taşıyan iki satırı ara; `tur` aynı, `varlik` farklıdır.",
           "Başlık sütununu sıralayıp tekrar edeni bul: `awk -F';' 'NR>1{print $2}' bulgular.csv | sort | uniq -d`.",
           "Tekrar eden başlığı bulduktan sonra o başlığı taşıyan satırların `id`'lerini listele."),
          puan=40, baslik="Mükerrer çift"),
    Gorev("Mükerrer iki kayıt neden **tek bulguda** birleştirilmeli (birini silmek yerine)?",
          Secmeli([
              ("Aynı kök sorun tek bulguda toplanır; mühendis bir kez okur, ama etkilenen her varlığı görür",
               "Doğru: birleştirme sorunu bir kez anlatır ama hiçbir varlığı kaybetmez; silmek diğer varlığı gizlerdi."),
              ("Mükerrer bulgular raporu uzattığı için müşteriden alınan ücret artar ve bu firmaya yarar sağlar",
               "Yanlış: rapor uzunluğu bir değer ölçüsü değildir; tekrar, değer değil gürültü üretir."),
              ("İki ayrı bulgu bırakmak açık sayısını yüksek göstererek testin daha başarılı görünmesini sağlar",
               "Yanlış: sayıyı şişirmek müşteriyi yanıltır ve fark edilince raporun güvenilirliğini düşürür."),
              ("Her varlık ayrı bir açık sayılır; aynı sorun farklı sunucularda farklı bulgulardır",
               "Yanlış: aynı kök sorun tek bulgudur; etkilenen varlıklar o bulgunun kapsamında listelenir."),
          ], dogru=0),
          ("Raporu okuyan mühendis aynı düzeltmeyi iki kez mi okumak ister?",
           "Birini silersen ne kaybolur? Diğer varlık.",
           "Doğru şık, 'tek bulguda toplanır ama her varlığı görür' diyen şık."),
          puan=30, baslik="Neden birleştirme"),
    Gorev("**Yap:** `<<dup_baslik>>` başlıklı iki mükerrer kaydı `birlesik_bulgu.md` olarak **tek bulguda** "
          "birleştir. İki varlık da (`<<dup_v1>>` ve `<<dup_v2>>`) geçsin, önem ikisinin yükseği (`<<birlesik_sev>>`) "
          "olsun, şablondaki altı alan dolu olsun. Bitince `cevap 3` yaz.",
          Durum(_birlesik_yazildi,
                cozum="`cp sablon.md birlesik_bulgu.md`; başlıkta `<<dup_v1>>` ve `<<dup_v2>>`, `Önem:` satırında "
                      "`<<birlesik_sev>>`, altı alanı kendi cümlelerinle doldur."),
          ("Şablonu kopyala, tek bulgu yaz ama etkilenen iki varlığı da açıkça geçir.",
           "Önem iki kaydın yükseği olmalı; `<<dup_v1>>` ve `<<dup_v2>>` başlıkta ya da açıklamada birlikte yazılmalı.",
           "`cp sablon.md birlesik_bulgu.md && nano birlesik_bulgu.md`; `Önem:` satırına `<<birlesik_sev>>` yaz, "
           "Açıklama ve Kanıt'ta iki varlığı da anlat."),
          puan=70, baslik="Mükerreri birleştir"),
    Gorev("Listede bir açık **sınıfı** (`tur`) iki ayrı bulguda farklı önemle derecelendirilmiş (tutarsızlık). "
          "Bu sınıfta **düşük** (hatalı) derecelendirilmiş bulgunun kimliği nedir?",
          Metin("tutarsiz_id", bicim="bulgu kimliği (örn. B3)"),
          ("Aynı `tur` değerini iki satırda ara; ikisinin `onem`'i aynı mı?",
           "Tür+önem çiftlerine bak: `awk -F';' 'NR>1{print $4, $5}' bulgular.csv | sort | uniq`. Aynı tür iki önemle çıkıyorsa o sınıf tutarsızdır.",
           "O sınıftaki iki bulgudan önemi **düşük** olanın `id`'si cevap; yüksek olan değil."),
          puan=40, baslik="Tutarsız önem"),
    Gorev("**Yap:** Tutarsız sınıfı düzelt. `bulgular.csv`'yi `duzeltilmis.csv` olarak kopyala ve o sınıftaki "
          "bulgunun önemini doğru (yüksek) olana — `<<dogru_sev>>` — çek; satır ekleme/silme. Bitince `cevap 5` yaz.",
          Durum(_onem_duzeltildi,
                cozum="`cp bulgular.csv duzeltilmis.csv`; `<<tutarsiz_id>>` satırındaki önemi `<<dogru_sev>>` yap "
                      "(aynı sınıftaki yüksek olana hizala)."),
          ("Önce `cp bulgular.csv duzeltilmis.csv`, sonra tek bir önem değerini değiştir.",
           "Kuşkuda yüksek olana hizala: düşük derecelendirilmiş kaydı sınıfın yüksek önemine (`<<dogru_sev>>`) çek.",
           "`nano duzeltilmis.csv`; `<<tutarsiz_id>>` satırının son alanını `<<dogru_sev>>` yap. Her iki kaydın "
           "önemi artık aynı olmalı."),
          puan=60, baslik="Tutarsızlığı düzelt"),
    Gorev("Mükerrer çift **tek bulguda** birleştikten sonra raporda kaç **ayrı** bulgu kalır? "
          "(aynı kök sorunun iki kaydı bir sayılır; farklı başlıklar ayrı sayılır)",
          Sayi("kalan", sik_hatalar=lambda g, beklenen, bg: (
              "Mükerreri de ayrı saymış olabilirsin; aynı başlıklı iki kayıt birleşince tek bulgudur."
              if g == str(len(bg.senaryo["satirlar"])) else None)),
          ("Toplam satır sayısından, mükerrer yüzünden fazladan girilen kaydı düş.",
           "Ayrı bulgu = **ayrı başlık** sayısı. Farklı başlıkları say: `awk -F';' 'NR>1{print $2}' bulgular.csv | sort -u | wc -l`.",
           "Aynı başlıklı iki kayıt bir bulgudur; farklı başlıkların toplamı cevap."),
          puan=30, baslik="Kalan bulgu sayısı"),
    Gorev("Neden **tutarlılık** (aynı açığa aynı önem, mükerrerin birleşik olması) raporun **güvenilirliğidir**?",
          Secmeli([
              ("Önem aynı kurala göre verilince müşteri rapora güvenir; çelişki, bütün sayıları kuşkulu kılar",
               "Doğru: tutarlılık, önemin gelişigüzel değil bir ölçüte göre verildiğini gösterir; bir çelişki tüm rapora olan güveni sarsar."),
              ("Tutarlılık yalnızca raporun daha düzenli ve derli toplu görünmesini sağlar; teknik bir etkisi yoktur",
               "Yanlış: tutarlılık kozmetik değildir; yanlış önem, yanlış önceliklendirmeye ve yamalanmayan açığa yol açar."),
              ("Aynı açığa iki farklı önem vermek, müşterinin istediğini seçmesine izin verdiği için bir esnekliktir",
               "Yanlış: bu esneklik değil hatadır; müşteri hangisine göre karar vereceğini bilemez."),
              ("Önem dereceleri zaten özneldir, bu yüzden aralarında çelişki olması beklenen ve normal bir durumdur",
               "Yanlış: önem bir ölçekle (örn. CVSS) gerekçelendirilir; öznel sanılması tam da bu hataya yol açar."),
          ], dogru=0),
          ("Müşteri bir çelişki görürse raporun geri kalanına nasıl bakar?",
           "Önem gelişigüzel mi, yoksa bir kurala mı dayanıyor — tutarlılık bunu gösterir.",
           "Doğru şık, çelişkinin 'bütün sayıları kuşkulu kıldığını' söyleyen şık."),
          puan=20, baslik="Tutarlılık neden güven"),
]


def _kapanis():
    return """
Bir rapor, bulguları kadar **düzenine** de güvenilir. Mükerrer kayıt aynı sorunu iki kez sayar ve bir
varlığı silinince kaybeder; tutarsız önem ise ciddi bir açığı "Düşük" gösterip ertelenmesine yol açar.
İkisi de teknik bir hata değil, bir **kalite** hatasıdır — ama müşteri fark ettiğinde raporun bütününe
olan güveni gider. Saldırgan gözüyle: yanlış "Düşük" etiketli bir bulgu, en son yamalanan ve en uzun
açık kalan kapıdır. Mükerreri birleştirmek (bütün varlıkları yaz, önemi yükseğe çek) ve aynı sınıfa aynı
önemi vermek, hem raporu dürüst tutar hem o kapıyı zamanında kapattırır. Alışkanlık: teslimden önce
listeyi tür ve başlığa göre bir kez tara.
"""


SEVIYE = Seviye(
    kimlik="c27b02",
    cilt=27,
    bolum=2,
    baslik="Mükerrer ve Tutarlılık",
    on_kosul=("c27b01",),
    brifing="""
<<sahne>> <<kisi>> raporu bekliyor, ama Selin önce listeyi senin temizlemeni istiyor.

"Bu <<dosya>> iki kişinin notlarından birleşti," diyor Selin. "İki sorun var. Birincisi: aynı açık iki
sunucuda ayrı ayrı girilmiş — bu **mükerrer**, tek bulguda toplanmalı, ama ikisi de görünmeli.
İkincisi: aynı tür açığa iki ayrı önem verilmiş — bu **tutarsızlık**, hizalanmalı."

Mert ekliyor: "Birini silip geçme; diğer varlık kaybolur. Birleştir." Deniz de uyarıyor: "Önemi aşağı
çekip tutarlı yapma — ciddi açığı küçük gösterirsen müşteri onu en sona bırakır."
""",
    adimlar=ADIMLAR,
    gorevler=GOREVLER,
    uret=uret,
    yaz=yaz,
    coz=coz,
    kapanis=_kapanis(),
    gercek_hayat="""
- **Önem kişisel görüş değildir:** Ekipler bulguları CVSS (Common Vulnerability Scoring System) gibi
  ortak bir ölçekle derecelendirir; böylece aynı açık iki testçide aynı önemi alır. Tutarsız önem,
  çoğu zaman bu ölçeğin uygulanmadığının işaretidir.
- **Rapor QA'i bir adımdır:** PTES ve OWASP'ın test/raporlama kılavuzlarında rapor; yönetici özeti,
  kapsam/metodoloji, bulgular ve öneriler bölümlerinden oluşur. Teslimden önce bulgular ikinci bir
  uzmanca gözden geçirilir (çapraz inceleme); mükerrer kayıtlar ve tutarsız önem tam da bu adımda
  yakalanır.
- **Tespit ve önleme:** Mükerrer ve tutarsızlığı önlemek için bulgu şablonu zorunluluğu, önemin
  hesaplanabilir (ölçeğe dayalı) olması ve teslim öncesi tür/başlık bazında bir tarama kullanılır;
  bu, belirsiz veya çelişkili bir bulgunun müşteriye ulaşmasını engeller.
""",
    sure_hedef_dk=30,
)
