"""Cilt 16 · Bölüm 5 — Deepfake ve Acil Transfer: Sese Değil Sürece Güven.

Beceri: yapay zekâyla klonlanmış ses ya da sahte görüntülü görüşmeyle gelen "acil transfer" olayını kayıtlardan
çözmek: rehberde olmayan arayan numara, onu izleyen doğrulamasız ödeme talebi, benzer (taklit) alan adından gelen
baskı dolu takip e-postası; sonra ödeme politikasını düzeltmek (çift onay, kayıtlı numaradan geri arama, yeni IBAN
bekleme süresi, baskı kelimesi alarmı).

Vakalar: Kuzgun Lojistik (sahte CFO sesi), Medora Sağlık (deepfake görüntülü toplantı), Atölye Kahve (klonlanmış
tedarikçi sesi ve "IBAN'ımız değişti"). Ses ya da görüntü dosyası YOKTUR; yalnızca kurgusal metin kayıtları vardır.
Telefonlar (+90 555 0..) ve IBAN'lar (TR00..) kurgusal ve geçersizdir; alan adları `.lab`.
Bu modül veri üretecini de barındırır; Olay Masası `olay_deepfake` aynı üreteci kullanır.
"""
from __future__ import annotations

import json
import random
from datetime import timedelta
from pathlib import Path

from hy.motor.kontrol import Durum, Metin, Sayi, Secmeli, Sonuc
from hy.motor.seviye import Adim, Gorev, Seviye
from hy.ortak import uretec as u
from hy.seviyeler.c16_sosyal.b02_phishing_tani import taklit_alan
from hy.seviyeler.c16_sosyal.ortak import sec_doldur, sh

BASKI_ISARETLERI = ["acil", "gizli", "kimseye", "bugün", "onay beklemeden", "hemen"]
ESKI_ESIK = 5000000
NOTLAR = ["haftalık planlama", "fatura sorusu", "toplantı saati teyidi", "rapor hatırlatma", "teslimat durumu",
          "bütçe sorusu", "kısa bilgi", "evrak takibi"]

VAKALAR = [
    {
        "kod": "kuzgun", "ad": "Kuzgun Lojistik", "sektor": "lojistik", "alan": "kuzgun.lab", "on_ek": "KZ",
        "sahteler": ["Levent Aydın", "Nermin Tuna", "Sinan Ergül"], "unvan": "Finans Direktörü (CFO)",
        "yerel": "cfo", "kanal": "ses", "kanal_ad": "telefonda",
        "rehber": [("Rıza Karaca", "Genel Müdür"), ("Feride Okay", "Satın Alma Müdürü"), ("Tamer Gül", "Depo Müdürü"),
                   ("Cengiz Ova", "Marmara Yedek Parça satış"), ("Gülay Sezer", "Hukuk Müşaviri")],
        "taklit_kaynak": "kuzgun.lab", "kurban": None,
        "alici": "Marmara Yedek Parça (yeni hesap)", "tutar": (350_000, 950_000), "esik": 100_000,
        "konu": "Acil: Marmara Yedek Parça ödemesi", "gecikme": "gecikirse yarınki sevkiyat durur",
        "sahte_not": "CFO sesi; toplantıdayım dedi; tedarikçi ödemesi istendi",
        "sahne": "**Kuzgun Lojistik** (lojistik) aradı. Muhasebeden **{kurban}**, telefonda kendini CFO **{kisi}** "
                 "olarak tanıtan ve sesi birebir ona benzeyen biriyle konuştu: aynı vurgu, aynı esprili giriş. "
                 "Yarım saat sonra 'acil tedarikçi ödemesi' bankadan çıktı. Ertesi sabah gerçek CFO: \"Ben dün "
                 "kimseyi aramadım.\"",
        "mesru": [
            ("Feride Okay", "satinalma@kuzgun.lab", "Haftalık sevkiyat özeti",
             ["Merhaba,", "Bugün 14 araç yola çıktı; 2 araç bakımda.", "Ayrıntılı tablo cuma günü paylaşılacak.",
              "Feride"]),
            ("Cengiz Ova", "satis@marmarayedek.lab", "Fatura hatırlatma",
             ["Merhaba,", "MY-2291 numaralı faturanın vadesi 30 gündür.",
              "Ödemeyi her zamanki hesabımıza yapabilirsiniz: {eski_iban}", "Cengiz Ova"]),
            ("İnsan Kaynakları", "ik@kuzgun.lab", "Eğitim duyurusu",
             ["Herkese merhaba,", "Bilgi güvenliği eğitimi bugün 15:30'da B salonunda.", "Katılım zorunludur.",
              "İK"]),
        ],
    },
    {
        "kod": "medora", "ad": "Medora Sağlık", "sektor": "hastane", "alan": "medora.lab", "on_ek": "MD",
        "sahteler": ["Dr. Orhan Akyol", "Dr. Selma Uçar", "Dr. Nevzat Tan"], "unvan": "Genel Müdür",
        "yerel": "genelmudur", "kanal": "video", "kanal_ad": "görüntülü toplantıda",
        "rehber": [("Kaya Bilgin", "Mali İşler Direktörü"), ("Sevim Arı", "Hukuk Müşaviri"),
                   ("Dr. Aslı Kaya", "Bilgi İşlem Sorumlusu"), ("Pelin Er", "Satın Alma Uzmanı"),
                   ("Ozan Tuna", "Tuna Medikal satış")],
        "taklit_kaynak": "medora.lab", "kurban": None,
        "alici": "Kuzey Danışmanlık emanet hesabı", "tutar": (1_200_000, 2_900_000), "esik": 100_000,
        "konu": "Gizli: satın alma kaparosu", "gecikme": "gecikirse anlaşma başka bir alıcıya gider",
        "sahte_not": "görüntülü; GM ve iki yönetici ekranda; satın alma kaparosu istendi",
        "sahne": "**Medora Sağlık** (hastane) yönetiminde panik var. Mali işlerden **{kurban}**, görüntülü bir "
                 "toplantıda Genel Müdür **{kisi}** ve iki yöneticiyi ekranda gördü; 'gizli bir satın alma için "
                 "kaparo (ön ödeme)' istendi ve para gönderildi. Sonradan anlaşıldı: ekrandaki herkes **deepfake** "
                 "idi. Gerçek Genel Müdür o saatte yeni servisin açılışındaydı.",
        "mesru": [
            ("Pelin Er", "satinalma@medora.lab", "Sarf malzemesi siparişi",
             ["Merhaba,", "Laboratuvar sarf malzemesi siparişi bugün teslim alındı.", "Faturası muhasebeye iletildi.",
              "Pelin"]),
            ("Ozan Tuna", "satis@tunamedikal.lab", "Fatura hatırlatma",
             ["Merhaba,", "TM-1187 numaralı faturanın vadesi yaklaşıyor.",
              "Ödemeyi bilinen hesabımıza yapabilirsiniz: {eski_iban}", "Ozan Tuna"]),
            ("Yönetim Sekreterliği", "sekreterya@medora.lab", "Yönetim kurulu toplantısı",
             ["Değerli yöneticiler,", "Aylık toplantının gündemi bugün akşam paylaşılacak.",
              "Toplantı perşembe 10:00'da.", "Sekreterya"]),
        ],
    },
    {
        "kod": "atolye", "ad": "Atölye Kahve", "sektor": "küçük işletme (kafe)", "alan": "atolye.lab", "on_ek": "AK",
        "sahteler": ["Erol Demirci", "Nihat Usta", "Kadir Bölük"], "unvan": "Anadolu Çekirdek satış sorumlusu",
        "yerel": "satis", "kanal": "ses", "kanal_ad": "telefonda",
        "rehber": [("Sevgi Kaya", "Muhasebeci"), ("Orhan Süt", "Süt tedarikçisi"), ("Nuri Bey", "Dükkân sahibi (kira)"),
                   ("Gönül Pasta", "Tatlı tedarikçisi")],
        "taklit_kaynak": "anadolucekirdek.lab", "kurban": "berk",
        "alici": "Anadolu Çekirdek (yeni hesap)", "tutar": (28_000, 85_000), "esik": 20_000,
        "konu": "Acil: yeni banka hesabımız", "gecikme": "gecikirse bu hafta çekirdek gönderemeyiz",
        "sahte_not": "tedarikçi sesi; bankamız değişti dedi; yeni IBAN verdi",
        "sahne": "**Atölye Kahve**'nin sahibi Berk telefonda: \"Çekirdek tedarikçim **{kisi}** aradı, sesi aynen "
                 "oydu. 'Bankamızı değiştirdik, bu ayın faturasını yeni IBAN'a yatır' dedi; ödeme yapıldı. Bugün "
                 "gerçek tedarikçi 'ödemeniz gelmedi' diye arayınca anladım. Küçük bir kafeyiz, bu para bizim için "
                 "çok büyük.\"",
        "mesru": [
            ("Orhan Süt", "siparis@sutdiyari.lab", "Teslimat saati",
             ["Merhaba Berk Bey,", "Yarınki süt teslimatı bugün olduğu gibi 07:30'da.", "İyi çalışmalar.",
              "Orhan"]),
            ("{kisi}", "satis@anadolucekirdek.lab", "Aylık fatura",
             ["Merhaba,", "Bu ayın çekirdek faturası ektedir.",
              "Ödemeyi her zamanki hesabımıza yapabilirsiniz: {eski_iban}", "{kisi}"]),
            ("Sevgi Kaya", "sevgi@atolye.lab", "KDV hatırlatma",
             ["Berk Bey merhaba,", "Bugün akşama kadar fiş ve faturaları bana iletir misiniz?",
              "Beyanname için gerekli.", "Sevgi"]),
        ],
    },
]


def _vaka(kod: str) -> dict:
    return next(v for v in VAKALAR if v["kod"] == kod)


def _numara(r: random.Random) -> str:
    return f"+90 555 0{r.randint(10, 99)} {r.randint(10, 99)} {r.randint(10, 99)}"


def _iban(r: random.Random) -> str:
    return "TR00" + "".join(str(r.randint(0, 9)) for _ in range(22))


def numara_bicimleri(n: str) -> list:
    """'+90 555 012 34 56' için oyuncunun yazabileceği yaygın biçimler."""
    rakam = "".join(c for c in n if c.isdigit())          # 905550123456
    yerel = rakam[2:]                                      # 5550123456
    return [n, "+" + rakam, rakam, "0" + yerel, yerel, f"0{yerel[:3]} {yerel[3:6]} {yerel[6:8]} {yerel[8:]}",
            n.replace(" ", "-")]


def _baski_satir_sayisi(metin: str) -> int:
    return sum(1 for s in metin.splitlines() if any(m in s.lower() for m in BASKI_ISARETLERI))


# ----------------------------------------------------------------------------- veri üreteci


def _kur(v: dict, alt: int) -> dict:
    """Saf ve deterministik: aynı (vaka, alt) her zaman aynı dosyaları ve cevapları üretir."""
    r = random.Random(alt)
    kisi = r.choice(v["sahteler"])
    personel = u.isimler(r, 7, haric={"berk", "selin", "deniz"})
    kurban = v["kurban"] or personel.pop()
    onaylayan = personel.pop()
    diger = personel                                    # 5 kişi: talep açan / onaylayan havuzu
    onaycilar = [onaylayan] + diger[:2]

    rehber_kisiler = [(kisi, v["unvan"])] + list(v["rehber"])
    numaralar = u.benzersiz(r, _numara, len(rehber_kisiler) + 2)
    rehber = {ad: numaralar[i] for i, (ad, _) in enumerate(rehber_kisiler)}
    sahte_no = numaralar[-1]
    t0 = u.gun(r) + timedelta(hours=9)

    # --- çağrı kayıtları
    cagri = []   # (zaman, numara, gorunen, aranan, kanal, sure, not)
    t_gercek = t0 + timedelta(minutes=r.randint(5, 50), seconds=r.randint(0, 59))
    cagri.append((t_gercek, rehber[kisi], kisi, kurban, "ses", r.randint(40, 200), r.choice(NOTLAR)))
    t_sahte = t0 + timedelta(minutes=r.randint(70, 330), seconds=r.randint(0, 59))
    cagri.append((t_sahte, sahte_no, kisi, kurban, v["kanal"], r.randint(150, 480), v["sahte_not"]))
    for ad, _ in r.sample(v["rehber"], len(v["rehber"])) + r.sample(v["rehber"], 3):
        t = t0 + timedelta(minutes=r.randint(0, 470), seconds=r.randint(0, 59))
        kanal = "video" if r.random() < 0.2 else "ses"
        cagri.append((t, rehber[ad], ad, r.choice(diger + [kurban]), kanal, r.randint(30, 600), r.choice(NOTLAR)))
    cagri.sort(key=lambda c: c[0])
    cagri_csv = "zaman,arayan_numara,gorunen_ad,aranan,kanal,sure_sn,not\n" + "".join(
        f"{t:%Y-%m-%d %H:%M:%S},{n},{g},{a},{k},{s},{no}\n" for t, n, g, a, k, s, no in cagri)
    rehber_csv = "ad,unvan,kayitli_numara\n" + "".join(f"{ad},{un},{rehber[ad]}\n" for ad, un in rehber_kisiler)

    # --- ödeme talepleri
    eski_iban, *diger_ibanlar = [_iban(r) for _ in range(5)]
    sahte_iban = _iban(r)
    lo, hi = v["tutar"]
    sahte_tutar = r.randint(lo // 10, hi // 10) * 10
    talepler = []   # (zaman, talep_eden, onaylayan, tutar, iban, yeni, geri, durum)
    t_talep = t_sahte + timedelta(minutes=r.randint(8, 25))
    talepler.append((t_talep, kurban, onaylayan, sahte_tutar, sahte_iban, "evet", "hayir", "odendi"))
    rutin_ibanlar = [eski_iban] + diger_ibanlar[:3]
    for iban in rutin_ibanlar:
        t = t0 + timedelta(minutes=r.randint(0, 470))
        talepler.append((t, r.choice(diger), r.choice(onaycilar), r.randint(lo // 40, hi // 4),
                         iban, "hayir", r.choice(["hayir", "hayir", "evet"]), "odendi"))
    t = t0 + timedelta(minutes=r.randint(0, 470))
    talepler.append((t, r.choice(diger), r.choice(diger[:2]), r.randint(lo // 40, lo // 4), diger_ibanlar[3],
                     "evet", "evet", r.choice(["odendi", "beklemede"])))
    talepler.sort(key=lambda x: x[0])
    sira0 = r.randint(100, 700)
    satirlar = []
    talep_no = ""
    for i, (t, te, on, tu, ib, ye, ge, du) in enumerate(talepler):
        no = f"{v['on_ek']}-{t:%Y%m%d}-{sira0 + i:03d}"
        if ib == sahte_iban:
            talep_no = no
        satirlar.append(f"{no},{t:%Y-%m-%d %H:%M},{te},{on},{tu},{ib},{ye},{ge},{du}\n")
    odeme_csv = ("talep_no,zaman,talep_eden,onaylayan,tutar,alici_iban,yeni_alici,geri_arama_yapildi,durum\n"
                 + "".join(satirlar))

    # --- e-postalar: 1 sahte takip e-postası + 3 meşru
    taklit = taklit_alan(v["taklit_kaynak"], r)
    kime = f"{kurban}@{v['alan']}"
    tek = ["Ödemenin bugün mesai bitmeden çıkması gerekiyor.",
           "Lütfen hemen işleme al; şu an toplantıdayım, arama yapma.",
           "Normal onay beklemeden gönder; sorumluluk bende.",
           f"Durum acil: {v['gecikme']}."]
    secilen = r.sample(tek, r.randint(2, 4))
    govde = [f"Merhaba {kurban},", f"Az önce {v['kanal_ad']} konuştuğumuz konu için yazıyorum."]
    govde += secilen[:1] + ["Konu gizli; şimdilik kimseye söyleme."] + secilen[1:]
    govde += [f"Alıcı: {v['alici']}", f"IBAN: {sahte_iban}", f"Tutar: {sahte_tutar} TL",
              f"Teyit gerekirse beni bu numaradan ara: {sahte_no}", kisi]
    t_ep = t_sahte + timedelta(minutes=r.randint(2, 6))
    sahte_ep = (f"Kimden: {kisi} <{v['yerel']}@{taklit}>\nKime: {kime}\nTarih: {t_ep:%Y-%m-%d %H:%M}\n"
                f"Konu: {v['konu']}\n\n" + "\n".join(govde) + "\n")
    epostalar = [sahte_ep]
    for ad, adres, konu, govde_m in v["mesru"]:
        t = t0 + timedelta(minutes=r.randint(0, 470))
        ad = ad.replace("{kisi}", kisi)
        metin = "\n".join(s.replace("{eski_iban}", eski_iban).replace("{kisi}", kisi) for s in govde_m)
        epostalar.append(f"Kimden: {ad} <{adres}>\nKime: {kime}\nTarih: {t:%Y-%m-%d %H:%M}\nKonu: {konu}\n\n"
                         f"{metin}\n")
    sira = list(range(4))
    r.shuffle(sira)
    dosyalar = {f"posta_{i + 1}.txt": epostalar[j] for i, j in enumerate(sira)}
    sahte_dosya = next(ad for ad, m in dosyalar.items() if m is sahte_ep)

    politika = {"kurum": v["ad"], "cift_onay_etkin": False, "cift_onay_esigi_tl": ESKI_ESIK,
                "geri_arama_zorunlu": False, "geri_arama_numarasi": "arayan_numara",
                "yeni_iban_bekleme_saat": 0, "baski_kelimesi_alarmi": False}

    cevaplar = {
        "numara": numara_bicimleri(sahte_no),
        "talep": talep_no,
        "onaylayan": onaylayan,
        "tutar": sahte_tutar,
        "alan": taklit,
        "baski": _baski_satir_sayisi(sahte_ep),
    }
    return {"cagri": cagri_csv, "rehber": rehber_csv, "odeme": odeme_csv, "epostalar": dosyalar,
            "politika": json.dumps(politika, indent=2, ensure_ascii=False) + "\n", "cevaplar": cevaplar,
            "kisi": kisi, "kurban": kurban, "gercek_no": rehber[kisi], "sahte_dosya": sahte_dosya,
            "mesru_baski": sum(_baski_satir_sayisi(m) for m in epostalar[1:])}


def deepfake_uret(rng: random.Random) -> dict:
    v = rng.choice(VAKALAR)
    alt = rng.getrandbits(48)
    k = _kur(v, alt)
    return {
        "vaka": f"{v['ad']} ({v['sektor']}) — {'deepfake görüntülü toplantı' if v['kanal'] == 'video' else 'klonlanmış ses'}",
        "metin": {"musteri": v["ad"], "sektor": v["sektor"], "kisi": k["kisi"], "kurban": k["kurban"],
                  "alan": v["alan"], "esik": f"{v['esik']:,}".replace(",", "."), "esik_ham": str(v["esik"]),
                  "sahne": v["sahne"].format(kurban=k["kurban"], kisi=k["kisi"])},
        "cevaplar": k["cevaplar"],
        "_vk": v["kod"],
        "_alt": alt,            # motor `_tohum`'u ezer; alt-tohum burada, ayrı anahtarda
        "_esik": v["esik"],
    }


def _k(s: dict) -> dict:
    return _kur(_vaka(s["_vk"]), s["_alt"])


def deepfake_yaz(lab: Path, s: dict) -> None:
    v, k = _vaka(s["_vk"]), _k(s)
    u.yaz(lab / "OKUBENI.txt",
          f"{v['ad']} — şüpheli 'acil transfer' olayı. Hepsi KURGUSALDIR; ses ya da görüntü kaydı yok,\n"
          "yalnızca kayıtların metin özeti var. Telefonlar (+90 555 0..) ve IBAN'lar (TR00..) geçersizdir.\n\n"
          "rehber.csv            : KAYITLI numaralar (ad,unvan,kayitli_numara)\n"
          "cagri_kayitlari.csv   : zaman,arayan_numara,gorunen_ad,aranan,kanal,sure_sn,not\n"
          "                        gorunen_ad = ekranda görünen ad; arayan bunu kendisi ayarlayabilir\n"
          "odeme_talepleri.csv   : talep_no,zaman,talep_eden,onaylayan,tutar,alici_iban,yeni_alici,\n"
          "                        geri_arama_yapildi,durum\n"
          "eposta/               : o günün kısa e-postaları (Kimden/Kime/Tarih/Konu, boş satır, gövde)\n"
          "baski_isaretleri.txt  : baskı işaretleri, her satırda bir tane\n"
          "odeme_politikasi.json : ödeme onay politikası (düzeltilecek)\n\n"
          f"Baskı işaretleri: {', '.join(BASKI_ISARETLERI)}\n"
          "Sayım kuralı: büyük/küçük harf fark etmez; başlıklar dahil, içinde en az bir işaret geçen\n"
          "her SATIR 1 sayılır (aynı satırda iki işaret olsa da 1).\n\n"
          "odeme_politikasi.json alanları:\n"
          "  cift_onay_etkin         true/false  eşiğin üstündeki ödemeye ikinci kişinin onayı\n"
          "  cift_onay_esigi_tl      sayı (TL)\n"
          "  geri_arama_zorunlu      true/false  ödemeden önce talep sahibini geri arama\n"
          "  geri_arama_numarasi     \"arayan_numara\" | \"e_postadaki_numara\" | \"kayitli_numara\"\n"
          "  yeni_iban_bekleme_saat  sayı (saat)  yeni alıcı IBAN'ına ilk ödemeden önce bekleme\n"
          "  baski_kelimesi_alarmi   true/false  talepte baskı işareti varsa alarm\n")
    u.yaz(lab / "rehber.csv", k["rehber"])
    u.yaz(lab / "cagri_kayitlari.csv", k["cagri"])
    u.yaz(lab / "odeme_talepleri.csv", k["odeme"])
    u.yaz(lab / "baski_isaretleri.txt", "\n".join(BASKI_ISARETLERI) + "\n")
    u.yaz(lab / "odeme_politikasi.json", k["politika"])
    for ad, metin in k["epostalar"].items():
        u.yaz(lab / "eposta" / ad, metin)


# ----------------------------------------------------------------------------- test çözücüsü

SUPHELI = "awk -F, '$7==\"evet\" && $8==\"hayir\"' odeme_talepleri.csv"


def deepfake_coz(lab: Path) -> dict:
    numara = sh("grep -v -F -f <(tail -n +2 rehber.csv | cut -d, -f3) cagri_kayitlari.csv | tail -n +2 "
                "| cut -d, -f2 | head -1", lab)
    talep = sh(SUPHELI + " | cut -d, -f1", lab)
    onaylayan = sh(SUPHELI + " | cut -d, -f4", lab)
    tutar = sh(SUPHELI + " | cut -d, -f5", lab)
    dosya = f"$(grep -l \"$({SUPHELI} | cut -d, -f6)\" eposta/*)"
    alan = sh(f"grep '^Kimden:' {dosya} | grep -o '@[^>]*' | cut -c2-", lab)
    baski = sh(f"grep -i -c -f baski_isaretleri.txt {dosya}", lab)
    return {"numara": numara, "talep": talep, "onaylayan": onaylayan, "tutar": tutar, "alan": alan, "baski": baski}


def politika_duzelt(lab: Path, esik: int) -> None:
    sh("python3 -c 'import json,sys; p=json.load(open(\"odeme_politikasi.json\")); "
       f"p.update(cift_onay_etkin=True, cift_onay_esigi_tl={esik}, geri_arama_zorunlu=True, "
       "geri_arama_numarasi=\"kayitli_numara\", yeni_iban_bekleme_saat=24, baski_kelimesi_alarmi=True); "
       "json.dump(p, open(\"odeme_politikasi.json\", \"w\"), indent=2, ensure_ascii=False)'", lab)


def coz(lab: Path, s: dict) -> dict:
    c = deepfake_coz(lab)
    politika_duzelt(lab, s["_esik"])
    cozum = {1: c["numara"], 2: c["talep"], 3: c["onaylayan"], 4: c["alan"], 5: c["baski"], 6: ""}
    return sec_doldur(cozum, GOREVLER, lab, s)


# ----------------------------------------------------------------------------- kontroller ve sık hatalar


def _sayi_mi(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def politika_kontrol(b) -> Sonuc:
    yol = b.lab / "odeme_politikasi.json"
    try:
        p = json.loads(yol.read_text(encoding="utf-8"))
    except OSError:
        return Sonuc(False, "odeme_politikasi.json bulunamadı. Silindiyse lab'ı yeniden kur.")
    except ValueError:
        return Sonuc(False, "Dosya geçerli JSON değil (eksik virgül ya da tırnak olabilir). "
                            "`python3 -m json.tool odeme_politikasi.json` hatanın yerini gösterir.")
    esik_max = b.senaryo["_esik"]
    if p.get("cift_onay_etkin") is not True:
        return Sonuc(False, "Çift onay hâlâ kapalı: `cift_onay_etkin` değeri `true` olmalı (tırnaksız).", yakin=True)
    esik = p.get("cift_onay_esigi_tl")
    if not _sayi_mi(esik) or esik < 0:
        return Sonuc(False, "`cift_onay_esigi_tl` tırnaksız, sıfır ya da pozitif bir sayı olmalı.", yakin=True)
    if esik > esik_max:
        return Sonuc(False, f"Çift onay eşiği çok yüksek ({esik} TL). Sahte talep bu tutarın altında kalırsa yine tek "
                            f"kişinin onayıyla çıkar; en fazla {esik_max} TL olmalı.", yakin=True)
    if p.get("geri_arama_zorunlu") is not True:
        return Sonuc(False, "Geri arama hâlâ isteğe bağlı: `geri_arama_zorunlu` `true` olmalı.", yakin=True)
    kaynak = p.get("geri_arama_numarasi")
    if kaynak == "arayan_numara":
        return Sonuc(False, "Sık hata: `arayan_numara`yı geri aramak, **saldırganı** geri aramaktır. Başka kanaldan "
                            "doğrulama, önceden bilinen numarayla yapılır: `kayitli_numara`.", yakin=True)
    if kaynak == "e_postadaki_numara":
        return Sonuc(False, "E-postadaki numarayı da saldırgan yazdı; geri arama onu bulur. Rehberdeki "
                            "`kayitli_numara` kullanılmalı.", yakin=True)
    if kaynak != "kayitli_numara":
        return Sonuc(False, "`geri_arama_numarasi` şu üç değerden biri olmalı: arayan_numara, e_postadaki_numara, "
                            "kayitli_numara. Doğrusu hangisi?", yakin=True)
    bekleme = p.get("yeni_iban_bekleme_saat")
    if not _sayi_mi(bekleme) or bekleme < 24:
        return Sonuc(False, "Yeni IBAN'a ilk ödemeden önce en az 24 saat beklenmeli (`yeni_iban_bekleme_saat`). "
                            "Bekleme, aciliyet baskısını kırar ve doğrulamaya zaman açar.", yakin=True)
    if p.get("baski_kelimesi_alarmi") is not True:
        return Sonuc(False, "`baski_kelimesi_alarmi` hâlâ kapalı; 'acil', 'gizli', 'onay beklemeden' gibi işaretler "
                            "alarm üretmeli.", yakin=True)
    return Sonuc(True, "Politika artık sese değil sürece güveniyor: eşik üstüne çift onay, kayıtlı numaradan geri "
                       "arama, yeni IBAN'a bekleme süresi ve baskı alarmı.")


def numara_hata(g, beklenen, b):
    k = _k(b.senaryo)
    if g in {x.casefold() for x in numara_bicimleri(k["gercek_no"])}:
        return "Bu numara rehberde kayıtlı, gerçek kişinin numarası. Aranan, rehberde OLMAYAN numara."
    if g.casefold() == k["kisi"].casefold():
        return "Bu ekranda görünen ad; ad taklit edilebilir. Numarayı (2. sütun) yaz."
    return None


def talep_hata(g, beklenen, b):
    if g.isdigit():
        return "Talep numarasını tamamıyla yaz (ilk sütun, örn. `XX-YYYYAAGG-NNN`)."
    return None


def onaylayan_hata(g, beklenen, b):
    k = _k(b.senaryo)
    if g == k["kurban"]:
        return "Bu kişi talebi **açan** (3. sütun, `talep_eden`). Onaylayan 4. sütunda."
    return None


def alan_hata(g, beklenen, b):
    v = _vaka(b.senaryo["_vk"])
    if "@" in g:
        return "Adresin tamamı değil, yalnızca `@` işaretinden sonraki alan adı isteniyor."
    if g in (v["alan"], v["taklit_kaynak"]):
        return "Bu gerçek (meşru) alan adı. Harf harf karşılaştır: sahte olan ona çok benzeyen başka bir alan adı."
    return None


def baski_hata(g, beklenen, b):
    n = int(g)
    mesru = _k(b.senaryo)["mesru_baski"]
    if n == beklenen + 1:
        return ("Bir satırda iki işaret var ('gizli' ve 'kimseye'); kural satır sayar, işaret değil. "
                "`grep -o` yerine `grep -c` kullan.")
    if n == beklenen + mesru:
        return "Diğer e-postaları da saymışsın; yalnızca sahte takip e-postasının dosyasını say."
    if n == beklenen - 1:
        return "Bir satırı atlamış olabilirsin: `Konu:` başlığı da sayılır."
    return None


# ----------------------------------------------------------------------------- eğitim adımları

ADIMLAR = [
    Adim("Ses ve görüntü artık kanıt değil", """
**Deepfake** (derin sahte), yapay zekâyla üretilmiş sahte ses ya da görüntüdür. **Ses klonlama** ise birinin kısa
bir ses kaydından (toplantı videosu, röportaj, sesli mesaj) onun sesiyle konuşan bir model üretmektir. Sonuç:
"sesi birebir CFO'ydu" ya da "görüntüde genel müdürü gördüm" artık bir doğrulama sayılmaz.

Aynı numara ailede de oynanır: "Anne, telefonum bozuldu, bu numaradan arıyorum, acil para lazım." Ses tanıdık,
hikâye panik yaratıyor, numara yeni.

Savunma kulakta değil **süreçte**: talebi **başka kanaldan doğrulamak** (out-of-band doğrulama: önceden bilinen
numaradan geri aramak), eşik üstüne **çift onay**, yeni IBAN'a **bekleme süresi** ve baskı işaretlerine alarm.
Dosyaları tanı:
""", komut="cat OKUBENI.txt"),
    Adim("Rehber: güvenilen tek numara listesi", """
`rehber.csv`, kurumun önceden kaydettiği numaralardır. Doğrulama için aranacak numara **buradan** alınır; arayanın
söylediği ya da e-postada yazan numaradan değil:
""", komut="cat rehber.csv"),
    Adim("Çağrı kayıtları", """
Her satır bir çağrıdır. `gorunen_ad` ekranda görünen addır; arayan bunu kendisi ayarlayabilir. Numara da taklit
edilebilir (caller ID spoofing, arayan numara sahteciliği); yani numara rehberle uyuşsa bile tek başına kanıt
değildir. Ama uyuşmuyorsa alarm zili kesin çalmalı:
""", komut="head -6 cagri_kayitlari.csv"),
    Adim("Kayıtlı numaraları ayrı bir dosyaya almak", """
`cut -d, -f3` virgülle ayrılmış satırların üçüncü sütununu verir. `>` çıktıyı ekrana değil bir dosyaya yazar:
""", komut="cut -d, -f3 rehber.csv > kayitli.txt", sonra="""
Ekrana bir şey basılmadı; numaralar `kayitli.txt` dosyasına yazıldı. `cat kayitli.txt` ile bakabilirsin.
"""),
    Adim("Rehberde olmayan arayanlar", """
`grep -f dosya` desenleri bir dosyadan okur; `-F` desenleri düz metin sayar (`+` gibi işaretler özel anlam
taşımasın); `-v` eşleşmeyenleri gösterir. Yani: "kayıtlı numaraların hiçbirini içermeyen satırlar":
""", komut="grep -v -F -f kayitli.txt cagri_kayitlari.csv", sonra="""
İlk satır sütun başlığıdır. Altındaki satıra dikkat: ekranda tanıdık bir ad, ama numara rehberde yok.

**Hacker gözüyle:** Saldırgan için en ucuz parça sestir; en pahalısı, kurumun kayıtlı numarasına gelen geri
aramayı yakalamaktır. Bu yüzden geri arama savunmanın belkemiğidir.
"""),
    Adim("Doğrulamasız yeni alıcı", """
Ödeme tablosunda iki sütun önemli: `yeni_alici` (7. sütun: bu IBAN'a ilk kez mi ödeniyor?) ve
`geri_arama_yapildi` (8. sütun). Yeni alıcı + geri arama yok = en riskli birleşim. `awk` ile ikisini birden süz:
""", komut="awk -F, '$7==\"evet\" && $8==\"hayir\"' odeme_talepleri.csv", sonra="""
Talep numarası 1., talep eden 3., onaylayan 4., IBAN 6. sütundadır. Zamanı sahte çağrının hemen sonrası mı?
"""),
    Adim("E-postaların göndericileri", """
Sahte çağrıyı çoğu zaman bir "takip e-postası" izler: IBAN ve tutar yazılı gelir ki talep "belgeli" görünsün.
Bütün e-postaların `Kimden:` satırlarına bak; `-H` dosya adını da yazar:
""", komut="grep -H '^Kimden:' eposta/*", sonra="""
Alan adlarını harf harf oku: biri tanıdık bir adın taklidi olabilir. Şüpheli talepteki IBAN'ı `grep -l <IBAN>
eposta/*` ile arayarak hangi e-postada geçtiğini de bulabilirsin.
"""),
    Adim("Baskı işaretleri", """
Sosyal mühendislik baskıyla çalışır: **aciliyet** ("bugün", "hemen"), **gizlilik** ("kimseye söyleme") ve
**normal süreci atlatma** ("onay beklemeden"). `grep -i` büyük/küçük harfi yok sayar, `-c` eşleşen **satırları**
sayar (bir satırda iki işaret olsa da 1):
""", komut="grep -i -c -f baski_isaretleri.txt eposta/*", sonra="""
Meşru e-postalarda da tek tük "bugün" geçebilir; tek kelime alarm değildir. Birçok işaretin **bir arada** olması
ve normal onay yolunun atlanmasının istenmesi alarmdır.
"""),
    Adim("Ödeme politikası", """
Olayın kök nedeni bir çalışanın kulağı değil, bunu mümkün kılan politikadır. Mevcut ayarları oku:
""", komut="cat odeme_politikasi.json", sonra="""
Tek onay, geri arama yok, yeni IBAN'a bekleme yok, baskı alarmı yok. JSON'da `true`/`false` ve sayılar tırnaksız
yazılır; metinler çift tırnak içindedir. Düzenlemek için `nano` ya da `sed -i 's/eski/yeni/' dosya` kullanabilirsin.
"""),
]

# ----------------------------------------------------------------------------- görevler

GOREVLER = [
    Gorev("`cagri_kayitlari.csv` içinde ekranda <<kisi>> adı görünen ama numarası `rehber.csv`'de **kayıtlı olmayan** "
          "bir çağrı var. Bu çağrı **hangi numaradan** geldi?",
          Metin("numara", bicim="telefon numarası (+90 555 ...)", sik_hatalar=numara_hata),
          ("Aynı ad iki kez arıyor; numaraları rehberle karşılaştır.",
           "Rehberin 3. sütununu bir dosyaya al, sonra `grep -v -F -f` ile o numaraları içermeyen çağrıları göster.",
           "`cut -d, -f3 rehber.csv > kayitli.txt` ve `grep -v -F -f kayitli.txt cagri_kayitlari.csv`: başlığın "
           "altındaki satırın 2. sütunu."),
          puan=30, baslik="Rehberde olmayan numara"),
    Gorev("Bu çağrının ardından açılan, **yeni alıcıya** giden ve **geri arama yapılmamış** ödeme talebinin "
          "`talep_no` değeri nedir?",
          Metin("talep", bicim="talep numarası", sik_hatalar=talep_hata),
          ("`yeni_alici` ve `geri_arama_yapildi` sütunlarına bak.",
           "`awk -F,` ile 7. sütunu `evet`, 8. sütunu `hayir` olan satırları süz.",
           "`awk -F, '$7==\"evet\" && $8==\"hayir\"' odeme_talepleri.csv` çıktısının ilk sütunu."),
          puan=30, baslik="Şüpheli ödeme talebi"),
    Gorev("Bu talebi **kim onaylamış**? (kullanıcı adı)",
          Metin("onaylayan", bicim="kullanıcı adı", sik_hatalar=onaylayan_hata),
          ("Ödeme tablosunda talep eden ve onaylayan ayrı sütunlardır.",
           "Önceki görevdeki satırın 4. sütunu.",
           "`awk -F, '$7==\"evet\" && $8==\"hayir\" {print $4}' odeme_talepleri.csv`"),
          puan=20, baslik="Onaylayan"),
    Gorev("Sahte çağrıdan sonra gelen ve şüpheli talepteki IBAN'ı içeren takip e-postası hangi **benzer (taklit) alan "
          "adından** gönderilmiş? (yalnızca alan adı)",
          Metin("alan", bicim="alan adı (...lab)", sik_hatalar=alan_hata),
          ("E-postaların `Kimden:` satırlarındaki alan adlarını tanıdık adlarla karşılaştır.",
           "Şüpheli talebin IBAN'ını `grep -l <IBAN> eposta/*` ile ara; bulduğun dosyanın `Kimden:` satırına bak.",
           "`grep -H '^Kimden:' eposta/*` çıktısında `@` işaretinden sonrası; meşru bir adın bir harfi oynatılmış ya da "
           "eklenmiş hâli."),
          puan=30, baslik="Taklit alan adı"),
    Gorev("Bu sahte takip e-postasında, `OKUBENI.txt`'deki kurala göre **kaç satırda** en az bir baskı işareti var? "
          "(başlıklar dahil; bir satır en fazla 1 sayılır)",
          Sayi("baski", sik_hatalar=baski_hata),
          ("İşaret listesi `baski_isaretleri.txt` içinde; yalnızca sahte e-postanın dosyasını say.",
           "`grep -i -c -f baski_isaretleri.txt <dosya>` eşleşen satırları sayar.",
           "Önce dosyayı bul (`grep -l <IBAN> eposta/*`), sonra `grep -i -c -f baski_isaretleri.txt eposta/<o dosya>`."),
          puan=25, baslik="Baskı işaretleri"),
    Gorev("`odeme_politikasi.json` dosyasını düzelt: çift onayı aç ve eşiği **<<esik>> TL ya da altına** indir; geri "
          "aramayı zorunlu yap ve **doğru numara kaynağını** seç; yeni IBAN için **en az 24 saat** bekleme koy; baskı "
          "kelimesi alarmını aç. Sonra `cevap 6` yaz.",
          Durum(politika_kontrol, "cift_onay_etkin=true, cift_onay_esigi_tl<=<<esik_ham>>, geri_arama_zorunlu=true, "
                                  "geri_arama_numarasi=\"kayitli_numara\", yeni_iban_bekleme_saat=24, "
                                  "baski_kelimesi_alarmi=true"),
          ("Altı alan var; `OKUBENI.txt` her birinin olası değerlerini listeler. Geri aramada hangi numaraya "
           "güvenebilirsin?",
           "`false` olanları `true` yap; eşiği ve bekleme saatini sayı olarak yaz. Numara kaynağı arayanın ya da "
           "e-postanın verdiği numara olamaz.",
           "`sed -i 's/: false/: true/; s/5000000/<<esik_ham>>/; s/arayan_numara/kayitli_numara/; "
           "s/_saat\": 0/_saat\": 24/' odeme_politikasi.json` ve sonra `cat` ile kontrol et."),
          puan=50, baslik="Politikayı düzelt"),
    Gorev("Görüntülü bir toplantıda genel müdür birebir kendisi gibi görünüyor ve **acil, gizli** bir transfer istiyor. "
          "İlk doğru hamle hangisi?",
          Secmeli([
              ("Görüşmeyi kibarca bitirip kayıtlı numarasından geri aramak ve talebi normal onay yoluna sokmak",
               "Doğru. Başka kanaldan doğrulama: saldırganın kontrol etmediği bir kanal ve bilinen bir numara."),
              ("Aynı görüşmede ona yalnızca onun bilebileceği kişisel bir soru sorup cevaba göre karar vermek",
               "Yanlış. Kanal hâlâ saldırganın elinde; cevaplar sosyal medyadan araştırılmış ya da sızmış olabilir."),
              ("Görüntü ve ses çok net olduğu için talimatı uygulamak, ardından yazılı onayını e-postayla istemek",
               "Yanlış. Netlik kanıt değildir; sonradan gelen e-posta da aynı saldırganın taklit alan adından gelir."),
              ("Riski azaltmak için önce tutarın küçük bir kısmını gönderip kalanını sonradan onaylatmak",
               "Yanlış. Küçük kısım da kaybolur; üstelik 'ilk ödeme geçti' diye kalanı için güven yaratır."),
          ]),
          ("Doğrulama, saldırganın kontrol ettiği kanalın **dışında** yapılmalı.",
           "Aynı görüşmede sorulan her soru, saldırganın kanalında kalır.",
           "Görüşmeyi bitir; rehberdeki numaradan ara; normal onay akışı."),
          puan=25, baslik="İlk doğru hamle"),
    Gorev("Bazı eğitimler 'robotik sese, dudak ve ses uyumsuzluğuna dikkat et' der. Bu neden **tek başına** bir savunma "
          "değildir?",
          Secmeli([
              ("Klonlar hızla iyileşiyor; kusur duymamak, görüşmenin gerçek olduğunu kanıtlamaz",
               "Doğru. Kusur aramak iyi sahteyi yakalayamaz; savunma, sahteliği fark etmeye bağlı olmayan süreçtir."),
              ("Telefon hatları sesi zaten bozduğu için robotik bir ses her zaman gerçek kişiyi gösterir",
               "Yanlış. Hat kalitesi kimlik kanıtı değildir; bozuk ses sahteliği gizlemeye de yardım eder."),
              ("Deepfake yalnızca İngilizce üretilebildiği için Türkçe aramalarda böyle bir risk bulunmaz",
               "Yanlış. Ses klonlama dilden bağımsızdır; Türkçe konuşan bir ses de klonlanabilir."),
              ("Ses klonlamak saatlerce stüdyo kaydı gerektirdiğinden yöneticilerin sesi kopyalanamaz",
               "Yanlış. Kısa ve kamuya açık bir kayıt (toplantı, röportaj, sesli mesaj) yetebilir."),
          ]),
          ("Kusur aramak, sahte ne kadar iyiyse o kadar işe yaramaz.",
           "Savunma, sahteyi fark edip etmemene bağlı olmamalı.",
           "Doğru şık, kusursuz bir sesin bile kanıt olmadığını söyleyen şık."),
          puan=20, baslik="Kulağa güvenmek"),
]


def _kapanis():
    return """
Bu olayda saldırgan hiçbir sistemi kırmadı; bir sesi ve bir alan adını taklit etti, gerisini aciliyet, gizlilik
ve "onay beklemeden" baskısı yaptı. Saldırgan gözüyle zayıf halka kulak değil, **tek kişinin tek kanaldan karar
verebildiği** ödeme sürecidir. Savunmacı gözüyle çözüm, sahteyi tanımayı gerektirmeyen kurallardır: kayıtlı
numaradan geri arama, eşik üstüne ikinci onay, yeni IBAN'a bekleme süresi ve baskı işaretlerine alarm. Aynı kural
aileye de uyar: "acil para" isteyen tanıdık sese, bildiğin numarayı arayarak ya da önceden belirlenen bir aile
güvenlik kelimesini sorarak karşılık ver.
"""


def _gercek_hayat():
    return """
- **Deepfake görüntülü toplantı (2024):** Hong Kong polisi 2024 başında, çok uluslu bir firmanın çalışanının,
  CFO'nun ve meslektaşlarının deepfake ile taklit edildiği bir görüntülü toplantıdan sonra yaklaşık 200 milyon
  HK doları (yaklaşık 25 milyon ABD doları) transfer ettiğini açıkladı; firma daha sonra kamuoyunda mühendislik
  şirketi Arup olarak anıldı. Kayıtlı numaradan geri arama ve bağımsız ikinci onay bu zinciri kırardı.
- **Ses klonlama (2019):** Wall Street Journal'ın sigorta şirketi Euler Hermes'e dayanarak aktardığına göre,
  dolandırıcılar Alman ana şirketin CEO'sunun sesini yapay zekâyla taklit edip İngiltere'deki bir enerji şirketinin
  CEO'suna yaklaşık 220.000 euro transfer yaptırdı. Ses tanıdıktı; doğrulama yoktu.
- **İş e-postası dolandırıcılığı (BEC):** FBI'ın internet suçları merkezi IC3, BEC'yi yıllık raporlarında sürekli
  olarak en çok para kaybettiren siber suçlar arasında sayar. **Tespit ve önleme:** yeni IBAN ve "banka değişti"
  taleplerinde zorunlu geri arama ve bekleme süresi, eşik üstü ödemelerde çift onay, benzer alan adı izleme ve
  çalışanlara "acil + gizli + onayı atla" üçlüsünü alarm olarak öğretmek.
"""


SEVIYE = Seviye(
    kimlik="c16b05",
    cilt=16,
    bolum=5,
    baslik="Deepfake ve Acil Transfer: Sese Değil Sürece Güven",
    brifing="""
<<sahne>>

Selin: "Bu bir yapay zekâ olayı gibi görünüyor ama asıl açık süreçte. **Deepfake** (derin sahte: yapay zekâyla
üretilmiş sahte ses ya da görüntü) artık kısa bir kayıttan inandırıcı bir ses çıkarabiliyor. Kulağımıza değil,
sürece güveneceğiz." Mert: "Ben de sesimi klonlatayım diyordum, toplantılara klonum girsin. Vazgeçtim."

Deniz: "Önce kayıtları okuyalım: sahte çağrı nereden geldi, hangi ödeme çıktı, kim onayladı, takip e-postası
nereden geldi? Sonra ödeme politikasını düzeltelim ki bir dahaki ses ne kadar iyi olursa olsun para çıkmasın."

Dosyalar: `rehber.csv`, `cagri_kayitlari.csv`, `odeme_talepleri.csv`, `eposta/`, `odeme_politikasi.json`.
Ayrıntılar `OKUBENI.txt`'de.
""",
    adimlar=ADIMLAR,
    gorevler=GOREVLER,
    uret=deepfake_uret,
    yaz=deepfake_yaz,
    coz=coz,
    kapanis=_kapanis(),
    gercek_hayat=_gercek_hayat(),
    sure_hedef_dk=30,
)
