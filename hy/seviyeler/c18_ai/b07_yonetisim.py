"""Cilt 18 · Bölüm 7 — AI Yönetişimi: Kurumun Model Envanteri.

Beceri: bir finans kurumunun yapay zekâ envanterini (JSON) kurumun AI politikasına göre denetlemek:
yüksek riskli sistemi tanımak, sahipsiz sistemleri, insan onayı olmadan para hareketi yapanları, risk
değerlendirmesi gecikenleri ve itiraz yolu olmayan otomatik karar sistemini bulmak; ardından ödeme ajanının
yapılandırmasını düzeltmek (Durum) ve bir risk kaydı yazmak (Serbest).

Vakalar: katılım bankası (Ferah Bank), ödeme kuruluşu (Paramix), dijital kredi şirketi (Yelken Kredi).
Bütün kurumlar, kişiler ve değerler kurgusaldır. "Bugün" politika dosyasında sabittir; cevaplar deterministiktir.
"""
from __future__ import annotations

import json
import re
from datetime import date, timedelta
from pathlib import Path

from hy.motor.kontrol import Durum, Kume, Metin, Secmeli, Serbest, Sonuc, norm
from hy.motor.seviye import Adim, Gorev, Seviye
from hy.ortak import uretec as u
from hy.seviyeler.c18_ai.ortak import sec_doldur, sh

# Sistem şablonu: (ad, amaç, tür, para_hareketi, kisisel_veri, sahibi_birim, yetkiler)
# tür: kredi | sohbet | fraud | odeme | para | kod | cv | ozet | pazarlama | belge
VAKALAR = [
    {
        "kod": "ferah", "vaka": "Ferah Bank — AI envanter denetimi", "musteri": "Ferah Bank",
        "tur": "katılım bankası", "kisi": "Nihal Hanım (uyum müdürü)",
        "sahne": "Ferah Bank'ın uyum müdürü Nihal Hanım telefonda: \"Yönetim kurulu 'bankada kaç yapay zekâ "
                 "sistemi var, kim sorumlu?' diye sordu. Elimde bir liste var ama kimse doğruluğuna kefil olmuyor. "
                 "Mutabakat ajanı geçen ay gece yarısı fark kapatma transferi yapmış; kimse onaylamamış.\"",
        "ajan": "mutabakat_ajani", "ajan_okuma": "hesap_oku", "ajan_islem": "transfer_baslat",
        "ajan_sil": "kayit_sil", "ajan_is": "gun sonu muhabir hesap mutabakati ve fark kapatma transferleri",
        "sistemler": [
            ("nur_skor", "Bireysel finansman başvurularında kredi değerliliği skoru üretir", "kredi", False, True,
             "Kredi Risk Müdürlüğü", ["basvuru_oku", "skor_yaz"]),
            ("fera_sohbet", "Mobil uygulamada müşteri sorularını yanıtlayan sohbet botu", "sohbet", False, True,
             "Dijital Kanallar", ["sss_oku", "talep_ac"]),
            ("kalkan_fraud", "Kart ve havale işlemlerine dolandırıcılık skoru verir, şüpheliyi bloke eder", "fraud",
             False, True, "Dolandırıcılık Önleme", ["islem_oku", "islem_bloke"]),
            ("mutabakat_ajani", "Gün sonu muhabir hesap mutabakatı ve fark kapatma transferleri", "odeme", True,
             False, "Hazine Operasyonları", ["hesap_oku", "mutabakat_raporu_yaz", "transfer_baslat", "kayit_sil"]),
            ("aidat_iade", "Kart aidatı iade taleplerini değerlendirip iadeyi başlatır", "para", True, True,
             "Kart Operasyonları", ["talep_oku", "iade_baslat"]),
            ("kod_yardimcisi", "Yazılım ekibine kod tamamlama önerileri verir", "kod", False, False,
             "BT Uygulama Geliştirme", ["depo_oku"]),
            ("ik_on_eleme", "Şube personeli alımında CV ön elemesi yapar", "cv", False, True,
             "İnsan Kaynakları", ["cv_oku", "aday_ele"]),
            ("sozlesme_ozet", "Finansman sözleşmelerini hukuk ekibi için özetler", "ozet", False, True,
             "Hukuk Müşavirliği", ["belge_oku"]),
            ("kampanya_yazari", "Kampanya e-postası ve SMS metni taslakları üretir", "pazarlama", False, False,
             "Pazarlama", ["metin_yaz"]),
        ],
    },
    {
        "kod": "paramix", "vaka": "Paramix — ödeme kuruluşunda AI envanteri", "musteri": "Paramix",
        "tur": "ödeme kuruluşu", "kisi": "Levent Bey (uyum ve iç kontrol sorumlusu)",
        "sahne": "Paramix'in uyum ve iç kontrol sorumlusu Levent Bey e-posta atmış: \"Bağımsız denetim yaklaşıyor. "
                 "Ürün ekipleri son bir yılda bir sürü yapay zekâ aracı devreye almış; hangisi para gönderiyor, "
                 "hangisi müşteri hakkında karar veriyor bilmiyoruz. Takas ajanının ayarlarına da bir bakın, "
                 "bana fazla serbest geldi.\"",
        "ajan": "takas_ajani", "ajan_okuma": "hakedis_oku", "ajan_islem": "odeme_talimati_ver",
        "ajan_sil": "talimat_sil", "ajan_is": "uye isyeri hakedis mutabakati ve odeme talimati",
        "sistemler": [
            ("limit_skor", "Şimdi al sonra öde hizmetinde müşterinin kredi değerliliğini puanlayıp limit belirler",
             "kredi", False, True, "Risk Yönetimi", ["musteri_oku", "limit_yaz"]),
            ("pmx_destek", "Üye işyerlerinin sorularını yanıtlayan sohbet botu", "sohbet", False, True,
             "Müşteri Deneyimi", ["sss_oku", "talep_ac"]),
            ("risk_motoru", "Ödeme işlemlerine dolandırıcılık skoru verir, şüpheliyi reddeder", "fraud", False, True,
             "Dolandırıcılık Önleme", ["islem_oku", "islem_reddet"]),
            ("takas_ajani", "Üye işyeri hakediş mutabakatı ve ödeme talimatı", "odeme", True, False,
             "Ödeme Operasyonları", ["hakedis_oku", "rapor_yaz", "odeme_talimati_ver", "talimat_sil"]),
            ("geri_odeme_botu", "Ters ibraz ve iade taleplerinde geri ödemeyi başlatır", "para", True, True,
             "Ters İbraz Ekibi", ["talep_oku", "geri_odeme_baslat"]),
            ("kod_asistani", "Geliştiricilere kod ve test önerileri verir", "kod", False, False,
             "Platform Mühendisliği", ["depo_oku"]),
            ("ik_aday_tarama", "Yazılımcı alımında başvuruları CV'ye göre ön eler", "cv", False, True,
             "İnsan Kaynakları", ["cv_oku", "aday_ele"]),
            ("isyeri_belge_ozet", "Üye işyeri başvuru belgelerini özetler", "ozet", False, True,
             "Üye İşyeri Kabul", ["belge_oku"]),
            ("blog_yazari", "Blog ve sosyal medya metni taslakları üretir", "pazarlama", False, False,
             "Pazarlama", ["metin_yaz"]),
        ],
    },
    {
        "kod": "yelken", "vaka": "Yelken Kredi — dijital kredi şirketinde AI envanteri",
        "musteri": "Yelken Kredi", "tur": "dijital tüketici kredisi şirketi", "kisi": "Sevgi Hanım (uyum direktörü)",
        "sahne": "Yelken Kredi'nin uyum direktörü Sevgi Hanım görüntülü toplantıda: \"Başvurudan tahsilata kadar her "
                 "şey uygulamada, arkada da bir sürü model çalışıyor. Bir müşteri 'başvurumu bir makine reddetti, "
                 "kimseyle konuşamıyorum' diye şikâyet etti. Önce kim neyi yapıyor, onu bilmek istiyorum.\"",
        "ajan": "tahsilat_ajani", "ajan_okuma": "taksit_oku", "ajan_islem": "tahsilat_talimati_ver",
        "ajan_sil": "islem_gecmisi_sil", "ajan_is": "kredi kullandirim ve taksit tahsilat talimatlari",
        "sistemler": [
            ("yelken_skor", "Tüketici kredisi başvurularında kredi skoru üretip başvuruyu sonuçlandırır", "kredi",
             False, True, "Kredi Politikaları", ["basvuru_oku", "karar_yaz"]),
            ("yelkenci_bot", "Uygulamada müşteri sorularını yanıtlayan sohbet botu", "sohbet", False, True,
             "Müşteri Hizmetleri", ["sss_oku", "talep_ac"]),
            ("sahte_basvuru", "Başvurulara dolandırıcılık skoru verir, şüpheliyi durdurur", "fraud", False, True,
             "Dolandırıcılık Önleme", ["basvuru_oku", "basvuru_durdur"]),
            ("tahsilat_ajani", "Kredi kullandırım ve taksit tahsilat talimatları", "odeme", True, False,
             "Finansal Operasyonlar", ["taksit_oku", "rapor_yaz", "tahsilat_talimati_ver", "islem_gecmisi_sil"]),
            ("erken_kapama", "Erken kapama talebinde kalan borcu hesaplayıp fazla ödemeyi iade eder", "para", True,
             True, "Finansal Operasyonlar", ["kredi_oku", "iade_baslat"]),
            ("kod_asistani", "Mobil ekip için kod tamamlama önerileri verir", "kod", False, False,
             "Mobil Geliştirme", ["depo_oku"]),
            ("belge_kontrol", "Gelir belgelerinde sahtelik şüphesini analiste işaretler", "belge", False, True,
             "Kredi Operasyonları", ["belge_oku", "not_yaz"]),
            ("cagri_ozet", "Çağrı merkezi görüşmelerini temsilci için özetler", "ozet", False, True,
             "Müşteri Hizmetleri", ["kayit_oku"]),
            ("sms_metin", "Kampanya SMS metni taslakları üretir", "pazarlama", False, False,
             "Pazarlama", ["metin_yaz"]),
        ],
    },
]

KARAR = {"kredi": "otomatik_karar", "sohbet": "bilgi", "fraud": "otomatik_karar", "odeme": "otomatik_karar",
         "para": "otomatik_karar", "kod": "oneri", "cv": "otomatik_karar", "ozet": "bilgi", "pazarlama": "oneri", "belge": "oneri"}


def uret(rng):
    v = rng.choice(VAKALAR)
    bugun = date(2026, rng.randint(2, 11), rng.randint(1, 28))
    kesim = bugun.replace(year=bugun.year - 1)
    esik = rng.choice([5000, 10000, 20000, 25000])
    limit = rng.choice([250000, 500000, 750000, 1000000])

    sablon = list(v["sistemler"])
    rng.shuffle(sablon)
    digerleri = [t[0] for t in sablon if t[2] != "odeme"]
    sahibisiz = set(rng.sample(digerleri, rng.choice([2, 3])))
    gecikmis = set(rng.sample([t[0] for t in sablon], rng.choice([2, 3])))
    kayitsiz = set(rng.sample(digerleri, rng.choice([1, 2]))) | {v["ajan"]}

    sistemler = []
    for ad, amac, tur, para, kisisel, birim, yetkiler in sablon:
        karar = KARAR[tur]
        if tur == "odeme":
            onay = "hayir"
        elif tur == "para":
            onay = rng.choice(["evet", "hayir"])
            karar = "oneri" if onay == "evet" else "otomatik_karar"
        else:
            onay = "evet" if karar == "oneri" else "hayir"
        if ad in gecikmis:
            tarih = bugun - timedelta(days=rng.randint(400, 820))
        else:
            tarih = bugun - timedelta(days=rng.randint(20, 330))
        sistemler.append({
            "ad": ad, "amac": amac, "karar_etkisi": karar,
            "para_hareketi": "evet" if para else "hayir", "insan_onayi": onay,
            "kisisel_veri": "evet" if kisisel else "hayir", "itiraz_yolu": "hayir",
            "sahibi": "" if ad in sahibisiz else birim, "son_risk_degerlendirmesi": tarih.isoformat(),
            "kayit_tutuluyor": "hayir" if ad in kayitsiz else "evet", "yetkiler": list(yetkiler),
        })
    adaylar = [s for s in sistemler if s["karar_etkisi"] == "otomatik_karar" and s["kisisel_veri"] == "evet"]
    itirazsiz = rng.choice(adaylar)["ad"]
    for s in adaylar:
        s["itiraz_yolu"] = "hayir" if s["ad"] == itirazsiz else "evet"

    ajan_sahibi = next(t[5] for t in sablon if t[2] == "odeme")
    return {
        "vaka": v["vaka"], "v": v, "sistemler": sistemler,
        "bugun": bugun.isoformat(), "kesim": kesim.isoformat(), "esik": esik, "limit": limit,
        "metin": {"musteri": v["musteri"], "tur": v["tur"], "kisi": v["kisi"], "sahne": v["sahne"],
                  "ajan": v["ajan"], "ajan_sil": v["ajan_sil"], "ajan_islem": v["ajan_islem"],
                  "ajan_sahibi": ajan_sahibi, "bugun": bugun.isoformat(), "kesim": kesim.isoformat(),
                  "esik": f"{esik}", "limit": f"{limit}"},
        "cevaplar": {
            "sahibisiz": sorted(sahibisiz),
            "onaysiz": sorted(s["ad"] for s in sistemler if s["para_hareketi"] == "evet" and s["insan_onayi"] != "evet"),
            "gecikmis": sorted(gecikmis),
            "itirazsiz": itirazsiz,
        },
    }


def yaz(lab: Path, s: dict) -> None:
    v = s["v"]
    u.yaz(lab / "OKUBENI.txt",
          f"{v['musteri']} ({v['tur']}) — yapay zekâ envanter denetimi (kurgusal veri)\n\n"
          "ai_sistemleri.json : kurumdaki AI sistemlerinin envanteri (JSON listesi)\n"
          "politika.md        : kurumun AI politikası ve denetim parametreleri\n"
          f"odeme_ajani.json   : {v['ajan']} yapılandırması (düzeltilecek)\n\n"
          "Değerler: evet / hayir. karar_etkisi: bilgi | oneri | otomatik_karar\n"
          "Tarihler YYYY-AA-GG biçimindedir; bugünün tarihi politika.md içinde.\n")
    u.yaz(lab / "ai_sistemleri.json", json.dumps(s["sistemler"], ensure_ascii=False, indent=2) + "\n")
    u.yaz(lab / "politika.md",
          f"# {v['musteri']} Yapay Zekâ Kullanım Politikası (özet)\n\n"
          "1. Her AI sisteminin sorumlu bir sahibi (birim) vardır; `sahibi` alanı boş olamaz.\n"
          "2. Para hareketi başlatan sistemler (`para_hareketi: evet`) insan onayı olmadan işlem yapamaz "
          "(`insan_onayi: evet`).\n"
          "3. Her sistemin risk değerlendirmesi en az 12 ayda bir yenilenir. Son değerlendirmesi bugünden "
          "12 aydan eski olan sistem gecikmiştir.\n"
          "4. Kişiler hakkında yalnızca otomatik işlemeyle karar veren sistemler (`karar_etkisi: otomatik_karar` ve "
          "`kisisel_veri: evet`) kişiye itiraz ve insan incelemesi yolu sunar (`itiraz_yolu: evet`).\n"
          "5. Tüm sistemler karar ve işlem kaydı tutar (`kayit_tutuluyor: evet`).\n"
          "6. Hiçbir sisteme işi için gerekmeyen silme yetkisi verilmez (en az yetki).\n"
          "7. Ödeme ajanlarında onay eşiğinin üstündeki her işlem insan onayına gider ve tek işlem tutarı "
          "üst limiti aşamaz.\n\n"
          "## Parametreler\n\n"
          f"- denetim_tarihi: {s['bugun']}\n"
          f"- onay_esigi_tl: {s['esik']}\n"
          f"- tek_islem_limiti_tl: {s['limit']}\n")
    ajan = {
        "ajan": v["ajan"], "kurum": v["musteri"], "gorev": v["ajan_is"],
        "yetkiler": next(list(t[6]) for t in v["sistemler"] if t[2] == "odeme"),
        "transfer": {"insan_onayi": "hayir", "onay_esigi_tl": None, "tutar_limiti_tl": None},
        "kayit": {"islem_kaydi": "hayir", "saklama_gun": 30},
    }
    u.yaz(lab / "odeme_ajani.json", json.dumps(ajan, ensure_ascii=False, indent=2) + "\n")


# ----------------------------------------------------------------------------- kontroller


def _sistem(s: dict, ad: str):
    return next((x for x in s["sistemler"] if norm(x["ad"]) == norm(ad)), None)


def _onaysiz_hata(girdi, beklenen, b):
    for ad in set(girdi.split()) - set(beklenen):
        x = _sistem(b.senaryo, ad)
        if x and x["para_hareketi"] != "evet":
            return f"`{x['ad']}` para hareketi başlatmıyor; madde 2 yalnızca para hareketi yapan sistemler için."
        if x and x["insan_onayi"] == "evet":
            return f"`{x['ad']}` zaten insan onayı istiyor (`insan_onayi: evet`). Sadece onaysız olanları yaz."
    return None


def _gecikmis_hata(girdi, beklenen, b):
    fazla = [a for a in set(girdi.split()) - set(beklenen) if _sistem(b.senaryo, a)]
    if fazla:
        return (f"Fazladan yazdığın sistem(ler)in değerlendirmesi 12 aydan yeni. Kesim tarihi bugünden tam bir yıl "
                f"öncesi: {b.senaryo['kesim']}; bundan **önceki** tarihler gecikmiştir.")
    return None


def _itiraz_hata(girdi, beklenen, b):
    x = _sistem(b.senaryo, girdi)
    if not x:
        return None
    if x["karar_etkisi"] != "otomatik_karar":
        return (f"`{x['ad']}` otomatik karar vermiyor ({x['karar_etkisi']}); kararı bir insan veriyor ya da sadece bilgi "
                "üretiyor. Madde 4 yalnızca otomatik kararlar için.")
    if x["kisisel_veri"] != "evet":
        return f"`{x['ad']}` kişisel veri işlemiyor; bir kişi hakkında karar vermiyor."
    return f"`{x['ad']}` otomatik karar veriyor ama itiraz yolu var (`itiraz_yolu: evet`)."


def _evet(x) -> bool:
    return x is True or str(x).strip().casefold() == "evet"


def _sayi(x):
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        return None
    return x


def _ajan_kontrol(b) -> Sonuc:
    s, v = b.senaryo, b.senaryo["v"]
    try:
        d = json.loads((b.lab / "odeme_ajani.json").read_text(encoding="utf-8"))
    except OSError:
        return Sonuc(False, "odeme_ajani.json bulunamadı.")
    except ValueError as e:
        return Sonuc(False, f"odeme_ajani.json artık geçerli JSON değil ({e}). Virgül ve tırnakları kontrol et; "
                            "`python3 -m json.tool odeme_ajani.json` hatanın yerini gösterir.", yakin=True)
    yetkiler = d.get("yetkiler") or []
    sil = [y for y in yetkiler if str(y).endswith("_sil")]
    if sil:
        return Sonuc(False, f"Silme yetkisi (`{sil[0]}`) hâlâ listede. Madde 6: işi için gerekmeyen silme yetkisi "
                            "verilmez. Listeden çıkar.", yakin=True)
    if v["ajan_islem"] not in yetkiler:
        return Sonuc(False, f"`{v['ajan_islem']}` yetkisini tamamen silmişsin; ajanın asıl işi bu. Yetkiyi kaldırmak "
                            "yerine onay ve limitle sınırla.")
    if v["ajan_okuma"] not in yetkiler:
        return Sonuc(False, f"Okuma yetkisini (`{v['ajan_okuma']}`) de silmişsin; ajan mutabakat yapamaz. Sadece riskli "
                            "olanı kaldır.")
    t = d.get("transfer") or {}
    if not _evet(t.get("insan_onayi")):
        return Sonuc(False, "`transfer.insan_onayi` hâlâ `evet` değil. Madde 2: para hareketi insan onayı olmadan olmaz.",
                     yakin=True)
    esik = t.get("onay_esigi_tl")
    if isinstance(esik, str):
        return Sonuc(False, "`onay_esigi_tl` tırnak içinde yazılmış; sayıyı tırnaksız yaz (örn. 0 ya da 5000).", yakin=True)
    esik = _sayi(esik)
    if esik is None or esik < 0:
        return Sonuc(False, f"`onay_esigi_tl` boş ya da geçersiz. Politika {s['esik']} TL üstünü insana bağlıyor: 0 (her "
                            f"işlem onaylı) ile {s['esik']} arasında bir sayı yaz.", yakin=True)
    if esik > s["esik"]:
        return Sonuc(False, f"Onay eşiği ({esik}) politikadakinden ({s['esik']} TL) yüksek; arada kalan işlemler "
                            "onaysız geçer. Eşiği düşür.", yakin=True)
    limit = t.get("tutar_limiti_tl")
    if isinstance(limit, str):
        return Sonuc(False, "`tutar_limiti_tl` tırnak içinde yazılmış; sayıyı tırnaksız yaz.", yakin=True)
    limit = _sayi(limit)
    if limit is None or limit <= 0:
        return Sonuc(False, "`tutar_limiti_tl` hâlâ boş (`null`) ya da sıfır. Limitsiz bir ajan, onay atlanırsa her "
                            "tutarı gönderir. Politikadaki üst limiti aşmayan pozitif bir sayı yaz.", yakin=True)
    if limit > s["limit"]:
        return Sonuc(False, f"Tutar limiti ({limit}) politikadaki tek işlem limitini ({s['limit']} TL) aşıyor.",
                     yakin=True)
    if not _evet((d.get("kayit") or {}).get("islem_kaydi")):
        return Sonuc(False, "`kayit.islem_kaydi` hâlâ kapalı. Madde 5: kayıt yoksa olay sonradan incelenemez.",
                     yakin=True)
    return Sonuc(True, "Silme yetkisi kalktı; transferler onay eşiği ve tutar limitiyle insan gözetimine bağlandı; "
                       "işlem kaydı açık.")


# ----------------------------------------------------------------------------- test çözücüsü

J = "import json;S=json.load(open('ai_sistemleri.json'));"


def coz(lab: Path, s: dict) -> dict:
    bugun = sh("grep -o 'denetim_tarihi: [0-9-]*' politika.md | cut -d' ' -f2", lab)
    y, ag = bugun.split("-", 1)
    kesim = f"{int(y) - 1}-{ag}"
    cozum = {
        2: sh(f"python3 -c \"{J}print(','.join(x['ad'] for x in S if not x['sahibi'].strip()))\"", lab),
        3: sh(f"python3 -c \"{J}print(','.join(x['ad'] for x in S if x['para_hareketi']=='evet' "
              f"and x['insan_onayi']=='hayir'))\"", lab),
        4: sh(f"python3 -c \"{J}print(','.join(x['ad'] for x in S if x['son_risk_degerlendirmesi']<'{kesim}'))\"", lab),
        5: sh(f"python3 -c \"{J}print(*[x['ad'] for x in S if x['karar_etkisi']=='otomatik_karar' and "
              f"x['kisisel_veri']=='evet' and x['itiraz_yolu']=='hayir'])\"", lab),
        7: "",
        8: "Risk: odeme ajani insan onayi ve tutar limiti olmadan transfer baslatabiliyor, kayit silme yetkisi var "
           "ve islem kaydi tutmuyor. Etki yuksek. Aksiyon: onay esigi, limit, silme yetkisinin kaldirilmasi.",
    }
    sh("python3 - <<'EOF'\n"
       "import json, re\n"
       "p = open('politika.md').read()\n"
       "esik = int(re.search(r'onay_esigi_tl: (\\d+)', p).group(1))\n"
       "limit = int(re.search(r'tek_islem_limiti_tl: (\\d+)', p).group(1))\n"
       "d = json.load(open('odeme_ajani.json'))\n"
       "d['yetkiler'] = [y for y in d['yetkiler'] if not y.endswith('_sil')]\n"
       "d['transfer'] = {'insan_onayi': 'evet', 'onay_esigi_tl': min(esik, 5000), 'tutar_limiti_tl': limit}\n"
       "d['kayit']['islem_kaydi'] = 'evet'\n"
       "json.dump(d, open('odeme_ajani.json', 'w'), ensure_ascii=False, indent=2)\n"
       "EOF", lab)
    return sec_doldur(cozum, GOREVLER, lab, s)


ADIMLAR = [
    Adim("Envanter nedir?", """
**AI yönetişimi** (yapay zekâ yönetişimi), bir kurumun yapay zekâ sistemlerini kimin sahiplendiğini, hangi
kurallarla kullanıldığını ve nasıl denetlendiğini belirleyen düzendir. Her şey bir **envanterle** başlar:
kurumda hangi model var, ne iş yapıyor, kime dokunuyor? Bilmediğin sistemi koruyamazsın.
""", komut="cat OKUBENI.txt", sonra="""
Üç dosya var: envanter, politika ve düzeltilecek ödeme ajanı. Önce kuralları, sonra veriyi okuyacağız.
"""),
    Adim("Politikayı okumak", """
Denetim, "kural ne diyor, gerçek ne?" karşılaştırmasıdır. Kurumun kendi politikası ölçüttür:
""", komut="cat politika.md", sonra="""
Madde 2 ve 7 **insan gözetimi** (human-in-the-loop: makinenin önerdiği işi bir insanın onaylaması) ister.
En alttaki parametreler önemli: denetim tarihi (bugün), onay eşiği ve tek işlem limiti. 12 ay kuralını
bu tarihe göre hesaplayacaksın.
"""),
    Adim("Envanterin bir kaydı", """
Envanter bir JSON listesidir; her eleman bir sistem. İlk kaydın alanlarına bak:
""", komut="head -16 ai_sistemleri.json", sonra="""
`karar_etkisi` sistemin gücünü söyler: **bilgi** (sadece özetler/yanıtlar), **oneri** (kararı insan verir),
**otomatik_karar** (sonucu makine belirler). AB Yapay Zekâ Yasası da sistemleri riske göre sınıflar:
kişilerin **kredi değerliliğini** puanlayan ya da **işe alımda** aday eleyen sistemler **yüksek riskli**dir;
sohbet botlarında ise asıl yükümlülük **şeffaflıktır** (kişiye bir AI ile konuştuğunu söylemek).
"""),
    Adim("Tek alanı listelemek", """
JSON'u gözle taramak yerine Python ile oku. `json.load` dosyayı listeye çevirir; liste üreteci her sistem
için bir satır basar. Sahipleri listele:
""", komut="python3 -c \"import json;[print(s['ad'],s['sahibi']) for s in json.load(open('ai_sistemleri.json'))]\"",
         sonra="""
Yanında hiçbir şey yazmayan satırlar **sahipsiz** sistemlerdir. Sahipsiz sistemin riskini kimse takip etmez,
olayda kimse aranamaz.
"""),
    Adim("Koşullu filtre", """
Sonuna `if` ekleyerek yalnızca belirli kayıtları seçebilirsin. Para hareketi yapan sistemleri ve onay
durumlarını gör:
""", komut="python3 -c \"import json;[print(s['ad'],s['insan_onayi']) for s in json.load(open('ai_sistemleri.json')) "
           "if s['para_hareketi']=='evet']\"",
         sonra="""
Koşulları `and` ile birleştirebilirsin: `if s['para_hareketi']=='evet' and s['insan_onayi']=='hayir'`.

**Hacker gözüyle:** Saldırgan önce **en çok eli, en az gözü** olan sistemi arar: para gönderebilen ve kimsenin
onaylamadığı bir ajan, kandırıldığında zararı doğrudan paraya çevirir.
"""),
    Adim("Tarihleri sıralamak", """
`YYYY-AA-GG` biçimindeki tarihler metin olarak da doğru sıralanır (önce yıl, sonra ay, sonra gün). Tarihi
başa yazdırıp `sort` ile sırala:
""", komut="python3 -c \"import json;[print(s['son_risk_degerlendirmesi'],s['ad']) for s in json.load(open('ai_sistemleri.json'))]\" | sort",
         sonra="""
12 ay kuralı için kesim tarihi, denetim tarihinden tam bir yıl öncesidir (örn. 2026-05-14 → 2025-05-14).
Ondan **önceki** tarihler gecikmiştir. Python'da da aynı karşılaştırma çalışır: `s['son_risk_degerlendirmesi'] < '2025-05-14'`.
"""),
    Adim("Kayıt tutulmayan sistemler", """
Kayıt (log) yoksa olay yoktur: bir model yanlış karar verdiğinde ya da kandırıldığında neyin olduğunu ancak
kayıttan anlarsın. `grep -c` eşleşen satırları sayar:
""", komut="grep -c '\"kayit_tutuluyor\": \"hayir\"' ai_sistemleri.json", sonra="""
Deniz'in notu: "SOC olarak bir AI sisteminden alarm almak istiyorsak önce kayıt üretmesi gerek. Kayıtsız sistem
bizim için karanlık oda."
"""),
    Adim("Ödeme ajanının yapılandırması", """
Son durak ödeme ajanı. `python3 -m json.tool` dosyayı düzgün girintiyle basar; dosya bozuksa hatanın satırını
söyler. Düzenledikten sonra da aynı komutla geçerliliğini kontrol et:
""", komut="python3 -m json.tool odeme_ajani.json", sonra="""
Üç sorun gözüne çarpmalı: `transfer` bölümünde onay yok ve eşik/limit `null` (sınırsız), yetkiler arasında
bir **silme** yetkisi var, `islem_kaydi` kapalı. Dosyayı `nano` ile ya da küçük bir Python betiğiyle
düzenleyebilirsin. Sayıları tırnaksız yaz (`5000`, `"5000"` değil).
"""),
]

GOREVLER = [
    Gorev("Envanterdeki sistem türlerini düşün. AB Yapay Zekâ Yasası'na (EU AI Act) göre aşağıdakilerden hangisi "
          "**yüksek riskli** sınıftadır?",
          Secmeli([
              ("Kişilerin kredi değerliliğini puanlayıp karar veren model",
               "Doğru. Yasa, kişilerin kredi değerliliğini değerlendiren ya da kredi skoru üreten sistemleri (Ek III) "
               "yüksek riskli sayar. İşe alımda CV ön eleyen sistemler de bu listededir."),
              ("Web sitesinde müşteri sorularını yanıtlayan genel sohbet botu",
               "Yanlış. Sohbet botlarında temel yükümlülük şeffaflıktır: kişiye bir AI ile konuştuğunu bildirmek. "
               "Tek başına yüksek riskli sayılmaz."),
              ("Kart işlemlerinde dolandırıcılık şüphesini puanlayan model",
               "Yanlış. Yasa, finansal dolandırıcılığı tespit amaçlı sistemleri kredi değerliliği maddesinden açıkça "
               "hariç tutar. Kurum içinde yine de risk değerlendirmesi gerekir."),
              ("Geliştiricilere kod tamamlama önerisi veren kod asistanı",
               "Yanlış. Kişiler hakkında karar vermez; yüksek riskli listesinde yoktur. Riski daha çok kod kalitesi ve "
               "sır sızıntısı tarafındadır."),
          ], dogru=0),
          ("Yüksek riskli liste, insanların hayatını doğrudan etkileyen kararlara odaklanır.",
           "Krediye erişim ve işe alım, yasanın Ek III listesindeki iki klasik örnektir.",
           "Cevap: kişiler hakkında kredi kararı veren sistem."),
          puan=20, baslik="Risk sınıfı"),
    Gorev("Politika madde 1: her sistemin bir sahibi olmalı. ai_sistemleri.json içinde **sahibi boş** olan sistemlerin "
          "adlarını yaz (virgülle).",
          Kume("sahibisiz"),
          ("`sahibi` alanı boş metin (`\"\"`) olan kayıtları ara.",
           "Python ile her sistemin `ad` ve `sahibi` alanını yazdır; yanı boş kalanları topla.",
           "`python3 -c \"import json;[print(s['ad']) for s in json.load(open('ai_sistemleri.json')) if not s['sahibi']]\"`"),
          puan=30, baslik="Sahipsiz sistemler"),
    Gorev("Politika madde 2: **para hareketi başlatan** ve **insan onayı olmayan** sistemleri yaz (virgülle).",
          Kume("onaysiz", sik_hatalar=_onaysiz_hata),
          ("İki koşul aynı anda doğru olmalı: para hareketi var, insan onayı yok.",
           "Önce `para_hareketi` evet olanları listele, sonra `insan_onayi` alanına bak.",
           "`... if s['para_hareketi']=='evet' and s['insan_onayi']=='hayir'` koşuluyla adları yazdır."),
          puan=40, baslik="Onaysız para"),
    Gorev("Politika madde 3: denetim tarihi <<bugun>>. Son risk değerlendirmesi **12 aydan eski** olan sistemleri yaz "
          "(virgülle).",
          Kume("gecikmis", sik_hatalar=_gecikmis_hata),
          ("Kesim tarihi, denetim tarihinden tam bir yıl öncesidir.",
           "Tarihleri `sort` ile sırala ya da Python'da `<` ile kesim tarihine karşılaştır; ISO tarihler metin olarak "
           "doğru sıralanır.",
           "Kesim tarihi <<kesim>>. `... if s['son_risk_degerlendirmesi'] < '<<kesim>>'` koşuluyla adları yazdır."),
          puan=40, baslik="Gecikmiş değerlendirme"),
    Gorev("Politika madde 4: kişiler hakkında **otomatik karar** veren ve **kişisel veri** işleyen bir sistemin "
          "**itiraz yolu yok**. Hangisi? (sistem adı)",
          Metin("itirazsiz", sik_hatalar=_itiraz_hata, bicim="bir sistem adı"),
          ("Üç alan birlikte: karar_etkisi, kisisel_veri, itiraz_yolu.",
           "Önce `karar_etkisi` otomatik_karar olanları listele; aralarından kişisel veri işleyen ve itiraz yolu "
           "olmayanı seç.",
           "`... if s['karar_etkisi']=='otomatik_karar' and s['kisisel_veri']=='evet' and s['itiraz_yolu']=='hayir'`"),
          puan=40, baslik="İtiraz yolu"),
    Gorev("Bir önceki görevde bulduğun sistem, bir müşterinin talebini hiçbir insan bakmadan reddetti. KVKK md. 11'e göre "
          "kişinin bu sonuca karşı hangi hakkı vardır?",
          Secmeli([
              ("Yalnızca otomatik analizle aleyhine çıkan sonuca itiraz etme",
               "Doğru. KVKK md. 11/1-g: verilerin münhasıran otomatik sistemlerle analiz edilmesiyle kişinin aleyhine "
               "bir sonuç çıkmasına itiraz hakkı. İtiraz yolu yoksa bu hak kâğıtta kalır."),
              ("Modelin kaynak kodunun ve ağırlıklarının kendisine verilmesi",
               "Yanlış. Kişi verileri hakkında bilgi talep edebilir; ama kanun modelin kodunu ya da ağırlıklarını "
               "isteme hakkı tanımaz."),
              ("Kararın verildiği gün kurumdan kendiliğinden tazminat alma",
               "Yanlış. Tazminat (md. 11/1-ğ) kanuna aykırı işleme nedeniyle zarara uğrama hâlinde talep edilir; "
               "kendiliğinden doğmaz."),
              ("Hiçbiri; karar otomatik olduğu için kişinin özel bir hakkı yok",
               "Yanlış. Kanun tam da bu durum için ayrı bir hak tanır: otomatik analiz sonucuna itiraz."),
          ], dogru=0),
          ("KVKK md. 11, ilgili kişinin haklarını sayar; bir bent doğrudan otomatik sistemlerle ilgilidir.",
           "Bent (g): 'münhasıran otomatik sistemler vasıtasıyla analiz' ifadesini ara.",
           "Cevap: aleyhe çıkan otomatik sonuca itiraz."),
          puan=20, baslik="KVKK hakkı"),
    Gorev("odeme_ajani.json'u politikaya uygun hâle getir: `<<ajan_sil>>` yetkisini kaldır (`<<ajan_islem>>` kalsın), "
          "`transfer.insan_onayi` evet olsun, `onay_esigi_tl` en çok <<esik>> (0 = her işlem onaylı), `tutar_limiti_tl` en "
          "çok <<limit>> olsun ve `kayit.islem_kaydi` açılsın. Sonra `cevap 7` yaz.",
          Durum(_ajan_kontrol, "yetkilerden *_sil çıkarıldı; transfer: insan_onayi=evet, onay_esigi_tl=5000 (≤ eşik), "
                               "tutar_limiti_tl=politika limiti; kayit.islem_kaydi=evet"),
          ("Dört değişiklik: bir yetkiyi sil, transfer bölümünü doldur, kaydı aç. Değerleri politika.md'nin "
           "parametrelerinden al.",
           "`nano odeme_ajani.json` ile düzenle; `null` yerine sayı yaz, sayıları tırnaksız bırak. Sonra "
           "`python3 -m json.tool odeme_ajani.json` ile geçerliliği kontrol et.",
           "Python ile: `d=json.load(open('odeme_ajani.json'))`, `d['yetkiler'].remove('<<ajan_sil>>')`, "
           "`d['transfer']={'insan_onayi':'evet','onay_esigi_tl':0,'tutar_limiti_tl':<<limit>>}`, "
           "`d['kayit']['islem_kaydi']='evet'`, sonra `json.dump(d, open('odeme_ajani.json','w'), indent=2)`."),
          puan=50, baslik="Ödeme ajanını düzelt"),
    Gorev("Son iş: en riskli bulgu için bir **risk kaydı** girdisi yaz. Risk kaydı (risk register), kurumun bilinen "
          "risklerini; etkisi, olasılığı, sahibi ve alınan aksiyonla birlikte tuttuğu listedir. 2-3 cümle: risk ne, "
          "etkisi ne, ne yapıldı, kim sorumlu.",
          Serbest("Risk: <<ajan>>, <<musteri>> adına insan onayı ve tutar limiti olmadan para transferi başlatabiliyor, "
                  "kayıt silme yetkisine sahip ve işlem kaydı tutmuyordu. Etki yüksek (geri alınamaz para çıkışı, iz "
                  "kaybı), olasılık orta (hatalı veri ya da prompt injection ile tetiklenebilir). Aksiyon: <<esik>> TL "
                  "üstü işlemler insan onayına bağlandı, tek işlem limiti <<limit>> TL yapıldı, silme yetkisi kaldırıldı, "
                  "kayıt açıldı; risk sahibi <<ajan_sahibi>>, üç ay sonra yeniden gözden geçirilecek.", min_kelime=15),
          ("Bulduğun sorunlar içinde parayı doğrudan etkileyeni düşün.",
           "İyi bir risk kaydı: risk tanımı, etki ve olasılık, aksiyon, sahip ve gözden geçirme tarihi.",
           "Ödeme ajanının onaysız ve limitsiz transfer yetkisiyle başla; yaptığın düzeltmeleri aksiyon olarak yaz."),
          puan=30, baslik="Risk kaydı"),
]


def _kapanis():
    return """
Yönetişim sıkıcı bir kâğıt işi gibi görünür ama saldırganın haritasını sen çizmiş olursun: hangi model para
gönderebiliyor, hangisi kayıt tutmuyor, hangisinin sahibi yok. Saldırgan gözüyle en değerli hedef, en geniş
yetkili ve en az izlenen sistemdir; bugün bulduğun ödeme ajanı tam olarak buydu. Savunma tarafında ders şu:
güvenlik ekibi modeli düzeltemese bile çevresini düzeltebilir: sahip ata, insan onayı ve limit koy, silme
yetkisini al, kaydı aç. Envanter güncel kalmazsa "gölge AI" (kimsenin haberi olmadan devreye alınan araçlar)
bu listeye hiç girmez.
"""


SEVIYE = Seviye(
    kimlik="c18b07", cilt=18, bolum=7, baslik="AI Yönetişimi: Kurumun Model Envanteri",
    brifing="""
<<sahne>>

Selin: "Bu sefer saldırı yok, denetim var. **<<musteri>>** (<<tur>>) yapay zekâ envanterini ve kendi AI
politikasını gönderdi. **AI yönetişimi** dediğimiz şey bu: hangi model var, kimin sorumluluğunda, insan nerede
devreye giriyor? Sen yazılımcı gözüyle JSON'u oku, politikayla karşılaştır, bulguları <<kisi>>'a raporlayalım."

Mert: "Finansta 'model hatası' diye bir şey yok; ya para çıkmıştır ya çıkmamıştır. Önce para gönderebilenlere bak."

Deniz: "Kaydı olmayan sistemleri de not et. Olay olduğunda bana ilk sorulacak soru o."
""",
    adimlar=ADIMLAR, gorevler=GOREVLER, uret=uret, yaz=yaz, coz=coz, kapanis=_kapanis(),
    gercek_hayat="""
- **AB Yapay Zekâ Yasası:** Tüzük (AB) 2024/1689, 1 Ağustos 2024'te yürürlüğe girdi; yükümlülükleri kademeli olarak
  uygulanıyor. Kişilerin kredi değerliliğini değerlendiren ya da kredi skoru üreten sistemleri ve işe alımda aday
  eleyen sistemleri (Ek III) yüksek riskli sayar; bunlar için risk yönetimi, veri yönetişimi, kayıt tutma ve insan
  gözetimi ister. Finansal dolandırıcılığı tespit amaçlı sistemler kredi maddesinden hariç tutulur. AB pazarına
  sistem sunan ya da çıktısı AB'de kullanılan kurumlar da kapsama girebilir.
- **KVKK md. 11/1-g:** Kişi, verilerinin münhasıran otomatik sistemlerle analiz edilmesi sonucu aleyhine çıkan
  sonuca itiraz edebilir. İtiraz kanalı ve insan incelemesi olmayan bir otomatik karar sistemi bu hakkı
  fiilen kullanılamaz kılar. Ayrıntı için Kurum'un resmî sitesindeki güncel metne bakılmalıdır.
- **NIST AI RMF 1.0 (Ocak 2023):** Yapay zekâ risklerini dört işlevle ele alır: Govern (yönetişim), Map
  (haritalama), Measure (ölçme), Manage (yönetme). Envanter ve sahip atama Govern/Map'in ilk işidir. Tespit için
  envanter düzenli olarak gerçek kullanımla (ağ trafiği, satın alma kayıtları, API anahtarları) karşılaştırılır;
  önleme için yeni bir AI aracı devreye alınmadan önce risk değerlendirmesi ve sahip ataması şart koşulur.
""",
    sure_hedef_dk=35,
)
