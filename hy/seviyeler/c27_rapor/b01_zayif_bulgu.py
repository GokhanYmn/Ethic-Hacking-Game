"""Cilt 27 · Bölüm 1 — Zayıf Bulguyu Güçlendir.

Beceri: zayıf yazılmış (kanıtsız / etkisiz / tutarsız) bir güvenlik bulgusunu teşhis etmek ve onu
aynı şablonda **güçlü** bir bulguya yeniden yazmak. Oyuncuya kasıtlı zayıf bir taslak ile çalışılmış
bir zayıf↔güçlü örnek çifti verilir; oyuncu kusuru bulur, iki yeniden yazımdan iyisini seçer ve
kendisi güçlü bir bulgu yazar.

Vakalar: e-ticaret sipariş sorgusu, hastane randevu portalı, banka hesap özeti. Her tohumda varlık
adresleri, test hesapları, numaralar ve taslak kümesi değişir. Bütün açıklamalar kurgusaldır ve
saldırı yükü içermez; adresler yalnızca `.lab` alanlarıdır.
"""
from __future__ import annotations

import re
from pathlib import Path

from hy.motor.kontrol import Durum, Kume, Metin, Secmeli, Serbest, Sonuc
from hy.motor.seviye import Adim, Gorev, Seviye
from hy.ortak import uretec as u
from hy.seviyeler.c08_meslek import ortak as o

TUM = ["Başlık", "Önem", "Açıklama", "Kanıt", "Etki", "Çözüm"]
ONEMLER = ["Düşük", "Orta", "Yüksek", "Kritik"]

VAKALAR = {
    "pazarix": {
        "ad": "Pazarix — e-ticaret sipariş sorgusu raporu",
        "musteri": "Pazarix", "alan": "pazarix.lab", "kisi": "Tuncay Bey (sistem yöneticisi)",
        "sahne": "Pazarix'in kampanya haftası testi bitti; Selin raporun zayıf kalmış bulgu taslaklarını senin güçlendirmeni istiyor.",
        "varlik_on": "siparis", "yanlis_on": "odeme",
        "baslik": "Sipariş sorgu ekranı başka müşterinin siparişini gösteriyor",
        "sev": "Yüksek",
        "aciklama": "{varlik} üzerindeki sipariş sorgu ucu, sipariş numarasının istek sahibine ait olduğunu denetlemiyor; başka bir müşterinin numarası girildiğinde o siparişin tüm detayını döndürüyor.",
        "kanit": "{t1} ve {t2} test hesapları açıldı; {t1} oturumunda {varlik}/siparis?no={no1} isteğindeki numara {no2} ile değiştirildi ve {t2} hesabına ait sipariş detayı döndü. İstek/yanıt çifti (tester {ip} iş istasyonundan) B1_kanit.txt dosyasında.",
        "etki": "Kimliği doğrulanmış herhangi bir müşteri, numara deneyerek diğer müşterilerin ad, adres ve sipariş bilgilerini okuyabilir; kişisel veri ihlali ve itibar kaybı doğar.",
        "cozum": "Sunucu her istekte sorgulanan sipariş numarasının oturum açan kullanıcıya ait olduğunu doğrulamalı; sahibi olmayan numaralar reddedilmeli.",
        "taslaklar": [
            ("Giriş formu hata mesajında veritabanı adını gösteriyor", "giris"),
            ("Oturum çerezi güvenli bayrak olmadan gönderiliyor", "www"),
            ("Yedek dosyası web kökünden indirilebiliyor", "yedek"),
            ("Ürün yorumu alanı girdiyi süzmeden sayfada gösteriyor", "magaza"),
        ],
    },
    "medora": {
        "ad": "Medora Sağlık — randevu portalı raporu",
        "musteri": "Medora Sağlık", "alan": "medora.lab", "kisi": "Dr. Aslı Hanım (bilgi işlem sorumlusu)",
        "sahne": "Medora'nın hasta portalı testi sona erdi; Selin bulgu taslaklarının zayıf kaldığını, senin güçlendirmeni istiyor.",
        "varlik_on": "randevu", "yanlis_on": "sonuc",
        "baslik": "Randevu görüntüleme ekranı başka hastanın randevusunu gösteriyor",
        "sev": "Yüksek",
        "aciklama": "{varlik} randevu görüntüleme ucu, randevu numarasının istek sahibine ait olup olmadığını denetlemiyor; farklı bir numara girildiğinde başka hastanın randevu ve iletişim bilgileri görüntüleniyor.",
        "kanit": "{t1} ve {t2} test hastaları tanımlandı; {t1} oturumunda {varlik}/randevu?id={no1} isteğindeki kimlik {no2} ile değiştirildi ve {t2} hastasının randevu bilgisi döndü. İstek/yanıt kaydı (tester {ip} iş istasyonundan) B1_kanit.txt dosyasında.",
        "etki": "Giriş yapan herhangi bir hasta, numara deneyerek diğer hastaların randevu ve iletişim bilgilerine ulaşabilir; sağlık verisi mahremiyeti ihlal edilir.",
        "cozum": "Randevu kaydı her istekte oturum açan hastaya ait olacak şekilde sunucuda doğrulanmalı; yetkisiz kayıtlar reddedilmeli.",
        "taslaklar": [
            ("Hata sayfası sürücü ve sürüm bilgisini yazıyor", "portal"),
            ("Tahlil PDF bağlantısı kimlik sormadan açılıyor", "sonuc"),
            ("Oturum çıkışta sunucuda sonlandırılmıyor", "giris"),
            ("Doktor paneli zayıf parolaya izin veriyor", "doktor"),
        ],
    },
    "ferah": {
        "ad": "Ferah Bank — internet şubesi hesap özeti raporu",
        "musteri": "Ferah Bank", "alan": "ferahbank.lab", "kisi": "Hande Hanım (dijital bankacılık ürün sahibi)",
        "sahne": "Ferah Bank'ın internet şubesi testi tamamlandı; Selin denetime gidecek bulgu taslaklarını senin güçlendirmeni istiyor.",
        "varlik_on": "ozet", "yanlis_on": "giris",
        "baslik": "Hesap özeti ucu başka müşterinin hesabını döndürüyor",
        "sev": "Kritik",
        "aciklama": "{varlik} hesap özeti ucu, hesap numarasının istek sahibine ait olduğunu doğrulamıyor; farklı bir müşteri numarası girildiğinde o müşterinin bakiye ve işlem geçmişi dönüyor.",
        "kanit": "{t1} ve {t2} test müşterileri açıldı; {t1} oturumunda {varlik}/ozet?hesap={no1} isteğindeki numara {no2} ile değiştirildi ve {t2} müşterisinin bakiye ve işlem geçmişi döndü. İstek/yanıt çifti (tester {ip} iş istasyonundan) B1_kanit.txt dosyasında.",
        "etki": "Kimliği doğrulanmış herhangi bir müşteri, numara deneyerek diğer müşterilerin bakiye ve işlem geçmişini görebilir; doğrudan finansal veri ihlali ve yasal sorumluluk doğar.",
        "cozum": "Hesap numarasının oturum açan müşteriye ait olduğu her istekte sunucuda doğrulanmalı; yetkisiz hesaplar reddedilmeli.",
        "taslaklar": [
            ("Giriş sayfasında başarısız denemeler için hız sınırı yok", "giris"),
            ("Kampanya sayfası eski bir bileşen sürümü kullanıyor", "kampanya"),
            ("Hata ayrıntıları kullanıcıya gösteriliyor", "sube"),
            ("Transfer isteğinde negatif tutar kabul ediliyor", "transfer"),
        ],
    },
}


def _finding(f: dict, kanit_override: str | None = None) -> dict:
    return {
        "Başlık": f"{f['baslik']} ({f['varlik']})",
        "Önem": f["sev"],
        "Açıklama": f["aciklama"],
        "Kanıt": kanit_override if kanit_override is not None else f["kanit"],
        "Etki": f["etki"],
        "Çözüm": f["cozum"],
    }


def _md(d: dict) -> str:
    return "\n".join(f"{k}: {d[k]}" for k in TUM if k in d) + "\n"


def uret(rng):
    kod = rng.choice(list(VAKALAR))
    v = VAKALAR[kod]
    varlik = f"{v['varlik_on']}.{v['alan']}"
    yanlis = f"{v['yanlis_on']}.{v['alan']}"
    t1, t2 = f"test{rng.randint(1, 4)}", f"test{rng.randint(5, 9)}"
    no1 = rng.randint(10000, 99999)
    no2 = no1 + rng.randint(3, 60)
    ip = u.ic_ip(rng)
    fmt = dict(varlik=varlik, t1=t1, t2=t2, no1=no1, no2=no2, ip=ip)
    f = {
        "id": "B1", "varlik": varlik, "sev": v["sev"],
        "baslik": v["baslik"],
        "aciklama": v["aciklama"].format(**fmt),
        "kanit": v["kanit"].format(**fmt),
        "etki": v["etki"].format(**fmt),
        "cozum": v["cozum"].format(**fmt),
    }

    # zayıf taslağın kusuru: kanıt eksik / etki eksik / varlık tutarsız
    flaw = rng.choice(["kanit", "etki", "tutarlilik"])
    iyi_harf = rng.choice(["a", "b"])

    # görev 4: kanıt içeren/içermeyen küçük taslaklar
    havuz = list(v["taslaklar"])
    rng.shuffle(havuz)
    kanit_sayisi = rng.randint(2, 3)
    bayraklar = [True] * kanit_sayisi + [False] * (len(havuz) - kanit_sayisi)
    rng.shuffle(bayraklar)
    taslaklar = []
    for i, ((baslik, sub), kanitli) in enumerate(zip(havuz, bayraklar), 1):
        taslaklar.append({
            "id": f"T{i}", "baslik": baslik, "host": f"{sub}.{v['alan']}",
            "sev": rng.choice(["Yüksek", "Orta", "Düşük"]), "kanitli": kanitli,
        })

    # çalışılmış örnek (farklı, bilgi sızıntısı bulgusu)
    ovarlik = f"www.{v['alan']}"
    ornek = {
        "zayif": f"{v['musteri']} sitesinde bir güvenlik açığı var; sunucu bazı bilgileri sızdırıyor, en kısa sürede düzeltilmeli.\n",
        "guclu": _md({
            "Başlık": f"Sunucu sürüm bilgisini yanıt başlığında sızdırıyor ({ovarlik})",
            "Önem": "Düşük",
            "Açıklama": f"{ovarlik} sunucusu HTTP yanıtlarında Server başlığıyla tam sürüm numarasını veriyor.",
            "Kanıt": f"`curl -sI http://{ovarlik}` çıktısında tam sürüm numaralı bir Server satırı görüldü; çıktı ornekler/ornek_kanit.txt dosyasına kaydedildi.",
            "Etki": "Saldırgan tam sürümü görüp o sürüme ait bilinen açıkları doğrudan hedefleyebilir; keşif süresini kısaltır.",
            "Çözüm": "Server başlığından sürüm bilgisi kaldırılmalı, yalnızca genel ürün adı bırakılmalı.",
        }),
        "notlar": (
            "Zayıf taslak neden işe yaramaz, güçlü hali ne ekledi:\n\n"
            "1. Belirsiz -> somut: 'bir açık var' yerine hangi varlık (host) ve hangi davranış yazıldı.\n"
            "2. Kanıtsız -> kanıtlı: nasıl doğrulandığı (komut ve dönen satır) eklendi.\n"
            "3. Etkisiz -> etkili: saldırganın bundan ne kazandığı yazıldı.\n"
            "4. Çözümsüz -> uygulanabilir: mühendisin yapacağı somut adım eklendi.\n"
        ),
    }

    kusur_cevap = {
        "kanit": ["kanıt", "kanit"],
        "etki": ["etki"],
        "tutarlilik": ["tutarlılık", "tutarlilik", "tutarsızlık", "tutarsizlik", "tutarsız", "tutarsiz"],
    }[flaw]

    s = {
        "vaka": v["ad"], "f": f, "yanlis": yanlis, "flaw": flaw, "iyi_harf": iyi_harf,
        "taslaklar": taslaklar, "ornek": ornek, "musteri": v["musteri"],
        "metin": {
            "musteri": v["musteri"], "kisi": v["kisi"], "sahne": v["sahne"],
            "varlik": varlik, "f_baslik": f["baslik"], "sev": f["sev"],
        },
        "cevaplar": {
            "kusur": kusur_cevap,
            "iyi_yeniden": iyi_harf,
            "kanitli": [t["id"] for t in taslaklar if t["kanitli"]],
        },
    }
    return s


SABLON = """# Bulgu şablonu — kopyalayıp doldur: guclu_bulgu.md
Başlık: <bulgunun adı ve etkilenen varlık>
Önem: <Kritik | Yüksek | Orta | Düşük>
Açıklama: <açık nedir, hangi varlıkta, nasıl davranıyor>
Kanıt: <nasıl doğrulandı: hangi hesap, hangi istek, dönen yanıt>
Etki: <istismar edilirse saldırgan ne kazanır>
Çözüm: <mühendisin uygulayacağı somut adım>
"""


def _zayif_md(f: dict, yanlis: str, flaw: str) -> str:
    kanit_override = f["kanit"].replace(f["varlik"], yanlis) if flaw == "tutarlilik" else None
    d = _finding(f, kanit_override=kanit_override)
    if flaw == "kanit":
        del d["Kanıt"]
    elif flaw == "etki":
        del d["Etki"]
    return _md(d)


def yaz(lab: Path, s: dict) -> None:
    f = s["f"]
    yanlis = s["yanlis"]
    good_md = _md(_finding(f))
    bad_md = _md(_finding(f, kanit_override=f["kanit"].replace(f["varlik"], yanlis)))

    u.yaz(lab / "sablon.md", SABLON)
    u.yaz(lab / "zayif_bulgu.md", _zayif_md(f, yanlis, s["flaw"]))

    iyi, oteki = s["iyi_harf"], ("b" if s["iyi_harf"] == "a" else "a")
    u.yaz(lab / "yeniden" / f"{iyi}.md", good_md)
    u.yaz(lab / "yeniden" / f"{oteki}.md", bad_md)

    orn = s["ornek"]
    u.yaz(lab / "ornekler" / "zayif_ornek.md", orn["zayif"])
    u.yaz(lab / "ornekler" / "guclu_ornek.md", orn["guclu"])
    u.yaz(lab / "ornekler" / "NOTLAR.txt", orn["notlar"])

    for t in s["taslaklar"]:
        satirlar = [
            f"Başlık: {t['baslik']} ({t['host']})",
            f"Önem: {t['sev']}",
            f"Açıklama: {t['host']} üzerinde gözlemlenen bir sorun: {t['baslik'][0].lower() + t['baslik'][1:]}.",
        ]
        if t["kanitli"]:
            satirlar.append(f"Kanıt: {t['host']} üzerinde test hesabıyla yapılan istek ve dönen yanıt {t['id']}_kanit.txt dosyasına kaydedildi.")
        u.yaz(lab / "taslaklar" / f"{t['id']}.md", "\n".join(satirlar) + "\n")

    u.yaz(lab / "OKUBENI.txt",
          f"{s['musteri']} — bulgu güçlendirme çalışması\n\n"
          "zayif_bulgu.md     güçlendireceğin zayıf taslak (görev 1 ve 3)\n"
          "yeniden/           aynı bulgunun iki yeniden yazımı: a.md, b.md (görev 2)\n"
          "taslaklar/         kanıt içeren/içermeyen küçük taslaklar (görev 4)\n"
          "ornekler/          çalışılmış örnek: zayif_ornek.md, guclu_ornek.md, NOTLAR.txt\n"
          "sablon.md          bulgu şablonu (6 alan)\n"
          "guclu_bulgu.md     SENİN yazacağın güçlü bulgu (görev 3)\n")


def _guclu_yazildi(b) -> Sonuc:
    s = b.senaryo
    f = s["f"]
    yol = b.lab / "guclu_bulgu.md"
    if not yol.exists():
        return Sonuc(False, "Lab klasöründe `guclu_bulgu.md` yok. Şablonu kopyalayıp doldur: `cp sablon.md guclu_bulgu.md`.")
    ham = yol.read_text(encoding="utf-8", errors="replace")
    alanlar = o.alan_oku(ham, TUM)
    eksik = [a for a in ("baslik", "onem", "aciklama", "kanit", "etki", "cozum") if a not in alanlar]
    if eksik:
        return Sonuc(False, "Şu alanlar eksik: " + ", ".join(eksik) + ". Her alan `Alan: değer` biçiminde olmalı.", yakin=True)
    for ad, deger in alanlar.items():
        if (ad != "onem" and len(deger) < 15) or deger.startswith("<") or not deger:
            return Sonuc(False, f"`{ad}` alanı boş ya da hâlâ şablon metni gibi duruyor. Kendi cümlelerinle doldur (en az bir cümle).", yakin=True)
    onem = o.ascii_norm(alanlar["onem"])
    if o.ascii_norm(f["sev"]) not in onem or any(o.ascii_norm(x) in onem for x in ONEMLER if x != f["sev"]):
        return Sonuc(False, "Önem derecesi zayıf taslaktaki doğru dereceden farklı. Tek bir önem derecesi yaz ve zayıf taslaktakini aynen taşı.", yakin=True)
    hostlar = set(re.findall(r"[a-z0-9.-]+\.lab", ham.lower()))
    if f["varlik"] not in hostlar:
        return Sonuc(False, f"Bulgu hangi sistemde? Varlık adını (`{f['varlik']}`) başlıkta ve kanıtta geçir.", yakin=True)
    yabanci = hostlar - {f["varlik"]}
    if yabanci:
        return Sonuc(False, "Rapor tutarsız: farklı bir varlık adı kalmış (" + ", ".join(sorted(yabanci)) + "). Bulgudaki her adres aynı sistemi göstermeli.", yakin=True)
    if f["varlik"] not in alanlar["kanit"].lower():
        return Sonuc(False, "Kanıt hangi sistemde üretildiğini söylemeli: varlık adı kanıtta da geçsin.", yakin=True)
    if len(alanlar["kanit"].split()) < 6:
        return Sonuc(False, "Kanıt çok kısa; nasıl doğruladığını yaz (hangi hesap, hangi istek, dönen yanıt).", yakin=True)
    if len(alanlar["cozum"].split()) < 4:
        return Sonuc(False, "Çözüm çok kısa; mühendisin uygulayabileceği somut bir adım yaz (en az 4 kelime).", yakin=True)
    return Sonuc(True, "Güçlü bulgu: eksiksiz, doğru önemde, tutarlı ve kanıtlı. Mühendis bunu doğrulayıp düzeltmeye başlayabilir.")


def coz(lab: Path, s: dict) -> dict:
    kusur = o.sh(
        "if ! grep -q '^Kanıt:' zayif_bulgu.md; then echo kanit; "
        "elif ! grep -q '^Etki:' zayif_bulgu.md; then echo etki; "
        "else bh=$(grep '^Başlık:' zayif_bulgu.md | grep -oE '[a-z0-9.-]+\\.lab' | head -1); "
        "kh=$(grep '^Kanıt:' zayif_bulgu.md | grep -oE '[a-z0-9.-]+\\.lab' | head -1); "
        "[ \"$bh\" != \"$kh\" ] && echo tutarlilik; fi", lab)
    iyi = o.sh(
        "for p in yeniden/a.md yeniden/b.md; do "
        "n=$(grep -cE '^(Başlık|Önem|Açıklama|Kanıt|Etki|Çözüm):' \"$p\"); "
        "h=$(grep -oE '[a-z0-9.-]+\\.lab' \"$p\" | sort -u | wc -l); "
        "if [ \"$n\" -eq 6 ] && [ \"$h\" -eq 1 ]; then basename \"$p\" .md; fi; done", lab)
    kanitli = o.sh("for p in taslaklar/*.md; do grep -q '^Kanıt:' \"$p\" && basename \"$p\" .md; done", lab)

    f = s["f"]
    (lab / "guclu_bulgu.md").write_text(_md(_finding(f)), encoding="utf-8")

    cozum = {1: kusur, 2: iyi, 3: "", 4: kanitli,
             6: "Güçlü bulgu kanıtlı, tutarlı ve uygulanabilir olduğu için mühendis onu doğrulayıp ertesi gün düzeltmeye başlayabilir; zayıf taslak ise yalnızca bir kaygı listesidir."}
    return o.sec_doldur(cozum, GOREVLER, lab, s)


ADIMLAR = [
    Adim("İyi bulgu yazılmaz, yeniden yazılır", """
Bir pentester'ın ilk yazdığı bulgu çoğu zaman **zayıftır**: aceleyle yazılmış, eksik ya da belirsiz.
Değerli olan bu taslağı teslim etmek değil, onu **güçlendirmektir**. Bu bölümde eldeki zayıf bir
taslağı teşhis edip güçlü bir bulguya çevireceksin. Önce klasörde ne olduğuna bak:
""", komut="cat OKUBENI.txt"),
    Adim("Zayıf bulgu neye benzer", """
Çalışılmış bir örnek var: aynı açığın önce zayıf, sonra güçlü hali. Zayıf olan tek belirsiz bir cümle;
ne varlık söylüyor, ne kanıt, ne de çözüm. Önce onu oku:
""", komut="cat ornekler/zayif_ornek.md", sonra="""
Bu cümleyle mühendis ne yapacağını bilemez: hangi sistem? Nasıl doğrulandı? Ne yapmalı? Zayıf bulgunun
dört klasik kusuru: **belirsiz** (hangi varlık belli değil), **kanıtsız**, **etkisiz** (saldırgan ne
kazanır yazılmamış) ve **çözümsüz/uygulanamaz**.
"""),
    Adim("Güçlü hali ve farkı", """
Şimdi aynı açığın güçlü haline ve neyin değiştiğini anlatan nota bak:
""", komut="cat ornekler/guclu_ornek.md", sonra="""
`cat ornekler/NOTLAR.txt` ile dört iyileştirmeyi oku. İyi bulgu **somut** (hangi varlık),
**kanıtlı** (nasıl doğrulandı), **tutarlı** (başlıktaki varlık kanıtta da aynı) ve **eyleme dönüktür**
(çözümü uygulanabilir).
"""),
    Adim("Şablon: altı alan", """
Ekipler bulguları ortak bir şablona yazar; böylece rapor tutarlı ve taranabilir olur. Şablonu gör:
""", komut="cat sablon.md", sonra="""
Alanlar `Alan: değer` biçimindedir. Görev 3'te bunu `cp sablon.md guclu_bulgu.md` ile kopyalayıp
`nano` ile dolduracaksın.
"""),
    Adim("Teşhis: alanları say", """
Bir taslağın kusurunu bulmanın hızlı yolu alan başlıklarını saymaktır. Zayıf taslakta kaç alan var?
""", komut="grep -cE '^(Başlık|Önem|Açıklama|Kanıt|Etki|Çözüm):' zayif_bulgu.md", sonra="""
Altıdan azsa bir alan eksiktir (büyük olasılıkla kanıt ya da etki). Altıysa alanlar vardır ama
**tutarsızlık** olabilir: `Başlık:` ve `Kanıt:` satırlarındaki varlık adını karşılaştır.

**Hacker gözüyle:** İyi yazılmış bir bulgu, saldırganın gelecekte hangi kapıyı kullanacağını müşteriye
gösterip o kapıyı kapattırır. Çözdüğün her makine için kısa bir bulgu yazmak hem pekiştirir hem portföyün olur.
"""),
]

GOREVLER = [
    Gorev("`zayif_bulgu.md` önceki testten kalma bir bulgu taslağı. Bulgunun kendisi doğru ama **zayıf yazılmış**. "
          "En büyük kusuru hangisi? (`kanıt`, `etki` ya da `tutarlılık`)",
          Metin("kusur", bicim="kanıt, etki ya da tutarlılık"),
          ("Şablonun altı alanını hatırla: Başlık, Önem, Açıklama, Kanıt, Etki, Çözüm. Taslakta hepsi var mı; varsa hepsi aynı sistemi mi gösteriyor?",
           "Alanları say: `grep -cE '^(Başlık|Önem|Açıklama|Kanıt|Etki|Çözüm):' zayif_bulgu.md`. Altıdan azsa eksik olan alan kusurdur.",
           "Altı alan da varsa `Başlık:` ve `Kanıt:` satırlarındaki `.lab` adresini karşılaştır; farklıysa kusur tutarlılıktır."),
          puan=40, baslik="Kusuru teşhis et"),
    Gorev("`yeniden/` klasöründe aynı bulgunun iki **yeniden yazımı** var (`a.md`, `b.md`). İkisi de altı alanı doldurmuş; "
          "ama yalnızca biri **tutarlı** (başlıktaki varlık ile kanıttaki varlık aynı). Hangisi güçlü? Harfini yaz (a ya da b).",
          Metin("iyi_yeniden", on_ekleri_at=("yeniden_", "yeniden/", "yeniden "), son_ekleri_at=(".md",),
                sadece_ad=True, bicim="harf (a veya b)"),
          ("İki dosyayı da `cat yeniden/a.md yeniden/b.md` ile oku. Fark alan sayısında değil, varlık adında.",
           "Bir dosyadaki farklı `.lab` adreslerini say: `grep -oE '[a-z0-9.-]+\\.lab' yeniden/a.md | sort -u`. Kaç farklı varlık geçiyor?",
           "Başlıkta bir varlık, kanıtta başka varlık geçen dosya tutarsızdır; tek bir varlık gösteren dosya güçlü olandır."),
          puan=30, baslik="İyi yeniden yazım"),
    Gorev("**Yeniden yaz:** `zayif_bulgu.md`'deki bulguyu, `<<varlik>>` varlığı için `sablon.md` biçiminde `guclu_bulgu.md` "
          "dosyasına **güçlü** olarak yaz. Altı alan da dolu olsun; önem derecesi doğru, varlık adı başlıkta ve kanıtta tutarlı, "
          "kanıt somut (nasıl doğruladın), çözüm uygulanabilir olsun. Bitince `cevap 3` yaz.",
          Durum(_guclu_yazildi, cozum="`cp sablon.md guclu_bulgu.md` yapıp altı alanı doldur; `<<varlik>>` adını hem başlıkta hem kanıtta "
                "geçir, önem derecesi `<<sev>>` olmalı, kanıtta nasıl doğruladığını (hesap, istek, yanıt) yaz."),
          ("Şablonu kopyala, sonra her satırı kendi cümlelerinle doldur. Örnek için `ornekler/guclu_ornek.md`'ye bak.",
           "Kanıt'ta hangi test hesabıyla ne yaptığını ve ne döndüğünü yaz; varlık adını (`<<varlik>>`) başlıkta ve kanıtta aynı biçimde geçir.",
           "`cp sablon.md guclu_bulgu.md && nano guclu_bulgu.md`; önemi zayıf taslaktan aynen taşı, çözüme mühendisin uygulayacağı somut adımı yaz."),
          puan=70, baslik="Güçlü bulguyu yaz"),
    Gorev("`taslaklar/` klasöründe birkaç küçük bulgu taslağı var. Hangileri **kanıt içeriyor** (yani `Kanıt:` alanı dolu)? "
          "Kimliklerini yaz (örn. `T1 T3`).",
          Kume("kanitli", tur="metin", bicim="bulgu kimlikleri (örn. T1 T3)",
               sik_hatalar=lambda g, b, bg: "Soru hangilerinin kanıt içerdiği; Kanıt satırı olmayan taslakları yazma."),
          ("Her taslakta `Kanıt:` satırı olan var, olmayan var. Kanıt satırı olanları ayıkla.",
           "`grep -l '^Kanıt:' taslaklar/*.md` kanıt içeren dosyaları listeler.",
           "Listelenen dosya adlarındaki `T#` kısmı cevabın; kanıt satırı olmayanları yazma."),
          puan=30, baslik="Kanıtlı taslaklar"),
    Gorev("Neden bir bulguyu **yeniden yazmak** (ilk taslağı güçlendirmek) bu kadar önemlidir?",
          Secmeli([
              ("İlk taslak çoğu kez eksik kalır; yeniden yazmak bulguyu kanıtlı ve uygulanabilir yapar",
               "Doğru: ilk taslak çoğu zaman eksik ya da belirsizdir; yeniden yazmak onu kanıtlı, tutarlı ve uygulanabilir yapar."),
              ("Yeniden yazmak raporu uzattığı için müşteri daha profesyonel bulur ve bu yüzden tercih edilir",
               "Yanlış: değer rapor uzunluğunda değil; uzun ama belirsiz bir bulgu da işe yaramaz. Değer netlik ve kanıttadır."),
              ("Yeniden yazınca bulgunun önem derecesi kendiliğinden yükselir ve rapor yöneticiye çok daha etkileyici gelir",
               "Yanlış: önem derecesi etkiye ve istismar kolaylığına bağlıdır; yazımı düzeltmek dereceyi değiştirmez."),
              ("İlk taslak nasılsa geçerlidir; yeniden yazmak yalnızca biçimsel bir süs olduğundan aslında gereksizdir",
               "Yanlış: zayıf bulgu mühendise yol göstermez; yeniden yazmak biçim değil, işe yararlık meselesidir."),
          ], dogru=0),
          ("Raporun değeri uzunlukta mı, yoksa mühendise yol göstermesinde mi?",
           "İlk taslak neden çoğu zaman teslim edilmez? Eksik ya da belirsiz olması neyi engeller?",
           "Doğru şık, ilk taslağın eksik olduğunu ve yeniden yazmanın bulguyu uygulanabilir kıldığını söyleyen şık."),
          puan=20, baslik="Neden yeniden yazmak"),
    Gorev("Tek cümlede: güçlü (yeniden yazılmış) bulgu, zayıf taslaktan **neden daha değerli**? Cevabını tırnak içinde yaz.",
          Serbest("Güçlü bulgu kanıtlı, tutarlı ve uygulanabilir olduğu için mühendis onu doğrulayıp ertesi gün düzeltmeye "
                  "başlayabilir; zayıf taslak ise yalnızca bir kaygı listesidir.", min_kelime=10),
          ("Mühendis bir bulguyu neyle 'ertesi gün düzeltmeye' başlar?",
           "Kanıt, tutarlılık ve uygulanabilir çözüm mühendise ne sağlar?",
           "Örnek yapı: 'Güçlü bulgu [kanıtlı/tutarlı/uygulanabilir] olduğu için [mühendis doğrular ve düzeltir]; zayıf taslak [yalnızca kaygı listesidir].'"),
          puan=30, baslik="Neden daha değerli"),
]


def _kapanis():
    return """
İyi bulgu yazılmaz, **yeniden** yazılır: ilk taslak çoğu zaman belirsiz, kanıtsız ya da tutarsızdır.
Kötü bulgu yazımının üç klasik biçimi: **belirsiz** ("sistemde bir sorun var"), **eksik** (kanıtsız ya
da çözümsüz) ve **tutarsız** (başlıkta bir varlık, kanıtta başkası). Güçlendirmek demek, aynı açığı
somut varlıkla, doğrulanabilir kanıtla ve uygulanabilir çözümle yeniden anlatmaktır. Saldırgan bakışıyla:
iyi rapor, saldırganın kullanacağı kapıyı müşteriye gösterip kapattırır. Mavi takım bakışıyla: kanıtlı
bir bulgu, aynı zamanda savunmanın hangi davranışı izlemesi gerektiğini de söyler.
"""


SEVIYE = Seviye(
    kimlik="c27b01",
    cilt=27,
    bolum=1,
    baslik="Zayıf Bulguyu Güçlendir",
    brifing="""
<<sahne>> Müşteri <<musteri>>'in teknik ekibinden <<kisi>> raporu dört gözle bekliyor.

Selin masana üç şey bırakıyor: önceki testten kalan **zayıf bir bulgu taslağı** (`zayif_bulgu.md`),
aynı bulgunun iki farklı **yeniden yazımı** (`yeniden/`) ve çalışılmış bir **örnek çift** (`ornekler/`:
aynı açığın zayıf ve güçlü hali).

"Bulgu zaten doğru," diyor Selin, "ama bu haliyle mühendis ne yapacağını anlamaz. Önce kusurunu teşhis
et, sonra onu <<varlik>> için şablona göre **yeniden yaz**: kanıtlı, tutarlı, uygulanabilir."

Mert ekliyor: "İlk taslağı kimse teslim etmez. İyi bulgu yazılmaz, **yeniden** yazılır."
""",
    adimlar=ADIMLAR,
    gorevler=GOREVLER,
    uret=uret,
    yaz=yaz,
    coz=coz,
    kapanis=_kapanis(),
    gercek_hayat="""
- **Önem derecesi hesaplanabilir olmalı:** CVSS gibi ortak puanlama sistemleri, "bence kritik" yerine
  etki ve istismar kolaylığı gibi nesnel ölçütlere dayanır; böylece iki pentester aynı bulguya aynı
  dereceyi verir. Güçlü bir bulgu, derecesinin nedenini de gösterir.
- **Rapor yapısı pratikte:** PTES ve OWASP test rehberlerindeki rapor bölümleri bulgunun aynı
  anatomisini kullanır: başlık, önem, açıklama, kanıt, etki ve çözüm. Bu yapı, bulguyu hem yöneticinin
  hem mühendisin kullanabileceği biçimde taranabilir kılar.
- **Tespit ve önleme (rapor kalitesi):** Çapraz inceleme (ikinci bir uzmanın raporu okuması), şablon
  zorunluluğu ve her bulgunun kanıtlı olması; belirsiz, tutarsız ve kanıtsız bulguların müşteriye
  ulaşmasını daha teslim öncesinde engeller.
""",
    sure_hedef_dk=25,
    on_kosul=("c08b02",),
)
