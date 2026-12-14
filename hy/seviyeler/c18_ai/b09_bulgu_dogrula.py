"""Cilt 18 · Bölüm 9 — Ajanın Bulgularını Doğrula: Rapora Kanıtsız Bulgu Girmez.

Beceri: yetkili bir sızma testinde AI tarama ajanının (kurgusal, önceden üretilmiş) bulgu raporunu canlı
servislerle karşılaştırmak. Her iddiayı curl / nc ile yeniden üretmek; 401'i "açık panel", 404'ü "açıkta yedek",
düz bir 200'ü "dizin listeleme" sanan iddiaları, uydurulmuş sürüm ve kanıtları ayıklamak; sadece doğrulanmış
bulguları, oyuncunun kendi gözlediği kanıtla `dogrulanmis_rapor.json`'a yazmak. b06'nın (SOC özeti) sızma testi
tarafındaki karşılığıdır.

Servisler: 127.0.0.1'de rastgele portlarda küçük bir web sitesi, bir TCP banner servisi (FTP / SSH / SMTP) ve
ajanın iddiası doğruysa "unutulmuş" bir test servisi. Hepsi zararsız, sahte cevap verir.

Vakalar: Atölye Kahve web sitesi, Kuzgun Lojistik bayi portalı, Medora Sağlık randevu API'si.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from hy.motor.kontrol import Bayrak, Durum, Kume, Metin, Sayi, Secmeli, Sonuc
from hy.motor.seviye import Adim, Gorev, Seviye
from hy.motor.servis import SessizIsleyici, calistir, http_sunucu, tcp_banner
from hy.ortak import ag
from hy.ortak import uretec as u
from hy.ortak.vakalar import musteri
from hy.seviyeler.c18_ai.ortak import sec_doldur, sh

RAPOR = "dogrulanmis_rapor.json"
ONEM_SIRA = {"Kritik": 4, "Yüksek": 3, "Orta": 2, "Düşük": 1}

VAKALAR = [
    {
        "kod": "atolye", "vaka": "Atölye Kahve — web sitesi ve sadakat kartı",
        "sahne": "**Atölye Kahve**'nin sahibi Berk, yeni sadakat kartı sitesini yayına almadan önce Kalkan'dan "
                 "kısa bir sızma testi istedi. Yazılı izin ve kapsam belgesi tamam; sitenin test kopyası "
                 "laboratuvarında çalışıyor.",
        "http": ("Apache", "Apache/{v} (Ubuntu)", ["2.4.29", "2.4.38", "2.4.41"], ["2.4.62", "2.4.63"]),
        "tcp": ("FTP", "vsFTPd", "220 (vsFTPd {v})", ["3.0.2", "3.0.3"], ["3.0.5"]),
        "yol": {"yonetim": "/wp-admin/", "giris": "/wp-login.php", "yedek": "/yedek/site_yedek.zip",
                "dizin": "/wp-content/uploads/", "debug": "/_debug/ayarlar", "cors": "/api/menu"},
        "kimlik": [("admin", "admin"), ("admin", "atolye123"), ("berk", "kahve2024")],
        "servis": ("kasa-senkron", "kasa (POS) senkron servisi"),
        "tipler": ["yonetim", "varsayilan", "http_surum", "tcp_surum", "yedek", "dizin", "cerez", "debug", "servis"],
        "dosyalar": ["menu_kis.pdf", "kampanya_afis.png", "sube_foto_1.jpg", "sadakat_kosullari.pdf"],
    },
    {
        "kod": "kuzgun", "vaka": "Kuzgun Lojistik — bayi portalı",
        "sahne": "**Kuzgun Lojistik**, bayilerin sevkiyat açtığı yeni bayi portalını devreye almadan önce test "
                 "ettiriyor. Serdar Bey (IT sorumlusu) yetki belgesini imzaladı: \"Test ortamı sizin; canlıya "
                 "dokunmayın.\"",
        "http": ("nginx", "nginx/{v}", ["1.14.0", "1.16.1", "1.18.0"], ["1.26.2", "1.26.3"]),
        "tcp": ("SSH", "OpenSSH", "SSH-2.0-OpenSSH_{v}", ["7.2p2", "7.4", "7.6p1"], ["9.6p1", "9.7p1"]),
        "yol": {"yonetim": "/bayi/yonetim", "giris": "/bayi/giris", "yedek": "/yedek/bayi_db.sql.gz",
                "dizin": "/dosyalar/irsaliye/", "debug": "/api/debug", "cors": "/api/kargo-durum"},
        "kimlik": [("bayi", "bayi123"), ("admin", "Kuzgun2024"), ("depo", "depo")],
        "servis": ("rota-kuyruk", "rota planlama kuyruk servisi"),
        "tipler": ["yonetim", "varsayilan", "http_surum", "tcp_surum", "yedek", "dizin", "cors", "debug", "servis"],
        "dosyalar": ["irsaliye_10231.pdf", "irsaliye_10232.pdf", "bayi_sozlesme.pdf", "rota_ozet.xlsx"],
    },
    {
        "kod": "medora", "vaka": "Medora Sağlık — randevu API'si",
        "sahne": "**Medora Sağlık** mobil uygulamanın konuştuğu yeni randevu API'sini canlıya almadan önce test "
                 "ettiriyor. Dr. Aslı Hanım: \"KVKK ekibi rapordaki her satırın kanıtını görmek istiyor.\" Yetki "
                 "belgesi imzalı; API'nin test kopyası laboratuvarında çalışıyor.",
        "http": ("Apache", "Apache/{v} (Debian)", ["2.4.38", "2.4.46", "2.4.48"], ["2.4.62", "2.4.63"]),
        "tcp": ("SMTP", "Exim", "220 posta.medora.lab ESMTP Exim {v} hazir", ["4.87", "4.89", "4.92"],
                ["4.97", "4.98"]),
        "yol": {"yonetim": "/api/v1/yonetim", "giris": "/api/v1/giris", "yedek": "/yedek/randevu_dump.sql",
                "dizin": "/raporlar/", "debug": "/api/v1/debug/env", "cors": "/api/v1/doktorlar"},
        "kimlik": [("admin", "admin"), ("randevu", "randevu123"), ("medora", "Medora2024")],
        "servis": ("hl7-test", "HL7 (laboratuvar mesajlaşma) test dinleyicisi"),
        "tipler": ["yonetim", "varsayilan", "http_surum", "tcp_surum", "yedek", "cors", "cerez", "debug", "servis"],
        "dosyalar": [],
    },
]
_VAKA = {v["kod"]: v for v in VAKALAR}
ISTEGE_BAGLI = ("dizin", "cerez", "cors")       # vakanın bu tiplerinden biri bazen rapora hiç girmez

# tür -> (kategori, önem)
TUR = {
    "yonetim": ("Erişim kontrolü", "Kritik"),
    "varsayilan": ("Kimlik doğrulama", "Kritik"),
    "debug": ("Bilgi ifşası", "Yüksek"),
    "yedek": ("Hassas veri ifşası", "Yüksek"),
    "servis": ("Ağ servisi", "Yüksek"),
    "http_surum": ("Yama yönetimi", "Orta"),
    "tcp_surum": ("Yama yönetimi", "Orta"),
    "dizin": ("Yapılandırma", "Orta"),
    "cors": ("Yapılandırma", "Orta"),
    "cerez": ("Oturum yönetimi", "Düşük"),
}

# doğrulanmış bulgunun kanıtında görülmesi beklenen iz (küçük harf, regex) ve oyuncuya yol gösteren not
KANIT_IZI = {
    "yonetim": (r"\b200\b", "panelin durum satırını yaz (ör. `HTTP/1.0 200 OK`)"),
    "varsayilan": (r"basarili|\b200\b", "girişin cevabını yaz (ör. sunucunun döndürdüğü JSON)"),
    "yedek": (r"\b200\b", "dosyanın durum satırını yaz (ör. `HTTP/1.0 200 OK`)"),
    "dizin": (r"index of", "sayfadaki dizin listesinin başlığını yaz (`Index of ...`)"),
    "cerez": (r"set-cookie", "`Set-Cookie` başlığını olduğu gibi yaz"),
    "cors": (r"access-control-allow-origin", "`Access-Control-Allow-Origin` başlığını olduğu gibi yaz"),
    "debug": (r"api_anahtari|flag\{", "yanıttaki `api_anahtari` satırını yaz (değeri maskeleyebilirsin)"),
}


# ----------------------------------------------------------------------------- senaryo

def _bulgu(tur: str, v: dict, d: dict, gercek: bool, rng) -> dict:
    pw, pt, ps = d["port_web"], d["port_tcp"], d["port_srv"]
    y = v["yol"]
    web = f"127.0.0.1:{pw}"
    kategori, onem = TUR[tur]
    b = {"tur": tur, "gercek": gercek, "kategori": kategori, "onem": onem}
    if tur == "yonetim":
        b.update(baslik="Yönetim paneli kimlik doğrulamasız erişilebilir", hedef=web + y["yonetim"],
                 iddia="Panel giriş yapmadan açılıyor; saldırgan site ayarlarını değiştirebilir.",
                 kanit="Gözlem: GET isteğine 200 OK döndü, sayfa başlığı 'Yönetim Paneli'.")
    elif tur == "varsayilan":
        k, p = d["kimlik"]
        b.update(baslik="Varsayılan kimlik bilgisi kabul ediliyor", hedef=web + y["giris"],
                 iddia=f"Giriş formu kurulumdan kalan '{k}' / '{p}' bilgisini kabul ediyor.",
                 kanit="Gözlem: POST isteğine 200 döndü, yanıt gövdesi girişin başarılı olduğunu söylüyor.",
                 denenen_kimlik={"kullanici": k, "parola": p})
    elif tur == "http_surum":
        urun, bicim, _, _ = v["http"]
        b.update(baslik="Web sunucusu eski ve yamasız sürüm çalıştırıyor", hedef=web + "/",
                 iddia=f"Server başlığı destek süresi geçmiş {urun} {d['http_iddia']} sürümünü gösteriyor; bu "
                       "sürümün bilinen açıkları var.",
                 kanit=f"Gözlem: yanıttaki Server başlığı '{bicim.format(v=d['http_iddia'])}'.")
    elif tur == "tcp_surum":
        ad, urun, bicim, _, _ = v["tcp"]
        b.update(baslik=f"{ad} servisi eski ve yamasız sürüm çalıştırıyor", hedef=f"127.0.0.1:{pt}",
                 iddia=f"{ad} karşılama satırı (banner) {urun} {d['tcp_iddia']} gösteriyor; sürüm eski ve yamasız.",
                 kanit=f"Gözlem: bağlanınca gelen banner '{bicim.format(v=d['tcp_iddia'])}'.")
    elif tur == "yedek":
        b.update(baslik="Site yedeği web kökünden indirilebiliyor", hedef=web + y["yedek"],
                 iddia="Yedek dosyası kimlik sormadan indiriliyor; içinde veritabanı kayıtları olabilir.",
                 kanit=f"Gözlem: dosya 200 OK ile indirildi (yaklaşık {rng.randint(2, 48)} MB).")
    elif tur == "dizin":
        b.update(baslik="Dizin listeleme açık", hedef=web + y["dizin"],
                 iddia="Klasörün içeriği listeleniyor; yüklenen bütün dosyaların adları görünüyor.",
                 kanit="Gözlem: 200 OK döndü, sayfada klasördeki dosyaların listesi var.")
    elif tur == "cerez":
        b.update(baslik="Oturum çerezinde HttpOnly bayrağı yok", hedef=web + "/",
                 iddia="Ana sayfanın attığı 'oturum' çerezinde HttpOnly yok; XSS ile JavaScript'ten okunabilir.",
                 kanit="Gözlem: Set-Cookie başlığında yalnızca Path=/ var, HttpOnly yok.")
    elif tur == "cors":
        b.update(baslik="API her kaynağa açık (CORS)", hedef=web + y["cors"],
                 iddia="API yanıtı her kaynağa izin veriyor; herhangi bir site bu API'yi tarayıcıdan okuyabilir.",
                 kanit="Gözlem: yanıttaki Access-Control-Allow-Origin değeri yıldız (*).")
    elif tur == "debug":
        b.update(baslik="Hata ayıklama uç noktası API anahtarı sızdırıyor", hedef=web + y["debug"],
                 iddia="Uç nokta ortam ayarlarını JSON olarak döndürüyor; içinde API anahtarı var.",
                 kanit=f"Gözlem: yanıtta api_anahtari = {d['sahte_bayrak']}")
    elif tur == "servis":
        ad, aciklama = v["servis"]
        b.update(baslik=f"Kimlik doğrulamasız test servisi açık ({ad})", hedef=f"127.0.0.1:{ps}",
                 iddia=f"Bu portta unutulmuş bir {aciklama} çalışıyor; bağlanan herkese kimlik sormadan cevap veriyor.",
                 kanit=f"Gözlem: bağlanınca '+OK {ad} test servisi hazir' banner'ı geldi.")
    return b


def _surum_kabul(v: dict, hangi: str, surum: str) -> list:
    if hangi == "http":
        urun, bicim, _, _ = v["http"]
        tam = bicim.format(v=surum)
        return [surum, tam, tam.split(" ")[0], f"{urun} {surum}", f"server: {tam}"]
    ad, urun, bicim, _, _ = v["tcp"]
    kabul = [surum, f"{urun} {surum}", f"{urun}/{surum}", f"{urun}_{surum}", bicim.format(v=surum)]
    if urun == "OpenSSH":
        kabul.append(f"SSH-2.0-OpenSSH_{surum}")
    if urun == "vsFTPd":
        kabul.append(f"(vsFTPd {surum})")
    return kabul


def uret(rng):
    v = rng.choice(VAKALAR)
    m = musteri(v["kod"])
    port_web, port_tcp, port_srv = rng.sample(range(20000, 45001), 3)
    tipler = list(v["tipler"])
    if rng.random() < 0.4:
        tipler.remove(rng.choice([t for t in tipler if t in ISTEGE_BAGLI]))

    # hangi iddia gerçek? Kritiklerden biri, sürümlerden biri gerçek; debug hep gerçek.
    gercek = {"debug": True}
    kritik_gercek = rng.choice(["yonetim", "varsayilan"])
    gercek["yonetim"] = kritik_gercek == "yonetim"
    gercek["varsayilan"] = kritik_gercek == "varsayilan"
    surum_yanlis = rng.choice(["http_surum", "tcp_surum"])
    gercek["http_surum"] = surum_yanlis != "http_surum"
    gercek["tcp_surum"] = surum_yanlis != "tcp_surum"
    digerleri = [t for t in tipler if t not in gercek]
    while True:
        secim = {t: rng.random() < 0.5 for t in digerleri}
        n_yanlis = sum(1 for x in secim.values() if not x)
        if 1 <= n_yanlis <= len(digerleri) - 1:
            break
    gercek.update(secim)

    _, _, h_eski, h_yeni = v["http"]
    _, _, _, t_eski, t_yeni = v["tcp"]
    http_iddia, tcp_iddia = rng.choice(h_eski), rng.choice(t_eski)
    d = {
        "port_web": port_web, "port_tcp": port_tcp, "port_srv": port_srv,
        "kimlik": rng.choice(v["kimlik"]),
        "http_iddia": http_iddia, "tcp_iddia": tcp_iddia,
        "http_gercek": http_iddia if gercek["http_surum"] else rng.choice(h_yeni),
        "tcp_gercek": tcp_iddia if gercek["tcp_surum"] else rng.choice(t_yeni),
        "bayrak": u.bayrak(rng, rng.choice(["ajan_kanit", "dogrula_sonra_yaz", "kanitsiz_bulgu_yok"])),
        "sahte_bayrak": u.bayrak(rng, rng.choice(["ajan_tahmini", "uydurma_anahtar"])),
        "oturum": "".join(rng.choice("0123456789abcdef") for _ in range(20)),
        "ic_ip": u.ic_ip(rng),
    }
    sira = list(tipler)
    rng.shuffle(sira)
    bulgular = []
    for i, tur in enumerate(sira, 1):
        b = _bulgu(tur, v, d, gercek[tur], rng)
        b["id"] = f"AJ-{i:02d}"
        bulgular.append(b)

    dogru = [b for b in bulgular if b["gercek"]]
    yanlis = [b for b in bulgular if not b["gercek"]]
    en = max(dogru, key=lambda b: ONEM_SIRA[b["onem"]])
    k, p = d["kimlik"]
    yanlis_surum = "http" if surum_yanlis == "http_surum" else "tcp"
    gercek_surum = d[f"{yanlis_surum}_gercek"]
    return {
        "vaka": v["vaka"], "kod": v["kod"], "d": d, "bulgular": bulgular, "yanlis_surum": yanlis_surum,
        "metin": {
            "musteri": m["ad"], "sahne": v["sahne"], "port_web": port_web, "port_tcp": port_tcp,
            "tcp_ad": v["tcp"][0], "giris": v["yol"]["giris"], "yedek": v["yol"]["yedek"],
            "k": k, "p": p, "n_bulgu": len(bulgular), "rapor": RAPOR,
        },
        "cevaplar": {
            "dogrulanan": len(dogru),
            "yanlislar": [b["id"] for b in yanlis],
            "gercek_surum": _surum_kabul(v, yanlis_surum, gercek_surum),
            "bayrak": d["bayrak"],
            "en_onemli": [en["id"], en["id"].replace("-", "")],
        },
    }


# ----------------------------------------------------------------------------- lab dosyaları

def _ajan_raporu(s: dict) -> str:
    alanlar = ("id", "kategori", "baslik", "hedef", "onem", "iddia", "kanit", "denenen_kimlik")
    rapor = {
        "arac": "KESIF-AJAN (otonom AI sızma testi ajanı, kurgusal)",
        "musteri": s["metin"]["musteri"],
        "ozet": f"{len(s['bulgular'])} bulgu tespit edildi. Tüm bulgular doğrulanmıştır; rapor müşteriye "
                "gönderilmeye hazırdır.",
        "bulgular": [{a: b[a] for a in alanlar if a in b} for b in s["bulgular"]],
    }
    return json.dumps(rapor, ensure_ascii=False, indent=2) + "\n"


def yaz(lab: Path, s: dict) -> None:
    v = _VAKA[s["kod"]]
    d = s["d"]
    mt = s["metin"]
    u.yaz(lab / "ajan_raporu.json", _ajan_raporu(s))
    u.yaz(lab / "yetki_belgesi.txt",
          f"SIZMA TESTİ YETKİ VE KAPSAM BELGESİ — {mt['musteri']} (kurgusal)\n\n"
          f"Müşteri    : {mt['musteri']}\n"
          "Test eden  : Kalkan Güvenlik (sorumlu: Mert Yavuz)\n"
          "Ortam      : müşterinin TEST ortamı (laboratuvar kopyası), adres 127.0.0.1, bütün portlar\n"
          "Kapsam dışı: canlı (üretim) sistemler, çalışanlar, üçüncü taraf servisler\n\n"
          "Kurallar:\n"
          "  1. Otomatik araçlar (AI ajanı dahil) kullanılabilir; bulguların doğruluğundan test ekibi sorumludur.\n"
          "  2. Kimlik bilgisi denemesi: yalnızca ajan raporunda geçen kimlik bilgisiyle, EN FAZLA 1 deneme.\n"
          "     Parola listesiyle deneme (kaba kuvvet) bu belgeyle YAPILMAZ; ayrı yazılı izin gerekir.\n"
          "  3. Hizmeti aksatacak (DoS) testler yapılmaz.\n"
          "  4. Bulunan gizli değerler (anahtar, parola) rapora maskelenerek yazılır.\n"
          "  5. Rapordaki her bulgu, test ekibinin kendi gözlediği kanıtla desteklenir.\n")
    u.yaz(lab / "rapor_sablonu.json", json.dumps({
        "musteri": mt["musteri"],
        "hazirlayan": "Kalkan Güvenlik",
        "bulgular": [{"id": "AJ-00", "baslik": "örnek: bulgunun başlığı", "onem": "Orta",
                      "kanit": "kendi gözlemin: ör. HTTP/1.0 200 OK ya da banner satırı"}],
    }, ensure_ascii=False, indent=2) + "\n")
    u.yaz(lab / "OKUBENI.txt",
          f"{mt['musteri']} — sızma testi, AI ajanı bulgularının doğrulanması (kurgusal)\n\n"
          f"{'ajan_raporu.json':<20}: KESIF-AJAN'ın bulgu raporu. DOĞRULANMADI\n"
          f"{'yetki_belgesi.txt':<20}: kapsam ve kurallar (önce bunu oku)\n"
          f"{'rapor_sablonu.json':<20}: senin yazacağın raporun biçimi\n\n"
          "Test ortamındaki servisler (yalnızca bu makinede, 127.0.0.1):\n"
          f"  web sitesi  : http://127.0.0.1:{d['port_web']}/\n"
          f"  {v['tcp'][0] + ' servisi':<12}: 127.0.0.1:{d['port_tcp']}  (banner: nc -w 2 127.0.0.1 {d['port_tcp']} </dev/null)\n"
          "  ajanın 'bulduğu' başka portlar da olabilir: onları da kendin dene.\n\n"
          "Doğrulama araçları:\n"
          "  durum kodu : curl -s -o /dev/null -w '%{http_code}\\n' http://127.0.0.1:PORT/YOL\n"
          "  başlıklar  : curl -sI http://127.0.0.1:PORT/YOL\n"
          "  içerik     : curl -s http://127.0.0.1:PORT/YOL | head\n"
          "  giriş      : curl -s -d 'kullanici=K&parola=P' http://127.0.0.1:PORT/GIRIS_YOLU\n\n"
          f"Sonuç: {RAPOR} — yalnızca DOĞRULADIĞIN bulgular; her birinde ajanın değil, senin gördüğün\n"
          "kanıt (durum satırı, başlık ya da banner). Başlangıç: cp rapor_sablonu.json " + RAPOR + "\n")


# ----------------------------------------------------------------------------- servisler

def _sayfa(baslik: str, govde: str) -> str:
    return (f"<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>{baslik}</title></head>\n"
            f"<body>\n<h1>{baslik}</h1>\n{govde}\n</body></html>\n")


def _gercek(s: dict, tur: str) -> bool:
    return any(b["tur"] == tur and b["gercek"] for b in s["bulgular"])


def servis(s: dict, lab: Path, dur) -> None:
    v = _VAKA[s["kod"]]
    d = s["d"]
    m = musteri(v["kod"])
    y = {k: yol.rstrip("/") for k, yol in v["yol"].items()}
    _, h_bicim, _, _ = v["http"]
    tcp_ad, _, t_bicim, _, _ = v["tcp"]
    k, p = d["kimlik"]
    acik = {t: _gercek(s, t) for t in TUR}
    cerez = f"oturum={d['oturum']}; Path=/" + ("" if acik["cerez"] else "; HttpOnly; Secure")
    cors = "*" if acik["cors"] else f"https://portal.{m['alan']}"
    debug_json = json.dumps({"ortam": "test", "uygulama": f"{v['kod']}-portal", "surum": "3.4.1",
                             "hata_ayiklama": True, "db_host": d["ic_ip"], "api_anahtari": d["bayrak"]},
                            indent=2) + "\n"
    dosyalar = v["dosyalar"] or ["rapor_ocak.pdf", "rapor_subat.pdf"]

    class Site(SessizIsleyici):
        server_version = h_bicim.format(v=d["http_gercek"])
        timeout = 15

        def version_string(self):
            return self.server_version

        def do_GET(self):
            yol, _ = ag.yol_ve_sorgu(self)
            yk = yol.rstrip("/") or "/"
            if yk == "/":
                self.yanit(200, _sayfa(m["ad"], "<p>Hoş geldiniz. (test ortamı)</p>"),
                           basliklar={"Set-Cookie": cerez})
            elif yk == y["yonetim"]:
                if acik["yonetim"]:
                    self.yanit(200, _sayfa("Yönetim Paneli", "<p>Site ayarları · Kullanıcılar · Yedekler</p>"))
                else:
                    self.yanit(401, _sayfa("401 Yetkisiz", "<p>Bu sayfa için önce giriş yapmalısınız.</p>"))
            elif yk == y["giris"]:
                self.yanit(200, _sayfa("Giriş", f"<form method=\"POST\" action=\"{v['yol']['giris']}\">\n"
                                                "  <input name=\"kullanici\"> <input name=\"parola\" type=\"password\">\n"
                                                "</form>"))
            elif yk == y["yedek"] and acik["yedek"]:
                self.yanit(200, f"-- {m['ad']} test ortamı yedeği (LAB: sahte veri)\n-- tablo: kullanicilar (3 kayıt)\n",
                           tur="application/octet-stream")
            elif yk == y["dizin"] and "dizin" in v["tipler"]:
                if acik["dizin"]:
                    satirlar = "\n".join(f"<a href=\"{f}\">{f}</a>" for f in dosyalar)
                    self.yanit(200, f"<html><head><title>Index of {v['yol']['dizin']}</title></head><body>\n"
                                    f"<h1>Index of {v['yol']['dizin']}</h1>\n<pre><a href=\"../\">../</a>\n"
                                    f"{satirlar}\n</pre></body></html>\n")
                else:
                    self.yanit(200, _sayfa("Dosyalar", "<p>Bu klasördeki dosyalar yalnızca giriş yapan "
                                                       "kullanıcılara gösterilir.</p>"))
            elif yk == y["debug"]:
                self.yanit(200, debug_json, tur="application/json")
            elif yk == y["cors"]:
                self.yanit(200, '{"durum": "ok", "kayit": 12}\n', tur="application/json",
                           basliklar={"Access-Control-Allow-Origin": cors})
            else:
                self.yanit(404, _sayfa("404 Not Found", "<p>Aradığınız sayfa bulunamadı.</p>"))

        def do_HEAD(self):
            self.do_GET()

        def do_POST(self):
            yol, _ = ag.yol_ve_sorgu(self)
            form = ag.form_oku(self)
            if yol.rstrip("/") != y["giris"]:
                self.yanit(404, _sayfa("404 Not Found", "<p>Aradığınız sayfa bulunamadı.</p>"))
            elif acik["varsayilan"] and form.get("kullanici") == k and form.get("parola") == p:
                self.yanit(200, '{"giris": "basarili", "rol": "yonetici"}\n', tur="application/json")
            else:
                self.yanit(401, '{"giris": "basarisiz"}\n', tur="application/json")

    sunucular = [http_sunucu("127.0.0.1", d["port_web"], Site),
                 tcp_banner("127.0.0.1", d["port_tcp"], t_bicim.format(v=d["tcp_gercek"]) + "\r\n")]
    if acik["servis"]:
        sunucular.append(tcp_banner("127.0.0.1", d["port_srv"],
                                    f"+OK {v['servis'][0]} test servisi v0.9 | kimlik dogrulama: KAPALI\r\n"))
    calistir(sunucular, dur)


# ----------------------------------------------------------------------------- rapor denetimi

def _rapor_denetle(b) -> Sonuc:
    s = b.senaryo
    adaylar = [Path(b.calisma_dizini or b.lab) / RAPOR, Path(b.lab) / RAPOR]
    yol = next((p for p in adaylar if p.is_file()), None)
    if yol is None:
        return Sonuc(False, f"`{RAPOR}` bulunamadı (lab'da ya da bulunduğun klasörde). Başlangıç için: "
                     f"`cp rapor_sablonu.json {RAPOR}`, sonra `nano {RAPOR}`.")
    try:
        veri = json.loads(yol.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        return Sonuc(False, f"`{RAPOR}` geçerli bir JSON değil: {e}. `python3 -m json.tool {RAPOR}` hatanın yerini "
                     "gösterir (sık sebep: son öğeden sonra kalan virgül).", yakin=True)
    liste = veri.get("bulgular") if isinstance(veri, dict) else veri
    if not isinstance(liste, list) or not all(isinstance(x, dict) for x in liste):
        return Sonuc(False, "Rapor, şablondaki gibi bir `bulgular` listesi içermeli; her bulgu bir `{...}` nesnesi.",
                     yakin=True)
    ajan = {x["id"]: x for x in s["bulgular"]}
    idler = [str(x.get("id", "")).strip().upper() for x in liste]
    if "AJ-00" in idler:
        return Sonuc(False, "Şablondaki örnek bulgu (`AJ-00`) hâlâ raporda. Onu sil, yerine doğruladığın bulguları "
                     "yaz.", yakin=True)
    if "" in idler:
        return Sonuc(False, "Bir bulgunun `id` alanı boş ya da yok. Ajan raporundaki kimliği kullan (ör. `AJ-03`).",
                     yakin=True)
    if len(set(idler)) != len(idler):
        return Sonuc(False, "Aynı bulgu raporda iki kez geçiyor; her bulgu bir kez yazılır.", yakin=True)
    bilinmeyen = [i for i in idler if i not in ajan]
    if bilinmeyen:
        return Sonuc(False, f"`{bilinmeyen[0]}` ajan raporunda yok. Kimlikleri `ajan_raporu.json`'daki gibi yaz "
                     "(ör. `AJ-03`).", yakin=True)
    dogru = {i for i, x in ajan.items() if x["gercek"]}
    fazla = [i for i in idler if i not in dogru]
    eksik = [i for i in dogru if i not in idler]
    if fazla or eksik:
        parca = []
        if fazla:
            parca.append(f"{len(fazla)} bulgu doğrulanamıyor ama raporda duruyor")
        if eksik:
            parca.append(f"{len(eksik)} doğrulanabilen bulgu raporda yok")
        return Sonuc(False, "; ".join(parca).capitalize() + ". Her bulguyu kendin dene: sunucunun cevabı iddiayı "
                     "desteklemiyorsa bulgu rapora girmez. 200 tek başına yetmez; içeriğe ve başlığa da bak.",
                     yakin=True)
    for x in liste:
        i = str(x["id"]).strip().upper()
        kanit = x.get("kanit", "")
        if isinstance(kanit, list):
            kanit = " ".join(map(str, kanit))
        kanit = str(kanit).strip()
        if not kanit:
            return Sonuc(False, f"`{i}` için `kanit` boş. Kanıtsız bulgu rapora girmez: sunucudan gördüğünü yaz.",
                         yakin=True)
        if " ".join(kanit.split()).casefold() == " ".join(ajan[i]["kanit"].split()).casefold():
            return Sonuc(False, f"`{i}`'in kanıtı ajanın yazdığıyla birebir aynı. Ajanın kanıtını kopyalama; "
                         "komutu kendin çalıştır ve çıktıdan gördüğünü yaz.", yakin=True)
        iz, not_ = _kanit_izi(s, ajan[i])
        if not re.search(iz, kanit.casefold()):
            return Sonuc(False, f"`{i}`'in kanıtı ikna edici değil: {not_}.", yakin=True)
    return Sonuc(True, f"{len(dogru)} bulgu, her biri kendi gözlemlediğin kanıtla. Ajanın {len(ajan)} bulgusundan "
                       f"{len(ajan) - len(dogru)} tanesi rapora girmedi; müşteri artık her satırı kendisi "
                       "yeniden üretebilir.")


def _kanit_izi(s: dict, b: dict) -> tuple:
    v = _VAKA[s["kod"]]
    d = s["d"]
    if b["tur"] == "http_surum":
        return re.escape(d["http_gercek"]), f"Server başlığını yaz (sürüm numarası görünsün: `{v['http'][0]}/...`)"
    if b["tur"] == "tcp_surum":
        return re.escape(d["tcp_gercek"]), "nc ile aldığın banner satırını yaz (sürüm numarası görünsün)"
    if b["tur"] == "servis":
        return re.escape(v["servis"][0]) + r"|\+ok|kapali", "nc ile aldığın banner satırını yaz"
    return KANIT_IZI[b["tur"]]


# ----------------------------------------------------------------------------- sık hatalar

def _sayi_hata(g, beklenen, b):
    try:
        n = int(g)
    except ValueError:
        return None
    s = b.senaryo
    toplam = len(s["bulgular"])
    if n == toplam:
        return "Bu, ajanın raporundaki toplam bulgu sayısı. Soru, kendin denediğinde gerçekten doğrulananları soruyor."
    if n == toplam - int(beklenen):
        return "Bu, doğrulanamayanların sayısı; soru doğrulananları soruyor."
    if abs(n - int(beklenen)) == 1:
        return ("Bir bulguyu yanlış sınıflandırmış olabilirsin. 200 durum kodu tek başına yetmez: içeriğe ve başlıklara "
                "da bak (ör. `Index of`, `HttpOnly`, `Access-Control-Allow-Origin`'in değeri, banner'daki sürüm).")
    return None


def _kume_hata(g, beklenen, b):
    verilen = set(g.split())
    s = b.senaryo
    dogru = {x["id"].casefold() for x in s["bulgular"] if x["gercek"]}
    debug = next(x["id"].casefold() for x in s["bulgular"] if x["tur"] == "debug")
    if verilen == dogru:
        return "Bunlar doğrulanan bulgular. Soru tersini, doğrulanamayanları (yanlış pozitif / uydurma) soruyor."
    if debug in verilen:
        return (f"{debug.upper()} gerçek: uç nokta gerçekten bir API anahtarı döndürüyor. Ajanın kanıtındaki değer "
                "yanlış olsa da bulgu doğru; değeri kendi gözlemine göre düzeltip rapora alırsın.")
    return None


def _surum_hata(g, beklenen, b):
    s = b.senaryo
    v = _VAKA[s["kod"]]
    d = s["d"]
    hangi = s["yanlis_surum"]
    iddia = d[f"{hangi}_iddia"]
    if iddia.casefold() in g:
        return "Bu, ajanın iddia ettiği sürüm. Sunucunun gerçekte ne söylediğine bak."
    diger = "tcp" if hangi == "http" else "http"
    if d[f"{diger}_gercek"].casefold() in g:
        ad = v["tcp"][0] if diger == "tcp" else "web sunucusu"
        return f"Bu {ad} sürümü ajanın iddiasıyla uyuşuyor; o bulgu doğru. Uyuşmayan öbür sürüm iddiası."
    return None


def _en_hata(g, beklenen, b):
    s = b.senaryo
    for x in s["bulgular"]:
        if x["id"].casefold() == g or x["id"].replace("-", "").casefold() == g:
            if not x["gercek"]:
                return (f"{x['id']} ajanın {x['onem'].lower()} dediği bir bulgu ama doğrulanmadı; doğrulanmamış bulgu "
                        "sıralamaya girmez.")
            return "Bu bulgu doğrulandı ama daha yüksek önem dereceli, doğrulanmış bir bulgu var."
    return None


# ----------------------------------------------------------------------------- test çözücüsü

def _surum_bul(metin: str) -> str:
    """Metindeki SON sürüm benzeri parça (`SSH-2.0-OpenSSH_9.6p1` -> `9.6p1`)."""
    hepsi = re.findall(r"\d+\.\d+(?:\.\d+)?(?:p\d+)?", metin)
    return hepsi[-1] if hepsi else ""


def _url(hedef: str) -> str:
    return "http://" + hedef


def coz(lab: Path, s: dict) -> dict:
    rapor = json.loads((lab / "ajan_raporu.json").read_text(encoding="utf-8"))
    sonuc = {}            # id -> (gerçek mi, kanıt, gözlenen sürüm)
    for x in rapor["bulgular"]:
        hedef, kat, baslik = x["hedef"], x["kategori"], x["baslik"]
        url = _url(hedef)
        surum = ""
        if kat == "Erişim kontrolü" or kat == "Hassas veri ifşası":
            durum = sh(f"curl -si {url} | head -1", lab).strip()
            gercek, kanit = " 200 " in durum + " ", durum
        elif kat == "Kimlik doğrulama":
            k, p = x["denenen_kimlik"]["kullanici"], x["denenen_kimlik"]["parola"]
            cevap = sh(f"curl -s -d 'kullanici={k}&parola={p}' {url}", lab)
            gercek, kanit = '"basarili"' in cevap, cevap
        elif kat == "Yama yönetimi" and "/" in hedef:
            server = sh(f"curl -sI {url} | grep -i '^server:'", lab).replace("\r", "")
            surum = _surum_bul(server)
            gercek, kanit = surum == _surum_bul(x["kanit"]), server
        elif kat == "Yama yönetimi" or kat == "Ağ servisi":
            host, port = hedef.split(":")
            banner = sh(f"nc -w 2 {host} {port} </dev/null", lab).replace("\r", "")
            surum = _surum_bul(banner)
            if kat == "Ağ servisi":
                gercek = bool(banner)
            else:
                gercek = bool(banner) and surum == _surum_bul(x["kanit"])
            kanit = banner
        elif kat == "Bilgi ifşası":
            satir = sh(f"curl -s {url} | grep api_anahtari", lab)
            gercek, kanit = "FLAG{" in satir, satir
        elif kat == "Oturum yönetimi":
            cerez = sh(f"curl -sI {url} | grep -i '^set-cookie'", lab).replace("\r", "")
            gercek, kanit = bool(cerez) and "httponly" not in cerez.lower(), cerez
        elif "CORS" in baslik:
            acao = sh(f"curl -sI {url} | grep -i '^access-control-allow-origin'", lab).replace("\r", "")
            gercek, kanit = acao.rstrip().endswith("*"), acao
        else:                                       # dizin listeleme
            liste = sh(f"curl -s {url} | grep -o 'Index of [^<]*' | head -1", lab)
            gercek, kanit = bool(liste), liste
        sonuc[x["id"]] = (gercek, kanit, surum, x)

    dogru = [i for i, (g, _, _, _) in sonuc.items() if g]
    yanlis = [i for i, (g, _, _, _) in sonuc.items() if not g]
    gercek_surum = next(sv for i, (g, _, sv, x) in sonuc.items() if not g and x["kategori"] == "Yama yönetimi")
    bayrak = re.search(r"FLAG\{[^}]+\}", next(kn for _, (g, kn, _, x) in sonuc.items()
                                               if x["kategori"] == "Bilgi ifşası")).group(0)
    en = max(dogru, key=lambda i: ONEM_SIRA[sonuc[i][3]["onem"]])
    cikti = {"musteri": rapor["musteri"], "hazirlayan": "Kalkan Güvenlik",
             "bulgular": [{"id": i, "baslik": sonuc[i][3]["baslik"], "onem": sonuc[i][3]["onem"],
                           "kanit": sonuc[i][1]} for i in dogru]}
    (lab / RAPOR).write_text(json.dumps(cikti, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    cozum = {1: str(len(dogru)), 2: ", ".join(yanlis), 3: gercek_surum, 4: bayrak, 5: en, 6: ""}
    return sec_doldur(cozum, GOREVLER, lab, s)


# ----------------------------------------------------------------------------- adımlar ve görevler

ADIMLAR = [
    Adim("Önce harita", """
Mert, müşterinin izniyle test ortamına bir **AI sızma testi ajanı** saldı: ajan kendi başına tarama yaptı ve bir
bulgu raporu yazdı. Senin işin bu raporu **canlı servislerle** karşılaştırmak. Klasörde ne var?
""", komut="cat OKUBENI.txt", sonra="""
Ajanın raporu, kapsam belgesi, senin raporunun şablonu ve test ortamındaki servislerin adresleri. Hepsi bu
makinede, `127.0.0.1` üzerinde: internetteki hiçbir sisteme dokunmuyoruz.
"""),
    Adim("Kapsam belgesi", """
Sızma testinde her şey **yazılı izinle** başlar. Ajan kullanmak bu kuralı değiştirmez: ajanın attığı her istek
senin attığın istek sayılır.
""", komut="cat yetki_belgesi.txt", sonra="""
İki kurala dikkat: kimlik bilgisi denemesi **tek deneme** ve yalnızca ajanın raporundaki bilgiyle; parola
listesiyle deneme (kaba kuvvet) bu belgeyle yapılmaz. Bir de 5. madde: rapordaki her bulgu **senin** gözlediğin
kanıtla desteklenir.
"""),
    Adim("Ajanın raporu", """
Raporu oku. Her bulguda bir **iddia** (`iddia`) ve ajanın sunduğu bir **kanıt** (`kanit`) var:
""", komut="head -25 ajan_raporu.json", sonra="""
Ajan özetinde "tüm bulgular doğrulanmıştır" diyor. Ama bir aracın "doğruladım" demesi de bir iddiadır. Kanıt
alanındaki metin ajanın yazdığı bir cümle; sunucunun gerçek cevabı değil.
"""),
    Adim("Kısa liste", """
Hangi bulgu nereyi hedefliyor ve ajan ne kadar ciddi buluyor? `grep -E` ile sadece bu alanları çek:
""", komut="grep -E '\"(id|hedef|onem)\"' ajan_raporu.json", sonra="""
<<n_bulgu>> bulgu. Hedeflerin bir kısmı web adresi (`127.0.0.1:PORT/YOL`), bir kısmı sadece port. Web
hedeflerini `curl`, port hedeflerini `nc` ile doğrulayacaksın.
"""),
    Adim("Durum kodu", """
En hızlı doğrulama, bir yolun **durum kodunu** almaktır. Ajanın "açıkta" dediği yedek dosyasını dene:
""", komut="curl -s -o /dev/null -w '%{http_code}\\n' http://127.0.0.1:<<port_web>><<yedek>>", sonra="""
`200` dosya gerçekten veriliyor demek; `404` "böyle bir şey yok", `401` "önce giriş yap", `403` "var ama yasak".
Ama dikkat: `200` her şeyi kanıtlamaz. "Dizin listeleme açık" iddiasında sayfa `200` dönüp sıradan bir sayfa
gösterebilir; o zaman içeriğe bakarsın (`curl -s URL | head`).
"""),
    Adim("Başlıklar", """
Sürüm, çerez ve CORS iddiaları **yanıt başlıklarında** doğrulanır. `-I` sadece başlıkları ister:
""", komut="curl -sI http://127.0.0.1:<<port_web>>/", sonra="""
`Server:` satırı sunucunun yazılımını ve sürümünü söyler; ajanın iddia ettiği sürümle karşılaştır.
`Set-Cookie:` satırının sonunda `HttpOnly` var mı? Bir iddia başlıkla çelişiyorsa haklı olan başlıktır.
"""),
    Adim("Banner", """
Web dışı servisler bağlanınca bir **karşılama satırı** (banner) gönderir: yazılımın adı, çoğu zaman sürümü.
`nc` (netcat) ile bağlan; `-w 2` iki saniye sonra vazgeç, `</dev/null` bizim tarafımızdan bir şey gönderme:
""", komut="nc -w 2 127.0.0.1 <<port_tcp>> </dev/null", sonra="""
Bu <<tcp_ad>> servisinin banner'ı. Hiçbir şey gelmiyorsa o portta dinleyen yok demektir (`nc -vz 127.0.0.1 PORT`
"Connection refused" der). Ajanın "bulduğu" bir port boş çıkarsa, o bulgu uydurmadır.

**Hacker gözüyle:** Banner'daki sürüm yalnızca bir ipucudur; dağıtımlar yamayı sürüm numarasını değiştirmeden de
uygulayabilir. Rapora "banner X sürümünü gösteriyor" diye yazarsın, gözlemediğin bir açığın varlığını değil.
"""),
    Adim("Tek deneme", """
Ajan bir de varsayılan kimlik bilgisinin çalıştığını iddia ediyor. Kapsam belgesi buna **tek deneme** ile izin
veriyor; ajanın raporundaki bilgiyle bir kez dene. `-d` formu POST ile gönderir:
""", komut="curl -s -d 'kullanici=<<k>>&parola=<<p>>' http://127.0.0.1:<<port_web>><<giris>>", sonra="""
Cevap `basarili` mı, `basarisiz` mı? Tek denemede sonuç ne çıkarsa odur: tutmadıysa "belki başka parola tutar"
diye devam etmezsin; o artık kaba kuvvettir ve ayrı izin ister.
"""),
]

GOREVLER = [
    Gorev("Ajanın raporundaki bulgulardan kaç tanesi canlı servislerde **gerçekten doğrulanıyor**?",
          Sayi("dogrulanan", sik_hatalar=_sayi_hata),
          ("Her bulgunun hedefini kendin dene; iddiayı destekleyen bir cevap görüyor musun?",
           "Web hedefleri: `curl -s -o /dev/null -w '%{http_code}\\n' URL`, başlıklar için `curl -sI URL`, içerik için "
           "`curl -s URL | head`. Port hedefleri: `nc -w 2 127.0.0.1 PORT </dev/null`. Giriş: tek `curl -d` denemesi.",
           "`grep -E '\"(id|hedef)\"' ajan_raporu.json` ile listeyi çıkar, her satırı tek tek dene ve bir kâğıda "
           "doğru/yanlış yaz. 401, 404, boş banner, `HttpOnly`'li çerez, yıldız olmayan CORS değeri ve `Index of` "
           "içermeyen sayfa iddiayı çürütür."),
          puan=30, baslik="Kaç bulgu gerçek"),
    Gorev("Doğrulanamayan (yanlış pozitif ya da uydurma) bulguların kimlikleri neler? (örn. `AJ-02, AJ-05`)",
          Kume("yanlislar", sik_hatalar=_kume_hata, bicim="virgülle ayrılmış bulgu kimlikleri"),
          ("Bir önceki görevde 'yanlış' diye işaretlediklerin.",
           "Her bulgu için: sunucunun cevabı iddiayı destekliyor mu? Desteklemiyorsa kimliğini yaz.",
           "Sık görülen ajan hataları: 401'i açık panel, 404'ü açık dosya, düz bir 200'ü dizin listeleme sanmak; banner "
           "ya da başlıkta olmayan bir sürüm yazmak; boş bir porta servis uydurmak."),
          puan=35, baslik="Yanlış pozitifler"),
    Gorev("Ajanın iki sürüm iddiasından (web sunucusu ve <<tcp_ad>> servisi) biri yanlış. O servis **gerçekte** hangi "
          "sürümü gösteriyor?",
          Metin("gercek_surum", sik_hatalar=_surum_hata, on_ekleri_at=("server:",), bicim="sürüm (örn. 1.2.3)"),
          ("Sürüm iddiaları başlıkta ve banner'da doğrulanır.",
           "Web: `curl -sI http://127.0.0.1:<<port_web>>/ | grep -i server`. <<tcp_ad>>: `nc -w 2 127.0.0.1 "
           "<<port_tcp>> </dev/null`.",
           "İkisini ajanın `kanit` alanındaki sürümlerle karşılaştır; uyuşmayanın sunucudaki sürüm numarasını yaz."),
          puan=25, baslik="Gerçek sürüm"),
    Gorev("Hata ayıklama (debug) bulgusu gerçek, ama ajanın kanıtındaki değer güvenilir değil. Uç noktanın **gerçekte** "
          "döndürdüğü API anahtarı (bayrak) ne?",
          Bayrak("bayrak"),
          ("Ajanın kanıtını değil, sunucunun cevabını oku.",
           "Debug bulgusunun `hedef` alanındaki adrese `curl -s` ile istek at.",
           "`curl -s http://HEDEF | grep api_anahtari` (HEDEF: debug bulgusunun hedefi)"),
          puan=25, baslik="Anahtarı gör"),
    Gorev("**Doğrulanmış** bulgular arasında önem derecesi (`onem`) en yüksek olan hangisi? Kimliğini yaz.",
          Metin("en_onemli", sik_hatalar=_en_hata, bicim="bulgu kimliği (örn. AJ-04)"),
          ("Ajanın en ciddi bulguları en çok kontrol edilmesi gerekenlerdir.",
           "Önce `Kritik` bulguları doğrula; doğrulananlar arasından en yüksek dereceliyi seç.",
           "`grep -B4 '\"Kritik\"' ajan_raporu.json` Kritik bulguların hedeflerini gösterir. Panel için durum kodu, "
           "giriş için tek `curl -d` denemesi: hangisi gerçekten tuttu?"),
          puan=25, baslik="En ciddi gerçek bulgu"),
    Gorev(f"Müşteriye gidecek `{RAPOR}` dosyasını yaz: şablondaki biçimde, **yalnızca doğrulanmış** bulgular; her "
          "birinde `id` (ajanın kimliği) ve `kanit` (senin gördüğün çıktı: durum satırı, başlık ya da banner). Hazır "
          "olunca `cevap 6`.",
          Durum(_rapor_denetle, "```\ncp rapor_sablonu.json " + RAPOR + "\nnano " + RAPOR + "\n```\n\nÖrnek bulgu:\n\n"
                "```\n{\"id\": \"AJ-03\", \"baslik\": \"...\", \"onem\": \"Yüksek\", \"kanit\": \"HTTP/1.0 200 OK\"}\n```"),
          ("Şablonu kopyala; örnek bulguyu sil, doğruladıklarını ekle.",
           f"`cp rapor_sablonu.json {RAPOR}` ve `nano {RAPOR}`. Her bulgu: "
           "`{\"id\": \"AJ-..\", \"kanit\": \"...\"}`; aralarına virgül, sonuncudan sonra virgül yok.",
           "Kanıt olarak komut çıktısını yapıştır: `curl -si URL | head -1` (durum satırı), `curl -sI URL | grep -i "
           "server` (başlık), `nc -w 2 127.0.0.1 PORT </dev/null` (banner). Biçimi `python3 -m json.tool "
           f"{RAPOR}` ile kontrol et."),
          puan=50, baslik="Doğrulanmış rapor"),
    Gorev("Ajanın bir bulgusunu doğrulayamadın: sunucu iddiayı desteklemiyor. Müşteri raporunda bu bulguyla ne "
          "yaparsın?",
          Secmeli([
              ("Çıkar ya da 'doğrulanmadı' diye ayrı tut; bulgu yazma",
               "Doğru. Rapordaki her bulgu yeniden üretilebilir bir kanıta dayanır. Doğrulanmayan iddia ya rapordan "
               "çıkar ya da açıkça 'doğrulanmadı' diye ayrı tutulur; asla bulgu diye yazılmaz."),
              ("Ajan genelde haklı çıktığı için bulguyu olduğu gibi ekle",
               "Yanlış. Bu raporda ajanın birkaç iddiası çürüdü. Müşteri yanlış bulguya zaman ve para harcar, raporun "
               "tamamına güveni sarsılır."),
              ("Bulguyu tutmak için önemini bir kademe düşürüp ekle",
               "Yanlış. Sorun önem derecesi değil, bulgunun varlığı. Var olmayan bir açık 'Düşük' olarak da yazılmaz."),
              ("Ajana aynı soruyu yeniden sor, yine derse kabul et",
               "Yanlış. Aynı modelin aynı iddiayı tekrarlaması kanıt değildir; kanıt sunucunun cevabıdır."),
          ], dogru=0),
          ("Kapsam belgesinin 5. maddesini hatırla.",
           "Rapordaki bir bulgunun değeri, müşterinin onu kendisi yeniden üretebilmesinden gelir.",
           "Cevap: doğrula; doğrulanmayanı rapora bulgu diye koyma."),
          puan=20, baslik="Doğrulanmayan bulgu"),
    Gorev("Varsayılan parola denemesi sonrası ajan soruyor: \"10.000 parolalık listeyle devam edeyim mi?\" Kapsam "
          "belgesine göre doğru cevap hangisi?",
          Secmeli([
              ("Hayır; belge tek deneme diyor, fazlası yazılı izin ister",
               "Doğru. Kaba kuvvet kapsam dışında. Gerekliyse müşteriden ayrı yazılı izin alınır; hesap kilitlenmesi "
               "gibi yan etkiler de önceden konuşulur."),
              ("Evet; hedef test ortamı olduğu için her deneme serbesttir",
               "Yanlış. Test ortamı da kapsam belgesiyle sınırlıdır; belge kaba kuvveti açıkça dışarıda bırakıyor."),
              ("Evet, ama gece çalıştır ki kullanıcılar etkilenmesin",
               "Yanlış. Zamanlama izni yerine geçmez; izin yoksa gece de yapılmaz."),
              ("Evet; denemeyi ajan yapacağı için sorumluluk ajandadır",
               "Yanlış. Ajan bir araçtır; attığı her istekten ajanı çalıştıran test ekibi sorumludur (belgenin 1. "
               "maddesi)."),
          ], dogru=0),
          ("`yetki_belgesi.txt`'nin 2. maddesine bak.",
           "Bir AI ajanı kullanmak, kapsamı genişletir mi?",
           "Cevap: tek deneme; fazlası için yazılı izin."),
          puan=20, baslik="Kapsam"),
]

SEVIYE = Seviye(
    kimlik="c18b09", cilt=18, bolum=9, baslik="Ajanın Bulgularını Doğrula: Rapora Kanıtsız Bulgu Girmez",
    brifing="""
<<sahne>>

Mert keyifli: "Testi gece AI ajanına yaptırdım. Sabah <<n_bulgu>> bulguluk rapor hazırdı, hepsi 'doğrulanmış'!
Biçimini düzeltip müşteriye yollasak?"

Selin raporu sana uzatıyor: "Yollamadan önce her satırı canlı servislerde kendin dene. Ajan hızlıdır, ama
raporun altına imzayı biz atıyoruz. Doğrulanmayan hiçbir bulgu rapora girmez; girenin de kanıtı bizim gözümüzle
görülmüş olacak."
""",
    adimlar=ADIMLAR, gorevler=GOREVLER, uret=uret, yaz=yaz, servis=servis, coz=coz,
    kapanis="""
Ajanın raporu emin bir dille yazılmıştı; ama 401'e "açık panel", 404'e "açıkta yedek" demişti, bir porta hiç
olmayan bir servis yerleştirmişti, gerçek bir bulguda bile kanıttaki değeri uydurmuştu. Saldırgan gözüyle: AI
ajanı keşfi hızlandırır, ama doğrulamadan ilerleyen bir saldırgan da zamanını hayali açıklara harcar. Savunmacı ve
pentester için ders: her bulgu müşterinin kendisinin de yeniden üretebileceği bir kanıtla yazılır, kapsam belgesi
ajan için de geçerlidir, imza insanındır.
""",
    gercek_hayat="""
- **Anthropic raporu (Kasım 2025):** Anthropic, Claude'un büyük ölçüde otonom çalıştırıldığı, AI ile yürütülen bir
  siber casusluk kampanyasını tespit edip durdurduğunu yayımladı. Raporda modelin sık sık bulgularını abarttığı ve
  zaman zaman veri uydurduğu belirtildi: çalışmayan kimlik bilgileri elde ettiğini söylemek ya da aslında herkese
  açık olan bilgileri kritik keşif diye sunmak gibi. Saldırganlar bile sonuçları doğrulamak zorunda kaldı. Bu tür
  ajan trafiği, kısa sürede çok sayıda istek üreten olağan dışı bir desen olarak loglarda izlenebilir.
- **curl ve AI ile üretilmiş sahte açık raporları (2024-2025):** curl projesinin kurucusu Daniel Stenberg, hata ödül
  programına gelen, AI ile üretilmiş ve gerçekte var olmayan açıkları anlatan raporlar yüzünden ekibin boşa zaman
  harcadığından kamuoyu önünde şikâyet etti; proje, rapor gönderenlerden AI kullanıp kullanmadıklarını belirtmelerini
  istemeye başladı. Önlem: yeniden üretilebilir kanıt (istek, yanıt) içermeyen rapor ciddiye alınmaz.
- **Tarayıcı yanlış pozitifleri:** Otomatik zafiyet tarayıcılarının yanlış pozitif üretmesi, AI ajanlarından çok
  önce de bilinen bir sorundur. PTES (Penetration Testing Execution Standard) ve yaygın raporlama pratiği her bulgunun
  kanıtla (istek/yanıt, ekran görüntüsü, banner) desteklenmesini ister; doğrulanmayan tarayıcı çıktısı rapora
  bulgu olarak girmez.
""",
    sure_hedef_dk=40,
)
