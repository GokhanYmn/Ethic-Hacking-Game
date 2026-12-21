"""TSE Sızma Testi Uzmanı sınavına hazırlık: oyun ilerlemesini sınav alanlarına eşler.

Oyun, TSE Kayıtlı sınavının iki resmî alanının (Ağ/Sistem, Web/Veritabanları) temelini
kurar. Burada o eşleme + ilerleme ekranı + "oyun tarafı hazır" rozetleri tanımlanır.

Dürüstlük kuralı: oyun "sınavı geçersin" DEMEZ. "Oyun tarafın tamam, sıra gerçek deneme
sınavında" der. Gerçek-araç pratiği (PortSwigger/THM) + rapor provası şarttır.
"""
from __future__ import annotations

from hy.motor import arayuz as ui
from hy.motor import harita
from hy.motor.rutbe import rozet_bilgi

RAPOR_CILT = 8  # Cilt 8 — Meslek / Rapor Yazımı (pratik sınav = rapor doldurmak)

# Sınavın iki resmî alanı → oyun ciltleri. çekirdek = rozet şartı, ilgili = derinlik/bonus.
ALANLAR = {
    "Web Uygulaması ve Veritabanları": {
        "rozet": "tse_web",
        "cekirdek": [5, 19],
        "ilgili": [10, 20, 21],
        "lab": "PortSwigger Web Security Academy (ücretsiz)",
    },
    "Ağ ve Sistem Altyapısı": {
        "rozet": "tse_ag",
        "cekirdek": [1, 2, 4, 6, 11],
        "ilgili": [7, 9, 12, 13, 15],
        "lab": "TryHackMe — Jr Penetration Tester",
    },
}


def _alan_tam(kayit, ad: str) -> bool:
    return all(harita.cilt_tamam(kayit, c) for c in ALANLAR[ad]["cekirdek"])


def rozet_kosullari(kayit) -> dict:
    """Oyun ilerlemesine göre TSE rozetlerinin hak durumu: {kimlik: bool}."""
    web = _alan_tam(kayit, "Web Uygulaması ve Veritabanları")
    ag = _alan_tam(kayit, "Ağ ve Sistem Altyapısı")
    rapor = harita.cilt_tamam(kayit, RAPOR_CILT)
    return {
        "tse_web": web,
        "tse_ag": ag,
        "tse_rapor": rapor,
        "tse_prova": web and ag and rapor,
    }


def rozet_guncelle(kayit, bildir: bool = True) -> list:
    """Hak edilen ama verilmemiş TSE rozetlerini verir. Yeni verilen kimlikleri döndürür."""
    yeni = []
    for kimlik, hak in rozet_kosullari(kayit).items():
        if hak and kayit.rozet_ver(kimlik):
            yeni.append(kimlik)
            if bildir:
                ad, aciklama = rozet_bilgi(kimlik)
                print(ui.r(f"  ★ Yeni rozet: {ad}", "kalin", "sari") + ui.r(f" — {aciklama}", "gri"))
    return yeni


def _cilt_satiri(kayit, c: int) -> str:
    im = ui.r("✓", "yesil") if harita.cilt_tamam(kayit, c) else ui.r("○", "gri")
    return f"       {im} Cilt {c} — {harita.CILTLER.get(c, '')}"


def hazirlik_ekrani(kayit) -> None:
    """TSE sınav hazırlık panosu: alan kapsamı, rozetler, sonraki adım."""
    rozet_guncelle(kayit, bildir=False)   # geriye dönük: ciltler zaten bitmişse rozetleri ver
    kayit.kaydet()
    ui.temizle()
    print(ui.baslik_cubugu("TSE Sınav Hazırlık", "mor"))
    print(ui.md("""
**TSE Kayıtlı Sızma Testi Uzmanı** sınavının iki alanı var. Oyun bu alanların
**temelini** kurar; aşağıdaki rozetler oyun tarafını bitirince gelir. Ama sınava
"hazırım" demeden önce **gerçek-araç pratiği + rapor provası** da şart (en altta)."""))
    durum = rozet_kosullari(kayit)
    for ad, bilgi in ALANLAR.items():
        tam = durum[bilgi["rozet"]]
        biten = sum(1 for c in bilgi["cekirdek"] if harita.cilt_tamam(kayit, c))
        oran = biten / len(bilgi["cekirdek"])
        isaret = ui.r("✓", "yesil", "kalin") if tam else ui.r("…", "sari", "kalin")
        print("\n  " + isaret + " " + ui.r(ad, "kalin"))
        print(f"     Çekirdek: {ui.ilerleme(oran, 16)} {biten}/{len(bilgi['cekirdek'])}")
        for c in bilgi["cekirdek"]:
            print(_cilt_satiri(kayit, c))
        print(ui.r(f"     Pratik salonu: {bilgi['lab']}", "gri"))
    rim = ui.r("✓", "yesil", "kalin") if durum["tse_rapor"] else ui.r("○", "gri")
    print("\n  " + rim + " " + ui.r(f"Rapor yazımı — Cilt {RAPOR_CILT}", "kalin"))
    print(ui.r("     Pratik sınav = senaryoya göre sızma testi raporu doldurmak.", "gri"))
    if durum["tse_prova"]:
        print("\n" + ui.kutu("OYUN TARAFI TAMAM", """
İki alanın çekirdeği + rapor bitti. **Oyun hazırlığın tamam.** Son adım gerçek deneme sınavı:
1. PortSwigger/THM'de bir hedefi baştan sona çöz.
2. Kronometreyle o hedefi resmî rapor şablonuyla sıfırdan yaz (2-3 saat).
3. Ayrı bir 40 dk teori denemesi çöz.
**3 kez eksiksiz ve süresinde yapabiliyorsan → Ankara'ya git.** Önce değil.
""", "yesil"))
    else:
        eksik = []
        if not durum["tse_web"]:
            eksik.append("Web alanı çekirdek ciltleri (5, 19)")
        if not durum["tse_ag"]:
            eksik.append("Ağ/Sistem çekirdek ciltleri (1, 2, 4, 6, 11)")
        if not durum["tse_rapor"]:
            eksik.append(f"Cilt {RAPOR_CILT} (rapor yazımı)")
        print("\n" + ui.kutu("SIRADAKİ", "Oyun tarafını bitirmek için kalanlar:\n\n- " + "\n- ".join(eksik)))
    print(ui.md("""
# Resmî kaynak
TSE "Sızma Testi Teknik Kriterleri Programı" (PTES'in Türkçesi) sınavın müfredatı +
rapor şablonudur. USOM sitesinden indirip baştan sona okumanı öneririm."""))
    sec = ui.sor(ui.r("\n  [r] Rapor Atölyesi · [d] Deneme Sınavı (süreli/süresiz) · [Enter] geri: ", "gri")).lower()
    if sec.startswith("r"):
        from hy.motor import rapor_atolyesi
        rapor_atolyesi.atolye(kayit)
    elif sec.startswith("d"):
        from hy.motor import deneme_sinavi
        deneme_sinavi.deneme_sinavi(kayit)
