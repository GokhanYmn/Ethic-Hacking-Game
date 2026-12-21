"""Deneme Sınavı: TSE pratik sınavının süreli/süresiz tam provası.

Akış: senaryo seç → hedefi çöz (puanlı triyaj: risk dereceleri + en yüksek riskli bulgu) →
raporu yaz (yönetici özeti + bulgu çözümleri; örnek cevaplarla) → karne. Süreli modda kronometre
tutulur; süre aşımı sert başarısızlık değildir, karnede nota yansır. Bu bir provadır, gerçek sınav
değil — geçme/kalma vermez; amaç sınav kasını çalıştırmaktır.
"""
from __future__ import annotations

import random
import time

from hy.motor import arayuz as ui
from hy.motor.rapor_senaryolari import RISK_AD, RISKLER, SENARYOLAR, _genel_risk

BUTCE_DK = 25   # süreli modda hedef süre (dakika)


def karne(dogru: int, toplam: int, sureli: bool, gecen_dk: float = 0.0, butce_dk: int = BUTCE_DK) -> dict:
    """Saf puanlama. Risk doğruluğu (0-100) eksi süre cezası (yalnızca süreli ve bütçe aşımı)."""
    taban = round(100 * dogru / toplam) if toplam else 0
    ceza = 0
    if sureli and butce_dk and gecen_dk > butce_dk:
        ceza = min(20, int(round(gecen_dk - butce_dk)))
    puan = max(0, taban - ceza)
    if puan >= 85:
        not_ = "Çok iyi"
    elif puan >= 70:
        not_ = "İyi"
    elif puan >= 50:
        not_ = "Geçer — tekrar şart"
    else:
        not_ = "Zayıf — konuyu tekrar et"
    return {"puan": puan, "taban": taban, "ceza": ceza, "not": not_}


def _triaj(sen: dict) -> int:
    """Hedefi çöz fazı: her bulguya risk ver + en yüksek riskliyi seç. Doğru sayısını döndürür."""
    dogru = 0
    toplam = 0
    for i, b in enumerate(sen["bulgular"], 1):
        print(ui.md(f"\n**Bulgu {i}:** {b['baslik']}\n_Gözlem:_ {b['gozlem']}"))
        for harf, ad in RISKLER:
            print(f"    {harf}) {ad}")
        secim = (ui.sor("  Risk (a-e): ").lower() + " ")[0]
        toplam += 1
        if secim == b["risk"]:
            dogru += 1
            print(ui.basari(f"  Doğru — {RISK_AD[b['risk']]}"))
        else:
            print(ui.hata(f"  Doğrusu: {RISK_AD[b['risk']]} — {b['risk_neden']}"))
    # En yüksek riskli bulgu
    agir_no = min(range(len(sen["bulgular"])), key=lambda k: "abcde".index(sen["bulgular"][k]["risk"])) + 1
    sec = ui.sor(f"\n  En yüksek riskli bulgunun numarası (1-{len(sen['bulgular'])}): ").strip()
    toplam += 1
    if sec == str(agir_no):
        dogru += 1
        print(ui.basari("  Doğru."))
    else:
        print(ui.hata(f"  Doğrusu: {agir_no} ({sen['bulgular'][agir_no - 1]['baslik']})."))
    return dogru, toplam


def _rapor_yaz(sen: dict) -> None:
    """Raporu yaz fazı: yönetici özeti + en ağır bulgunun çözümü; örnek cevaplarla."""
    print(ui.baslik_cubugu("Rapor — Yönetici Özeti", "mor"))
    print(ui.md("Teknik olmayan yöneticiye, 1-2 cümle, risk odaklı."))
    ui.sor("  Özetin: ")
    print("\n" + ui.kutu("ÖRNEK ÖZET", sen["ozet_model"], "yesil"))
    ui.bekle()
    agir = min(sen["bulgular"], key=lambda x: "abcde".index(x["risk"]))
    print(ui.baslik_cubugu("Rapor — Kritik Bulgunun Çözümü", "mor"))
    print(ui.md(f"**Bulgu:** {agir['baslik']}\nMühendisin uygulayabileceği somut bir çözüm yaz."))
    ui.sor("  Çözümün: ")
    print("\n" + ui.kutu("ÖRNEK ÇÖZÜM", agir["cozum_model"], "yesil"))
    ui.bekle()


def deneme_sinavi(kayit) -> None:
    ui.temizle()
    print(ui.baslik_cubugu("Deneme Sınavı (prova)", "mor"))
    print(ui.md("""
TSE pratik sınavının tam provası: önce hedefi **çöz** (bulgulara risk ver), sonra **raporu yaz**.
Bu bir provadır; geçme/kalma yok, amaç sınav kasını çalıştırmak. Gerçek sınavda hedefi kendin
sömürüp raporu sıfırdan yazarsın — burada o ritmi kuruyoruz."""))
    sureli = ui.onay(f"Süreli mod açılsın mı? (hedef süre {BUTCE_DK} dk, aşarsan karnede nota yansır)")
    sen = random.choice(SENARYOLAR)
    print("\n" + ui.kutu("SENARYO", f"**Hedef:** {sen['hedef']}  ·  _{sen['alan']}_\n\n{sen['baglam']}"))
    if sureli:
        print(ui.bilgi(f"Kronometre başladı. Hedef süre: {BUTCE_DK} dakika."))
    if not ui.bekle("Başlamak için Enter"):
        return
    baslangic = time.monotonic()

    ui.temizle()
    print(ui.baslik_cubugu("1. Aşama — Hedefi Çöz (triyaj)", "mor"))
    dogru, toplam = _triaj(sen)
    if not ui.bekle("Rapor aşamasına geç"):
        return

    ui.temizle()
    _rapor_yaz(sen)

    gecen_dk = (time.monotonic() - baslangic) / 60.0
    k = karne(dogru, toplam, sureli, gecen_dk)

    # Kayıt
    kayit.veri.setdefault("deneme_sinavi", []).append({
        "tarih": time.strftime("%Y-%m-%d %H:%M"), "senaryo": sen["hedef"],
        "sureli": sureli, "puan": k["puan"], "dk": round(gecen_dk, 1),
    })
    seri = kayit.veri.setdefault("seri", {})
    seri["sinav_en_iyi"] = max(seri.get("sinav_en_iyi", 0), k["puan"])
    kayit.veri["xp"] += 20 + dogru * 5
    kayit.kaydet()

    ui.temizle()
    print(ui.baslik_cubugu("Karne", "mor"))
    satir = (f"Risk/triyaj: **{dogru}/{toplam}** doğru  ·  Puan tabanı: **{k['taban']}**\n")
    if sureli:
        satir += f"Süre: **{gecen_dk:.1f} dk** (hedef {BUTCE_DK} dk)"
        satir += f"  ·  Süre cezası: **-{k['ceza']}**\n" if k["ceza"] else "  ·  Süre içinde 👍\n"
    satir += f"\n**Sonuç: {k['puan']} / 100 — {k['not']}**"
    print(ui.kutu("DENEME SINAVI SONUCU", satir, "yesil" if k["puan"] >= 70 else None))
    print(ui.md("Gerçek sınavdan önce **3 tam deneme**yi eksiksiz ve süresinde yapabiliyorsan hazırsın. "
                "Takıldığın bulgu türlerini Cilt 27 (Rapor ve İletişim) ve Rapor Atölyesi'nde pekiştir."))
    ui.bekle()
