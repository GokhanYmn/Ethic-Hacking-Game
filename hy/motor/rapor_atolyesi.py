"""Rapor Atölyesi: TSE pratik sınavının (senaryo → sızma testi raporu doldurma) provası.

Oyuncuya bir senaryo + ham bulgular verilir; oyuncu raporu bölüm bölüm doldurur. Serbest
metinler puanlanmaz (rapor yazımı beceridir) ama her bölümden sonra ÖRNEK cevap gösterilir;
risk seviyesi seçimleri kontrol edilir. Örnekli pekiştirme: zayıf bir bulguyu güçlendirme ve
yeniden test (retest) notu adımları da vardır. Senaryolar `rapor_senaryolari` modülünden gelir.
"""
from __future__ import annotations

import random
import time

from hy.motor import arayuz as ui
from hy.motor.kayit import lab_koku
from hy.motor.rapor_senaryolari import (RISK_AD, RISKLER, SENARYOLAR, _genel_risk,  # noqa: F401
                                        rapor_olustur)


def _zayif_bulgu(b: dict) -> str:
    """Bulgunun kasıtlı zayıf (belirsiz, kanıtsız) bir yazımı."""
    return f"{b['baslik']} ile ilgili bir sorun görünüyor. Güvenlik açısından düzeltilmesi iyi olur."


def _guclu_bulgu(b: dict) -> str:
    """Aynı bulgunun güçlü, eksiksiz yazımı (model)."""
    return (f"Başlık: {b['baslik']}\n"
            f"Önem: {RISK_AD.get(b['risk'], b['risk'])}  (neden: {b['risk_neden']})\n"
            f"Kanıt/Gözlem: {b['gozlem']}\n"
            f"Çözüm: {b['cozum_model']}")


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

    # Zayıf → Güçlü: en önemli bulguyu güçlendirme (örnekli)
    agir = min(sen["bulgular"], key=lambda x: "abcde".index(x["risk"]))
    ui.temizle()
    print(ui.baslik_cubugu("Zayıf → Güçlü Bulgu", "mor"))
    print(ui.md("Bir stajyer bu bulguyu şöyle yazmış. Sorun ne? Sen daha iyisini yaz:"))
    print(ui.kutu("ZAYIF BULGU", _zayif_bulgu(agir)))
    print(ui.md("Bu yazım **belirsiz** (hangi varlık?), **kanıtsız** (nasıl doğrulandı?) ve "
                "**eyleme dönük değil** (çözüm yok). İyi bir bulgu: başlık + önem + kanıt + etki + çözüm."))
    ui.sor("\n  Senin güçlü yazımın (tek satır yeter): ")
    print("\n" + ui.kutu("ÖRNEK GÜÇLÜ BULGU", _guclu_bulgu(agir), "yesil"))
    if not ui.bekle():
        return

    # İki kitle: aynı bulgu, yönetici vs mühendis
    ui.temizle()
    print(ui.baslik_cubugu("İki Kitle: Yönetici ve Mühendis", "mor"))
    print(ui.md(f"**Bulgu:** {agir['baslik']}\n\nAynı bulguyu iki okuyucuya ayrı dille anlatırsın."))
    ui.sor("\n  Yöneticiye (teknik değil, risk odaklı) bir cümle: ")
    print("\n" + ui.kutu("ÖRNEK — YÖNETİCİYE",
                         f"{agir['risk_neden']} Bu yüzden öncelik: {'acil' if agir['risk'] in 'ab' else 'planlı'}.",
                         "yesil"))
    print(ui.kutu("ÖRNEK — MÜHENDİSE (çözüm)", agir["cozum_model"], "yesil"))
    if not ui.bekle():
        return

    # Kök neden mini-soru
    ui.temizle()
    print(ui.baslik_cubugu("Kök Neden", "mor"))
    kn = (ui.sor("  Bir açığın kök nedeni HER ZAMAN bir yama eksiği midir? (e/h): ").lower() + " ")[0]
    if kn == "h":
        print(ui.basari("Doğru. Kök neden çoğu zaman güvenli kodlama ya da yapılandırma eksikliğidir."))
    else:
        print(ui.hata("Hayır — kök neden çoğu zaman güvenli kodlama/yapılandırma eksikliğidir, yama değil."))
    ui.bekle()

    # Yeniden test (retest) notu — örnekli
    ui.temizle()
    print(ui.baslik_cubugu("Yeniden Test (Retest) Notu", "mor"))
    print(ui.md("Müşteri düzelttiğini söyledi. İyi bir rapor **düzeldiğini varsaymaz, doğrular**. "
                "Yeniden test notu kısa ve kanıta dayalıdır:"))
    print(ui.kutu("ÖRNEK RETEST NOTU",
                  f"Bulgu: {agir['baslik']}\n"
                  f"Durum: Düzeltildi\n"
                  f"Doğrulama: Aynı adım tekrarlandı; erişim/işlem artık reddediliyor (kanıt ekte).\n"
                  f"Kalan risk: Yok / düşük.", "yesil"))
    print(ui.md("Senaryo: aynı açık yeniden denendiğinde **hâlâ çalışıyor**. Durumu ne yazarsın?"))
    print("    a) Düzeltildi\n    b) Düzeltilmedi\n    c) Kısmen")
    dr = (ui.sor("\n  Seçimin (a-c): ").lower() + " ")[0]
    if dr == "b":
        print(ui.basari("Doğru — hâlâ çalışıyorsa 'Düzeltilmedi'. Söze değil, teste güven."))
    else:
        print(ui.hata("Açık hâlâ çalışıyorsa durum 'Düzeltilmedi'dir; müşterinin beyanı yeterli değil."))
    ui.bekle()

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
