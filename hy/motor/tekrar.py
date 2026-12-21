"""Tekrar destesi: aralıklı tekrar. Yanlış yaptığın kavram sorularını ve sözlük terimlerini
sınav öncesi önüne getirir.

İki deste:
  - Yanlışlar: daha önce yanlış cevapladığın çoktan seçmeli (kavram) soruları, taze senaryoyla
    yeniden sorulur. (Lab gerektiren görevler burada tekrar edilmez; onları seviyeyi yeniden
    oynayarak pekiştirirsin.)
  - Sözlük: `hy/veri/sozluk.json` terimlerinden kart quizi (açıklamadan terimi bul).

En çok yanlış yapılan / en uzun süredir görülmeyen önce gelir. İlerlemene dokunmaz; yalnızca
`tekrar` (son görülme) ve istatistik güncellenir.
"""
from __future__ import annotations

import json
import random
import tempfile
import time
from pathlib import Path

from hy.motor import arayuz as ui
from hy.motor.kontrol import Baglam, Secmeli
from hy.motor.seviye import seviye_al, tum_seviyeler, yer_tut

SOZLUK_YOLU = Path(__file__).resolve().parents[1] / "veri" / "sozluk.json"


def yanlis_destesi(kayit, sinir: int = 8) -> list:
    """Yeniden sorulabilir (Secmeli) yanlış görevlerin listesi: [(kimlik, no, yanlis_sayisi)]."""
    seviyeler = tum_seviyeler()
    gor = kayit.veri.get("tekrar", {})
    aday = []
    for kimlik, d in kayit.veri.get("seviyeler", {}).items():
        sv = seviyeler.get(kimlik)
        if not sv:
            continue
        for no_str, sayi in (d.get("yanlis") or {}).items():
            try:
                no = int(no_str)
            except (TypeError, ValueError):
                continue
            if 1 <= no <= len(sv.gorevler) and isinstance(sv.gorevler[no - 1].kontrol, Secmeli) and sayi:
                aday.append((kimlik, no, int(sayi)))
    aday.sort(key=lambda x: (-x[2], gor.get(f"{x[0]}:{x[1]}", "")))
    return aday[:sinir]


def _sozluk_yukle() -> list:
    try:
        veri = json.loads(SOZLUK_YOLU.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [t for t in veri.get("terimler", []) if t.get("terim") and (t.get("tr") or t.get("aciklama"))]


def sozluk_kartlari(terimler: list, kayit, sinir: int = 8) -> list:
    """Her kart: (terim_sözlüğü, [4 seçenek terim], dogru_index). En uzun süredir görülmeyen önce."""
    if len(terimler) < 4:
        return []
    gor = kayit.veri.get("tekrar", {})
    sirali = sorted(terimler, key=lambda t: gor.get("sozluk:" + t["terim"], ""))
    kartlar = []
    for t in sirali[:sinir]:
        celdirici = random.sample([x for x in terimler if x["terim"] != t["terim"]], 3)
        secenekler = celdirici + [t]
        random.shuffle(secenekler)
        kartlar.append((t, [x["terim"] for x in secenekler], secenekler.index(t)))
    return kartlar


def _yanlis_oyna(kayit, deste: list) -> int:
    dogru = 0
    tmp = Path(tempfile.mkdtemp())   # Secmeli lab kullanmaz; yine de geçerli bir yol verelim
    for kimlik, no, _ in deste:
        sv = seviye_al(kimlik)
        s = sv.senaryo(random.randint(1, 10 ** 6))
        g = sv.gorevler[no - 1]
        b = Baglam(s, tmp, no, tmp)
        ui.temizle()
        print(ui.baslik_cubugu(f"Tekrar — {sv.etiket}", "mor"))
        print(ui.md(yer_tut(g.soru, s)))
        print(g.kontrol.ek_metin(b))
        cevap = ui.sor("\n  Cevabın: ")
        sonuc = g.kontrol.dogrula(cevap, b)
        if sonuc.dogru:
            dogru += 1
            print(ui.basari("Doğru!" + (("  " + sonuc.mesaj) if sonuc.mesaj else "")))
        else:
            print(ui.hata("Yanlış. Doğrusu: " + g.kontrol.cevabi_goster(b)))
            if sonuc.mesaj:
                print(ui.md("  " + sonuc.mesaj))
        kayit.veri.setdefault("tekrar", {})[f"{kimlik}:{no}"] = time.strftime("%Y-%m-%d")
        if not ui.bekle("Sonraki kart"):
            break
    return dogru


def _sozluk_oyna(kayit, kartlar: list) -> int:
    dogru = 0
    harfler = "abcd"
    for t, secenekler, di in kartlar:
        ui.temizle()
        print(ui.baslik_cubugu("Tekrar — Sözlük Kartı", "mor"))
        anlam = t.get("tr") or ""
        aciklama = t.get("aciklama") or ""
        print(ui.md(f"**Tanım:** {anlam}{(' — ' + aciklama) if aciklama else ''}\n\nHangi terim?"))
        for i, ad in enumerate(secenekler):
            print(f"    {harfler[i]}) {ad}")
        secim = (ui.sor("\n  Seçimin (a-d): ").lower() + " ")[0]
        idx = harfler.index(secim) if secim in harfler else -1
        if idx == di:
            dogru += 1
            print(ui.basari(f"Doğru — {t['terim']}."))
        else:
            print(ui.hata(f"Doğrusu: {t['terim']}."))
        kayit.veri.setdefault("tekrar", {})["sozluk:" + t["terim"]] = time.strftime("%Y-%m-%d")
        if not ui.bekle("Sonraki kart"):
            break
    return dogru


def tekrar_destesi(kayit) -> None:
    while True:
        ui.temizle()
        print(ui.baslik_cubugu("Tekrar Destesi", "mor"))
        yanlis = yanlis_destesi(kayit)
        print(ui.md("Sınav öncesi pekiştirme. Yanlış yaptığın kavramları ve sözlük terimlerini tekrar et."))
        print(f"\n  [{ui.r('1', 'camgobegi', 'kalin')}] Yanlışlar destesi "
              + (f"({len(yanlis)} kavram sorusu)" if yanlis else "(şu an boş — tebrikler)"))
        print(f"  [{ui.r('2', 'camgobegi', 'kalin')}] Sözlük kartları")
        print(f"  [{ui.r('q', 'camgobegi', 'kalin')}] Geri")
        secim = ui.sor("\n  Seçimin: ").lower().strip()
        if secim == "q" or not secim:
            return
        if secim == "1":
            if not yanlis:
                print(ui.bilgi("Tekrar edilecek yanlış kavram sorun yok. Sözlük kartlarını deneyebilirsin."))
                ui.bekle()
                continue
            d = _yanlis_oyna(kayit, yanlis)
            kayit.veri["xp"] += d * 3
            kayit.kaydet()
            print(ui.kutu("TEKRAR BİTTİ", f"Doğru: **{d}/{len(yanlis)}**  ·  +{d * 3} XP", "yesil"))
            ui.bekle()
        elif secim == "2":
            kartlar = sozluk_kartlari(_sozluk_yukle(), kayit)
            if not kartlar:
                print(ui.bilgi("Sözlük kartı üretilemedi."))
                ui.bekle()
                continue
            d = _sozluk_oyna(kayit, kartlar)
            kayit.veri["xp"] += d * 2
            kayit.kaydet()
            print(ui.kutu("TEKRAR BİTTİ", f"Doğru: **{d}/{len(kartlar)}**  ·  +{d * 2} XP", "yesil"))
            ui.bekle()
