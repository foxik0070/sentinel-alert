# Sentinel-Alert — Change History

## 2026-12-12 — Aegis jen když je nakonfigurovaný (2026.12.023)

- Aegis je volitelný. Štítky AEGIS, modré oblouky, položka legendy a dlaždice „Z TOHO AEGIS“ se ukážou jen s nastaveným `[mikrotik] host` i `service_token` (tím za Aegis blokuje Sentinel). Bez nich alert o Aegis nic neukazuje. `/api/config` nese nový příznak `aegis_enabled`.

## 2026-12-12 — Blokace z Aegis jsou vidět (2026.12.022)

- Adresy, které na routeru zablokoval Sentinel kvůli Aegis (komentář `sentinel-aegis-*`), mají vlastní modrou barvu: v tabulce MikroTik adresa a štítek AEGIS s důvodem (blacklist, závažný alert IDS, z Home Assistantu, ručně v Sentinelu), na kartě útoku a v historii štítek AEGIS místo obecného „blokováno“ a na glóbu modré oblouky. Legenda glóbu má novou položku.
- V záložce MikroTik nová dlaždice „Z TOHO AEGIS“ s počtem těchto blokací.
- Varování „útočí i po blokaci“ má dál přednost (červeně).

## 2026-12-11 — Vše za přihlášením (2026.12.021)

- Veřejný glóbus zrušen: `/ws/live` bez přihlášení spojení neotevře (kód 4401) a `/api/public/config` vrací 401. Nepřihlášený uživatel vidí rovnou přihlašovací okno, které nejde zavřít.
- `/healthz` bez přihlášení vrací jen `{"status": "ok"|"degraded"}` (pro hlídání dostupnosti); počty útoků a zařízení, moduly a selftest až po přihlášení.
- Heartbeat služby vyžaduje token v hlavičce `X-Heartbeat-Token`. Token se založí s novou službou a admin ho vidí v jejím detailu (viewer ne). Stávající heartbeat služby bez tokenu je nutné založit znovu.

## 2026-12-11 — Servisní token pro blokaci ze Sentinelu (2026.12.020)

- Nový `[mikrotik] service_token`: Sentinel s ním smí jen zablokovat a odblokovat adresu na routeru (`/api/mikrotik/block`, `/unblock`) a číst seznam blokovaných (`/api/mikrotik/blocked`). Token se posílá jen v hlavičce `X-Service-Token`, nikdy v URL. Přes token jdou zablokovat jen veřejné adresy a platí i `auto_block_ignore`. Bez nastavení se nic nemění.
- Odblokování se zapisuje do auditu.

## 2026-12-11 — Licence PolyForm Noncommercial 1.0.0 (2026.12.019)

- Licence změněna z MIT na PolyForm Noncommercial 1.0.0.

## 2026-12-08 — Security Center upozorňuje jen při změně (2026.12.018)

- Upozornění do Home Assistantu chodilo při **každém** skenu (výchozí každých 60 minut) za každý zranitelný stroj znovu. Nově jen při změně stavu stroje: nově zranitelný, jiný počet kritických/vysokých CVE nebo konec podpory systému. Stav se pamatuje v `fsc_notified.json` v datovém adresáři; první sken po aktualizaci jen založí výchozí stav (bez dávky zpráv), nedostupný stroj si stav ponechá.
- Nový vypínač `[security_center] notify = true/false` (výchozí true).

## 2026-12-07 — Bez třetích stran, Home Assistant přes webhook (2026.12.017)

- **Žádné dotazy na ip-api.com.** Poloha a ISP útočníků i přihlášených uživatelů se zjišťují jen z lokálních databází GeoLite2-City a GeoLite2-ASN. Dosud se při chybějící poloze nebo ISP adresa posílala na ip-api.com. Bez databází se zobrazí „Unknown“.
- **Security Center → Home Assistant přes webhook automatizace** (`[security_center] ha_url` + `ha_webhook_id`), bez tokenu a bez jména konkrétní notifikační služby v kódu. `ha_token` se už nepoužívá; dokud není nastavený `ha_webhook_id`, upozornění ze Security Center nechodí a log na to upozorní.
- **Most do Sentinelu** označuje hlášení jako dílčí (`partial`), takže Sentinel jeho dřívější nálezy nezavírá jen proto, že v dalším hlášení (heartbeat, ban) nejsou.

## 2026-12-06 — Úprava textů (2026.12.016)

- Obecnější formulace v historii změn.

## 2026-12-05 — Služby při chybové odpovědi (2026.12.015)

- Záložka Služby brala jakoukoli odpověď `/api/services` za seznam. Při 401 (bez přihlášení) nebo chybě serveru uložila objekt s chybou a vykreslení spadlo nezachycenou výjimkou. Chybová odpověď se nově bere jako prázdný seznam.

## 2026-12-04 — Vypínač sběru přes SSH (2026.12.014)

- Nové `[collector] enabled`: s hodnotou `false` alert nevolá přes SSH žádný vzdálený host (stav fail2ban, přihlášení uživatelé, seznam jailů). Dosud šlo sběr omezit jen výčtem hostů; bez výčtu si je alert bral ze `/etc/hosts`, takže se připojoval na všechno, co tam bylo, i tam, kde jeho klíč povolený není — a každý pokus se na cíli zapsal jako neúspěšné root přihlášení.

## 2026-12-03 — Webhook nespouští blokaci (2026.12.010)

- **Bezpečnost:** příchozí webhook (`/api/webhook/{token}`) ověřuje read-only API token a událost s veřejnou IP se dostala k automatické blokaci na MikroTiku. Kdo měl jen token pro čtení, mohl nechat zablokovat libovolnou adresu. Události z webhooku se dál zobrazují, ale automatickou blokaci (ani podle threat intel) nikdy nespustí.

## 2026-12-03 — Přihlášení jen přes LDAP, vrstva států i na telefonu (2026.12.009)

- **Přihlášení je přes LDAP.** Lokální účty z configu (`[auth]` username/password a viewer) jsou jen nouzové: fungují jen při přímém připojení z localhostu (např. SSH tunel). Požadavek přes reverzní proxy (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`) se jako localhost nepočítá. Výchozí heslo `admin` se odmítá vždy. **ZMĚNA CHOVÁNÍ:** kdo se dosud přihlašoval lokálním účtem zvenku, musí přes LDAP.
- Vrstva států na globu (zelená = bez útoků, červená = útočí) se dřív na šířce do 700 px nenačítala vůbec. Nově se zobrazuje i na telefonu.

## 2026-12-03 — Regulérní provoz přes proxy není útok (2026.12.008)

- Proxy monitor hlásil jako útok každé vnější spojení, tedy i běžné používání vlastních služeb. Takové adresy se pak automaticky blokovaly. Nově je útok jen spojení, které proxy zahodila (nginx `default 127.0.0.1:1`, tedy neznámá doména nebo interní služba zvenku), nebo spojení bez SNI. Spojení předaná na skutečný backend zůstávají jen ve statistikách proxy.
- Sítě z `[mikrotik] auto_block_ignore` nejsou útokem ani v proxy, i když spojení zahodila.

## 2026-12-03 — Veřejný globus znovu funkční, mobil, systémový log (2026.12.007)

- Oprava: nepřihlášený návštěvník neviděl na globusu nic. Websocket se připojoval až po `loadStatic()` a ta na 401 z `/api/bans` spadla. Bez polohy domova navíc `pointOfView` dostal `undefined` a globus zůstal černý. Websocket se teď připojuje vždy, poloha domova jde z nového `GET /api/public/config` (zaokrouhleno na 0,1°, bez IP) a země se nepřihlášenému počítají z útoků ve websocketu.
- Nové `[mikrotik] auto_block_ignore`: whitelist, čárkou oddělené sítě (CIDR). Adresy z něj se neblokují vůbec: automaticky, podle threat intel, playbookem, ručně, hromadně ani podle zemí. Kontrola je v `mikrotik.block_ip` a `block_ips_batch`, kudy vedou všechny cesty.
- Oprava: hromadná blokace (`/api/mikrotik/block-batch`) nevyžadovala admina, stačilo jakékoli přihlášení včetně read-only tokenu.
- Mobil: akce v hlavičce (nastavení, DB, report, odhlášení) jsou vidět i na telefonu, záložky mají krátké popisky a vejdou se všechny, karta útoku je pod globem, legenda se zobrazí na klepnutí, služby jsou jako karty a souhrn je mřížka. Opraveno pořadí media queries, kvůli kterému tabletové pravidlo přebíjelo mobilní.
- Oprava: panel statistik útoků se při vypnutém skeneru vkládal do implicitního sloupce a smrskl globus. Třída `no-scanner` je zrušená, panel patří do mřížky vždy.
- Verze v hlavičce se doplňuje ze serveru (natvrdo v HTML stála 2026.11.006).
- Systémový log: opakované útoky z téhož zdroje se slučují do jednoho řádku s počtem, blokace jsou zvýrazněné a u blokované adresy je značka.
- Oprava: `date('now')` je UTC, takže mezi půlnocí a jednou ráno ukazovalo „dnes“ 0.
- Oprava: popisek LIVE v tickeru překrýval první položku.

## 2026-12-03 — Pořadí clusterů z configu (2026.12.006)

- Pořadí clusterů pro barvy přihlášených uživatelů je nové nastavení `[mode] cluster_order = a,b,c` (posílá se v `/api/config`). Dosud bylo natvrdo v kódu. **Instance v pracovním režimu ho musí doplnit**, jinak budou všichni uživatelé v neutrální barvě „ostatní“. Paleta zůstává stejná a ověřená, clustery nad její délku dostanou „ostatní“.

## 2026-12-02 — Blokované adresy viditelně v UI, honeypot blokuje na rok (2026.12.005)

- U útočníka je vidět, že už je na seznamu `blocked_ips` a od kdy. V historii útoků je to štítek místo tlačítka „zablokovat“, na globusu řádek BLOCK.
- Když adresa útočí i víc než minutu po zablokování, ukáže se „⚠ útočí i po blokaci“. Takový stav znamená, že pravidlo na routeru adresu pro daný provoz nezahazuje.
- Nové `GET /api/mikrotik/blocked` (jen po přihlášení).
- Adresy chycené honeypotem se blokují na `honeypot_block_days` (výchozí 365). RouterOS přijme timeout nejvýš 35w3d, takže se zakládá trvalá položka s komentářem `sentinel-honeypot` a po uplynutí ji smaže denní údržba. Adresu, která už na seznamu měla časově omezenou položku, nahradí trvalá.
- Oprava: RouterOS hlásí chybu příkazu na stdout s nulovým kódem, takže neúspěšná blokace dřív prošla jako úspěch. `failure: already have such entry` se počítá jako splněný cíl.
- Oprava: komentář položky (`;;; text`) se z výpisu adres nečetl.

## 2026-11-29 — Autentizace na všech endpointech (2026.11.007)

**Souhrn:** 49 ze 100 rout nemělo autentizaci, mezi nimi i zápisy sahající na firewall a na most do Sentinelu.

### Co bylo otevřené

Dřívější opravy zavřely `/api/fsc/*` a `/api/services/*`, ale šlo pokaždé o cesty z konkrétního hlášení. Systematický průchod zdroje ukázal, že nechráněných rout je **49** — a patnáct z nich **mění stav**:

- `/api/sentinel/configure` a `/api/sentinel/reset` — přenastavení a smazání mostu do Sentinelu; `reset` volá `bridge.configure(url=None, token=None, …)`, takže kdokoli mohl most odpojit. `configure` navíc posílá požadavek na zadanou URL, tedy SSRF.
- `/api/mikrotik/block`, `/unblock`, `/rule/toggle` — ovládání firewallu.
- `/api/network/settings`, `/api/topo-data`, `/api/virtual-switch` — zápis do inventáře a topologie.
- `/api/sniproxy/ban`, `/api/demo/attack` — bany a vkládání falešných záchytů.

Čtecí endpointy vydávaly inventář zařízení, bany, logy, analytiku i data z PiHole.

### Co se změnilo

Všech 49 rout má kontrolu: zápis vyžaduje **admina** (`allow_token=False, require_admin=True`), čtení projde viewerovi i read-only tokenu. Veřejných zůstává osm a jsou vyjmenované — přihlášení, odhlášení, zjištění stavu přihlášení, SPA, service worker, manifest, a dvě cesty, kde autentizaci nese token nebo session id v samotné URL.

Frontend se nemění, volá je stejným `fetch()` se session cookie jako ostatní chráněné cesty.

### Pozor na vazbu na nginx

Aplikace poslouchá na `0.0.0.0`, takže je dosažitelná i mimo nginx. Omezení podle IP v reverzní proxy by tedy bylo bezzubé — autentizace musí být v aplikaci, což je i důvod, proč se řešila takto a ne v konfiguraci webserveru.

### Testy

`tests/test_route_auth.py` čte zdroj a u každé routy ověřuje, že má `_is_authed`, nebo je na vyjmenovaném seznamu veřejných. Zvlášť hlídá, že žádný **zápis** mimo seznam nezůstal bez autentizace a že firewall a most vyžadují admina. Ruční výčet je u stovky rout nespolehlivý, proto to kontroluje test, ne člověk.

Testy 152 → **172**.

## 2026-11-15 — Potvrzovací dialogy a verzované skripty

### Proč služba pořád nešla smazat

Oprava z minula nepomohla, protože **požadavek vůbec neodešel**. `svcDelete()` začíná `if (!confirm(…)) return;` a nativní `confirm()` se ve vestavěných prohlížečích — Android WebView bez `onJsConfirm`, HA Companion, Fully Kiosk — **nezobrazí a vrátí `false`**. Akce tedy tiše skončí: žádný požadavek, žádná hláška. Přesně to bylo vidět.

Týkalo se to **všech 27** nativních dialogů v aplikaci (10× `confirm`, 11× `prompt`, 6× `alert`), ne jen mazání služby. Nahradily je vlastní HTML dialogy (`uiConfirm`, `uiPrompt`, `uiAlert`), které fungují všude. Funkce, které je volají, jsou nově `async`; u všech jsem ověřil, že na jejich návratové hodnotě nikdo nestaví.

### Zastaralé skripty z cache

Skripty se načítaly bez verze a statické soubory nemají `Cache-Control`, takže prohlížeč je mohl držet z heuristické cache — zařízení pak běželo na kódu z doby před opravou a vypadalo to, že oprava nefunguje.

Verze se nově vkládá do URL až při odeslání stránky (`?v=<verze>`), soubory na disku zůstávají beze změny. Název cache service workeru nese verzi taky, takže se při vydání zahodí starý shell.

Testy 158 → **161**, mezi nimi hlídač, že se nativní dialog nevrátí.

## 2026-11-15 — Přihlášení uživatelé podle clusteru

Seznam byl plochý: 61 jmen pod sebou, cluster jen jako drobné šedé písmo vpravo. Na pracovní instanci se přihlašují lidé na několik clusterů a nedalo se rozeznat, kdo je kde.

Uživatelé jsou nově **seskupení podle clusteru**, každá skupina má hlavičku s názvem, barevnou tečkou a počtem. Řádky nesou barevný proužek a jméno uživatele má barvu svého clusteru. Stejnou barvu dostaly i oblouky a body na globusu, takže je na první pohled vidět, odkud se kam lidé hlásí — dřív byly všechny stejné.

Pořadí skupin je pevné podle configu (`[mode] cluster_order`), zbytek abecedně, aby skupiny mezi obnoveními neposkakovaly.

### K barvám

Paleta je **ověřená validátorem** proti tmavému podkladu, ne vybraná od oka: nejhorší sousední dvojice má pro barvosleposti ΔE 8,4 a všechny barvy mají proti podkladu kontrast ≥ 3:1. Barvy se **necyklují** — devátý cluster by jinak dostal barvu někoho jiného; spadne do neutrální „ostatní".

Identita nikdy nestojí jen na barvě: název clusteru je vždy vypsaný vedle, takže to funguje i pro barvosleposti a v tisku.

Testy 152 → **158**.

## 2026-11-15 — Service checky za přihlášením, honeypot přestal křičet

### Service check nešel smazat

Tlačítko `✕` je poslední sloupec tabulky, která má `white-space: nowrap`. Na telefonu tabulka přeteče a poslední sloupec zůstane **mimo obrazovku** — dosažitelný jen vodorovným posunem uvnitř rámečku, což na řádku, který sám reaguje na klik, nikdo netrefí.

Mazání je proto nově i v detailu služby vedle *Recheck*, kde na něj není potřeba scrollovat.

`svcDelete()` navíc výsledek ignoroval, takže neúspěch nebyl poznat. Teď hlásí rozdíl mezi „vyžaduje přihlášení", „služba už neexistuje" a jinou chybou.

### `/api/services/*` bylo bez přihlášení

Stejný případ jako `/api/fsc/*`: kdokoliv v síti mohl service checky mazat i přidávat. Osm cest zavřeno — čtení admin/viewer/token, zápis jen admin.

### Zásahy honeypotu už nejsou „high"

Honeypot je vystavený právě proto, aby ho skenery trefovaly; za jedno dopoledne 254 zásahů. Jako *high* v Sentinelu překrývaly skutečné problémy.

Běžný zásah jde nově jako `hit_severity` (výchozí **low**). Vyšší stupeň dostane jen to, kde útočník něco **dokázal** — zadané přihlašovací údaje, spuštěný příkaz, stažený payload — nebo zásah z vlastní sítě, což není běžný internetový šum. Obojí je konfigurovatelné v `[sentinel]`.

Vyžaduje Sentinel 2026.11.012 a vyšší, který `severity` v hlášení přijímá; se starším se nic nerozbije, jen se hodnota ignoruje.

### Oprava téhož ještě před nasazením do praxe

První verze brala přítomnost `payload` jako známku interakce. Jenže **payload má každý záchyt** — i holý protokolový pozdrav (`SSH-2.0-libssh_0.9.6`), takže by se jako neobvyklý označil úplně každý zásah a změna by byla k ničemu. Odhaleno kontrolou proti živé databázi, kde první zásah po nasazení vyšel jako `medium`.

Rozhoduje nově obsah: známky interakce (`wget`, `chmod`, `/bin/sh`, `base64`, …), payload delší než 200 znaků, nebo zadané údaje a příkazy. Banner a krátké HTTP pozdravy jsou běžný šum.

Testy 126 → **152**.

## 2026-11-15 — Security Center za přihlášením

`/api/fsc/*` byly přístupné bez přihlášení. `data` přitom vrací **inventář
hostů** — OS, jádro, otevřené problémy, otevřené porty a stav firewallu —
a `scan` uměl spustit sken komukoliv, kdo dosáhl na port.

Důvod, proč to tak bylo, mezitím odpadl: sken spouštěl systemd časovač přes
`POST /api/fsc/scan` bez přihlášení, takže zavření cesty by ho rozbilo. Od
`[security_center] scan_interval_minutes` (2026.11.001) si sken plánuje
aplikace sama a časovač už na instanci není.

Zavřené jsou **všechny čtyři** cesty, ne jen dvě z hlášení:

| cesta | kdo smí |
|---|---|
| `GET /api/fsc/data` | admin, viewer, read-only token |
| `GET /api/fsc/hosts` | admin, viewer, read-only token |
| `POST /api/fsc/scan` | jen admin |
| `POST /api/fsc/hosts/toggle` | jen admin |

`hosts/toggle` v hlášení nebyl, ale **mění stav** — vypnutí hosta ze skenu je
tišší způsob, jak oslepit monitoring, než spuštění skenu navíc.

Frontend se nemění; volá je stejným `fetch()` jako ostatní chráněné cesty,
takže session cookie chodí s nimi.

Testy 115 → **126**.

## 2026-11-15 — Security: aktuální stav, střízlivá závažnost, data mimo kód

### Záložka Security ukazovala stav před aktualizacemi

Skenovalo se jen ve 2:00, zatímco týdenní aktualizace OS běží v neděli ve 4:00.
Záložka tak celý den svítila stavem *před* aktualizací — ráno 28 security
alertů na 10 hostech, přitom ve 4:02 už bylo všechno nainstalované; ruční sken
vrátil nulu.

Nově `[security_center] scan_interval_minutes` (výchozí **60**). `0` zachová
původní chování, tedy jediný sken ve 2:00. Údaj „next scan" v hlavičce se řídí
stejným intervalem, aby neukazoval 02:00, když se skenuje každou hodinu.

### Závažnost podle názvu balíčku, ne podřetězce

`linux-libc-dev` se počítal jako **critical**, protože jeho název obsahuje
„linux" i „libc" — jsou to přitom jen hlavičky jádra pro kompilaci, za běhu
se nepoužívají. Stejně tak `libcares2` kvůli „libc". Z jedné aktualizace tak
vznikalo „critical CVE" na devíti kontejnerech.

Závažnost se nově určuje podle **prefixu** názvu (`classify_package()`):

| balíček | dřív | nově |
|---|---|---|
| `linux-libc-dev` | crit | med |
| `libcares2` | crit | high |
| `linux-image-*`, `proxmox-kernel-*`, `openssh-*`, `libssl*`, `libc6`, `sudo`, `bash` | crit | crit |
| `apache2-bin`, `libpq5`, `python3-*` | high/med | high |

Pořád se počítá balíček, ne CVE — čtyři balíčky Apache z jedné aktualizace jsou
dál čtyři položky.

### Běhová data a SSH klíč mimo adresář s kódem

Cesty byly natvrdo `data/` a `conf/` vedle kódu. Při běhu z gitu to nevadí, ale
instalace z balíčku má kód v `/opt`, který každý upgrade přepíše — včetně
databáze útoků, inventářů a nastavení. SSH klíč pro sken hostů by navíc ležel
vedle kódu.

Nově `[paths] data_dir` a `[scanner] ssh_key`; bez nich platí původní chování,
takže běh z gitu se nemění. Balíček data nevozí vůbec — výchozí soubory jsou
v `/usr/share/sentinel-alert/data-defaults/` a `postinst` je zkopíruje do
`/var/lib/sentinel-alert/` jen tehdy, když tam ještě nejsou.

### Testy

76 → **115**. Dřívějších „19 selhávajících testů v main" se netýkalo kódu:
chybělo `pytest-asyncio` z `requirements-dev.txt`, bez něj se async testy
neumí spustit. Po doinstalování je sada zelená.

## 2026-07-20 — šestá vlna: detekce, integrace + code-review hardening

Osm nových funkcí + oprava 9 nálezů z workflow code-review (high effort).

### Detekce / response
- **Response playbooky** (`playbooks.py`) — pravidla match(known_bad/watchlist/
  protocol/country/min_hits) → actions(block/notify/tag), `data/playbooks.json`,
  editor v paletě; vyhodnocení na každý attack/ban.
- **Honeypot session capture** — víc read kol, akumulace celé relace (4 KB),
  extrakce credentials (HTTP Basic), User-Agent, SSH klient banner.
- **JA3/TLS fingerprint** — z ClientHello (verze+ciphers+ext+curves+ecpf, GREASE
  filtr, MD5); funguje na jakémkoli portu s TLS handshake.
- **ML anomálie** — `/api/analytics/anomaly` z-score posledních 10 min vs. 7denní baseline.

### Vizualizace / integrace
- **Attack network graf** — `/api/analytics/graph` + D3 force graf IP→ISP→země.
- **PDF reporty** — HTML→PDF přes headless Chromium.
- **MQTT / Home Assistant** (`mqtt_pub.py`) — minimální QoS0 publisher (stdlib), metriky á 60 s.
- **OpenSearch/Elastic export** (`siem_export.py`) — stream útoků přes _bulk API.
- **Externí lookup** (`intel_ext.py`) — AbuseIPDB/VirusTotal/Shodan/GreyNoise.

### Code-review hardening
- viewer role nemůže číst config/full/export/backup (secrets) — `require_admin`;
  prázdné viewer heslo odmítnuto; trust-proxy header jen z privátní IP;
  API rate-limit evikce jen prošlých oken; opravy globe labelů (mobil/centroid/debounce)
  a sanitizačních regresí (AP lookup dle typu, generický domain strip). 95 testů.

---

## 2026-07-18 — pátá vlna: 53 vylepšení (6 kategorií)

Rozšíření napříč celou aplikací, commity `116a2f4` … `4822450`. Vše ověřeno
headless Chromiem (0 JS chyb), 84 pytest testy a live proti běžící službě.

### A — UI/vizuál
Attack ticker (páska živých útoků), count-up animace, konfigurovatelný dashboard
(skrytí panelů), fullscreen + PNG export grafů, proxy domain→backend flow, výběr
textury globusu (NIGHT/DAY/TOPO), světlé varianty schémat, country timeline sparkline,
animovaný gauge (@property).

### B — UX
Kontextové menu na IP (pravé tlačítko), palette historie + připnuté akce + uložené
pohledy, bulk block (BLOCK ALL + `/api/mikrotik/block-batch`), undo mazání v DB
vieweru (`/api/db/{table}/restore`), onboarding tour, HOME/WORK indikátor, klávesová
navigace tabulek, řazení sloupců.

### C — Analytika
Heatmapa hodina×den, top cílové porty, korelace IP (koordinovaní útočníci), /24 subnet
clustering (botnety), on-this-day, DB statistiky, lineární predikce útoků, reputační
skóre IP 0-100, SIEM CEF export, ANALYTICS modál.

### D — Integrace/feeds
`intel_ext.py` (AbuseIPDB/VirusTotal/Shodan/GreyNoise lookup), SMTP e-mail, Syslog
RFC 5424, Rocket.Chat webhook, MISP feed import, RSS feed (`/feed.xml`), Alertmanager
pravidla (`/alertmanager-rules.yml`).

### E — Bezpečnost/provoz
Multi-user role (viewer read-only), reverse-proxy auth trust (OIDC), env config
(12-factor `SENTINEL_<SECTION>_<KEY>` + `env:VAR` secret refs), obecný API rate-limit,
rsync offsite zálohy, strukturovaný JSON audit log s rotací, graceful shutdown,
CVE scan scheduling.

### F — Honeypot
Extra deception služby (FTP/Telnet/SMTP/RDP/SMB) s realistickými bannery, payload
capture, per-služba ošetření bind chyb.

---

## 2026-07-17 / 18 — velký sci-fi upgrade (verze 2026.07.001)

Přepracování na moderní "sci-fi command center". 18 commitů (`f19e239` … `7458ade`),
rozděleno do roadmapy a čtyř vln námětů. Vše ověřeno headless Chromiem (0 JS chyb),
84 pytest testy a live proti běžící službě i reálné síti.

### Architektura — refaktor
- **Frontend rozdělen** z jednoho `static/script.js` (4442 řádků) na 13 modulů
  `static/js/00-ui.js` … `11-ux.js` (klasické skripty načítané v pořadí, sdílený
  globální scope kvůli inline `onclick` handlerům, bez build stepu).
- **Nové backend moduly:** `alerts.py` (alerting + watchlist), `totp.py` (2FA, stdlib),
  `threatintel.py` (blocklist import). Rozšířeny `conf.py`, `collector.py`, `mikrotik.py`.
- **Globe textury self-hosted** ve `static/vendor/` (dřív unpkg.com) — offline provoz + CSP.

### Roadmapa (30 položek — UI/UX/funkce/technika)
- **Theme engine** — 4 schémata (CYAN/AMBER/MATRIX/RED ALERT), 8 accent barev, light mode.
- **Sci-fi efekty** — boot sekvence, CRT/glitch, radar widget (sonar dle azimutu/vzdálenosti
  útočníka), hex-grid, přechody tabů, volitelné Web Audio zvuky.
- **Globe** — módy ARCS/HEAT/POINTS, pulzující ringy, den/noc dle UTC, 24h timeline replay,
  hot zones (top země za poslední hodinu).
- **Toasty**, gauge ringy, persist stavu UI (tab/filtry/rotace).
- **UX** — command palette Ctrl+K s globálním hledáním, klávesové zkratky, help overlay,
  skeleton loading, relativní časy, tooltips, mobile bottom bar, drag&drop panelů.
- **Funkce** — IP intelligence karta, alerting engine (ntfy/Telegram), watchlist,
  trendy 7/30 dní, scheduled HTML reporty.
- **Technika** — DB údržba (retence/VACUUM/indexy), rate-limit loginu, audit log,
  debounce renderů, session expiry indikátor.

- **MikroTik auto-block** (`[mikrotik] auto_block`) — f2b ban hned, honeypot/proxy po N zásazích.
- **Threat map vektorový filtr** (F2B/SSH/HTTP/HTTPS) filtruje globus i seznam.
- **PiHole** ověřeno proti reálné instanci (v6.4.3), opraveny chybové stavy.

### WebGL fallback
- Globe init v `try/catch`; při selhání Proxy stub (globe.* → no-op), 2D live feed útoků
  v panelu, radar (canvas 2D) běží dál — dashboard přežije chybějící WebGL.

### 2. vlna — robustnost & funkce
- **WS reconnect** s exponenciálním backoffem + jitter, re-sync snapshotu.
- **/healthz**, GZip middleware, bezpečnostní hlavičky (CSP/X-Frame/nosniff/Referrer).
- **Dashboard summary bar** (dnes vs. včera, top vektor, hot zone, block %).
- **Export CSV/JSON** (DB viewer + IP intel), **PWA** (manifest + service worker offline shell).
- 22 nových testů (watchlist/geoip/healthz/trends/rate-limit).

### 3. vlna — provoz & bezpečnost
- **Prometheus /metrics**, **backup DB** (+ noční auto-záloha retence 7),
  **config self-test** na startu (TCP dostupnost hostů → /healthz), **browser notifikace**.
- **Anomaly spike detekce** (≥3× baseline), **kiosk mód** (`?kiosk`, wake-lock),
  **2FA/TOTP** (RFC 6238), **read-only API token** (GET-only, ne backup/config).

### 4. vlna — threat intel & integrace
- **Threat intel import** (blocklist.de/Spamhaus/FireHOL, ☠ marker, opt-in auto-block).
- **GeoIP country blocking** (blok útočníků z vybraných zemí na MikroTik + náhled dopadu).
- **Fail2ban jail management** (jaily napříč hosty přes SSH, one-click unban).
- **ASN/ISP breakdown**, **webhook receiver**, **Slack/Discord alerty**,
  **Docker** (Dockerfile + compose), **Grafana dashboard** (`grafana-dashboard.json`).

---

## 2026-05-26

### Work mode — opraveny kritické chyby

#### Problémy
- **Globus malý, bez renderování** — layout race condition před přihlášením
- **TOP COUNTRIES prázdné** — i po přihlášení, přes celou šířku obrazovky
- **USERS panel vždy prázdný** — i po běhu `f2b-who`, 110 uživatelů mizelo
- **f2b-ips: "database is locked"** — selhal sync ban_history do SQLite

#### Příčiny a opravy

**1. Layout race condition — globus 280px místo full-width** (`static/script.js`)

`checkAuth()` běží asynchronně *před* `loadStatic()`. V době volání `applyAuthState(false)` je
`_workMode` ještě `false`, takže se přidá CSS třída `no-auth` (2 sloupce: `1fr 280px`).
Teprve poté `loadStatic()` přidá `work-layout` (3-sloupcový grid-area template).
Výsledek obou tříd zároveň: `yellow` (globus) skončí v 280px sloupci, `red` (countries)
bez platné oblasti → auto-placement přes celou šířku.

**Oprava:** `applyTabVisibility()` nyní explicitně odstraní `no-auth` před přidáním `work-layout`.
Po změně layoutu synchronizuje rozměry globe canvasu přes `requestAnimationFrame`.

```js
// applyTabVisibility() — work mode branch
mainGrid.classList.remove('no-auth');   // ← nový řádek
mainGrid.classList.add('work-layout');
requestAnimationFrame(() => globe.width(globeEl.clientWidth).height(globeEl.clientHeight));
```

---

**2. TOP COUNTRIES prázdné v work mode** (`static/script.js`)

`/api/stats/countries` počítá jen z tabulky `attacks`. V work módu jsou útoky v `ban_history`
(z fail2ban), tabulka `attacks` má 0 řádků → countries panel prázdný.

**Oprava:** Nová funkce `_computeCountriesFromHistory()` počítá statistiky zemí z `_attackHistory`
(sdílené pole pro bany + proxy útoky). V work módu se používá místo API odpovědi kdykoliv je
`/api/stats/countries` prázdné:

```js
function _computeCountriesFromHistory() { /* počítá z _attackHistory */ }

// v loadStatic():
const effectiveCts = (_workMode && !ctys.length) ? _computeCountriesFromHistory() : ctys;
renderCountries(effectiveCts);

// ve WS snapshot handleru:
if (_workMode) renderCountries(_computeCountriesFromHistory());
```

HOME mode není dotčen — `_workMode = false` podmínka nikdy nevyhoví.

---

**3. USERS panel vždy prázdný — `periodic_who_collector` mazal external data** (`tasks.py`)

`periodic_who_collector` v `tasks.py` spouštěl každých 60 sekund `DELETE FROM active_users`
a nahrazoval data výsledky lokálního SSH skenu (který na HPC serveru nic nenajde).
Výsledek: data zapsaná externím `f2b-who` (WHO_ISP.py, 110 uživatelů) byla smazána hned po 60 s.

**Oprava:** Interní collector se v work módu s externím WHO souborem okamžitě ukončí.
Správu `active_users` přebírá výhradně externí `f2b-who` service.

```python
# tasks.py — periodic_who_collector()
if conf.MODE_TYPE.strip().lower() == 'work' and conf.MODE_WHO_FILE:
    return  # active_users managed externally by WHO_ISP.py
```

HOME mode není dotčen — `MODE_TYPE = 'home'` podmínka nevyhoví.

---

**4. f2b-ips: "database is locked"** (`db_init.py`)

`f2b-ips` (F2B_IPS.py) se pokoušel zapsat do `ban_history` ve stejný okamžik kdy
`sentinel-alert` držel write lock (periodic scan, broadcast). SQLite bez WAL módu
neuměl přístupy paralelizovat.

**Oprava:** SQLite spuštěn v WAL módu s timeoutem 30 s. WAL umožňuje souběžné čtení
i při probíhajícím zápisu a výrazně snižuje lock contention.

```python
# db_init.py — init()
conn = sqlite3.connect(DB_PATH, timeout=30)
conn.execute("PRAGMA journal_mode=WAL")
```

---

**5. CSS — work-layout pro tablet a mobil** (`static/style.css`)

Chyběly `@media` pravidla pro `work-layout` při šířkách ≤1100px a ≤640px.
Přidány 2-sloupcový tablet layout a 1-sloupcový mobilní layout pro work mode.

---

#### Ověření HOME mode

| Změna | HOME mode |
|-------|-----------|
| `tasks.py` guard | `MODE_TYPE = 'home'` → podmínka nevyhoví, collector běží normálně |
| `db_init.py` WAL | Bezpečné pro oba módy, jen zlepšuje souběžnost |
| `script.js` — layout | `else` větev `applyTabVisibility` nedotčena |
| `script.js` — countries | `_workMode = false` → `effectiveCts = ctys` (původní chování) |
| `script.js` — WS handler | `if (_workMode)` guard, home přeskočí |
| `style.css` | `work-layout` třída v home módu nikdy nevzniká |

---

#### Architektura work módu (HPC)

```
f2b-who (WHO_ISP.py)    →  active_users table  →  /api/active_users  →  USERS panel + globus oblouky
f2b-ips (F2B_IPS.py)    →  F2B_IPS.log         →  /api/blocklist     →  globus oblouky (blocklist)
                        →  ban_history table    →  /api/bans          →  globus oblouky + COUNTRIES
sentinel-alert          →  (čte, nemazat)
periodic_who_collector  →  ZAKÁZÁN v work módu (mazal by external data)
```

Systemd timery: `f2b-who.timer`, `f2b-ips.timer` — spouští WHO_ISP.py a F2B_IPS.py
z `/root/sentinel-user/git/`.

---

## 2026-05 (předchozí)

### Service Monitor
- HTTP/HTTPS, TCP, Ping, DNS, Heartbeat monitoring
- SSL certifikáty, security headers scan
- Sparkline grafy, uptime 24h/30d
- Dostupné pouze v HOME módu

### Network Map
- D3.js force-directed topology
- Typy uzlů: router, switch, AP, LXC, QEMU, NAS, server, RPi, mobile, TV, printer, IoT, PC
- ISP Gateway s cloud uzlem
- Ethernet / WiFi / virtual spojnice

### Bezpečnostní centrum
- SSH audit hostů z `/etc/hosts`
- CVE, EOL, firewall, fail2ban, root SSH, LXC/VM detekce

### Sentinel Bridge
- Přeposílání eventů na centrální Sentinel server
- Heartbeat každých 60 s

### Honeypot
- Fake SSH (port 2222) a HTTP (port 8080/8888)
- GeoIP obohacení, live stream přes WebSocket
