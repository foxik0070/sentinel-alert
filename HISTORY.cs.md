# Historie změn

## 2027.01.002


### Opravy

- Přítomnost zařízení udrží stav zařízení, které se 30 dní nezměnilo, a začíná zařízeními online při aktualizaci;
  časy přečte každý prohlížeč. Offline kostra zase drží všechny soubory stránky.
- Blokace z playbooku se objeví v živém logu a dostane se do Sentinelu.
- Geoblokace bere nejdřív nejaktivnější adresy a řekne, že se jich do limitu vešla jen část.
- Smazání jednoho řádku aktivních relací v prohlížeči databáze už nesmaže všechny relace uživatele.
- Zařízení s více adresami už nehlásí změnu IP při každém skenu.
- Seznam sledovaných odmítne, co není adresa, síť ani začátek adresy; virtuální switch má 1 až 128 portů.
- Text služby se hledá až v 256 kB stránky, ne jen v 8 kB.
- Upozornění na špičku útoků funguje i na klidné instanci; nečekaná odpověď PiHole už neukončí jeho sledování.
- Statistiky proxy za 24 hodin už nejsou oříznuté na posledních 5000 spojení.
- Prohlížeč si pro práci bez sítě ukládá jen aplikaci, nikdy feedy, metriky ani zprávy.
- Při náporu útoků se už neztrácejí záznamy, když je databáze zaneprázdněná: past na ni čeká až 30 s a po každém záznamu už nevynucuje zápis na disk.
- Hlavičkou User-Agent, přihlašovacími údaji ani textem si útočník už nepřipíše do záznamu pasti další položky, a nepředstírá tak v přehledu pastí a exportech příkazy nebo použití nastražených údajů.

### Bezpečnost

- Seznam sledovaných, geoblokace, odblokování ve fail2banu a smazání zařízení vyžadují správce.
- Kontroly služeb a webhooky nikdy nevolají link-local adresy ani adresy metadat, ani po přesměrování.
- Stahované seznamy hrozeb a odpovědi reputačních služeb mají strop velikosti; jména jailů z hostu se před použitím ověřují.
- Nepotvrzené nastavení 2FA po 10 minutách propadne.
- V nastavení je přehled aktivních přihlášení a každé jde ukončit.
- Upozornění, když se správce přihlásí z dosud neviděné adresy, a po 10 neúspěšných přihlášeních za 10 minut.
- Soubory s tajemstvími, které mohou číst ostatní, se po startu nahlásí.
- Změny služeb, zařízení, switchů a topologie se zapisují do auditu.
- MQTT umí TLS s ověřením certifikátu (`[mqtt] tls`, `ca_bundle`).

### Vylepšení

- Odpověď reputační služby se den používá znovu; vyčerpaná kvóta se ukáže a služba se hodinu nevolá.
- Seznamy hrozeb se ukládají na disk, takže po restartu bez sítě nejsou prázdné; hledání v nich je mnohem rychlejší.
- Události čekající na Sentinel a SIEM přežijí restart.
- Noční záloha zmeškaná kvůli vypnutému stroji se udělá 5 minut po startu.
- `/metrics` hlásí blokace, stav pasti a stáří nejnovější zálohy.
- `selfcheck_cli.py --check` řekne před restartem, co je špatně v konfiguraci, klíčích, GeoIP, datech a portu.
- Bezpečnostní hlavičky služeb se zjišťují jednou denně místo při každé kontrole.
- Síťový sken už neblokuje web, když je databáze zaneprázdněná.
- CI kontroluje kód nástrojem ruff (pravidla serveru) a typy modulů blokování nástrojem mypy a sestaví obraz kontejneru a zeptá se ho na /healthz.
- Zprávy živého logu od skeneru sítě, fail2banu, relací, údržby, záloh a proxy se řídí jazykem rozhraní.
- Každá záložka říká, jak stará jsou její data, a ztráta spojení je zřetelně vidět.
- Grafy a glóbus mají textovou alternativu, glóbus jde otáčet a přibližovat z klávesnice.
- Na telefonu je detail adresy přes celou obrazovku.

### Novinky

- Okna údržby služby, jednorázová i týdenní: selhání se v nich nehlásí.
- Každá služba může mít vlastní interval kontroly a počet selhání před upozorněním.
- Služba může záviset na jiné: když ta neběží, hlásí se jen ona.
- Tiché hodiny upozornění: odcházejí jen kritické zprávy, ostatní potom jako jeden souhrn (`[alerts] quiet_hours`).
- Každý kanál upozornění jde omezit na druhy zpráv (`[alerts] ntfy_only`, `email_only` …: critical, service, attack, network, system).
- Zkouška playbooků nanečisto nad posledními 24 hodinami, dřív než se zapnou.
- Nastavení (playbooky, sledované, služby, zařízení) jde vyvézt a nahrát jedním souborem bez tajemství.
- Z detailu adresy se blokuje na zvolenou dobu, adresu jde přidat mezi nikdy neblokované a nahlásit do AbuseIPDB (po potvrzení, jen počty, porty a časy).
- Historie přítomnosti zařízení za 30 dní.
- Útoky v prohlížeči databáze jde zúžit podle času, adresy, země, portu a protokolu.
- Playbooky mají formulář: podmínky a akce se zaškrtávají, země se vybírají z těch, které už útočily; JSON zůstal v pokročilých.
- Nastavení ukazuje, co je po instalaci ještě potřeba nastavit, s odkazem na příslušné pole.

## 2027.01.001

### Nové

- Pasti podrobně (uživatelské menu): součty a vývoj za každou past, tok ze země přes past a nejzazší krok k výsledku,
  nejčastěji zkoušené hodnoty a u každého zdroje časová osa toho, co dělal a kdy byl blokován; filtr podle období
  a pasti, export do CSV. Záznamy se jen čtou. Co zadali útočníci, vidí jen administrátoři. Stejný přehled má i
  Sentinel Commander.

### Opravy

- Když past běžela jako vlastní služba, 2000 zdrojových adres za hodinu (nebo 32 z jedné IPv6 /64) zastavilo záznam
  všech dalších nových adres. Ty se teď dál zapisují (nejvýš 300 událostí za minutu, z každé 2) a automaticky se
  neblokují; dosažení hodinového limitu se ohlásí varováním.
- Návnadová hra a webové bludiště HTTP honeypotu posuzovaly požadavek jen podle jeho první části; požadavek poslaný
  po částech se teď přečte celý (nejvýš 4 kB, 2 sekundy).

- DNS kontrola přes zvolený server hlásila „up“, i když server neodpověděl (chybu programu `dig` brala jako odpověď).
  `ping` a `dig`, kterým vyprší limit, se teď ukončí.
- Události monitoru proxy se do živého přehledu předávají mezi vlákny bezpečně.
- Všechna SSH volání pro fail2ban ukládají nový klíč hostitele do datového adresáře, stejně jako čtení relací; klíče
  dříve uložené v `~/.ssh/known_hosts` se dál ověřují.
- Jedno vadné pravidlo playbooku vypnulo i pravidla za ním; teď se přeskočí jen to vadné.
- Uložení playbooků pravidla ověřuje (známé klíče a typy, akce `block`, `notify`, `tag`, nejvýš 100) a řekne, které
  pravidlo je špatně.

### Novinky

- Službu lze upravit (cíl, typ, text) a historie jí zůstane.
- Kontrolu služby lze tlačítkem pozastavit a znovu spustit.

### Dokumentace

- Referenční popis uvádí další klíče nastavení, adresy API a volby novinek pasti.

## 2026.12.098

### Novinky

- Vyhodnocení pasti (uživatelské menu a `/api/phone/trap-eval` pro aplikaci): relace SSH roztříděné na rodiny skriptů,
  spíše člověka, spíše AI agenta a neurčeno podle podoby příkazů (odhad, pravidla jsou na stránce); obě skupiny pokusu
  s výzvou včetně první relace každé adresy, Fisherův test a počet `echo ai-agent`; čísla hry s návnadou. Jen čtení,
  drží se 5 minut.
- `[honeypot] notice_since` = začátek měření výzvy; bez něj čas, kdy se poprvé objevil změněný text výzvy.
- Webové bludiště na HTTP honeypotu, ve výchozím stavu vypnuté (`[honeypot] web_maze = true`): vymyšlená firma s webem,
  nástroji pro zaměstnance, partnerským API s hostovským tokenem, úložištěm zdrojových kódů, sestavovacím serverem,
  objektovým úložištěm, trezorem, adresářem lidí a archivem pošty. Každá stránka prozradí cestu ke dvěma dalším, bez
  konce; ke stránkám se nic neukládá, nic se nespouští, nic z požadavku se nevrací v odpovědi. Přístupový údaj použitý
  z jiné adresy obě propojí.
- Jeden záznam na zdroj místo jednoho na požadavek: jak hluboko se dostal, kolik požadavků, které služby a propojené
  adresy (detail adresy, živý log).
- Blokace, která čeká kvůli `web_maze_hold`, je uložená v databázi a přežije restart.
- `[honeypot] web_maze_hold` = kolik minut se zdroj v bludišti nechá být, než se pošle jeho automatická blokace
  (výchozí 0: blokuje se jako dosud).
- `[honeypot] lure = true` (výchozí vypnuto): adresy, které návnadovou hru najdou, ji teď uvidí tam, kam se útočníci
  dívají (řádek na stderr po průzkumných příkazech, motd), a dostanou uvěřitelné odpovědi na `cd`, `echo` a `uname`;
  hra má pět trezorů, příběh, poznámky a nápovědy a stejné poznámky nesou i e-maily webového bludiště.
- `[honeypot] fake_gpu = true` (výchozí vypnuto): SSH past odpovídá jako stroj se dvěma nečinnými grafickými kartami
  (`nvidia-smi`, `lspci`, `/proc/driver/nvidia`, odpovídající procesor a paměť) a adresářem s trénováním. Jen text.
- Se zapnutým bludištěm odpovídají `/`, `/robots.txt`, `/staff` a `/api` stránkami firmy; všechny ostatní adresy jako
  dosud. Vypnuté nic nemění.

### Opravy

- S asyncssh 2.25 a novějším SSH past zase odpojí klienta, který nečte odpovědi; ty čekaly ve frontě asyncssh, kterou
  limit nepočítal.
- Projeví se i druhá změna seznamu sledovaných adres hned po první.

## 2026.12.097

### Opravy

- Jedna IPv6 /64 zabere nejvýš 32 z 2000 zdrojových adres za hodinu u služby honeypotu, takže nezastaví záznam ostatních.
- Kontrola služeb: očekávaný stav mimo 2xx (401, 503, přesměrování) znamená „běží“; s vypnutým ověřením se certifikát
  dál čte a hlídá se jeho platnost.
- Kdo pošle jen slovo „demo“, už z podrobností pasti nezmizí.
- Zálohu databáze může číst jen služba (0600).
- Záporný `limit` už nevrací celou tabulku.
- Blocklist, který odpoví bez záznamů, ponechá předchozí seznam; sítě širší než /8 (IPv4) a /16 (IPv6) se ignorují.
- SIEM: dokumenty odmítnuté v odpovědi `_bulk` se zapíší do logu, odmítnuté s 429 se pošlou znovu.
- Příkazy routeru pro jednu adresu běží po sobě, krátký blok tak nemůže vklouznout do běžného.

## 2026.12.096

### Novinky

- Dva další pohledy jen ke čtení pro Sentinel (`/api/phone/places`, `/api/phone/services`), pro nástěnnou obrazovku:
  místa útoků za posledních 24 hodin (kód země, poloha zaokrouhlená na stupeň, počet) a hlídané služby (název, stav, od
  kdy nefunguje, dostupnost). Žádný neobsahuje adresu; služba bez vlastního názvu má místo něj typ a pořadí.

### Opravy

- Data v RSS jsou ve formátu RFC 822, export CEF escapuje `=`, `|` a `\` a pravidlo Prometheus pro Pi-hole už bez Pi-hole
  nehlásí.
- Výpočet anomálie a předpovědi počítá klidná okna a dny jako nulu (předpověď vynechává neukončený den); graf trendů
  bere místní dny.
- Odmítnuté připojení k MQTT se ohlásí. Dávka, kterou SIEM nepřijal, se pošle znovu. Hodnoty z MISP s maskou nebo
  portem se porovnávají.
- Offline kostra drží soubory, o které stránka opravdu žádá, takže se po aktualizaci nestahují dvakrát.
- Obraz kontejneru má `arp-scan`.

### Vylepšení

- Je vidět fokus klávesnice a Tab zůstává v otevřeném dialogu.
- Filtr služeb, jejichž certifikát je neplatný nebo končí do 30 dnů.

## 2026.12.094

### Před upgradem

- E-mailová upozornění: certifikát poštovního serveru se nově ověřuje. S vlastní CA nastavte `[alerts] smtp_ca`.
- Z auditního záznamu už v prohlížeči databáze nejde mazat ani do něj zapisovat.
- Kontroly DNS a ping odmítnou jméno začínající `-`, `+` nebo `@`.
- `POST /api/sentinel/reset` nově zahodí data uložená v `data/sentinel.json`, takže zase platí konfigurace.
- `.dockerignore` nedává do obrazu `conf/` ani `data/`: obojí musí přijít jako svazky.
- `setup.sh` už nenabízí výchozí heslo a heslo místního účtu ukládá jako hash scrypt.
- Se zapnutým upozorňováním nově přijde zpráva, když služba třikrát po sobě selže (a když se vrátí), a když certifikátu zbývá
  méně než 14 dní; u služby jde vypnout. Nově otevřený port známého zařízení pošle upozornění a vznikne nález v Sentinelu.
- Audit se nově uchovává 365 dní (`[db] audit_retention_days`, 0 = navždy); záznamy o odblokování zůstávají.

### Vylepšení

- Bez `[auth] secret` se vygenerovaný klíč uchovává v `data/auth-secret`: restart nikoho neodhlásí.
- Kanály upozornění: zkušební zpráva a poslední výsledek každého v nastavení; selhání kanálu se zapíše do logu.
- Vedle „Odblokovat“ je „Nikdy neblokovat“ a na záložce MikroTik seznam těchto výjimek; odblokování se nejdřív zeptá a tlačítka
  blokovat a odblokovat řeknou, co se stalo.
- Nastavení má popsaná a typovaná pole v obou jazycích, sekce LDAP, databáze, feed, GeoIP, SIEM a MQTT a řekne, co čeká na
  restart. Dialogy jsou čitelné ve světlém motivu.
- Služby se zkontrolují 30 sekund po startu. Selhaná údržba databáze nebo denní report a méně než 500 MB volných pro data jsou
  nálezy v Sentinelu. Historie odebrané služby se smaže.
- `setup.sh` a Dockerfile instalují zamčené závislosti s hashi; instalátor se už neptá na zrušený Security Center.

- Odblokování, které router odmítne, se ukáže jako neúspěch; to, které k němu nedošlo, se pošle znovu.
- Vrácení smazaného v prohlížeči databáze obnoví celé řádky (zachycený obsah, protokol banu). Export jde od nejnovějších a
  zkrácení na 50 000 řádků je vidět v názvu souboru.
- Nastavení řekne, že adresa nebo token Sentinelu jsou z uložených dat, a umí je zahodit; sekce `threat` je tam jen jednou.
- Pošta: port 465 (TLS od začátku); neodeslaný e-mail se zapíše do logu.
- Webhook: `POST /api/webhook` s tokenem v `X-API-Token`, volitelný `[auth] webhook_token`; tokeny se v access logu maskují.
  Volající `/api/webhook/{token}` a `?token=` fungují dál.
- Menší zátěž: vlna blokací přečte seznamy routeru jednou, statistiky počítá databáze, kontrola zdraví bez přihlášení nic
  nepočítá, skryté záložky a stránky se neptají, `VACUUM` jen když je pětina databáze volná.
- CI běží při každém push i s pyflakes; testy v prohlížeči, co stránka odesílá.

### Opravy

- Ruční blokace „Trvale“ (i ze Sentinel Aegis) skončila po týdnu. Prázdný `timeout` teď znamená natrvalo, chybějící dál týden.
- Upozornění na nová a odpojená zařízení respektují vypínače u zařízení.
- Uložení nastavení mění jen upravené řádky: komentáře a podoba `sentinel-alert.conf` zůstávají, prázdné výchozí hodnoty se
  nezapisují. Hodnota, se kterou by služba nenastartovala (`port = abc`, `enabled = ture`), se odmítne.
- Přepnutí pravidla firewallu nebo NAT se nejdřív zeptá, zapíše se do auditu a odmítnutí routeru ohlásí jako chybu. Pravidlo se
  vybírá podle komentáře, má-li ho jen ono, a když se mezitím seznam změnil, neudělá se nic.
- `[threat] intel_autoblock` blokuje jen se zapnutým `[mikrotik] auto_block`, jak popisuje dokumentace.
- Upozornění ze seznamu sledovaných adres a z playbooků chodí pro jednu adresu nejvýš jednou za 30 minut, s počtem zadržených, a
  odesílají se postupně.
- Sken sítě už nezastaví web, když neodpovídá DNS. Porty známého zařízení se zkouší jednou za hodinu (`PORT_SCAN_INTERVAL`,
  v sekundách), u nového nebo vráceného hned.

### Zabezpečení

- Hesla, tokeny, klíče a webhooky se už neposílají do okna nastavení; to jen řekne, že je hodnota nastavená, a dá ji nahradit
  nebo odstranit.
- Přihlášení uživatelé (`who`) se čtou jen ze stroje, jehož klíč SSH odpovídá tomu uloženému při prvním spojení.

## 2026.12.093

### Vylepšení

- Zálohy jde šifrovat veřejným klíčem (`[db] backup_public_key`, X25519 ve formátu nástroje `age`); soukromý klíč zůstává u vás. Jeden
  archiv pak obsahuje databázi, nastavení, `sentinel-alert.conf`, klíče TLS a SSH a okno nastavení vypíše, co chybí. Dvojici vyrobí
  `backup_cli.py --new-key`, archiv zkontroluje `--check` a obnoví `--restore`, i na prázdném stroji. Když zálohu nejde zašifrovat,
  nevznikne žádná a Sentinel dostane nález. Bez klíče běží vše jako dosud.
- Noční archiv nastavení obsahuje i nastavení sítě a zařízení, mapu a seznam sledovaných adres.
- Past v aplikaci v telefonu: u každé služby kromě SSH je seznam toho, co na ni přišlo, s počty, prvním a posledním časem a
  odesílateli: požadavky HTTP se zkráceným tělem, řádky z telnetu, Redisu, FTP a SMTP, jména při přihlášení a to, co na port
  nepatří (TLS, HTTP, značky skenerů). Vše, co by mohlo být heslo, nahrazuje `***`.
- Návnada `minecraft` po odmítnutí přihlášení ještě pár sekund čte a zaznamená, co klient posílá. Meze relace i počtu spojení
  zůstávají stejné; do hry se nikdo nedostane.

### Bezpečnost

- Aktualizace už službu nikdy sama nepřepne na roota. Když její uživatel nemůže něco číst nebo zapsat, instalace řekne co, služba
  zůstane bez roota a agent na stroji to ohlásí do Sentinelu. Drop-in, který zapsal dřívější balíček, se odstraní, váš
  vlastní zůstane.
- Výchozí data se kopírují a nastavení se zapisuje bez následování odkazů nalezených v adresáři s daty.
- Instalace vezme jen zaznamenané soubory závislostí včetně samotného pipu a nic nesestavuje ze zdrojů.
- Jedno spojení s dlouhou hlavičkou `Host` už nezastaví celou past na několik sekund; hlavička se čte bez regulárního výrazu.
  Co z pasti vidí útočník, zůstává bajt po bajtu stejné.
- Události z pasti mají limit i na jednu adresu (120 za minutu). Události nad limit se počítají a živý log je ohlásí i s adresami;
  adresa, která přijde v době vyčerpaného společného limitu, se přesto zaznamená.
- Past v aplikaci pro telefon ukáže hodnotu jen tehdy, když její název prokazatelně nenese heslo nebo když jde o útok. Heslo
  v neznámém poli, místo jména nebo v příkazu (`echo root:…|chpasswd`) nahradí `***`, i v příkazech z SSH.
- Nikdy se nezablokuje, žádnou cestou: veřejná adresa této sítě (`[home] ip`, nebo zjištěná), brána, adresy tohoto stroje, servery
  DNS, které používá, i známé veřejné, `trusted_proxies` a 100.64.0.0/10.
- Čtenář (viewer) a token API vidí poslední pokusy adresy bez zkoušených hesel.
- Nastavení: uloží se jen známé sekce a klíče bez řídicích znaků a plný disk nechá soubor celý.
- Odhlášení, které se nepodařilo uložit, to řekne, a dokud nejde přečíst seznam ukončených relací, žádná relace neplatí.
- `/api/backup` bere jen `POST`: odkaz na cizí stránce zálohu nespustí. **Skripty používající `GET` upravte.**
- Služba pasti dosáhne na DNS jen na tomto stroji a v privátních sítích a nevidí `/mnt`, `/media` a `/srv`. Se jménem stroje
  v `[honeypot] host` a serverem DNS na internetu zapište místo jména adresu.

## 2026.12.092

### Vylepšení

- Glóbus v aplikaci pro telefon: v malém okně je jen samotný glóbus. Karta nového útoku a zdroj dat se objeví na celé
  obrazovce; zdroj uvádí aplikace také ve statistikách.
- Past v aplikaci pro telefon: 24 hodin, 7, 30 nebo 90 dní, služby podle účelu, pokusy v čase. U každé služby jsou
  adresy, zkoušená jména a všechny příkazy celé, s tím, kdo a kdy je napsal. Hesla, která útočníci zkoušeli, se do
  telefonu neposílají.
- Hra pro útočníky v aplikaci pro telefon: kdo ji našel, kdo hrál, kam se dostal, a průběh každého hráče. Jednotlivé
  tahy SSH relace se ukládají od této verze (nejvýš 500 z jedné relace, stejně dlouho jako útoky).

### Změny

- Výchozí místo glóbu, než se poloha zjistí nebo nastaví, je střed Evropy.

## 2026.12.091

### Vylepšení

- Glóbus v aplikaci pro telefon: malé okno nad seznamem ukazuje jen glóbus a zdroj dat. Tlačítka a legenda se objeví na celé
  obrazovce a glóbus se po každé změně velikosti znovu vejde celý.

## 2026.12.090

### Změny

- Glóbus jde ukázat v aplikaci Sentinelu v telefonu: stejný glóbus, jen pro čtení. Sentinel ho otevře vstupenkou na jedno
  použití; přihlášení trvá 30 minut a nic jiného v Alertu nepřečte ani nezmění.
- Sentinel si může číst čísla pro aplikaci v telefonu (souhrn, útočníci, země, sítě, vývoj, honeypot, zařízení).

### Vylepšení

- Služby: seznam už neblokuje server a znovu se počítá jen po nové kontrole.
- Služby: dlouhé názvy a adresy se vejdou do dlaždic, tabulky i detailu, také na telefonu.
- Balíček: aktualizace restartuje honeypot jen jednou.

### Opravy

- Služba s `"enabled": false` se ukazuje jako pozastavená. Nekontroluje se, nepočítá se a neposílá upozornění.
- Poslední hlášení služby, která se hlásí sama, přežije restart Alertu, a ten už nezpůsobí planý poplach.
- Změna stavu služby, ke které došlo, když byl Alert vypnutý, se po startu oznámí.
- Přerušený zápis už nepoškodí seznam služeb.

### Bezpečnost

- Použitá přihlašovací vstupenka ze Sentinelu zůstane použitá i po restartu Alertu. Použité vstupenky se ukládají do databáze;
  když do ní nejde zapsat, přihlášení se odmítne.
- Vstupenka vydaná dřív, než Sentinel ukončil přihlášení účtu (smazání, vypnutí, nová role), se odmítne.
- Odmítnutá přihlášení už nezdrží požadavek Sentinelu, který přihlášení ukončuje.
- Když byl Alert při smazání nebo změně účtu vypnutý, opakovaný požadavek Sentinelu (od 2026.12.196) ukončí přihlášení
  z doby před změnou; pozdější přihlášení zůstane.

## 2026.12.089

### Změny

- Služby: nejdřív to, co nefunguje, s důvodem a od kdy; služba v pořádku zabírá jeden řádek, zbytek je v jejím detailu
  a v tabulce. Počty v liště filtrují seznam.
- Záložky mají pořadí Mapa hrozeb, Domácí síť, Služby, Proxy, Pi-hole; číselné klávesy odpovídají.

### Vylepšení

- Nový stav „kolísá“: služba teď běží, ale za posledních 24 hodin aspoň dvakrát vypadla.
- Lepší čitelnost: větší drobné písmo, vyšší kontrast, všude stejné barvy závažnosti, vždy s ikonou nebo slovem.
- Honeypot při zastavení nejdřív doručí čekající události (nejdéle několik sekund).

### Opravy

- Služba bez jediné zaznamenané úspěšné kontroly už nepředstírá, že ví, kdy její výpadek začal.
- Restart během startu honeypotu už nenechává v journalu „Failed with result 'signal'“.
- Světlý motiv: čitelné barvy v pracovním režimu a tlačítka nefunkční služby v tabulce.

## 2026.12.088

### Vylepšení

- Volná databáze měst DB-IP, pokud se používá jako `GeoLite2-City.mmdb`, se také obnovuje sama jednou měsíčně
  (asi 60 MB). Souborů od MaxMind se to nikdy nedotkne. Vypíná se volbou `[geoip] city_refresh = false`.
- Pod glóbem je uveden zdroj *IP Geolocation by DB-IP*, pokud se používá databáze DB-IP.
- Glóbus v samostatném okně ukazuje jen glóbus.

### Opravy

- Mapa hrozeb na široké obrazovce: spodek mapy s legendou a kartou útoku a patička byly uříznuté o výšku řádku se
  souhrnem.

## 2026.12.087

### Vylepšení

- Volná databáze poskytovatelů DB-IP (`dbip-asn.mmdb`) se tam, kde se používá, sama jednou měsíčně obnoví, bez restartu.
  Nový soubor se nejdřív ověří; když cokoli selže, zůstane starý. Vypíná se volbou `[geoip] asn_refresh = false`.
- Nastavení, záložka Stav: uvedení zdroje *IP Geolocation by DB-IP*, když se používá databáze DB-IP.

## 2026.12.086

### Opravy

- Blokace, které vede Sentinel Commander a v seznamu Alertu pro router chybí, se doplní, bez oznámení. Adresa, kterou
  v Alertu odblokoval člověk, zůstane odblokovaná. Platí jen tam, kde si router seznam stahuje sám (`push = false`).

## 2026.12.085

### Security

- Dvoufázové přihlášení zapnuté v Nastavení nově platí i pro administrátory, kteří se hlásí heslem z LDAP. Kde už je
  zapnuté, nic se nemění, dokud nenastavíte `totp_ldap = true`; Nastavení říká, co kód chrání.
- Relace zahájená ze Sentinel Commanderu patří konkrétnímu účtu, administrátorovi trvá 8 hodin a Sentinel Commander ji umí
  ukončit. Administrátoři přihlášení odtud před aktualizací se přihlásí jednou znovu.
- Export a přehled nastavení už neobsahují hesla, tokeny a podpisové klíče.
- Otevřený živý kanál končí spolu s přihlášením.
- SSH past nepřijímá proměnné od klienta a odpojí toho, kdo nečte odpovědi.
- Návštěvník cizí webové stránky, která posílá požadavky na past, je blokován jen krátce.

### Changes

- Zásahy pro automatickou blokaci se sčítají v rámci 24 hodin, už ne bez časového omezení.
- SSH past zaznamenává i spojení bez přihlášení, stejně jako bez záznamu relací.

### Improvements

- Sentinel Commander si pro prověření adresy přečte, co o ní Alert ví (útoky, země, poskytovatel, pověst).
- Když chybí databáze poskytovatelů GeoLite2, použije se volná databáze DB-IP.

### Fixes

- Prohlížeč, který přestal číst, už nezdrží automatickou blokaci ani upozornění.
- Blokace, kterou router odmítl, se hlásí jako odmítnutá, i u více adres najednou.
- Když router neodpovídá, blokace čekají ve frontě a rozhraní reaguje dál.
- Automatická pravidla nikdy neblokují soukromé adresy ani adresy na seznamu výjimek.
- Router, který si seznam stahuje, dostane až 12 500 adres (dříve 5 000); delší seznam se nahlásí.
- Adresa znovu zablokovaná fail2banem se znovu zaznamená.
- Mazání starých záloh se týká jen souborů vytvořených Alertem.
- Instalátor zapisuje účet pro čtení, API token, hlavičku proxy a limit požadavků do sekce, kde se čtou.
  Hodnoty, které starší instalátor zapsal do `[ldap]`, se ohlásí při startu; přesuňte je ručně do `[auth]`.
- Metriky se znovu posílají přes MQTT; počty útoků v mapě už nerostou s každým obnovením.
- Noční údržba databáze už nezastaví službu.

## 2026.12.084

### Improvements

- Seznam blokovaných adres umí přidat konec každé blokace a zaznamenané útoky, které k ní vedly; používá ho okno
  Blacklist v Sentinel Commanderu.

## 2026.12.083

### Security

- Další druhy spojení, která může cizí web vyvolat v prohlížeči návštěvníka, včetně těch z proxy monitoru, vedou jen ke
  krátké blokaci; adresy viděné jen takto nejsou ve feedu ani v exportu IOC.
- Text napsaný útočníkem už nemůže zkrátit relaci v exportu IOC.
- Balíček mění přístupová práva ke klíči z konfigurace jen tehdy, když jde o obyčejný soubor uvnitř `/etc/sentinel`;
  s nečitelným klíčem jinde služba dál běží jako root a řekne proč.
- Instalátor stahuje databáze GeoIP do vlastního dočasného adresáře.

### Fixes

- Bez databáze GeoIP se stejná blokace z fail2ban už nehlásí znovu při každém dotazu.
- `setup.sh` zapisuje nastavení proxy a veřejnou IP tak, aby platily, a uživatel služby si přečte SSH klíč. Existující
  konfigurace se nepřepisuje: sekci `[sniproxy]` v ní přejmenujte na `[proxy]`.

## 2026.12.082

- **Bezpečnost: kód dvoufázového ověření platí jen jednou** (přihlášení a vypnutí 2FA; po restartu služby si poslední kód
  nepamatuje). Pro vypnutí 2FA hned po přihlášení je potřeba počkat na další kód.
- `README.md` popisuje ukázková pravidla firewallu.
- `requirements.txt` uvádí `requests` (používá ho `HTTP_HTTPS.py`; zámky ho už obsahovaly).

## 2026.12.081

- **Bezpečnost, změna chování:** cizí web, který přiměje prohlížeč návštěvníka připojit se k honeypotu, ho dostane do
  blokace už jen na krátkou dobu. Spojení, která lze v prohlížeči vyvolat — HTTP s User-Agentem prohlížeče (nebo
  s uříznutými hlavičkami), TLS, WebRTC (TURN) a spojení bez jediných dat, na kterémkoli portu — se označí
  `browser-like`. Do automatické blokace, blokací podle threat intelligence a z playbooků se počítají jako dřív, ale
  když z adresy nic jiného nepřišlo, blok trvá `[mikrotik] short_block_seconds` (výchozí 3600, od 60 do 86400) a jeho
  komentář začíná `short-`. Jediné jiné spojení z adresy, i pozdější, znamená běžnou dobu. Krátký blok nikdy nenahradí
  ani nezkrátí jiný blok a každý jiný blok nahradí jeho. Adresy, ze kterých přišla jen spojení `browser-like`, nejsou
  ve feedu blacklistu ani v IOC exportu.
- Sledování proxy: po restartu se už zaznamenané události znovu nepočítají ani neblokují (ručně odblokovaná adresa
  zůstane odblokovaná) a čtou se poslední řádky každého nastaveného logu, ne jen posledního.
- **Bezpečnost:** diagnostika proxy (`/api/sniproxy/debug`) vyžaduje správce; IPv6 adresa se zónou se nebere jako
  veřejná a nabídka u adresy ji zobrazí jako text.
- Service worker se zase nainstaluje (uváděl soubor, který neexistuje).
- **Bezpečnost, změna chování:** účet z LDAP se dostane dovnitř jen s přiřazenou rolí. Dosud byl každý účet adresáře se
  správným heslem čtenář; teď účet, který není v `[ldap] admins` ani `[ldap] viewers`, uvidí jen stránku s výzvou, ať
  požádá superadmina o roli (`[ldap] role_request_contact`: e-mail nebo URL).
  **Před upgradem** doplňte do `viewers` všechny, kdo mají dál číst (přihlašovací jména oddělená čárkou), nebo pro
  původní chování nastavte `[ldap] default_role = viewer`, a restartujte. Lokální účty z `[auth]` a jednotné přihlášení
  fungují jako dřív. Čtenáři se po upgradu musí jednou znovu přihlásit a odebrání role v konfiguraci teď po restartu
  ukončí i běžící přihlášení toho účtu.
- Sběr HTTP/HTTPS útoků čte nálezy Wazuhu 5 (`wazuh-findings-v5-*`); indexy Wazuhu 4 po upgradu neexistují.

## 2026.12.080

- Události se už neztrácejí, když je Sentinel odmítne (429, jeho limit na stroj) nebo neodpoví: čekají v paměti
  (nejvýš 500, nejstarší se zahazují první a jejich počet je v logu), posílají se až po 25 v jednom požadavku a
  opakují se s rostoucími prodlevami, případně po `Retry-After`. Restart Alertu čekající události zahodí.
- **Bezpečnost:** prohlížeč databáze zobrazuje každou hodnotu jako text. Uživatelské jméno napsané do přihlašovacího
  formuláře se vkládalo do stránky správce jako HTML.
- **Bezpečnost:** souběžné pokusy o přihlášení už neobejdou limit (5 neúspěchů za minutu na adresu). Nové limity: 20
  neúspěchů za minutu na jméno účtu a 60 celkem; přihlášení přímo z tohoto stroje hlídá jen limit na adresu.
- **Bezpečnost:** SSH past otevře na jednom spojení nejvýš 10 relací, drží nejvýš 32 KiB vstupu na relaci a klienta,
  který nečte odpovědi, dál neobsluhuje.
- **Bezpečnost:** tělo požadavku je omezené na 1 MiB bez přihlášení a 16 MiB s ním (413).
- Audit log počítá opakované neúspěchy z jedné adresy (přihlášení, jednotné přihlášení, blacklist) do jednoho řádku za
  hodinu (`root (×12)`; zůstává jen první jméno), takových řádků drží nejvýš 5000 a maže je po `[db] retention_days`.
- Balíček: instalační skript mění vlastnictví souborů bezpečně.
- **Vyžaduje Python 3.11 nebo novější** (3.9 a 3.10 končí). Na RHEL 8/9 balíček `python3.11` nebo `python3.12`;
  Ubuntu 22.04 už není podporované. Upgrade znovu postaví prostředí vytvořené starším Pythonem.

## 2026.12.079

- Nově: `[honeypot] enabled = false` vypne honeypot: neotevře se žádný port, jeho služba skončí a nerestartuje se
  a mlčení se nehlásí (dřívější poplach se uzavře). Výchozí `true`, nic se nemění.
- Nově: `[home] lookup = false` vynechá při startu dotaz na veřejnou adresu (api.ipify.org / ifconfig.co). S nastaveným
  `[home] ip` se už neptá nikdy (odpověď se stejně nepoužila).
- Dokumentace: příklad reverzní proxy na druhém portu jména Sentinelu s jednotným přihlášením.

## 2026.12.078

- Nově: `[mikrotik] push = false` vypne posílání přes SSH (výchozí `true`, nic se nemění). S `[feed] router = true` se pak
  blokace jen zapisují v Alertu, vyprší, ctí whitelist i odblokování a jsou vidět ve webu a router si je stahuje.
  Není potřeba `host` ani SSH klíč. Takto lze blokovat jen veřejné IPv4 adresy.
- Nově: router, který si seznam stahoval a 10 minut se nezeptal, se ohlásí (upozornění, živý log, nález v Sentinelu)
  a znovu, až se 10 minut zase ptá.
- Stahování routerem stále **není na routeru otestované**.

## 2026.12.077

- **Po restartu routeru se blokace vrátí.** RouterOS zahodí záznamy s timeoutem; Alert si teď vede vlastní záznam,
  restart pozná podle uptime a stále platné blokace pošle znovu se zbývajícím časem. Záznam smazaný ručně na routeru
  zůstane smazaný.
- Nově, ve výchozím stavu vypnuté a **na routeru neotestované**: s `[feed] router = true` si skript pro RouterOS 7
  stáhne všechny blokace z `/feed/router` s vlastním typem klíče; skript je v dokumentaci. Posílání přes SSH se nemění.
- Ukázkové útoky vygenerované správcem už v blocklist feedu nejsou.
- Opraveno: kopie záloh mimo server (rsync) používala napevno klíč vedle kódu místo `[scanner] ssh_key` a neúspěšná
  kopie se hlásila jako hotová. Selhání se teď ukáže v živém logu a v nálezu o zálohách v Sentinelu.
- Instalační skript ani README už nenabízejí na routeru účet `admin`.

## 2026.12.076

- Opraveno: falešný poplach „blokování na routeru nefunguje“, když nastavený SSH klíč chybí, ale ssh se přihlásí
  výchozím klíčem. Chybějící klíč se teď hlásí jen tehdy, když selhává i přihlášení.
- Dokumentace: za proxy, která přepisuje `Host`, potřebuje živý websocket `X-Forwarded-Host` nebo
  `[server] allowed_origins` v každém prohlížeči (Chrome u websocketů neposílá `Sec-Fetch-Site`).
- Zpevnění: webová služba z balíčku běží s `ProtectSystem=strict`. Zapisuje jen do adresářů s daty a konfigurací a do
  socketu událostí honeypotu. `[db] backup_dir` jinde otevře drop-in, který balíček zapíše při instalaci a aktualizaci;
  po jeho změně přeinstalujte balíček nebo přidejte `ReadWritePaths=` přes `systemctl edit`.
- Adresář záloh, do kterého služba nemůže zapisovat, se hlásí při startu i po noční záloze (živý log, nález
  v Sentinelu) i s tím, co přidat; datový adresář jen pro čtení zastaví start se stejným vysvětlením.

## 2026.12.075

- **Alert sám hlásí, že nefunguje blokování na routeru** (push notifikace, živý log, nález v Sentinelu a znovu po
  zotavení): SSH klíč chybí nebo nejde přečíst, router odmítá přihlášení nebo neodpovídá, případně odmítá příkazy
  k blokování. Hlídá se při zapnutém automatickém blokování, hlásí se po 10 minutách.
- **Opraveno: 2FA a API token nešly uložit** při instalaci z balíčku (konfigurační soubor je pro uživatele služby jen
  ke čtení). Ukládají se do `ui-settings.conf` v datovém adresáři (práva 600) a mají přednost před `[auth]
  totp_secret` / `api_token` z konfigurace. Ztracený autentizátor: smažte tam řádek `totp_secret` (a v konfiguraci,
  je-li nastaven) a restartujte. Obecný editor konfigurace tím vyřešen není.
- **Požadavky z cizího původu se odmítají**: živý websocket a každý měnící požadavek s přihlášením musí přijít ze
  stránky tohoto webu (sousední subdomény se počítají jako cizí). Klientů, kteří nejsou prohlížeč, se to netýká.
  Reverzní proxy má předávat `Host` nebo `X-Forwarded-Host`; pokud nemůže, uveďte adresu v novém
  `[server] allowed_origins`.

## 2026.12.074

- **Alert sám hlásí, že jeho honeypot nefunguje** (push notifikace, živý log, nález v Sentinelu a znovu po zotavení):
  - služba honeypotu 5 minut nemůže předat události (oddělený honeypot, instalace z balíčku);
  - webová služba každou minutu kontroluje svůj socket pro události a nefunkční znovu otevře;
  - neobvykle dlouho se nic nezaznamenalo: jen na instancích s aspoň 7 dny pravidelného provozu (20 a více událostí
    denně). Mez je 3násobek obvyklé nejdelší pauzy, nejméně 2 hodiny; tiché instance a instance jen v LAN se nehlídají.

## 2026.12.073

- **Opraveno: události honeypotu se ztrácely** – socket webové služby pro události zavřel úklid paměti (uvloop zavře
  server, na který nikdo neodkazuje). Honeypot si relace držel v paměti, ale neměl je kam předat.

## 2026.12.072

- SSH past: zachytávání příkazů nastartuje i s asyncssh 2.25 (jedna adresa se předává jako text).
- **Honeypot už sám nenaváže žádné spojení** (ani do sítě, ani na služby na stejném stroji): pravidlo nftables pro jeho
  uživatele, nahraje se při startu služby. Spojení na honeypot a jeho socket k webové službě fungují jako dřív; DNS
  zůstává povolené. Bez příkazu `nft` honeypot nastartuje bez pravidla a zapíše to do journalu.
- **Přísnější sandbox webové služby**: jen systémová volání běžné služby, jen rodiny adres, které používá, žádné
  namespaces, zařízení, log jádra ani cizí procesy. SSH, rsync, ping a arp-scan mají práva jako dřív.

## 2026.12.071

- **Honeypot běží jako vlastní služba** (`sentinel-alert-honeypot`, instalace z balíčku) pod neprivilegovaným uživatelem
  bez SSH klíče a klienta, tokenu, databáze a celé konfigurace. Webová služba, která drží SSH spojení, od něj jen přijímá
  události a ověřuje je. Upgrade to udělá sám: porty, nastavení, historie, host klíč SSH pasti i značky experimentu
  zůstávají. Cesta zpět: `[honeypot] split = false` a přeinstalace balíčku.
- Nová návnada `minecraft` (port 25565, jen když je v `extra_services`): odpoví na dotaz seznamu serverů a na přihlášení,
  jméno hráče se zaznamená.
- `[server] trusted_proxies`: reverzní proxy na jiném stroji lze důvěřovat pro adresu klienta a HTTPS.

## 2026.12.070

- Limit přihlášení a audit: adresou je ta, kterou přidala proxy, ne `X-Forwarded-For` od klienta.
- Audit log čtou jen správci; ladicí endpoint už nevrací část tokenu Sentinelu.
- Demo útoky nic neblokují a neposílají se do SIEM.
- Vypnutí 2FA chce aktuální kód; zapnuté tajemství nejde přepsat novým.
- Export do CSV zneškodní vzorce pro tabulkový procesor; PDF report používá neveřejný dočasný soubor.

## 2026.12.069

- **LDAPS ověřuje certifikát serveru** (dosud neověřoval). Soukromý nebo self-signed certifikát potřebuje
  `[ldap] ca_cert = /cesta` (nebo ho přidat do systémového úložiště); `verify_tls = false` kontrolu vypne. Certifikát
  vydaný na IP adresu funguje.

## 2026.12.068

- `[mikrotik] ssh_key`: router může mít vlastní klíč. Bez něj se použije klíč z `[scanner] ssh_key` jako dosud.

## 2026.12.067

- Události z příchozího webhooku se pro `min_hits` počítají zvlášť.
- Automatická blokace se pamatuje hodinu, takže později znovu útočící adresa se zablokuje znovu. Ručně odblokovaná
  adresa zůstane odblokovaná do restartu Alertu. Blokace, kterou už router má, se znovu neoznamuje.
- Odblokování ve fail2ban funguje jen na sledovaných strojích.

## 2026-12-23 — Přísnější nakládání s příchozími událostmi a tokeny návnad (2026.12.066)

- **Bezpečnost:** události přijaté příchozím webhookem už nespouštějí akci playbooku `block` (`notify` a `tag`
  běží jako dřív).
- **Tokeny návnad:** s nastaveným `[honeypot] decoy_secret` se nepodepsané tokeny už nepoznávají. Dokud někteří
  agenti tajemství nemají, `decoy_accept_unsigned = true` je přijímá dál. Bez tajemství se nic nemění.
- **Oprava:** spojení s pastí se zavře i tehdy, když jeho obsluha selže.

## 2026-12-23 — Přísnější kontrola adres posílaných na router (2026.12.065)

- **Bezpečnost:** adresa pro router se přijme jen jako obyčejná IPv4/IPv6 adresa (bez zóny) a zapisuje se vždy
  v kanonickém tvaru; délka bloku a jméno jailu fail2ban se kontrolují celé. Aktualizace doporučena.

## 2026-12-23 — Token návnady podepsaný volitelným sdíleným tajemstvím (2026.12.064)

- **Bezpečnost:** jméno stroje v tokenu návnady se jen maskovalo pevnou, veřejnou XOR konstantou, ne tajemstvím
  — kdokoli mohl zfalšovat token pro libovolný stroj, kolikrát chtěl, a vyčerpat hodinovou kvótu hlášení na
  úkor skutečných čtení. Volitelné sdílené tajemství (`checks.decoy.secret` v agentovi,
  `honeypot.decoy_secret` zde) přepne token na formu s HMAC značkou, kterou Alert před započtením do kvóty
  skutečně ověří; bez nastaveného tajemství beze změny. Kvóta sama zůstává sdílená a globální (10/hodinu) —
  mimo rozsah této opravy.

## 2026-12-22 — Zpevněný instalační skript, hlášení návnad (2026.12.063)

- **Bezpečnost, balíček:** instalační skript, který běží jako root, už nenásleduje odkazy a nesahá na cesty, které může přesměrovat uživatel služby. Dřív mohl ten, kdo by ovládl Alert, při dalším upgradu získat root.
- **Hlášení návnad:** nejvýš 10 hlášení o tokenu za hodinu, neúspěšné se zkusí znovu; vymyšlený token není nový hráč; zamčená hra se po hodině odemkne; zásahy na `/recover` mají správný port.

## 2026-12-21 — Návnadová hra pro útočníky (2026.12.062)

- **Návnadová hra, ve výchozím stavu zapnutá:** část relací SSH pasti (`[honeypot] maze_share`, 50) najde program pro obnovu přístupu: bludiště, které vydává kusy smyšleného klíče a jehož třetí úroveň nikdy neskončí. Stejná hra odpovídá na HTTP pasti na `/recover`. Nic se nespouští. `maze = false` ji vypne.
- **Hlášení do Sentinelu:** když útočník hraje (nejvýš jednou za 6 hodin) a když je použit token z návnadového souboru agenta (uvede stroj). Vnitřní adresy dostanou na token odpověď, ale nezapisují se jako útoky a neblokují se.

## 2026-12-21 — Alert už neběží pod rootem (2026.12.061)

- **Balíček:** služba běží pod systémovým uživatelem `sentinel-alert` jen se dvěma capabilities (`CAP_NET_BIND_SERVICE` pro porty pastí pod 1024, `CAP_NET_RAW` pro `arp-scan`). Upgrade mu předá data, zálohy a SSH klíč a zpřístupní ke čtení konfiguraci a TLS klíč. Když uživatele nejde založit nebo něco potřebného nepřečte, služba zůstane na rootu a upgrade řekne proč.
- **Pozor:** nástroj pro správu konfigurace, který zapisuje `sentinel-alert.conf` jako `root:root 0640`, by službu zablokoval; ponechte skupinu `sentinel-alert`.

## 2026-12-21 — Upozornění se dostane i k automatům (2026.12.060)

- **Upozornění v SSH pasti:** nově se posílá i jako přihlašovací SSH banner, ještě před přihlášením. Dosud se ukazovalo jen v interaktivním shellu a v `cat /etc/motd`, takže klienti posílající jediný příkaz (skenery, agenti) se počítali jako `notice=yes`, i když ho nikdy nedostali. Obě skupiny porovnávejte až od této verze.

## 2026-12-21 — Po ověřených zálohách nezůstávají zbytky (2026.12.059)

- **Kontrola záloh:** ověření otevře kopii jen pro čtení a neměnnou, takže vedle zálohy databáze už nezůstávají soubory `-shm` a `-wal` (mazání starých záloh odstraňovalo jen `.db` a `.tar.gz`, takže se hromadily).

## 2026-12-19 — Zálohy se po vytvoření kontrolují (2026.12.058)

- **Kontrola záloh:** po noční záloze (4:00) se obě kopie otevřou tak, jak by je otevřela obnova: databáze kontrolou integrity SQLite, archiv nastavení jako čitelný archiv jen s očekávanými soubory a platným JSON. Kopie, kterou nejde použít, se stane nálezem *Záloha dat Alertu* v Sentinelu (vlastní plugin `sentinel_alert_backup`) s důvodem a záznamem v auditu; další dobrá záloha ho zavře. Dokud po startu neproběhne první záloha, nic se nekontroluje.
- **Dokumentace:** README uvádí volné databáze DB-IP Lite jako náhradu souborů MaxMind, s uvedením zdroje, které jejich licence vyžaduje.

## 2026-12-19 — Blokace přežijí výpadek routeru, pravidla zemí a ASN (2026.12.057)

- **Zdroje dat v nastavení:** záložka Stav vypisuje zdroje threat intelu (počet záznamů, čas posledního stažení, chyba a počet ponechaných záznamů) a soubory GeoLite2 s jejich stářím. Texty zvenčí se escapují.
- **Stáří databází GeoLite2:** `/api/status` ukazuje stav (ok / stará / chybí) a stáří ve dnech obou souborů a heartbeat hlásí Sentinelu nález, když chybí databáze City nebo je kterákoli starší než 60 dní (databáze ASN je volitelná a hlásí se jen když existuje a je stará). Databáze se dál vkládají do `data/` ručně.
- **Zdroje threat intelu:** `/api/threatintel/status` má nově `sources_detail`: u každého zdroje počet záznamů, čas posledního úspěšného stažení a poslední chybu. Zdroj, který selže, si ponechá poslední dobré záznamy, místo aby z seznamu zmizely až do dalšího úspěšného stažení. Zatím bez UI.
- **Pravidla zemí a ASN:** `[mikrotik] geo_block_countries` / `geo_block_asns` zablokují útočníka z uvedené země (dvoupísmenný kód) nebo ASN už při prvním zásahu, ne až po obvyklém prahu (4 týdny, komentář `sentinel-geo`); `geo_allow_countries` / `geo_allow_asns` mají přednost před nimi a `auto_block_ignore` má přednost před vším. Blokují se jen jednotlivé adresy, nikdy rozsahy; adresa s neznámou polohou se nikdy neshoduje. Vyžaduje databáze GeoLite2.
- **Fronta blokací:** blokace, jejíž SSH volání na MikroTik selhalo (router vypnutý, přerušená síť), se už neztratí, dokud adresa nezaútočí znovu. Čeká ve frontě (nejvýše 500, ukládá se do `data/block_queue.json`, takže přežije restart), odešle se, až router zase odpoví, a po dni se zahodí. Blokace, na kterou router odpověděl chybou, se do fronty nedává, ruční odblokování odstraní blokaci z fronty a počet je ve stavu routeru (`pending_blocks`).

## 2026-12-19 — Limity zdrojů služby (2026.12.056)

- **Jednotka systemd (balíček):** `Nice=5`, `CPUWeight=50`, `IOWeight=50`, `MemoryHigh=30 %`, `MemoryMax=50 %`, `TasksMax=1024`, `CPUQuota=150 %`: služba ustoupí stroji, když je vytížený, a zběhlý proces se zastaví. Limity honeypotu a skeneru zůstávají.

## 2026-12-18 — Blocklist feed pro příjemce (2026.12.055)

- **Blocklist feed** (`[feed] enabled = true`, ve výchozím stavu vypnuto): adresy zachycené honeypotem jako `/feed/blocklist.txt|csv|json` a `/feed/fail2ban.txt`, pro každého příjemce vlastní klíč (ukládá se jen hash, jde zrušit, `Authorization: Bearer` nebo `?token=`). Jen metadata, nikdy zachycený payload; soukromé a whitelistované adresy se nikdy neexportují; TTL 30 dní, minimum zásahů nebo služeb, filtry `min_hits`, `service`, `since`; ETag/304, limit na klíč, cache. Každé stažení i neúspěšný pokus se zapisuje do auditu.
- **Nastavení → Systém → Blocklist — příjemci:** vytvoření, výpis a zrušení klíčů (klíč se ukáže jednou). API `GET/POST /api/feed/tokens`, `DELETE /api/feed/tokens/<id>` (administrátor).

## 2026-12-18 — Volitelná značka v SSH pasti (2026.12.054)

- **Značka pro část relací SSH pasti:** `[honeypot] notice = <text>` (prostý text do 300 znaků) se zobrazí po přihlašovacím banneru a v `cat /etc/motd`; `notice_share` (výchozí 50) je procento relací, které ji uvidí, zbytek je kontrolní skupina. Každá zaznamenaná relace nese `notice=yes` nebo `notice=no`, takže jde porovnat, zda se útočník choval jinak. Vypnuto, dokud není nastaveno `notice`; vyžaduje `ssh_capture`. Je to pokus, ne ochrana: obranou zůstává blokace.

## 2026-12-18 — Záloha souborů nastavení, další falešné služby (2026.12.053)

- **Tlačítko pro stažení IOC:** *⬇ IOC (CSV)* vedle *Záloha DB* v okně nastavení stáhne indikátory z honeypotu za posledních 30 dní.
- **Další falešné služby:** `[honeypot] extra_services` přijímá `vnc` (5900), `mysql` (3306, skutečný pozdrav protokolu 10; zaznamená se přihlašovací jméno klienta) a `redis` (6379). Zaznamenávají se jako ostatní, s popisky v legendě a historii; na globusu mají šedou barvu „ostatní“ (osmibarevná paleta zůstává).
- Noční záloha (04:00) teď zapisuje i `alerts-data-<čas>.tar.gz` s nastavením z rozhraní (`settings.json`, `playbooks.json`, `services.json`, `svc_settings.json`, `fsc_hosts.json`, `fsc_notified.json`; režim 600, posledních 7). Dřív se ukládala jen databáze a ztráta datového adresáře znamenala ztrátu playbooků a seznamů služeb. SSH host key v ní není. Volitelná kopie přes rsync pošle oba soubory.

## 2026-12-18 — Zachycení SSH příkazů, eskalující blokace, export IOC (2026.12.052)

- **SSH honeypot se zachycením příkazů:** `[honeypot] ssh_capture = true` nahradí banner na SSH portu skutečným SSH handshakem a emulovaným shellem. Každé přihlášení se přijme a zaznamená se zadanými příkazy; nic se nikdy nespustí (odpovědi jsou z pevné tabulky), relace i spojení jsou omezené. Vyžaduje novou závislost `asyncssh`; bez ní port zůstane v režimu s bannerem.
- **Eskalující blokace:** `[mikrotik] escalation = 1d,1w,4w` — adresa, která se vrátí po vypršení automatické blokace, je pokaždé blokovaná déle (po roce se zapomíná). Prázdné nechá týden.
- **Export IOC:** `GET /api/ioc?days=&format=json|csv` — útočící adresy, otisky JA3, zachycené příkazy (se SHA-256) a URL; soukromé a vyloučené adresy se vynechají.

## 2026-12-18 — Jednotné přihlášení ze Sentinelu (2026.12.051)

- `/sso?ticket=…` přijme podepsaný jednorázový lístek ze Sentinelu a založí relaci (admin nebo viewer podle Sentinelu). Nastavte `[sso] enabled` a `secret` (32+ znaků, stejné jako v Sentinelu). Lístek se ověřuje lokálně (HMAC-SHA256, platnost 60 s, adresát, přijat jednou); odmítnutí se počítají podle adresy a omezují na 10 za minutu. Ve výchozím stavu vypnuto.

## 2026-12-17 — Motivy sdílené se Sentinelem, rozdělení kódu (2026.12.050)

- Rozhraní používá motivy Sentinelu (auto, tmavý, světlý, midnight, terminal, sepia, kontrast, vlastní zvýraznění); globus zůstává tmavý.
- `app.py` rozdělen na routery a moduly (chování beze změny).

## 2026-12-17 — Security Center přesunut do Sentinelu (2026.12.049)

- Záložka Security Center, SSH sken souboru hostů, endpointy `/api/fsc/*`, plánovaný bezpečnostní sken a upozornění do Home Assistantu jsou pryč, spolu s nastavením `[security_center]`. Stejný obraz (OS a konec jeho podpory, firewall, fail2ban, SSH, zranitelnosti) je teď Security Center Sentinelu, který krmí agenti. Stroje bez agenta se už neskenují.

## 2026-12-17 — Most si pamatuje token, který vydá Sentinel (2026.12.048)

- Oprava: asi polovina událostí do Sentinelu končila chybou HTTP 401, když byl most nastavený se sdíleným registračním tokenem. Sentinel na něj odpoví vlastním tokenem a každý požadavek se sdíleným vystaví nový, takže most teď vydaný token uloží a od té chvíle používá jeho.

## 2026-12-17 — Závislosti se instalují s kontrolou hashe (2026.12.047)

- Balíček nese zámek pro každou verzi Pythonu (`requirements-py39.lock` … `py313.lock`), který připne každou závislost na přesnou verzi a vyjmenuje sha256 každého souboru, který je k ní zveřejněný. Instalace používá `pip --require-hashes`, takže se nainstalují přesně tyto soubory: balíček podvržený na PyPI po vydání nebo poškozené stažení se odmítne. Selže-li kontrola, instalace skončí zprávou místo tichého nainstalování bez kontroly; `SENTINEL_ALLOW_UNLOCKED=1` kontrolu vypne záměrně. Verze Pythonu bez zámku se chová jako dřív.
- Každé vydání nově nese SBOM (CycloneDX) a před zveřejněním se kontroluje proti databázi zranitelností.

## 2026-12-16 — Zabezpečení instalace (2026.12.046)

- Webové rozhraní může běžet přes HTTPS (`[server] ssl_cert`, `ssl_key`; `sentinel-alert-tls` vytvoří certifikát a vypíše řádky). Obě nastavené = HTTPS, jinak holé HTTP jako dřív.
- `[server] host` a nové `[honeypot] host` přijmou adresu nebo název síťového rozhraní (`eth1`); honeypot může naslouchat na více. Bez konfiguračního souboru naslouchá web na `127.0.0.1`; stávající konfigurace bez `host` si ponechá `0.0.0.0`. Vzorová pravidla firewallu jsou v `/usr/share/sentinel-alert/firewall/` (nic je neaktivuje).
- Mapa sítě už nespadne, když seznam zařízení odpoví 401 (odhlášený uživatel).

## 2026-12-16 — Přísná Content-Security-Policy (2026.12.045)

- Stránka už neobsahuje žádný inline obslužný atribut: ovládací prvky pojmenují akci přes `data-click` / `data-change` / `data-enter` a volá ji jediný dispečer (`00-actions.js`). Volat jde jen jména ze seznamu povolených, takže značky, které se do stránky dostanou zvenčí, nespustí skript ani nezavolají libovolnou funkci.
- Politika nemá `unsafe-inline` pro skripty a obrázky, písma i požadavky smějí jen na tento web (plus WebSocket stejného hostitele); `object-src 'none'`, `base-uri 'none'`, `form-action 'self'`. Dřív mohl vložený skript poslat data na libovolný web. Inline styly zůstávají povolené (styl nespustí kód).
- Dále: `Permissions-Policy` zakazuje polohu, kameru, mikrofon, platby a USB.

## 2026-12-16 — Bezpečnostní audit, část 2: zahlcení, vložené značky, token (2026.12.044)

- **Honeypot pod zátěží.** Záplava pomalých spojení dřív vyčerpala souborové deskriptory procesu (sdílí je honeypot, web a volání ssh, která blokují útočníky): web pak odmítal spojení a blokování přestalo fungovat právě během útoku. Najednou běží nejvýš 200 relací a 10 z jedné adresy; spojení nad limit se hned zavře (prvních několik z adresy se zaznamená) a spočítá se do jednoho řádku logu za minutu. Jednotka v balíčku navíc zvyšuje limit deskriptorů na 65536.
- **Text zvenčí se už nezobrazuje jako HTML.** Název organizace (ISP) zapisuje ten, komu adresa patří, a nedůvěryhodné jsou i hostname v LAN, zdroje logů a odpovědi GreyNoise / Shodan; objevovaly se neescapované v popisku globu, mapě topologie, panelu logu, okně země a detailu adresy. Stránka se značkami ve všech polích byla před opravou i po ní zkontrolována v prohlížeči.
- API token smí číst jen admin (každý LDAP uživatel, který není admin, je viewer, a token přežije účet).
- Vygenerované schéma API a jeho stránky (`/openapi.json`, `/docs`, `/redoc`) už nejsou veřejné.
- Přihlašovací cookie je přes HTTPS `Secure` (přímo nebo za proxy na tomto stroji, která to oznámí); hesla se porovnávají v konstantním čase.

## 2026-12-16 — Bezpečnostní audit: ověření certifikátu, sandbox, odkaz na adresu (2026.12.043)

- **Ověření certifikátu.** Klient PiHole a export do SIEMu už nepřeskakují kontrolu certifikátu serveru (heslo PiHole a události šly tomu, kdo stál v cestě). Ověření je ve výchozím stavu zapnuté; u každé služby `verify_tls = false` ho vypne pro samopodepsaný certifikát, `ca_bundle` ukazuje na vlastní CA nebo přímo na certifikát. **Poznámka k aktualizaci:** Pi-hole s výchozím certifikátem (vydaným pro `pi.hole`, ne pro adresu) potřebuje v `[pihole]` `verify_tls = false`, jinak jeho záložka přestane fungovat.
- **Služba v sandboxu.** Jednotka v balíčku nastavuje NoNewPrivileges, ProtectSystem=full, ProtectHome=read-only, PrivateTmp a ochranu jádra, cgroup a hodin; zapisovat lze jen do `/etc/sentinel` a `/var/lib/sentinel-alert`. Honeypot zpracovává data z internetu, takže už neběží se zapisovatelným systémem.
- Sockety sdílení SSH spojení jsou v soukromém runtime adresáři jednotky (`SENTINEL_SSH_CONTROL_DIR`, nastaví ji jednotka), takže sdílení funguje i s domovským adresářem jen pro čtení. `arp-scan` se pod rootem volá přímo (`sudo` pod NoNewPrivileges nefunguje).
- Odkaz `#ip/<adresa>` (z tlačítka „V Alertu“ v Sentinelu) otevře okno IP intel a u známého útočníka i místo na globu.

## 2026-12-15 — Odkaz do Sentinelu z nabídky nad adresou (2026.12.042)

- Nabídka nad adresou má položku **Nálezy v Sentinelu**: otevře Sentinel se seznamem incidentů vyfiltrovaným podle té adresy. Ukáže se jen tehdy, když je znám webová adresa Sentinelu: `[sentinel] public_url` (adresa, kterou používá prohlížeč), jinak původ adresy `url`, ale ne když ukazuje na tento stroj (loopback by otevřel počítač prohlížeče).
- Na druhé straně potřebuje Sentinel 2026.12.115 nebo novější; starší otevře běžné okno.

## 2026-12-15 — Režim nástěnky pro velkou obrazovku (2026.12.041)

- V nabídce uživatele je položka **Nástěnka** (starší adresa `?kiosk` i příkaz v paletě fungují dál). Nástěnka se po kliknutí přepne na celou obrazovku, skryje ovládání (lištu záložek, nástroje globusu, nabídky, zvonek), výrazně zvětší čísla v souhrnu a střídá záložky podle časovače.
- Tenký pruh nahoře odpočítává do dalšího pohledu a štítek v rohu říká, který je zrovna vidět. Esc ukončí; na obrazovce bez klávesnice se po pohybu nebo dotyku na pár vteřin objeví tlačítko **Ukončit nástěnku**.

## 2026-12-15 — Motiv: tmavý, světlý nebo automatický (2026.12.040)

- V nastavení je místo přepínače světlého režimu trojí volba motivu: Tmavý, Světlý a Auto. Auto se řídí nastavením systému a přepne se samo, když se přepne systém (například za soumraku), bez načtení stránky.
- Globus a vše, co je na něm nakreslené (legenda, karta místa, ovládání, počítadla), zůstává tmavé v každém motivu, protože textury jsou noční snímky; se světlým motivem byly popisky na globu tmavé na tmavém.
- Nové části (průvodce, centrum událostí, nabídka nad adresou, spodní lišta, dlaždice služeb) byly zkontrolovány ve světlém motivu.

## 2026-12-15 — Navigace na telefonu, rozvržení na tabletu, nový průvodce (2026.12.039)

- Na telefonu jsou záložky ve spodní liště s ikonami a popisky; ty, které se nevejdou (Proxy, PiHole), jsou pod Více, lišta se řídí záložkami, které přihlášený uživatel vidí, i jazykem a nezasahuje do spodního okraje telefonu.
- Na tabletu nebo v úzkém okně je mapa vyšší (až 70 % výšky) a legenda už nepřekrývá sloupec nástrojů; systémový log a historie útoků mají pevnou výšku a nenatahují stránku přes tisíc pixelů.
- Okno při prvním spuštění je čtyřkrokový průvodce: jak číst globus (tloušťka a rychlost šipek), jedna nabídka nad adresou, stavové tečky a zvonek a rychlé ovládání (klávesy na počítači, spodní lišta na telefonu). Znovu se otevře z nabídky uživatele.

## 2026-12-15 — Jedna nabídka nad adresou všude, centrum událostí (2026.12.038)

- Každá adresa má všude stejnou nabídku (top útočníci, historie útoků, panel místa, seznamy): IP analýza, zablokovat nebo odblokovat na routeru, sledovat, ukázat na globu s panelem místa, kopírovat, exportovat. Otevře se tlačítkem ⋯, pravým tlačítkem myši nebo dlouhým stiskem na telefonu. Blokování a odblokování se ptá a říká, kterou adresu mění.
- Zvonek v hlavičce uchová všechno, co se na chvíli objeví v rohu obrazovky (hrozby, varování, informace), opakované řádky sloučí a nepřečtené ukáže tečkou, která zčervená, když čeká hrozba. Každý typ jde vypnout jako vyskakovací okno a zůstává v seznamu.

## 2026-12-15 — Proxy a PiHole ve stejném vzhledu jako Služby (2026.12.037)

- Počítadla záložek Proxy monitor a PiHole jsou stejné karty jako ve Službách a každá instance PiHole je dlaždice se stavem, dotazy, podílem zablokovaných a klienty, takže všechny tři záložky se čtou stejně a vypadají stejně i na telefonu.

## 2026-12-15 — Služby jako dlaždice, automatická síťová mapa, známá zařízení (2026.12.036)

- Služby se ukazují jako dlaždice (tabulka je na jeden klik, volba se pamatuje): stav, dostupnost za 24 hodin a 30 dní, odezva, pruh historie a kdy služba naposledy selhala. Ty, které nefungují, jsou nahoře, a počty nad nimi slouží jako filtr.
- Síťová mapa se složí sama ze skenu: každé naskenované zařízení je uzel zavěšený pod svým nastaveným rodičem nebo pod bránou, rozvržený jako strom s routerem uprostřed a vměstnaný do pohledu; zařízení bez spojení jsou v mřížce pod ním. VŠECHNA ZAŘÍZENÍ to vypne a vrátí ručně vybranou mapu; AUTO ji znovu složí a srovná. Ukládají se jen uzly, které jste umístili sami.
- U nového zařízení v síti je vedle odznaku NOVÉ tlačítko Známé. Potvrzení se ukládá na serveru, takže odznak zmizí na všech zařízeních a po úpravě zařízení se nevrací.

## 2026-12-15 — Panely útoků: heatmapa, seskupená historie, bohatší seznamy (2026.12.035)

- Radar nahradila heatmapa posledních 24 hodin podle hodiny a protokolu: kdy a čím se útočilo. Klik na protokol vyfiltruje globus i historii.
- Top útočníci ukazují zemi a ISP, použité protokoly, poslední výskyt a stav blokace; přímo v řádku akce informace o adrese, sledovat a zablokovat. Klik otevře panel místa.
- Historie útoků je seskupená podle zdrojové adresy (počet, protokoly, první a poslední útok, stav blokace), každou adresu jde rozbalit na jednotlivé útoky a hledat podle IP, země nebo ISP. Filtr protokolu nabízí jen protokoly, které se opravdu vyskytly. Útok, který přišel po blokaci, je dál označený jako znamení, že blokace nezabírá.
- Top země mají křivku za 24 h; klik natočí globus na zemi, otevře panel místa a zúží historii, druhý klik filtr zruší.
- Systémové logy jde filtrovat podle úrovně (útoky, varování, OK, info), hledat v nich a pozastavit; řádky, které mezitím přijdou, se ukážou po pokračování.

## 2026-12-15 — Čitelnost, hlavička, souhrnné dlaždice, prázdné stavy (2026.12.034)

- Čitelnost: žádný text pod 11 px (zhruba 300 míst ve stránce a skriptech), tlumená šedá zvednutá z kontrastu 3,7:1 na 6,7:1 na tmavém pozadí (5,6:1 ve světlém motivu), méně prostrkaný text mimo nadpisy, větší popisky grafů.
- Hlavička: stav spojení a Sentinelu jako barevné tečky s vysvětlením v popisku; vpravo jen jazyk, nastavení a uživatelská nabídka (databáze, report, odhlášení) místo pěti stejných tlačítek.
- Souhrnné dlaždice mají křivku za 24 h, dnešek srovnávají se včerejškem do stejného času (celý včerejšek proti rozběhnutému dnešku vypadal vždy jako pokles) a poslední hodinu s předchozí. Bany se počítají mezi útoky, takže v pracovním režimu dlaždice nejsou nulové. Klik vede tam, odkud číslo je: trendy, poslední hodina na globu, filtr podle protokolu, nejaktivnější místo, síť, PiHole.
- Běžící řádek pod hlavičkou je pryč.
- Prázdné seznamy říkají proč (nepřihlášen, pracovní režim bez honeypotu, za 24 h nic, vypnutý skener) a do příchodu prvních dat ukazují kostru načítání místo nul.

## 2026-12-15 — Globus: legenda, období, panel místa (2026.12.033)

- Jedna paleta protokolů pro globus, legendu, grafy i nápovědu, ověřená pro barvoslepé na tmavém pozadí. Osm protokolů má vlastní barvu, vzácné sdílejí neutrální „Ostatní“.
- Legenda ukazuje jen protokoly, které ve zvoleném období útočily, s počty. Klik na řádek filtruje globus i historii útoků (znovu = vše). Pod tím, co znamenají šipky: tenká s jednou šipkou = málo útoků, silná s více šipkami = hodně, rychlé šipky = útočí právě teď.
- Období 1 h / 6 h / 24 h / 7 dní. Sedm dní posílá server už sečtené po místech (nové `/api/globe/places`, za přihlášením); prohlížeč týden záznamů nedrží.
- Klik na oblouk nebo bod otevře panel místa: útoky za období a za poslední hodinu, adresy, kolik je blokovaných, podíl protokolů, posledních 24 h po hodinách a adresy s informacemi, sledováním a blokací na routeru, k tomu blokace všech, které ještě procházejí.
- Místa, jejichž adresy jsou všechny blokované, se kreslí ztlumeným tečkovaným obloukem bez šipek, aby vynikla ta, která ještě procházejí. Nový útok svůj oblouk na pár sekund rozsvítí.
- Ovládání globusu je lišta ikon s viditelným popiskem po najetí (otáčení, zobrazení, přehrání, názvy zemí, povrch, celá obrazovka, nová karta) místo textových zkratek.
- Výkon: omezené rozlišení vykreslování a při nízkém počtu snímků se kreslí méně míst, po zlepšení zase víc.

## 2026-12-15 — Globus: šipky k cíli (2026.12.032)

- Šipky znovu běží od útočníka k cíli, hrotem napřed. Verze 030 směr omylem obrátila (i u relací uživatelů ve work módu), takže to vypadalo, že útoky jdou z domova ven.

## 2026-12-15 — Globus: síla oblouku podle aktivity (2026.12.031)

- Tloušťka oblouku a šipek odpovídá aktivitě místa (útoky za 24 h a za poslední hodinu): tiché zdroje zůstávají tenké, aktivní vystupují. Při zhruba stovce míst denně vypadaly dosud všechny oblouky stejně silné.

## 2026-12-15 — Globus: celé oblouky se šipkami (2026.12.030)

- **Jeden oblouk za místo útoku** (zhruba metropolitní oblast) místo přerušovaného oblouku za každý útok. Oblouk je vidět vždy celý, po něm běží šipky k cíli. Počet šipek odpovídá útokům za 24 h, rychlost útokům za poslední hodinu. Po najetí myší oblouk ukáže místo, počty za 24 h a poslední hodinu, počet IP adres a poslední vektor. Kreslí se 200 nejaktivnějších míst (na telefonu 60), ostatní zůstávají jako body.
- **Oblouky se už nepřerušují ani neblikají.** Každá obnova zakládala nové objekty oblouků, což restartovalo všechny animace; toky i oblouky relací uživatelů se teď mezi obnovami zachovávají. Globus drží všechny útoky ze snapshotu (až 3000) místo posledních 300.
- Nižší oblouky, takže vzdálené zůstávají u globusu; řádek legendy vysvětluje šipky.

## 2026-12-14 — Úklid repozitáře (2026.12.029)

- Hotová roadmapa (`todo.md`) a soubor poznámek (`info.md`) odstraněny; tok dat ve work módu přesunut do README.
- README: lokální účet funguje jen přímo z localhostu a nikdy s heslem `admin` (stálo tam „výchozí admin / admin"); odhlášení odvolá token relace.

## 2026-12-14 — Bezpečnostní audit (2026.12.028)

- **Do příkazů pro router šlo vložit vlastní příkaz.** Komentář a doba blokace (u odblokování adresa) se do příkazu RouterOS vkládaly bez kontroly; se servisním tokenem Sentinelu, který smí jen blokovat a odblokovat, spustila uvozovka nebo `;` v komentáři libovolný příkaz routeru. Adresa teď musí být IP, doba ve formátu RouterOS a komentář jen běžné znaky — kontroluje se tam, kudy jdou všechny cesty blokování (ruční, servisní token, hromadná, země, playbooky).
- **SSH na router a na proxy ověřuje klíč hostitele** (uloží se při prvním spojení do `known_hosts` v datovém adresáři); dosud se přijal jakýkoli.
- **Odhlášení ukončí relaci i pro zkopírovanou cookie** (token se pamatuje jako odvolaný, dokud by sám nevypršel). Každý přihlašovací token je jedinečný — dvě přihlášení ve stejné sekundě dostala dřív stejný.
- **Hlavičce přihlášení z reverzní proxy se věří jen z tohoto stroje**, ne z jakékoli privátní adresy (jinak by ji mohl poslat přímo na port kdokoli v LAN).
- **Limit pokusů o přihlášení za proxy po klientech:** za místní reverzní proxy chodilo vše z 127.0.0.1, takže limit 5 pokusů za minutu sdíleli všichni a kdokoli mohl přihlašování zablokovat všem. Použije se předaná adresa (jen od loopbacku); zapisuje ji i audit.

## 2026-12-14 — Oprava importu MISP feedu (2026.12.027)

- Threat intel: volitelný import MISP feedu nikdy nefungoval — `threatintel.py` používal `json` bez importu, takže feed vždy skončil jako „error“. Test nově hlídá nedefinovaná jména v kódu serveru (pyflakes).

## 2026-12-14 — Hlášky serveru česky i anglicky (2026.12.026)

- Push notifikace (špička útoků, nové zařízení, zařízení offline, sledovaná IP) a plánovaný denní report se řídí novým nastavením `[ui] language` (výchozí `cs`, nebo `en`).
- Události živého logu ze serveru (tytéž výstrahy a self-test po startu) nesou oba jazyky a prohlížeč ukáže ten, který odpovídá jazyku rozhraní. Report vygenerovaný z rozhraní je v jazyce rozhraní.
- ntfy: titulek s diakritikou se posílá kódovaný podle RFC 2047; dosud se znaky mimo ASCII zahazovaly.

## 2026-12-14 — Rozhraní česky i anglicky (2026.12.025)

- Celé webové rozhraní je česky i anglicky: záložky, panely, tabulky, grafy, dialogy, nastavení, příkazová paleta, nápověda i úvodní průvodce. Jazyk se přepíná tlačítkem CS/EN v hlavičce bez obnovení stránky; volba se pamatuje v prohlížeči, jinak rozhoduje jazyk prohlížeče.
- Texty jsou ve slovnících v `static/js/i18n/`; test hlídá, že oba jazyky mají stejné klíče a že každý klíč použitý v kódu existuje.
- Hlavička na telefonu: tlačítka reportu a odhlášení mají místo anglických zkratek symboly, tlačítko jazyka ukazuje kód jazyka.
- Výběr hostu v mapě sítě escapuje IP adresu stejně jako ostatní hodnoty.

## 2026-12-12 — Kód a komentáře anglicky (2026.12.024)

- Kód, komentáře, hlášky v logu, chybové texty API, výstup instalátoru a testy v angličtině (včetně identifikátorů). Klíče configu, cesty, pole JSON ani názvy v DB se nemění.
- Historie anglicky (`HISTORY.md`) a česky (`HISTORY.cs.md`).
- Instalátor: bez databáze GeoLite2 zůstane poloha a ISP neznámá (starý text ještě zmiňoval online záložní službu, která se už nepoužívá).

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
a nahrazoval data výsledky lokálního SSH skenu (který na tom serveru nic nenajde).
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

#### Architektura work módu

```
f2b-who (WHO_ISP.py)    →  active_users table  →  /api/active_users  →  USERS panel + globus oblouky
f2b-ips (F2B_IPS.py)    →  F2B_IPS.log         →  /api/blocklist     →  globus oblouky (blocklist)
                        →  ban_history table    →  /api/bans          →  globus oblouky + COUNTRIES
sentinel-alert          →  (čte, nemazat)
periodic_who_collector  →  ZAKÁZÁN v work módu (mazal by external data)
```

Systemd timery: `f2b-who.timer`, `f2b-ips.timer` — spouští WHO_ISP.py a F2B_IPS.py
z odděleného adresáře.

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
