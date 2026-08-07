# Sicherheits-Audit: https://iht.redsystem.net

| Feld | Wert |
|------|------|
| **Ziel** | `https://iht.redsystem.net` |
| **Audit-Zeit (UTC)** | 2026-08-07T10:32:07Z – 10:40:30Z |
| **Methode** | Passiv/leicht-aktiv: DNS, TLS, HTTP-Header, Path-Checks, TCP-Banner, API-Auth-Checks |
| **Keine** | Exploits, Brute-Force, Credential-Stuffing, Destructive Scans |
| **Auditor** | Cursor Cloud Agent (externe Perspektive / Internet) |

---

## Executive Summary

Die Web-Anwendung **redSystem** (Angular-SPA + ASP.NET/IIS) ist öffentlich erreichbar. Geschützte API-Routen verlangen Login (401). **Kritisch:** **RDP (TCP/3389) ist aus dem Internet erreichbar** und antwortet mit einem gültigen RDP-Handshake (NLA/Hybrid erforderlich). Zusätzlich fehlen Security-Header, der Login zeigt **kein sichtbares Rate-Limiting**, und `resetPassword` ermöglicht **Account-/E-Mail-Enumeration**.

Für die laufende Datensicherung: Vor dem Offline-Nehmen priorisieren — **RDP schließen oder per Firewall/VPN einschränken**, Backup-Integrität prüfen, danach Login/Rate-Limit und Header nachziehen.

---

## Asset-Inventar

### DNS / Hosting

| Item | Finding |
|------|---------|
| A-Record | `iht.redsystem.net` → **82.165.118.222** (TTL 21600) |
| AAAA | keine |
| CNAME | keine |
| Apex `redsystem.net` | kein A/MX/TXT |
| NS | `pdns01.domaincontrol.com`, `pdns02.domaincontrol.com` (GoDaddy/Domain Control) |
| SOA Serial | `2026080600` (Zone kürzlich geändert, 2026-08-06) |
| Reverse DNS | kein PTR |
| IP-Geo/ASN | Berlin, DE — **AS8560 IONOS SE** |
| Registrar | Mesh Digital Limited (IANA 1390), Domain aktiv |
| DMARC/SPF/CAA | keine Records gefunden |
| MX | keine |

### TLS

| Item | Finding |
|------|---------|
| Zertifikat | Let's Encrypt **YR1**, CN/SAN: `iht.redsystem.net` |
| Gültig | 2026-08-06 → 2026-11-04 (frisch ausgestellt) |
| Fingerprint SHA256 | `0F:16:47:6F:23:E7:FF:32:0B:09:A2:F4:65:B7:BD:7D:E9:5B:C1:CD:C0:B2:4C:5E:5D:8C:15:2D:E6:8B:A2:0E` |
| Kette | LE YR1 → ISRG Root YR → ISRG Root X1 |
| TLS 1.3 | OK (`TLS_AES_256_GCM_SHA384`) |
| TLS 1.2 | OK (`ECDHE-RSA-AES256-GCM-SHA384`) |
| TLS 1.0/1.1 | Clientseitig nicht verhandelbar / nicht angeboten (gut) |
| HSTS | **fehlt** |

### Anwendung

| Item | Finding |
|------|---------|
| Produkt | **redSystem** — „Bestellweiterleitung & Verkaufsabwicklung“ |
| Frontend | Angular SPA (`<app-root>`), gebündelt `main-HGQ6SQYM.js` (~743 KB) |
| Backend | **Microsoft-IIS/10.0**, `X-Powered-By: ASP.NET` |
| Auth | Cookie-/Account-Login unter `/api/account/login`, UI-Route `/login` |
| Integrationen (aus Frontend) | `https://app.redpim.de/api/redsystem/v1`, DHL-/UPS-Tracking, Shop-Anbindungen (`shop.de`, `dakl-shop.de`), S3-ähnliche Secrets (Access-Key/Secret im UI-Modell) |
| Funktionen (API-Module) | `account`, `users`, `shoporders`, `orders`, `artikel`, `redpim`, `parceltracking`, `dateiserver`, `jobs`, `feedback`, `marktpreise`, `shopwareshops`, `ausgabekanaele`, `loginlog`, `produktdaten` |

### Verwandte Hosts (Certificate Transparency / DNS)

Historisch in CT gesehen (nicht alle aktuell aufgelöst):

- `iht.redsystem.net` → **82.165.118.222** (dieses Ziel)
- `hiw.redsystem.net` → **217.154.249.151** (IIS, live; **RDP + OpenSSH_for_Windows_9.5 öffentlich**)
- `shop.redsystem.net` → **217.92.193.85** (IIS, live)
- CT-Historie ohne aktuelles A: `vpn`, `sslvpn`, `connectvpn`, `gateway`, `secureaccess`, `www`

---

## Öffentlich erreichbare Services (iht)

### Bestätigt sprechende Dienste

| Port | Service | Bewertung |
|------|---------|-----------|
| **80/tcp** | HTTP → 307 Redirect auf HTTPS | OK (Redirect) |
| **443/tcp** | HTTPS / IIS + ASP.NET App | Erwartet öffentlich |
| **3389/tcp** | **RDP** — X.224 Connection Confirm; Negotiation Failure Code `0x05` = **HYBRID_REQUIRED_BY_SERVER** (NLA) | **KRITISCH** — Management-Port im Internet |

### TCP-Verhalten Hinweis

Viele weitere Ports akzeptieren TCP-Connects, liefern aber **keine Protokoll-Banner** (SSH/FTP/SMTP/SMB/SQL/Redis etc.). Das wirkt wie Firewall-/Middlebox-Verhalten und ist **kein Nachweis**, dass diese Dienste wirklich laufen. Als echte Exposition nur werten, was Banner/Protokoll bestätigt: **80, 443, 3389**.

SSH auf **iht** selbst: Connect möglich, **kein Banner** in 8s → nicht als offener SSH bestätigt.

---

## HTTP / App-Oberfläche

### Positive Beobachtungen

- HTTP wird auf HTTPS umgeleitet.
- Geschützte API-Endpunkte (`/api/users/list`, `/api/shoporders/*`, `/api/redpim/*`, `/api/dateiserver/list`, …) antworten unauthentifiziert mit **401** + Redirect zu `/Account/Login`.
- Keine öffentlich lesbaren `.env`, `appsettings.json`, Backup-ZIPs, Swagger-JSON ohne Auth (werden mit 401 abgewiesen, sofern als „Datei“ behandelt).
- SPA-Fallback liefert für viele Pfade die gleiche `index.html` (kein Directory Listing mit Dateiliste beobachtet).

### Negative / Risiken

1. **RDP öffentlich (Critical)**  
   Angriffsfläche für Brute-Force, RDP-CVEs, Account-Lockouts. Auch mit NLA schließen oder nur VPN/Allowlist.

2. **Fehlende Security-Header (High/Medium)**  
   Auf der Startseite fehlen u. a.:  
   `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`.

3. **Informationspreisgabe (Medium)**  
   - `Server: Microsoft-IIS/10.0`  
   - `X-Powered-By: ASP.NET`  
   - Validation-Errors mit `traceId` (ASP.NET Problem Details)

4. **Login ohne erkennbares Rate-Limiting (High)**  
   5 schnelle Fehlversuche gegen `POST /api/account/login` → jeweils ~0,4–0,5s, Status 200, kein `Retry-After`, keine Verzögerung. Oberfläche für Passwort-Guessing.

5. **User-/E-Mail-Enumeration (Medium)**  
   `GET /api/account/resetPassword?email=…`  
   Antwort bei unbekannt: `"Kein Konto mit dieser E-Mail gefunden."`  
   (Ermöglicht gezieltes Enumerieren gültiger Konten, sobald eine existierende Adresse getroffen wird.)

6. **Öffentlicher Login-Endpunkt (Info/Expected)**  
   `POST /api/account/login` ist bewusst öffentlich und liefert JSON:  
   `{"success":false,"message":["E-Mail oder Passwort ist falsch."],...}`  
   Einheitliche Fehlermeldung beim Login ist gut; Enumeration liegt eher beim Reset.

7. **PUT /** antwortet mit `Microsoft-HTTPAPI/2.0` / 411  
   http.sys sichtbar — zusätzliche Stack-Fingerprint.

8. **Keine SPF/DMARC/CAA** am Apex (Medium für Domain-Hygiene, Mail-Spoofing-Risiko falls später Mail genutzt wird).

---

## API-Auth-Matrix (Stichprobe, unauthentifiziert)

| Endpunkt | Ergebnis |
|----------|----------|
| `POST /api/account/login` | 200 JSON (Login erlaubt) |
| `GET /api/account/me` | 200 JSON `"Nicht angemeldet."` |
| `GET /api/account/resetPassword?email=` | 200 JSON (Enumeration möglich) |
| `GET /api/users/list` | 401 |
| `POST /api/users/create` | 401 |
| `GET /api/shoporders/list…` | 401 |
| `GET /api/redpim/config` | 401 |
| `GET /api/dateiserver/list` | 401 |
| `GET /api/marktpreise/shoplogindata?id=1` | 401 |
| `POST /api/parceltracking/testdhl` | 401 |

---

## Audit-Log (chronologisch)

| Zeit (UTC) | Aktion | Ergebnis |
|------------|--------|----------|
| 10:32:07 | DNS A/AAAA/MX/TXT/NS/SOA | A=82.165.118.222; keine MX/TXT/AAAA; NS Domaincontrol |
| 10:32:10 | TLS Cert + HTTPS HEAD `/` | LE Cert OK; IIS/10.0; ASP.NET; Body 2574 B HTML |
| 10:32:10 | HTTP `/` | 307 → HTTPS |
| 10:33:00 | TCP Connect-Scan gängiger Ports | Viele Connects „offen“ (Middlebox-Verdacht) |
| 10:33:19 | Banner-Grab | Nur 80/443 HTTP-sprechend; später 3389 RDP bestätigt |
| 10:34:00 | Path-Enumeration | SPA-200 vs. Datei-401-Muster |
| 10:35:02 | Login-UI `/Account/Login` | SPA Shell (Angular) |
| 10:35:02 | Security-Header-Check | Alle Standard-Security-Header fehlen |
| 10:35:05 | JS-Analyse `main-*.js` | API-Routen, redPIM, DHL/UPS, Shop-Secrets-Felder |
| 10:36:00 | CT-Subdomains | VPN-Historie; live: iht, hiw, shop |
| 10:37:00 | TLS1.2/1.3 | OK; alte TLS nicht nutzbar |
| 10:37:30 | RDP-Probe | Confirm + Hybrid/NLA required |
| 10:38:00 | API-Auth-Tests | Schutz der Business-APIs OK; Login/Reset offen |
| 10:38:20 | Rate-Limit-Stichprobe (5×) | Kein Limit erkennbar |
| 10:38:24 | Nebenhosts hiw/shop | hiw: RDP+SSH öffentlich |
| 10:39:21 | HTTP-Methoden/CORS | Kein ACAO bei Login-POST von evil Origin |
| 10:40:17 | resetPassword Enum-Samples | Alle getesteten Mails „nicht gefunden“ |
| 10:40:30 | Audit abgeschlossen | Report erstellt |

---

## Priorisierte Maßnahmen (für Datensicherung / Härten)

### Sofort (vor/während Backup-Fenster)

1. **RDP (3389) am IONOS-Firewall/NSG schließen** — nur VPN oder feste Admin-IPs.  
2. Gleich prüfen: **hiw.redsystem.net** (SSH + RDP öffentlich).  
3. Backup offline/immutable speichern; Restore-Test planen.  
4. IIS/Windows-Updates und RDP-NLA-Status dokumentieren (NLA ist an, Port trotzdem zu).

### Kurzfristig

5. Rate-Limiting / Account-Lockout auf `/api/account/login` und `resetPassword`.  
6. Einheitliche Reset-Antwort („Wenn Konto existiert, wurde E-Mail gesendet“) → keine Enumeration.  
7. Security-Header setzen (mindestens HSTS, `X-Content-Type-Options`, `X-Frame-Options`/`frame-ancestors`, CSP).  
8. `Server` / `X-Powered-By` entfernen oder reduzieren.  
9. SPF/DMARC/CAA setzen, auch wenn aktuell kein MX.

### Mittelfristig

10. Admin-Zugang hinter SSO/VPN oder IP-Allowlist.  
11. Monitoring/Alerting auf RDP-/Login-Failures.  
12. Secrets (UPS/DHL/Shop/redPIM/S3) rotieren, falls jemals Exposure-Verdacht während Migration.  
13. Regelmäßigen externen Port-Check nach Firewall-Änderung.

---

## Scope / Limitationen

- Kein authentifizierter Test (keine gültigen Credentials verwendet).  
- Kein Vulnerability-Exploit, kein Authenticated Pentest, kein Cloud-Panel-Audit.  
- „Offene“ TCP-Connects ohne Banner wurden **nicht** als bestätigte Services gewertet.  
- Nebenhosts nur stichprobenartig; Fokus blieb `iht.redsystem.net`.

---

## Anhang: Wichtige URLs

- App: https://iht.redsystem.net/  
- Login-API: `POST https://iht.redsystem.net/api/account/login`  
- Session-Check: `GET https://iht.redsystem.net/api/account/me`  
- Reset: `GET https://iht.redsystem.net/api/account/resetPassword?email=`  
- Manifest: https://iht.redsystem.net/images/site.webmanifest  
