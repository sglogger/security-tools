# vuln-scanner

Read-only Scanner für die **aktuell relevanten Runtime-Sicherheitslücken** in Repos, Docker-Compose-Projekten und laufenden Containern. Ersetzt `2shell-detector` und `php-nginx-detector` und ergänzt Java/Keycloak, Ruby und Oracle-Produkte.

**Das Tool ändert nichts**, es liest nur. Es braucht ausschliesslich die Python-Standardbibliothek (≥ 3.8) und läuft auf macOS und Linux.

## Abgedeckte Advisories (Regelstand 23.11.2026)

| Prio | Name | CVE | Betroffen | Gefixt ab |
|------|------|-----|-----------|-----------|
| P0 | Java4Shell | CVE-2026-114938 | OpenJDK ab 17.0.6 auf x86-64 mit `avx512vbmi` (Base64-Intrinsic, RCE gegen Keycloak demonstriert) | Java 17.0.21.1, 21.0.13.1, 25.0.5.1, 27.0.1.1; Keycloak-Image `26.8.2-3`; interim `-XX:-UseBASE64Intrinsics` |
| P0 | Ruby2Shell | CVE-2026-132825 + 6 GHSA | Ruby ≤ 3.3.13, 3.4.0–3.4.12, 4.0.0–4.0.9 | Ruby 3.3.14, 3.4.13, 4.0.10 (≤ 3.2 EOL) |
| P0 | NGINX 18.11. | CVE-2026-123007, -118899, -113425, -123633, -121810, -123634 | HTTP/2 (1.9.5–1.31.8), TLS 1.3, Mail-Proxy | NGINX 1.30.7, 1.31.9 |
| P0 | PHP2Shell | CVE-2026-109618, -109619 | PHP-Core, pre-auth RCE | PHP 8.2.35, 8.3.36, 8.4.27, 8.5.12 (≤ 8.1 EOL) |
| P1 | PHP 19.11. | Security Releases | mehrere Korrekturen, Critical bei speziellen Konfigurationen | PHP 8.2.36, 8.3.37, 8.4.28, 8.5.13 |
| P0 | Node2Shell / HTTP2Shell | CVE-2026-111497 | Brotli-Decoder 1.0.3–1.2.0 (Node.js, Bun, Python, libbrotli, Envoy, .NET) | Node 22.23.4, 24.22.1, 26.12.1; Bun 1.4.4; Brotli 1.0.10, 1.1.1, 1.2.1 |
| P1 | Node.js 11.11. | CVE-2026-123863, -123864, -123866, -123872, -123874 u. a. | Node.js 22.x, 24.x, 26.x | Node 22.23.5, 24.22.3, 26.13.1 (20.x, 23.x, 25.x EOL) |
| P1 | Oracle CPU Nov 2026 | CVE-2026-114849 u. a. | MySQL, ORDS, Oracle Java SE | keine Fixversion hinterlegt, immer `REVIEW` |

`./vuln-scanner.py --advisories` zeigt die hinterlegten Regeln samt Quellen.

Herkunft der Fixstände: PHP, NGINX, Ruby und Java aus dem Security-Briefing vom 23.11.2026. Die Node.js-Versionen vom 11.11., der Keycloak-Image-Tag `26.8.2-3` und Java 27.0.1.1 stammen aus Sekundärquellen und sind vor dem Patchen gegen das Hersteller-Advisory abzugleichen.

Nicht abgedeckt: Cisco-Produkte (keine Container) und die übrigen Oracle-Produktfamilien.

## Verwendung

```bash
chmod +x vuln-scanner.py
./vuln-scanner.py                                # Default-Roots + laufende Container
./vuln-scanner.py /data/docker-containers        # eigener Root + laufende Container
./vuln-scanner.py --docker                       # nur laufende Container, kein Dateisystemscan
./vuln-scanner.py ~/SourceCode/meinrepo -v --no-docker
./vuln-scanner.py --json > report.json
./vuln-scanner.py --json | jq '.findings[] | select(.status=="AFFECTED" or .status=="EOL")'
```

| Option | Bedeutung |
|--------|-----------|
| `paths …` | Roots bzw. einzelne Repos. Ohne Angabe `~/SourceCode` und `/data/docker-containers`, soweit vorhanden. |
| `--no-docker` | Laufende Container nicht prüfen (nur statische Analyse). |
| `--docker` | Ohne Pfade: ausschliesslich laufende Container prüfen, kein Dateisystemscan. |
| `--docker-bin X` | Alternatives Container-CLI, z. B. `podman`. |
| `--deep` | Auch `node_modules/`, `vendor/`, `.venv/` usw. durchsuchen; Daten-/Volume-Verzeichnisse bleiben ausgeschlossen. |
| `--max-depth N` | Maximale Verzeichnistiefe pro Repo (Default 8). |
| `-v`, `--verbose` | Auch `OK`-Befunde und saubere Repos/Container (`CLEAN`) zeigen. |
| `--json` | JSON auf stdout. |
| `--advisories` | Hinterlegte Advisories anzeigen und beenden. |
| `--no-color` | Keine ANSI-Farben (auch über `NO_COLOR` oder Nicht-TTY). |

Enthält ein Pfad selbst ein `Dockerfile`, `compose.yml`, `package.json`, `Gemfile` o. ä., gilt er als **ein** Repo. Sonst ist jeder nicht versteckte Unterordner ein eigenes Repo bzw. Container-Verzeichnis.

## Was geprüft wird

### Statisch

| Quelle | Erkennt |
|--------|---------|
| `Dockerfile*`, `*.Dockerfile`, `Containerfile*` | `FROM`-Images, `ARG/ENV` `PHP_VERSION`, `NODE_VERSION`, `BUN_VERSION`, `NGINX_VERSION`, `RUBY_VERSION`, `JAVA_VERSION`, Distro-Pakete (PHP, NGINX, Ruby, OpenJDK, Node, libbrotli, MySQL), NodeSource, Tarball-/Source-Builds |
| `docker-compose*.yml`, `compose*.yml` (+ `.env`) | `image:`-Zeilen mit Variablenauflösung |
| `.nvmrc`, `.node-version`, `.php-version`, `.ruby-version`, `.java-version`, `.tool-versions` | Gepinnte Runtime-Versionen |
| `Gemfile`, `Gemfile.lock` | Ruby-Version |
| `package.json`, JS-Lockfiles | `volta`, Brotli-Inbound-Pakete (`express` ≥ 5, `body-parser` ≥ 2, `@fastify/compress`, Koa-Bodyparser) |
| Python-Requirements und -Lockfiles, `pyproject.toml` | `brotli`, `brotlicffi` |
| `go.mod`, `Cargo.lock`, `*.csproj`, `version.h`, `libbrotli*` | gebündeltes Brotli |

Bekannte App-Images werden ihrer Runtime zugeordnet, z. B. `wordpress`, `nextcloud`, `glpi` (PHP), `n8n`, `ghost` (Node), `gitlab-ce`, `redmine`, `discourse` (Ruby), `keycloak`, `tomcat`, `elasticsearch`, `jenkins` (Java), `nginx-proxy-manager`, `openresty` (NGINX), `mysql`, `ords` (Oracle).

### Laufzeit (Default)

In jedem **laufenden** Container wird per `docker exec -i … sh` ein Probe-Script ausgeführt. Es ermittelt:

- `php -v`, `nginx -v`, `java -version`, `ruby -v`, `node -v`, `bun -v`, `mysqld --version`, auch an üblichen Sonderpfaden (GitLab Omnibus, Bitnami, Elasticsearch-JDK) und über `/proc/*/exe`
- installierte Pakete aus `dpkg`, `apk` und `rpm`, damit Distro-Backports nicht als `AFFECTED` gemeldet werden
- **NGINX**: ob in der Konfiguration HTTP/2, HTTP/3/QUIC oder der Mail-Proxy aktiv ist (`[!] aktiv: http2`)
- **Java4Shell**: Architektur, CPU-Flag `avx512vbmi` und ob `-XX:-UseBASE64Intrinsics` gesetzt ist. Ungepatchtes Java auf ARM oder ohne `avx512vbmi` wird `INFO`, mit Mitigation `REVIEW`, sonst `AFFECTED`.
- Python-Brotli und Distro-`libbrotli`

Pro Container erscheinen Image, Compose-Verzeichnis und veröffentlichte Ports. Compose-Verzeichnisse laufender Container, die ausserhalb der angegebenen Roots liegen, werden automatisch statisch mitgescannt (nicht bei `--docker` ohne Pfade). Container ohne Shell (distroless) werden über die Image-Umgebungsvariablen und den Image-Tag bewertet.

## Berechtigungen und Volume-Verzeichnisse

Verzeichnisse wie `volumes/`, `storage/`, `data/`, `db/`, `database/` und `backups/` werden nicht rekursiv untersucht. Unlesbare Verzeichnisse werden mit `WARN` auf stderr übersprungen und beenden den Scan nicht. Den statischen Scan normalerweise **ohne sudo** ausführen; die Laufzeit-Analyse braucht die üblichen Docker-Berechtigungen.

## Status und Exit-Codes

| Status | Bedeutung | Handlung |
|--------|-----------|----------|
| `AFFECTED` | Verwundbare Version eindeutig erkannt | Auf die angegebene Fix-Version patchen |
| `EOL` | Branch ohne Upstream-Fix (z. B. PHP ≤ 8.1, Node 20, NGINX < 1.30, Ruby ≤ 3.2) | Auf unterstützten Branch upgraden |
| `UNPINNED` | Version nicht exakt bestimmbar (floating Tag, Variable) | Image neu pullen/builden, Laufzeit prüfen |
| `REVIEW` | Nicht automatisch entscheidbar (Distro-Backport, Oracle, OpenResty, Go/Rust/.NET) | Gegen Advisory/Distro-Tracker prüfen |
| `INFO` | Hinweis ohne Handlungsdruck (Runtime nicht im Repo, Java auf nicht betroffener Architektur) | – |
| `OK` | Gefixt oder nicht betroffen (nur mit `-v`) | – |

Exit-Code `0`: sauber, `1`: nur `UNPINNED`/`REVIEW`, `2`: mindestens ein `AFFECTED`/`EOL`.

```bash
./vuln-scanner.py . --no-docker --no-color || [ $? -eq 1 ]   # bricht nur bei AFFECTED/EOL ab
```

Am Ende der Textausgabe steht pro Advisory, welche Repos und Container bestätigt betroffen sind und wie viele Prüfungen noch offen sind.

## JSON

Die Ausgabe enthält `generated`, `rules_updated`, `containers`, `summary`, `advisories` (inkl. `affected_units` und `open_checks`) und `findings`.

| Feld | Inhalt |
|------|--------|
| `unit`, `kind` | Repo-Ordner bzw. Container-Name; `repo` oder `container` |
| `status`, `component`, `version` | Bewertung, Komponente, erkannte Version oder Tag |
| `advisories`, `cve` | Schlüssel der offenen Advisories und deren CVE-IDs |
| `file`, `line` | Datei relativ zum Repo bzw. Image + OS bei Containern |
| `detail` | Begründung und empfohlene Massnahme |
| `exposed` | Nur gesetzt bei erkanntem Angriffspfad (Brotli-Inbound, NGINX HTTP/2/HTTP/3/Mail, Java auf verwundbarer CPU) |
| `image`, `compose_dir`, `ports` | Nur bei Containern |

## Regeln pflegen

Die Advisories und Fix-Tabellen stehen oben im Script (`ADVISORIES`, `*_LAYERS`, `BUN_FIXED`, `KEYCLOAK_FIXED`). Ein neues Security-Release wird als weitere Schicht an die jeweilige `*_LAYERS`-Liste angehängt; die letzte Schicht ist der aktuelle Fixstand, ältere Schichten bleiben für die Zuordnung der CVEs erhalten. Danach `RULES_DATE` nachführen.

## Grenzen

- Release-Triage mit fest hinterlegten Versionsgrenzen, keine live aktualisierte CVE-Datenbank und kein Exploit-Nachweis.
- Statische Analyse sieht nur, was im Repo steht. Floating Tags sind immer `UNPINNED`; die tatsächliche Version liefert nur die Laufzeit-Analyse.
- Distro-Backports (Debian, Ubuntu, Alpine, RHEL) werden als `REVIEW` gemeldet, nicht entschieden.
- Der statische Scan ist textbasiert: Compose-`include`/`extends`, Shell-Expansionen und entfernte Dockerfiles sind manuell zu prüfen.
- Gestoppte Container, Remote-Hosts und Kubernetes-Pods werden nicht geprüft.
- Die CPU-Prüfung für Java4Shell gilt für den Host, auf dem der Scan läuft. Dasselbe Image kann auf einem anderen Host ausnutzbar sein.
- Nur für eigene bzw. autorisierte Systeme.
