# security-tools

Meine Sammlung kleiner Tools für die tägliche Security-Arbeit: Schwachstellen in eigenen Repos und Containern finden, Systeme schnell überprüfen und wiederkehrende Checks automatisieren.

Die Tools sind bewusst schlank gehalten:

- **Nur lesend**, sofern nicht ausdrücklich anders dokumentiert. Sie melden Befunde, ändern aber nichts.
- **Möglichst ohne Abhängigkeiten**, damit sie direkt auf Servern und Workstations (macOS/Linux) laufen.
- **Skriptfähig**, mit sprechenden Exit-Codes und, wo sinnvoll, JSON-Ausgabe für CI, Cron oder `jq`.

## Tools

| Tool | Zweck |
|------|-------|
| [vuln-scanner](vuln-scanner/) | Prüft Repos, Compose-Projekte und laufende Docker-Container auf die aktuellen Runtime-Lücken: PHP (PHP2Shell, Releases vom 19.11.), Node.js/Bun/Brotli (Node2Shell, Release vom 11.11.), NGINX (18.11.), Java/Keycloak (Java4Shell), Ruby (Ruby2Shell) und Oracle CPU. Ersetzt `2shell-detector` und `php-nginx-detector`. |

Jedes Tool liegt in einem eigenen Ordner mit eigenem README (Verwendung, Optionen, Beispielausgabe).

## Hinweis

Die Tools sind für die Prüfung eigener bzw. autorisierter Systeme gedacht. Ergebnisse sind Hinweise, keine Garantie.
z.B.  Befunde mit `REVIEW` oder `UNPINNED` immer manuell verifizieren.
