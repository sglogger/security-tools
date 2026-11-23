#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
vuln-scanner.py - Scanner fuer aktuelle Runtime-Sicherheitsluecken in Repos,
Docker-Compose-Projekten und laufenden Containern.

Fuehrt 2shell-detector und php-nginx-detector zusammen und ergaenzt Java, Ruby,
Keycloak und Oracle-Produkte. Nur Erkennung, aendert nichts. Nur Python-Stdlib
(>= 3.8), laeuft auf macOS und Linux.

Regelstand 23.11.2026 (siehe --advisories):
  PHP2Shell      CVE-2026-109618/-109619     PHP    8.2.35 / 8.3.36 / 8.4.27 / 8.5.12
  PHP 19.11.     Security Releases           PHP    8.2.36 / 8.3.37 / 8.4.28 / 8.5.13
  Node2Shell     CVE-2026-111497 (Brotli)    Node   22.23.4 / 24.22.1 / 26.12.1, Bun 1.4.4,
                                             Brotli 1.0.10 / 1.1.1 / 1.2.1
  Node 11.11.    CVE-2026-123863 u.a.        Node   22.23.5 / 24.22.3 / 26.13.1
  NGINX 18.11.   CVE-2026-123007 u.a.        NGINX  1.30.7 / 1.31.9
  Java4Shell     CVE-2026-114938             Java   17.0.21.1 / 21.0.13.1 / 25.0.5.1 / 27.0.1.1,
                                             Keycloak-Image 26.8.2-3
  Ruby2Shell     CVE-2026-132825 + 6 GHSA    Ruby   3.3.14 / 3.4.13 / 4.0.10
  Oracle CPU     CVE-2026-114849 u.a.        MySQL, ORDS, Oracle Java: nur REVIEW

Statische Analyse pro Repo/Container-Verzeichnis:
  Dockerfile*, docker-compose*/compose* (+ .env), .nvmrc, .node-version, .php-version,
  .ruby-version, .java-version, .tool-versions, Gemfile(.lock), package.json (+ volta),
  JS-Lockfiles, Python-Requirements/Lockfiles, go.mod, Cargo.lock, *.csproj,
  vendorte Brotli-Quellen und libbrotli*-Binaries.

Laufzeit-Analyse (Default, abschaltbar mit --no-docker): fuehrt in jedem laufenden
Container ein Probe-Script aus (php/nginx/java/ruby/node/bun -v, Paketlisten,
NGINX-Konfig auf HTTP/2, HTTP/3, Mail; CPU-Flags und JVM-Mitigation fuer Java4Shell).
Compose-Verzeichnisse laufender Container ausserhalb der Roots werden mitgescannt.
`--docker` ohne Pfade prueft ausschliesslich die Container (kein Dateisystemscan).

Beispiele:
  ./vuln-scanner.py                               # Default-Roots + laufende Container
  ./vuln-scanner.py /data/docker-containers
  ./vuln-scanner.py --docker                      # nur laufende Container
  ./vuln-scanner.py ~/SourceCode/meinrepo -v --no-docker
  ./vuln-scanner.py --json > report.json
  ./vuln-scanner.py --advisories                  # hinterlegte Advisories anzeigen

Exit-Code: 2 = AFFECTED/EOL gefunden, 1 = nur UNPINNED/REVIEW, 0 = sauber.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime

RULES_DATE = "2026-11-23"

# --------------------------------------------------------------------------- #
# Advisories und Fix-Tabellen
# --------------------------------------------------------------------------- #

ADVISORIES = {
    "java4shell": {
        "short": "Java4Shell", "prio": "P0", "date": "2026-11-17", "ids": "CVE-2026-114938",
        "title": "OpenJDK Base64-Intrinsic, pre-auth Memory Corruption (RCE gegen Keycloak demonstriert)",
        "fix": "Java 17.0.21.1 / 21.0.13.1 / 25.0.5.1 / 27.0.1.1; Keycloak-Image 26.8.2-3; "
               "interim -XX:-UseBASE64Intrinsics",
        "note": "nur x86-64 mit avx512vbmi, ab OpenJDK 17.0.6",
        "url": "https://github.com/keycloak/keycloak/issues/55293",
    },
    "ruby2shell": {
        "short": "Ruby2Shell", "prio": "P0", "date": "2026-11-18", "ids": "CVE-2026-132825 + 6 GHSA",
        "title": "Ruby Memory-Safety in String-Konvertierung und Regex, oeffentliche RCE-PoCs",
        "fix": "Ruby 3.3.14 / 3.4.13 / 4.0.10 (<= 3.2 EOL)",
        "note": "auch gebuendelte Runtimes pruefen (GitLab, Rails, CI-Images)",
        "url": "https://www.ruby-lang.org/en/security/",
    },
    "nginx-nov": {
        "short": "NGINX-Nov", "prio": "P0", "date": "2026-11-18",
        "ids": "CVE-2026-123007/-118899/-113425/-123633/-121810/-123634",
        "title": "NGINX HTTP/2 Memory Corruption (RCE-PoC), TLS-1.3-DoS, Mail-Proxy Use-after-Free",
        "fix": "NGINX 1.30.7 / 1.31.9 (aeltere Branches ohne Upstream-Fix)",
        "note": "HTTP/2-Fehler betrifft 1.9.5-1.31.8; oeffentliche Reverse Proxies zuerst",
        "url": "https://nginx.org/en/security_advisories.html",
    },
    "php2shell": {
        "short": "PHP2Shell", "prio": "P0", "date": "2026-10-26", "ids": "CVE-2026-109618/-109619",
        "title": "PHP-Core, pre-auth RCE",
        "fix": "PHP 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12 (<= 8.1 EOL)",
        "note": "", "url": "https://www.php.net/ChangeLog-8.php",
    },
    "php-nov": {
        "short": "PHP-Nov", "prio": "P1", "date": "2026-11-19", "ids": "PHP Security Releases 19.11.2026",
        "title": "Mehrere PHP-Sicherheitskorrekturen, Critical bei speziellen Konfigurationen",
        "fix": "PHP 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13",
        "note": "CVE-zu-Fix-Zuordnung nicht verifiziert",
        "url": "https://www.php.net/ChangeLog-8.php",
    },
    "node2shell": {
        "short": "Node2Shell", "prio": "P0", "date": "2026-10-26", "ids": "CVE-2026-111497",
        "title": "Google Brotli Decoder 1.0.3-1.2.0, OOB write (Node.js, Bun, Python, libbrotli, Envoy, .NET)",
        "fix": "Node 22.23.4 / 24.22.1 / 26.12.1; Bun 1.4.4; Brotli 1.0.10 / 1.1.1 / 1.2.1",
        "note": "", "url": "https://nodejs.org/en/blog/vulnerability",
    },
    "node-nov": {
        "short": "Node-Nov", "prio": "P1", "date": "2026-11-11",
        "ids": "CVE-2026-123863/-123864/-123866/-123872/-123874 u.a.",
        "title": "Node.js Security Release: HTTP/2-Abbruch und -UAF, HTTPS-Heap-Disclosure, TLS-Clientzert-Bypass",
        "fix": "Node 22.23.5 / 24.22.3 / 26.13.1 (20.x, 23.x, 25.x EOL)",
        "note": "Fixversionen aus Sekundaerquellen, gegen nodejs.org abgleichen",
        "url": "https://nodejs.org/en/blog/vulnerability",
    },
    "oracle-cpu": {
        "short": "Oracle-CPU", "prio": "P1", "date": "2026-11-17", "ids": "CVE-2026-114849 u.a.",
        "title": "Oracle Critical Patch Update November 2026 (655 Patches; ORDS CVSS 9.8, MySQL, Java SE)",
        "fix": "produktspezifisch laut Oracle-Patch-Dokument",
        "note": "keine Fixversionen hinterlegt -> immer REVIEW",
        "url": "https://www.oracle.com/security-alerts/",
    },
}
ADV_ORDER = ["java4shell", "ruby2shell", "nginx-nov", "php2shell", "php-nov",
             "node2shell", "node-nov", "oracle-cpu"]

# Layer: aelteste Advisory zuerst, die letzte Tabelle ist der aktuelle Fixstand.
PHP_LAYERS = [
    ("php2shell", {(8, 2): (8, 2, 35), (8, 3): (8, 3, 36), (8, 4): (8, 4, 27), (8, 5): (8, 5, 12)}),
    ("php-nov", {(8, 2): (8, 2, 36), (8, 3): (8, 3, 37), (8, 4): (8, 4, 28), (8, 5): (8, 5, 13)}),
]
NODE_LAYERS = [
    ("node2shell", {(22,): (22, 23, 4), (24,): (24, 22, 1), (26,): (26, 12, 1)}),
    ("node-nov", {(22,): (22, 23, 5), (24,): (24, 22, 3), (26,): (26, 13, 1)}),
]
NGINX_LAYERS = [("nginx-nov", {(1, 30): (1, 30, 7), (1, 31): (1, 31, 9)})]
RUBY_LAYERS = [("ruby2shell", {(3, 3): (3, 3, 14), (3, 4): (3, 4, 13), (4, 0): (4, 0, 10)})]
JAVA_LAYERS = [("java4shell", {(17,): (17, 0, 21, 1), (21,): (21, 0, 13, 1),
                               (25,): (25, 0, 5, 1), (27,): (27, 0, 1, 1)})]
JAVA_MIN_AFFECTED = (17, 0, 6)
BROTLI_LAYERS = [("node2shell", {(1, 0): (1, 0, 10), (1, 1): (1, 1, 1), (1, 2): (1, 2, 1)})]
BROTLI_MIN_AFFECTED = (1, 0, 3)
BUN_FIXED = (1, 4, 4)
KEYCLOAK_FIXED = ((26, 8, 2), 3)   # Image-Tag 26.8.2-3

AFFECTED, EOL, UNPINNED, REVIEW, INFO, OK = "AFFECTED", "EOL", "UNPINNED", "REVIEW", "INFO", "OK"
ORDER = {AFFECTED: 0, EOL: 1, UNPINNED: 2, REVIEW: 3, INFO: 4, OK: 5}

DEFAULT_ROOTS = ["~/SourceCode", "/data/docker-containers"]

SKIP_DIRS = {"__pycache__", ".git", "dist", "coverage", "uploads", "cache", "logs",
             # Daten-/Volume-Verzeichnisse: oft riesig und nicht lesbar
             "volumes", "volume", "data", "db", "database", "storage", "backups"}
DEEP_DIRS = {"node_modules", "vendor", "venv", "env", ".venv", "bower_components", "site-packages"}

UNIT_MARKERS = re.compile(
    r"^(Dockerfile.*|.*\.Dockerfile|Containerfile.*|(docker-)?compose.*\.ya?ml|package\.json|composer\.json|"
    r"requirements.*\.txt|pyproject\.toml|go\.mod|Gemfile|\.nvmrc|\.node-version|\.ruby-version|\.tool-versions)$",
    re.I,
)

# Images mit PHP im Bauch, deren Tag die PHP-Version nicht oder nur optional nennt
PHP_APPS = {
    "wordpress", "drupal", "joomla", "nextcloud", "matomo", "phpmyadmin", "mediawiki", "typo3",
    "prestashop", "magento", "moodle", "roundcubemail", "roundcube", "freshrss", "wallabag",
    "kimai", "bookstack", "limesurvey", "mautic", "suitecrm", "dolibarr", "glpi", "friendica",
    "invoiceninja", "grav", "snipe-it", "librenms", "leantime", "monica", "firefly-iii",
}
NODE_APPS = {
    "ghost", "n8n", "node-red", "uptime-kuma", "strapi", "verdaccio", "etherpad", "outline",
    "nocodb", "directus", "homepage", "code-server", "rocket.chat", "mattermost-push-proxy",
    "actual-server", "hedgedoc", "wiki", "flowise", "budibase", "appsmith", "nodebb",
}
NGINX_IMAGES = {"nginx", "nginx-unprivileged"}
NGINX_APPS = {
    "nginx-proxy-manager", "nginx-proxy", "swag", "openresty", "ingress-nginx", "nginx-ingress",
    "nginx-php-fpm", "nginx-rtmp", "tengine", "nginx-proxy-manager-nginx", "docker-gen-nginx",
}
JAVA_IMAGES = {
    "eclipse-temurin", "temurin", "openjdk", "amazoncorretto", "sapmachine", "ibm-semeru-runtimes",
    "liberica-openjdk-alpine", "liberica-openjdk-debian", "liberica-openjre-alpine",
    "liberica-openjre-debian", "zulu-openjdk", "zulu-openjdk-alpine", "zulu-openjdk-debian",
    "graalvm-community", "jdk", "jre", "java",
}
JAVA_APPS = {
    "tomcat", "jetty", "jenkins", "sonarqube", "elasticsearch", "opensearch", "logstash", "kafka",
    "cp-kafka", "zookeeper", "nexus3", "solr", "cassandra", "neo4j", "activemq", "artemis",
    "activemq-artemis", "wildfly", "payara", "tomee", "gradle", "maven", "confluence",
    "confluence-server", "jira-software", "jira-servicemanagement", "bitbucket", "bitbucket-server",
    "bamboo", "graylog", "nifi", "flink", "spark", "metabase", "openfire", "teamcity-server",
    "unifi-network-application", "guacamole", "traccar", "languagetool", "plantuml-server",
    "dependency-track", "apiserver", "jicofo", "jvb", "bluespice", "bluespice-free", "tika", "rundeck",
}
RUBY_APPS = {
    "gitlab-ce", "gitlab-ee", "redmine", "discourse", "mastodon", "fluentd", "chatwoot", "zammad",
    "openproject", "huginn", "jekyll", "postal", "docuseal", "errbit", "canvas-lms", "diaspora",
    "rails", "sidekiq",
}

# npm-Pakete, die Brotli-Request-Bodies standardmaessig dekomprimieren (Inbound-Pfad)
INBOUND_PKGS = {
    "express": 5, "body-parser": 2, "@fastify/compress": 0,
    "koa-body": 0, "koa-bodyparser": 0, "@koa/bodyparser": 0,
}

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def vt(s):
    m = re.match(r"\s*[vV]?(\d+(?:\.\d+)*)", s or "")
    return tuple(int(x) for x in m.group(1).split(".")) if m else ()


def vs(t):
    return ".".join(str(x) for x in t)


def read(path, limit=5 * 1024 * 1024):
    try:
        if os.path.getsize(path) > limit:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


VAR_RE = re.compile(r"\$\{(\w+)(?::?-([^}]*))?\}|\$(\w+)")


def subst(s, env):
    def repl(m):
        name = m.group(1) or m.group(3)
        if env.get(name):
            return env[name]
        if m.group(2) is not None:
            return m.group(2)
        return m.group(0)
    return VAR_RE.sub(repl, s)


def load_dotenv(path):
    env = {}
    text = read(path, 512 * 1024)
    if not text:
        return env
    for line in text.splitlines():
        m = re.match(r"\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.*)$", line)
        if m:
            env[m.group(1)] = m.group(2).strip().strip("'\"")
    return env


# --------------------------------------------------------------------------- #
# Bewertung: jede Funktion liefert (status, detail, [advisory-keys])
# --------------------------------------------------------------------------- #


def eval_lines(label, ver, klen, layers, min_affected=None, exact=False):
    advs = [k for k, _ in layers]
    final = layers[-1][1]
    target = " / ".join(vs(final[k]) for k in sorted(final))
    v = vt(ver)
    if len(v) < klen:
        return UNPINNED, "keine %s-Version erkennbar -> Laufzeit pruefen" % label, advs
    if exact and len(v) < 3:
        v = v + (0,) * (3 - len(v))
    br = v[:klen]
    if min_affected and (br < min_affected[:klen] or (len(v) >= 3 and v < min_affected)):
        return OK, "vor %s, nicht betroffen" % vs(min_affected), []
    if br > max(final):
        return REVIEW, "%s %s neuer als die Fixmatrix (%s) -> Advisory pruefen" % (label, vs(br), target), advs
    if br not in final:
        return EOL, "%s %s ist EOL/ohne Upstream-Fix -> Upgrade auf %s" % (label, vs(br), target), advs
    fix = final[br]
    if len(v) < 3:
        return UNPINNED, "floating %s, gefixt ab %s -> neu pullen/builden und verifizieren" % (vs(br), vs(fix)), advs
    open_ = [k for k, t in layers if v < t.get(br, ())]
    if open_:
        return AFFECTED, "Fix: %s" % vs(fix), open_
    return OK, "gefixt (>= %s)" % vs(fix), []


def eval_php(ver, exact=False):
    return eval_lines("PHP", ver, 2, PHP_LAYERS, exact=exact)


def eval_node(ver, exact=False):
    return eval_lines("Node", ver, 1, NODE_LAYERS, exact=exact)


def eval_nginx(ver, exact=False):
    return eval_lines("NGINX", ver, 2, NGINX_LAYERS, exact=exact)


def eval_ruby(ver, exact=False):
    return eval_lines("Ruby", re.sub(r"^\s*ruby-", "", ver or ""), 2, RUBY_LAYERS, exact=exact)


def eval_java(ver, exact=False):
    m = re.search(r"\d+(?:\.\d+)*", ver or "")
    v = vt(m.group(0)) if m else ()
    if v[:1] == (1,) and len(v) > 1:   # 1.8.0_392 -> 8.0
        v = v[1:]
    return eval_lines("Java", vs(v), 1, JAVA_LAYERS, min_affected=JAVA_MIN_AFFECTED, exact=exact)


def eval_brotli(ver):
    v = vt(ver)
    if len(v) < 3:
        return UNPINNED, "Brotli-Version nicht exakt (%s) -> Lockfile/Laufzeit pruefen" % (ver or "?"), ["node2shell"]
    return eval_lines("Brotli", ver, 2, BROTLI_LAYERS, min_affected=BROTLI_MIN_AFFECTED)


def eval_bun(ver):
    v = vt(ver)
    if len(v) < 3:
        return UNPINNED, "Bun nicht exakt gepinnt, gefixt ab %s" % vs(BUN_FIXED), ["node2shell"]
    if v[:3] < BUN_FIXED:
        return AFFECTED, "Fix: %s" % vs(BUN_FIXED), ["node2shell"]
    return OK, "gefixt (>= %s)" % vs(BUN_FIXED), []


def eval_deb_brotli(pkgver):
    upstream = pkgver.split(":")[-1].split("-")[0]
    st, d, advs = eval_brotli(upstream)
    if st == OK:
        return st, d, advs
    advs = ["node2shell"]
    if re.search(r"\+deb1[23]u\d+", pkgver):
        return OK, "Debian-Security-Fix (%s)" % pkgver, []
    if re.search(r"ubuntu\d", pkgver):
        return REVIEW, "Ubuntu-Security-Update %s -> Ubuntu Security Tracker pruefen" % pkgver, advs
    if "ubuntu" in pkgver or "build" in pkgver:
        return AFFECTED, "Ubuntu-Paket %s ohne Security-Update -> Ubuntu Security Tracker pruefen" % pkgver, advs
    return AFFECTED, "Distro-Paket %s ohne Fix (bookworm: 1.0.9-2+deb12u1, trixie: 1.1.0-2+deb13u1)" % pkgver, advs


def eval_keycloak_tag(tag):
    """Keycloak-Image: nur 26.8.2-3 (und neuer) wurde mit gepatchtem OpenJDK neu gebaut."""
    advs = ["java4shell"]
    fixver, fixbuild = KEYCLOAK_FIXED
    fixtag = "%s-%d" % (vs(fixver), fixbuild)
    m = re.match(r"v?(\d+\.\d+\.\d+)(?:-(\d+))?", tag or "")
    line = vt(tag)[:2]
    if not m and len(line) == 2 and line < fixver[:2]:
        return AFFECTED, "Linie %s wurde nicht neu gebaut -> Upgrade auf %s oder interim " \
                         "-XX:-UseBASE64Intrinsics (nur x86-64/avx512vbmi)" % (vs(line), fixtag), advs
    if not m:
        return UNPINNED, "floating Tag, gefixt ab Image %s -> neu pullen und Java-Version zur Laufzeit pruefen" % fixtag, advs
    v, build = vt(m.group(1)), m.group(2)
    if v > fixver or (v == fixver and build and int(build) >= fixbuild):
        return OK, "gefixt (>= %s)" % fixtag, []
    if v == fixver and not build:
        return UNPINNED, "Tag %s zeigt erst seit dem Rebuild auf %s -> neu pullen und verifizieren" % (vs(v), fixtag), advs
    return AFFECTED, "Image nicht neu gebaut -> %s oder interim -XX:-UseBASE64Intrinsics (nur x86-64/avx512vbmi)" % fixtag, advs


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #


class Unit(object):
    def __init__(self, name, path, kind="repo"):
        self.name, self.path, self.kind = name, path, kind
        self.findings = []
        self.inbound = set()
        self.has_php = self.has_node = self.has_ruby = False
        self.image = None
        self._seen = set()

    def add(self, component, version, status, detail, advs, file=None, line=None, **extra):
        key = (component, str(version), file)
        if key in self._seen:
            return None
        self._seen.add(key)
        rel = os.path.relpath(file, self.path) if file and self.path else (file or "")
        f = {
            "unit": self.name, "kind": self.kind, "status": status, "component": component,
            "version": str(version), "advisories": list(advs),
            "cve": "; ".join(ADVISORIES[a]["ids"] for a in advs) or "-",
            "file": rel, "line": line, "detail": detail,
        }
        f.update(extra)
        self.findings.append(f)
        return f

    def worst(self):
        if not self.findings:
            return OK
        return min((f["status"] for f in self.findings), key=lambda s: ORDER[s])


# --------------------------------------------------------------------------- #
# Image-Referenzen
# --------------------------------------------------------------------------- #


def parse_image(ref):
    ref = ref.split("@")[0]
    last = ref.rsplit("/", 1)[-1]
    tag = ""
    name = ref
    if ":" in last:
        tag = last.split(":", 1)[1]
        name = ref[: -(len(tag) + 1)]
    base = name.rsplit("/", 1)[-1].lower()
    return name.lower(), base, tag


FLOATING = "floating Tag -> Laufzeit pruefen"


def eval_image(ref):
    """-> Liste von (component, version, status, detail, advs)"""
    if "$" in ref:
        return [("Image", ref, UNPINNED, "Variable nicht aufloesbar -> Laufzeit pruefen", [])]
    name, base, tag = parse_image(ref)
    t = tag.lower()
    out = []
    lead = re.match(r"v?(\d+(?:\.\d+){0,3})", t)

    def tagged(comp, fn, m, missing=FLOATING, advs=()):
        if m:
            st, d, a = fn(m.group(1))
            out.append((comp, m.group(1), st, d, a))
        else:
            out.append((comp, tag or "latest", UNPINNED, missing, list(advs)))

    if base == "bun" or name.endswith("oven/bun"):
        tagged("Bun", eval_bun, lead, advs=["node2shell"])
    elif re.match(r"nodejs\d+$", base):
        st, d, a = eval_node(base[6:])
        out.append(("Node.js", base[6:], st, "%s · %s" % (base, d), a))
    elif base in ("node", "nodejs"):
        tagged("Node.js", eval_node, lead, advs=["node2shell", "node-nov"])
    elif base in PHP_APPS:
        tagged("PHP (%s)" % base, eval_php, re.search(r"php-?(\d+(?:\.\d+){0,2})", t),
               "PHP-Version nicht aus Tag ableitbar -> Laufzeit pruefen", ["php2shell", "php-nov"])
    elif "php" in base:
        tagged("PHP", eval_php, re.match(r"(?:php-?)?(\d+(?:\.\d+){0,2})", t), advs=["php2shell", "php-nov"])
    elif base in NODE_APPS:
        out.append(("Node.js (%s)" % base, tag or "latest", UNPINNED,
                    "Node-App-Image, Node-Version -> Laufzeit pruefen", ["node2shell", "node-nov"]))
    elif base in NGINX_IMAGES:
        tagged("NGINX", eval_nginx, lead, advs=["nginx-nov"])
    elif base in NGINX_APPS:
        out.append(("NGINX (%s)" % base, tag or "latest", UNPINNED,
                    "NGINX-basiertes Image, NGINX-Version -> Laufzeit pruefen", ["nginx-nov"]))
    elif base == "ruby":
        tagged("Ruby", eval_ruby, lead, advs=["ruby2shell"])
    elif base in RUBY_APPS:
        out.append(("Ruby (%s)" % base, tag or "latest", UNPINNED,
                    "Image buendelt Ruby, Version -> Laufzeit pruefen", ["ruby2shell"]))
    elif base == "gitlab-runner":
        out.append(("Ruby (CI-Jobs)", tag or "latest", INFO,
                    "Runner selbst ist Go; Job-/Helper-Images mit Ruby separat pruefen", ["ruby2shell"]))
    elif base == "keycloak":
        st, d, a = eval_keycloak_tag(tag)
        out.append(("Java (keycloak)", tag or "latest", st, d, a))
    elif base in JAVA_IMAGES:
        tagged("Java", eval_java, lead, advs=["java4shell"])
    elif base in JAVA_APPS:
        tagged("Java (%s)" % base, eval_java, re.search(r"(?:jdk|jre|java)-?(\d+(?:\.\d+)*)", t),
               "Java-App-Image, Java-Version -> Laufzeit pruefen", ["java4shell"])

    if base in ("mysql", "mysql-server"):
        out.append(("MySQL", tag or "latest", REVIEW,
                    "Oracle CPU Nov 2026 -> MySQL-Fixstand im Oracle-Patch-Dokument pruefen", ["oracle-cpu"]))
    if base == "ords" or "/database/" in name and "oracle" in name:
        out.append(("Oracle DB/ORDS", tag or "latest", REVIEW,
                    "Oracle CPU Nov 2026 (ORDS CVE-2026-114849, CVSS 9.8) -> Patchstand pruefen", ["oracle-cpu"]))
    if "envoy" in base:
        out.append(("Envoy", tag or "latest", REVIEW,
                    "Envoy buendelt Brotli (GHSA-3wvj-j6qm-62mr) -> Fixed-Version im Advisory pruefen", ["node2shell"]))
    if "dotnet" in name:
        out.append((".NET Runtime", tag or "latest", REVIEW,
                    ".NET buendelt Brotli nativ -> MS-Advisory pruefen", ["node2shell"]))
    return out


# --------------------------------------------------------------------------- #
# Parser
# --------------------------------------------------------------------------- #


def logical_lines(text):
    out, buf, start = [], "", None
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if start is None:
            start = i
        if line.lstrip().startswith("#") and buf:
            continue
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        out.append((start, buf))
        buf, start = "", None
    if buf:
        out.append((start, buf))
    return out


VERSION_VARS = {
    "PHP_VERSION": ("PHP", eval_php), "NODE_VERSION": ("Node.js", eval_node), "BUN_VERSION": ("Bun", eval_bun),
    "NGINX_VERSION": ("NGINX", eval_nginx), "RUBY_VERSION": ("Ruby", eval_ruby), "JAVA_VERSION": ("Java", eval_java),
}
PKG_MGR = re.compile(r"\b(apt-get|apt|apk|dnf|yum|microdnf|zypper)\b")
DISTRO_PHP = re.compile(r"(?<![\w/-])php(\d(?:\.?\d+)?)?(?:-(?:fpm|cli|common|apache2))?(?![\w./-])")
DISTRO_PKGS = [
    ("NGINX (Distro)", re.compile(r"(?<![\w/.-])nginx(-[a-z-]+)?(?![\w./])"), ["nginx-nov"]),
    ("Ruby (Distro)", re.compile(r"(?<![\w/.-])ruby(\d[\d.]*)?(-full|-dev)?(?![\w./-])"), ["ruby2shell"]),
    ("Java (Distro)", re.compile(r"(?<![\w/.-])(openjdk-?\d+[\w-]*|java-\d+-openjdk[\w-]*|temurin-\d+-j\w+|"
                                 r"default-j(?:re|dk)[\w-]*)"), ["java4shell"]),
    ("Node.js (Distro)", re.compile(r"(?<![\w-])nodejs(?![\w-])"), ["node2shell", "node-nov"]),
    ("libbrotli (Distro)", re.compile(r"(?<![\w-])(libbrotli[\w-]*|brotli(-libs|-dev)?)(?![\w-])"), ["node2shell"]),
    ("MySQL (Distro)", re.compile(r"(?<![\w/.-])mysql-(community-)?server[\w.-]*"), ["oracle-cpu"]),
]


def version_token(val):
    m = re.match(r"(?:jdk-?|ruby-|v)?(\d+(?:\.\d+)*)", val)
    return m.group(1) if m else None


def scan_dockerfile(unit, path, env):
    text = read(path)
    if text is None:
        return
    args = {}
    stages = set()
    for ln, line in logical_lines(text):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        kw, _, rest = s.partition(" ")
        kw = kw.upper()
        rest = rest.strip()

        if kw in ("ARG", "ENV"):
            pairs = re.findall(r"(\w+)=(\"[^\"]*\"|'[^']*'|\S+)", rest)
            if not pairs and kw == "ENV":
                m = re.match(r"(\w+)\s+(.+)$", rest)
                if m:
                    pairs = [(m.group(1), m.group(2))]
            for k, val in pairs:
                val = subst(val.strip("'\""), dict(args, **env))
                args[k] = env.get(k) or val
                if k in VERSION_VARS:
                    comp, fn = VERSION_VARS[k]
                    ver = version_token(args[k])
                    if ver:
                        st, d, a = fn(ver)
                        unit.add(comp, ver, st, "%s %s · %s" % (kw, k, d), a, path, ln)

        elif kw == "FROM":
            toks = [t for t in rest.split() if not t.startswith("--")]
            if not toks:
                continue
            img = subst(toks[0], dict(args, **env))
            if len(toks) >= 3 and toks[1].lower() == "as":
                stages.add(toks[2].lower())
            if img.lower() in stages or img.lower() == "scratch":
                continue
            for comp, ver, st, d, a in eval_image(img):
                unit.add(comp, ver, st, "FROM %s · %s" % (img, d), a, path, ln)

        elif kw == "RUN":
            low = rest.lower()
            if PKG_MGR.search(low):
                for m in DISTRO_PHP.finditer(low):
                    if "docker-php" in low[max(0, m.start() - 12):m.start()]:
                        continue
                    ver = m.group(1) or ""
                    if ver and "." not in ver and len(ver) == 2:
                        ver = ver[0] + "." + ver[1]
                    unit.add("PHP (Distro)", ver or "?", REVIEW,
                             "PHP aus Distro-Paketen -> Backport im Distro-Tracker bzw. Laufzeit pruefen",
                             ["php2shell", "php-nov"], path, ln)
                    break
                for comp, pat, advs in DISTRO_PKGS:
                    m = pat.search(low)
                    if m and not (comp.startswith("Node") and "setup_" in low):
                        unit.add(comp, "?", REVIEW,
                                 "%s aus Distro-Paketen -> Paketversion/Backport bzw. Laufzeit pruefen" % m.group(0),
                                 advs, path, ln)
            for m in re.finditer(r"setup_(\d+)\.x", low):
                st, d, a = eval_node(m.group(1))
                unit.add("Node.js (NodeSource)", m.group(1) + ".x", st, d, a, path, ln)
            for m in re.finditer(r"node-v(\d+\.\d+\.\d+)", low):
                st, d, a = eval_node(m.group(1))
                unit.add("Node.js", m.group(1), st, "Tarball-Download · " + d, a, path, ln)
            for m in re.finditer(r"bun-v(\d+\.\d+\.\d+)|bun@(\d+\.\d+\.\d+)", low):
                ver = m.group(1) or m.group(2)
                st, d, a = eval_bun(ver)
                unit.add("Bun", ver, st, d, a, path, ln)
            for m in re.finditer(r"nginx-(\d+\.\d+\.\d+)\.tar", low):
                st, d, a = eval_nginx(m.group(1))
                unit.add("NGINX", m.group(1), st, "Source-Build · " + d, a, path, ln)
            for m in re.finditer(r"ruby-(\d+\.\d+\.\d+)\.tar", low):
                st, d, a = eval_ruby(m.group(1))
                unit.add("Ruby", m.group(1), st, "Source-Build · " + d, a, path, ln)


def scan_compose(unit, path, env):
    text = read(path)
    if text is None:
        return
    for ln, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        m = re.match(r"\s*-?\s*image:\s*['\"]?([^'\"\s#]+)", line)
        if not m:
            continue
        img = subst(m.group(1), env)
        for comp, ver, st, d, a in eval_image(img):
            unit.add(comp, ver, st, "image: %s · %s" % (img, d), a, path, ln)


VERSION_FILES = {".nvmrc": ("Node.js", eval_node), ".node-version": ("Node.js", eval_node),
                 ".php-version": ("PHP", eval_php), ".ruby-version": ("Ruby", eval_ruby),
                 ".java-version": ("Java", eval_java)}
TOOLS = {"nodejs": ("Node.js", eval_node), "node": ("Node.js", eval_node), "php": ("PHP", eval_php),
         "bun": ("Bun", eval_bun), "ruby": ("Ruby", eval_ruby), "java": ("Java", eval_java)}


def scan_version_file(unit, path, fl):
    comp, fn = VERSION_FILES[fl]
    text = read(path, 64 * 1024) or ""
    first = next((l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")), "")
    st, d, a = fn(first)
    unit.add(comp, first or "?", st, d, a, path, 1)


def scan_tool_versions(unit, path):
    text = read(path, 64 * 1024) or ""
    for ln, line in enumerate(text.splitlines(), 1):
        parts = line.split()
        if len(parts) >= 2 and parts[0].lower() in TOOLS:
            comp, fn = TOOLS[parts[0].lower()]
            st, d, a = fn(parts[1])
            unit.add(comp, parts[1], st, d, a, path, ln)


def scan_gemfile(unit, path, lock):
    text = read(path) or ""
    if lock:
        m = re.search(r"^RUBY VERSION\s*\n\s+ruby (\d+\.\d+\.\d+)", text, re.M)
    else:
        m = re.search(r"^\s*ruby\s+[\"'](?:[~>=<\s]*)(\d+(?:\.\d+)*)[\"']", text, re.M)
    if m:
        st, d, a = eval_ruby(m.group(1))
        unit.add("Ruby", m.group(1), st, "%s · %s" % (os.path.basename(path), d), a, path,
                 text.count("\n", 0, m.start(1)) + 1)


def note_inbound(unit, pkg, ver):
    min_major = INBOUND_PKGS.get(pkg)
    if min_major is None:
        return
    v = vt(ver)
    if min_major == 0 or (v and v[0] >= min_major):
        unit.inbound.add("%s@%s" % (pkg, ver))


def scan_package_json(unit, path):
    text = read(path)
    if not text:
        return
    try:
        data = json.loads(text)
    except ValueError:
        return
    if not isinstance(data, dict):
        return
    volta = data.get("volta") or {}
    if isinstance(volta, dict):
        for tool, comp, fn in (("node", "Node.js", eval_node), ("bun", "Bun", eval_bun)):
            if volta.get(tool):
                st, d, a = fn(volta[tool])
                unit.add(comp, volta[tool], st, "volta · " + d, a, path)
    for sect in ("dependencies", "optionalDependencies"):
        deps = data.get(sect) or {}
        if isinstance(deps, dict):
            for pkg, rng in deps.items():
                if pkg in INBOUND_PKGS and isinstance(rng, str):
                    m = re.search(r"(\d+(?:\.\d+)*)", rng)
                    if m:
                        note_inbound(unit, pkg, m.group(1))


LOCK_PATTERNS = [
    # package-lock v2/v3
    re.compile(r'"node_modules/(?:[^"]*/node_modules/)?(@?[\w./-]+)"\s*:\s*\{\s*"version"\s*:\s*"([^"]+)"'),
    # pnpm
    re.compile(r"^\s*['\"]?/?(@?[\w.-]+(?:/[\w.-]+)?)@(\d+\.\d+\.\d+)[^:\s]*['\"]?:", re.M),
    # yarn classic / berry
    re.compile(r'^"?(@?[\w.-]+(?:/[\w.-]+)?)@[^\n]*:\n\s+version:?\s+"?(\d+\.\d+\.\d+)', re.M),
]


def scan_js_lock(unit, path):
    text = read(path, 80 * 1024 * 1024)
    if not text:
        return
    for pat in LOCK_PATTERNS:
        for m in pat.finditer(text):
            if m.group(1) in INBOUND_PKGS:
                note_inbound(unit, m.group(1), m.group(2))


PY_PKGS = {"brotli": "Python Brotli", "brotlicffi": "brotlicffi"}


def py_eval(unit, pkg, spec, path, ln, src):
    comp = PY_PKGS[pkg]
    m = re.match(r"\s*===?\s*([\d.]+)", spec or "")
    if m:
        st, d, a = eval_brotli(m.group(1))
        unit.add(comp, m.group(1), st, "%s · %s" % (src, d), a, path, ln)
    else:
        unit.add(comp, (spec or "*").strip() or "*", UNPINNED,
                 "%s · nicht exakt gepinnt -> Lockfile/Laufzeit pruefen (Fix: Brotli 1.2.1 / brotlicffi 1.2.1.0)" % src,
                 ["node2shell"], path, ln)


def scan_requirements(unit, path):
    text = read(path) or ""
    for ln, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"(brotli|brotlicffi)\s*((?:[=<>~!]=?|===)\s*[\w.*]+)?", line, re.I)
        if m and not re.match(r"(brotli|brotlicffi)[\w-]", line, re.I):
            py_eval(unit, m.group(1).lower(), m.group(2), path, ln, os.path.basename(path))
            continue
        e = re.match(r"([\w.-]+)\[([^\]]*)\]", line)
        if e and re.search(r"\b(brotli|speedups)\b", e.group(2), re.I):
            unit.add("Python Brotli (Extra)", line, REVIEW,
                     "%s zieht Brotli optional -> aufgeloeste Version im Lock/Laufzeit pruefen" % e.group(1),
                     ["node2shell"], path, ln)


def scan_toml_lock(unit, path):
    text = read(path, 50 * 1024 * 1024) or ""
    for m in re.finditer(r'name\s*=\s*"(brotli|brotlicffi)"\s*\n\s*version\s*=\s*"([^"]+)"', text, re.I):
        ln = text.count("\n", 0, m.start()) + 1
        st, d, a = eval_brotli(m.group(2))
        unit.add(PY_PKGS[m.group(1).lower()], m.group(2), st, "%s · %s" % (os.path.basename(path), d), a, path, ln)


def scan_pipfile_lock(unit, path):
    text = read(path, 50 * 1024 * 1024)
    try:
        data = json.loads(text or "")
    except ValueError:
        return
    for sect in ("default", "develop"):
        for pkg, info in (data.get(sect) or {}).items():
            if pkg.lower() in PY_PKGS and isinstance(info, dict):
                py_eval(unit, pkg.lower(), info.get("version", ""), path, None, "Pipfile.lock")


def scan_pyproject(unit, path):
    text = read(path) or ""
    for ln, line in enumerate(text.splitlines(), 1):
        for m in re.finditer(r"""["'](brotli|brotlicffi)\s*((?:[=<>~!]=?|===)\s*[\d.*]+)?[^"']*["']""", line, re.I):
            py_eval(unit, m.group(1).lower(), m.group(2), path, ln, os.path.basename(path))
        m = re.match(r"""\s*(brotli|brotlicffi)\s*=\s*["']([^"']*)["']""", line, re.I)
        if m:
            spec = m.group(2)
            if re.match(r"\d", spec):
                spec = "==" + spec
            py_eval(unit, m.group(1).lower(), spec, path, ln, "pyproject.toml (poetry)")


def scan_go_mod(unit, path):
    text = read(path) or ""
    for ln, line in enumerate(text.splitlines(), 1):
        m = re.search(r"(github\.com/andybalholm/brotli|github\.com/google/brotli/go/cbrotli)\s+(v[\w.\-+]+)", line)
        if m:
            what = "Go-Port" if "andybalholm" in m.group(1) else "cgo-Binding gegen System-libbrotli"
            unit.add("Go %s" % m.group(1).split("/", 1)[1], m.group(2), REVIEW,
                     "%s -> gegen Upstream-Advisory pruefen" % what, ["node2shell"], path, ln)


def scan_cargo_lock(unit, path):
    text = read(path, 50 * 1024 * 1024) or ""
    for m in re.finditer(r'name\s*=\s*"(brotli-sys|brotlic-sys)"\s*\n\s*version\s*=\s*"([^"]+)"', text):
        ln = text.count("\n", 0, m.start()) + 1
        unit.add("Rust %s" % m.group(1), m.group(2), REVIEW,
                 "Crate kompiliert C-Brotli mit -> gebuendelte Brotli-Version pruefen", ["node2shell"], path, ln)


def scan_brotli_version_h(unit, path):
    text = read(path, 256 * 1024) or ""
    if "BROTLI" not in text:
        return
    maj = re.search(r"#define\s+BROTLI_VERSION_MAJOR\s+(\d+)", text)
    mi = re.search(r"#define\s+BROTLI_VERSION_MINOR\s+(\d+)", text)
    pa = re.search(r"#define\s+BROTLI_VERSION_PATCH\s+(\d+)", text)
    if maj and mi and pa:
        ver = "%s.%s.%s" % (maj.group(1), mi.group(1), pa.group(1))
    else:
        hx = re.search(r"#define\s+BROTLI_VERSION\s+0x([0-9A-Fa-f]+)", text)
        if not hx:
            return
        n = int(hx.group(1), 16)
        ver = "%d.%d.%d" % (n >> 24, (n >> 12) & 0xFFF, n & 0xFFF)
    st, d, a = eval_brotli(ver)
    unit.add("Brotli (vendored C)", ver, st, "vendorte Quelle · " + d, a, path)


def scan_brotli_binary(unit, path, fname):
    m = re.match(r"libbrotli(?:dec|common|enc)?[.-](?:so\.)?(\d+\.\d+\.\d+)", fname)
    if m:
        st, d, a = eval_brotli(m.group(1))
        unit.add("libbrotli (Binary)", m.group(1), st, "gebuendelte Library · " + d, a, path)


# --------------------------------------------------------------------------- #
# Walk
# --------------------------------------------------------------------------- #


def walk(root, deep, max_depth):
    base = root.rstrip(os.sep).count(os.sep)

    def on_error(exc):
        sys.stderr.write("WARN: Verzeichnis uebersprungen: %s\n" % exc)

    for dirpath, dirnames, filenames in os.walk(root, onerror=on_error):
        depth = dirpath.rstrip(os.sep).count(os.sep) - base
        keep = []
        for d in dirnames:
            if d in SKIP_DIRS or (d.startswith(".") and d not in DEEP_DIRS):
                continue
            if d in DEEP_DIRS and not deep:
                continue
            keep.append(d)
        dirnames[:] = keep if depth < max_depth else []
        yield dirpath, filenames


def scan_unit(unit, deep, max_depth):
    for dirpath, files in walk(unit.path, deep, max_depth):
        env = load_dotenv(os.path.join(dirpath, ".env")) if ".env" in files else {}
        for f in files:
            p = os.path.join(dirpath, f)
            fl = f.lower()
            if fl.endswith(".php") or fl == "composer.json":
                unit.has_php = True
            elif fl.startswith("dockerfile") or fl.endswith(".dockerfile") or fl.startswith("containerfile"):
                scan_dockerfile(unit, p, env)
            elif re.match(r"(docker-)?compose.*\.ya?ml$", fl):
                scan_compose(unit, p, env)
            elif fl in VERSION_FILES:
                if fl in (".nvmrc", ".node-version"):
                    unit.has_node = True
                scan_version_file(unit, p, fl)
            elif fl == ".tool-versions":
                scan_tool_versions(unit, p)
            elif fl in ("gemfile", "gemfile.lock"):
                unit.has_ruby = True
                scan_gemfile(unit, p, fl.endswith(".lock"))
            elif fl == "package.json":
                unit.has_node = True
                scan_package_json(unit, p)
            elif fl in ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"):
                scan_js_lock(unit, p)
            elif re.match(r"(requirements|constraints).*\.(txt|in)$", fl):
                scan_requirements(unit, p)
            elif fl in ("poetry.lock", "uv.lock", "pdm.lock"):
                scan_toml_lock(unit, p)
            elif fl == "pipfile.lock":
                scan_pipfile_lock(unit, p)
            elif fl == "pyproject.toml":
                scan_pyproject(unit, p)
            elif fl == "go.mod":
                scan_go_mod(unit, p)
            elif fl == "cargo.lock":
                scan_cargo_lock(unit, p)
            elif fl.endswith(".csproj"):
                unit.add(".NET Runtime", "?", REVIEW,
                         ".NET buendelt Brotli nativ -> Runtime-Version und MS-Advisory pruefen",
                         ["node2shell"], p)
            elif fl == "version.h" and "brotli" in dirpath.lower():
                scan_brotli_version_h(unit, p)
            elif fl.startswith("libbrotli"):
                scan_brotli_binary(unit, p, f)

    comps = [f["component"] for f in unit.findings]
    hint = "ohne Runtime-Pin im Repo -> Version dort pruefen, wo es laeuft"
    if unit.has_php and not any(c.startswith("PHP") for c in comps):
        unit.add("PHP", "?", INFO, "PHP-Code " + hint, ["php2shell", "php-nov"])
    if unit.has_node and not any(c.startswith(("Node", "Bun")) for c in comps):
        unit.add("Node.js", "?", INFO, "Node-Projekt " + hint, ["node2shell", "node-nov"])
    if unit.has_ruby and not any(c.startswith("Ruby") for c in comps):
        unit.add("Ruby", "?", INFO, "Ruby-Projekt " + hint, ["ruby2shell"])
    if unit.inbound:
        tag = "Brotli-Inbound-Pfad: " + ", ".join(sorted(unit.inbound))
        for f in unit.findings:
            if f["component"].startswith(("Node", "Bun")) and f["status"] in (AFFECTED, EOL, UNPINNED, INFO):
                f["detail"] += "  [!] " + tag
                f["exposed"] = True


def units_for_root(root):
    root = os.path.abspath(os.path.expanduser(root))
    if not os.path.isdir(root):
        return []
    try:
        entries = sorted(os.listdir(root))
    except OSError:
        return []
    if any(UNIT_MARKERS.match(e) for e in entries):
        return [Unit(os.path.basename(root) or root, root)]
    out = []
    for e in entries:
        p = os.path.join(root, e)
        if e.startswith(".") or not os.path.isdir(p) or os.path.islink(p):
            continue
        out.append(Unit(e, p))
    return out


# --------------------------------------------------------------------------- #
# Laufzeit (docker)
# --------------------------------------------------------------------------- #

# Wird per stdin an `sh` im Container uebergeben. Nur lesend.
PROBE = r"""
find_bin() {
  for b in "$@"; do
    [ -n "$b" ] || continue
    p=$(command -v "$b" 2>/dev/null) && [ -n "$p" ] && { echo "$p"; return 0; }
  done
  return 1
}
proc_bin() {
  for e in /proc/[0-9]*/exe; do
    t=$(readlink "$e" 2>/dev/null) || continue
    case "$t" in $1) echo "$t"; return 0;; esac
  done
  return 1
}
echo "os=$(grep -E '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '"')"
echo "arch=$(uname -m 2>/dev/null)"
if grep -qw avx512vbmi /proc/cpuinfo 2>/dev/null; then echo "avx=1"; else echo "avx=0"; fi

PHPBIN=$(find_bin php php85 php84 php83 php82 php81 php80 php8 php7 /usr/local/bin/php)
if [ -z "$PHPBIN" ]; then
  for f in /usr/local/sbin/php-fpm /usr/sbin/php-fpm* /usr/bin/php-cgi* /usr/local/bin/php-cgi; do
    [ -x "$f" ] && { PHPBIN=$f; break; }
  done
fi
[ -n "$PHPBIN" ] && { echo "phpbin=$PHPBIN"; echo "phpv=$($PHPBIN -v 2>/dev/null | head -1)"; }

NGX=$(find_bin nginx openresty /usr/sbin/nginx /usr/local/nginx/sbin/nginx /usr/local/openresty/nginx/sbin/nginx \
      /opt/gitlab/embedded/sbin/nginx /opt/bitnami/nginx/sbin/nginx) || NGX=$(proc_bin '*/nginx')
if [ -n "$NGX" ]; then
  echo "nginxbin=$NGX"
  echo "nginxv=$($NGX -v 2>&1 | head -1)"
  feat=""
  dirs=""
  for d in /etc/nginx /usr/local/nginx/conf /usr/local/openresty/nginx/conf /opt/bitnami/nginx/conf \
           /var/opt/gitlab/nginx/conf /data/nginx /config/nginx; do
    [ -d "$d" ] && dirs="$dirs $d"
  done
  if [ -n "$dirs" ]; then
    grep -rhsqE '^[[:space:]]*(listen[^;#]*[[:space:]]http2|http2[[:space:]]+on)' $dirs && feat="$feat http2"
    grep -rhsqE '^[[:space:]]*(listen[^;#]*[[:space:]]quic|http3[[:space:]]+on)' $dirs && feat="$feat http3"
    grep -rhsqE '^[[:space:]]*mail[[:space:]]*\{' $dirs && feat="$feat mail"
    grep -rhsqE '^[[:space:]]*listen[^;#]*[[:space:]]ssl' $dirs && feat="$feat tls"
    echo "nginxfeat=${feat:- none}"
  fi
fi

JBIN=$(find_bin java "$JAVA_HOME/bin/java" /opt/java/openjdk/bin/java /usr/share/elasticsearch/jdk/bin/java \
       /usr/share/opensearch/jdk/bin/java /usr/lib/jvm/default-jvm/bin/java /opt/jdk/bin/java) || JBIN=$(proc_bin '*/bin/java')
if [ -n "$JBIN" ]; then
  echo "javabin=$JBIN"
  echo "javav=$("$JBIN" -version 2>&1 | head -2 | tr '\n' ' ')"
  mit=0
  case "$JAVA_TOOL_OPTIONS $JDK_JAVA_OPTIONS $JAVA_OPTS $JAVA_OPTS_APPEND $CATALINA_OPTS $ES_JAVA_OPTS" in
    *-XX:-UseBASE64Intrinsic[s]*) mit=1;;
  esac
  cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\0' ' ' | grep -q -- '-XX:-UseBASE64Intrinsic[s]' && mit=1
  echo "javamit=$mit"
fi
[ -r /opt/keycloak/version.txt ] && echo "keycloak=$(head -1 /opt/keycloak/version.txt)"

RBIN=$(find_bin ruby /usr/local/bin/ruby /opt/gitlab/embedded/bin/ruby /opt/bitnami/ruby/bin/ruby) || RBIN=$(proc_bin '*/bin/ruby*')
[ -n "$RBIN" ] && { echo "rubybin=$RBIN"; echo "rubyv=$("$RBIN" -v 2>/dev/null | head -1)"; }

command -v node >/dev/null 2>&1 && echo "node=$(node -v 2>/dev/null)"
command -v bun  >/dev/null 2>&1 && echo "bun=$(bun -v 2>/dev/null)"
for p in python3 python; do
  command -v $p >/dev/null 2>&1 && {
    echo "pybrotli=$($p -c 'import brotli;print(getattr(brotli,"__version__",""))' 2>/dev/null)"
    echo "pybrotlicffi=$($p -c 'import brotlicffi;print(brotlicffi.__version__)' 2>/dev/null)"
    break; }
done
MY=$(find_bin mysqld /usr/sbin/mysqld) && echo "mysqlv=$($MY --version 2>/dev/null | head -1)"

command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${db:Status-Abbrev}${Package}=${Version}\n' 2>/dev/null \
  | grep '^ii ' | cut -c4- \
  | grep -E '^(php[0-9.]*-common|nginx(-common|-core|-full|-light|-extras)?|ruby[0-9.]*|openjdk-[0-9]+-(jre|jdk)(-headless)?|libbrotli1|nodejs)=' \
  | sed 's/^/pkg=deb /'
command -v apk >/dev/null 2>&1 && apk info -v 2>/dev/null \
  | grep -E '^(php[0-9]*-common|nginx|ruby|openjdk[0-9]+(-jre)?(-headless)?|brotli-libs|nodejs(-current)?)-[0-9]' \
  | sed -E 's/^(.*)-([0-9][^-]*-r[0-9]+)$/pkg=apk \1=\2/'
command -v rpm >/dev/null 2>&1 && rpm -qa --qf '%{NAME}=%{VERSION}-%{RELEASE}\n' 2>/dev/null \
  | grep -E '^(php-common|nginx(-core)?|ruby(-libs)?|java-[0-9]+-openjdk(-headless)?|brotli|libbrotli|nodejs)=' \
  | sed 's/^/pkg=rpm /'
true
"""


def run(cmd, timeout=30, stdin=None):
    return subprocess.run(cmd, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          universal_newlines=True, timeout=timeout)


def find_pkg(pkgs, pattern):
    for mgr, name, ver in pkgs:
        if re.match(pattern + r"$", name):
            return mgr, name, ver
    return None


def distro_downgrade(st, d, binpath, pkg):
    """Distro-Pakete koennen Fixes backporten -> AFFECTED/EOL nur als REVIEW melden."""
    if pkg and not binpath.startswith(("/usr/local/", "/opt/")) and st in (AFFECTED, EOL):
        return REVIEW, "Distro-Paket %s %s=%s -> Backport im Distro-Tracker pruefen (%s)" % (pkg + (d,))
    return st, d


def published_ports(obj):
    out = []
    ports = ((obj.get("NetworkSettings") or {}).get("Ports")) or {}
    for cport, binds in sorted(ports.items()):
        for b in binds or []:
            ip = b.get("HostIp") or "0.0.0.0"
            if ip == "::":
                continue
            out.append("%s:%s->%s" % (ip, b.get("HostPort"), cport))
    return out


def probe_container(u, docker_bin, cid, image, obj):
    advs_none = []
    try:
        p = run([docker_bin, "exec", "-i", cid, "sh"], timeout=90, stdin=PROBE)
    except subprocess.TimeoutExpired:
        u.add("Container", image, REVIEW, "Probe Timeout -> manuell pruefen", advs_none, file=image)
        return
    if "os=" not in p.stdout:
        # distroless o.ae.: Image-Env (PHP_VERSION, NGINX_VERSION ...) und Image-Tag bewerten
        hit = False
        for kvp in ((obj.get("Config") or {}).get("Env")) or []:
            k, _, val = kvp.partition("=")
            ver = version_token(val) if k in VERSION_VARS else None
            if ver:
                comp, fn = VERSION_VARS[k]
                st, d, a = fn(ver)
                u.add(comp, ver, st, "kein sh im Container, Image-Env %s · %s" % (k, d), a, file=image)
                hit = True
        if not hit:
            for comp, ver, st, d, a in eval_image(image):
                u.add(comp, ver, st, "kein sh im Container, nur Image-Tag bewertet · " + d, a, file=image)
                hit = True
        if not hit:
            u.add("Container", image, INFO, "kein sh im Container, keine Runtime erkennbar -> manuell pruefen",
                  advs_none, file=image)
        return

    kv, pkgs = {}, []
    for line in p.stdout.splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        if k == "pkg":
            m = re.match(r"(\w+) ([^=]+)=(.*)$", v)
            if m:
                pkgs.append(m.groups())
        else:
            kv[k.strip()] = v.strip()
    osname = kv.get("os", "")
    src = "%s%s" % (image, (" (%s)" % osname) if osname else "")

    # PHP
    if kv.get("phpbin"):
        phpv = kv.get("phpv", "")
        m = re.search(r"PHP\s+(\d+\.\d+\.\d+)", phpv)
        if not m:
            u.add("PHP", "?", REVIEW, "%s -v lieferte keine Version (%s) -> manuell pruefen"
                  % (kv["phpbin"], phpv or "leer"), ["php2shell", "php-nov"], file=src)
        else:
            st, d, a = eval_php(m.group(1), exact=True)
            st, d = distro_downgrade(st, d, kv["phpbin"], find_pkg(pkgs, r"php[\d.]*-common"))
            u.add("PHP", m.group(1), st, '%s · %s -v: "%s"' % (d, kv["phpbin"], phpv), a, file=src)

    # NGINX
    if kv.get("nginxbin"):
        m = re.search(r"(nginx|openresty)/(\d+\.\d+\.\d+)", kv.get("nginxv", ""))
        if not m:
            u.add("NGINX", "?", REVIEW, "%s -v lieferte keine Version (%s) -> manuell pruefen"
                  % (kv["nginxbin"], kv.get("nginxv") or "leer"), ["nginx-nov"], file=src)
        else:
            st, d, a = eval_nginx(m.group(2), exact=True)
            comp = "NGINX"
            if m.group(1) == "openresty":
                comp = "NGINX (OpenResty)"
                if st in (AFFECTED, EOL):
                    st, d = REVIEW, "OpenResty-Core %s, eigener Release-Zyklus -> OpenResty-Advisory pruefen (%s)" % (m.group(2), d)
            st, d = distro_downgrade(st, d, kv["nginxbin"], find_pkg(pkgs, r"nginx(-common|-core|-full|-light|-extras)?"))
            feats = [x for x in kv.get("nginxfeat", "").split() if x in ("http2", "http3", "mail")]
            extra = {}
            if st != OK:
                if feats:
                    d += "  [!] aktiv: " + ", ".join(feats)
                    extra["exposed"] = True
                elif "nginxfeat" in kv:
                    d += "  (kein http2/http3/mail in Konfig gefunden)"
            u.add(comp, m.group(2), st, d, a, file=src, **extra)

    # Java
    if kv.get("javabin"):
        javav = kv.get("javav", "")
        m = re.search(r'version "([^"]+)"', javav)
        kc = (" · " + kv["keycloak"]) if kv.get("keycloak") else ""
        if not m:
            u.add("Java", "?", REVIEW, "%s -version lieferte keine Version -> manuell pruefen%s"
                  % (kv["javabin"], kc), ["java4shell"], file=src)
        else:
            st, d, a = eval_java(m.group(1), exact=True)
            extra = {}
            if st in (AFFECTED, EOL):
                arch = kv.get("arch", "?")
                if arch not in ("x86_64", "amd64"):
                    st, d = INFO, ("ungepatchte Version, aber Architektur %s statt x86-64 -> hier nicht ausnutzbar; "
                                   "Image fuer x86-Deployments trotzdem aktualisieren (%s)" % (arch, d))
                elif kv.get("avx") != "1":
                    st, d = INFO, ("ungepatchte Version, CPU ohne avx512vbmi -> auf diesem Host nicht ausnutzbar; "
                                   "trotzdem aktualisieren (%s)" % d)
                elif kv.get("javamit") == "1":
                    st, d = REVIEW, "Mitigation -XX:-UseBASE64Intrinsics aktiv, Patch steht aus (%s)" % d
                else:
                    st2, d2 = distro_downgrade(st, d, kv["javabin"],
                                               find_pkg(pkgs, r"(openjdk-?\d+.*|java-\d+-openjdk.*)"))
                    st, d = st2, d2 + "  [!] x86-64 mit avx512vbmi, keine Mitigation"
                    extra["exposed"] = True
            comp = "Java (keycloak)" if kc else "Java"
            if "Java(TM)" in javav and st == OK:
                st, d, a = REVIEW, "Oracle Java SE -> Oracle CPU Nov 2026 pruefen (%s)" % d, ["oracle-cpu"]
            u.add(comp, m.group(1), st, "%s · %s%s" % (d, kv["javabin"], kc), a, file=src, **extra)

    # Ruby
    if kv.get("rubybin"):
        rubyv = kv.get("rubyv", "")
        m = re.match(r"ruby (\d+\.\d+\.\d+)", rubyv)
        if m:
            st, d, a = eval_ruby(m.group(1), exact=True)
            st, d = distro_downgrade(st, d, kv["rubybin"], find_pkg(pkgs, r"ruby[\d.]*|ruby-libs"))
            u.add("Ruby", m.group(1), st, '%s · %s -v: "%s"' % (d, kv["rubybin"], rubyv[:40]), a, file=src)
        elif not rubyv.startswith(("jruby", "truffleruby")):
            u.add("Ruby", "?", REVIEW, "%s -v lieferte keine Version -> manuell pruefen" % kv["rubybin"],
                  ["ruby2shell"], file=src)

    # Node / Bun / Brotli
    if kv.get("node"):
        st, d, a = eval_node(kv["node"], exact=True)
        npkg = find_pkg(pkgs, r"nodejs(-current)?")
        if npkg and "nodesource" not in npkg[2]:   # NodeSource liefert Upstream-Versionen, keine Backports
            st, d = distro_downgrade(st, d, "/usr/bin/node", npkg)
        u.add("Node.js", kv["node"].lstrip("v"), st, d, a, file=src)
    if kv.get("bun"):
        st, d, a = eval_bun(kv["bun"])
        u.add("Bun", kv["bun"], st, d, a, file=src)
    if kv.get("pybrotli"):
        st, d, a = eval_brotli(kv["pybrotli"])
        u.add("Python Brotli", kv["pybrotli"], st, d, a, file=src)
    if kv.get("pybrotlicffi"):
        st, d, a = eval_brotli(kv["pybrotlicffi"])
        u.add("brotlicffi", kv["pybrotlicffi"], st, d, a, file=src)
    for mgr, name, ver in pkgs:
        if name == "libbrotli1":
            st, d, a = eval_deb_brotli(ver)
            u.add("libbrotli1 (deb)", ver, st, d, a, file=src)
        elif name in ("brotli-libs", "brotli", "libbrotli"):
            st, d, a = eval_brotli(re.split(r"[-_]", ver)[0])
            if mgr == "rpm" and st == AFFECTED:
                st, d = REVIEW, "RPM-Paket %s -> Backport im Distro-Tracker pruefen (%s)" % (ver, d)
            u.add("%s (%s)" % (name, mgr), ver, st, d, a, file=src)

    # Oracle
    mysqlv = kv.get("mysqlv", "")
    m = re.search(r"Ver (\d+\.\d+\.\d+)", mysqlv)
    if m and "MariaDB" not in mysqlv:
        u.add("MySQL", m.group(1), REVIEW,
              "Oracle CPU Nov 2026 -> MySQL-Fixstand im Oracle-Patch-Dokument pruefen", ["oracle-cpu"], file=src)
    for comp, ver, st, d, a in eval_image(image):
        if st == REVIEW and comp != "MySQL":
            u.add(comp, ver, st, d, a, file=src)


def docker_runtime(docker_bin="docker"):
    """-> (units, compose_dirs) oder (None, []) wenn docker nicht verfuegbar"""
    try:
        r = run([docker_bin, "ps", "-q", "--no-trunc"])
    except (OSError, subprocess.TimeoutExpired) as e:
        sys.stderr.write("docker nicht verfuegbar, Laufzeit-Analyse uebersprungen: %s\n" % e)
        return None, []
    if r.returncode != 0:
        sys.stderr.write("docker ps fehlgeschlagen, Laufzeit-Analyse uebersprungen: %s\n" % r.stderr.strip())
        return None, []
    ids = r.stdout.split()
    units, dirs = [], []
    if not ids:
        return units, dirs
    try:
        objs = json.loads(run([docker_bin, "inspect"] + ids, timeout=60).stdout or "[]")
    except (ValueError, subprocess.TimeoutExpired):
        objs = []
    for obj in objs:
        cfg = obj.get("Config") or {}
        name = (obj.get("Name") or obj.get("Id", "?")).lstrip("/")
        image = cfg.get("Image") or "?"
        wdir = (cfg.get("Labels") or {}).get("com.docker.compose.project.working_dir", "")
        ports = published_ports(obj)
        u = Unit(name, None, kind="container")
        u.image = " · ".join(x for x in (image, wdir, ("Ports: " + ", ".join(ports)) if ports else "") if x)
        probe_container(u, docker_bin, obj.get("Id", name), image, obj)
        for f in u.findings:
            f["image"], f["compose_dir"], f["ports"] = image, wdir, ports
        units.append(u)
        if wdir and wdir not in dirs:
            dirs.append(wdir)
    units.sort(key=lambda x: x.name)
    return units, dirs


# --------------------------------------------------------------------------- #
# Ausgabe
# --------------------------------------------------------------------------- #

COLORS = {AFFECTED: "\033[1;31m", EOL: "\033[1;35m", UNPINNED: "\033[33m",
          REVIEW: "\033[36m", INFO: "\033[2m", OK: "\033[32m"}
RESET = "\033[0m"
BOLD = "\033[1m"


def advisory_summary(groups):
    """-> {key: {"affected": [units], "open": n}} ueber alle Findings"""
    out = {k: {"affected": [], "open": 0} for k in ADV_ORDER}
    for _, units in groups:
        for u in units:
            for f in u.findings:
                for a in f["advisories"]:
                    if f["status"] in (AFFECTED, EOL):
                        if u.name not in out[a]["affected"]:
                            out[a]["affected"].append(u.name)
                    elif f["status"] in (UNPINNED, REVIEW):
                        out[a]["open"] += 1
    return out


def print_advisories(color=False, summary=None):
    def c(s, code):
        return (code + s + RESET) if color else s
    for k in ADV_ORDER:
        a = ADVISORIES[k]
        print("  %s %-11s %s  (%s)" % (a["prio"], c(a["short"], BOLD), a["ids"], a["date"]))
        if summary is None:
            print("      %s" % a["title"])
            print("      Fix: %s" % a["fix"])
            if a["note"]:
                print("      Hinweis: %s" % a["note"])
            print("      %s" % a["url"])
        else:
            s = summary[k]
            if s["affected"]:
                hit = c("BETROFFEN: " + ", ".join(sorted(s["affected"])), COLORS[AFFECTED])
            else:
                hit = c("kein bestaetigter Treffer", COLORS[OK])
            print("      %s%s" % (hit, ("  ·  %d x UNPINNED/REVIEW offen" % s["open"]) if s["open"] else ""))
            print("      Fix: %s" % a["fix"])


def render(groups, verbose, color):
    def c(s, code):
        return (code + s + RESET) if color else s

    shown_status = set(ORDER) if verbose else set(ORDER) - {OK}
    total = {s: 0 for s in ORDER}
    hit_units = []
    n_units = 0
    for title, units in groups:
        if not units:
            continue
        print(c("\n== %s ==" % title, BOLD))
        for u in units:
            n_units += 1
            for f in u.findings:
                total[f["status"]] += 1
            fs = sorted((f for f in u.findings if f["status"] in shown_status),
                        key=lambda f: (ORDER[f["status"]], f["component"]))
            w = u.worst()
            if w in (AFFECTED, EOL):
                hit_units.append(u.name)
            if not fs:
                if verbose:
                    print("  %s  %s%s" % (c("%-9s" % "CLEAN", COLORS[OK]), u.name,
                                          ("  [%s]" % u.image) if u.image else ""))
                continue
            print("\n  " + c(u.name + (("  [%s]" % u.image) if u.image else ""), BOLD))
            for f in fs:
                comp = "%s %s" % (f["component"], f["version"])
                loc = f["file"] + (":%s" % f["line"] if f["line"] else "")
                tags = "+".join(ADVISORIES[a]["short"] for a in f["advisories"])
                detail = ("%s · " % tags if tags and f["status"] != OK else "") + f["detail"]
                if u.kind == "container":
                    print("    %s  %-28s %s" % (c("%-9s" % f["status"], COLORS[f["status"]]), comp[:28], detail))
                else:
                    print("    %s  %-28s %-32s %s" % (c("%-9s" % f["status"], COLORS[f["status"]]),
                                                       comp[:28], loc[:32], detail))
    print(c("\n== Advisories (Regelstand %s) ==" % RULES_DATE, BOLD))
    print_advisories(color, advisory_summary(groups))
    print(c("\n== Zusammenfassung ==", BOLD))
    parts = ["%s %d" % (c(s, COLORS[s]), total[s]) for s in (AFFECTED, EOL, UNPINNED, REVIEW, INFO) if total[s]]
    print("  Geprueft: %d Repos/Container   %s" % (n_units, "   ".join(parts) if parts else "keine Befunde"))
    if hit_units:
        print("  Patchen: " + ", ".join(sorted(set(hit_units))))
    print("  Legende: AFFECTED=verwundbare Version  EOL=kein Fix verfuegbar  UNPINNED=floating, verifizieren"
          "  REVIEW=manuell pruefen  INFO=Hinweis, kein Handlungsdruck")
    return total


def main():
    ap = argparse.ArgumentParser(
        description="Scanner fuer aktuelle Runtime-Luecken (PHP, Node/Brotli, NGINX, Java/Keycloak, Ruby, Oracle) "
                    "in Repos, Compose-Projekten und laufenden Containern. Regelstand %s." % RULES_DATE)
    ap.add_argument("paths", nargs="*", help="Roots (Unterordner = Repos/Container) oder einzelnes Repo. "
                                             "Default: %s" % ", ".join(DEFAULT_ROOTS))
    ap.add_argument("--no-docker", action="store_true", help="laufende Container nicht pruefen")
    ap.add_argument("--docker", action="store_true", help="ohne Pfade: ausschliesslich laufende Container "
                                                          "pruefen, kein Dateisystemscan")
    ap.add_argument("--docker-bin", default="docker", help="z.B. 'podman'")
    ap.add_argument("--deep", action="store_true", help="auch node_modules/, vendor/, .venv/ durchsuchen")
    ap.add_argument("--max-depth", type=int, default=8, help="max. Verzeichnistiefe pro Repo (Default 8)")
    ap.add_argument("-v", "--verbose", action="store_true", help="auch OK-Befunde und saubere Repos zeigen")
    ap.add_argument("--json", action="store_true", help="JSON auf stdout")
    ap.add_argument("--advisories", action="store_true", help="hinterlegte Advisories anzeigen und beenden")
    ap.add_argument("--no-color", action="store_true")
    a = ap.parse_args()

    color = sys.stdout.isatty() and not a.no_color and os.environ.get("NO_COLOR") is None
    if a.advisories:
        print("Hinterlegte Advisories, Regelstand %s:\n" % RULES_DATE)
        print_advisories(color)
        return 0

    if a.docker and not a.paths:
        roots = []
    else:
        roots = a.paths or [r for r in DEFAULT_ROOTS if os.path.isdir(os.path.expanduser(r))]
    if not roots and a.no_docker:
        ap.error("keine Pfade angegeben und keine Default-Roots gefunden")

    groups = []
    scanned = []
    for root in roots:
        units = units_for_root(root)
        if not units:
            sys.stderr.write("uebersprungen (kein Verzeichnis oder leer): %s\n" % root)
        for u in units:
            scan_unit(u, a.deep, a.max_depth)
            scanned.append(u.path)
        groups.append((os.path.abspath(os.path.expanduser(root)), units))

    containers = None
    if not a.no_docker:
        containers, dirs = docker_runtime(a.docker_bin)
        extra = []
        for d in (dirs if roots else []):   # --docker allein: kein Dateisystemscan
            d = os.path.abspath(d)
            if os.path.isdir(d) and not any(d == s or d.startswith(s.rstrip(os.sep) + os.sep) for s in scanned):
                u = Unit(os.path.basename(d) or d, d)
                scan_unit(u, a.deep, a.max_depth)
                extra.append(u)
        if extra:
            groups.append(("Compose-Projekte laufender Container (ausserhalb der Roots)", extra))
        if containers is not None:
            groups.append(("Laufende Container (Runtime)", containers))

    allf = [f for _, us in groups for u in us for f in u.findings]
    if a.json:
        summ = advisory_summary(groups)
        print(json.dumps({
            "generated": datetime.now().isoformat(timespec="seconds"),
            "rules_updated": RULES_DATE,
            "containers": None if containers is None else len(containers),
            "summary": {s: sum(1 for f in allf if f["status"] == s) for s in ORDER},
            "advisories": {k: dict(ADVISORIES[k], affected_units=sorted(summ[k]["affected"]),
                                   open_checks=summ[k]["open"]) for k in ADV_ORDER},
            "findings": allf,
        }, indent=2, ensure_ascii=False))
        total = {s: sum(1 for f in allf if f["status"] == s) for s in ORDER}
    else:
        print("vuln-scanner | Regelstand %s | %s" % (RULES_DATE, datetime.now().strftime("%d.%m.%Y %H:%M")))
        total = render(groups, a.verbose, color)

    if total[AFFECTED] or total[EOL]:
        return 2
    if total[UNPINNED] or total[REVIEW]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
