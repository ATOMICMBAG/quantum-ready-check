# quantum-ready-check

**Ist Ihr Server bereit für die Quanten-Zukunft? Finden Sie es in 60 Sekunden heraus, in einfachen Worten und ohne Angst.**

`quantum-ready-check` (Kurzbefehl: `pq-check`) prüft einen Server und sagt Ihnen, ob er schon **hybriden Post-Quanten-Schlüsselaustausch** nutzt, für das Web (TLS, Port 443) und für die Fernanmeldung (SSH, Port 22). Danach zeigt es, was Sie als Nächstes tun können.

Nur die Python-Standardbibliothek. Keine Abhängigkeiten. Keine Web-Version. Keine Telemetrie.

[English version: README.md](README.md)

```text
$ quantum-ready-check cloudflare.com --lang de

== TLS-Schlüsselaustausch (Web, Port 443) ==  [OK]

Was wir gefunden haben
  Dieser Server nutzt hybriden Post-Quanten-Schlüsselaustausch (X25519MLKEM768) und bevorzugt ihn.

Was das bedeutet
  Hier laufen zwei Methoden für den Schlüsselaustausch gemeinsam. Wird eine davon eines Tages
  gebrochen, schützt die andere die Verbindung weiter.

Was Sie tun können
  Im Moment ist nichts nötig. Halten Sie Ihre Software aktuell.
  ...
Zusammenfassung: TLS: OK, SSH: NICHT ERREICHBAR
```

*(Echte Ausgabe, gekürzt. SSH ist hier "NICHT ERREICHBAR", weil diese Seite SSH nicht öffentlich anbietet. Das ist normal.)*

## Muss ich mir Sorgen machen?

**Nein.** Es gibt heute keinen praktischen Angriff auf die Verschlüsselung im Web, und Fachleute sehen keine unmittelbare Gefahr. Dieses Werkzeug will Ihnen keine Angst machen. Es zeigt nur, wo Sie stehen.

Warum gibt es Nachrichten dazu? Ein zukünftiger Quantencomputer könnte manche heutigen Verfahren für den Schlüsselaustausch brechen. Jemand könnte verschlüsselten Datenverkehr schon heute aufzeichnen und ihn erst in Jahren zu öffnen versuchen ("harvest now, decrypt later"). Zur Vorbereitung bekommen Server neben dem klassischen Verfahren ein zweites, quantenresistentes. Das heißt **hybrid**. Am 2. Dezember 2026 hat die NSA die Betreiber von Systemen der nationalen Sicherheit aufgefordert, diesen Umstieg zu beschleunigen.

Der ruhige Rat für normale Server-Betreiber: **Schalten Sie hybriden Schlüsselaustausch ein, sobald Ihre Software ihn unterstützt, und halten Sie die Software aktuell.**

Mehr in einfachen Worten (englisch): [What the NSA post-quantum warning says, and what it does not say](https://mbclaude.maazi.de/post/nsa-post-quantum-warning-what-it-says-and-what-it-does-not).

## In 60 Sekunden ausprobieren

Sie brauchen **Python 3.9 oder neuer**. Prüfen Sie, ob es installiert ist:

| System | Befehl |
|---|---|
| Windows (PowerShell) | `py --version` |
| macOS / Linux | `python3 --version` |

Sehen Sie `Python 3.9` oder höher, kann es losgehen. Sonst installieren Sie Python von [python.org](https://www.python.org/downloads/).

Wählen Sie **einen** Weg. Der sichere erste Test ist immer `cloudflare.com`.

**a) Mit pipx installieren (empfohlen)**

```text
pipx install git+https://github.com/ATOMICMBAG/quantum-ready-check
quantum-ready-check cloudflare.com --lang de
```

*(Ein Paket auf PyPI ist geplant, aber noch nicht veröffentlicht. Bis dahin installieren Sie von GitHub wie gezeigt.)*

**b) Eine Datei herunterladen und starten.** Laden Sie [`quantum_ready_check.py`](quantum_ready_check.py) herunter:

```text
# Windows
py quantum_ready_check.py cloudflare.com --lang de

# macOS / Linux
python3 quantum_ready_check.py cloudflare.com --lang de
```

**c) Aus dem geklonten Repository**

```text
git clone https://github.com/ATOMICMBAG/quantum-ready-check
cd quantum-ready-check
python3 -m pip install .
quantum-ready-check cloudflare.com --lang de
```

Danach testen Sie Ihren eigenen Server:

```text
quantum-ready-check example.org --lang de
quantum-ready-check example.org --ssh-port 2022   # SSH auf einem anderen Port
quantum-ready-check example.org --explain         # kurzes Glossar dazu
quantum-ready-check example.org --json            # maschinenlesbar
```

Die Ausgabe ist automatisch deutsch, wenn die Umgebungsvariable `LANG` mit `de` beginnt. Sonst nutzen Sie `--lang de`.

## So lesen Sie das Ergebnis

| Wort | Status in JSON | Bedeutung |
|---|---|---|
| **OK** | `pq_hybrid_negotiated` | Der Server nutzt (TLS) oder nennt zuerst (SSH) eine hybride Post-Quanten-Methode. |
| **OK** | `pq_hybrid_supported` | Der Server kann es, aber es ist in unserem Test nicht seine erste Wahl. Nichts Dringendes. |
| **NOCH NICHT** | `not_supported` | Der Server nutzt (noch) keinen hybriden Schlüsselaustausch. Das ist heute üblich und kein Notfall. |
| **NICHT ERREICHBAR** | `unreachable` | Wir konnten keine Verbindung aufbauen, also wurde nichts getestet. Das sagt nichts über die Sicherheit. |
| **FEHLER** | `error` | Das Werkzeug konnte keine klare Antwort lesen. Der Grund wird angezeigt. Das sagt nichts über den Server. |

Jedes Ergebnis hat drei Teile: **Was wir gefunden haben**, **Was das bedeutet**, **Was Sie tun können**.

Exit-Codes (für Skripte): `0` = jede getestete Prüfung nutzt eine hybride Methode (ein nicht erreichbarer Port zählt nicht als Fehler), `1` = mindestens eine Prüfung nutzt sie noch nicht, `2` = Test nicht möglich (Name nicht gefunden, Netzwerkproblem, keine klare Antwort), `64` = falsche Bedienung, zum Beispiel ein ungültiges Ziel.

## Was kann ich tun?

Für alle gilt: **Software aktuell halten, Zwei-Faktor-Anmeldung nutzen, eindeutige Passwörter verwenden.**

- **Web (TLS) sagt NOCH NICHT.** Das Betriebssystem und seine OpenSSL-Version entscheiden. OpenSSL vor 3.5 kann keinen hybriden Schlüsselaustausch. Die saubere Lösung: eine Systemversion mit OpenSSL 3.5 oder neuer, oder ein vorgeschalteter Dienst, der es kann (zum Beispiel ein CDN oder ein Reverse-Proxy mit neuerer TLS-Bibliothek). Der Webserver muss gegen OpenSSL 3.5 oder neuer gebaut sein.
- **nginx-Warnung.** Eine Härtungszeile wie `ssl_ecdh_curve X25519:secp384r1:prime256v1;` schaltet die hybride Gruppe unbemerkt ab. Nach einer Änderung nginx **neu starten**. Ein Reload lädt die TLS-Bibliothek nicht neu.
- **SSH sagt NOCH NICHT.** Aktualisieren Sie OpenSSH auf **9.9 oder neuer**, besser **10.0 oder neuer** (dort ist hybrid der Standard). Bei einem verwalteten Server fragen Sie Ihren Anbieter. Ist OpenSSH schon neu, prüfen Sie `KexAlgorithms` in der SSH-Server-Konfiguration.
- **Meine Seite liegt hinter Cloudflare.** Es gibt zwei Verbindungen: Besucher zu Cloudflare und Cloudflare zu Ihrem Server (Origin). Unser TLS-Ergebnis beschreibt die erste. Cloudflare schaltet den Post-Quanten-Schlüsselaustausch für Besucher automatisch ein, wenn TLS 1.3 aktiv ist. Zum Origin nutzt es ihn nur, wenn Ihr Origin ihn unterstützt. Ihr Origin kann also noch klassisch sein. Post-Quanten-Signaturen werden noch nicht verwendet.
- **NICHT ERREICHBAR.** Prüfen Sie Name, Port und Firewall. Für andere Ports nutzen Sie `--tls-port` oder `--ssh-port`.

### Welche Systeme können es?

Nur als Hintergrund, keine Pflicht. Details der Distributionen ändern sich, prüfen Sie Ihre eigene Version.

| System | OpenSSL | Hybride TLS-Gruppe |
|---|---|---|
| Ubuntu 24.04 LTS | 3.0.13 | Nein. OpenSSL 3.0 kann es nicht. |
| Debian 12 "bookworm" | 3.0.x | Nein. OpenSSL 3.0 kann es nicht. |
| Ubuntu 26.04 LTS | 3.5.x | Ja, in der Standard-Gruppenliste von OpenSSL 3.5. |
| Debian 13 "trixie" | 3.5.x | Ja, in der Standard-Gruppenliste von OpenSSL 3.5. |
| RHEL 10 | 3.5.x | Ja. Details hängen vom Minor-Release und vom FIPS-Modus ab. |

Ein Webserver kann die Standardliste in seinen eigenen Einstellungen überschreiben (siehe nginx-Warnung). Stand der Prüfung: 4. Dezember 2026. Quellen in der [englischen README](README.md#facts-and-sources).

## Ist es sicher, das auszuführen?

`quantum-ready-check` **startet nur einen Verbindungsaufbau und liest das Angebot des Servers. Es meldet sich nicht an, sendet keine Passwörter, ändert nichts und scannt keine Ports.**

Was es an den einen Server sendet, den Sie nennen:
- **TLS:** ein paar kleine TLS-"Hello"-Nachrichten, die eine oder zwei Gruppen anbieten. Es wird kein Schlüssel erzeugt und kein Verbindungsaufbau beendet. Dann ein normaler TLS-Verbindungsaufbau (zum Lesen von TLS-Version und Cipher; das Zertifikat wird **nicht** geprüft) und eine `HEAD /`-Anfrage über HTTPS (um zu sehen, ob Cloudflare davorsteht).
- **SSH:** Es liest das Banner und die Methodenliste, die jeder SSH-Server vor der Anmeldung sendet, schickt ein eigenes Banner `SSH-2.0-quantum-ready-check_<Version>` und schließt wieder. Im Log Ihres Servers kann eine vor der Anmeldung geschlossene Verbindung stehen. Das ist erwartet.

Was es **nicht** tut: keine Passwörter, keine Schlüssel, keine Dateien schreiben, keine Telemetrie, keine Verbindung zu anderen Hosts. Der Name wird einmal aufgelöst und alle Schritte nutzen diese eine IP-Adresse. Zeitlimit: 5 Sekunden pro Schritt, 20 Sekunden insgesamt.

Testen Sie nur Server, die Ihnen gehören oder die Sie testen dürfen.

Den Code können Sie lesen, er ist kurz: [`net.py`](src/quantum_ready_check/net.py), [`tls.py`](src/quantum_ready_check/tls.py), [`ssh.py`](src/quantum_ready_check/ssh.py), [`cdn.py`](src/quantum_ready_check/cdn.py), [`report.py`](src/quantum_ready_check/report.py). Die Methode steht in [docs/how-it-works.md](docs/how-it-works.md) (englisch).

## Was es nicht tut

- Es ist **kein Schwachstellen-Scanner**.
- Es prüft **keine Zertifikate** und **keine Signaturen**. Webzertifikate sind heute noch klassisch, und hybrider Schlüsselaustausch schützt nicht vor gefälschten Zertifikaten.
- Es prüft **nur** TLS und SSH auf den Ports, die Sie angeben. Keine Mailserver, keine VPNs.
- Es zeigt, was ein Server **diesem Client anbietet**. Bei TLS zeigt das nicht, was ein bestimmter Browser wählt. Bei SSH wird die Liste des Servers gelesen, nicht ein fertiger Schlüsselaustausch.
- Keine Listen oder Bereiche von Zielen.
- Es gibt **keine Web-Version**.

## JSON-Ausgabe

`--json` gibt genau ein JSON-Dokument aus. Das Schema steht in [docs/json-schema.json](docs/json-schema.json), ein Beispiel in der [englischen README](README.md#json-output). Übersprungene Prüfungen sind `null`. Die Status-Werte sind stabil, die Texte im JSON sind englisch.

## Häufige Fragen

**1. Soll ich Angst haben?** Nein. Es gibt keine unmittelbare Gefahr. Das Werkzeug hilft beim Planen.

**2. Mein Ergebnis sagt NOCH NICHT. Ist meine Seite unsicher?** Nein. Es heißt nur, dass Ihr Server die neue hybride Methode noch nicht nutzt. Die meisten Server tun das noch nicht. Das ist üblich und kein Notfall. Ihre Seite funktioniert wie bisher.

**3. Meine Seite liegt hinter Cloudflare. Was heißt das Ergebnis?** Das TLS-Ergebnis beschreibt die Verbindung von Besuchern zu Cloudflare. Ihr eigener Server kann noch klassisch sein.

**4. Warum sagt mein Server NICHT ERREICHBAR?** Der Port kann geschlossen oder durch eine Firewall gesperrt sein, oder der Dienst nutzt einen anderen Port. Viele Webhoster bieten SSH nicht öffentlich an. Dann ist SSH oft NICHT ERREICHBAR. Das ist normal.

**5. Kann ich meinen Router oder Heimserver testen?** Ja. Private Adressen wie `192.168.1.1` sind erlaubt. Das Werkzeug weist darauf hin. Starten Sie es im selben Netz. Öffnen Sie Ihren Router nicht ins Internet, nur um ihn zu testen.

**6. Heißt OK, mein Server ist "quantensicher"?** Nein, dieses Wort benutzen wir nie. OK heißt: Der Server nutzt heute hybriden Post-Quanten-**Schlüsselaustausch**. Signaturen und Zertifikate sind ein eigenes Thema und noch klassisch. Das Werkzeug prüft sie nicht.

**7. Mein Browser zeigt etwas anderes.** Bei TLS prüfen wir, ob der Server die hybride Gruppe annimmt, wenn sie angeboten wird. Ein Browser kann andere Gruppen in anderer Reihenfolge anbieten. Das Ergebnis ist ein guter Hinweis, kein Versprechen für jeden Client.

**8. SSH zeigt `sntrup761x25519-sha512`, nicht ML-KEM. Ist das schlecht?** Nein. Beides sind hybride Methoden. `sntrup761x25519-sha512` gibt es in OpenSSH seit 9.0, `mlkem768x25519-sha256` seit 9.9, und seit 10.0 ist es der Standard.

**9. Was heißt FEHLER?** Das Werkzeug konnte keine klare Antwort lesen. Der Grund steht dabei. Versuchen Sie es später noch einmal, und wenn es bleibt, eröffnen Sie ein Issue mit der `--debug`-Ausgabe (ohne Geheimnisse).

**10. Darf ich jeden Server testen?** Nur Server, die Ihnen gehören oder die Sie testen dürfen.

## Mitmachen, Sicherheitsmeldungen, Lizenz

- Ideen und Fehlerberichte sind willkommen: [CONTRIBUTING.md](CONTRIBUTING.md).
- Sicherheitsprobleme bitte privat melden: [SECURITY.md](SECURITY.md).
- Änderungen: [CHANGELOG.md](CHANGELOG.md).
- Lizenz: [MIT](LICENSE).
