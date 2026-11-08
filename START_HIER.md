# SSA — EINFACHES COPY-PASTE-PAKET

**Projekt:** Security Assessment Assistant für Jira Cloud, Projekt `APSE`, Beispiel `APSE-6094`.
**Ziel:** Ein einziger Copilot-Studio-Assistent unterstützt den Security Analysten; Entscheidungen bleiben beim Menschen.
**Wichtig:** Diese Dateien sind **Vorlagen**. Kein Jira-Connector oder Unternehmens-Policy-Dokument wurde angeschlossen oder geprüft. Ersetze die `ERSETZEN_...`-Werte und teste erst in DEV.

## Was kommt wohin? (5 Minuten Orientierung)

| Datei / Ordner | Wo einfügen? | Was ist das? |
|---|---|---|
| `01_CopilotStudio/AGENT_ANWEISUNGEN.txt` | Copilot Studio → Agent → **Instructions / Anweisungen** | Übergreifende Regeln und Aufgaben des Agents |
| `02_Skills/*/SKILL.md` | Copilot Studio → **Build / Erstellen → Skills** | Sechs fachliche Verhaltensweisen; keine technischen Verbindungen |
| `03_PowerAutomate/PA01_...md` | Power Automate → Cloud-Flow **automatisiert** | Neuen Jira-Security-Check erkennen und registrieren |
| `03_PowerAutomate/PA02_...md` | Copilot Studio → **Tools → Agent flow** bzw. Power Automate als Agent-Tool | Ticket über Link/Key lesen und Felder an Agent zurückgeben |
| `03_PowerAutomate/PA03_...md` | Später, **optional** | Bestätigte Antworten technisch kontrolliert nach Jira schreiben |
| `04_Setup/FELDMAPPING_VORLAGE.json` | Als Konfiguration im Lese-Flow/SharePoint-Datei, nach Ermittlung echter IDs | Welche Jira Custom Fields zu welchen Fragen/Antwortoptionen gehören |
| `04_Setup/TESTFAELLE.md` | Dein Testplan | Prüfen, ob alles sicher funktioniert |

## Bau-Reihenfolge (genau so)

1. **Copilot Studio:** Einen Agenten `Security Assessment Assistant` erstellen. Text aus `01_CopilotStudio/AGENT_ANWEISUNGEN.txt` vollständig in *Anweisungen* kopieren.
2. **Skills:** Die sechs `02_Skills/*/SKILL.md` anlegen/importieren (Anleitung unten). Noch keine Herstellerrecherche ohne freigegebene offizielle Domain aktivieren.
3. **Power Automate:** `PA02_JiraTicketLesen.md` zuerst bauen und `APSE-6094` lesen; damit echte Custom-Field-IDs erfassen.
4. **Mapping:** `04_Setup/FELDMAPPING_VORLAGE.json` mit echten Feldern, gültigen Optionen, Internal/External-Zuordnung befüllen. Fehlende Optionen nicht erfinden.
5. **Power Automate:** `PA01_AutoStart.md` bauen, sodass neue passende APSE-Tickets im SharePoint-Register angelegt werden. Manueller Start läuft über den Agenten und PA02.
6. **Agent-Tool anbinden:** Lese-Flow als Tool mit dem Agent verbinden und mit `Analysiere APSE-6094` testen.
7. **Fachliche Skills testen:** Vorschläge → Rückfrageentwürfe → Widerspruchsprüfung → STRIDE → Entscheidungsvorlage.
8. **Optional danach:** `PA03_BestaetigtNachJira.md` implementieren, wenn es einen nachweisbaren menschlichen Freigabeschritt und passende Jira-Schreibberechtigungen gibt.

## Copilot Studio: Welche Skills-Oberfläche sehe ich?

**A — „Skills → Upload a skill“** (GitHub-Copilot-Harness): Jede Datei `02_Skills/<name>/SKILL.md` **einzeln hochladen**. `name` und `description` stehen schon im YAML-Kopf. Diese Variante kann auch ZIP-Skillpakete importieren; einzelne Dateien reichen für unsere Skills.

**B — „Add skill → Generative“** (Customer-Conversation-Harness): Für jeden Skill den Namen und die Beschreibung aus dem YAML-Kopf übernehmen und **nur den Inhalt unter dem zweiten `---`** als Instructions einfügen. Kein Markdown-Ordner-Upload erforderlich.

**C — Keine Skills-Funktion sichtbar:** Der Agent ist anders konfiguriert oder die Funktion nicht verfügbar. **Nicht** `SKILL.md` als Fragebogen/Wissensquelle missverstehen. Dann zunächst Agent-Anweisungen und Lese-Tool einrichten, danach Skills via Topics/Generative Skills nach verfügbarer Oberfläche nachbauen.

Skill = Anleitung zur Analyse; **Tool/Flow = Zugriff auf Jira**. Skills lesen Jira nicht automatisch.

## Ganz wichtig: Arbeitsweise

- Jira `Internal_form` und `External_form` existieren schon als **Custom Fields**. Keine neuen Fragen erzeugen.
- Vorhandene Antworten lesen und verwenden, **nicht automatisch überschreiben**.
- Fehlt eine Antwort: Vorschlag erstellen, sonst **Rückfrage-ENTWURF** an den Antragsteller oder Vendor.
- Externe Herstellerfakten nur aus **verifizierten offiziellen Herstellerseiten** oder manuell im Jira-Ticket eingetragenen Vendor-Angaben. Letztere als Vendor-Aussage kennzeichnen.
- Erst Formulare, dann semantische Prüfung, dann STRIDE, dann begründete Empfehlung, dann menschliche Entscheidung.
- Keine Mails versenden, keine automatischen Jira-Freigaben, kein stilles Überschreiben, keine erfundenen Quellen.
- Prozesse (Autorisierung, Validierung, Schreibsperre) durch **Flow-Bedingungen/Berechtigungen** erzwingen, nicht nur durch Prompts.

## Was braucht deine IT/du vor dem ersten Test?

- Jira-Cloud-Connector/API Zugriff mit Leseberechtigung für Projekt `APSE`.
- Copilot-Studio-Umgebung, die Agent-Tools bzw. Agent-Flows unterstützt.
- Für PA01: eine SharePoint-Liste `SSA_Register` mit **Title = eindeutiger Jira-Key**, Textspalten `State` und `JiraUrl` (oder gleichwertige zentrale Ablage). Setze für `Title` möglichst **unique values**.
- Das echte Mapping von `Internal_form` und `External_form`, inklusive *Custom Field ID*, *Fragetext*, *Typ* und *zulässigen Jira-Optionen*. Die Vorlage zeigt nur Platzhalter.
- Verifizierte offizielle Vendor-Domains und Unternehmens-Policy-Regeln für spätere fachliche Tests.

**Definition von „fertig (MVP)“:** Ticket wird automatisch oder per Link erkannt, beide Formularbereiche werden gelesen, Antwortvorschläge/Rückfrageentwürfe erstellt, Widersprüche geprüft, STRIDE-Risiken vorgeschlagen und eine Entscheidungsübersicht erzeugt. Analyst trägt bestätigte Antworten und Entscheidung in Jira ein. **Nichts wird automatisch versendet oder freigegeben.**
