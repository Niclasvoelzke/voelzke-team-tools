/**
 * Völzke Team Tools – Lager-Suchverlauf
 * Schreibt jede Suche aus "Lager durchsuchen" als Zeile ins Tabellenblatt
 * "Suchverlauf": Zeitpunkt | Mitarbeiter | Suchbegriff | Treffer | Geöffnet
 *
 * Einrichtung (einmalig):
 * 1. Neues Google Sheet anlegen, z. B. "Lager Suchverlauf".
 * 2. Erweiterungen → Apps Script → diesen Code komplett einfügen → Speichern.
 * 3. Bereitstellen → Neue Bereitstellung → Typ "Web-App"
 *    Ausführen als: Ich · Zugriff: Jeder → Bereitstellen, Zugriff erlauben.
 * 4. Die Web-App-URL (endet auf /exec) in index_5.html bei
 *    SUCHVERLAUF_WEBHOOK_URL eintragen.
 * Nach späteren Code-Änderungen: Bereitstellung bearbeiten → "Neue Version".
 */
const SHEET_NAME = 'Suchverlauf';
const HEADER = ['Zeitpunkt', 'Mitarbeiter', 'Suchbegriff', 'Treffer', 'Geöffnet'];

function getSheet_() {
  const ss = SpreadsheetApp.getActiveSpreadsheet();
  let sh = ss.getSheetByName(SHEET_NAME);
  if (!sh) sh = ss.insertSheet(SHEET_NAME);
  if (sh.getLastRow() === 0) {
    sh.appendRow(HEADER);
    sh.setFrozenRows(1);
    sh.getRange(1, 1, 1, HEADER.length).setFontWeight('bold');
    sh.getRange('A:A').setNumberFormat('dd.MM.yyyy HH:mm:ss');
    sh.setColumnWidth(1, 150);
    sh.setColumnWidth(3, 260);
    sh.setColumnWidth(5, 220);
  }
  return sh;
}

function doPost(e) {
  const lock = LockService.getScriptLock();
  lock.waitLock(20000);
  try {
    const data = JSON.parse(e.postData.contents || '{}');
    const list = Array.isArray(data.eintraege) ? data.eintraege : [data];
    const rows = list
      .filter(x => x && x.suche)
      .map(x => [
        x.zeit ? new Date(x.zeit) : new Date(),
        String(x.mitarbeiter || ''),
        String(x.suche || '').slice(0, 200),
        x.treffer === undefined || x.treffer === null ? '' : Number(x.treffer),
        String(x.geoeffnet || '')
      ]);
    if (rows.length) {
      const sh = getSheet_();
      sh.getRange(sh.getLastRow() + 1, 1, rows.length, HEADER.length).setValues(rows);
    }
    return ContentService.createTextOutput('ok');
  } finally {
    lock.releaseLock();
  }
}

function doGet() {
  // Bewusst keine Daten nach außen – der Verlauf wird direkt im Sheet angesehen.
  return ContentService.createTextOutput('Lager-Suchverlauf aktiv');
}
