/**
 * gitleaks' generic-api-key rule fires on any high-entropy value assigned to a name that
 * contains "key". Code that gives records a stable id (`key: '<uuid>'`) therefore produces many
 * reports that are probably not credentials. This recognises that shape so reports can list
 * those findings together and after the others.
 *
 * It is a label and nothing more. It must never suppress a finding, lower its severity or stop
 * it failing a build: `new MapsClient({ key: '<uuid>' })` has exactly the same shape and is a
 * real credential. tests/planted/cases.mjs holds that case.
 */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const FIELD = /(?:^|[^\w$-])([A-Za-z_$][\w$-]*)["'`]?\]?\s*(?::|=)\s*["'`]?$/;
const FILE_OK = /\.(?:[cm]?[jt]sx?|py|java|cs|go|rb|php|json|md|sql)$/i;
const CONFIG_FILE = /(?:^|\/)(?:\.[^/]*|[^/]*(?:settings|config|secret|credential|environment)[^/]*)$/i;
const CREDENTIAL_WORDS = /api[-_ ]?key|secret|token|credential|passw|authoriz|bearer|x-api|(?:subscription|instrumentation|license|access|private|account)[-_ ]?key/i;
const CONTEXT = 200;

/** `readText()` returns the file's content, or null. True when the value has the shape of a record id. */
export function looksLikeRecordId({ ruleId, file, match, secret, readText }) {
  if (ruleId !== 'generic-api-key' || !UUID.test(secret || '')) return false;
  if (!FILE_OK.test(file) || CONFIG_FILE.test(file)) return false;
  const at = String(match || '').indexOf(secret);
  const field = at < 0 ? null : match.slice(0, at).match(FIELD)?.[1];
  if (field !== 'key') return false;

  // Every place the value appears must look harmless: the same id may also be used as a credential.
  const text = readText() || '';
  const uses = occurrences(text, secret);
  if (!uses.length) return false; // no context to judge by
  return uses.every((i) => !CREDENTIAL_WORDS.test(
    `${text.slice(Math.max(0, i - CONTEXT), i)} ${text.slice(i + secret.length, i + secret.length + CONTEXT)}`));
}

function occurrences(text, value) {
  const out = [];
  for (let i = text.indexOf(value); i >= 0; i = text.indexOf(value, i + value.length)) out.push(i);
  return out;
}
