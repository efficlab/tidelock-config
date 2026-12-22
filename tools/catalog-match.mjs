// Same model-id matching as the apps (PriceCatalog.model(forLogModel:)): longest prefix that ends on a separator,
// also trying the dashed->dotted spelling (`gpt-6-2-astra` -> `gpt-6.2-astra`). A suffix that is another version
// number (`claude-opus-5` + `-7`) is a different model, so it never matches; effort or date suffixes do.
function bestMatch(catalog, name) {
  let best = null;
  for (const model of catalog.models) {
    for (const raw of model.match) {
      const p = raw.toLowerCase();
      if (!name.startsWith(p)) continue;
      if (name.length > p.length && !'-_@:'.includes(name[p.length])) continue;
      if (/^-\d{1,2}(?:$|[-_@:])/.test(name.slice(p.length))) continue;
      if (!best || p.length > best.length) best = { model, length: p.length };
    }
  }
  return best;
}

export function matchModel(catalog, raw) {
  if (!raw) return null;
  let name = raw.trim().toLowerCase();
  const slash = name.lastIndexOf('/');
  if (slash >= 0) name = name.slice(slash + 1);
  const dotted = name.replace(/(?<=\d)-(?=\d)/g, '.');
  const hits = [bestMatch(catalog, name), dotted === name ? null : bestMatch(catalog, dotted)].filter(Boolean);
  hits.sort((a, b) => b.length - a.length);
  return hits[0]?.model ?? null;
}
