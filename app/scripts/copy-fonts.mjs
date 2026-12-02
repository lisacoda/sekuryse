// Copie les polices dans l'application : elles sont embarquées, donc aucun appel à internet.
import { copyFileSync, mkdirSync, existsSync, readdirSync } from "node:fs";
import { join } from "node:path";

const out = "ui/fonts";
mkdirSync(out, { recursive: true });
const wanted = [
  ["space-grotesk", [500, 700]],
  ["source-sans-3", [400, 600, 700]],
  ["abril-fatface", [400]],
];
let missing = 0;
for (const [name, weights] of wanted) {
  const dir = join("node_modules", "@fontsource", name, "files");
  const files = existsSync(dir) ? readdirSync(dir) : [];
  for (const w of weights) {
    const f = `${name}-latin-${w}-normal.woff2`;
    if (files.includes(f)) copyFileSync(join(dir, f), join(out, `${name}-${w}.woff2`));
    else {
      console.warn("Police manquante :", f);
      missing++;
    }
  }
}
if (missing) console.warn(`${missing} police(s) manquante(s) : l'application utilisera des polices de secours.`);
