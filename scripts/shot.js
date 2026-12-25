// Screenshot the AgentTrap console. Usage: node scripts/shot.js <url> <out.png>
const { chromium } = require("playwright");
(async () => {
  const url = process.argv[2] || "http://127.0.0.1:18800/_at/";
  const out = process.argv[3] || "/tmp/agenttrap.png";
  const browser = await chromium.launch({ args: ["--no-sandbox", "--headless"] });
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 }, deviceScaleFactor: 2 });
  await page.goto(url, { waitUntil: "networkidle" });
  await page.waitForTimeout(2500); // let it poll the API
  // auto-select the top (riskiest) session so the detail panel is populated
  const row = await page.$("tr.sess");
  if (row) { await row.click(); await page.waitForTimeout(800); }
  await page.screenshot({ path: out, fullPage: true });
  await browser.close();
  console.log("wrote", out);
})();
