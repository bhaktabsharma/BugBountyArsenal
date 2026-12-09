"use strict";
const { load, tick } = require("./lib");
let fails = 0;
const ok = (c, m) => {
  if (!c) {
    fails++;
    console.log("FAIL", m);
  } else {
    console.log("ok  ", m);
  }
};

(async () => {
  const A = await load();
  await A.go("#/tool/pwresearch");
  await tick(30);
  const d = A.w.document;

  const tabs = [...d.querySelectorAll('.pwr-tab[role="tab"]')];
  ok(tabs.length === 7, "renders all 7 navigation tabs");
  ok(tabs[0].getAttribute("aria-selected") === "true", "Overview tab is active initially");

  // 1. Profile Builder
  tabs[1].click();
  await tick(20);
  ok(!!d.querySelector("#pwr-f-firstName"), "Profile Builder renders form fields");

  const alexBtn = [...d.querySelectorAll("#m button")].find((b) =>
    b.textContent.includes("Alex Rivera")
  );
  ok(!!alexBtn, "Fictional profile example button present");
  alexBtn.click();
  await tick(20);
  ok(d.querySelector("#pwr-f-firstName").value === "Alex", "Loads fictional profile firstName");
  ok(d.querySelector("#pwr-f-petName").value === "Milo", "Loads fictional profile petName");

  // Validation check
  const yrIn = d.querySelector("#pwr-f-birthYear");
  yrIn.value = "99";
  yrIn.dispatchEvent(new A.w.Event("input", { bubbles: true }));
  await tick(10);
  ok(/4-digit year/.test(d.querySelector("#pwr-err-birthYear").textContent), "Validates invalid birth year");
  yrIn.value = "1998";
  yrIn.dispatchEvent(new A.w.Event("input", { bubbles: true }));

  // 2. Pattern Analysis
  tabs[2].click();
  await tick(20);
  ok(d.querySelectorAll(".pwr-diagram").length >= 3, "Pattern Analysis renders abstract pattern diagrams");
  ok(/Predictability Risk Assessment/.test(d.querySelector("#m").textContent), "Pattern Analysis renders risk assessment");

  // 3. Password Analyzer
  tabs[3].click();
  await tick(20);
  const pwIn = d.querySelector("#pwr-pw-in");
  ok(!!pwIn, "Password Analyzer renders password input");
  pwIn.value = "Milo1998!";
  pwIn.dispatchEvent(new A.w.Event("input", { bubbles: true }));
  await tick(20);
  const txt = d.querySelector("#m").textContent;
  ok(/Matches active profile attribute/.test(txt), "Password Analyzer detects personal-info overlap with active profile");
  ok(/Entropy Limitations/.test(txt), "Password Analyzer explains entropy limitations");

  // 4. Secure Generator (Web Crypto)
  tabs[4].click();
  await tick(20);
  const genOut = d.querySelector(".pwr-gen-out");
  ok(!!genOut && genOut.textContent.length >= 8, "Secure Generator produces a random credential via Web Crypto");
  const modeSel = d.querySelector("#pwr-gen-mode");
  modeSel.value = "passphrase";
  modeSel.dispatchEvent(new A.w.Event("change", { bubbles: true }));
  await tick(20);
  ok(genOut.textContent.includes("-"), "Secure Generator produces hyphenated passphrase in passphrase mode");

  // 5. Security Report
  tabs[5].click();
  await tick(20);
  const repPre = d.querySelector(".pwr-report-pre");
  ok(!!repPre && /PASSWORD SECURITY RESEARCH REPORT/.test(repPre.textContent), "Security Report generates structured report");
  const firstChk = d.querySelector('.pwr-chk-item input[type="checkbox"]');
  firstChk.click();
  await tick(10);
  ok(/\[x\]/.test(repPre.textContent), "Security Report updates when hygiene checklist is toggled");

  // 6. Documentation
  tabs[6].click();
  await tick(20);
  ok(/Ethical Usage Guidelines/.test(d.querySelector("#m").textContent), "Documentation tab renders ethical usage & architecture");

  // 7. Reset Profile & Privacy verification
  tabs[1].click();
  await tick(20);
  const resetBtn = [...d.querySelectorAll("#m button")].find((b) =>
    b.textContent === "Reset Profile"
  );
  resetBtn.click();
  await tick(20);
  ok(d.querySelector("#pwr-f-firstName").value === "", "Reset Profile clears in-memory fields");

  const lsKeys = Object.keys(A.ls());
  ok(!lsKeys.some((k) => /profile|password|pwresearch/i.test(k)), "No profile or password data persisted to localStorage");
  ok(A.errs.length === 0, "Zero runtime errors: " + JSON.stringify(A.errs));

  console.log(fails ? `\n${fails} FAILED` : "\nall password-research checks passed");
  process.exit(fails ? 1 : 0);
})();
