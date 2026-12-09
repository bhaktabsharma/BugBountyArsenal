"use strict";
// Personal Password Pattern Analyzer & Security Research Toolkit
// Defensive & educational only: analyzes predictability risks conceptually without generating targeted password lists.
// All processing stays in memory in the browser; nothing is stored or transmitted.

(() => {
  const TABS = [
    { id: "overview", label: "Overview" },
    { id: "profile", label: "Profile Builder" },
    { id: "patterns", label: "Pattern Analysis" },
    { id: "analyzer", label: "Password Analyzer" },
    { id: "generator", label: "Secure Generator" },
    { id: "report", label: "Security Report" },
    { id: "docs", label: "Documentation" }
  ];

  const PROFILE_FIELDS = [
    { id: "firstName", label: "First Name", type: "text", placeholder: "e.g. Alex", max: 40 },
    { id: "lastName", label: "Last Name", type: "text", placeholder: "e.g. Rivera", max: 40 },
    { id: "nickname", label: "Nickname / Handle", type: "text", placeholder: "e.g. Lex", max: 40 },
    { id: "dob", label: "Date of Birth", type: "date", placeholder: "", max: 10 },
    { id: "birthYear", label: "Birth Year", type: "text", placeholder: "e.g. 1998", max: 4 },
    { id: "petName", label: "Pet Name", type: "text", placeholder: "e.g. Milo", max: 40 },
    { id: "favNumber", label: "Favourite Number", type: "text", placeholder: "e.g. 24", max: 12 },
    { id: "city", label: "City / Location", type: "text", placeholder: "e.g. Seattle", max: 50 },
    { id: "hobby", label: "Favourite Hobby", type: "text", placeholder: "e.g. Cycling", max: 50 },
    { id: "team", label: "Favourite Sports Team", type: "text", placeholder: "e.g. Mariners", max: 50 }
  ];

  const FICTIONAL_PROFILES = [
    {
      label: "Fictional Profile: Alex Rivera",
      data: {
        firstName: "Alex",
        lastName: "Rivera",
        nickname: "Lex",
        dob: "1998-05-14",
        birthYear: "1998",
        petName: "Milo",
        favNumber: "24",
        city: "Seattle",
        hobby: "Photography",
        team: "Sounders"
      },
      custom: [
        { key: "Alma Mater", value: "Cascadia" },
        { key: "Lucky Word", value: "Summit" }
      ]
    },
    {
      label: "Fictional Profile: Maya Chen",
      data: {
        firstName: "Maya",
        lastName: "Chen",
        nickname: "MayC",
        dob: "2001-11-03",
        birthYear: "2001",
        petName: "Biscuit",
        favNumber: "7",
        city: "Austin",
        hobby: "Climbing",
        team: "Spurs"
      },
      custom: [
        { key: "Street", value: "Cedar" }
      ]
    }
  ];

  const COMMON_WEAK_WORDS = [
    "password", "passw0rd", "123456", "12345678", "123456789", "qwerty", "qwerty123",
    "abc123", "letmein", "welcome", "admin", "iloveyou", "monkey", "dragon",
    "football", "princess", "login", "master", "hello", "sunshine", "shadow",
    "trustno1", "password1", "1q2w3e4r", "000000", "111111", "baseball", "soccer",
    "starwars", "batman", "superman", "freedom", "whatever", "ashley", "michael",
    "charlie", "pepper", "ginger", "summer", "winter", "spring", "autumn", "coffee"
  ];

  const PASSPHRASE_WORDS = [
    "amber", "anchor", "apricot", "arch", "atlas", "aurora", "badger", "bamboo",
    "beacon", "birch", "bison", "blanket", "blossom", "boulder", "breeze", "bridge",
    "canyon", "canvas", "cedar", "chalet", "cinder", "cipher", "citadel", "clover",
    "cobalt", "comet", "compass", "copper", "coral", "cosmos", "crater", "creek",
    "crescent", "crimson", "crystal", "cypress", "dawn", "delta", "desert", "dolphin",
    "drizzle", "dune", "eclipse", "ember", "emerald", "falcon", "feather", "fern",
    "fjord", "flint", "forest", "fossil", "frost", "galaxy", "garden", "garnet",
    "geyser", "glacier", "granite", "grove", "harbor", "harvest", "haven", "hawk",
    "hazel", "heather", "horizon", "indigo", "island", "ivory", "jasper", "juniper",
    "kestrel", "lagoon", "lantern", "larch", "laurel", "lavender", "ledge", "lichen",
    "linen", "lotus", "lunar", "maple", "marble", "meadow", "meteor", "mineral",
    "mirage", "mist", "monarch", "monsoon", "mosaic", "moss", "nebula", "nectar",
    "nettle", "nimbus", "nordic", "oak", "oasis", "obsidian", "ocean", "olive",
    "onyx", "opal", "orbit", "orchid", "oriole", "osprey", "otter", "palm",
    "panther", "pebble", "pelican", "pepper", "perch", "petal", "phoenix", "pine",
    "pioneer", "planet", "plume", "poplar", "prairie", "prism", "quartz", "quill",
    "raven", "redwood", "reef", "ridge", "ripple", "river", "robin", "rocket",
    "saffron", "sage", "salmon", "sandstone", "sapphire", "savanna", "scarlet", "cedarwood",
    "sequoia", "serene", "shadow", "shale", "shell", "shelter", "shimmer", "sierra",
    "silver", "skylark", "slate", "solstice", "sonnet", "sparrow", "spruce", "starlight",
    "summit", "sunbeam", "surf", "sycamore", "tundra", "tunnel", "timber", "topaz",
    "torrent", "trail", "trident", "trillium", "tropic", "tulip", "turquoise", "umber",
    "valley", "velvet", "veranda", "verdant", "vesper", "violet", "voyage", "walnut",
    "wander", "waterfall", "willow", "windward", "wren", "zenith", "zephyr", "zircon"
  ];

  const HYGIENE_CHECKLIST = [
    { id: "unique", text: "Use a unique password for every account and Wi-Fi network." },
    { id: "length", text: "Prefer 14+ characters (or 4+ random words in a passphrase) over short complex strings." },
    { id: "nopii", text: "Exclude names, birth dates, pet names, cities, hobbies, and team names." },
    { id: "manager", text: "Store credentials in a reputable password manager instead of relying on memory." },
    { id: "mfa", text: "Enable phishing-resistant MFA (passkeys / hardware keys / TOTP) wherever supported." },
    { id: "breach", text: "Rotate any password suspected of appearing in a known data breach." }
  ];

  const SECURITY_TIPS = [
    {
      title: "Why Length Beats Clever Substitutions",
      body: "Modern rule-based password auditing tools automatically test common substitutions like @ for a, 0 for o, or 3 for e. Adding 4 extra random characters increases search space far more than swapping letters for symbols."
    },
    {
      title: "The Hidden Risk of Public Profiles",
      body: "Social media bios often reveal pet names, birth years, hometowns, and favorite teams. Passwords built from these attributes are vulnerable to targeted rule-based analysis."
    },
    {
      title: "Randomness vs. Human Patterns",
      body: "Humans are predictable when choosing 'random' characters—often capitalizing the first letter and appending a two-digit number or exclamation mark at the end."
    },
    {
      title: "Passphrases Done Right",
      body: "Four or more truly random, unrelated dictionary words selected by a cryptographic RNG provide high entropy while remaining easy to type when needed."
    }
  ];

  function createEmptyProfile() {
    const p = {};
    PROFILE_FIELDS.forEach((f) => { p[f.id] = ""; });
    return p;
  }

  function createInitialState() {
    const checklist = {};
    HYGIENE_CHECKLIST.forEach((c) => { checklist[c.id] = false; });
    return {
      activeTab: "overview",
      profile: createEmptyProfile(),
      customAttrs: [],
      profileErrors: {},
      passwordInput: "",
      showPassword: false,
      lastAnalysis: null,
      genMode: "chars",
      genOpts: {
        length: 16,
        upper: true,
        lower: true,
        digits: true,
        symbols: true,
        noAmbiguous: false,
        words: 5,
        separator: "-",
        capitalize: true,
        addNumber: false
      },
      lastGenerated: "",
      checklist
    };
  }

  // Cryptographically secure random integer in [0, max) using rejection sampling
  function secureRandomInt(max) {
    if (max <= 0) return 0;
    const cryptoObj = window.crypto || window.msCrypto;
    if (!cryptoObj || !cryptoObj.getRandomValues) {
      throw new Error("Web Crypto API is unavailable in this browser.");
    }
    const range = 0x100000000;
    const limit = range - (range % max);
    const buf = new Uint32Array(1);
    let val;
    do {
      cryptoObj.getRandomValues(buf);
      val = buf[0];
    } while (val >= limit);
    return val % max;
  }

  function generateSecurePassword(opts) {
    if (opts.mode === "passphrase") {
      const words = [];
      const count = Math.max(4, Math.min(10, Number(opts.words) || 5));
      for (let i = 0; i < count; i++) {
        let w = PASSPHRASE_WORDS[secureRandomInt(PASSPHRASE_WORDS.length)];
        if (opts.capitalize) w = w.charAt(0).toUpperCase() + w.slice(1);
        words.push(w);
      }
      let res = words.join(opts.separator === "none" ? "" : opts.separator);
      if (opts.addNumber) {
        const num = String(secureRandomInt(90) + 10);
        res += (opts.separator === "none" ? "" : opts.separator) + num;
      }
      return res;
    }

    let upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let lower = "abcdefghijklmnopqrstuvwxyz";
    let digits = "0123456789";
    const symbols = "!@#$%^&*()-_=+[]{}|;:,.<>?";

    if (opts.noAmbiguous) {
      upper = upper.replace(/[OI]/g, "");
      lower = lower.replace(/[l]/g, "");
      digits = digits.replace(/[01]/g, "");
    }

    const pools = [];
    if (opts.upper) pools.push(upper);
    if (opts.lower) pools.push(lower);
    if (opts.digits) pools.push(digits);
    if (opts.symbols) pools.push(symbols);

    if (!pools.length) return "";

    const len = Math.max(8, Math.min(64, Number(opts.length) || 16));
    const combined = pools.join("");
    const chars = [];

    // Guarantee at least one character from each selected pool when length permits
    for (let i = 0; i < pools.length && chars.length < len; i++) {
      const p = pools[i];
      chars.push(p[secureRandomInt(p.length)]);
    }
    while (chars.length < len) {
      chars.push(combined[secureRandomInt(combined.length)]);
    }

    // Fisher-Yates shuffle using Web Crypto
    for (let i = chars.length - 1; i > 0; i--) {
      const j = secureRandomInt(i + 1);
      const tmp = chars[i];
      chars[i] = chars[j];
      chars[j] = tmp;
    }
    return chars.join("");
  }

  function validateProfile(profile, customAttrs) {
    const errors = {};
    const yr = (profile.birthYear || "").trim();
    if (yr) {
      if (!/^\d{4}$/.test(yr)) {
        errors.birthYear = "Enter a 4-digit year (e.g. 1998).";
      } else {
        const n = Number(yr);
        if (n < 1900 || n > 2026) {
          errors.birthYear = "Year should be between 1900 and 2026.";
        }
      }
    }
    if (profile.favNumber && !/^[a-zA-Z0-9_-]{1,12}$/.test(profile.favNumber.trim())) {
      errors.favNumber = "Use up to 12 alphanumeric characters.";
    }
    customAttrs.forEach((attr, idx) => {
      if (attr.value.trim() && !attr.key.trim()) {
        errors["custom_" + idx] = "Provide a label for this custom attribute.";
      }
    });
    return errors;
  }

  function getActiveProfileTokens(profile, customAttrs) {
    const tokens = [];
    const addTok = (category, label, raw) => {
      const val = (raw || "").trim();
      if (!val) return;
      tokens.push({ category, label, value: val });
    };
    addTok("name", "First Name", profile.firstName);
    addTok("name", "Last Name", profile.lastName);
    addTok("name", "Nickname", profile.nickname);
    if (profile.dob) {
      addTok("date", "Date of Birth", profile.dob);
      const parts = profile.dob.split("-");
      if (parts.length === 3) {
        addTok("date", "DOB Year", parts[0]);
        addTok("date", "DOB Month/Day", parts[1] + parts[2]);
      }
    }
    addTok("date", "Birth Year", profile.birthYear);
    addTok("pet", "Pet Name", profile.petName);
    addTok("number", "Favourite Number", profile.favNumber);
    addTok("location", "City", profile.city);
    addTok("interest", "Hobby", profile.hobby);
    addTok("interest", "Sports Team", profile.team);
    customAttrs.forEach((a) => {
      if (a.key.trim() && a.value.trim()) {
        addTok("custom", a.key.trim(), a.value.trim());
      }
    });
    return tokens;
  }

  function analyzeProfilePredictability(profile, customAttrs) {
    const tokens = getActiveProfileTokens(profile, customAttrs);
    const has = (cat) => tokens.some((t) => t.category === cat);
    const byCat = (cat) => tokens.filter((t) => t.category === cat);

    const risks = [];
    const diagrams = [];

    if (has("name")) {
      risks.push({
        id: "names",
        severity: "high",
        title: "Name & Nickname Components",
        summary: "Names and handles are among the first tokens tested in targeted security audits.",
        detail: "Users frequently place their first name, last name, or online handle at the start of a password with simple title-casing. Automated rule engines test case variations and common suffixes in milliseconds.",
        fields: byCat("name").map((t) => t.label)
      });
      diagrams.push({
        title: "Name-Based Construction",
        risk: "High Predictability",
        tokens: [
          { text: "<FirstName | Nickname>", tone: "bad" },
          { text: "+", op: true },
          { text: "<TitleCase>", tone: "warn" },
          { text: "+", op: true },
          { text: "<OptionalDigit>", tone: "warn" }
        ],
        explanation: "Reduces an arbitrary 10-character search space to a tiny dictionary of personal names plus 1–2 trailing digits."
      });
    }

    if (has("date")) {
      risks.push({
        id: "dates",
        severity: "high",
        title: "Birth-Year & Date Dependencies",
        summary: "4-digit years (YYYY), 2-digit years (YY), and MMDD dates are heavily over-represented.",
        detail: "Appending a birth year or birth date to a word is one of the most common human password habits. Because valid birth years span roughly ~100 values, they add almost no practical entropy.",
        fields: byCat("date").map((t) => t.label)
      });
      diagrams.push({
        title: "Birth-Year Suffix Habit",
        risk: "High Predictability",
        tokens: [
          { text: "<BaseWord | Name>", tone: "bad" },
          { text: "+", op: true },
          { text: "<YYYY | YY | MMDD>", tone: "bad" }
        ],
        explanation: "Years between 1950 and 2025 represent fewer than 7 bits of entropy when appended predictably."
      });
    }

    if (has("pet")) {
      risks.push({
        id: "pet",
        severity: "high",
        title: "Pet-Name Dependency",
        summary: "Pet names are one of the most frequently reused personal password bases.",
        detail: "Because pet names are memorable and emotionally salient, users often pair them with a symbol and a favourite number or year—and reuse them across Wi-Fi and web logins.",
        fields: byCat("pet").map((t) => t.label)
      });
      diagrams.push({
        title: "Pet-Name + Symbol + Number",
        risk: "High Predictability",
        tokens: [
          { text: "<PetName>", tone: "bad" },
          { text: "+", op: true },
          { text: "<CommonSymbol (!@#)>", tone: "warn" },
          { text: "+", op: true },
          { text: "<FavNumber | Year>", tone: "bad" }
        ],
        explanation: "Inserting a single predictable separator such as '@' or '!' does not meaningfully resist rule-based guessing."
      });
    }

    if (has("location")) {
      risks.push({
        id: "location",
        severity: "med",
        title: "Location & City Exposure",
        summary: "City or hometown names frequently appear in Wi-Fi passphrases and local accounts.",
        detail: "Geographic identifiers are easy to infer from public profiles or physical context and are often combined with numbers or sports teams.",
        fields: byCat("location").map((t) => t.label)
      });
    }

    if (has("number")) {
      risks.push({
        id: "number",
        severity: "med",
        title: "Favourite-Number Attachment",
        summary: "Short favourite numbers (1–3 digits) are commonly appended to satisfy numeric rules.",
        detail: "Password policies requiring 'at least one digit' encourage users to append a favourite number at the end rather than distributing random digits throughout.",
        fields: byCat("number").map((t) => t.label)
      });
    }

    if (has("interest") || has("custom")) {
      risks.push({
        id: "interests",
        severity: "med",
        title: "Hobbies, Teams & Custom Attributes",
        summary: "Interests, sports teams, and personal milestones expand the personal-association surface.",
        detail: "Combining two personal attributes (e.g., city + sports team or hobby + year) creates a phrase that feels unique to the user but remains tied to discoverable personal context.",
        fields: [...byCat("interest"), ...byCat("custom")].map((t) => t.label)
      });
    }

    if (tokens.length >= 2) {
      diagrams.push({
        title: "Multi-Attribute Chaining",
        risk: "Structural Pattern",
        tokens: [
          { text: "<Attribute A>", tone: "bad" },
          { text: "+", op: true },
          { text: "<Attribute B>", tone: "bad" },
          { text: "+", op: true },
          { text: "<Suffix (! / 123)>", tone: "warn" }
        ],
        explanation: "Combining two or more profile attributes creates false confidence: length increases, but true randomness remains low."
      });
    }

    // Always include educational diagrams for substitution & prefix/suffix habits when profile has data
    if (tokens.length >= 1) {
      diagrams.push({
        title: "Predictable Character Substitutions (Leetspeak)",
        risk: "Common Myth",
        tokens: [
          { text: "<PersonalWord>", tone: "bad" },
          { text: "→", op: true },
          { text: "a→@, e→3, i→1, o→0, s→$", tone: "warn" }
        ],
        explanation: "Deterministic character swaps are standard built-in rules in modern password strength auditors and add negligible resistance."
      });
    }

    // Compute overall predictability score (0 - 100, higher = more predictable exposure)
    const uniqueCats = new Set(tokens.map((t) => t.category)).size;
    let score = Math.min(100, tokens.length * 10 + uniqueCats * 8);
    if (has("name") && has("date")) score = Math.min(100, score + 10);
    if (has("pet") && (has("number") || has("date"))) score = Math.min(100, score + 8);

    const level =
      tokens.length === 0 ? "No Profile Data" :
      score >= 70 ? "High Predictability Exposure" :
      score >= 40 ? "Moderate Predictability Exposure" :
      "Low Profile Exposure";

    return { tokens, risks, diagrams, score, level };
  }

  function normalizeLeet(s) {
    return s
      .toLowerCase()
      .replace(/[@4]/g, "a")
      .replace(/3/g, "e")
      .replace(/[1!|]/g, "i")
      .replace(/0/g, "o")
      .replace(/[$5]/g, "s")
      .replace(/7/g, "t");
  }

  function analyzePasswordStrength(pw, profile, customAttrs) {
    if (!pw) return null;
    const chars = [...pw];
    const len = chars.length;
    const uniqueCount = new Set(chars).size;

    const hasLower = /[a-z]/.test(pw);
    const hasUpper = /[A-Z]/.test(pw);
    const hasDigit = /\d/.test(pw);
    const hasSymbol = /[ -\/:-@\[-`{-~]/.test(pw);
    const hasUnicode = /[^\x00-\x7f]/.test(pw);

    let pool = 0;
    if (hasLower) pool += 26;
    if (hasUpper) pool += 26;
    if (hasDigit) pool += 10;
    if (hasSymbol) pool += 33;
    if (hasUnicode) pool += 100;

    const perCharBits = Math.log2(pool || 1);
    const upperBoundBits = len * perCharBits;

    // Shannon entropy of character distribution
    const freq = {};
    for (const c of chars) freq[c] = (freq[c] || 0) + 1;
    let shannonPerChar = 0;
    for (const c of Object.keys(freq)) {
      const p = freq[c] / len;
      shannonPerChar -= p * Math.log2(p);
    }
    const shannonBits = shannonPerChar * len;

    // Detect repeated characters (e.g. "aaa", "1111")
    const repeatedRuns = pw.match(/(.)\1{2,}/g) || [];
    const lowDiversity = len >= 6 && uniqueCount < len * 0.6;

    // Detect sequential patterns (ascending, descending, keyboard walks)
    const lowerPw = pw.toLowerCase();
    const seqRegex = /012|123|234|345|456|567|678|789|987|876|765|654|543|432|321|210|abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz|zyx|yxw|xwv|wvu|qwe|wer|ert|rty|tyu|yui|uio|iop|asd|sdf|dfg|fgh|ghj|hjk|jkl|zxc|xcv|cvb|vbn|bnm/g;
    const sequences = lowerPw.match(seqRegex) || [];

    // Dictionary-like common weak patterns
    const stripped = lowerPw.replace(/[^a-z0-9]/g, "");
    const leetNorm = normalizeLeet(lowerPw);
    const dictMatches = COMMON_WEAK_WORDS.filter(
      (w) => lowerPw.includes(w) || stripped.includes(w) || leetNorm.includes(w)
    );

    // Personal-information similarity check against active in-memory profile
    const profileTokens = getActiveProfileTokens(profile, customAttrs);
    const piiMatches = [];
    for (const tok of profileTokens) {
      const val = tok.value.toLowerCase();
      if (val.length < 2) continue;
      if (lowerPw.includes(val) || leetNorm.includes(normalizeLeet(val))) {
        piiMatches.push(tok.label + " (" + tok.category + ")");
      }
    }

    // Adjusted effective entropy estimate
    let adjustedBits = (uniqueCount + (len - uniqueCount) * 0.25) * perCharBits;
    adjustedBits -= sequences.length * 10;
    adjustedBits -= repeatedRuns.length * 8;
    if (dictMatches.length) adjustedBits = Math.min(adjustedBits, 18);
    if (piiMatches.length) adjustedBits = Math.max(0, adjustedBits - piiMatches.length * 16);
    adjustedBits = Math.max(0, adjustedBits);

    // Score 0-100 and level 0-4
    let score = Math.min(100, Math.round((adjustedBits / 90) * 100));
    if (len < 8) score = Math.min(score, 25);
    if (dictMatches.length) score = Math.min(score, 20);
    if (piiMatches.length) score = Math.min(score, 35);

    const level =
      score < 25 ? 0 :
      score < 45 ? 1 :
      score < 65 ? 2 :
      score < 82 ? 3 : 4;
    const rating = ["Very Weak", "Weak", "Moderate", "Good", "Strong"][level];

    const weaknesses = [];
    if (len < 12) weaknesses.push("Short length (" + len + " chars): aim for at least 14+ characters.");
    if (repeatedRuns.length || lowDiversity) weaknesses.push("Repeated characters or low character diversity detected.");
    if (sequences.length) weaknesses.push("Sequential or keyboard-walk pattern(s) detected: " + [...new Set(sequences)].join(", ") + ".");
    if (dictMatches.length) weaknesses.push("Contains common dictionary/leaked password pattern(s).");
    if (piiMatches.length) weaknesses.push("Matches active profile attribute(s): " + [...new Set(piiMatches)].join(", ") + ".");

    const recommendations = [];
    if (len < 14) recommendations.push("Increase length to 14–20 characters or use a 4+ word random passphrase.");
    if (piiMatches.length) recommendations.push("Remove all references to personal profile attributes (names, dates, pets, locations).");
    if (dictMatches.length || sequences.length) recommendations.push("Avoid dictionary words, keyboard walks, and predictable number sequences.");
    if (!hasUpper || !hasLower || !hasDigit || !hasSymbol) {
      recommendations.push("If using random characters rather than a passphrase, mix uppercase, lowercase, digits, and symbols.");
    }
    if (!recommendations.length) {
      recommendations.push("Strong structural characteristics. Ensure this credential is unique and stored in a password manager.");
    }

    return {
      len,
      uniqueCount,
      pool,
      classes: { hasLower, hasUpper, hasDigit, hasSymbol, hasUnicode },
      upperBoundBits,
      shannonBits,
      adjustedBits,
      repeatedRuns,
      sequences: [...new Set(sequences)],
      dictMatches: [...new Set(dictMatches)],
      piiMatches: [...new Set(piiMatches)],
      score,
      level,
      rating,
      weaknesses,
      recommendations
    };
  }

  function buildReportText(state, pred) {
    const now = new Date().toISOString().slice(0, 10);
    const linesOut = [
      "================================================================",
      "BUG BOUNTY ARSENAL — PASSWORD SECURITY RESEARCH REPORT",
      "================================================================",
      "Date: " + now,
      "Scope: Defensive & Educational Password Predictability Assessment",
      "Privacy: Generated locally in-browser. No data was transmitted.",
      "",
      "1. PROFILE EXPOSURE OVERVIEW",
      "----------------------------------------------------------------",
      "Active Profile Attributes: " + pred.tokens.length,
      "Predictability Exposure:   " + pred.level + " (" + pred.score + "/100)",
      "Attributes Present:        " + (pred.tokens.length ? pred.tokens.map((t) => t.label).join(", ") : "None entered"),
      "",
      "2. IDENTIFIED PREDICTABILITY RISKS",
      "----------------------------------------------------------------"
    ];

    if (pred.risks.length) {
      pred.risks.forEach((r, idx) => {
        linesOut.push((idx + 1) + ". [" + r.severity.toUpperCase() + "] " + r.title);
        linesOut.push("   Summary: " + r.summary);
        linesOut.push("   Fields:  " + r.fields.join(", "));
      });
    } else {
      linesOut.push("No personal profile attributes entered yet.");
    }

    linesOut.push("");
    linesOut.push("3. PASSWORD ANALYZER SUMMARY (IF TESTED)");
    linesOut.push("----------------------------------------------------------------");
    if (state.lastAnalysis) {
      const a = state.lastAnalysis;
      linesOut.push("Length:           " + a.len + " characters (" + a.uniqueCount + " distinct)");
      linesOut.push("Rating:           " + a.rating + " (" + a.score + "/100)");
      linesOut.push("Adjusted Entropy: ~" + a.adjustedBits.toFixed(1) + " bits (heuristic)");
      if (a.weaknesses.length) {
        linesOut.push("Weaknesses:");
        a.weaknesses.forEach((w) => linesOut.push("  - " + w));
      }
      linesOut.push("Recommendations:");
      a.recommendations.forEach((rec) => linesOut.push("  - " + rec));
    } else {
      linesOut.push("No sample password analyzed in this session.");
    }

    linesOut.push("");
    linesOut.push("4. PASSWORD HYGIENE CHECKLIST");
    linesOut.push("----------------------------------------------------------------");
    HYGIENE_CHECKLIST.forEach((item) => {
      linesOut.push("[" + (state.checklist[item.id] ? "x" : " ") + "] " + item.text);
    });

    linesOut.push("");
    linesOut.push("5. RECOMMENDED PASSWORD PRACTICES");
    linesOut.push("----------------------------------------------------------------");
    linesOut.push("- Generate credentials using a CSPRNG (Web Crypto API or password manager).");
    linesOut.push("- Prioritize length (14+ characters or 4+ random words) over predictable symbol swaps.");
    linesOut.push("- Never reuse passwords across Wi-Fi networks, email, or web accounts.");
    linesOut.push("- Enable Multi-Factor Authentication (MFA) / Passkeys wherever available.");
    linesOut.push("");
    return linesOut.join("\n");
  }

  function pwResearchPage(t) {
    cur = t;
    const state = createInitialState();
    let toastTimer = null;

    const toastEl = el("div", { class: "pwr-toast", role: "status", "aria-live": "polite" });
    const showToast = (msg) => {
      toastEl.textContent = msg;
      toastEl.classList.add("show");
      clearTimeout(toastTimer);
      toastTimer = setTimeout(() => toastEl.classList.remove("show"), 2400);
    };

    const panelHost = el("div", { class: "pwr-panel", role: "tabpanel", tabindex: "0" });
    const tabButtons = {};
    const printHost = el("div", { id: "pwr-print", "aria-hidden": "true" });

    function setTab(tabId) {
      state.activeTab = tabId;
      TABS.forEach((tb) => {
        const b = tabButtons[tb.id];
        if (b) b.setAttribute("aria-selected", String(tb.id === tabId));
      });
      renderActiveTab();
    }

    function renderHeroBar(pred) {
      return el(
        "div",
        { class: "pwr-hero-bar" },
        el(
          "div",
          { class: "pwr-hero-meta" },
          el("span", { class: "pwr-pill ok" }, "Local-Only Processing"),
          el("span", { class: "pwr-pill" }, "Web Crypto CSPRNG"),
          el("span", { class: "pwr-pill warn" }, "Educational & Defensive Research")
        ),
        el(
          "div",
          { class: "pwr-hero-meta" },
          el("span", { class: "pwr-pill" }, "Profile Attributes: " + pred.tokens.length),
          el("span", { class: "pwr-pill" }, "Risk: " + pred.score + "/100")
        )
      );
    }

    function renderOverview(pred) {
      const pwScore = state.lastAnalysis ? state.lastAnalysis.rating + " (" + state.lastAnalysis.score + "/100)" : "Not tested";
      const checkedCount = HYGIENE_CHECKLIST.filter((c) => state.checklist[c.id]).length;

      return el(
        "div",
        { class: "pwr-wrap" },
        el(
          "div",
          { class: "pwr-card" },
          el("h3", {}, "Personal Password Pattern Analyzer & Security Research Toolkit"),
          el(
            "p",
            { class: "mu" },
            "Explore how personal information—such as names, birth years, pet names, and locations—shapes predictable password habits. Designed for cybersecurity students, educators, and defensive researchers."
          ),
          el(
            "p",
            { class: "note" },
            "Privacy & Safety Guarantee: All profile attributes and sample passwords stay strictly in browser memory. Nothing is saved to localStorage, IndexedDB, or sent to any server, and no targeted wordlists or credential-guessing lists are ever generated."
          )
        ),
        el(
          "div",
          { class: "pwr-stats" },
          el("div", { class: "pwr-stat" }, el("div", { class: "pwr-stat-val" }, String(pred.tokens.length)), el("div", { class: "pwr-stat-lbl" }, "Profile Attributes Active")),
          el("div", { class: "pwr-stat" }, el("div", { class: "pwr-stat-val " + (pred.score >= 70 ? "bad" : pred.score >= 40 ? "warn" : "ok") }, pred.score + "/100"), el("div", { class: "pwr-stat-lbl" }, "Predictability Exposure")),
          el("div", { class: "pwr-stat" }, el("div", { class: "pwr-stat-val" }, pwScore), el("div", { class: "pwr-stat-lbl" }, "Last Analyzed Sample")),
          el("div", { class: "pwr-stat" }, el("div", { class: "pwr-stat-val ok" }, checkedCount + "/" + HYGIENE_CHECKLIST.length), el("div", { class: "pwr-stat-lbl" }, "Hygiene Checklist"))
        ),
        el(
          "div",
          { class: "pwr-card" },
          el("h3", {}, "Quick-Start Workflow"),
          el(
            "div",
            { class: "pwr-grid" },
            el("div", { class: "pwr-card pwr-card-interactive", onclick: () => setTab("profile") },
              el("h3", {}, "1. Build a Fictional Profile", el("span", { class: "pwr-tab-badge" }, "Step 1")),
              el("p", { class: "mu" }, "Enter fictional or consent-based attributes (or load a built-in example) to model personal-info exposure.")
            ),
            el("div", { class: "pwr-card pwr-card-interactive", onclick: () => setTab("patterns") },
              el("h3", {}, "2. Inspect Pattern Risks", el("span", { class: "pwr-tab-badge" }, "Step 2")),
              el("p", { class: "mu" }, "Visualize abstract construction habits and understand why personal tokens weaken passwords.")
            ),
            el("div", { class: "pwr-card pwr-card-interactive", onclick: () => setTab("generator") },
              el("h3", {}, "3. Generate & Report", el("span", { class: "pwr-tab-badge" }, "Step 3")),
              el("p", { class: "mu" }, "Create cryptographically random passwords or passphrases and export an educational security report.")
            )
          )
        ),
        el(
          "div",
          { class: "pwr-card" },
          el("h3", {}, "Educational Security Tips"),
          el(
            "div",
            { class: "pwr-grid" },
            SECURITY_TIPS.map((tip) =>
              el("div", { class: "pwr-card" }, el("h3", {}, tip.title), el("p", { class: "mu" }, tip.body))
            )
          )
        )
      );
    }

    function renderProfileBuilder() {
      state.profileErrors = validateProfile(state.profile, state.customAttrs);

      const fieldEls = PROFILE_FIELDS.map((f) => {
        const input = el("input", {
          id: "pwr-f-" + f.id,
          type: f.type,
          value: state.profile[f.id],
          placeholder: f.placeholder,
          maxlength: String(f.max),
          autocomplete: "off",
          spellcheck: "false"
        });
        input.addEventListener("input", () => {
          state.profile[f.id] = input.value;
          state.profileErrors = validateProfile(state.profile, state.customAttrs);
          const errEl = $("#pwr-err-" + f.id, panelHost);
          if (errEl) errEl.textContent = state.profileErrors[f.id] || "";
          updateHeroPillCounts();
        });
        return el(
          "div",
          { class: "pwr-field" },
          el("label", { for: "pwr-f-" + f.id }, f.label),
          input,
          el("div", { id: "pwr-err-" + f.id, class: "pwr-field-err" }, state.profileErrors[f.id] || "")
        );
      });

      const customList = el("div", { style: "display:flex;flex-direction:column;gap:8px" });
      function renderCustomRows() {
        customList.replaceChildren(
          ...(state.customAttrs.length
            ? state.customAttrs.map((attr, idx) => {
                const kIn = el("input", { type: "text", placeholder: "Attribute name (e.g. School)", value: attr.key, maxlength: "30", autocomplete: "off" });
                const vIn = el("input", { type: "text", placeholder: "Value", value: attr.value, maxlength: "40", autocomplete: "off" });
                kIn.addEventListener("input", () => { attr.key = kIn.value; updateHeroPillCounts(); });
                vIn.addEventListener("input", () => { attr.value = vIn.value; updateHeroPillCounts(); });
                const rmBtn = el("button", { type: "button", class: "dng", onclick: () => { state.customAttrs.splice(idx, 1); renderCustomRows(); updateHeroPillCounts(); } }, "Remove");
                return el("div", { class: "pwr-custom-row" }, kIn, vIn, rmBtn);
              })
            : [el("p", { class: "mu" }, "No custom attributes added. Use '+ Add Custom Attribute' to include extra research fields.")])
        );
      }
      renderCustomRows();

      return el(
        "div",
        { class: "pwr-wrap" },
        el("p", { class: "note" }, "Privacy Warning: Enter fictional or consent-based research data only. Profile attributes remain strictly in memory and are cleared when you reset or leave this page."),
        el(
          "div",
          { class: "pwr-card" },
          el("h3", {}, "Personal Information Profile Builder",
            el("div", { class: "row", style: "margin-top:0" },
              FICTIONAL_PROFILES.map((fp) =>
                el("button", {
                  type: "button",
                  onclick: () => {
                    Object.assign(state.profile, fp.data);
                    state.customAttrs = fp.custom.map((c) => ({ ...c }));
                    showToast("Loaded " + fp.label);
                    renderActiveTab();
                  }
                }, fp.label)
              ),
              el("button", {
                type: "button",
                class: "dng",
                onclick: () => {
                  state.profile = createEmptyProfile();
                  state.customAttrs = [];
                  state.profileErrors = {};
                  showToast("Profile cleared from memory");
                  renderActiveTab();
                }
              }, "Reset Profile")
            )
          ),
          el("div", { class: "pwr-form-grid" }, fieldEls)
        ),
        el(
          "div",
          { class: "pwr-card" },
          el("h3", {}, "Custom Research Attributes",
            el("button", {
              type: "button",
              onclick: () => {
                if (state.customAttrs.length >= 10) {
                  showToast("Maximum of 10 custom attributes reached");
                  return;
                }
                state.customAttrs.push({ key: "", value: "" });
                renderCustomRows();
              }
            }, "+ Add Custom Attribute")
          ),
          customList,
          el("div", { class: "row" },
            el("button", { type: "button", class: "pri", onclick: () => setTab("patterns") }, "Analyze Pattern Risks →")
          )
        )
      );
    }

    function renderPatternAnalysis(pred) {
      if (!pred.tokens.length) {
        return el(
          "div",
          { class: "pwr-wrap" },
          el(
            "div",
            { class: "pwr-empty" },
            el("h3", {}, "No Profile Attributes Entered"),
            el("p", {}, "Add fictional or consent-based attributes in the Profile Builder to inspect predictability risks and abstract pattern diagrams."),
            el("div", { class: "row", style: "justify-content:center;margin-top:12px" },
              el("button", { type: "button", class: "pri", onclick: () => setTab("profile") }, "Open Profile Builder")
            )
          )
        );
      }

      const meterLvl = pred.score >= 70 ? 0 : pred.score >= 40 ? 2 : 4;

      return el(
        "div",
        { class: "pwr-wrap" },
        el(
          "div",
          { class: "pwr-card" },
          el("h3", {}, "Profile Predictability Risk Assessment", el("span", { class: "pwr-sev " + (pred.score >= 70 ? "high" : pred.score >= 40 ? "med" : "low") }, pred.level)),
          el(
            "div",
            { class: "pwr-meter-wrap" },
            el("div", { class: "pwr-meter-head" }, el("span", { class: "mu" }, "Personal-Information Exposure Index"), el("b", {}, pred.score + " / 100")),
            el("div", { class: "pwr-meter-track" }, el("div", { class: "pwr-meter-fill lvl-" + meterLvl, style: "width:" + pred.score + "%" }))
          ),
          el("p", { class: "mu" }, "Based on " + pred.tokens.length + " active profile attribute(s). Educational analysis only—no usable password guesses are generated.")
        ),
        el(
          "div",
          { class: "pwr-card" },
          el("h3", {}, "Identified Predictability Risks"),
          el(
            "div",
            { class: "pwr-grid" },
            pred.risks.map((r) =>
              el(
                "div",
                { class: "pwr-card" },
                el("h3", {}, r.title, el("span", { class: "pwr-sev " + r.severity }, r.severity.toUpperCase())),
                el("p", { class: "mu" }, r.summary),
                el("div", { class: "pwr-hero-meta" }, r.fields.map((f) => el("span", { class: "pwr-pill" }, f))),
                el(
                  "details",
                  { class: "pwr-details" },
                  el("summary", {}, "Technical Explanation"),
                  el("div", { class: "pwr-details-body" }, r.detail)
                )
              )
            )
          )
        ),
        el(
          "div",
          { class: "pwr-card" },
          el("h3", {}, "Pattern Weakness Visualization (Abstract Diagrams)"),
          el("p", { class: "mu" }, "These abstract diagrams illustrate structural habits that reduce search space—without displaying candidate password strings."),
          el(
            "div",
            { class: "pwr-grid" },
            pred.diagrams.map((d) =>
              el(
                "div",
                { class: "pwr-card" },
                el("h3", {}, d.title, el("span", { class: "pwr-pill warn" }, d.risk)),
                el(
                  "div",
                  { class: "pwr-diagram", "aria-label": d.title },
                  d.tokens.map((tk) =>
                    tk.op
                      ? el("span", { class: "pwr-tok-op" }, tk.text)
                      : el("span", { class: "pwr-tok " + (tk.tone || "") }, tk.text)
                  )
                ),
                el("p", { class: "mu" }, d.explanation)
              )
            )
          )
        )
      );
    }

    function renderPasswordAnalyzer() {
      const pwInput = el("input", {
        id: "pwr-pw-in",
        type: state.showPassword ? "text" : "password",
        value: state.passwordInput,
        placeholder: "Enter a throwaway or owned password to analyze…",
        autocomplete: "new-password",
        spellcheck: "false"
      });

      const resultsHost = el("div", { class: "pwr-wrap" });

      function updateAnalysisView() {
        const a = analyzePasswordStrength(state.passwordInput, state.profile, state.customAttrs);
        state.lastAnalysis = a;
        if (!a) {
          resultsHost.replaceChildren(
            el("div", { class: "pwr-empty" }, "Type a throwaway example above (or click 'Throwaway Example') to inspect length, character diversity, entropy limits, and personal-info overlap.")
          );
          return;
        }
        resultsHost.replaceChildren(
          el(
            "div",
            { class: "pwr-card" },
            el("h3", {}, "Strength Assessment", el("span", { class: "pwr-sev " + (a.level <= 1 ? "high" : a.level === 2 ? "med" : "low") }, a.rating)),
            el(
              "div",
              { class: "pwr-meter-wrap" },
              el("div", { class: "pwr-meter-head" }, el("span", { class: "mu" }, "Overall Score"), el("b", {}, a.score + " / 100")),
              el("div", { class: "pwr-meter-track" }, el("div", { class: "pwr-meter-fill lvl-" + a.level, style: "width:" + a.score + "%" }))
            ),
            el(
              "div",
              { class: "pwr-stats" },
              el("div", { class: "pwr-stat" }, el("div", { class: "pwr-stat-val" }, String(a.len)), el("div", { class: "pwr-stat-lbl" }, "Characters (" + a.uniqueCount + " unique)")),
              el("div", { class: "pwr-stat" }, el("div", { class: "pwr-stat-val" }, String(a.pool)), el("div", { class: "pwr-stat-lbl" }, "Character Pool Size")),
              el("div", { class: "pwr-stat" }, el("div", { class: "pwr-stat-val" }, a.adjustedBits.toFixed(1) + " b"), el("div", { class: "pwr-stat-lbl" }, "Adjusted Entropy")),
              el("div", { class: "pwr-stat" }, el("div", { class: "pwr-stat-val" }, a.shannonBits.toFixed(1) + " b"), el("div", { class: "pwr-stat-lbl" }, "Shannon Entropy"))
            ),
            el(
              "div",
              { class: "pwr-hero-meta" },
              el("span", { class: "pwr-pill " + (a.classes.hasLower ? "ok" : "") }, "Lowercase: " + (a.classes.hasLower ? "Yes" : "No")),
              el("span", { class: "pwr-pill " + (a.classes.hasUpper ? "ok" : "") }, "Uppercase: " + (a.classes.hasUpper ? "Yes" : "No")),
              el("span", { class: "pwr-pill " + (a.classes.hasDigit ? "ok" : "") }, "Digits: " + (a.classes.hasDigit ? "Yes" : "No")),
              el("span", { class: "pwr-pill " + (a.classes.hasSymbol ? "ok" : "") }, "Symbols: " + (a.classes.hasSymbol ? "Yes" : "No"))
            )
          ),
          el(
            "div",
            { class: "pwr-grid" },
            el(
              "div",
              { class: "pwr-card" },
              el("h3", {}, "Weakness Breakdown"),
              a.weaknesses.length
                ? el("ul", { class: "lim" }, a.weaknesses.map((w) => el("li", {}, w)))
                : el("p", { class: "mu" }, "No obvious structural weaknesses, sequences, or profile overlaps detected.")
            ),
            el(
              "div",
              { class: "pwr-card" },
              el("h3", {}, "Security Recommendations"),
              el("ul", { class: "lim" }, a.recommendations.map((r) => el("li", {}, r)))
            )
          ),
          el("p", { class: "note" }, "Entropy Limitations: Pool-based and Shannon entropy assume uniform random selection. Human-chosen words, leaked passwords, or cultural references have far lower real-world security than raw bit counts suggest.")
        );
      }

      pwInput.addEventListener("input", () => {
        state.passwordInput = pwInput.value;
        updateAnalysisView();
      });

      const toggleBtn = el("button", {
        type: "button",
        onclick: () => {
          state.showPassword = !state.showPassword;
          pwInput.type = state.showPassword ? "text" : "password";
          toggleBtn.textContent = state.showPassword ? "Hide" : "Show";
        }
      }, state.showPassword ? "Hide" : "Show");

      updateAnalysisView();

      return el(
        "div",
        { class: "pwr-wrap" },
        el("p", { class: "note" }, "Never paste real personal or production passwords. Entered text is analyzed locally in memory and is never stored or transmitted."),
        el(
          "div",
          { class: "pwr-card" },
          el("h3", {}, "Password Strength & Profile-Overlap Analyzer"),
          el("div", { class: "pwr-pw-box" }, pwInput, toggleBtn),
          el("div", { class: "row" },
            el("button", {
              type: "button",
              onclick: () => {
                state.passwordInput = "Milo1998!";
                pwInput.value = state.passwordInput;
                updateAnalysisView();
              }
            }, "Throwaway Example"),
            el("button", {
              type: "button",
              class: "dng",
              onclick: () => {
                state.passwordInput = "";
                state.lastAnalysis = null;
                pwInput.value = "";
                updateAnalysisView();
                showToast("Password input cleared");
              }
            }, "Clear")
          )
        ),
        resultsHost
      );
    }

    function renderSecureGenerator() {
      const outBox = el("div", { class: "pwr-gen-out", "aria-live": "polite" });
      const metaBox = el("div", { class: "pwr-hero-meta" });
      const meterFill = el("div", { class: "pwr-meter-fill" });
      const meterLbl = el("b", {}, "");

      function regenerate() {
        const opts = { ...state.genOpts, mode: state.genMode };
        const pw = generateSecurePassword(opts);
        if (!pw) {
          state.lastGenerated = "";
          outBox.textContent = "Select at least one character set.";
          meterFill.style.width = "0%";
          meterLbl.textContent = "—";
          metaBox.replaceChildren();
          return;
        }
        state.lastGenerated = pw;
        outBox.textContent = pw;
        const a = analyzePasswordStrength(pw, createEmptyProfile(), []);
        meterFill.className = "pwr-meter-fill lvl-" + a.level;
        meterFill.style.width = a.score + "%";
        meterLbl.textContent = a.rating + " (~" + a.upperBoundBits.toFixed(0) + " bits max)";
        metaBox.replaceChildren(
          el("span", { class: "pwr-pill ok" }, "Web Crypto CSPRNG"),
          el("span", { class: "pwr-pill" }, "Length: " + a.len),
          el("span", { class: "pwr-pill" }, "Independent of Profile")
        );
      }

      const modeSel = el("select", { id: "pwr-gen-mode" },
        el("option", { value: "chars" }, "Random Character Password"),
        el("option", { value: "passphrase" }, "Random Word Passphrase")
      );
      modeSel.value = state.genMode;

      const optsHost = el("div", { class: "pwr-form-grid" });

      function renderOpts() {
        if (state.genMode === "chars") {
          const lenIn = el("input", { type: "number", min: "8", max: "64", value: String(state.genOpts.length) });
          lenIn.addEventListener("input", () => { state.genOpts.length = Number(lenIn.value) || 16; regenerate(); });

          const mkChk = (key, label) => {
            const c = el("input", { type: "checkbox", checked: state.genOpts[key] ? true : null });
            c.addEventListener("change", () => { state.genOpts[key] = c.checked; regenerate(); });
            return el("label", { class: "pwr-chk-item" }, c, label);
          };

          optsHost.replaceChildren(
            el("div", { class: "pwr-field" }, el("label", {}, "Password Length (8–64)"), lenIn),
            el("div", { class: "pwr-chk-list" },
              mkChk("upper", "Uppercase (A–Z)"),
              mkChk("lower", "Lowercase (a–z)"),
              mkChk("digits", "Numbers (0–9)"),
              mkChk("symbols", "Special Characters (!@#$…)"),
              mkChk("noAmbiguous", "Exclude Ambiguous (0, O, 1, l, I)")
            )
          );
        } else {
          const wordsIn = el("input", { type: "number", min: "4", max: "10", value: String(state.genOpts.words) });
          wordsIn.addEventListener("input", () => { state.genOpts.words = Number(wordsIn.value) || 5; regenerate(); });

          const sepSel = el("select", {},
            el("option", { value: "-" }, "Hyphen (-)"),
            el("option", { value: "_" }, "Underscore (_)"),
            el("option", { value: "." }, "Period (.)"),
            el("option", { value: " " }, "Space"),
            el("option", { value: "none" }, "None")
          );
          sepSel.value = state.genOpts.separator;
          sepSel.addEventListener("change", () => { state.genOpts.separator = sepSel.value; regenerate(); });

          const mkChk = (key, label) => {
            const c = el("input", { type: "checkbox", checked: state.genOpts[key] ? true : null });
            c.addEventListener("change", () => { state.genOpts[key] = c.checked; regenerate(); });
            return el("label", { class: "pwr-chk-item" }, c, label);
          };

          optsHost.replaceChildren(
            el("div", { class: "pwr-field" }, el("label", {}, "Word Count (4–10)"), wordsIn),
            el("div", { class: "pwr-field" }, el("label", {}, "Separator"), sepSel),
            el("div", { class: "pwr-chk-list" },
              mkChk("capitalize", "Capitalize Words"),
              mkChk("addNumber", "Append Random 2-Digit Number")
            )
          );
        }
      }

      modeSel.addEventListener("change", () => {
        state.genMode = modeSel.value;
        renderOpts();
        regenerate();
      });

      renderOpts();
      regenerate();

      return el(
        "div",
        { class: "pwr-wrap" },
        el(
          "div",
          { class: "pwr-card" },
          el("h3", {}, "Cryptographically Secure Password Generator", el("span", { class: "pwr-pill ok" }, "window.crypto.getRandomValues")),
          el("p", { class: "mu" }, "Generated credentials are 100% independent of your personal profile and use unbiased rejection sampling."),
          el("div", { class: "pwr-field", style: "max-width:300px" }, el("label", { for: "pwr-gen-mode" }, "Generation Mode"), modeSel),
          optsHost,
          outBox,
          el(
            "div",
            { class: "pwr-meter-wrap" },
            el("div", { class: "pwr-meter-head" }, el("span", { class: "mu" }, "Estimated Strength"), meterLbl),
            el("div", { class: "pwr-meter-track" }, meterFill)
          ),
          metaBox,
          el(
            "div",
            { class: "row" },
            el("button", { type: "button", class: "pri", onclick: regenerate }, "Regenerate"),
            el("button", {
              type: "button",
              onclick: (e) => {
                if (!state.lastGenerated) return;
                copyText(state.lastGenerated, e.currentTarget);
                showToast("Generated credential copied to clipboard");
              }
            }, "Copy to Clipboard")
          )
        )
      );
    }

    function renderSecurityReport(pred) {
      const pre = el("pre", { class: "pwr-report-pre" });
      const refreshReport = () => {
        const txt = buildReportText(state, pred);
        pre.textContent = txt;
        printHost.replaceChildren(
          el("h1", {}, "Bug Bounty Arsenal — Password Security Research Report"),
          el("pre", {}, txt)
        );
      };

      const checklistEl = el(
        "div",
        { class: "pwr-chk-list" },
        HYGIENE_CHECKLIST.map((item) => {
          const chk = el("input", { type: "checkbox", checked: state.checklist[item.id] ? true : null });
          chk.addEventListener("change", () => {
            state.checklist[item.id] = chk.checked;
            refreshReport();
          });
          return el("label", { class: "pwr-chk-item" }, chk, item.text);
        })
      );

      refreshReport();

      return el(
        "div",
        { class: "pwr-wrap" },
        el(
          "div",
          { class: "pwr-grid-2" },
          el(
            "div",
            { class: "pwr-card" },
            el("h3", {}, "Interactive Password Hygiene Checklist"),
            checklistEl,
            el("div", { class: "row" },
              el("button", {
                type: "button",
                class: "pri",
                onclick: () => {
                  downloadText("password-security-research-report.txt", "text/plain", pre.textContent);
                  showToast("Downloaded TXT report");
                }
              }, "Download .TXT"),
              el("button", {
                type: "button",
                onclick: () => window.print()
              }, "Print / Save as PDF"),
              el("button", {
                type: "button",
                onclick: (e) => {
                  copyText(pre.textContent, e.currentTarget);
                  showToast("Report copied to clipboard");
                }
              }, "Copy Report")
            )
          ),
          el(
            "div",
            { class: "pwr-card" },
            el("h3", {}, "Report Preview"),
            pre
          )
        )
      );
    }

    function renderDocumentation() {
      const sections = [
        {
          title: "1. Tool Purpose & Scope",
          body: "The Personal Password Pattern Analyzer & Security Research Toolkit is a defensive cybersecurity education tool. It helps students, researchers, and security advocates understand how personal information influences password selection and creates predictable structural patterns."
        },
        {
          title: "2. How Each Feature Works",
          body: "Profile Builder models fictional or consent-based personal attributes in memory. Pattern Analysis maps those attributes to high-level structural risks and abstract diagrams. Password Analyzer evaluates a sample password for length, character diversity, entropy limits, sequences, dictionary patterns, and overlap with the active profile. Secure Generator produces independent random credentials via Web Crypto. Security Report summarizes findings for TXT or PDF export."
        },
        {
          title: "3. Password Predictability Concepts",
          body: "Attackers rarely guess passwords uniformly at random. Instead, auditing engines apply rule-based transformations (capitalization, common suffixes like birth years, and deterministic leetspeak swaps) against personal data and leaked corpora. Even a 12-character password can be weak if it consists of a pet name plus a 4-digit year."
        },
        {
          title: "4. Password Security Best Practices",
          body: "Follow NIST SP 800-63B principles: prioritize length (14+ characters or 4+ random words), avoid personal information and predictable substitutions, use a unique credential for every service, store credentials in a password manager, and enable MFA or passkeys."
        },
        {
          title: "5. Privacy Architecture",
          body: "Zero data leaves your browser. No profile inputs, sample passwords, or generated credentials are written to localStorage, IndexedDB, cookies, or network requests. Resetting the profile or navigating away clears all in-memory research state."
        },
        {
          title: "6. Technical Implementation & Entropy Limitations",
          body: "Random generation uses window.crypto.getRandomValues() with rejection sampling to eliminate modulo bias. Entropy estimates (pool-based upper bound, Shannon entropy, and heuristic adjusted bits) are mathematical approximations only and cannot detect external data breaches or cultural idioms."
        },
        {
          title: "7. Ethical Usage Guidelines",
          body: "Use this toolkit strictly for education, security awareness training, and authorized defensive assessments. Never enter real sensitive passwords into any web form, and never use security research tools against systems without explicit authorization."
        }
      ];

      return el(
        "div",
        { class: "pwr-wrap" },
        el(
          "div",
          { class: "pwr-grid" },
          sections.map((s) =>
            el("div", { class: "pwr-card" }, el("h3", {}, s.title), el("p", { class: "mu" }, s.body))
          )
        )
      );
    }

    const heroHost = el("div");
    function updateHeroPillCounts() {
      const pred = analyzeProfilePredictability(state.profile, state.customAttrs);
      heroHost.replaceChildren(renderHeroBar(pred));
    }

    function renderActiveTab() {
      const pred = analyzeProfilePredictability(state.profile, state.customAttrs);
      heroHost.replaceChildren(renderHeroBar(pred));

      let content;
      switch (state.activeTab) {
        case "profile": content = renderProfileBuilder(); break;
        case "patterns": content = renderPatternAnalysis(pred); break;
        case "analyzer": content = renderPasswordAnalyzer(); break;
        case "generator": content = renderSecureGenerator(); break;
        case "report": content = renderSecurityReport(pred); break;
        case "docs": content = renderDocumentation(); break;
        default: content = renderOverview(pred); break;
      }
      panelHost.replaceChildren(content);
    }

    const tabBar = el(
      "div",
      { class: "pwr-tabs", role: "tablist", "aria-label": "Password Research Toolkit Sections" },
      TABS.map((tb) => {
        const b = el(
          "button",
          {
            type: "button",
            class: "pwr-tab",
            role: "tab",
            "aria-selected": String(tb.id === state.activeTab),
            onclick: () => setTab(tb.id)
          },
          tb.label
        );
        tabButtons[tb.id] = b;
        return b;
      })
    );

    app.replaceChildren(
      el("div", { class: "crumb" }, el("a", { href: "#/" }, "Dashboard"), " / ", el("a", { href: "#/cat/" + t.cat }, CATS[t.cat])),
      el("div", { class: "hd" }, el("h1", {}, t.name), el("button", { id: "fv", type: "button", title: "Favorite", "aria-label": "Toggle favorite", onclick: toggleFav })),
      el("p", { class: "mu" }, t.desc),
      el("div", { class: "pwr-wrap" }, heroHost, tabBar, panelHost),
      printHost,
      toastEl
    );

    setFav();
    renderActiveTab();
  }

  add(
    "pwresearch",
    "auth",
    "Personal Password Security Research Toolkit",
    "Educational toolkit analyzing how personal information affects password predictability, plus Web Crypto secure generation and reporting.",
    null,
    {
      page: pwResearchPage,
      kw: "password pattern predictability analyzer generator passphrase entropy security research profile privacy"
    }
  );
})();
