(() => {
  "use strict";
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const root = document.documentElement;
  const reduceMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;
  function escHtml(s) {
    return String(s).replace(/[&<>"']/g, c => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;"
    }[c]));
  }

  /* =========================================================================
     0. INTERNATIONALIZATION (EN / TH — Natural Bilingual Technical Style)
     ========================================================================= */
  const I18N = {
    en: {
      docTitle: "NIDS · Threat Map SOC Console",
      "nav.overview": "Overview",
      "nav.connections": "Connections",
      "nav.allConnections": "All Connections",
      "nav.alerts": "Alerts",
      "nav.attackAlerts": "Attack Alerts",
      "nav.model": "Model Lab",
      "nav.modelMlp": "Model Lab (MLP)",
      "nav.datasets": "Datasets",
      "nav.optics": "Optics & Settings",
      "nav.opticsShort": "Optics",
      "nav.settings": "Settings",

      "shell.sbBrandSub": "Threat Map Console",
      "shell.mainNavAria": "Main navigation",
      "shell.searchPages": "Search pages",
      "shell.searchPagesAria": "Search sidebar pages",
      "shell.secMonitor": "Monitor",
      "shell.secIntel": "Intelligence",
      "shell.secSystem": "System",
      "shell.secModel": "Model",
      "shell.secDisplay": "Display",
      "shell.sampleTip": "Reload and score sample_traffic.csv with TensorFlow",
      "shell.expandSb": "Expand sidebar",
      "shell.docNavAria": "Documentation navigation",
      "shell.docPagesAria": "Documentation pages",
      "shell.docBrandSub": "· Documentation View",
      "shell.moveTop": "Move menu to top",
      "shell.moveTopTitle": "Switch navigation to horizontal top bar",
      "shell.moveLeftTitle": "Move menu to left sidebar",
      "shell.sceneAria": "Backdrop scene",
      "shell.sceneRibbons": "Ribbons",
      "shell.sceneSilk": "Silk",
      "shell.sceneThreatMap": "Threat Map",
      "shell.docBtn": "Doc",
      "shell.docTitleOn": "Plain Doc Style active — click to return to Glass mode",
      "shell.docTitleOff": "Plain Doc Style — calm, flat paper layout with no animations",
      "shell.opticsAria": "Glass rendering mode",
      "shell.opticsLiquid": "Liquid",
      "shell.opticsBlur": "CSS Blur",
      "shell.langAria": "Interface language",
      "shell.themeTitleDocLight": "Switch to Dark Paper",
      "shell.themeTitleDocDark": "Switch to Light Paper",
      "shell.themeTitleGlass": "Toggle Dark / Light Glass",
      "shell.themeDocLight": "Light paper",
      "shell.themeDocDark": "Dark paper",
      "shell.themeGlassLight": "Light glass",
      "shell.themeGlassDark": "Dark glass",
      "shell.opticsBadgeDoc": "PLAIN DOC STYLE &middot; <b>FLAT</b> &middot; HIGH CONTRAST",
      "shell.opticsBadgeGlass": "IOR <b id=\"iorBadge\">{ior}</b> &middot; SNELL 3D &middot; RGB PRISM",
      "shell.footNote": "CS461 NIDS Threat Map Console · real predictions on sample_traffic.csv · real Colab metrics from experiment_results.csv",
      "shell.dockAria": "Primary pages",

      "ov.eyebrow": "Network Intrusion Detection",
      "ov.title": "Threat <em>Overview</em>",
      "ov.sub": "BatchNorm MLP threat scoring for 41-feature NSL-KDD traffic",
      "ov.dropAria": "Drop or choose a CSV file",
      "ov.uploadCsv": "Upload CSV",
      "ov.uploadMenuAria": "More upload options",
      "ov.menuUploadCsv": "Upload CSV from computer...",
      "ov.menuTrySample": "Try built-in sample",
      "ov.menuSampleSub": "sample_traffic.csv · 50 rows",
      "ov.menuDlSample": "Download sample CSV",
      "ov.menuDlTemplate": "Download starter template",
      "ov.menuDlTemplateSub": "nids_template.csv · 41 headers + 1 row",
      "ov.menuCsvFormat": "View CSV format & example",
      "ov.menuCsvFormatSub": "Preview rows, columns & file sources",
      "ov.dropPrompt": "Drop a CSV file (41 NSL-KDD columns) to analyze with TensorFlow",
      "ov.fileMeta": "{file} · {n} rows",
      "ov.trySample": "No CSV? Try sample data",
      "ov.trySampleTitle": "Load and score the built-in 50-row sample_traffic.csv with TensorFlow",
      "ov.csvFormatLink": "CSV format?",
      "ov.csvFormatTitle": "See an example NSL-KDD CSV file and download sample or template files",
      "ov.scanning": "Loading sample...",
      "ov.scoringCsv": "Scoring CSV...",
      "ov.kpiTotal": "Connections analyzed",
      "ov.kpiAttack": "Flagged as Attack",
      "ov.kpiNormal": "Judged Normal",
      "ov.kpiNormalMeta": "within baseline",
      "ov.threatScale": "Overall Threat Scale",
      "ov.zoneLow": "Low",
      "ov.zoneMod": "Moderate",
      "ov.zoneModShort": "Mod",
      "ov.zoneElev": "Elevated",
      "ov.zoneElevShort": "Elev",
      "ov.zoneCrit": "Critical",
      "ov.zoneCritShort": "Crit",
      "ov.lvl.crit": "CRITICAL",
      "ov.lvl.elev": "ELEVATED",
      "ov.lvl.mod": "MODERATE",
      "ov.lvl.low": "LOW",
      "ov.dtsNoteAboveCrit": "{diff}% above Critical threshold (55%) — immediate review recommended",
      "ov.dtsNoteAtCrit": "At Critical threshold (55%) — immediate review recommended",
      "ov.dtsNoteElev": "{diff}% below Critical (55%) — review flagged connections",
      "ov.dtsNoteMod": "{diff}% below Elevated (30%) — mild anomalous activity",
      "ov.dtsNoteLow": "Within routine baseline — no widespread attack pattern",
      "ov.dtsCnt": "{a} of {n} flagged",
      "ov.chartTitle": "Attack probability ranking",
      "ov.chartHintAll": "All {n} rows sorted highest to lowest · click any bar to inspect NSL-KDD features",
      "ov.chartHintSampled": "{n} rows sorted highest to lowest ({max} evenly sampled bars) · click any bar to inspect",
      "ov.axisHigh": "most suspicious",
      "ov.axisLow": "least suspicious",
      "ov.barTip": "Row #{row} · {proto}/{service}/{flag} · {pct} (click)",
      "ov.threshold": "Threshold",
      "ov.thresholdAria": "Attack threshold",
      "ov.tblTitle": "Most suspicious connections",
      "ov.tblHint": "Top {top} of {n} rows · click any row for full feature breakdown",
      "ov.allRowsBtn": "All {n} rows &rarr;",
      "ov.threatMeter": "Threat meter",
      "ov.attackShare": "ATTACK SHARE",
      "ov.threatFoot": "<b id=\"gCnt\">{a}</b> of <span id=\"gTot\">{n}</span> connections flagged as Attack",
      "ov.flaggedServices": "Flagged services",
      "ov.svcBadge": "{n} flagged",
      "ov.donutFlagged": "FLAGGED",
      "ov.noneFlaggedAbove": "None flagged above {t}.",
      "ov.noneFlagged": "None flagged.",
      "ov.flagsLbl": "Flags",
      "ov.mlpTitle": "Trained MLP model",
      "ov.labBtn": "Lab &rarr;",
      "ov.kddNote": "<b>KDDTest+ note:</b> 3,889 missed unseen attacks, 298 false alarms. 17 test attack types never appear in training.",

      "metrics.testAcc": "Test accuracy",
      "metrics.finalTestAcc": "Final Test Accuracy",

      "tbl.row": "Row",
      "tbl.prediction": "Prediction",
      "tbl.likelyType": "Likely type",
      "tbl.prob": "Attack probability",
      "tbl.protocol": "Protocol",
      "tbl.service": "Service",
      "tbl.flag": "Flag",
      "tbl.verdictAtk": "Attack",
      "tbl.verdictNor": "Normal",

      "guide.btn": "Attack Guide",
      "guide.title": "Beginner Attack Guide",
      "guide.closeAria": "Hide attack guide",
      "guide.dosPill": "DoS · Flood",
      "guide.dosDesc": "Overloads a server with fake traffic so real users get locked out — like jamming a shop doorway with a crowd (S0, ecr_i, RSTR).",
      "guide.probePill": "Probe · Scan",
      "guide.probeDesc": "Knocks on hundreds of digital ports to map open services and find weak spots before breaking in (e.g. REJ sweeps).",
      "guide.r2lPill": "R2L · Break-in",
      "guide.r2lDesc": "Attempts unauthorized access from outside over the network, such as password guessing or exploiting a web/FTP/mail service.",
      "guide.u2rPill": "U2R · Root Takeover",
      "guide.u2rDesc": "Starts from a regular user account and tricks the system into granting full administrator (root) control (e.g. root_shell = 1).",
      "guide.terms": "<span><code>SF</code> Normal finish</span><span><code>REJ</code> Rejected</span><span><code>S0</code> No reply (SYN only)</span><span><code>RSTR</code> Abrupt reset</span><span><code>tcp / udp / icmp</code> Network protocols</span>",
      "guide.note": "Note: Your MLP predicts Attack vs. Normal (binary). The Likely type column matches traffic signals—or shows the exact NSL-KDD attack name when your CSV includes a label column.",

      "atk.cat.dos": "DoS · Denial of Service",
      "atk.cat.probe": "Probe · Reconnaissance",
      "atk.cat.r2l": "R2L · Remote Break-in",
      "atk.cat.u2r": "U2R · Privilege Escalation",
      "atk.cat.anom": "Anomalous Pattern",
      "atk.cat.normal": "Normal · Baseline Traffic",

      "atk.cue.syn": "DoS · SYN Flood",
      "atk.cue.ping": "DoS · Ping Flood",
      "atk.cue.web": "DoS · Web Flood",
      "atk.cue.scan": "Probe · Port Scan",
      "atk.cue.comp": "R2L · Compromise",
      "atk.cue.session": "R2L · Suspicious",
      "atk.cue.root": "U2R · Root Shell",
      "atk.cue.anom": "Anomaly",
      "atk.cue.normal": "Baseline",
      "atk.cue.falseAlarm": "Actual: normal",

      "atk.title.syn": "SYN Flood Pattern",
      "atk.title.ping": "ICMP / Ping Flood Pattern",
      "atk.title.web": "Web / HTTP Flood Pattern",
      "atk.title.scan": "Port Scan / Reconnaissance Pattern",
      "atk.title.comp": "System Compromise Pattern",
      "atk.title.session": "Suspicious Remote Session Pattern",
      "atk.title.root": "Root / Admin Escalation Pattern",
      "atk.title.anom": "Anomalous Attack Pattern",
      "atk.title.normal": "Normal Baseline Connection",
      "atk.title.falseAlarm": "Flagged Above Cutoff (CSV Label: normal)",

      "atk.desc.syn": "Floods a server with unfinished TCP connection starts (S0 = no reply) to exhaust its memory so normal visitors get blocked — like jamming a store doorway with a crowd.",
      "atk.desc.ping": "Sends a rapid wave of ICMP echo ('ping') packets to overwhelm the target's bandwidth or CPU so legitimate traffic slows down or drops.",
      "atk.desc.web": "Holds open or repeatedly resets heavy HTTP web sessions (RSTR) to tie up the web server and prevent normal browsing.",
      "atk.desc.scan": "Probes many ports or services in quick succession and gets rejected (REJ) — like walking down a hallway testing which doors are unlocked before breaking in.",
      "atk.desc.comp": "Shows signs that an outside connection triggered system compromise flags (num_compromised / hot), typical of an exploit attempt against a running service.",
      "atk.desc.session": "Unusual remote service activity (e.g. telnet, FTP, or mail) that deviates sharply from routine sessions, consistent with unauthorized remote access probes.",
      "atk.desc.root": "Triggered a root shell indicator (root_shell = 1), which warns that a normal session may have attempted to gain full administrator control.",
      "atk.desc.anom": "Flagged from a learned combination of duration, service, bytes, and host history across the 41 NSL-KDD features without matching a single simple rule.",
      "atk.desc.normal": "Matches routine everyday traffic: clean handshake completion, low error rates, and normal byte volume for this service.",
      "atk.desc.falseAlarm": "The MLP scored this row above your current threshold, but the CSV's ground-truth label marks it as normal (a false alarm at this cutoff).",

      "atk.famDesc.dos": "Denial of Service (DoS) attack: floods or crashes a server with abusive traffic so legitimate users cannot access the service.",
      "atk.famDesc.probe": "Probe / Reconnaissance attack: scans the network to discover live hosts, open ports, and weak spots before a deeper intrusion.",
      "atk.famDesc.r2l": "Remote-to-Local (R2L) attack: attempts to gain unauthorized access to a machine from outside over the network.",
      "atk.famDesc.u2r": "User-to-Root (U2R) attack: exploits a local flaw to escalate a regular user account into full administrator (root) privileges.",

      "atk.src.cue": "MLP predicts Attack vs. Normal ({pct}) · Pattern cue inferred from traffic signals ({signals}).",
      "atk.src.csv": "Verified from uploaded CSV label column: {label} · MLP verdict: {verdict} ({pct}).",
      "atk.src.normal": "MLP predicts Normal ({pct} attack probability, below cutoff {t}).",

      "atk.tip.syn": "SYN Flood (DoS): Floods server with half-open TCP starts (S0) so real users can't connect.",
      "atk.tip.ping": "Ping Flood (DoS): Rapid ICMP echo burst (ecr_i) aimed at saturating bandwidth or CPU.",
      "atk.tip.web": "Web Flood (DoS): Heavy or abruptly reset HTTP sessions (RSTR) meant to tie up a web server.",
      "atk.tip.scan": "Port Scan (Probe): Rapidly knocks on ports (many REJ replies) to map open services & weak spots.",
      "atk.tip.comp": "Compromise (R2L): Triggered compromise indicators (num_compromised / hot) on an external service.",
      "atk.tip.session": "Suspicious Session (R2L): Unusual remote FTP/Telnet/mail behavior flagged by the model.",
      "atk.tip.root": "Root Escalation (U2R): Root shell flag triggered — possible attempt to gain full admin control.",
      "atk.tip.anom": "Anomalous Attack: Flagged by the MLP from combined 41-feature traffic patterns.",
      "atk.tip.normal": "Normal Baseline: Routine connection below the attack threshold.",
      "atk.tip.falseAlarm": "Possible False Alarm: Model flagged this row, while the CSV's actual label is normal.",

      "atk.lbl.neptune": "SYN flood attack that sends endless half-open TCP handshakes so the server runs out of connection slots.",
      "atk.lbl.smurf": "ICMP ping amplification flood that bounces echo packets across a network to drown one target.",
      "atk.lbl.back": "Web server overload attack sending huge malformed HTTP requests to slow down Apache/web services.",
      "atk.lbl.apache2": "HTTP flood sending requests with oversized headers to exhaust an Apache web server's memory.",
      "atk.lbl.teardrop": "Sends broken, overlapping network packet fragments designed to crash the target's OS.",
      "atk.lbl.pod": "Ping of Death — sends an oversized ICMP ping packet to freeze or reboot vulnerable machines.",
      "atk.lbl.land": "Spoofs a packet whose source and destination match the victim, trapping the machine in a loop.",
      "atk.lbl.mailbomb": "Floods a mail server with thousands of messages to fill disk space or stall email delivery.",
      "atk.lbl.processtable": "Opens rapid connections to exhaust the server's process table so no new tasks can start.",
      "atk.lbl.udpstorm": "Triggers an endless loop of UDP packets between two services to choke network bandwidth.",
      "atk.lbl.satan": "Automated vulnerability scanner probing hosts for known misconfigurations and weak services.",
      "atk.lbl.portsweep": "Scans many ports on a target machine to see which network services are open and listening.",
      "atk.lbl.ipsweep": "Sweeps across IP addresses to map out which computers are alive on the network.",
      "atk.lbl.nmap": "Network mapping scan used to fingerprint open ports and operating systems.",
      "atk.lbl.mscan": "Multi-host vulnerability scanner sweeping networks for common security holes.",
      "atk.lbl.saint": "Security auditing probe used to gather intelligence on exposed services and flaws.",
      "atk.lbl.guess_passwd": "Brute-force attack repeatedly guessing usernames and passwords to break into an account.",
      "atk.lbl.warezclient": "Unauthorized download of hidden files hosted on a compromised FTP server.",
      "atk.lbl.warezmaster": "Abuses anonymous FTP write access to stash unauthorized files on a server.",
      "atk.lbl.ftp_write": "Exploits misconfigured FTP permissions to plant files and gain unauthorized login access.",
      "atk.lbl.httptunnel": "Hides unauthorized remote commands inside regular HTTP web traffic to slip past firewalls.",
      "atk.lbl.snmpgetattack": "Queries SNMP network management with guessed community strings to leak device info.",
      "atk.lbl.snmpguess": "Repeatedly guesses SNMP credentials to take control of routers or network devices.",
      "atk.lbl.sendmail": "Exploits a mail-server vulnerability to execute unauthorized commands remotely.",
      "atk.lbl.named": "Exploits a DNS name-server bug to gain remote unauthorized access.",
      "atk.lbl.worm": "Self-spreading malicious program scanning and infecting vulnerable machines over the network.",
      "atk.lbl.buffer_overflow": "Overwrites program memory with crafted input to hijack execution and gain admin (root) control.",
      "atk.lbl.rootkit": "Hidden toolkit installed to maintain secret administrator (root) access on a compromised host.",
      "atk.lbl.sqlattack": "Injects malicious database commands to escalate privileges or read restricted data.",
      "atk.lbl.xterm": "Exploits a terminal-emulator flaw to elevate a regular user session to root.",
      "atk.lbl.ps": "Exploits a system process-viewer race condition to obtain root privileges.",

      "conn.eyebrow": "{file} · {n} records",
      "conn.title": "All <em>Connections</em>",
      "conn.sub": "Filter, search, sort, and click any connection row to inspect its raw NSL-KDD features.",
      "conn.byProto": "By protocol",
      "conn.byProtoHint": "Crimson = Attack, Green = Normal (attacks / total)",
      "conn.byFlag": "By connection flag",
      "conn.byFlagHint": "SF = normal finish, REJ = rejected, S0 = no reply, RSTR = reset",
      "conn.filterAll": "All",
      "conn.filterAtk": "Attack",
      "conn.filterNor": "Normal",
      "conn.searchPh": "Filter row, protocol, service, flag...",
      "conn.countTop": "Top {max} of {n} matching",
      "conn.countShow": "Showing {shown} of {total}",
      "conn.empty": "No connections match your filter.",

      "model.eyebrow": "CS461 Model Tuning & Optimization",
      "model.title": "Model <em>Lab</em>",
      "model.sub": "All 17 measured Colab runs from <span class=\"mono\">experiment_results.csv</span>.",
      "model.archTitle": "Network architecture (MLP + Batch Normalization)",
      "model.archHint": "41 NSL-KDD features &rarr; StandardScaler (38 numeric) + OneHotEncoder (3 categorical) = 122 inputs &rarr; sigmoid P(attack) &middot; hover any node to inspect",
      "model.pulseStyleAria": "Signal pulse style",
      "model.pulseSpeedAria": "Signal pulse speed",
      "model.photons": "Photons",
      "model.wavefront": "Wavefront",
      "model.spdLive": "1x Live",
      "model.spdBurst": "Burst",
      "model.archDocNote": "Static diagram · hover nodes to inspect",
      "model.archSvgAria": "Interactive MLP neural network architecture diagram",
      "model.arch0T0": "122 inputs",
      "model.arch0T1": "scaled + one-hot",
      "model.arch0Tag": "INPUT · COLUMNTRANSFORMER",
      "model.arch0Desc": "StandardScaler normalizes 38 numeric features while OneHotEncoder expands protocol, service, and flag (fit on training data only).",
      "model.arch0Stat": "41 raw columns → 122 model inputs",
      "model.arch1T0": "Dense 64",
      "model.arch1T1": "BatchNorm + ReLU",
      "model.arch1Tag": "DENSE 64 · BATCHNORM + RELU",
      "model.arch1Desc": "Combines inputs into 64 learned patterns and normalizes activations each batch so weights generalize better on unseen traffic.",
      "model.arch1Stat": "Boosted KDDTest+ acc: 78.63% → 81.43%",
      "model.arch2T0": "Dense 32",
      "model.arch2T1": "BatchNorm + ReLU",
      "model.arch2Tag": "DENSE 32 · BATCHNORM + RELU",
      "model.arch2Desc": "Compresses representations into 32 high-level features using ReLU non-linearity and Batch Normalization (Adam lr = 0.001, 30 epochs).",
      "model.arch2Stat": "Val acc 99.60% · F1 score 0.810",
      "model.arch3T0": "Output",
      "model.arch3T1": "sigmoid P(attack)",
      "model.arch3Tag": "OUTPUT · SIGMOID P(ATTACK)",
      "model.arch3Desc": "Squashes the final score into a 0–100% attack probability. Connections above the 0.50 cutoff are flagged as Attack.",
      "model.arch3Stat": "Precision 0.968 · Recall 0.697 on KDDTest+",
      "model.expTitle": "All 17 Colab tuning experiments",
      "model.expHint": "Bar = Test Acc (70–100%) · tick = Val Acc (~99.5%) · click any row for full metrics",
      "model.expAll": "All",
      "model.expOpt": "Optimizers",
      "model.expReg": "Regularization",
      "model.expBs": "Batch / LR",
      "model.expId": "Experiment ID",
      "model.expOptLr": "Optimizer / LR",
      "model.expBsEp": "Batch / Epochs",
      "model.expValTest": "Val / Test Acc",
      "model.expPrf": "Prec / Rec / F1",
      "model.expTime": "Train Time",
      "model.epUnit": "{ep} ep",
      "model.secUnit": "{sec}s",
      "model.valAccTitle": "Val Acc {v}%",
      "model.genTitle": "Generalization & threshold trade-off",
      "model.genHint": "Why lowering the cutoff barely helps on KDDTest+",
      "model.thr050": "Threshold 0.50 (final model)",
      "model.thr010": "Threshold 0.10 (aggressive)",
      "model.missedAtk": "Missed attacks",
      "model.falseAlarms": "False alarms",
      "model.takeaway": "<b>Key takeaway:</b> Dropping threshold to 0.10 only lifts recall from <b>0.697</b> to <b>0.720</b> while adding 78 false alarms. Unseen attack types (17 in KDDTest+ absent from training) are the true bottleneck.",
      "model.honest": "<b>Honest finding:</b> Combining every regularization technique (<b>80.07%</b>) did not beat Batch Normalization alone (<b>81.43%</b>).",

      "optics.eyebrow": "WebGL SDF Refraction Lab & Preferences",
      "optics.title": "Optics &amp; <em>Settings</em>",
      "optics.sub": "Fine-tune Snell 3D refraction, glass clarity, and Threat Map glow intensity.",
      "optics.resetTitle": "Restore factory Threat Map scene, glass sliders, theme polarity, Doc options, and 0.50 threshold",
      "optics.resetBtn": "Reset to default",
      "optics.langTitle": "Language / ภาษา",
      "optics.langDesc": "Switch interface copy between English and natural bilingual Thai (saved automatically)",
      "optics.docTitle": "Plain Doc style (no-flash mode)",
      "optics.docDesc": "Calm, flat paper layout with crisp contrast and zero animations — easier on the eyes",
      "optics.docEnable": "Enable Plain Doc",
      "optics.docDisable": "Switch to Glass",
      "optics.docNavTitle": "Doc navigation placement",
      "optics.docNavDesc": "Choose a classic left documentation sidebar or clean horizontal top tabs",
      "optics.docNavAria": "Plain Doc navigation placement",
      "optics.navLeft": "Left sidebar",
      "optics.navTop": "Top bar",
      "optics.docPaperTitle": "Doc light paper tone",
      "optics.docPaperDesc": "Warm glare-free cream parchment (default) or crisp GitHub white",
      "optics.docPaperAria": "Plain Doc paper finish",
      "optics.paperWarm": "Warm paper",
      "optics.paperWhite": "Crisp white",
      "optics.docBanner": "<b>Plain Doc Style is active.</b> The WebGL glass sliders below apply when switching back to Threat Map, Ribbons, or Silk.",
      "optics.modeTitle": "Glass rendering mode",
      "optics.modeDesc": "Switch between real WebGL Snell 3D liquid glass and standard CSS blur",
      "optics.iorTitle": "Refractive index (IOR)",
      "optics.iorDesc": "Controls how strongly glass rims bend the map & arcs (default 1.50)",
      "optics.dispTitle": "RGB prism dispersion",
      "optics.dispDesc": "Chromatic light splitting along curved optical glass bezels",
      "optics.frostTitle": "Interior frost diffusion",
      "optics.frostDesc": "Lower values keep the world map sharp right through each card (default 16%)",
      "optics.shineTitle": "Background shine",
      "optics.shineDesc": "Controls how bright the Threat Map / backdrop glows (saved automatically)",
      "optics.polarityTitle": "Light / Dark polarity",
      "optics.polarityDesc": "Switch between dark and bright light surfaces (works in both Glass and Plain Doc modes)",
      "optics.polarityBtn": "Toggle Dark / Light",
      "optics.thrTitle": "Attack threshold",
      "optics.thrDesc": "Synced globally with Overview, Connections & live Threat Map red arcs",
      "optics.visualTitle": "Visual style & backdrop",
      "optics.visualHint": "Pick an animated glass scene or switch to Plain Doc for distraction-free reading",
      "optics.swRibbons": "Midnight + Blue + Orange",
      "optics.swSilk": "Cobalt + Satin + Hot Pink",
      "optics.swThreatMap": "SOC Radar + Green + Crimson",
      "optics.swDocTitle": "Plain Doc",
      "optics.swDoc": "Flat Paper · High Contrast",
      "optics.dsTrainDesc": "Training + validation (85% / 15% stratified split)",
      "optics.dsTrainRows": "125,973 rows",
      "optics.dsTestDesc": "Held-out final test set (17 unseen attack types)",
      "optics.dsTestRows": "22,544 rows",
      "optics.dsSampleDesc": "50 unlabeled test connections scored live by Flask",
      "optics.dsSampleRows": "50 rows",

      "inspector.aria": "Connection details",
      "inspector.closeAria": "Close inspector",
      "inspector.prevAria": "Previous connection",
      "inspector.nextAria": "Next connection",
      "inspector.rowLabel": "{file} · Row #{row} ({pos}/{total})",
      "inspector.verdictAtk": "Flagged as Attack",
      "inspector.verdictNor": "Judged Normal",
      "inspector.whyAtk": "Why was this flagged?",
      "inspector.whyNor": "Why does this look normal?",
      "inspector.techToggle": "Technical details (NSL-KDD features)",
      "inspector.actualLabel": "Actual label (CSV)",
      "inspector.loggedInYes": "Logged in",
      "inspector.loggedInNo": "Not logged in",
      "inspector.secUnit": "{dur} s",
      "inspector.bytesUnit": "{n} B",
      "inspector.kbUnit": "~{n} KB",
      "inspector.mbUnit": "~{n} MB",
      "inspector.durSec": "{n} seconds",
      "inspector.durMin": "over {n} minutes",
      "inspector.durHr": "over {n} hours",
      "inspector.specProto": "protocol / service / flag",
      "inspector.specSrc": "Data sent (src_bytes)",
      "inspector.specDst": "Data received (dst_bytes)",
      "inspector.specDur": "Duration",
      "inspector.specLogin": "Login status (logged_in)",
      "inspector.specCount": "Hits in 2s (count / srv)",
      "inspector.specSerr": "SYN error rate (serror_rate)",
      "inspector.specRerr": "Reset/reject rate (rerror_rate)",
      "inspector.specHost": "Destination hosts (dst_host_count)",
      "inspector.specFlags": "hot / compromised / root",
      "inspector.honestAtk": "AI (MLP) predicts Attack vs. Normal ({pct}) · Likely type matched from connection behavior",
      "inspector.honestNor": "AI (MLP) predicts Normal ({pct} attack probability, below the {cutoff}% cutoff)",
      "inspector.honestCsv": "CSV ground-truth label: {label} · AI (MLP) verdict: {verdict} ({pct})",
      "inspector.whyRoot": "Detected a sign of full administrator (root) shell access during the session",
      "inspector.whyComp": "Triggered {comp} system compromise warning(s) while sending {src} to {service}",
      "inspector.whyPing": "Sent {count} rapid ping requests in 2 seconds ({src} each) with no response",
      "inspector.whySyn": "Started connections and never replied {pct}% of the time, leaving the server waiting",
      "inspector.whySynBurst": "Fired {count} requests in 2 seconds while sending {src} of actual data",
      "inspector.whyRstrPct": "Nearly every connection cut off abruptly ({pct}%) instead of closing normally",
      "inspector.whyRstrSimple": "Connection cut off abruptly instead of closing normally",
      "inspector.whyLongSendZero": "Kept sending data for {dur} ({src}) with zero response back from the server",
      "inspector.whyLongSend": "Kept sending data for {dur} ({src}) with {dst} returned",
      "inspector.whyBurst": "Sent {count} repeated requests in 2 seconds — far faster than normal human use",
      "inspector.whyRej": "Rejected on {pct}% of attempts — like trying locked doors one after another",
      "inspector.whyScanCount": "Tried connecting {count} times in 2 seconds to discover which services are open",
      "inspector.whyLongIdle": "Stayed open unusually long ({dur}) on {service} with almost no data sent ({src})",
      "inspector.whyBorderline": "AI confidence is borderline at {pct} (close to your {cutoff}% cutoff) — worth a closer look",
      "inspector.whyAtkGeneric": "Unusual combination of {service} traffic ({src} sent) and host history flagged by the AI",
      "inspector.whyNorClean": "Connected and closed cleanly with zero errors (0%)",
      "inspector.whyNorRoutine": "Low error rates and normal connection status ({flag})",
      "inspector.whyNorTransfer": "Routine {service} data exchange ({src} sent · {dst} received)",
      "inspector.whyNorBelow": "Risk score ({pct}) stayed below your {cutoff}% alert cutoff",

      "cmd.inputAria": "Terminal search and commands",
      "cmd.listAria": "Terminal quick filters and commands",
      "cmd.header": "LIVE MATCHES & COMMANDS",
      "cmd.stat": "{file} · {n} rows · T={t}",
      "cmd.hintSelect": "select",
      "cmd.hintRun": "run",
      "cmd.hintTab": "complete",
      "cmd.hintEsc": "close",
      "cmd.docGhost": "Search records...",
      "cmd.rmGhost": "filter REJ, icmp, private...",
      "cmd.badgeRowsAtk": "{total} rows · {atk} Attack",
      "cmd.badgeFlagged": "{total} flagged",
      "cmd.badgeFlows": "{n} flows",
      "cmd.badgeTestAcc": "81.43% test acc",
      "cmd.badgeOpt1": "Option 1",
      "cmd.badgeOpt3": "Option 3",
      "cmd.badgeGlass": "Glass",
      "cmd.badgeDoc": "Plain Doc",
      "cmd.badgeTopBar": "Top bar",
      "cmd.badgeLeftSb": "Left sidebar",
      "cmd.badgeDark": "Dark",
      "cmd.badgeLight": "Light",
      "cmd.badgeDefaults": "Defaults",
      "cmd.badgeZero": "0 hits",
      "cmd.descRej": "Rejected TCP handshakes",
      "cmd.descPriv": "Private service traffic",
      "cmd.descIcmp": "ICMP echo / probe flows",
      "cmd.descModel": "Open Model Lab (MLP)",
      "cmd.descS0": "SYN-only flood attempts",
      "cmd.descRstr": "Abrupt session resets",
      "cmd.descHttp": "HTTP web connections",
      "cmd.descAttacks": "Filter flagged attacks",
      "cmd.descOverview": "Jump to Threat Overview",
      "cmd.descOptics": "Open Optics & Glass Lab",
      "cmd.descScan": "Run live sample scan",
      "cmd.descPhotons": "MLP Photons pulse mode",
      "cmd.descWavefront": "MLP Wire Wavefront mode",
      "cmd.descDocToGlass": "Return to Glass style",
      "cmd.descDocToDoc": "Switch to Plain Doc style",
      "cmd.descTopNav": "Doc mode: horizontal top tabs",
      "cmd.descLeftNav": "Doc mode: left plain-text sidebar",
      "cmd.descThemeDoc": "Toggle Light / Dark paper",
      "cmd.descThemeGlass": "Toggle Dark / Light glass",
      "cmd.descLang": "Switch interface language (EN / TH)",
      "cmd.descReset": "Reset all design & optics settings",
      "cmd.rowInspect": "Inspect {proto} / {service} / {flag}",
      "cmd.filterKey": "filter \"{q}\"",
      "cmd.filterMatch": "Jump to matching flows in Connections",
      "cmd.filterNone": "No rows match in {file}",
      "cmd.empty": "No matching commands. Try REJ, icmp, private, :model, or :lang",

      "toast.dsTrain": "KDDTrain+: 125,973 rows (85% train / 15% val)",
      "toast.dsTest": "KDDTest+: 22,544 rows · 17 unseen attack types",
      "toast.navTop": "Doc menu moved to top bar",
      "toast.navLeft": "Doc menu moved to left sidebar",
      "toast.paperWarm": "Warm glare-free paper selected",
      "toast.paperWhite": "Crisp white paper selected",
      "toast.docOn": "Plain Doc style enabled · calm flat layout",
      "toast.docOff": "Switched back to Glass mode",
      "toast.resetDone": "Settings reset to defaults · Threat Map · IOR 1.50 · T=0.50",
      "toast.scoredSample": "Scored {n} rows · {a} flagged above {t}",
      "toast.scoredUpload": "Scored {file} · {a} of {n} flagged",
      "toast.langEn": "Language switched to English",
      "toast.langTh": "เปลี่ยนภาษาเป็นภาษาไทยแล้ว",
      "toast.dlSample": "Downloaded sample_traffic.csv (50 rows)",
      "toast.dlTemplate": "Downloaded nids_template.csv (41 headers + 1 example row)",
      "toast.dlError": "Could not download file. Make sure app.py is running.",
      "toast.copiedHeaders": "Copied all 41 NSL-KDD column headers",

      "fmt.aria": "CSV format and example",
      "fmt.closeAria": "Close CSV format guide",
      "fmt.eyebrow": "NSL-KDD INPUT GUIDE · 41 COLUMNS",
      "fmt.title": "CSV Format & Example",
      "fmt.intro": "Each row represents one network connection described by 41 NSL-KDD measurements. You can also include an optional label column to display ground-truth attack names.",
      "fmt.exHead": "Example rows from sample_traffic.csv",
      "fmt.tabTable": "Table",
      "fmt.tabRaw": "Raw CSV",
      "fmt.copyHeaders": "Copy headers",
      "fmt.copied": "Copied",
      "fmt.colSample": "Example",
      "fmt.moreCols": "+32 more",
      "fmt.rowTagNormal": "#3 Normal",
      "fmt.rowTagScan": "#2 Port Scan",
      "fmt.rowTagFlood": "#37 Web Flood",
      "fmt.groupsHead": "41 required columns in 4 groups",
      "fmt.g1Title": "Basic connection",
      "fmt.g1Count": "9 cols",
      "fmt.g1Desc": "<code>duration</code>, <code>protocol_type</code>, <code>service</code>, <code>flag</code>, <code>src_bytes</code>, <code>dst_bytes</code>, and packet anomalies",
      "fmt.g2Title": "Login & content signs",
      "fmt.g2Count": "13 cols",
      "fmt.g2Desc": "<code>logged_in</code>, <code>num_failed_logins</code>, <code>num_compromised</code>, <code>root_shell</code>, <code>hot</code>, and shell access counts",
      "fmt.g3Title": "2-second burst stats",
      "fmt.g3Count": "9 cols",
      "fmt.g3Desc": "<code>count</code>, <code>srv_count</code>, <code>serror_rate</code>, <code>rerror_rate</code>, and service-switch ratios within 2 seconds",
      "fmt.g4Title": "Host history (last 100 connections)",
      "fmt.g4Count": "10 cols",
      "fmt.g4Desc": "<code>dst_host_count</code>, <code>dst_host_srv_count</code>, and destination host error rates",
      "fmt.optLabel": "<b>Optional:</b> Include a <code>label</code> column (e.g. <code>normal</code>, <code>neptune</code>, <code>smurf</code>, <code>satan</code>) to show exact ground-truth attack names beside AI predictions.",
      "fmt.allColsToggle": "Show all 41 column names in order",
      "fmt.srcHead": "Where do these CSV files come from?",
      "fmt.src1": "<b>Try right away:</b> Download <b>sample_traffic.csv</b> (50 real rows) below — open it in Excel or Google Sheets, inspect or edit rows, and upload it back.",
      "fmt.src2": "<b>NSL-KDD datasets:</b> Export rows from <b>KDDTest+</b> or <b>KDDTrain+</b> with all 41 header names in row 1 (keep the <code>label</code> column for ground-truth comparison).",
      "fmt.src3": "<b>Real networks:</b> Capture raw packets (<code>.pcap</code>) with Wireshark or tcpdump, then extract 41 flow features into CSV using a network monitor like Zeek or a KDD flow extractor.",
      "fmt.dlSampleBtn": "Download sample CSV",
      "fmt.dlSampleSub": "sample_traffic.csv · 50 rows",
      "fmt.dlTemplateBtn": "Download starter template",
      "fmt.dlTemplateSub": "nids_template.csv · 1 row",

      "csv.actFormat": "See CSV format & example",
      "csv.actDownload": "Download sample_traffic.csv",
      "csv.scanError": "<b>Scan error:</b> {msg}",
      "csv.scoredOk": "<b>{file}</b> scored by TensorFlow MLP: <b>{atk}</b> Attack &middot; <b>{nor}</b> Normal across <b>{n}</b> rows.",
      "csv.offlineMissing": "<b>{file}</b> ({rows} rows): missing <b>{missing}</b> of 41 required NSL-KDD columns (<span class=\"mono\">{sample}</span>).",
      "csv.offlineServerDown": "<b>{file}</b> ({rows} rows) has valid columns, but the Flask server is unreachable. Run <span class=\"mono\">python app.py</span> and open <span class=\"mono\">http://127.0.0.1:5001</span>.",
      "errors.generic": "Could not analyze this CSV file.",
      "errors.missing_columns": "Missing {count} required column(s), for example: {sample}. The CSV needs a header row with all {total} NSL-KDD feature names.",
      "errors.duplicate_columns": "Duplicate column name(s) found: {sample}. Each column header in the CSV must be unique.",
      "errors.empty_csv": "The CSV file has headers, but 0 connection rows.",
      "errors.null_cells": "The file has empty cells in the feature columns. Please fill or remove those rows and try again.",
      "errors.non_numeric": "Non-numeric value(s) found in numeric column(s): {sample}. Please check the CSV and try again.",
      "errors.out_of_range": "Some numeric values are out of range or infinite. Please check extreme numbers in the CSV and try again.",
      "errors.invalid_encoding": "The file could not be decoded as UTF-8 text. Please save it as a UTF-8 CSV and try again.",
      "errors.malformed_csv": "The CSV file format is invalid and could not be parsed. Please check commas and quotes, then try again.",
      "errors.file_too_large": "File exceeds the {max_mb} MB upload limit.",
      "errors.sample_not_found": "sample_traffic.csv was not found.",
      "errors.no_file": "Please choose a CSV file first.",
      "errors.sample_score_error": "Could not score sample_traffic.csv due to an internal error.",
      "errors.analyze_error": "Could not analyze {filename}. Please verify the CSV file and try again."
    },
    th: {
      docTitle: "NIDS · ระบบตรวจจับการบุกรุกเครือข่าย",
      "nav.overview": "ภาพรวม",
      "nav.connections": "การเชื่อมต่อ",
      "nav.allConnections": "การเชื่อมต่อทั้งหมด",
      "nav.alerts": "แจ้งเตือน",
      "nav.attackAlerts": "แจ้งเตือนการโจมตี",
      "nav.model": "Model Lab",
      "nav.modelMlp": "Model Lab (MLP)",
      "nav.datasets": "ชุดข้อมูล",
      "nav.optics": "ตั้งค่าและการแสดงผล",
      "nav.opticsShort": "ตั้งค่า",
      "nav.settings": "ตั้งค่า",

      "shell.sbBrandSub": "แดชบอร์ด Threat Map",
      "shell.mainNavAria": "แถบนำทางหลัก",
      "shell.searchPages": "ค้นหาเมนู",
      "shell.searchPagesAria": "ค้นหาเมนูในแถบด้านข้าง",
      "shell.secMonitor": "เฝ้าระวัง",
      "shell.secIntel": "การวิเคราะห์",
      "shell.secSystem": "ระบบ",
      "shell.secModel": "โมเดล",
      "shell.secDisplay": "การแสดงผล",
      "shell.sampleTip": "โหลดและวิเคราะห์ sample_traffic.csv ใหม่ด้วย TensorFlow",
      "shell.expandSb": "ขยายแถบด้านข้าง",
      "shell.docNavAria": "เมนูนำทางโหมดเอกสาร",
      "shell.docPagesAria": "หน้าในโหมดเอกสาร",
      "shell.docBrandSub": "· โหมดเอกสาร",
      "shell.moveTop": "ย้ายเมนูไปด้านบน",
      "shell.moveTopTitle": "ย้ายเมนูไปแถบแนวนอนด้านบน",
      "shell.moveLeftTitle": "ย้ายเมนูไปแถบด้านซ้าย",
      "shell.sceneAria": "พื้นหลัง",
      "shell.sceneRibbons": "Ribbons",
      "shell.sceneSilk": "Silk",
      "shell.sceneThreatMap": "Threat Map",
      "shell.docBtn": "เอกสาร",
      "shell.docTitleOn": "กำลังใช้โหมดเอกสาร — คลิกเพื่อสลับกลับโหมดกระจก",
      "shell.docTitleOff": "โหมดเอกสาร — หน้ากระดาษเรียบสบายตา ไม่มีแอนิเมชัน",
      "shell.opticsAria": "รูปแบบการแสดงผลกระจก",
      "shell.opticsLiquid": "Liquid",
      "shell.opticsBlur": "CSS Blur",
      "shell.langAria": "ภาษาของหน้าจอ",
      "shell.themeTitleDocLight": "สลับเป็นกระดาษโทนมืด",
      "shell.themeTitleDocDark": "สลับเป็นกระดาษโทนสว่าง",
      "shell.themeTitleGlass": "สลับกระจกโทนมืด / สว่าง",
      "shell.themeDocLight": "กระดาษโทนสว่าง",
      "shell.themeDocDark": "กระดาษโทนมืด",
      "shell.themeGlassLight": "กระจกโทนสว่าง",
      "shell.themeGlassDark": "กระจกโทนมืด",
      "shell.opticsBadgeDoc": "โหมดเอกสาร &middot; <b>เรียบง่าย</b> &middot; อ่านสบายตา",
      "shell.opticsBadgeGlass": "IOR <b id=\"iorBadge\">{ior}</b> &middot; SNELL 3D &middot; RGB PRISM",
      "shell.footNote": "CS461 NIDS Threat Map Console · ผลตรวจจับจริงจาก sample_traffic.csv · ผลการทดลองจริงบน Colab จาก experiment_results.csv",
      "shell.dockAria": "แถบนำทางหลัก",

      "ov.eyebrow": "ระบบตรวจจับการบุกรุกเครือข่าย",
      "ov.title": "ภาพรวม<em>ภัยคุกคาม</em>",
      "ov.sub": "ประเมินความเสี่ยงทราฟฟิก NSL-KDD (41 ฟีเจอร์) ด้วยโมเดล BatchNorm MLP",
      "ov.dropAria": "ลากไฟล์ CSV มาวาง หรือคลิกเพื่อเลือกไฟล์",
      "ov.uploadCsv": "อัปโหลด CSV",
      "ov.uploadMenuAria": "ตัวเลือกการอัปโหลดเพิ่มเติม",
      "ov.menuUploadCsv": "อัปโหลดไฟล์ CSV จากเครื่อง...",
      "ov.menuTrySample": "ลองใช้ข้อมูลตัวอย่าง",
      "ov.menuSampleSub": "sample_traffic.csv · 50 รายการ",
      "ov.menuDlSample": "ดาวน์โหลด CSV ตัวอย่าง",
      "ov.menuDlTemplate": "ดาวน์โหลดเทมเพลต CSV",
      "ov.menuDlTemplateSub": "nids_template.csv · 41 คอลัมน์ + 1 แถว",
      "ov.menuCsvFormat": "ดูรูปแบบและตัวอย่างไฟล์ CSV",
      "ov.menuCsvFormatSub": "แถวตัวอย่าง โครงสร้าง 41 คอลัมน์ และแหล่งที่มา",
      "ov.dropPrompt": "ลากไฟล์ CSV (NSL-KDD 41 คอลัมน์) มาวางเพื่อวิเคราะห์ด้วย TensorFlow",
      "ov.fileMeta": "{file} · {n} รายการ",
      "ov.trySample": "ยังไม่มีไฟล์ CSV? ลองใช้ข้อมูลตัวอย่าง",
      "ov.trySampleTitle": "โหลดและวิเคราะห์ไฟล์ตัวอย่าง sample_traffic.csv (50 รายการ) ด้วย TensorFlow",
      "ov.csvFormatLink": "รูปแบบไฟล์ CSV?",
      "ov.csvFormatTitle": "ดูรูปแบบไฟล์ CSV ของ NSL-KDD พร้อมดาวน์โหลดไฟล์ตัวอย่างหรือเทมเพลต",
      "ov.scanning": "กำลังโหลดตัวอย่าง...",
      "ov.scoringCsv": "กำลังวิเคราะห์ CSV...",
      "ov.kpiTotal": "การเชื่อมต่อที่วิเคราะห์",
      "ov.kpiAttack": "ตรวจพบการโจมตี",
      "ov.kpiNormal": "การเชื่อมต่อปกติ",
      "ov.kpiNormalMeta": "อยู่ในเกณฑ์ปกติ",
      "ov.threatScale": "ระดับภัยคุกคามโดยรวม",
      "ov.zoneLow": "ต่ำ",
      "ov.zoneMod": "ปานกลาง",
      "ov.zoneModShort": "กลาง",
      "ov.zoneElev": "เฝ้าระวังสูง",
      "ov.zoneElevShort": "สูง",
      "ov.zoneCrit": "วิกฤต",
      "ov.zoneCritShort": "วิกฤต",
      "ov.lvl.crit": "วิกฤต",
      "ov.lvl.elev": "เฝ้าระวังสูง",
      "ov.lvl.mod": "ปานกลาง",
      "ov.lvl.low": "ต่ำ",
      "ov.dtsNoteAboveCrit": "สูงกว่าระดับวิกฤต (55%) อยู่ {diff}% — ควรตรวจสอบทันที",
      "ov.dtsNoteAtCrit": "แตะระดับวิกฤต (55%) — ควรตรวจสอบทันที",
      "ov.dtsNoteElev": "ห่างจากระดับวิกฤต (55%) อีก {diff}% — ควรตรวจสอบรายการที่ตรวจพบ",
      "ov.dtsNoteMod": "ห่างจากระดับเฝ้าระวังสูง (30%) อีก {diff}% — พบความผิดปกติเล็กน้อย",
      "ov.dtsNoteLow": "อยู่ในระดับปกติ — ยังไม่พบสัญญาณการโจมตีวงกว้าง",
      "ov.dtsCnt": "พบการโจมตี {a} จาก {n} รายการ",
      "ov.chartTitle": "อันดับความน่าจะเป็นของการโจมตี",
      "ov.chartHintAll": "เรียงครบทั้ง {n} รายการจากมากไปน้อย · คลิกแท่งกราฟเพื่อดูรายละเอียดฟีเจอร์ NSL-KDD",
      "ov.chartHintSampled": "เรียง {n} รายการจากมากไปน้อย (คัดแสดง {max} แท่งแบบเว้นระยะเท่ากัน) · คลิกแท่งกราฟเพื่อดูรายละเอียด",
      "ov.axisHigh": "เสี่ยงสูงสุด",
      "ov.axisLow": "เสี่ยงต่ำสุด",
      "ov.barTip": "แถว #{row} · {proto}/{service}/{flag} · {pct} (คลิกดูรายละเอียด)",
      "ov.threshold": "เกณฑ์ตัดสิน",
      "ov.thresholdAria": "เกณฑ์ตัดสินการโจมตี",
      "ov.tblTitle": "การเชื่อมต่อที่น่าสงสัยที่สุด",
      "ov.tblHint": "{top} อันดับแรกจาก {n} รายการ · คลิกแถวเพื่อดูรายละเอียดฟีเจอร์",
      "ov.allRowsBtn": "ดูทั้งหมด {n} รายการ &rarr;",
      "ov.threatMeter": "ระดับภัยคุกคาม",
      "ov.attackShare": "สัดส่วนการโจมตี",
      "ov.threatFoot": "พบการโจมตี <b id=\"gCnt\">{a}</b> จาก <span id=\"gTot\">{n}</span> การเชื่อมต่อ",
      "ov.flaggedServices": "Service ที่พบการโจมตี",
      "ov.svcBadge": "แจ้งเตือน {n}",
      "ov.donutFlagged": "แจ้งเตือน",
      "ov.noneFlaggedAbove": "ไม่มีรายการที่สูงกว่าเกณฑ์ {t}",
      "ov.noneFlagged": "ไม่พบรายการแจ้งเตือน",
      "ov.flagsLbl": "Flag",
      "ov.mlpTitle": "ประสิทธิภาพโมเดล MLP",
      "ov.labBtn": "ดูผลทดลอง &rarr;",
      "ov.kddNote": "<b>หมายเหตุ KDDTest+:</b> หลุดรอดการตรวจจับ 3,889 รายการ และแจ้งเตือนผิดพลาด 298 รายการ เนื่องจากชุดทดสอบมีรูปแบบการโจมตี 17 ชนิดที่ไม่เคยปรากฏในชุดฝึก",

      "metrics.testAcc": "ความแม่นยำชุดทดสอบ",
      "metrics.finalTestAcc": "ความแม่นยำชุดทดสอบ (Final)",

      "tbl.row": "แถว",
      "tbl.prediction": "ผลตรวจจับ",
      "tbl.likelyType": "รูปแบบที่เข้าข่าย",
      "tbl.prob": "ความน่าจะเป็น (โจมตี)",
      "tbl.protocol": "โปรโตคอล",
      "tbl.service": "Service",
      "tbl.flag": "Flag",
      "tbl.verdictAtk": "โจมตี",
      "tbl.verdictNor": "ปกติ",

      "guide.btn": "คู่มือประเภทการโจมตี",
      "guide.title": "ทำความรู้จักประเภทการโจมตี (สำหรับผู้เริ่มต้น)",
      "guide.closeAria": "ซ่อนคู่มือประเภทการโจมตี",
      "guide.dosPill": "DoS · โจมตีระบบ",
      "guide.dosDesc": "ส่งทราฟฟิกปลอมจำนวนมหาศาลจนเซิร์ฟเวอร์รับไม่ไหวและผู้ใช้จริงเข้าไม่ได้ เหมือนคนจำนวนมากยืนขวางหน้าร้าน (เช่น S0, ecr_i, RSTR)",
      "guide.probePill": "Probe · สแกนระบบ",
      "guide.probeDesc": "ไล่เคาะพอร์ตจำนวนมากเพื่อสำรวจว่าเครื่องเปิดบริการอะไรไว้และมีช่องโหว่ตรงไหนก่อนลงมือโจมตี (เช่น REJ)",
      "guide.r2lPill": "R2L · เจาะจากภายนอก",
      "guide.r2lDesc": "พยายามเจาะเข้าเครื่องจากภายนอกผ่านเครือข่าย เช่น เดารหัสผ่าน หรือใช้ช่องโหว่ของบริการเว็บ / FTP / อีเมล",
      "guide.u2rPill": "U2R · ยึดสิทธิ์แอดมิน",
      "guide.u2rDesc": "เริ่มจากบัญชีผู้ใช้ทั่วไปแล้วอาศัยช่องโหว่ยกระดับสิทธิ์ขึ้นเป็นผู้ดูแลระบบสูงสุด (root) เช่น root_shell = 1",
      "guide.terms": "<span><code>SF</code> เชื่อมต่อสมบูรณ์</span><span><code>REJ</code> ถูกปฏิเสธ</span><span><code>S0</code> ไม่ตอบกลับ (ส่งแค่ SYN)</span><span><code>RSTR</code> ตัดการเชื่อมต่อกะทันหัน</span><span><code>tcp / udp / icmp</code> โปรโตคอลเครือข่าย</span>",
      "guide.note": "หมายเหตุ: โมเดล MLP ทำนายแบบ 2 คลาส (โจมตี หรือ ปกติ) ส่วนคอลัมน์รูปแบบที่เข้าข่ายจะประเมินจากสัญญาณทราฟฟิก หรือแสดงชื่อการโจมตีจริงจากคอลัมน์ label เมื่อไฟล์ CSV มีแนบมา",

      "atk.cat.dos": "DoS · การโจมตีให้ระบบล่ม",
      "atk.cat.probe": "Probe · การสแกนสำรวจระบบ",
      "atk.cat.r2l": "R2L · การเจาะระบบจากภายนอก",
      "atk.cat.u2r": "U2R · การยกระดับสิทธิ์ผู้ดูแล",
      "atk.cat.anom": "รูปแบบทราฟฟิกผิดปกติ",
      "atk.cat.normal": "ปกติ · ทราฟฟิกทั่วไป",

      "atk.cue.syn": "DoS · SYN Flood",
      "atk.cue.ping": "DoS · Ping Flood",
      "atk.cue.web": "DoS · โจมตีเว็บ",
      "atk.cue.scan": "Probe · สแกนพอร์ต",
      "atk.cue.comp": "R2L · บุกรุกระบบ",
      "atk.cue.session": "R2L · น่าสงสัย",
      "atk.cue.root": "U2R · สิทธิ์แอดมิน",
      "atk.cue.anom": "ผิดปกติ",
      "atk.cue.normal": "ปกติ",
      "atk.cue.falseAlarm": "ค่าจริง: ปกติ",

      "atk.title.syn": "รูปแบบ SYN Flood (โจมตีคำขอเชื่อมต่อ)",
      "atk.title.ping": "รูปแบบ ICMP / Ping Flood (โจมตีด้วย Ping)",
      "atk.title.web": "รูปแบบ Web / HTTP Flood (โจมตีเว็บเซิร์ฟเวอร์)",
      "atk.title.scan": "รูปแบบ Port Scan (สแกนหาพอร์ตที่เปิดอยู่)",
      "atk.title.comp": "รูปแบบการบุกรุกระบบ (Compromise)",
      "atk.title.session": "รูปแบบเซสชันระยะไกลที่น่าสงสัย",
      "atk.title.root": "รูปแบบการยกระดับสิทธิ์ผู้ดูแลระบบ (Root)",
      "atk.title.anom": "รูปแบบการโจมตีจากพฤติกรรมผิดปกติ",
      "atk.title.normal": "การเชื่อมต่อตามเกณฑ์ปกติ",
      "atk.title.falseAlarm": "คะแนนเกินเกณฑ์ตัดสิน (ค่าจริงใน CSV: normal)",

      "atk.desc.syn": "ส่งคำขอเริ่มเชื่อมต่อ TCP (SYN) ถี่ ๆ โดยไม่จบขั้นตอน (S0 = ไม่ตอบกลับ) จนหน่วยความจำเซิร์ฟเวอร์เต็มและผู้ใช้จริงเข้าไม่ได้ เหมือนกดกริ่งหน้าร้านรัว ๆ แล้วไม่ยอมคุย ปล่อยให้ร้านรอจนรับลูกค้าจริงไม่ได้",
      "atk.desc.ping": "ส่งแพ็กเก็ต ICMP echo (ping) ถี่ผิดปกติเพื่อกินแบนด์วิดท์หรือซีพียูของเป้าหมาย ทำให้บริการช้าลงหรือใช้งานไม่ได้",
      "atk.desc.web": "ส่งข้อมูลขนาดใหญ่หรือรีเซ็ตการเชื่อมต่อเว็บ HTTP กะทันหัน (RSTR) เพื่อถ่วงการทำงานของเว็บเซิร์ฟเวอร์จนผู้ใช้ทั่วไปเข้าเว็บไม่ได้",
      "atk.desc.scan": "ไล่เชื่อมต่อหลายพอร์ตอย่างรวดเร็วและถูกปฏิเสธต่อเนื่อง (REJ) เหมือนเดินลองบิดลูกบิดทุกห้องเพื่อหาประตูที่ไม่ได้ล็อกก่อนบุกรุก",
      "atk.desc.comp": "ตรวจพบสัญญาณการบุกรุกระบบ (num_compromised / hot) จากการเชื่อมต่อภายนอก เข้าข่ายการใช้ช่องโหว่โจมตีบริการที่เปิดอยู่",
      "atk.desc.session": "พฤติกรรมของบริการระยะไกล (เช่น telnet, FTP หรืออีเมล) แตกต่างจากการใช้งานปกติอย่างชัดเจน เข้าข่ายความพยายามเข้าถึงระบบโดยไม่ได้รับอนุญาต",
      "atk.desc.root": "พบตัวชี้วัดการเข้าถึง root shell (root_shell = 1) ซึ่งบ่งชี้ว่าอาจมีความพยายามยึดสิทธิ์ผู้ดูแลระบบสูงสุด",
      "atk.desc.anom": "โมเดลตรวจพบความผิดปกติจากความสัมพันธ์ร่วมของทั้ง 41 ฟีเจอร์ใน NSL-KDD โดยไม่ได้อิงจากกฎตายตัวเพียงข้อเดียว",
      "atk.desc.normal": "สอดคล้องกับการใช้งานเครือข่ายตามปกติ เชื่อมต่อสมบูรณ์ อัตราข้อผิดพลาดต่ำ และปริมาณข้อมูลอยู่ในเกณฑ์ปกติของบริการนี้",
      "atk.desc.falseAlarm": "โมเดลประเมินความน่าจะเป็นสูงกว่าเกณฑ์ตัดสินปัจจุบัน แต่คอลัมน์ label ในไฟล์ CSV ระบุว่าเป็นทราฟฟิกปกติ (เป็นการแจ้งเตือนผิดพลาดที่เกณฑ์นี้)",

      "atk.famDesc.dos": "การโจมตีแบบ Denial of Service (DoS): ส่งทราฟฟิกโจมตีหรือทำให้เซิร์ฟเวอร์ขัดข้อง จนผู้ใช้งานปกติเข้าใช้บริการไม่ได้",
      "atk.famDesc.probe": "การโจมตีแบบ Probe (สแกนระบบ): สำรวจเครือข่ายเพื่อหาเครื่องที่เปิดอยู่ พอร์ตที่เปิด และช่องโหว่ก่อนเจาะระบบจริง",
      "atk.famDesc.r2l": "การโจมตีแบบ Remote-to-Local (R2L): พยายามเจาะเข้าเครื่องจากภายนอกผ่านเครือข่ายโดยไม่มีสิทธิ์ใช้งาน",
      "atk.famDesc.u2r": "การโจมตีแบบ User-to-Root (U2R): อาศัยช่องโหว่ยกระดับสิทธิ์จากผู้ใช้ทั่วไปขึ้นเป็นผู้ดูแลระบบสูงสุด (root)",

      "atk.src.cue": "โมเดล MLP ทำนาย โจมตี / ปกติ ({pct}) · รูปแบบที่เข้าข่ายประเมินจากสัญญาณทราฟฟิก ({signals})",
      "atk.src.csv": "ยืนยันจากคอลัมน์ label ในไฟล์ CSV: {label} · ผลทำนาย MLP: {verdict} ({pct})",
      "atk.src.normal": "โมเดล MLP ทำนายว่าปกติ (ความน่าจะเป็นของการโจมตี {pct} ต่ำกว่าเกณฑ์ {t})",

      "atk.tip.syn": "SYN Flood (DoS): ส่งคำขอเชื่อมต่อค้างไว้ (S0) จนคิวรับการเชื่อมต่อเต็มและผู้ใช้จริงเข้าไม่ได้",
      "atk.tip.ping": "Ping Flood (DoS): ส่ง ICMP echo (ecr_i) ถี่ผิดปกติเพื่อถ่วงเครือข่ายหรือซีพียู",
      "atk.tip.web": "Web Flood (DoS): ส่งทราฟฟิก HTTP หนักหรือตัดการเชื่อมต่อกะทันหัน (RSTR) เพื่อถ่วงเว็บเซิร์ฟเวอร์",
      "atk.tip.scan": "สแกนพอร์ต (Probe): ไล่เคาะพอร์ตถี่ ๆ (ถูกปฏิเสธ REJ) เพื่อหาบริการที่เปิดและช่องโหว่",
      "atk.tip.comp": "บุกรุกระบบ (R2L): พบสัญญาณการบุกรุก (num_compromised / hot) บนบริการที่เปิดรับจากภายนอก",
      "atk.tip.session": "เซสชันน่าสงสัย (R2L): พฤติกรรม FTP / Telnet / อีเมล ผิดปกติจากเกณฑ์ทั่วไป",
      "atk.tip.root": "ยึดสิทธิ์แอดมิน (U2R): พบสัญญาณ root_shell อาจเป็นการยกระดับสิทธิ์เป็นผู้ดูแลระบบ",
      "atk.tip.anom": "รูปแบบผิดปกติ: โมเดลตรวจพบความผิดปกติจากปัจจัยร่วมทั้ง 41 ฟีเจอร์",
      "atk.tip.normal": "ทราฟฟิกปกติ: ความน่าจะเป็นต่ำกว่าเกณฑ์ตัดสินการโจมตี",
      "atk.tip.falseAlarm": "อาจเป็นการแจ้งเตือนผิดพลาด: โมเดลแจ้งเตือน แต่ค่าจริงในไฟล์ CSV คือ normal",

      "atk.lbl.neptune": "การโจมตีแบบ SYN flood ที่ส่งคำขอเชื่อมต่อ TCP ค้างไว้จำนวนมากจนเซิร์ฟเวอร์รับการเชื่อมต่อใหม่ไม่ได้",
      "atk.lbl.smurf": "การโจมตีด้วย Ping แบบขยายสัญญาณ (ICMP echo) เพื่อถ่วงเครือข่ายของเครื่องเป้าหมายจนใช้งานไม่ได้",
      "atk.lbl.back": "การโจมตีเว็บเซิร์ฟเวอร์ด้วยคำขอ HTTP ขนาดใหญ่ที่ผิดรูปแบบเพื่อให้บริการเว็บช้าลงหรือค้าง",
      "atk.lbl.apache2": "การส่งคำขอ HTTP ที่มี header ขนาดใหญ่มากเพื่อใช้หน่วยความจำของเว็บเซิร์ฟเวอร์ Apache จนเต็ม",
      "atk.lbl.teardrop": "ส่งชิ้นส่วนแพ็กเก็ตที่ซ้อนทับและไม่สมบูรณ์เพื่อทำให้ระบบปฏิบัติการของเครื่องเป้าหมายล่ม",
      "atk.lbl.pod": "Ping of Death — ส่งแพ็กเก็ต ICMP ping ขนาดใหญ่เกินมาตรฐานเพื่อให้เครื่องเป้าหมายค้างหรือรีบูต",
      "atk.lbl.land": "ปลอมที่อยู่ต้นทางและปลายทางให้เป็นเครื่องเป้าหมายเดียวกันเพื่อให้เครื่องติดลูปจนค้าง",
      "atk.lbl.mailbomb": "ส่งอีเมลจำนวนมหาศาลโจมตีเมลเซิร์ฟเวอร์จนพื้นที่เต็มหรือส่งอีเมลไม่ได้",
      "atk.lbl.processtable": "เปิดการเชื่อมต่อถี่ ๆ จนตารางโปรเซสของเซิร์ฟเวอร์เต็มและเริ่มงานใหม่ไม่ได้",
      "atk.lbl.udpstorm": "กระตุ้นให้เกิดแพ็กเก็ต UDP วนลูปไม่รู้จบระหว่างสองบริการเพื่อทำให้เครือข่ายช้าลงหรือติดขัด",
      "atk.lbl.satan": "เครื่องมือสแกนช่องโหว่อัตโนมัติที่ไล่ตรวจหาการตั้งค่าผิดพลาดและบริการที่มีช่องโหว่",
      "atk.lbl.portsweep": "ไล่สแกนหลายพอร์ตบนเครื่องเป้าหมายเพื่อสำรวจว่าเปิดบริการใดอยู่บ้าง",
      "atk.lbl.ipsweep": "ไล่กวาดหมายเลข IP เพื่อสำรวจว่ามีเครื่องใดเปิดใช้งานอยู่ในเครือข่าย",
      "atk.lbl.nmap": "การสแกนเครือข่ายเพื่อสำรวจพอร์ตที่เปิดและระบุระบบปฏิบัติการของเป้าหมาย",
      "atk.lbl.mscan": "การสแกนหาช่องโหว่หลายเครื่องพร้อมกันเพื่อค้นหาจุดอ่อนที่พบบ่อยในเครือข่าย",
      "atk.lbl.saint": "การสแกนตรวจสอบความปลอดภัยเพื่อรวบรวมข้อมูลบริการและช่องโหว่ของระบบ",
      "atk.lbl.guess_passwd": "การเดารหัสผ่านซ้ำ ๆ (Brute-force) เพื่อพยายามล็อกอินเข้าสู่บัญชีผู้ใช้",
      "atk.lbl.warezclient": "การแอบดาวน์โหลดไฟล์ที่ซ่อนไว้บนเซิร์ฟเวอร์ FTP ที่ถูกเจาะระบบ",
      "atk.lbl.warezmaster": "การใช้สิทธิ์เขียน FTP แบบไม่ระบุตัวตน (anonymous) เพื่อแอบฝากไฟล์ไว้บนเซิร์ฟเวอร์โดยไม่ได้รับอนุญาต",
      "atk.lbl.ftp_write": "อาศัยการตั้งค่าสิทธิ์ FTP ที่หละหลวมเพื่อวางไฟล์และเจาะเข้าสู่ระบบ",
      "atk.lbl.httptunnel": "ซ่อนคำสั่งควบคุมระยะไกลไว้ในทราฟฟิกเว็บ HTTP ปกติเพื่อหลบเลี่ยงไฟร์วอลล์",
      "atk.lbl.snmpgetattack": "ส่งคำสั่งดึงข้อมูล SNMP ด้วยรหัสผ่านที่เดาได้เพื่อล้วงข้อมูลอุปกรณ์เครือข่าย",
      "atk.lbl.snmpguess": "พยายามเดารหัสผ่าน SNMP เพื่อเข้าควบคุมเราเตอร์หรืออุปกรณ์เครือข่าย",
      "atk.lbl.sendmail": "ใช้ช่องโหว่ของเมลเซิร์ฟเวอร์เพื่อรันคำสั่งจากระยะไกลโดยไม่ได้รับอนุญาต",
      "atk.lbl.named": "ใช้ช่องโหว่ของเซิร์ฟเวอร์ DNS เพื่อเจาะเข้าถึงเครื่องจากระยะไกล",
      "atk.lbl.worm": "โปรแกรมอันตรายที่แพร่กระจายตัวเองอัตโนมัติเพื่อสแกนและเจาะเครื่องที่มีช่องโหว่",
      "atk.lbl.buffer_overflow": "ส่งข้อมูลเกินขนาดหน่วยความจำเพื่อเขียนทับคำสั่งโปรแกรมและยึดสิทธิ์ผู้ดูแลระบบ (root)",
      "atk.lbl.rootkit": "ชุดเครื่องมือซ่อนตัวที่ติดตั้งไว้เพื่อรักษาสิทธิ์ผู้ดูแลระบบ (root) โดยไม่ให้ถูกตรวจพบ",
      "atk.lbl.sqlattack": "แทรกคำสั่งฐานข้อมูลเพื่อยกระดับสิทธิ์หรือดึงข้อมูลสำคัญโดยไม่ได้รับอนุญาต",
      "atk.lbl.xterm": "ใช้ช่องโหว่ของโปรแกรมเทอร์มินัลเพื่อยกระดับสิทธิ์ผู้ใช้ทั่วไปเป็น root",
      "atk.lbl.ps": "ใช้ช่องโหว่ของคำสั่งดูโปรเซสระบบเพื่อยกระดับสิทธิ์ขึ้นเป็น root",

      "conn.eyebrow": "{file} · {n} รายการ",
      "conn.title": "การเชื่อมต่อ<em>ทั้งหมด</em>",
      "conn.sub": "กรอง ค้นหา จัดเรียง และคลิกแถวใดก็ได้เพื่อดูค่าฟีเจอร์ NSL-KDD แบบละเอียด",
      "conn.byProto": "แยกตามโปรโตคอล",
      "conn.byProtoHint": "สีแดง = โจมตี · สีเขียว = ปกติ (จำนวนโจมตี / ทั้งหมด)",
      "conn.byFlag": "แยกตาม Connection Flag",
      "conn.byFlagHint": "SF = เชื่อมต่อสมบูรณ์ · REJ = ถูกปฏิเสธ · S0 = ไม่ตอบกลับ · RSTR = รีเซ็ตการเชื่อมต่อ",
      "conn.filterAll": "ทั้งหมด",
      "conn.filterAtk": "โจมตี",
      "conn.filterNor": "ปกติ",
      "conn.searchPh": "ค้นหาเลขแถว, protocol, service, flag...",
      "conn.countTop": "แสดง {max} อันดับแรกจาก {n} รายการที่ค้นพบ",
      "conn.countShow": "แสดง {shown} จาก {total} รายการ",
      "conn.empty": "ไม่พบการเชื่อมต่อที่ตรงกับตัวกรอง",

      "model.eyebrow": "CS461 การปรับแต่งและเพิ่มประสิทธิภาพโมเดล",
      "model.title": "Model <em>Lab</em>",
      "model.sub": "ผลการทดลองจริงทั้ง 17 รอบบน Google Colab จาก <span class=\"mono\">experiment_results.csv</span>",
      "model.archTitle": "สถาปัตยกรรมโครงข่าย (MLP + Batch Normalization)",
      "model.archHint": "41 ฟีเจอร์ NSL-KDD &rarr; StandardScaler (38 ฟีเจอร์ตัวเลข) + OneHotEncoder (3 ฟีเจอร์หมวดหมู่) = 122 อินพุต &rarr; sigmoid P(attack) &middot; ชี้เมาส์ที่โหนดเพื่อดูรายละเอียด",
      "model.pulseStyleAria": "รูปแบบสัญญาณในโครงข่าย",
      "model.pulseSpeedAria": "ความเร็วสัญญาณ",
      "model.photons": "จุดแสง",
      "model.wavefront": "คลื่นสัญญาณ",
      "model.spdLive": "1x ปกติ",
      "model.spdBurst": "เร็ว 2x",
      "model.archDocNote": "แผนภาพโครงข่าย · ชี้เมาส์ที่โหนดเพื่อดูรายละเอียด",
      "model.archSvgAria": "แผนภาพสถาปัตยกรรมโครงข่าย MLP (ชี้ดูรายละเอียดได้)",
      "model.arch0T0": "122 อินพุต",
      "model.arch0T1": "ปรับสเกล + one-hot",
      "model.arch0Tag": "INPUT · COLUMNTRANSFORMER",
      "model.arch0Desc": "StandardScaler ปรับสเกลฟีเจอร์ตัวเลข 38 คอลัมน์ ส่วน OneHotEncoder แปลง protocol, service และ flag เป็นเวกเตอร์ (fit กับชุดฝึกเท่านั้นเพื่อป้องกัน data leakage)",
      "model.arch0Stat": "41 ฟีเจอร์ดิบ → 122 อินพุตเข้าสู่โมเดล",
      "model.arch1T0": "Dense 64",
      "model.arch1T1": "BatchNorm + ReLU",
      "model.arch1Tag": "DENSE 64 · BATCHNORM + RELU",
      "model.arch1Desc": "เรียนรู้รูปแบบจากอินพุตผ่าน 64 นิวรอน แล้ว normalize ค่า activation ในแต่ละ batch ด้วย BatchNorm ช่วยให้รับมือทราฟฟิกใหม่ได้ดีขึ้น",
      "model.arch1Stat": "เพิ่มความแม่นยำ KDDTest+: 78.63% → 81.43%",
      "model.arch2T0": "Dense 32",
      "model.arch2T1": "BatchNorm + ReLU",
      "model.arch2Tag": "DENSE 32 · BATCHNORM + RELU",
      "model.arch2Desc": "สกัดรูปแบบข้อมูลเหลือ 32 ฟีเจอร์เชิงลึก ผ่านฟังก์ชัน ReLU และ Batch Normalization (Adam lr = 0.001, 30 epochs)",
      "model.arch2Stat": "Val acc 99.60% · F1 score 0.810",
      "model.arch3T0": "เอาต์พุต",
      "model.arch3T1": "sigmoid P(attack)",
      "model.arch3Tag": "OUTPUT · SIGMOID P(ATTACK)",
      "model.arch3Desc": "แปลงคะแนนสุดท้ายเป็นความน่าจะเป็นของการโจมตี 0–100% หากสูงกว่าเกณฑ์ตัดสิน 0.50 ระบบจะจัดว่าเป็นการโจมตี",
      "model.arch3Stat": "Precision 0.968 · Recall 0.697 บน KDDTest+",
      "model.expTitle": "ผลการทดลองปรับแต่งโมเดลทั้ง 17 รอบบน Colab",
      "model.expHint": "แถบยาว = Test Acc (70–100%) · ขีดสั้น = Val Acc (~99.5%) · คลิกแถวเพื่อดูค่าชี้วัดทั้งหมด",
      "model.expAll": "ทั้งหมด",
      "model.expOpt": "Optimizer",
      "model.expReg": "Regularization",
      "model.expBs": "Batch / LR",
      "model.expId": "รหัสการทดลอง",
      "model.expOptLr": "Optimizer / LR",
      "model.expBsEp": "Batch / รอบการฝึก",
      "model.expValTest": "Val / Test Acc",
      "model.expPrf": "Prec / Rec / F1",
      "model.expTime": "เวลาที่ใช้ฝึก",
      "model.epUnit": "{ep} รอบ",
      "model.secUnit": "{sec} s",
      "model.valAccTitle": "Val Acc {v}%",
      "model.genTitle": "การรับมือข้อมูลใหม่และการปรับเกณฑ์ตัดสิน",
      "model.genHint": "ทำไมการลดเกณฑ์ตัดสินจึงช่วยได้ไม่มากบน KDDTest+",
      "model.thr050": "เกณฑ์ตัดสิน 0.50 (โมเดลหลัก)",
      "model.thr010": "เกณฑ์ตัดสิน 0.10 (ตรวจจับไวขึ้น)",
      "model.missedAtk": "การโจมตีที่หลุดรอด",
      "model.falseAlarms": "แจ้งเตือนผิดพลาด (False alarm)",
      "model.takeaway": "<b>ข้อสรุปสำคัญ:</b> การลดเกณฑ์ตัดสินลงเหลือ 0.10 ช่วยเพิ่มค่า Recall จาก <b>0.697</b> เป็น <b>0.720</b> เท่านั้น แต่ทำให้เกิดการแจ้งเตือนผิดพลาดเพิ่มอีก 78 รายการ ข้อจำกัดหลักจึงอยู่ที่รูปแบบการโจมตีใหม่ 17 ชนิดใน KDDTest+ ที่ไม่เคยปรากฏในชุดฝึก",
      "model.honest": "<b>ข้อสังเกตจากการทดลอง:</b> การนำทุกเทคนิค regularization มารวมกัน (<b>80.07%</b>) ไม่ได้แม่นยำกว่าการใช้ Batch Normalization เพียงอย่างเดียว (<b>81.43%</b>)",

      "exp.E4_batchnorm": "Batch Normalization (โมเดลหลัก)",
      "exp.F1_final_tuned": "รวมทุกเทคนิค",
      "exp.C1_batch32": "Batch size 32 (15 รอบ)",
      "exp.C2_batch128": "Batch size 128 (15 รอบ)",
      "exp.E1_baseline_adam": "โมเดลตั้งต้น (Adam 0.001)",
      "exp.D1_constant_lr": "LR คงที่ (30 รอบ)",
      "exp.C3_batch512": "Batch size 512 (15 รอบ)",
      "exp.D2_with_scheduler": "ReduceLROnPlateau (30 รอบ)",

      "optics.eyebrow": "ปรับแต่งกระจก WebGL และการตั้งค่า",
      "optics.title": "ตั้งค่า &amp; <em>การแสดงผล</em>",
      "optics.sub": "ปรับแต่งการหักเหแสงแบบ Snell 3D ความใสของกระจก และความสว่างพื้นหลัง Threat Map",
      "optics.resetTitle": "รีเซ็ตพื้นหลัง Threat Map ค่าเอฟเฟกต์กระจก ธีมสี โหมดเอกสาร และเกณฑ์ตัดสินกลับเป็นค่าเริ่มต้น",
      "optics.resetBtn": "รีเซ็ตเป็นค่าเริ่มต้น",
      "optics.langTitle": "ภาษา / Language",
      "optics.langDesc": "สลับภาษาหน้าจอระหว่างภาษาอังกฤษและภาษาไทย (บันทึกอัตโนมัติ)",
      "optics.docTitle": "โหมดเอกสารอ่านง่าย (Plain Doc)",
      "optics.docDesc": "หน้ากระดาษเรียบ คมชัด สบายตา ไม่มีแอนิเมชัน เหมาะสำหรับอ่านข้อมูลนาน ๆ",
      "optics.docEnable": "เปิดโหมดเอกสาร",
      "optics.docDisable": "กลับไปโหมดกระจก",
      "optics.docNavTitle": "ตำแหน่งเมนูในโหมดเอกสาร",
      "optics.docNavDesc": "เลือกแสดงเมนูด้านซ้ายแบบเว็บเอกสาร หรือแถบเมนูแนวนอนด้านบน",
      "optics.docNavAria": "ตำแหน่งเมนูโหมดเอกสาร",
      "optics.navLeft": "แถบด้านซ้าย",
      "optics.navTop": "แถบด้านบน",
      "optics.docPaperTitle": "โทนสีกระดาษโหมดสว่าง",
      "optics.docPaperDesc": "โทนครีมอุ่นถนอมสายตา (ค่าเริ่มต้น) หรือสีขาวสว่างคมชัด",
      "optics.docPaperAria": "โทนสีกระดาษ",
      "optics.paperWarm": "กระดาษโทนอุ่น",
      "optics.paperWhite": "สีขาวคมชัด",
      "optics.docBanner": "<b>กำลังใช้งานโหมดเอกสาร</b> ตัวปรับแต่งเอฟเฟกต์กระจก WebGL ด้านล่างจะใช้งานได้เมื่อสลับกลับไปใช้ Threat Map, Ribbons หรือ Silk",
      "optics.modeTitle": "รูปแบบการแสดงผลกระจก",
      "optics.modeDesc": "สลับระหว่างกระจกหักเหแสงจริงด้วย WebGL (Snell 3D) กับเอฟเฟกต์เบลอแบบ CSS Blur",
      "optics.iorTitle": "ดัชนีการหักเหแสง (IOR)",
      "optics.iorDesc": "กำหนดความแรงของการหักเหแสงตรงขอบกระจก (ค่าเริ่มต้น 1.50)",
      "optics.dispTitle": "เอฟเฟกต์สีรุ้งขอบกระจก (RGB)",
      "optics.dispDesc": "ปรับความชัดของแสงสีรุ้งตามขอบโค้งของกระจก",
      "optics.frostTitle": "ระดับความขุ่นของกระจก",
      "optics.frostDesc": "ค่าน้อยลงจะเห็นแผนที่โลกทะลุผ่านการ์ดได้คมชัดขึ้น (ค่าเริ่มต้น 16%)",
      "optics.shineTitle": "ความสว่างของพื้นหลัง",
      "optics.shineDesc": "ปรับความสว่างของแผนที่ Threat Map และพื้นหลัง (บันทึกอัตโนมัติ)",
      "optics.polarityTitle": "ธีมสี (มืด / สว่าง)",
      "optics.polarityDesc": "สลับระหว่างโหมดมืดและโหมดสว่าง (ใช้งานได้ทั้งในโหมดกระจกและโหมดเอกสาร)",
      "optics.polarityBtn": "สลับโหมด มืด / สว่าง",
      "optics.thrTitle": "เกณฑ์ตัดสินการโจมตี (Threshold)",
      "optics.thrDesc": "ปรับค่าพร้อมกันทั้งหน้าภาพรวม ตารางการเชื่อมต่อ และเส้นโจมตีสีแดงบน Threat Map",
      "optics.visualTitle": "รูปแบบหน้าจอและพื้นหลัง",
      "optics.visualHint": "เลือกธีมกระจกเคลื่อนไหว หรือสลับเป็นโหมดเอกสารเพื่อการอ่านที่สบายตา",
      "optics.swRibbons": "น้ำเงินเข้ม + ฟ้า + ส้ม",
      "optics.swSilk": "โคบอลต์ + ซาติน + ชมพูเข้ม",
      "optics.swThreatMap": "เรดาร์ SOC + เขียว + แดง",
      "optics.swDocTitle": "โหมดเอกสาร",
      "optics.swDoc": "กระดาษเรียบ · คมชัด",
      "optics.dsTrainDesc": "ชุดฝึก + Validation (แบ่งแบบคงสัดส่วน 85% / 15%)",
      "optics.dsTrainRows": "125,973 รายการ",
      "optics.dsTestDesc": "ชุดทดสอบขั้นสุดท้าย (มีรูปแบบการโจมตีใหม่ 17 ชนิดที่ไม่เคยปรากฏในชุดฝึก)",
      "optics.dsTestRows": "22,544 รายการ",
      "optics.dsSampleDesc": "ทราฟฟิกทดสอบแบบไม่มี label · วิเคราะห์สดผ่าน Flask",
      "optics.dsSampleRows": "50 รายการ",

      "inspector.aria": "รายละเอียดการเชื่อมต่อ",
      "inspector.closeAria": "ปิดหน้าต่างรายละเอียด",
      "inspector.prevAria": "รายการก่อนหน้า",
      "inspector.nextAria": "รายการถัดไป",
      "inspector.rowLabel": "{file} · แถว #{row} ({pos}/{total})",
      "inspector.verdictAtk": "ตรวจพบการโจมตี",
      "inspector.verdictNor": "การเชื่อมต่อปกติ",
      "inspector.whyAtk": "ทำไมระบบถึงแจ้งเตือน?",
      "inspector.whyNor": "ทำไมระบบถึงมองว่าปกติ?",
      "inspector.techToggle": "ดูรายละเอียดเชิงเทคนิค (ฟีเจอร์ NSL-KDD)",
      "inspector.actualLabel": "ค่าจริงจาก CSV (label)",
      "inspector.loggedInYes": "เข้าสู่ระบบแล้ว",
      "inspector.loggedInNo": "ไม่ได้เข้าสู่ระบบ",
      "inspector.secUnit": "{dur} วินาที",
      "inspector.bytesUnit": "{n} ไบต์",
      "inspector.kbUnit": "ประมาณ {n} KB",
      "inspector.mbUnit": "ประมาณ {n} MB",
      "inspector.durSec": "{n} วินาที",
      "inspector.durMin": "นานกว่า {n} นาที",
      "inspector.durHr": "นานกว่า {n} ชั่วโมง",
      "inspector.specProto": "โปรโตคอล / บริการ / Flag",
      "inspector.specSrc": "ข้อมูลที่ส่งออก (src_bytes)",
      "inspector.specDst": "ข้อมูลที่รับเข้า (dst_bytes)",
      "inspector.specDur": "ระยะเวลา (duration)",
      "inspector.specLogin": "สถานะล็อกอิน (logged_in)",
      "inspector.specCount": "ความถี่ใน 2 วินาที (count / srv)",
      "inspector.specSerr": "อัตรา SYN error (serror_rate)",
      "inspector.specRerr": "อัตราการปฏิเสธ/รีเซ็ต (rerror_rate)",
      "inspector.specHost": "จำนวนโฮสต์ปลายทาง (dst_host_count)",
      "inspector.specFlags": "hot / compromised / root",
      "inspector.honestAtk": "AI (MLP) ทำนายว่าเป็น “โจมตี” ({pct}) · ประเมินประเภทจากพฤติกรรมการเชื่อมต่อ",
      "inspector.honestNor": "AI (MLP) ทำนายว่าเป็น “ปกติ” (โอกาสโจมตี {pct} ต่ำกว่าเกณฑ์ {cutoff}%)",
      "inspector.honestCsv": "ค่าจริงจากคอลัมน์ label ใน CSV: {label} · ผลทำนาย AI (MLP): {verdict} ({pct})",
      "inspector.whyRoot": "ตรวจพบสัญญาณการเข้าถึงสิทธิ์ผู้ดูแลระบบสูงสุด (root)",
      "inspector.whyComp": "พบสัญญาณการบุกรุกระบบ {comp} จุด ระหว่างส่งข้อมูล {src} ไปยัง {service}",
      "inspector.whyPing": "ส่งคำขอ Ping ซ้ำรัว ๆ {count} ครั้งใน 2 วินาที (ครั้งละ {src}) โดยไม่มีการตอบกลับ",
      "inspector.whySyn": "ส่งคำขอเริ่มเชื่อมต่อแล้วเงียบหาย {pct}% ปล่อยให้เซิร์ฟเวอร์รอค้างไว้",
      "inspector.whySynBurst": "ส่งคำขอรัวถึง {count} ครั้งใน 2 วินาที โดยส่งข้อมูลจริงเพียง {src}",
      "inspector.whyRstrPct": "การเชื่อมต่อถูกตัดกลางคันเกือบทุกครั้ง ({pct}%) แทนที่จะจบตามปกติ",
      "inspector.whyRstrSimple": "การเชื่อมต่อถูกตัดกลางคันกะทันหัน แทนที่จะปิดตามปกติ",
      "inspector.whyLongSendZero": "ส่งข้อมูลค้างอยู่{dur} ({src}) โดยฝั่งปลายทางไม่ส่งข้อมูลกลับมาเลย",
      "inspector.whyLongSend": "ส่งข้อมูลค้างอยู่{dur} ({src}) และได้รับข้อมูลกลับ {dst}",
      "inspector.whyBurst": "ส่งคำขอซ้ำถี่ผิดปกติ {count} ครั้งใน 2 วินาที (เร็วเกินกว่าคนใช้งานจริง)",
      "inspector.whyRej": "พยายามเชื่อมต่อแล้วถูกปฏิเสธถึง {pct}% เหมือนลองเคาะประตูที่ปิดล็อกอยู่",
      "inspector.whyScanCount": "ไล่ลองเชื่อมต่อถี่ถึง {count} ครั้งใน 2 วินาที เพื่อหาช่องทางที่เปิดอยู่",
      "inspector.whyLongIdle": "เปิดการเชื่อมต่อ {service} ค้างไว้นานผิดปกติ ({dur}) แต่แทบไม่มีการส่งข้อมูล ({src})",
      "inspector.whyBorderline": "ความมั่นใจของ AI อยู่ก้ำกึ่งที่ {pct} (ใกล้เกณฑ์ {cutoff}%) — ควรตรวจสอบเพิ่มเติม",
      "inspector.whyAtkGeneric": "รูปแบบการส่งข้อมูล {service} ({src}) และประวัติเครื่องปลายทางผิดแปลกไปจากการใช้งานทั่วไป",
      "inspector.whyNorClean": "เชื่อมต่อและปิดการใช้งานเรียบร้อย ไม่มีข้อผิดพลาดเกิดขึ้นเลย (0%)",
      "inspector.whyNorRoutine": "อัตราข้อผิดพลาดต่ำและรูปแบบการเชื่อมต่ออยู่ในเกณฑ์ปกติ ({flag})",
      "inspector.whyNorTransfer": "รับ–ส่งข้อมูลในปริมาณปกติสำหรับ {service} (ส่งออก {src} · รับเข้า {dst})",
      "inspector.whyNorBelow": "คะแนนความเสี่ยง ({pct}) ยังต่ำกว่าเกณฑ์แจ้งเตือนที่ตั้งไว้ ({cutoff}%)",

      "cmd.inputAria": "ช่องค้นหาและคำสั่งด่วน",
      "cmd.listAria": "ตัวกรองและคำสั่งด่วน",
      "cmd.header": "ผลค้นหาและคำสั่งด่วน",
      "cmd.stat": "{file} · {n} รายการ · T={t}",
      "cmd.hintSelect": "เลือก",
      "cmd.hintRun": "เรียกใช้",
      "cmd.hintTab": "เติมคำสั่ง",
      "cmd.hintEsc": "ปิด",
      "cmd.docGhost": "ค้นหารายการ...",
      "cmd.rmGhost": "กรอง REJ, icmp, private...",
      "cmd.badgeRowsAtk": "{total} รายการ · โจมตี {atk}",
      "cmd.badgeFlagged": "แจ้งเตือน {total}",
      "cmd.badgeFlows": "{n} รายการ",
      "cmd.badgeTestAcc": "แม่นยำ 81.43%",
      "cmd.badgeOpt1": "จุดแสง",
      "cmd.badgeOpt3": "คลื่น",
      "cmd.badgeGlass": "กระจก",
      "cmd.badgeDoc": "เอกสาร",
      "cmd.badgeTopBar": "แถบบน",
      "cmd.badgeLeftSb": "แถบซ้าย",
      "cmd.badgeDark": "มืด",
      "cmd.badgeLight": "สว่าง",
      "cmd.badgeDefaults": "ค่าเริ่มต้น",
      "cmd.badgeZero": "0 รายการ",
      "cmd.descRej": "การเชื่อมต่อ TCP ที่ถูกปฏิเสธ",
      "cmd.descPriv": "ทราฟฟิกของ service private",
      "cmd.descIcmp": "ทราฟฟิก ICMP echo / การสแกน",
      "cmd.descModel": "เปิดหน้า Model Lab (MLP)",
      "cmd.descS0": "การส่ง SYN โดยไม่มีการตอบกลับ",
      "cmd.descRstr": "การตัดการเชื่อมต่อกะทันหัน (RSTR)",
      "cmd.descHttp": "การเชื่อมต่อเว็บ HTTP",
      "cmd.descAttacks": "กรองเฉพาะรายการที่พบการโจมตี",
      "cmd.descOverview": "ไปที่หน้าภาพรวมภัยคุกคาม",
      "cmd.descOptics": "เปิดหน้าตั้งค่าและการแสดงผล",
      "cmd.descScan": "สแกนไฟล์ตัวอย่างอีกครั้ง",
      "cmd.descPhotons": "โหมดจุดแสงเคลื่อนที่บนแผนภาพ MLP",
      "cmd.descWavefront": "โหมดคลื่นสัญญาณบนแผนภาพ MLP",
      "cmd.descDocToGlass": "กลับไปใช้โหมดกระจก",
      "cmd.descDocToDoc": "สลับเป็นโหมดเอกสารอ่านง่าย",
      "cmd.descTopNav": "โหมดเอกสาร: แท็บเมนูแนวนอนด้านบน",
      "cmd.descLeftNav": "โหมดเอกสาร: แถบเมนูด้านซ้าย",
      "cmd.descThemeDoc": "สลับกระดาษโทนสว่าง / มืด",
      "cmd.descThemeGlass": "สลับกระจกโทนมืด / สว่าง",
      "cmd.descLang": "สลับภาษาหน้าจอ (EN / ไทย)",
      "cmd.descReset": "รีเซ็ตการตั้งค่าการแสดงผลทั้งหมด",
      "cmd.rowInspect": "ดูรายละเอียด {proto} / {service} / {flag}",
      "cmd.filterKey": "กรอง \"{q}\"",
      "cmd.filterMatch": "ดูรายการที่ตรงกันในหน้าการเชื่อมต่อ",
      "cmd.filterNone": "ไม่พบรายการที่ตรงเงื่อนไขใน {file}",
      "cmd.empty": "ไม่พบคำสั่งที่ตรงกัน ลองพิมพ์ REJ, icmp, private, :model หรือ :lang",

      "toast.dsTrain": "KDDTrain+: 125,973 รายการ (Train 85% / Val 15%)",
      "toast.dsTest": "KDDTest+: 22,544 รายการ · มีรูปแบบการโจมตีใหม่ 17 ชนิด",
      "toast.navTop": "ย้ายเมนูเอกสารไปแถบด้านบนแล้ว",
      "toast.navLeft": "ย้ายเมนูเอกสารไปแถบด้านซ้ายแล้ว",
      "toast.paperWarm": "เลือกกระดาษโทนอุ่นถนอมสายตาแล้ว",
      "toast.paperWhite": "เลือกกระดาษสีขาวคมชัดแล้ว",
      "toast.docOn": "เปิดโหมดเอกสารแล้ว · เรียบง่ายสบายตา",
      "toast.docOff": "สลับกลับโหมดกระจกแล้ว",
      "toast.resetDone": "รีเซ็ตค่าเริ่มต้นแล้ว · Threat Map · IOR 1.50 · T=0.50",
      "toast.scoredSample": "วิเคราะห์ครบ {n} รายการ · พบการโจมตี {a} รายการ (เกณฑ์ {t})",
      "toast.scoredUpload": "วิเคราะห์ {file} เสร็จสิ้น · พบการโจมตี {a} จาก {n} รายการ",
      "toast.langEn": "Language switched to English",
      "toast.langTh": "เปลี่ยนภาษาเป็นภาษาไทยแล้ว",
      "toast.dlSample": "ดาวน์โหลด sample_traffic.csv แล้ว (50 รายการ)",
      "toast.dlTemplate": "ดาวน์โหลด nids_template.csv แล้ว (41 หัวคอลัมน์ + 1 แถวตัวอย่าง)",
      "toast.dlError": "ดาวน์โหลดไฟล์ไม่สำเร็จ กรุณาตรวจสอบว่า app.py กำลังทำงานอยู่",
      "toast.copiedHeaders": "คัดลอกหัวคอลัมน์ NSL-KDD ครบ 41 ชื่อแล้ว",

      "fmt.aria": "รูปแบบและตัวอย่างไฟล์ CSV",
      "fmt.closeAria": "ปิดคู่มือรูปแบบไฟล์ CSV",
      "fmt.eyebrow": "คู่มือเตรียมไฟล์ NSL-KDD · 41 คอลัมน์",
      "fmt.title": "รูปแบบและตัวอย่างไฟล์ CSV",
      "fmt.intro": "ข้อมูล 1 แถวแทนการเชื่อมต่อเครือข่าย 1 ครั้ง ต้องมีข้อมูล NSL-KDD ครบ 41 คอลัมน์ และเพิ่มคอลัมน์ label ได้หากต้องการเทียบกับชื่อการโจมตีจริง",
      "fmt.exHead": "ตัวอย่างจาก sample_traffic.csv",
      "fmt.tabTable": "ตาราง",
      "fmt.tabRaw": "ข้อความ CSV",
      "fmt.copyHeaders": "คัดลอกหัวคอลัมน์",
      "fmt.copied": "คัดลอกแล้ว",
      "fmt.colSample": "ตัวอย่าง",
      "fmt.moreCols": "+32 คอลัมน์",
      "fmt.rowTagNormal": "#3 ปกติ",
      "fmt.rowTagScan": "#2 สแกนพอร์ต",
      "fmt.rowTagFlood": "#37 โจมตีเว็บ",
      "fmt.groupsHead": "41 คอลัมน์ที่ต้องมี (แบ่งเป็น 4 กลุ่ม)",
      "fmt.g1Title": "ข้อมูลพื้นฐานของการเชื่อมต่อ",
      "fmt.g1Count": "9 คอลัมน์",
      "fmt.g1Desc": "<code>duration</code>, <code>protocol_type</code>, <code>service</code>, <code>flag</code>, <code>src_bytes</code>, <code>dst_bytes</code> และความผิดปกติของแพ็กเก็ต",
      "fmt.g2Title": "การเข้าสู่ระบบและสิทธิ์การใช้งาน",
      "fmt.g2Count": "13 คอลัมน์",
      "fmt.g2Desc": "<code>logged_in</code>, <code>num_failed_logins</code>, <code>num_compromised</code>, <code>root_shell</code>, <code>hot</code> และจำนวนการเข้าถึงไฟล์หรือเชลล์",
      "fmt.g3Title": "สถิติความถี่ในรอบ 2 วินาที",
      "fmt.g3Count": "9 คอลัมน์",
      "fmt.g3Desc": "<code>count</code>, <code>srv_count</code>, <code>serror_rate</code>, <code>rerror_rate</code> และสัดส่วนการเรียกใช้บริการต่าง ๆ ใน 2 วินาที",
      "fmt.g4Title": "ประวัติของเครื่องปลายทาง (100 ครั้งล่าสุด)",
      "fmt.g4Count": "10 คอลัมน์",
      "fmt.g4Desc": "<code>dst_host_count</code>, <code>dst_host_srv_count</code> และอัตราข้อผิดพลาดที่เครื่องปลายทาง",
      "fmt.optLabel": "<b>คอลัมน์เสริม (ไม่บังคับ):</b> เพิ่มคอลัมน์ <code>label</code> (เช่น <code>normal</code>, <code>neptune</code>, <code>smurf</code>, <code>satan</code>) เพื่อให้ระบบแสดงชื่อการโจมตีจริงควบคู่กับผลทำนายของโมเดล",
      "fmt.allColsToggle": "ดูรายชื่อทั้ง 41 คอลัมน์ตามลำดับ",
      "fmt.srcHead": "ไฟล์ CSV เหล่านี้มาจากไหน?",
      "fmt.src1": "<b>ลองใช้งานได้ทันที:</b> ดาวน์โหลด <b>sample_traffic.csv</b> (ข้อมูลจริง 50 รายการ) ด้านล่าง เปิดดูหรือแก้ไขใน Excel / Google Sheets แล้วอัปโหลดกลับมาทดสอบได้เลย",
      "fmt.src2": "<b>จากชุดข้อมูล NSL-KDD:</b> ส่งออกข้อมูลจาก <b>KDDTest+</b> หรือ <b>KDDTrain+</b> โดยใส่หัวคอลัมน์ให้ครบทั้ง 41 ชื่อในแถวแรก (เก็บคอลัมน์ <code>label</code> ไว้ได้หากต้องการเทียบผลจริง)",
      "fmt.src3": "<b>ในเครือข่ายจริง:</b> ดักจับแพ็กเก็ต (<code>.pcap</code>) ด้วย Wireshark หรือ tcpdump แล้วใช้เครื่องมืออย่าง Zeek หรือ KDD flow extractor แปลงเป็นไฟล์ CSV 41 คอลัมน์",
      "fmt.dlSampleBtn": "ดาวน์โหลด CSV ตัวอย่าง",
      "fmt.dlSampleSub": "sample_traffic.csv · 50 แถว",
      "fmt.dlTemplateBtn": "ดาวน์โหลดเทมเพลต CSV",
      "fmt.dlTemplateSub": "nids_template.csv · 1 แถว",

      "csv.actFormat": "ดูรูปแบบและตัวอย่างไฟล์ CSV",
      "csv.actDownload": "ดาวน์โหลด sample_traffic.csv",
      "csv.scanError": "<b>เกิดข้อผิดพลาดขณะสแกน:</b> {msg}",
      "csv.scoredOk": "วิเคราะห์ <b>{file}</b> ด้วย TensorFlow MLP สำเร็จ: พบการโจมตี <b>{atk}</b> &middot; ปกติ <b>{nor}</b> จากทั้งหมด <b>{n}</b> รายการ",
      "csv.offlineMissing": "<b>{file}</b> ({rows} แถว): ขาดคอลัมน์ NSL-KDD ที่จำเป็น <b>{missing}</b> จาก 41 คอลัมน์ (เช่น <span class=\"mono\">{sample}</span>)",
      "csv.offlineServerDown": "<b>{file}</b> ({rows} แถว) มีคอลัมน์ครบถ้วน แต่เชื่อมต่อเซิร์ฟเวอร์ Flask ไม่ได้ กรุณารัน <span class=\"mono\">python app.py</span> แล้วเปิด <span class=\"mono\">http://127.0.0.1:5001</span>",
      "errors.generic": "ไม่สามารถวิเคราะห์ไฟล์ CSV นี้ได้",
      "errors.missing_columns": "ขาดคอลัมน์ที่จำเป็น {count} คอลัมน์ เช่น {sample} — ไฟล์ CSV ต้องมีหัวตารางครบทั้ง {total} ฟีเจอร์ของ NSL-KDD",
      "errors.duplicate_columns": "พบชื่อคอลัมน์ซ้ำกัน ({sample}) — หัวคอลัมน์ทุกช่องในไฟล์ CSV ต้องไม่ซ้ำกัน",
      "errors.empty_csv": "ไฟล์ CSV มีหัวตาราง แต่ไม่มีแถวข้อมูลการเชื่อมต่อ",
      "errors.null_cells": "พบค่าว่างในคอลัมน์ฟีเจอร์ กรุณาเติมข้อมูลให้ครบหรือลบแถวดังกล่าวแล้วลองใหม่อีกครั้ง",
      "errors.non_numeric": "พบค่าที่ไม่ใช่ตัวเลขในคอลัมน์ตัวเลข ({sample}) กรุณาตรวจสอบไฟล์ CSV แล้วลองใหม่อีกครั้ง",
      "errors.out_of_range": "พบค่าตัวเลขเกินขอบเขตที่รองรับหรือเป็นอนันต์ (Infinity) กรุณาตรวจสอบค่าตัวเลขในไฟล์ CSV แล้วลองใหม่อีกครั้ง",
      "errors.invalid_encoding": "ไม่สามารถอ่านไฟล์เป็นข้อความ UTF-8 ได้ กรุณาบันทึกไฟล์ CSV เป็น UTF-8 แล้วลองใหม่อีกครั้ง",
      "errors.malformed_csv": "รูปแบบไฟล์ CSV ไม่ถูกต้อง ไม่สามารถแยกคอลัมน์ได้ กรุณาตรวจสอบเครื่องหมายจุลภาคและอัญประกาศแล้วลองใหม่อีกครั้ง",
      "errors.file_too_large": "ไฟล์มีขนาดเกินขีดจำกัดการอัปโหลด ({max_mb} MB)",
      "errors.sample_not_found": "ไม่พบไฟล์ sample_traffic.csv",
      "errors.no_file": "กรุณาเลือกไฟล์ CSV ก่อน",
      "errors.sample_score_error": "ไม่สามารถวิเคราะห์ sample_traffic.csv ได้เนื่องจากข้อผิดพลาดภายในระบบ",
      "errors.analyze_error": "ไม่สามารถวิเคราะห์ไฟล์ {filename} ได้ กรุณาตรวจสอบไฟล์ CSV แล้วลองใหม่อีกครั้ง"
    }
  };

  let currentLang = root.lang === "th" ? "th" : "en";
  let activeInspectorRow = null;
  let activeExpId = null;
  let lastCsvStatus = null;

  function t(key, vars) {
    const dict = I18N[currentLang] || I18N.en;
    let str = dict[key];
    if (str === undefined) str = I18N.en[key];
    if (str === undefined) return key;
    if (vars) {
      str = str.replace(/\{(\w+)\}/g, (_, k) => (vars[k] !== undefined && vars[k] !== null ? String(vars[k]) : ""));
    }
    return str;
  }

  function expLabel(ex) {
    const dict = I18N[currentLang] || I18N.en;
    return dict["exp." + ex.id] || ex.label;
  }

  function formatApiError(data) {
    if (data && data.error_code) {
      const meta = Object.assign({}, data.error_meta || {});
      if (Array.isArray(meta.sample)) meta.sample = meta.sample.join(", ");
      const key = "errors." + data.error_code;
      if ((I18N[currentLang] && I18N[currentLang][key]) || I18N.en[key]) {
        return t(key, meta);
      }
    }
    return (data && data.error) || t("errors.generic");
  }

  function applyStaticI18n() {
    document.title = t("docTitle");
    $$("[data-i18n]").forEach(el => { el.textContent = t(el.dataset.i18n); });
    $$("[data-i18n-html]").forEach(el => { el.innerHTML = t(el.dataset.i18nHtml); });
    $$("[data-i18n-placeholder]").forEach(el => { el.placeholder = t(el.dataset.i18nPlaceholder); });
    $$("[data-i18n-title]").forEach(el => { el.title = t(el.dataset.i18nTitle); });
    $$("[data-i18n-tip]").forEach(el => { el.dataset.tip = t(el.dataset.i18nTip); });
    $$("[data-i18n-aria]").forEach(el => { el.setAttribute("aria-label", t(el.dataset.i18nAria)); });
    $$("[data-i18n-toast]").forEach(el => { el.dataset.toast = t(el.dataset.i18nToast); });
  }

  /* =========================================================================
     1. VERIFIED REAL DATA (sample_traffic.csv + experiment_results.csv)
     ========================================================================= */
  const RAW_ROWS = [
    [1, 0.0000, "tcp", "telnet", "SF", 126, 174, 0, 0, 1, 1, 0.00, 0.00, 255, 0, 0, 0],
    [2, 1.0000, "tcp", "private", "REJ", 0, 0, 0, 0, 232, 5, 0.00, 1.00, 255, 0, 0, 0],
    [3, 0.0000, "tcp", "http", "SF", 320, 1269, 0, 1, 4, 5, 0.00, 0.00, 19, 0, 0, 0],
    [4, 0.0000, "tcp", "http", "SF", 220, 502, 0, 1, 3, 4, 0.00, 0.00, 144, 0, 0, 0],
    [5, 0.0000, "tcp", "pop_3", "SF", 30, 93, 6, 1, 1, 1, 0.00, 0.00, 255, 0, 0, 0],
    [6, 0.9919, "tcp", "ftp_data", "SF", 12, 0, 0, 0, 1, 1, 0.00, 0.00, 1, 0, 0, 0],
    [7, 1.0000, "tcp", "private", "S0", 0, 0, 0, 0, 186, 10, 1.00, 0.00, 255, 0, 0, 0],
    [8, 1.0000, "tcp", "other", "REJ", 0, 0, 0, 0, 431, 2, 0.05, 0.95, 255, 0, 0, 0],
    [9, 0.0000, "tcp", "ftp", "SF", 164, 599, 282, 1, 1, 1, 0.00, 0.00, 255, 2, 0, 0],
    [10, 0.0000, "tcp", "http", "SF", 257, 397, 0, 1, 9, 9, 0.00, 0.00, 158, 0, 0, 0],
    [11, 1.0000, "tcp", "other", "REJ", 0, 0, 0, 0, 491, 1, 0.10, 0.90, 255, 0, 0, 0],
    [12, 1.0000, "tcp", "other", "RSTR", 0, 0, 0, 0, 1, 1, 0.00, 1.00, 255, 0, 0, 0],
    [13, 0.2701, "tcp", "ftp", "SF", 110, 351, 90, 1, 1, 1, 0.00, 0.00, 148, 1, 0, 0],
    [14, 0.0000, "tcp", "http", "SF", 215, 332, 0, 1, 37, 37, 0.00, 0.00, 255, 0, 0, 0],
    [15, 1.0000, "tcp", "other", "S0", 0, 0, 0, 0, 478, 1, 0.03, 0.97, 255, 0, 0, 0],
    [16, 1.0000, "tcp", "private", "REJ", 0, 0, 0, 0, 255, 5, 0.00, 1.00, 255, 0, 0, 0],
    [17, 1.0000, "tcp", "private", "S0", 0, 0, 0, 0, 150, 10, 1.00, 0.00, 255, 0, 0, 0],
    [18, 1.0000, "icmp", "ecr_i", "SF", 1008, 0, 0, 0, 336, 336, 0.00, 0.00, 255, 0, 0, 0],
    [19, 0.0001, "tcp", "http", "SF", 319, 398, 0, 1, 5, 5, 0.00, 0.00, 255, 0, 0, 0],
    [20, 0.0000, "udp", "domain_u", "SF", 45, 132, 0, 0, 73, 153, 0.00, 0.00, 255, 0, 0, 0],
    [21, 0.0000, "icmp", "urp_i", "SF", 36, 0, 0, 0, 1, 1, 0.00, 0.00, 255, 0, 0, 0],
    [22, 0.5142, "tcp", "smtp", "SF", 4485, 631, 9, 1, 1, 1, 0.00, 0.00, 41, 0, 0, 1],
    [23, 0.0003, "tcp", "telnet", "REJ", 0, 0, 0, 0, 1, 17, 0.00, 1.00, 241, 0, 0, 0],
    [24, 0.9748, "tcp", "telnet", "SF", 0, 15, 8181, 0, 1, 1, 0.00, 0.00, 255, 0, 0, 0],
    [25, 0.3372, "tcp", "http", "SF", 302, 258, 0, 1, 2, 2, 0.00, 0.00, 247, 0, 0, 0],
    [26, 0.0000, "udp", "private", "SF", 44, 44, 0, 0, 3, 3, 0.00, 0.00, 255, 0, 0, 0],
    [27, 0.9541, "tcp", "http", "SF", 54540, 8314, 0, 1, 4, 14, 0.00, 0.00, 255, 2, 1, 0],
    [28, 0.0000, "tcp", "http", "SF", 247, 2947, 0, 1, 9, 10, 0.00, 0.00, 116, 0, 0, 0],
    [29, 0.0000, "tcp", "http", "SF", 207, 2628, 0, 1, 10, 10, 0.00, 0.00, 24, 0, 0, 0],
    [30, 0.0001, "tcp", "http", "SF", 295, 527, 0, 1, 8, 8, 0.00, 0.00, 124, 0, 0, 0],
    [31, 0.0000, "tcp", "http", "SF", 313, 782, 0, 1, 17, 17, 0.00, 0.00, 58, 0, 0, 0],
    [32, 0.0000, "tcp", "ftp_data", "SF", 7658, 0, 0, 0, 2, 2, 0.00, 0.00, 199, 0, 0, 0],
    [33, 0.0001, "tcp", "http", "SF", 314, 274, 0, 1, 11, 11, 0.00, 0.00, 255, 0, 0, 0],
    [34, 0.0004, "tcp", "http", "SF", 305, 2239, 0, 1, 6, 6, 0.00, 0.00, 60, 0, 0, 0],
    [35, 1.0000, "tcp", "telnet", "SF", 74, 114, 2, 0, 457, 1, 0.07, 0.91, 255, 0, 0, 0],
    [36, 0.0000, "tcp", "http", "SF", 204, 3096, 0, 1, 1, 1, 0.00, 0.00, 7, 0, 0, 0],
    [37, 1.0000, "tcp", "http", "RSTR", 60884, 0, 796, 1, 67, 67, 0.03, 0.97, 255, 0, 0, 0],
    [38, 0.0000, "tcp", "smtp", "SF", 853, 330, 1, 1, 1, 3, 0.00, 0.00, 187, 0, 0, 0],
    [39, 0.0000, "tcp", "http", "SF", 192, 758, 0, 1, 1, 7, 0.00, 0.00, 209, 0, 0, 0],
    [40, 1.0000, "icmp", "ecr_i", "SF", 1008, 0, 0, 0, 320, 320, 0.00, 0.00, 255, 0, 0, 0],
    [41, 1.0000, "tcp", "private", "REJ", 0, 0, 0, 0, 211, 9, 0.00, 1.00, 255, 0, 0, 0],
    [42, 1.0000, "tcp", "private", "REJ", 0, 0, 0, 0, 225, 2, 0.00, 1.00, 255, 0, 0, 0],
    [43, 0.0000, "tcp", "http", "SF", 309, 4368, 0, 1, 13, 15, 0.00, 0.00, 19, 0, 0, 0],
    [44, 0.0000, "tcp", "http", "SF", 207, 1341, 0, 1, 16, 16, 0.00, 0.00, 149, 0, 0, 0],
    [45, 1.0000, "tcp", "private", "REJ", 0, 0, 0, 0, 116, 10, 0.00, 1.00, 255, 0, 0, 0],
    [46, 0.0000, "tcp", "smtp", "SF", 1658, 480, 0, 1, 1, 1, 0.00, 0.00, 2, 0, 0, 0],
    [47, 0.9766, "tcp", "http", "RSTR", 101764, 0, 2058, 1, 2, 2, 0.00, 0.50, 255, 0, 0, 0],
    [48, 1.0000, "tcp", "private", "S0", 0, 0, 0, 0, 138, 4, 1.00, 0.00, 255, 0, 0, 0],
    [49, 0.0000, "tcp", "telnet", "SF", 123, 174, 0, 0, 1, 1, 0.00, 0.00, 255, 0, 0, 0],
    [50, 0.0000, "tcp", "http", "SF", 253, 5940, 0, 1, 16, 18, 0.00, 0.00, 255, 0, 0, 0]
  ];

  let activeFile = "sample_traffic.csv";
  const mapRows = raw => raw.map(r => ({
    row: r[0], p: r[1], proto: r[2], service: r[3], flag: r[4], src: r[5], dst: r[6],
    dur: r[7], loggedIn: r[8], count: r[9], srvCount: r[10], serror: r[11], rerror: r[12],
    dstHost: r[13], hot: r[14], comp: r[15], rootShell: r[16], actual: r[17] ?? null
  })).sort((a, b) => b.p - a.p || b.src - a.src || a.row - b.row);
  let DATA = mapRows(RAW_ROWS);

  const REQUIRED_41 = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes", "land", "wrong_fragment",
    "urgent", "hot", "num_failed_logins", "logged_in", "num_compromised", "root_shell", "su_attempted",
    "num_root", "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_count", "dst_host_srv_count", "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate", "dst_host_srv_rerror_rate"
  ];

  let EXPERIMENTS = [
    { id: "E4_batchnorm", label: "Batch Normalization (Final)", group: "reg", opt: "Adam", lr: 0.001, bs: 128, ep: 30, valAcc: 99.60, testAcc: 81.43, prec: 0.9678, rec: 0.6970, f1: 0.8103, sec: 82.0, final: true },
    { id: "E2_dropout0.3", label: "Dropout 0.3", group: "reg", opt: "Adam", lr: 0.001, bs: 128, ep: 30, valAcc: 99.58, testAcc: 80.70, prec: 0.9713, rec: 0.6811, f1: 0.8008, sec: 77.9 },
    { id: "F1_final_tuned", label: "All techniques combined", group: "reg", opt: "Adam", lr: 0.001, bs: 128, ep: 50, valAcc: 99.66, testAcc: 80.07, prec: 0.9623, rec: 0.6764, f1: 0.7944, sec: 162.5 },
    { id: "C1_batch32", label: "Batch size 32 (15 ep)", group: "bs", opt: "Adam", lr: 0.001, bs: 32, ep: 15, valAcc: 99.72, testAcc: 79.52, prec: 0.9253, rec: 0.6964, f1: 0.7947, sec: 123.0 },
    { id: "E5_early_stop", label: "Early Stopping", group: "reg", opt: "Adam", lr: 0.001, bs: 128, ep: 23, valAcc: 99.69, testAcc: 79.42, prec: 0.9310, rec: 0.6896, f1: 0.7923, sec: 51.5 },
    { id: "C2_batch128", label: "Batch size 128 (15 ep)", group: "bs", opt: "Adam", lr: 0.001, bs: 128, ep: 15, valAcc: 99.63, testAcc: 79.23, prec: 0.9281, rec: 0.6885, f1: 0.7905, sec: 34.7 },
    { id: "E3_l2_1e-4", label: "L2 regularization (1e-4)", group: "reg", opt: "Adam", lr: 0.001, bs: 128, ep: 30, valAcc: 99.65, testAcc: 79.05, prec: 0.9260, rec: 0.6869, f1: 0.7887, sec: 75.0 },
    { id: "B1_adam_lr0.01", label: "Adam lr 0.01", group: "bs", opt: "Adam", lr: 0.01, bs: 128, ep: 20, valAcc: 99.57, testAcc: 78.94, prec: 0.9711, rec: 0.6494, f1: 0.7783, sec: 47.9 },
    { id: "A1_adam_lr0.001", label: "Adam lr 0.001 (A1)", group: "opt", opt: "Adam", lr: 0.001, bs: 128, ep: 20, valAcc: 99.69, testAcc: 78.63, prec: 0.9264, rec: 0.6786, f1: 0.7833, sec: 45.0 },
    { id: "B2_adam_lr0.001", label: "Adam lr 0.001 (B2)", group: "bs", opt: "Adam", lr: 0.001, bs: 128, ep: 20, valAcc: 99.69, testAcc: 78.63, prec: 0.9264, rec: 0.6786, f1: 0.7833, sec: 48.0 },
    { id: "E1_baseline_adam", label: "Baseline (Adam 0.001)", group: "opt", opt: "Adam", lr: 0.001, bs: 128, ep: 20, valAcc: 99.69, testAcc: 78.63, prec: 0.9264, rec: 0.6786, f1: 0.7833, sec: 56.8 },
    { id: "D1_constant_lr", label: "Constant LR (30 ep)", group: "bs", opt: "Adam", lr: 0.001, bs: 128, ep: 30, valAcc: 99.73, testAcc: 78.50, prec: 0.9260, rec: 0.6762, f1: 0.7817, sec: 73.1 },
    { id: "C3_batch512", label: "Batch size 512 (15 ep)", group: "bs", opt: "Adam", lr: 0.001, bs: 512, ep: 15, valAcc: 99.48, testAcc: 78.42, prec: 0.9277, rec: 0.6733, f1: 0.7803, sec: 15.0 },
    { id: "D2_with_scheduler", label: "ReduceLROnPlateau (30 ep)", group: "bs", opt: "Adam", lr: 0.001, bs: 128, ep: 30, valAcc: 99.73, testAcc: 78.38, prec: 0.9256, rec: 0.6744, f1: 0.7802, sec: 69.6 },
    { id: "B3_adam_lr0.0001", label: "Adam lr 0.0001", group: "bs", opt: "Adam", lr: 0.0001, bs: 128, ep: 20, valAcc: 99.38, testAcc: 76.20, prec: 0.9224, rec: 0.6353, f1: 0.7524, sec: 48.3 },
    { id: "A3_sgd_momentum_lr0.01", label: "SGD + Momentum 0.9", group: "opt", opt: "SGD+M", lr: 0.01, bs: 128, ep: 20, valAcc: 99.54, testAcc: 75.93, prec: 0.9210, rec: 0.6313, f1: 0.7491, sec: 45.0 },
    { id: "A2_sgd_lr0.01", label: "SGD lr 0.01", group: "opt", opt: "SGD", lr: 0.01, bs: 128, ep: 20, valAcc: 99.18, testAcc: 75.71, prec: 0.9183, rec: 0.6294, f1: 0.7469, sec: 43.8 }
  ];

  /* =========================================================================
     2. HIGH-RES GLOBAL SOC THREAT MAP CANVAS (224x118 micro-dot continents +
        dramatic center-stage cyan-green & crimson attack arcs matching mockup!)
     ========================================================================= */
  const opticsState = {
    scene: "threatmap",
    mode: "liquid",
    light: false,
    doc: false,
    docNav: "left",      // "left" (classic Docs sidebar) or "top" (horizontal underline tabs)
    docPaper: "warm",    // "warm" (glare-free cream #f4f1ea) or "white" (crisp #ffffff)
    prevLightBeforeDoc: false,
    ior: 1.50,
    dispersion: 1.05,
    frost: 0.16,         // low frost so the map & arcs remain sharp right through every glass card!
    bgShine: 1.05,
    attackShare: 0.42
  };

  function createThreatMapRenderer() {
    const MW = 960, MH = 540, MAP_S = MW / 1440;
    const live = document.createElement("canvas");
    live.width = MW; live.height = MH;
    const ctx = live.getContext("2d");

    const base = document.createElement("canvas");
    base.width = MW; base.height = MH;
    const bctx = base.getContext("2d");

    const proj = (lon, lat) => [
      ((lon + 172) / 360) * MW * 0.95 + MW * 0.025,
      ((78 - lat) / 136) * MH * 0.90 + MH * 0.055
    ];

    const CONTINENTS = [
      // North America
      [[-168, 66], [-162, 59], [-148, 60], [-136, 57], [-126, 50], [-124, 42], [-118, 33], [-110, 24], [-104, 19], [-92, 15], [-84, 10], [-78, 9], [-82, 16], [-88, 21], [-97, 22], [-97, 27], [-89, 30], [-82, 25], [-80, 31], [-75, 36], [-70, 42], [-60, 46], [-55, 52], [-64, 58], [-78, 56], [-80, 62], [-94, 61], [-108, 68], [-134, 70], [-156, 71]],
      // Greenland
      [[-52, 60], [-42, 60], [-20, 70], [-18, 80], [-46, 82], [-66, 76], [-56, 68]],
      // South America
      [[-78, 9], [-70, 12], [-60, 8], [-50, 1], [-35, -6], [-38, -14], [-42, -23], [-52, -33], [-64, -42], [-68, -54], [-74, -52], [-72, -38], [-71, -18], [-81, -5]],
      // UK & Ireland
      [[-10, 52], [-6, 50], [2, 51], [1, 56], [-5, 59], [-9, 55]],
      // Europe
      [[-9, 37], [-9, 43], [-2, 43], [-4, 48], [2, 51], [8, 54], [10, 58], [5, 61], [14, 68], [28, 71], [38, 68], [46, 65], [54, 58], [46, 48], [38, 45], [29, 41], [24, 38], [19, 40], [16, 45], [13, 44], [15, 38], [10, 44], [5, 43], [0, 39], [-5, 36]],
      // Africa
      [[-17, 15], [-13, 28], [-6, 36], [10, 37], [16, 32], [32, 31], [39, 20], [43, 12], [51, 11], [41, -2], [40, -14], [34, -26], [25, -34], [18, -34], [14, -22], [12, -6], [8, 4], [0, 5], [-10, 5], [-16, 11]],
      // Madagascar
      [[44, -25], [48, -24], [50, -13], [46, -15], [43, -21]],
      // Asia & Middle East
      [[28, 41], [36, 36], [35, 31], [44, 13], [54, 17], [60, 25], [67, 24], [73, 20], [77, 8], [81, 15], [88, 22], [94, 20], [98, 15], [101, 3], [105, 10], [109, 15], [108, 21], [116, 22], [122, 30], [121, 38], [126, 35], [129, 39], [135, 44], [141, 54], [158, 52], [168, 61], [178, 66], [150, 71], [125, 73], [95, 75], [68, 71], [54, 68], [46, 65], [44, 48], [39, 43]],
      // Japan
      [[130, 31], [136, 34], [141, 37], [145, 44], [141, 45], [137, 38], [131, 34]],
      // Indonesia
      [[96, 5], [105, -6], [115, -8], [126, -7], [124, -1], [116, 4], [106, 1]],
      // Australia
      [[114, -22], [122, -17], [132, -12], [137, -15], [142, -11], [149, -20], [153, -28], [149, -37], [138, -35], [130, -31], [115, -34], [113, -26]],
      // New Zealand
      [[167, -46], [172, -43], [178, -37], [174, -35], [171, -41], [166, -45]]
    ];

    // Dense 224x118 micro-dot matrix so every continent reads razor-sharp through the glass!
    const GW = 224, GH = 118;
    const maskCv = document.createElement("canvas");
    maskCv.width = GW; maskCv.height = GH;
    const mctx = maskCv.getContext("2d");
    mctx.fillStyle = "#fff";
    CONTINENTS.forEach(poly => {
      mctx.beginPath();
      poly.forEach(([lon, lat], idx) => {
        const [x, y] = proj(lon, lat);
        const gx = (x / MW) * GW, gy = (y / MH) * GH;
        if (idx === 0) mctx.moveTo(gx, gy); else mctx.lineTo(gx, gy);
      });
      mctx.closePath();
      mctx.fill();
    });
    const mdata = mctx.getImageData(0, 0, GW, GH).data;
    const landDots = [];
    for (let gy = 0; gy < GH; gy++) {
      for (let gx = 0; gx < GW; gx++) {
        if (mdata[(gy * GW + gx) * 4 + 3] > 90) {
          landDots.push([((gx + 0.5) / GW) * MW, ((gy + 0.5) / GH) * MH]);
        }
      }
    }

    // Strategic hub coordinates placed so dramatic arcs sweep RIGHT across the center of the UI
    // into the pulsing crimson SOC target node right beside the Threat Meter card!
    const HUBS = [
      proj(-105, 39),  // 0 North America Central
      proj(-74, 34),  // 1 US East Coast
      proj(-52, -16),  // 2 South America (Brazil)
      proj(-4, 46),  // 3 Western Europe
      proj(18, 52),  // 4 Central Europe
      proj(42, 48),  // 5 Eastern Europe
      proj(24, 18),  // 6 North/Central Africa
      proj(72, 22),  // 7 South Asia / Mumbai
      [MW * 0.742, MH * 0.395], // 8 SOC TARGET NODE (positioned right next to the Threat Meter card!)
      [MW * 0.678, MH * 0.455], // 9 Secondary Eastern Node (mid-right behind KPIs)
      proj(108, 10),  // 10 SE Asia
      proj(142, -26)   // 11 Australia
    ];

    // Sweeping hero arcs crossing center-stage (high-contrast red attack arcs + cyan-emerald traffic arcs)
    const ROUTES = [
      // Attack arcs converging dramatically onto Hub 8 (right beside Threat Meter) & Hub 9
      { a: 4, b: 8, phase: 0.05, speed: 0.14, lift: 155, atkOrder: 1, hero: true },
      { a: 6, b: 8, phase: 0.48, speed: 0.13, lift: 120, atkOrder: 2, hero: true },
      { a: 1, b: 9, phase: 0.22, speed: 0.11, lift: 170, atkOrder: 3, hero: true },
      { a: 10, b: 8, phase: 0.72, speed: 0.16, lift: 90, atkOrder: 4, hero: false },
      { a: 0, b: 8, phase: 0.35, speed: 0.10, lift: 195, atkOrder: 5, hero: false },
      // Normal sweeping cyan-emerald routes across the center (matching mockup's big central arcs!)
      { a: 0, b: 9, phase: 0.12, speed: 0.12, lift: 145, atkOrder: 6, hero: true },
      { a: 2, b: 4, phase: 0.56, speed: 0.12, lift: 130, atkOrder: 7, hero: true },
      { a: 1, b: 3, phase: 0.80, speed: 0.15, lift: 95, atkOrder: 8, hero: false },
      { a: 3, b: 9, phase: 0.32, speed: 0.14, lift: 110, atkOrder: 9, hero: true },
      { a: 6, b: 10, phase: 0.64, speed: 0.13, lift: 100, atkOrder: 10, hero: false },
      { a: 7, b: 11, phase: 0.18, speed: 0.14, lift: 85, atkOrder: 11, hero: false }
    ];

    // Precompute route geometry & cached glow sprites (zero per-frame gradient/array churn)
    const ROUTE_GEOM = ROUTES.map(rt => {
      const p0 = HUBS[rt.a], p1 = HUBS[rt.b];
      return {
        p0x: p0[0], p0y: p0[1],
        p1x: p1[0], p1y: p1[1],
        cpx: (p0[0] + p1[0]) * 0.5,
        cpy: Math.min(p0[1], p1[1]) - rt.lift * MAP_S,
        phase: rt.phase, speed: rt.speed, atkOrder: rt.atkOrder, hero: rt.hero
      };
    });

    function makeHeadSprite(radius, stops) {
      const sz = Math.ceil(radius * 2) + 2;
      const sc = document.createElement("canvas");
      sc.width = sz; sc.height = sz;
      const sctx = sc.getContext("2d");
      const mid = sz * 0.5;
      const g = sctx.createRadialGradient(mid, mid, 0, mid, mid, radius);
      stops.forEach(([o, c]) => g.addColorStop(o, c));
      sctx.fillStyle = g;
      sctx.fillRect(0, 0, sz, sz);
      return { cv: sc, half: mid };
    }
    const atkHeadSprite = makeHeadSprite(14 * MAP_S, [
      [0, "rgba(255, 235, 240, 1)"],
      [0.32, "rgba(255, 46, 77, 0.65)"],
      [1, "rgba(255, 46, 77, 0)"]
    ]);
    const norHeadSprite = makeHeadSprite(10 * MAP_S, [
      [0, "rgba(232, 255, 248, 1)"],
      [0.34, "rgba(56, 246, 198, 0.55)"],
      [1, "rgba(56, 246, 198, 0)"]
    ]);
    const hotAuraSprite = makeHeadSprite(72 * MAP_S, [
      [0, "rgba(255, 210, 220, 0.96)"],
      [0.18, "rgba(255, 46, 77, 0.72)"],
      [0.55, "rgba(255, 46, 77, 0.20)"],
      [1, "rgba(255, 46, 77, 0)"]
    ]);
    const calmAuraSprite = makeHeadSprite(48 * MAP_S, [
      [0, "rgba(210, 255, 232, 0.90)"],
      [0.24, "rgba(40, 224, 108, 0.50)"],
      [1, "rgba(40, 224, 108, 0)"]
    ]);

    let cachedLight = null, cachedAtkCount = -1;
    function rebuildBase(isLight, atkCount) {
      cachedLight = isLight;
      cachedAtkCount = atkCount;
      bctx.fillStyle = isLight ? "#e6f4ec" : "#020709";
      bctx.fillRect(0, 0, MW, MH);

      // Subtle central ocean-emerald atmospheric bloom
      const rad = bctx.createRadialGradient(MW * 0.48, MH * 0.44, 30, MW * 0.48, MH * 0.44, MW * 0.58);
      if (isLight) {
        rad.addColorStop(0, "rgba(14, 148, 82, 0.08)");
        rad.addColorStop(1, "rgba(230, 244, 236, 0)");
      } else {
        rad.addColorStop(0, "rgba(18, 92, 66, 0.24)");
        rad.addColorStop(0.55, "rgba(6, 36, 30, 0.10)");
        rad.addColorStop(1, "rgba(1, 4, 6, 0)");
      }
      bctx.fillStyle = rad;
      bctx.fillRect(0, 0, MW, MH);

      // Ultra-faint tactical lat/long coordinate grid
      bctx.strokeStyle = isLight ? "rgba(12, 118, 62, 0.09)" : "rgba(46, 198, 126, 0.055)";
      bctx.lineWidth = 1;
      for (let i = 1; i < 16; i++) {
        const x = Math.round((MW / 16) * i) + 0.5;
        bctx.beginPath(); bctx.moveTo(x, 0); bctx.lineTo(x, MH); bctx.stroke();
      }
      for (let j = 1; j < 9; j++) {
        const y = Math.round((MH / 9) * j) + 0.5;
        bctx.beginPath(); bctx.moveTo(0, y); bctx.lineTo(MW, y); bctx.stroke();
      }

      // Razor-sharp micro-dot continents
      bctx.fillStyle = isLight ? "rgba(10, 118, 62, 0.34)" : "rgba(56, 198, 130, 0.40)";
      const dotR = 1.25 * MAP_S;
      for (let i = 0; i < landDots.length; i++) {
        const [x, y] = landDots[i];
        bctx.beginPath();
        bctx.arc(x, y, dotR, 0, Math.PI * 2);
        bctx.fill();
      }

      // Subtle glowing pinpoint nodes at global hubs
      HUBS.forEach(([hx, hy], idx) => {
        if (idx === 8) return;
        bctx.fillStyle = isLight ? "rgba(10, 128, 68, 0.58)" : "rgba(92, 248, 182, 0.62)";
        bctx.beginPath();
        bctx.arc(hx, hy, 2.2 * MAP_S, 0, Math.PI * 2);
        bctx.fill();
      });

      // Bake static curved route ribbons & wide hero blooms into base (only rebuilt on theme/attack-share change)
      bctx.lineCap = "round";
      for (let i = 0; i < ROUTE_GEOM.length; i++) {
        const rt = ROUTE_GEOM[i];
        const isAttackArc = rt.atkOrder <= atkCount;
        bctx.beginPath();
        bctx.moveTo(rt.p0x, rt.p0y);
        bctx.quadraticCurveTo(rt.cpx, rt.cpy, rt.p1x, rt.p1y);
        if (isAttackArc) {
          bctx.strokeStyle = isLight
            ? (rt.hero ? "rgba(217, 28, 58, 0.34)" : "rgba(217, 28, 58, 0.20)")
            : (rt.hero ? "rgba(255, 46, 77, 0.42)" : "rgba(255, 46, 77, 0.22)");
          bctx.lineWidth = (rt.hero ? 2.0 : 1.25) * MAP_S;
        } else {
          bctx.strokeStyle = isLight
            ? (rt.hero ? "rgba(12, 146, 108, 0.30)" : "rgba(12, 146, 108, 0.16)")
            : (rt.hero ? "rgba(52, 232, 186, 0.36)" : "rgba(52, 232, 186, 0.18)");
          bctx.lineWidth = (rt.hero ? 1.8 : 1.15) * MAP_S;
        }
        bctx.stroke();
        if (rt.hero && !isLight) {
          bctx.strokeStyle = isAttackArc ? "rgba(255, 46, 77, 0.14)" : "rgba(44, 224, 188, 0.12)";
          bctx.lineWidth = 7 * MAP_S;
          bctx.stroke();
        }
      }
    }

    function render(t, isLight, attackShare) {
      const atkCount = Math.round(attackShare * ROUTE_GEOM.length);
      if (cachedLight !== isLight || cachedAtkCount !== atkCount) rebuildBase(isLight, atkCount);
      ctx.drawImage(base, 0, 0);

      const steps = 12, midStep = 6;
      const atkTailSoft = isLight ? "rgba(217, 28, 58, 0.36)" : "rgba(255, 52, 86, 0.44)";
      const atkTailHot = isLight ? "rgba(217, 28, 58, 0.88)" : "rgba(255, 148, 166, 0.94)";
      const norTailSoft = isLight ? "rgba(10, 148, 96, 0.34)" : "rgba(64, 248, 204, 0.40)";
      const norTailHot = isLight ? "rgba(10, 148, 96, 0.84)" : "rgba(176, 255, 236, 0.92)";
      ctx.lineCap = "round";

      for (let i = 0; i < ROUTE_GEOM.length; i++) {
        const rt = ROUTE_GEOM[i];
        const { p0x, p0y, p1x, p1y, cpx, cpy } = rt;
        const isAttackArc = rt.atkOrder <= atkCount;

        // Fast 2-pass tapered comet packet (zero per-frame CanvasGradient allocations)
        const prog = (t * rt.speed + rt.phase) % 1.0;
        const tailStart = prog > 0.32 ? prog - 0.32 : 0;
        const span = prog - tailStart;
        const baseW = (rt.hero ? 2.7 : 2.0) * MAP_S;
        let mx = 0, my = 0, hx = 0, hy = 0;

        ctx.beginPath();
        for (let s = 0; s <= midStep; s++) {
          const u = tailStart + (span * s) / steps;
          const m = 1 - u, mm = m * m, mu2 = 2 * m * u, uu = u * u;
          const px = mm * p0x + mu2 * cpx + uu * p1x;
          const py = mm * p0y + mu2 * cpy + uu * p1y;
          if (s === 0) ctx.moveTo(px, py);
          else ctx.lineTo(px, py);
          if (s === midStep) { mx = px; my = py; }
        }
        ctx.strokeStyle = isAttackArc ? atkTailSoft : norTailSoft;
        ctx.lineWidth = baseW * 0.78;
        ctx.stroke();

        ctx.beginPath();
        ctx.moveTo(mx, my);
        for (let s = midStep + 1; s <= steps; s++) {
          const u = tailStart + (span * s) / steps;
          const m = 1 - u, mm = m * m, mu2 = 2 * m * u, uu = u * u;
          const px = mm * p0x + mu2 * cpx + uu * p1x;
          const py = mm * p0y + mu2 * cpy + uu * p1y;
          ctx.lineTo(px, py);
          if (s === steps) { hx = px; hy = py; }
        }
        ctx.strokeStyle = isAttackArc ? atkTailHot : norTailHot;
        ctx.lineWidth = baseW;
        ctx.stroke();

        // Crisp pinpoint glowing head (pre-rendered sprite)
        const spr = isAttackArc ? atkHeadSprite : norHeadSprite;
        ctx.drawImage(spr.cv, hx - spr.half, hy - spr.half);

        // Expanding target impact ring
        if (prog > 0.82) {
          const rip = (prog - 0.82) / 0.18;
          ctx.beginPath();
          ctx.arc(p1x, p1y, (4 + rip * (isAttackArc ? 32 : 20)) * MAP_S, 0, Math.PI * 2);
          ctx.strokeStyle = isAttackArc
            ? `rgba(255, 46, 77, ${((1 - rip) * 0.72).toFixed(3)})`
            : `rgba(64, 248, 204, ${((1 - rip) * 0.52).toFixed(3)})`;
          ctx.lineWidth = 1.6 * MAP_S;
          ctx.stroke();
        }
      }

      // Dramatic Pulsing Crimson Target Node (cached radial sprite, zero per-frame gradient)
      const tx = HUBS[8][0], ty = HUBS[8][1];
      const pulse = 0.5 + 0.5 * Math.sin(t * 2.8);
      const hotGlow = atkCount > 0;
      const auraR = (hotGlow ? 54 + pulse * 18 : 36 + pulse * 10) * MAP_S;
      const auraSpr = hotGlow ? hotAuraSprite : calmAuraSprite;
      ctx.drawImage(auraSpr.cv, tx - auraR, ty - auraR, auraR * 2, auraR * 2);

      // Double laser crosshair rings around Target Node
      ctx.lineWidth = 1.25 * MAP_S;
      ctx.beginPath(); ctx.arc(tx, ty, (14 + pulse * 8) * MAP_S, 0, Math.PI * 2);
      ctx.strokeStyle = hotGlow ? "rgba(255, 58, 92, 0.55)" : "rgba(82, 255, 146, 0.45)";
      ctx.stroke();
      ctx.beginPath(); ctx.arc(tx, ty, (28 + pulse * 12) * MAP_S, 0, Math.PI * 2);
      ctx.strokeStyle = hotGlow ? "rgba(255, 58, 92, 0.28)" : "rgba(82, 255, 146, 0.22)";
      ctx.stroke();

      return live;
    }

    return { render };
  }

  /* =========================================================================
     3. WEBGL SDF OPTICAL LIQUID GLASS ENGINE (crystal-clear smoked glass!)
     ========================================================================= */
  function initWebGLGlass() {
    const canvas = $("#glassCanvas");
    const gl = canvas.getContext("webgl", { alpha: false, antialias: false, powerPreference: "high-performance" });
    if (!gl) { root.classList.add("no-webgl"); return { resize() { } }; }
    const threatMap = createThreatMapRenderer();

    const MAX_GLASS = 26;
    const vsSrc = `attribute vec2 aPos; void main() { gl_Position = vec4(aPos, 0.0, 1.0); }`;
    const fsSrc = `
  precision highp float;
  uniform vec2  uRes;
  uniform float uDpr;
  uniform float uTime;
  uniform int   uScene;       // 0 = Ribbons, 1 = Silk, 2 = Threat Map
  uniform float uLight;
  uniform int   uMode;        // 0 = liquid, 1 = blur
  uniform float uIOR;
  uniform float uDisp;
  uniform float uFrost;
  uniform float uBgShine;
  uniform sampler2D uMapTex;
  uniform int   uCount;
  uniform vec4  uRects[${MAX_GLASS}];
  uniform vec4  uMeta[${MAX_GLASS}];

  float hash21(vec2 p) {
    p = fract(p * vec2(234.34, 435.345));
    p += dot(p, p + 34.23);
    return fract(p.x * p.y);
  }
  float sdRoundBox(vec2 p, vec2 b, float r) {
    vec2 q = abs(p) - b + vec2(r);
    return min(max(q.x, q.y), 0.0) + length(max(q, 0.0)) - r;
  }
  vec2 gradRoundBox(vec2 p, vec2 b, float r) {
    vec2 s = vec2(p.x >= 0.0 ? 1.0 : -1.0, p.y >= 0.0 ? 1.0 : -1.0);
    vec2 q = abs(p) - b + vec2(r);
    if (q.x > 0.0 && q.y > 0.0) return normalize(q + vec2(0.0001)) * s;
    return (q.x > q.y) ? vec2(s.x, 0.0) : vec2(0.0, s.y);
  }

  vec3 sampleBackdrop(vec2 uv) {
    float t = uTime * 0.28;
    vec2 aspect = vec2(uRes.x / max(uRes.y, 1.0), 1.0);
    vec2 p = (uv - 0.5) * aspect;

    if (uScene == 0) {
      vec3 col = mix(vec3(0.008, 0.014, 0.036), vec3(0.86, 0.92, 0.99), uLight);
      float w1 = sin(p.x * 3.1 + t * 0.9 + sin(p.y * 2.4 - t * 0.6) * 0.9);
      float d1 = abs(p.y - 0.16 * w1 + 0.14) + 0.0001;
      float r1 = exp(-pow(d1, 1.65) * 16.0);
      float r1Core = exp(-pow(d1, 1.8) * 75.0);
      float w2 = cos(p.x * 2.4 - t * 0.7 + sin(p.x * 1.6 + p.y * 2.1) * 0.7);
      float r2 = exp(-pow(abs(p.y + 0.24 * w2 - 0.24) + 0.0001, 1.55) * 13.0);
      float w3 = sin(p.x * 2.6 - t * 0.85 + 1.4);
      float d3 = abs((p.y - 0.28) - 0.18 * w3) + 0.0001;
      float r3 = exp(-pow(d3, 1.5) * 11.5);
      float r3Core = exp(-pow(d3, 1.8) * 56.0);
      float orangeMask = smoothstep(-0.55, 0.55, p.x + 0.12);
      float ribs = smoothstep(0.35, 0.95, 0.5 + 0.5 * sin(uv.x * uRes.x * 0.14)) * mix(0.038, 0.09, uLight);
      if (uLight < 0.5) {
        float heroCalm = mix(0.58, 1.0, smoothstep(-0.35, 0.52, p.y + 0.22 * p.x + 0.35));
        vec3 glow = vec3(0.06, 0.40, 0.92) * (r1 * 0.38 + r2 * 0.26) * heroCalm
                  + vec3(0.32, 0.78, 1.0) * r1Core * 0.22 * heroCalm
                  + vec3(0.98, 0.38, 0.15) * r3 * orangeMask * 0.46
                  + vec3(1.0, 0.66, 0.34) * r3Core * orangeMask * 0.18
                  + vec3(0.14, 0.34, 0.72) * ribs * (r1 + r2 + 0.18);
        col += glow * uBgShine;
      } else {
        col = mix(col, vec3(0.24, 0.58, 0.98), clamp((r1 * 0.62 + r2 * 0.42) * uBgShine, 0.0, 1.0));
        col = mix(col, vec3(1.0, 0.50, 0.24), clamp(r3 * orangeMask * 0.72 * uBgShine, 0.0, 1.0));
      }
      return col;
    }

    if (uScene == 1) {
      vec2 q = p;
      q.x += 0.18 * sin(p.y * 3.4 + t * 0.75);
      q.y += 0.14 * cos(p.x * 2.8 - t * 0.6);
      float fold = sin(q.x * 5.2 + q.y * 3.6 + sin(q.x * 2.4 - q.y * 3.0 + t * 0.5) * 1.4);
      float sheen = pow(clamp(0.5 + 0.5 * fold, 0.0001, 1.0), 2.4);
      float crest = pow(clamp(0.5 + 0.5 * sin(q.x * 7.0 - q.y * 4.2 + t * 0.6), 0.0001, 1.0), 4.0);
      float pinkZone = smoothstep(-0.10, 0.72, p.x * 0.85 + p.y * 0.55 + 0.12 * sin(p.y * 4.0 - t));
      vec3 deepBlue = mix(vec3(0.012, 0.028, 0.095), vec3(0.76, 0.87, 1.0), uLight);
      vec3 cobalt   = mix(vec3(0.05, 0.20, 0.54), vec3(0.24, 0.54, 0.98), uLight);
      vec3 hotPink  = mix(vec3(0.74, 0.12, 0.40), vec3(1.0, 0.18, 0.54), uLight);
      vec3 silkCol = mix(deepBlue, cobalt, sheen);
      silkCol = mix(silkCol, hotPink, pinkZone * mix(0.26 + 0.34 * sheen, 0.45 + 0.52 * sheen, uLight));
      silkCol += vec3(0.92, 0.97, 1.0) * crest * mix(0.14, 0.28, uLight);
      vec3 col = mix(deepBlue, silkCol, clamp(uBgShine, 0.0, 1.0));
      col += max(0.0, uBgShine - 1.0) * (silkCol - deepBlue) * 0.65;
      return col;
    }

    /* SCENE 2: HIGH-RES THREAT MAP */
    vec3 voidCol = mix(vec3(0.008, 0.026, 0.034), vec3(0.90, 0.96, 0.93), uLight);
    vec3 mapCol = texture2D(uMapTex, clamp(uv, 0.001, 0.999)).rgb;
    vec3 tmCol = mix(voidCol, mapCol, clamp(uBgShine, 0.0, 1.0));
    tmCol += max(0.0, uBgShine - 1.0) * max(vec3(0.0), mapCol - voidCol) * 0.90;
    return tmCol;
  }

  // 5-tap bilinear-friendly diffusion kernel (cuts interior taps nearly in half vs 9-tap)
  vec3 sampleBlurred(vec2 uv, float radiusPx) {
    vec2 px = vec2(radiusPx * 0.68) / uRes;
    vec3 acc = sampleBackdrop(uv) * 0.30;
    acc += (sampleBackdrop(uv + vec2( px.x,  px.y))
          + sampleBackdrop(uv + vec2(-px.x,  px.y))
          + sampleBackdrop(uv + vec2( px.x, -px.y))
          + sampleBackdrop(uv + vec2(-px.x, -px.y))) * 0.175;
    return acc;
  }

  void main() {
    vec2 p = vec2(gl_FragCoord.x / uDpr, uRes.y - gl_FragCoord.y / uDpr);
    vec2 uv = p / uRes;

    // In CSS Blur mode (uMode == 1), render crisp backdrop once and let CSS backdrop-filter blur it (zero double-blur!)
    if (uMode == 1) {
      vec3 col = sampleBackdrop(uv) + (hash21(gl_FragCoord.xy) - 0.5) * 0.007;
      gl_FragColor = vec4(clamp(col, 0.0, 1.0), 1.0);
      return;
    }

    bool hit = false;
    vec4 bestRect = vec4(0.0);
    vec4 bestMeta = vec4(0.0);
    float bestD = 9999.0;
    float shadowAcc = 0.0;

    for (int i = 0; i < ${MAX_GLASS}; i++) {
      if (i >= uCount) break;
      vec4 rc = uRects[i];
      vec4 mt = uMeta[i];
      vec2 rel = p - rc.xy;
      vec2 pad = abs(rel) - rc.zw - vec2(26.0);
      if (pad.x > 0.0 || pad.y > 0.0) continue;
      float d = sdRoundBox(rel, rc.zw, mt.x);
      if (d < 0.0) {
        hit = true; bestRect = rc; bestMeta = mt; bestD = d;
      } else if (d < 24.0) {
        shadowAcc = max(shadowAcc, exp(-d * 0.13) * 0.26);
      }
    }

    vec3 col;
    if (!hit) {
      col = sampleBackdrop(uv);
      if (shadowAcc > 0.001) {
        col *= (1.0 - shadowAcc * mix(0.85, 0.38, uLight));
      }
    } else {
      vec2 rel = p - bestRect.xy;
      float r = bestMeta.x;
      float kind = bestMeta.y;
      float distIn = -bestD;

      // Razor-crisp narrow tactical bezel (12–16px) so map & arcs bend sharply right at the edges!
      float minHalf = min(bestRect.z, bestRect.w);
      float bezel = clamp(minHalf * (kind > 0.5 ? 0.48 : 0.24), 9.0, kind > 0.5 ? 18.0 : 15.0);
      float edgeT = clamp(distIn / bezel, 0.0, 1.0);
      float invT = 1.0 - edgeT;
      float slope = invT / max(sqrt(max(0.04, 1.0 - invT * invT)), 0.22);
      vec2 n2 = gradRoundBox(rel, bestRect.zw, r);
      vec3 N = normalize(vec3(n2 * slope * (kind > 0.5 ? 1.05 : 0.92), 1.0));
      vec3 V = vec3(0.0, 0.0, -1.0);

      float dSpan = 0.060 * uDisp * (0.35 + 0.65 * invT);
      vec3 rayG = refract(V, N, 1.0 / max(1.02, uIOR));
      float thickness = (kind > 0.5 ? 40.0 : 34.0) * (0.28 + 0.72 * invT);
      vec2 uvG = clamp(uv + (rayG.xy * thickness) / uRes, 0.001, 0.999);

      // Low-frost crystal interior so the Threat Map continents & arcs remain clearly legible inside cards!
      float blurPx = uFrost * 14.0 * smoothstep(0.05, 0.85, edgeT);
      vec3 refrCol;
      if (edgeT > 0.92 || uDisp < 0.01) {
        refrCol = (blurPx > 0.7) ? sampleBlurred(uvG, blurPx) : sampleBackdrop(uvG);
      } else {
        vec3 rayR = refract(V, N, 1.0 / max(1.02, uIOR - dSpan));
        vec3 rayB = refract(V, N, 1.0 / max(1.02, uIOR + dSpan));
        vec2 uvR = clamp(uv + (rayR.xy * thickness) / uRes, 0.001, 0.999);
        vec2 uvB = clamp(uv + (rayB.xy * thickness) / uRes, 0.001, 0.999);
        if (blurPx > 0.7) {
          // Single 5-tap frosted base + 2 chromatic prism taps (7 taps total vs 27 previously)
          vec2 px = vec2(blurPx * 0.68) / uRes;
          vec3 cG = sampleBackdrop(uvG);
          vec3 blurG = cG * 0.30
            + (sampleBackdrop(uvG + vec2( px.x,  px.y))
             + sampleBackdrop(uvG + vec2(-px.x,  px.y))
             + sampleBackdrop(uvG + vec2( px.x, -px.y))
             + sampleBackdrop(uvG + vec2(-px.x, -px.y))) * 0.175;
          float prismMix = 1.0 - smoothstep(3.0, 14.0, blurPx) * 0.55;
          refrCol = vec3(
            clamp(blurG.r + (sampleBackdrop(uvR).r - cG.r) * prismMix, 0.0, 1.0),
            blurG.g,
            clamp(blurG.b + (sampleBackdrop(uvB).b - cG.b) * prismMix, 0.0, 1.0)
          );
        } else {
          refrCol = vec3(sampleBackdrop(uvR).r, sampleBackdrop(uvG).g, sampleBackdrop(uvB).b);
        }
      }

      vec3 darkGlassBase = (uScene == 2) ? vec3(0.008, 0.024, 0.018) : vec3(0.022, 0.040, 0.085);
      vec3 glassTint = mix(darkGlassBase, vec3(0.98, 0.99, 1.0), uLight);
      col = mix(refrCol * mix(0.94, 1.02, uLight), glassTint, mix(0.24, 0.34, uLight) * smoothstep(0.0, 0.45, edgeT));

      // Restrained razor-thin crystal specular rim (no thick glowing halo!)
      vec3 L1 = normalize(vec3(-0.55, -0.78, 0.52));
      float fresnel = pow(max(0.0001, 1.0 - max(dot(N, vec3(0.0, 0.0, 1.0)), 0.0)), 2.8);
      float spec1 = pow(max(0.0001, dot(reflect(-L1, N), vec3(0.0, 0.0, 1.0))), 12.0);
      float rimLine = smoothstep(1.8, 0.0, distIn);
      float topLeftCatch = clamp(dot(n2, normalize(vec2(-0.65, -0.75))) * 0.5 + 0.5, 0.0, 1.0);
      vec3 prismEdge = (uScene == 2)
        ? (vec3(0.32, 0.98, 0.58) * (0.48 + 0.52 * topLeftCatch) + vec3(0.12, 0.60, 0.38) * (1.0 - topLeftCatch) * 0.4)
        : (vec3(1.0, 0.86, 0.78) * (0.45 + 0.55 * topLeftCatch) + vec3(0.45, 0.78, 1.0) * (1.0 - topLeftCatch) * 0.5);

      col += vec3(1.0) * spec1 * mix(0.18, 0.36, uLight) * (1.0 - edgeT * 0.7);
      col += prismEdge * fresnel * (mix(0.12, 0.22, uLight) + 0.07 * uDisp);
      col += prismEdge * rimLine * mix(0.28, 0.62, uLight);
    }

    col += (hash21(gl_FragCoord.xy) - 0.5) * 0.007;
    gl_FragColor = vec4(clamp(col, 0.0, 1.0), 1.0);
  }
`;

    function compile(type, src) {
      const sh = gl.createShader(type);
      gl.shaderSource(sh, src);
      gl.compileShader(sh);
      if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) { console.warn(gl.getShaderInfoLog(sh)); return null; }
      return sh;
    }
    const vs = compile(gl.VERTEX_SHADER, vsSrc), fs = compile(gl.FRAGMENT_SHADER, fsSrc);
    if (!vs || !fs) { root.classList.add("no-webgl"); return { resize() { }, invalidate() { }, sync() { }, drawNow() { } }; }
    const prog = gl.createProgram();
    gl.attachShader(prog, vs); gl.attachShader(prog, fs); gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) { root.classList.add("no-webgl"); return { resize() { }, invalidate() { }, sync() { }, drawNow() { } }; }
    gl.useProgram(prog);

    const buf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buf);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, -1, 1, 1, -1, 1, 1]), gl.STATIC_DRAW);
    const aPos = gl.getAttribLocation(prog, "aPos");
    gl.enableVertexAttribArray(aPos);
    gl.vertexAttribPointer(aPos, 2, gl.FLOAT, false, 0, 0);

    const loc = {
      res: gl.getUniformLocation(prog, "uRes"), dpr: gl.getUniformLocation(prog, "uDpr"),
      time: gl.getUniformLocation(prog, "uTime"), scene: gl.getUniformLocation(prog, "uScene"),
      light: gl.getUniformLocation(prog, "uLight"), mode: gl.getUniformLocation(prog, "uMode"),
      ior: gl.getUniformLocation(prog, "uIOR"), disp: gl.getUniformLocation(prog, "uDisp"),
      frost: gl.getUniformLocation(prog, "uFrost"), bgShine: gl.getUniformLocation(prog, "uBgShine"),
      mapTex: gl.getUniformLocation(prog, "uMapTex"), count: gl.getUniformLocation(prog, "uCount"),
      rects: gl.getUniformLocation(prog, "uRects[0]"), meta: gl.getUniformLocation(prog, "uMeta[0]")
    };

    const mapTex = gl.createTexture();
    gl.activeTexture(gl.TEXTURE0);
    gl.bindTexture(gl.TEXTURE_2D, mapTex);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
    // 1x1 placeholder until Threat Map first draws (avoids double initial 960x540 render/upload)
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, 1, 1, 0, gl.RGBA, gl.UNSIGNED_BYTE, new Uint8Array([2, 7, 9, 255]));
    gl.uniform1i(loc.mapTex, 0);

    const rectArr = new Float32Array(MAX_GLASS * 4);
    const metaArr = new Float32Array(MAX_GLASS * 4);
    const glassEls = $$("[data-glass]");
    const glassPages = glassEls.map(el => el.closest(".page"));
    const slabRadii = new Float32Array(glassEls.length);
    const slabHasRad = new Uint8Array(glassEls.length);
    let dpr = 1, viewW = innerWidth, viewH = innerHeight, canvasLeft = 0, canvasTop = 0;
    let canvasDirty = true, slabsDirty = true, stylesDirty = true, mapDirty = true, frameDirty = true;
    let slabsTrackUntil = 0, cachedSlabCount = 0, slabsVersion = 0, uploadedSlabsVersion = -1;
    let lastMapLight = null, lastMapShare = -1, mapTexReady = false, lastDrawnKey = "";

    const startTime = performance.now();
    let lastMapUpload = -1;
    let contextLost = false;
    let rafId = 0;

    const canRender = () => !contextLost && !document.hidden && !opticsState.doc;
    const canAnimate = () => canRender() && !reduceMotion;

    function stopLoop() {
      if (rafId) { cancelAnimationFrame(rafId); rafId = 0; }
    }

    function syncLoop() {
      if (!canRender()) { stopLoop(); return; }
      if (canAnimate()) {
        if (!rafId) rafId = requestAnimationFrame(loop);
      } else if (!rafId && (frameDirty || canvasDirty || slabsDirty || stylesDirty || mapDirty || performance.now() <= slabsTrackUntil)) {
        rafId = requestAnimationFrame(stepReduced);
      }
    }

    function markDirty({ canvas: cvDirty = false, styles = false, map = false, trackMs = 0 } = {}) {
      frameDirty = true;
      if (cvDirty) canvasDirty = true;
      slabsDirty = true;
      if (styles) stylesDirty = true;
      if (map) mapDirty = true;
      if (trackMs > 0) slabsTrackUntil = Math.max(slabsTrackUntil, performance.now() + trackMs);
      syncLoop();
    }

    function syncCanvasSize() {
      canvasDirty = false;
      const cr = canvas.getBoundingClientRect();
      viewW = Math.max(1, cr.width); viewH = Math.max(1, cr.height);
      canvasLeft = cr.left; canvasTop = cr.top;
      const rawDpr = Math.min(window.devicePixelRatio || 1, 1.5);
      const budgetDpr = Math.sqrt(2100000 / Math.max(1, viewW * viewH));
      dpr = Math.max(1, Math.min(rawDpr, budgetDpr));
      const tw = Math.round(viewW * dpr), th = Math.round(viewH * dpr);
      if (canvas.width !== tw || canvas.height !== th) {
        canvas.width = tw; canvas.height = th;
        gl.viewport(0, 0, tw, th);
      }
    }

    function collectGlassSlabs(now) {
      if (canvasDirty) syncCanvasSize();
      if (opticsState.mode === "blur") return 0;
      if (!slabsDirty && !stylesDirty && now > slabsTrackUntil) {
        return cachedSlabCount;
      }
      const refreshStyles = stylesDirty;
      slabsDirty = false;
      stylesDirty = false;

      const visible = [];
      for (let i = 0; i < glassEls.length; i++) {
        // Skip slabs belonging to hidden inactive pages without touching layout
        const pg = glassPages[i];
        if (pg && !pg.classList.contains("on")) continue;
        const el = glassEls[i], r = el.getBoundingClientRect();
        if (r.width < 4 || r.height < 4) continue;
        const left = r.left - canvasLeft, top = r.top - canvasTop;
        if (top + r.height < -30 || top > viewH + 30 || left + r.width < -30 || left > viewW + 30) continue;
        if (refreshStyles || !slabHasRad[i]) {
          slabRadii[i] = parseFloat(getComputedStyle(el).borderTopLeftRadius) || 14;
          slabHasRad[i] = 1;
        }
        const rad = Math.min(slabRadii[i], r.width * 0.5, r.height * 0.5);
        visible.push({ cx: left + r.width * 0.5, cy: top + r.height * 0.5, hw: r.width * 0.5, hh: r.height * 0.5, rad, kind: +(el.dataset.glassKind || 0), layer: +(el.dataset.glassLayer || 0) });
      }
      visible.sort((a, b) => a.layer - b.layer);
      const n = Math.min(visible.length, MAX_GLASS);
      for (let i = 0; i < n; i++) {
        const v = visible[i], o = i * 4;
        rectArr[o] = v.cx; rectArr[o + 1] = v.cy; rectArr[o + 2] = v.hw; rectArr[o + 3] = v.hh;
        metaArr[o] = v.rad; metaArr[o + 1] = v.kind; metaArr[o + 2] = v.layer; metaArr[o + 3] = 1.0;
      }
      cachedSlabCount = n;
      slabsVersion++;
      return n;
    }

    canvas.addEventListener("webglcontextlost", e => {
      e.preventDefault();
      contextLost = true;
      stopLoop();
      root.classList.add("no-webgl");
    });

    function drawNow(now) {
      if (!canRender()) return;
      const t = reduceMotion ? 1.8 : (now - startTime) * 0.001;
      const sceneIdx = opticsState.scene === "ribbons" ? 0 : opticsState.scene === "silk" ? 1 : 2;
      const modeVal = opticsState.mode === "blur" ? 1 : 0;
      const mapStateChanged = mapDirty || lastMapLight !== opticsState.light || lastMapShare !== opticsState.attackShare || lastMapUpload < 0;
      const shouldUploadMap = sceneIdx === 2 && (reduceMotion ? mapStateChanged : (mapStateChanged || now - lastMapUpload >= 32));
      const needSlabs = canvasDirty || slabsDirty || stylesDirty || now <= slabsTrackUntil;
      const stateKey = `${sceneIdx}|${modeVal}|${opticsState.light ? 1 : 0}|${opticsState.ior}|${opticsState.dispersion}|${opticsState.frost}|${opticsState.bgShine}`;
      const stateChanged = stateKey !== lastDrawnKey;

      // On Threat Map (uScene == 2), uTime is unused in GLSL: skip redundant GPU draws on odd frames when static
      if (sceneIdx === 2 && !shouldUploadMap && !needSlabs && !frameDirty && !stateChanged) {
        return;
      }

      frameDirty = false;
      if (stateChanged) slabsDirty = true;
      lastDrawnKey = stateKey;
      if (shouldUploadMap) {
        mapDirty = false;
        lastMapUpload = now;
        lastMapLight = opticsState.light;
        lastMapShare = opticsState.attackShare;
        const cv = threatMap.render(t, opticsState.light, opticsState.attackShare);
        gl.activeTexture(gl.TEXTURE0);
        gl.bindTexture(gl.TEXTURE_2D, mapTex);
        if (!mapTexReady) {
          gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, cv);
          mapTexReady = true;
        } else {
          gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, gl.RGBA, gl.UNSIGNED_BYTE, cv);
        }
      }
      const count = collectGlassSlabs(now);
      gl.uniform2f(loc.res, viewW, viewH);
      gl.uniform1f(loc.dpr, dpr);
      gl.uniform1f(loc.time, t);
      gl.uniform1i(loc.scene, sceneIdx);
      gl.uniform1f(loc.light, opticsState.light ? 1.0 : 0.0);
      gl.uniform1i(loc.mode, modeVal);
      gl.uniform1f(loc.ior, opticsState.ior);
      gl.uniform1f(loc.disp, opticsState.dispersion);
      gl.uniform1f(loc.frost, opticsState.frost);
      gl.uniform1f(loc.bgShine, opticsState.bgShine);
      if (modeVal === 0 && uploadedSlabsVersion !== slabsVersion) {
        uploadedSlabsVersion = slabsVersion;
        gl.uniform1i(loc.count, count);
        gl.uniform4fv(loc.rects, rectArr);
        gl.uniform4fv(loc.meta, metaArr);
      }
      gl.drawArrays(gl.TRIANGLES, 0, 6);
    }

    function loop(now) {
      rafId = 0;
      if (!canRender()) return;
      drawNow(now);
      if (canAnimate()) {
        rafId = requestAnimationFrame(loop);
      } else if (frameDirty || canvasDirty || slabsDirty || stylesDirty || mapDirty || now < slabsTrackUntil) {
        rafId = requestAnimationFrame(stepReduced);
      }
    }

    function stepReduced(now) {
      rafId = 0;
      if (!canRender()) return;
      drawNow(now);
      if (canAnimate()) {
        rafId = requestAnimationFrame(loop);
      } else if (frameDirty || canvasDirty || slabsDirty || stylesDirty || mapDirty || now < slabsTrackUntil) {
        rafId = requestAnimationFrame(stepReduced);
      }
    }

    syncCanvasSize();
    const onResize = () => markDirty({ canvas: true, styles: true, trackMs: 140 });
    const onScroll = () => markDirty();
    window.addEventListener("resize", onResize, { passive: true });
    window.addEventListener("scroll", onScroll, { passive: true });
    if (window.visualViewport) {
      window.visualViewport.addEventListener("scroll", onScroll, { passive: true });
      window.visualViewport.addEventListener("resize", onResize, { passive: true });
    }
    if (typeof ResizeObserver === "function") {
      const ro = new ResizeObserver(() => markDirty({ trackMs: 240 }));
      [".col", ".sb"].forEach(sel => { const el = $(sel); if (el) ro.observe(el); });
    }
    const GLASS_SELF_PROPS = new Set(["transform", "translate", "width", "height", "top", "left", "border-radius"]);
    const GLASS_LAYOUT_PROPS = new Set(["width", "height", "max-height", "grid-template-rows", "margin-top", "margin-bottom", "padding-top", "padding-bottom"]);
    function isGlassGeometryTransition(e) {
      const el = e.target;
      if (!el || el.nodeType !== 1) return false;
      const prop = e.propertyName;
      if (el.hasAttribute("data-glass")) return !prop || GLASS_SELF_PROPS.has(prop);
      if (!prop || !GLASS_LAYOUT_PROPS.has(prop)) return false;
      if (el.classList.contains("hl") || el.classList.contains("sbi") || el.classList.contains("tt") || el.classList.contains("grid-row")) return false;
      return !!el.closest(".sb, .col");
    }
    document.addEventListener("transitionstart", e => {
      if (isGlassGeometryTransition(e)) markDirty({ trackMs: 380 });
    });
    document.addEventListener("transitionend", e => {
      if (isGlassGeometryTransition(e)) markDirty();
    });
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) stopLoop();
      else markDirty({ canvas: true });
    });
    syncLoop();
    return {
      resize: () => markDirty({ canvas: true, styles: true }),
      invalidate: opts => markDirty(opts),
      sync: () => syncLoop(),
      drawNow: opts => { if (opts) markDirty(opts); drawNow(performance.now()); syncLoop(); }
    };
  }

  /* =========================================================================
     4. UI HELPERS & CONTROLS
     ========================================================================= */
  let toastTimer;
  function toast(msg) {
    const t = $("#toast"); t.textContent = msg; t.classList.add("show");
    clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove("show"), 2800);
  }
  function formatNum(el, val) {
    const dec = +(el.dataset.dec || 0);
    return val.toLocaleString("en-US", { minimumFractionDigits: dec, maximumFractionDigits: dec }) + (el.dataset.suf || "");
  }
  function animateNum(el, to, ms = 760, from) {
    el.dataset.to = to; if (from === undefined) from = el._val ?? 0;
    cancelAnimationFrame(el._raf);
    if (reduceMotion || opticsState.doc || !ms) { el._val = to; el.textContent = formatNum(el, to); return; }
    const t0 = performance.now();
    (function step(now) {
      const p = Math.min(1, (now - t0) / ms), ease = 1 - Math.pow(1 - p, 3), v = from + (to - from) * ease;
      el._val = v; el.textContent = formatNum(el, v);
      if (p < 1) el._raf = requestAnimationFrame(step); else { el._val = to; el.textContent = formatNum(el, to); }
    })(t0);
  }
  function initSeg(seg, onPick) {
    const pill = document.createElement("i"); seg.prepend(pill);
    const btns = $$("button", seg);
    const place = () => {
      const b = $("button.on", seg) || btns[0]; if (!b || !b.offsetWidth) return;
      seg.style.setProperty("--x", b.offsetLeft + "px"); seg.style.setProperty("--w", b.offsetWidth + "px");
    };
    btns.forEach(b => b.addEventListener("click", () => { btns.forEach(x => x.classList.toggle("on", x === b)); place(); if (onPick) onPick(b); }));
    seg._btns = btns;
    seg._place = place; seg._set = pred => { btns.forEach(b => b.classList.toggle("on", pred(b))); place(); };
    place();
  }

  // Batch layout reads across all segmented controls before writing CSS vars (prevents layout thrashing)
  function placeAllSegs(scope = document) {
    const segs = $$(".seg", scope);
    const rects = [];
    for (let i = 0; i < segs.length; i++) {
      const seg = segs[i];
      if (!seg._place) continue;
      const b = $("button.on", seg) || (seg._btns && seg._btns[0]);
      if (!b) continue;
      const w = b.offsetWidth;
      if (!w) continue;
      rects.push([seg, b.offsetLeft, w]);
    }
    for (let i = 0; i < rects.length; i++) {
      const [seg, x, w] = rects[i];
      seg.style.setProperty("--x", x + "px");
      seg.style.setProperty("--w", w + "px");
    }
  }

  let currentPage = "overview";
  const pageDirty = {
    overview: false,
    connections: true,
    modelArch: true,
    modelExp: true,
    guides: false
  };

  let webglApi = null;
  function ensureWebGL() {
    if (!webglApi) webglApi = initWebGLGlass();
    else if (webglApi.drawNow) webglApi.drawNow({ canvas: true, styles: true, map: true, trackMs: 320 });
  }

  function savedDocIsLight() {
    try { return localStorage.getItem("nids-doc-theme") !== "dark"; }
    catch (e) { return true; }
  }

  function syncThemeLabels() {
    const isLight = opticsState.light;
    const h = isLight ? "#i-sun" : "#i-moon";
    $("#topThemeBtn use").setAttribute("href", h);
    const topTitle = opticsState.doc
      ? (isLight ? t("shell.themeTitleDocLight") : t("shell.themeTitleDocDark"))
      : t("shell.themeTitleGlass");
    $("#topThemeBtn").title = topTitle;
    $("#topThemeBtn").setAttribute("aria-label", topTitle);
    const sbBtn = $("#sbThemeBtn");
    sbBtn.setAttribute("aria-checked", !isLight);
    $("use", sbBtn).setAttribute("href", h);
    const lbl = opticsState.doc
      ? (isLight ? t("shell.themeDocLight") : t("shell.themeDocDark"))
      : (isLight ? t("shell.themeGlassLight") : t("shell.themeGlassDark"));
    $(".lbl", sbBtn).textContent = lbl;
    sbBtn.dataset.tip = lbl;
  }

  function syncOpticsBadge() {
    const el = $("#opticsBadgeText");
    if (!el) return;
    if (opticsState.doc) {
      el.innerHTML = t("shell.opticsBadgeDoc");
    } else {
      el.innerHTML = t("shell.opticsBadgeGlass", { ior: opticsState.ior.toFixed(2) });
    }
  }

  function syncDocControls() {
    const btn = $("#docNavToggleBtn");
    if (btn) {
      const toTop = opticsState.docNav === "left";
      $("use", btn).setAttribute("href", toTop ? "#i-nav-top" : "#i-nav-left");
      btn.title = toTop ? t("shell.moveTopTitle") : t("shell.moveLeftTitle");
      btn.setAttribute("aria-label", btn.title);
    }
    const docBtn = $("#docStyleBtn");
    if (docBtn) {
      docBtn.setAttribute("aria-pressed", opticsState.doc ? "true" : "false");
      docBtn.title = opticsState.doc ? t("shell.docTitleOn") : t("shell.docTitleOff");
    }
    const setDocBtn = $("#settingsDocBtn");
    if (setDocBtn) setDocBtn.textContent = opticsState.doc ? t("optics.docDisable") : t("optics.docEnable");
  }

  function syncSwatches() {
    $$("#swatchGrid .swatch[data-scene]").forEach(s => s.classList.toggle("on", !opticsState.doc && s.dataset.scene === opticsState.scene));
    const ds = $("#docSwatch");
    if (ds) ds.classList.toggle("on", opticsState.doc);
  }

  // Coalesce visual layout refreshes into at most 1 rAF and skip redrawing hidden pages (mark dirty instead)
  let pendingLayout = null;
  let layoutRaf = 0;
  function refreshVisualLayout(opts = {}) {
    if (!pendingLayout) {
      pendingLayout = { segs: false, bars: false, donut: false, arch: false, highlights: false, docNav: false };
    }
    if (opts.segs) pendingLayout.segs = true;
    if (opts.bars) pendingLayout.bars = true;
    if (opts.donut) pendingLayout.donut = true;
    if (opts.arch) pendingLayout.arch = true;
    if (opts.highlights) pendingLayout.highlights = true;
    if (opts.docNav) pendingLayout.docNav = true;
    if (layoutRaf) return;
    layoutRaf = requestAnimationFrame(() => {
      layoutRaf = 0;
      const p = pendingLayout;
      pendingLayout = null;
      if (!p) return;
      if (p.segs) placeAllSegs();
      if (p.bars || p.donut) {
        if (currentPage === "overview") {
          if (p.bars) drawBars(false);
          if (p.donut) drawDonut();
        } else {
          pageDirty.overview = true;
        }
      }
      if (p.arch) {
        if (currentPage === "model") {
          drawArch();
          pageDirty.modelArch = false;
        } else {
          pageDirty.modelArch = true;
        }
      }
      if (p.highlights && typeof followHighlights === "function") followHighlights(80);
      if (p.docNav && typeof syncDocNav === "function") syncDocNav();
    });
  }

  function setDocNav(pos, opts = {}) {
    const next = pos === "top" ? "top" : "left";
    opticsState.docNav = next;
    root.dataset.docNav = next;
    try { localStorage.setItem("nids-doc-nav", next); } catch (e) { }
    syncDocControls();
    const seg = $("#segDocNav");
    if (seg && seg._set) seg._set(b => b.dataset.docNav === next);
    if (!opts.boot) refreshVisualLayout({ segs: true, bars: opticsState.doc });
    if (!opts.silent) {
      toast(next === "top" ? t("toast.navTop") : t("toast.navLeft"));
    }
  }

  function setDocPaper(tone, opts = {}) {
    const next = tone === "white" ? "white" : "warm";
    opticsState.docPaper = next;
    root.dataset.docPaper = next;
    try { localStorage.setItem("nids-doc-paper", next); } catch (e) { }
    const seg = $("#segDocPaper");
    if (seg && seg._set) seg._set(b => b.dataset.docPaper === next);
    if (opticsState.doc && !opticsState.light && !opts.silent) {
      // If currently in Dark Paper, switch to Light so the user sees their chosen paper tone right away
      setLightMode(true);
    } else if (opticsState.doc && !opts.boot) {
      refreshVisualLayout({ bars: true, donut: true, arch: true });
    }
    if (!opts.silent) {
      toast(next === "warm" ? t("toast.paperWarm") : t("toast.paperWhite"));
    }
  }

  function setDocMode(enabled, opts = {}) {
    const want = !!enabled;
    const wasDoc = opticsState.doc;
    if (want === wasDoc && opts.forceLight === undefined && !opts.boot) return;
    if (want && !wasDoc) {
      opticsState.prevLightBeforeDoc = opticsState.light;
    }
    opticsState.doc = want;
    if (want) {
      root.dataset.style = "doc";
      if (!opts.keepTheme) {
        const wantLight = opts.forceLight !== undefined ? opts.forceLight : savedDocIsLight();
        opticsState.light = wantLight;
        root.dataset.theme = wantLight ? "light" : "dark";
      }
    } else {
      delete root.dataset.style;
      if (wasDoc && !opts.keepTheme) {
        opticsState.light = opticsState.prevLightBeforeDoc;
        root.dataset.theme = opticsState.light ? "light" : "dark";
      }
    }

    syncDocControls();
    $$(".set-row.glass-only").forEach(row => { row.inert = opticsState.doc; });

    syncThemeLabels();
    syncOpticsBadge();
    syncSwatches();

    try { localStorage.setItem("nids-doc-style", opticsState.doc ? "1" : "0"); } catch (e) { }
    if (opticsState.doc && typeof resetDock === "function") resetDock(true);
    if (typeof syncCmdGhost === "function") syncCmdGhost(wasDoc && !opticsState.doc);
    if (opticsState.doc) {
      if (webglApi && webglApi.sync) webglApi.sync();
    } else {
      ensureWebGL();
    }
    if (typeof syncArchFxLoop === "function") syncArchFxLoop();

    if (!opts.boot) {
      placeAllSegs();
      pageDirty.modelExp = true;
      refreshVisualLayout({ segs: true, bars: true, donut: true, arch: true, highlights: true, docNav: true });
    }

    if (!opts.silent) {
      toast(opticsState.doc ? t("toast.docOn") : t("toast.docOff"));
    }
  }

  function setLang(lang, opts = {}) {
    const next = lang === "th" ? "th" : "en";
    const changed = next !== currentLang;
    currentLang = next;
    root.lang = next;
    root.dataset.lang = next;
    try { localStorage.setItem("nids-lang", next); } catch (e) { }

    ["#segLang", "#segLangSettings"].forEach(sel => {
      const seg = $(sel);
      if (seg && seg._set) seg._set(b => b.dataset.lang === next);
    });

    applyStaticI18n();
    syncThemeLabels();
    syncOpticsBadge();
    syncDocControls();

    if (!opts.boot) {
      if (currentPage === "overview") {
        if (typeof renderOverview === "function") renderOverview(false);
        pageDirty.overview = false;
        pageDirty.connections = true;
        pageDirty.modelArch = true;
        pageDirty.modelExp = true;
      } else {
        if (typeof syncGlobalCounts === "function") syncGlobalCounts();
        pageDirty.overview = true;
        if (currentPage === "connections") {
          if (typeof renderConnections === "function") renderConnections();
          pageDirty.connections = false;
        } else {
          pageDirty.connections = true;
        }
        if (currentPage === "model") {
          if (typeof drawArch === "function") drawArch();
          if (typeof renderExperiments === "function") renderExperiments(false);
          pageDirty.modelArch = false;
          pageDirty.modelExp = false;
        } else {
          pageDirty.modelArch = true;
          pageDirty.modelExp = true;
        }
      }
      if (typeof renderAttackGuides === "function") {
        if (guideOpen) { renderAttackGuides(); pageDirty.guides = false; }
        else pageDirty.guides = true;
      }
      if (typeof hideTypeTip === "function") hideTypeTip();
      if (typeof renderCsvStatus === "function") renderCsvStatus();
      if (activeInspectorRow !== null && typeof drawer !== "undefined" && drawer.classList.contains("open")) {
        openInspector(activeInspectorRow, { keepTech: true });
      }
      if (typeof formatDrawer !== "undefined" && formatDrawer.classList.contains("open")) {
        renderFormatDrawer();
      }
      if (typeof cmdShell !== "undefined" && cmdShell.classList.contains("open")) {
        renderCmdPalette();
      }
    }
    if (typeof syncCmdGhost === "function") syncCmdGhost();

    if (!opts.boot) {
      const reflow = () => {
        placeAllSegs();
        if (typeof followHighlights === "function") followHighlights(80);
        if (webglApi && webglApi.invalidate) webglApi.invalidate({ styles: true, trackMs: 180 });
      };
      requestAnimationFrame(reflow);
      if (document.fonts && document.fonts.ready) {
        document.fonts.ready.then(() => requestAnimationFrame(reflow));
      }
    }

    if (!opts.silent && changed) {
      toast(next === "th" ? t("toast.langTh") : t("toast.langEn"));
    }
  }

  function setScene(scene) {
    opticsState.scene = scene; root.dataset.scene = scene;
    $("#segScene")._set(b => b.dataset.scene === scene);
    if (opticsState.doc) setDocMode(false, { silent: true });
    syncSwatches();
    if (webglApi && webglApi.invalidate) webglApi.invalidate({ map: scene === "threatmap" });
    refreshVisualLayout({ segs: true, bars: true, donut: true, arch: true });
  }
  function setOpticsMode(mode) {
    opticsState.mode = mode; root.dataset.optics = mode;
    $("#segOptics")._set(b => b.dataset.optics === mode);
    $("#segOptics2")._set(b => b.dataset.optics === mode);
    if (opticsState.doc) setDocMode(false, { silent: true });
    if (webglApi && webglApi.invalidate) webglApi.invalidate({ styles: true });
  }
  function setLightMode(isLight) {
    opticsState.light = isLight; root.dataset.theme = isLight ? "light" : "dark";
    if (opticsState.doc) {
      try { localStorage.setItem("nids-doc-theme", isLight ? "light" : "dark"); } catch (e) { }
    }
    syncThemeLabels();
    if (webglApi && webglApi.invalidate) webglApi.invalidate({ map: true });
    refreshVisualLayout({ bars: true, donut: true, arch: true });
  }

  initSeg($("#segScene"), b => setScene(b.dataset.scene));
  initSeg($("#segOptics"), b => setOpticsMode(b.dataset.optics));
  initSeg($("#segOptics2"), b => setOpticsMode(b.dataset.optics));
  initSeg($("#segLang"), b => setLang(b.dataset.lang));
  initSeg($("#segLangSettings"), b => setLang(b.dataset.lang));
  initSeg($("#segDocNav"), b => setDocNav(b.dataset.docNav));
  initSeg($("#segDocPaper"), b => setDocPaper(b.dataset.docPaper));
  $$("#swatchGrid .swatch[data-scene]").forEach(s => s.addEventListener("click", () => setScene(s.dataset.scene)));
  $("#docSwatch").addEventListener("click", () => { if (!opticsState.doc) setDocMode(true); });
  $("#docStyleBtn").addEventListener("click", () => setDocMode(!opticsState.doc));
  $("#docNavToggleBtn").addEventListener("click", () => setDocNav(opticsState.docNav === "left" ? "top" : "left"));
  $("#docMoveTopBtn").addEventListener("click", () => setDocNav("top"));
  $("#settingsDocBtn").addEventListener("click", () => setDocMode(!opticsState.doc));
  $("#topThemeBtn").addEventListener("click", () => setLightMode(!opticsState.light));
  $("#sbThemeBtn").addEventListener("click", () => setLightMode(!opticsState.light));
  $("#settingsThemeBtn").addEventListener("click", () => setLightMode(!opticsState.light));

  function wireRange(el, onChange) {
    const syncFill = () => el.style.setProperty("--v", (((+el.value - +el.min) / (+el.max - +el.min)) * 100) + "%");
    el.addEventListener("input", () => { syncFill(); onChange(+el.value); });
    syncFill();
  }
  wireRange($("#iorRange"), v => { opticsState.ior = v; $("#iorVal").textContent = v.toFixed(2); const ib = $("#iorBadge"); if (ib) ib.textContent = v.toFixed(2); if (webglApi && webglApi.invalidate) webglApi.invalidate(); });
  wireRange($("#dispRange"), v => { opticsState.dispersion = v; $("#dispVal").textContent = v.toFixed(2); if (webglApi && webglApi.invalidate) webglApi.invalidate(); });
  wireRange($("#frostRange"), v => { opticsState.frost = v / 100; $("#frostVal").textContent = v + "%"; if (webglApi && webglApi.invalidate) webglApi.invalidate(); });
  const shineRange = $("#shineRange");
  try {
    const saved = parseFloat(localStorage.getItem("nids-tm-shine"));
    if (!Number.isNaN(saved)) { const c = Math.max(0, Math.min(160, Math.round(saved))); shineRange.value = c; opticsState.bgShine = c / 100; $("#shineVal").textContent = c + "%"; }
  } catch (e) { }
  wireRange(shineRange, v => { opticsState.bgShine = v / 100; $("#shineVal").textContent = v + "%"; try { localStorage.setItem("nids-tm-shine", String(v)); } catch (e) { } if (webglApi && webglApi.invalidate) webglApi.invalidate(); });

  function resetSettingsToDefault() {
    try {
      ["nids-doc-style", "nids-doc-theme", "nids-doc-paper", "nids-doc-nav", "nids-tm-shine", "nids-arch-style"].forEach(k => localStorage.removeItem(k));
    } catch (e) { }
    opticsState.prevLightBeforeDoc = false;
    setDocNav("left", { silent: true });
    setDocPaper("warm", { silent: true });
    if (opticsState.doc) setDocMode(false, { silent: true, keepTheme: true });
    setScene("threatmap");
    setOpticsMode("liquid");
    setLightMode(false);
    [["#iorRange", 1.50], ["#dispRange", 1.05], ["#frostRange", 16], ["#shineRange", 105]].forEach(([sel, val]) => {
      const el = $(sel);
      if (el) { el.value = val; el.dispatchEvent(new Event("input")); }
    });
    setThreshold(0.50);
    if (typeof setArchStyle === "function") {
      setArchStyle("photons");
      archState.speed = 1.0;
      archState.burst = false;
      const spSeg = $("#segArchSpeed");
      if (spSeg && spSeg._set) spSeg._set(b => +b.dataset.spd === 1);
      seedArchFx();
    }
    refreshVisualLayout({ segs: true });
    toast(t("toast.resetDone"));
  }
  $("#resetSettingsBtn").addEventListener("click", resetSettingsToDefault);

  /* =========================================================================
     5. NIDS CHARTS, SLEEK OPEN-ARC THREAT METER & MONOCHROME DONUT
     ========================================================================= */
  let T = 0.50;
  const isAtk = d => d.p > T;
  const pctStr = p => p >= 0.9995 ? "100%" : (p * 100).toFixed(1) + "%";

  // Honest NSL-KDD Attack Taxonomy (39 labels -> 4 families) + Beginner Signal Cues
  const NSL_ATTACK_MAP = {
    neptune: "dos", smurf: "dos", back: "dos", teardrop: "dos", pod: "dos",
    land: "dos", apache2: "dos", mailbomb: "dos", processtable: "dos", udpstorm: "dos",
    satan: "probe", ipsweep: "probe", portsweep: "probe", nmap: "probe", mscan: "probe", saint: "probe",
    guess_passwd: "r2l", ftp_write: "r2l", imap: "r2l", phf: "r2l", multihop: "r2l",
    warezmaster: "r2l", warezclient: "r2l", spy: "r2l", xlock: "r2l", xsnoop: "r2l",
    snmpguess: "r2l", snmpgetattack: "r2l", httptunnel: "r2l", sendmail: "r2l", named: "r2l", worm: "r2l",
    buffer_overflow: "u2r", loadmodule: "u2r", rootkit: "u2r", perl: "u2r", sqlattack: "u2r", xterm: "u2r", ps: "u2r"
  };
  const FAM_PREFIX = { dos: "DoS", probe: "Probe", r2l: "R2L", u2r: "U2R" };
  const getFamPrefix = fam => FAM_PREFIX[fam] || (fam === "anom" ? t("atk.cue.anom") : (fam === "normal" ? t("atk.cue.normal") : t("tbl.verdictAtk")));

  // Shared traffic-signal thresholds & matcher used by both classifyAttack() and buildWhyBullets()
  const SIGNAL_THRESHOLDS = {
    pingCount: 100,
    burstCount: 20,
    errorRate: 0.5,
    heavySrcBytes: 10000,
    longDurSec: 300,
    rstrDurSec: 60,
    borderlineProb: 0.70,
    normalNoticeProb: 0.15
  };
  const REMOTE_SERVICES = new Set(["telnet", "ftp", "ftp_data", "smtp"]);

  function detectTrafficSignals(d) {
    const hasRoot = d.rootShell > 0;
    const hasComp = d.comp > 0;
    const isPingFlood = d.proto === "icmp" && (d.service === "ecr_i" || d.count >= SIGNAL_THRESHOLDS.pingCount);
    const hasHighSerr = d.serror >= SIGNAL_THRESHOLDS.errorRate;
    const hasHighRerr = d.rerror >= SIGNAL_THRESHOLDS.errorRate;
    const isStrongSyn = d.flag === "S0" && hasHighSerr;
    const isAnySyn = d.flag === "S0" || hasHighSerr;
    const isRstr = d.flag === "RSTR";
    const isWebFlood = isRstr && (d.service === "http" || d.src >= SIGNAL_THRESHOLDS.heavySrcBytes || d.dur >= SIGNAL_THRESHOLDS.longDurSec);
    const isScan = d.flag === "REJ" || hasHighRerr;
    const isRemoteSvc = REMOTE_SERVICES.has(d.service);
    return {
      hasRoot, hasComp, isPingFlood, hasHighSerr, hasHighRerr,
      isStrongSyn, isAnySyn, isRstr, isWebFlood, isScan, isRemoteSvc
    };
  }

  function classifyAttack(d) {
    const flagged = isAtk(d);
    const actualRaw = (d.actual !== null && d.actual !== undefined) ? String(d.actual).trim() : "";
    const actualKey = actualRaw.toLowerCase();

    // 1. If uploaded CSV includes a ground-truth `label` column, use the exact NSL-KDD label honestly
    if (actualKey) {
      if (actualKey === "normal") {
        if (flagged) {
          return {
            cat: "anom",
            pill: t("atk.cue.falseAlarm"),
            catLabel: t("atk.cat.anom"),
            title: t("atk.title.falseAlarm"),
            desc: t("atk.desc.falseAlarm"),
            tip: t("atk.tip.falseAlarm"),
            src: t("atk.src.csv", { label: actualRaw, verdict: t("tbl.verdictAtk"), pct: pctStr(d.p) })
          };
        }
        return {
          cat: "normal",
          pill: t("atk.cue.normal"),
          catLabel: t("atk.cat.normal"),
          title: t("atk.title.normal"),
          desc: t("atk.desc.normal"),
          tip: t("atk.tip.normal"),
          src: t("atk.src.csv", { label: actualRaw, verdict: t("tbl.verdictNor"), pct: pctStr(d.p) })
        };
      }
      const fam = NSL_ATTACK_MAP[actualKey] || "anom";
      const lblKey = "atk.lbl." + actualKey;
      const dict = I18N[currentLang] || I18N.en;
      const desc = (dict[lblKey] || I18N.en[lblKey]) ? t(lblKey) : (fam === "anom" ? t("atk.desc.anom") : t("atk.famDesc." + fam));
      const prefix = getFamPrefix(fam);
      const pill = fam === "anom" ? actualRaw : `${prefix} · ${actualRaw}`;
      return {
        cat: fam,
        pill,
        catLabel: t("atk.cat." + fam),
        title: `${actualRaw} (${prefix})`,
        desc,
        tip: `${actualRaw} (${prefix}): ${desc}`,
        src: t("atk.src.csv", { label: actualRaw, verdict: flagged ? t("tbl.verdictAtk") : t("tbl.verdictNor"), pct: pctStr(d.p) })
      };
    }

    // 2. Unlabeled CSV (like sample_traffic.csv): binary MLP verdict + transparent traffic-signal pattern cue
    if (!flagged) {
      return {
        cat: "normal",
        pill: t("atk.cue.normal"),
        catLabel: t("atk.cat.normal"),
        title: t("atk.title.normal"),
        desc: t("atk.desc.normal"),
        tip: t("atk.tip.normal"),
        src: t("atk.src.normal", { pct: pctStr(d.p), t: T.toFixed(2) })
      };
    }

    const sig = detectTrafficSignals(d);
    let cat = "anom", cue = "anom", signals = `${d.proto}/${d.service}/${d.flag}`;
    if (sig.hasRoot) {
      cat = "u2r"; cue = "root"; signals = `root_shell=${d.rootShell}`;
    } else if (sig.hasComp) {
      cat = "r2l"; cue = "comp"; signals = `num_compromised=${d.comp}, hot=${d.hot}`;
    } else if (sig.isPingFlood) {
      cat = "dos"; cue = "ping"; signals = `icmp/${d.service}, count=${d.count}`;
    } else if (sig.isStrongSyn) {
      cat = "dos"; cue = "syn"; signals = `S0, serror_rate=${Math.round(d.serror * 100)}%, count=${d.count}`;
    } else if (sig.isWebFlood) {
      cat = "dos"; cue = "web"; signals = `${d.service}/RSTR, src_bytes=${d.src.toLocaleString("en-US")}`;
    } else if (sig.isScan) {
      cat = "probe"; cue = "scan"; signals = `${d.flag}, rerror_rate=${Math.round(d.rerror * 100)}%, count=${d.count}`;
    } else if (sig.isAnySyn) {
      cat = "dos"; cue = "syn"; signals = `${d.flag}, serror_rate=${Math.round(d.serror * 100)}%`;
    } else if (sig.isRemoteSvc) {
      cat = "r2l"; cue = "session"; signals = `${d.proto}/${d.service}, dur=${d.dur}s`;
    }
    return {
      cat,
      pill: t("atk.cue." + cue),
      catLabel: t("atk.cat." + cat),
      title: t("atk.title." + cue),
      desc: t("atk.desc." + cue),
      tip: t("atk.tip." + cue),
      src: t("atk.src.cue", { pct: pctStr(d.p), signals })
    };
  }

  function matchesConnectionQuery(d, q) {
    if (!q) return true;
    const info = classifyAttack(d);
    return `${d.row} ${d.proto} ${d.service} ${d.flag} ${d.actual || ""} ${info.cat} ${info.pill} ${info.title}`.toLowerCase().includes(q);
  }

  let guideOpen = false;
  function renderAttackGuides() {
    pageDirty.guides = false;
    const html = `
      <div class="ag-head">
        <b>${escHtml(t("guide.title"))}</b>
        <button class="ag-close" type="button" data-toggle-guide aria-label="${escHtml(t("guide.closeAria"))}">
          <svg class="i" style="width:14px;height:14px"><use href="#i-up"/></svg>
        </button>
      </div>
      <div class="ag-grid">
        <div class="ag-card"><span class="atype dos">${escHtml(t("guide.dosPill"))}</span><p>${escHtml(t("guide.dosDesc"))}</p></div>
        <div class="ag-card"><span class="atype probe">${escHtml(t("guide.probePill"))}</span><p>${escHtml(t("guide.probeDesc"))}</p></div>
        <div class="ag-card"><span class="atype r2l">${escHtml(t("guide.r2lPill"))}</span><p>${escHtml(t("guide.r2lDesc"))}</p></div>
        <div class="ag-card"><span class="atype u2r">${escHtml(t("guide.u2rPill"))}</span><p>${escHtml(t("guide.u2rDesc"))}</p></div>
      </div>
      <div class="ag-terms">${t("guide.terms")}</div>
      <div class="ag-note">${escHtml(t("guide.note"))}</div>`;
    ["#ovGuide", "#connGuide"].forEach(sel => {
      const el = $(sel);
      if (!el) return;
      el.innerHTML = html;
      el.classList.toggle("open", guideOpen);
      el.setAttribute("aria-hidden", String(!guideOpen));
    });
    $$("[data-toggle-guide]").forEach(btn => {
      if (btn.classList.contains("guide-btn")) btn.setAttribute("aria-expanded", String(guideOpen));
    });
  }

  const typeTip = $("#typeTip");
  function showTypeTip(el) {
    if (!typeTip || !el || !el.dataset.tip) return;
    typeTip.textContent = el.dataset.tip;
    typeTip.classList.add("show");
    const r = el.getBoundingClientRect();
    const tw = typeTip.offsetWidth || 260, th = typeTip.offsetHeight || 48;
    let left = r.left + r.width * 0.5 - tw * 0.5;
    left = Math.max(12, Math.min(window.innerWidth - tw - 12, left));
    let top = r.top - th - 8;
    if (top < 12) top = r.bottom + 8;
    typeTip.style.left = left.toFixed(1) + "px";
    typeTip.style.top = top.toFixed(1) + "px";
  }
  function hideTypeTip() {
    if (typeTip) typeTip.classList.remove("show");
  }
  document.addEventListener("pointerover", e => {
    const badge = e.target.closest(".atype[data-tip]");
    if (badge) showTypeTip(badge);
  });
  document.addEventListener("pointerout", e => {
    const badge = e.target.closest(".atype[data-tip]");
    if (badge && !badge.contains(e.relatedTarget)) hideTypeTip();
  });
  window.addEventListener("scroll", hideTypeTip, { passive: true });

  function rowHTML(d, i) {
    const a = isAtk(d);
    const barBg = a ? "var(--acc)" : "var(--base2)";
    const info = classifyAttack(d);
    const tipAttr = info.cat !== "normal" ? ` data-tip="${escHtml(info.tip)}"` : "";
    return `<div class="grid-row tr ${a ? "atk" : ""}" style="--i:${i}" data-row="${d.row}">
  <span class="mono muted">#${d.row}</span>
  <span><span class="pill ${a ? "a" : "n"}">${escHtml(a ? t("tbl.verdictAtk") : t("tbl.verdictNor"))}</span></span>
  <span style="min-width:0"><span class="atype ${info.cat}"${tipAttr}>${escHtml(info.pill)}</span></span>
  <span class="pb"><span class="t"><i style="width:${d.p * 100}%;background:${barBg}"></i></span><em style="color:${a ? "var(--acc2)" : "var(--ink2)"}">${pctStr(d.p)}</em></span>
  <span class="mono">${escHtml(d.proto)}</span><span class="mono">${escHtml(d.service)}</span><span class="mono">${escHtml(d.flag)}</span>
  <span class="mono muted r">${d.src.toLocaleString("en-US")}</span><span class="mono muted r">${d.dst.toLocaleString("en-US")}</span>
</div>`;
  }
  function getOvTableHead() {
    return `<div class="grid-row th"><span>${escHtml(t("tbl.row"))}</span><span>${escHtml(t("tbl.prediction"))}</span><span>${escHtml(t("tbl.likelyType"))}</span><span>${escHtml(t("tbl.prob"))}</span><span>${escHtml(t("tbl.protocol"))}</span><span>${escHtml(t("tbl.service"))}</span><span>${escHtml(t("tbl.flag"))}</span><span class="r">src_bytes</span><span class="r">dst_bytes</span></div>`;
  }

  // Precision 260-degree ticked radial gauge Threat Meter (50 dial intervals = 2% minor / 10% major ticks)
  const ARC_R = 60, ARC_FULL = 2 * Math.PI * ARC_R, ARC_SPAN = ARC_FULL * (260 / 360);
  (() => {
    const cx = 96, cy = 96, startDeg = 140, sweepDeg = 260, steps = 50;
    let ticks = "";
    for (let i = 0; i <= steps; i++) {
      const frac = i / steps;
      const deg = startDeg + frac * sweepDeg;
      const rad = (deg * Math.PI) / 180;
      const maj = i % 5 === 0;
      const r1 = 72, r2 = maj ? 85 : 79;
      const x1 = (cx + Math.cos(rad) * r1).toFixed(2);
      const y1 = (cy + Math.sin(rad) * r1).toFixed(2);
      const x2 = (cx + Math.cos(rad) * r2).toFixed(2);
      const y2 = (cy + Math.sin(rad) * r2).toFixed(2);
      ticks += `<line class="g-tick${maj ? " maj" : ""}" data-p="${frac.toFixed(3)}" x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke-width="${maj ? "1.45" : "1"}"/>`;
    }
    $("#ringSvg").innerHTML = `
  <defs>
    <linearGradient id="tmRingGrad" x1="0%" y1="100%" x2="100%" y2="0%">
      <stop offset="0%" style="stop-color:var(--acc)"/>
      <stop offset="72%" style="stop-color:var(--acc2)"/>
      <stop offset="100%" style="stop-color:var(--acc2)"/>
    </linearGradient>
  </defs>
  <g id="gTicks">${ticks}</g>
  <g transform="rotate(140 96 96)">
    <circle id="gTrack" cx="96" cy="96" r="${ARC_R}" fill="none" stroke="rgba(255,255,255,.15)" stroke-width="8.5" stroke-linecap="round" stroke-dasharray="${ARC_SPAN} ${ARC_FULL}"/>
    <circle id="gArc" cx="96" cy="96" r="${ARC_R}" fill="none" stroke="url(#tmRingGrad)" stroke-width="8.5" stroke-linecap="round" stroke-dasharray="0 ${ARC_FULL}" style="filter:drop-shadow(0 0 8px var(--acc-glow))"/>
  </g>`;
  })();

  let lastBarTipIdx = -1;
  const CHART_MAX = 120;
  function drawBars(grow) {
    lastBarTipIdx = -1;
    const svg = $("#bars");
    const isDoc = opticsState.doc;
    const plotRows = DATA.length <= CHART_MAX
      ? DATA
      : Array.from({ length: CHART_MAX }, (_, k) => DATA[Math.min(DATA.length - 1, Math.floor((k * (DATA.length - 1)) / (CHART_MAX - 1)))]);
    const W = Math.max(300, Math.round(svg.getBoundingClientRect().width) || (isDoc ? 520 : 740));
    const H = isDoc ? 118 : 176, top = 8, bot = isDoc ? 18 : 20, left = 36, n = Math.max(1, plotRows.length);
    const bw = (W - left) / n, ih = H - top - bot;
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg._geom = { W, H, top, left, bw, ih, rows: plotRows };

    const chHint = $("#chartHint");
    if (chHint) {
      chHint.textContent = DATA.length <= CHART_MAX
        ? t("ov.chartHintAll", { n: DATA.length.toLocaleString("en-US") })
        : t("ov.chartHintSampled", { n: DATA.length.toLocaleString("en-US"), max: CHART_MAX });
    }

    const cs = getComputedStyle(root);
    const acc = cs.getPropertyValue("--acc").trim(), acc2 = cs.getPropertyValue("--acc2").trim();
    const base = cs.getPropertyValue("--base").trim(), base2 = cs.getPropertyValue("--base2").trim();
    const norBar = cs.getPropertyValue("--nor-bar").trim() || base2;
    const bdSoft = cs.getPropertyValue("--border-soft").trim() || "rgba(15,23,42,.18)";
    const gridStroke = opticsState.light ? "rgba(15,23,42,.12)" : "rgba(255,255,255,.09)";
    const thrStroke = opticsState.light ? "rgba(35,32,27,.55)" : "rgba(255,255,255,.55)";
    const doGrow = grow && !isDoc;

    let s = `<defs>
  <linearGradient id="gAtk" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${acc2}"/><stop offset="1" stop-color="${acc}"/></linearGradient>
  <linearGradient id="gNor" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${base2}"/><stop offset="1" stop-color="${base}"/></linearGradient>
</defs>`;

    [0, 0.5, 1].forEach(v => {
      const y = top + ih * (1 - v);
      const isBase = isDoc && v === 0;
      s += `<text x="0" y="${y + 3.5}">${v.toFixed(2)}</text><line x1="${left}" x2="${W}" y1="${y}" y2="${y}" stroke="${isBase ? bdSoft : gridStroke}" ${isBase ? "" : 'stroke-dasharray="2 5"'}/>`;
    });

    const barW = isDoc ? Math.max(2, bw * 0.54) : Math.max(2, bw - (n > 80 ? 1.4 : 3.6));
    const padX = isDoc ? (bw - barW) * 0.5 : (bw - barW) * 0.5;

    plotRows.forEach((d, i) => {
      const h = Math.max(3, ih * d.p), a = isAtk(d);
      const fill = isDoc ? (a ? acc : norBar) : `url(#${a ? "gAtk" : "gNor"})`;
      s += `<rect class="bar ${a ? "hot" : ""} ${doGrow ? "grow" : ""}" data-row="${d.row}" style="--d:${i * 12}ms" x="${(left + i * bw + padX).toFixed(1)}" y="${(top + ih - h).toFixed(1)}" width="${barW.toFixed(1)}" height="${h.toFixed(1)}" rx="${isDoc ? 1.5 : 2.5}" fill="${fill}"/>`;
    });

    const ty = top + ih * (1 - T);
    s += `<line x1="${left}" x2="${W}" y1="${ty}" y2="${ty}" stroke="${thrStroke}" stroke-width="1.2" stroke-dasharray="4 4"/>`;
    if (!isDoc) {
      s += `<text x="${left}" y="${H - 3}">${escHtml(t("ov.axisHigh"))}</text><text x="${W}" y="${H - 3}" text-anchor="end">${escHtml(t("ov.axisLow"))}</text>`;
    }
    svg.innerHTML = s;
  }

  $("#plotBox").addEventListener("pointermove", e => {
    const svg = $("#bars"), g = svg._geom, tip = $("#barTip"); if (!g || !g.rows.length) return;
    const r = svg.getBoundingClientRect(), x = ((e.clientX - r.left) / r.width) * g.W, i = Math.floor((x - g.left) / g.bw);
    if (i < 0 || i >= g.rows.length) {
      if (lastBarTipIdx !== -1) { lastBarTipIdx = -1; tip.style.opacity = 0; }
      return;
    }
    if (i === lastBarTipIdx) return;
    lastBarTipIdx = i;
    const d = g.rows[i], h = Math.max(3, g.ih * d.p);
    tip.textContent = t("ov.barTip", { row: d.row, proto: d.proto, service: d.service, flag: d.flag, pct: pctStr(d.p) });
    tip.style.left = (((g.left + (i + 0.5) * g.bw) / g.W) * 100) + "%";
    tip.style.top = (((g.top + g.ih - h) / g.H) * r.height + 6) + "px";
    tip.style.opacity = 1;
  }, { passive: true });
  $("#plotBox").addEventListener("pointerleave", () => { lastBarTipIdx = -1; $("#barTip").style.opacity = 0; });
  $("#bars").addEventListener("click", e => { const bar = e.target.closest("[data-row]"); if (bar) openInspector(+bar.dataset.row); });

  // Polished SOC Amber Flagged Services Donut (Glass) / Calm Horizontal Bars (Plain Doc)
  function drawDonut() {
    const flagged = DATA.filter(isAtk), total = flagged.length;
    const totalFmt = total.toLocaleString("en-US");
    $("#donutNum").textContent = totalFmt;
    const dBadge = $("#docSvcBadge");
    if (dBadge) dBadge.textContent = t("ov.svcBadge", { n: totalFmt });
    const countBy = key => Object.entries(flagged.reduce((m, d) => (m[d[key]] = (m[d[key]] || 0) + 1, m), {})).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
    const svcs = countBy("service"), flags = countBy("flag");

    if (opticsState.doc) {
      const maxCnt = svcs.length ? svcs[0][1] : 1;
      $("#srvList").innerHTML = svcs.length
        ? svcs.slice(0, 5).map(([k, v]) => `<div class="doc-srv-row"><span>${escHtml(k)}</span><div class="doc-srv-bar"><i style="width:${Math.round((v / maxCnt) * 100)}%"></i></div><b>${v.toLocaleString("en-US")}</b></div>`).join("")
        : `<div class="hint">${escHtml(t("ov.noneFlaggedAbove", { t: T.toFixed(2) }))}</div>`;
      $("#flagLine").innerHTML = `<span>${escHtml(t("ov.flagsLbl"))}</span><span>${flags.map(([k, v]) => `${escHtml(k)} ${v.toLocaleString("en-US")}`).join(" · ") || "—"}</span>`;
      return;
    }

    const amberPalette = opticsState.light
      ? ["#c97a00", "#d96b14", "#c95a38", "#5a7568", "#748d80", "#8ea398", "#a8b9b0"]
      : ["#ffc447", "#ff9843", "#e67c5a", "#8fa99c", "#647d71", "#4c6358", "#3b4f46"];
    const pickCol = idx => amberPalette[Math.min(idx, amberPalette.length - 1)];

    const circ = 2 * Math.PI * 42;
    let offset = 0, svgStr = `<circle cx="56" cy="56" r="42" fill="none" stroke="var(--track)" stroke-width="11"/>`;
    if (total > 0) {
      svcs.forEach(([, cnt], idx) => {
        const col = pickCol(idx);
        const segLen = Math.max(2, (cnt / total) * circ - 2.5);
        const glow = !opticsState.light && idx === 0
          ? ` style="filter:drop-shadow(0 0 5px rgba(255,196,71,.42))"`
          : (!opticsState.light && idx === 1 ? ` style="filter:drop-shadow(0 0 4px rgba(255,152,67,.28))"` : "");
        svgStr += `<circle cx="56" cy="56" r="42" fill="none" stroke="${col}" stroke-width="11" stroke-dasharray="${segLen} ${circ}" stroke-dashoffset="${-offset}"${glow}/>`;
        offset += (cnt / total) * circ;
      });
    }
    $("#donutSvg").innerHTML = svgStr;
    $("#srvList").innerHTML = svcs.length
      ? svcs.slice(0, 5).map(([k, v], idx) => `<div class="srv-item"><i style="background:${pickCol(idx)}"></i><span>${escHtml(k)}</span><b>${v.toLocaleString("en-US")}</b></div>`).join("")
      : `<div class="hint">${escHtml(t("ov.noneFlagged"))}</div>`;
    $("#flagLine").innerHTML = `<span>${escHtml(t("ov.flagsLbl"))}</span><div class="flag-pills">${flags.length
      ? flags.map(([k, v], idx) => `<span class="flag-pill${idx === 0 ? " top" : ""}">${escHtml(k)} ${v.toLocaleString("en-US")}</span>`).join("")
      : `<span class="flag-pill">—</span>`}</div>`;
  }

  // Keep global sidebar/doc badges & Threat Map attackShare in sync even when Overview is hidden
  function syncGlobalCounts() {
    const n = DATA.length;
    let a = 0;
    for (let i = 0; i < n; i++) if (isAtk(DATA[i])) a++;
    const share = n ? a / n : 0;
    const prevShare = opticsState.attackShare;
    opticsState.attackShare = share;
    if (prevShare !== share && webglApi && webglApi.invalidate) webglApi.invalidate({ map: true });
    const nFmt = n.toLocaleString("en-US");
    const aFmt = a.toLocaleString("en-US");
    const sbConnBadge = $("#sbConnBadge"), sbConnBtn = $("#sbConnBtn"), docConnCnt = $("#docSideConnCnt");
    if (sbConnBadge) sbConnBadge.textContent = nFmt;
    if (sbConnBtn) sbConnBtn.dataset.count = nFmt;
    if (docConnCnt) docConnCnt.textContent = nFmt;
    $("#sbAlertBadge").textContent = aFmt; $("#alertsBtn").dataset.count = aFmt;
    const dsCnt = $("#docSideAlertCnt"), dtCnt = $("#docTopAlertCnt");
    if (dsCnt) dsCnt.textContent = aFmt;
    if (dtCnt) dtCnt.textContent = aFmt;
    const connEye = $("#connEyebrow");
    if (connEye) connEye.textContent = t("conn.eyebrow", { file: activeFile, n: nFmt });
    return { n, a, share, nFmt, aFmt };
  }

  function renderOverview(anim) {
    pageDirty.overview = false;
    const { n, a, share, nFmt, aFmt } = syncGlobalCounts();
    const ms = anim ? 820 : 340, from = anim ? 0 : undefined;
    animateNum($("#kTot"), n, ms, from); animateNum($("#kAtk"), a, ms, from); animateNum($("#kNor"), n - a, ms, from);
    $("#kAtkMeta").textContent = `prob > ${T.toFixed(2)}`;

    // Dynamic protocol breakdown & active dataset labels
    const protoCounts = {};
    for (let i = 0; i < n; i++) protoCounts[DATA[i].proto] = (protoCounts[DATA[i].proto] || 0) + 1;
    const protoSummary = Object.entries(protoCounts)
      .sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0]))
      .slice(0, 4)
      .map(([k, v]) => `${k} ${v.toLocaleString("en-US")}`)
      .join(" \u00b7 ");
    const kTotMeta = $("#kTotMeta");
    if (kTotMeta) kTotMeta.textContent = protoSummary || "\u2014";
    const ovSub = $("#ovSubFile");
    if (ovSub) ovSub.textContent = activeFile;
    $("#activeFileLbl").textContent = t("ov.fileMeta", { file: activeFile, n: nFmt });
    const ovHint = $("#ovTblHint");
    if (ovHint) ovHint.textContent = t("ov.tblHint", { top: Math.min(8, n), n: nFmt });
    const ovBtn = $("#ovAllBtn");
    if (ovBtn) ovBtn.innerHTML = t("ov.allRowsBtn", { n: nFmt });
    const gFoot = $("#gFoot");
    if (gFoot) gFoot.innerHTML = t("ov.threatFoot", { a: aFmt, n: nFmt });

    const pct = Math.round(share * 100);
    animateNum($("#gPct"), pct, ms, from);

    const sevKey = pct >= 55 ? "crit" : pct >= 30 ? "elev" : pct >= 15 ? "mod" : "low";
    const level = t("ov.lvl." + sevKey);
    const dtsNote = pct > 55
      ? t("ov.dtsNoteAboveCrit", { diff: pct - 55 })
      : pct === 55
        ? t("ov.dtsNoteAtCrit")
        : pct >= 30
          ? t("ov.dtsNoteElev", { diff: 55 - pct })
          : pct >= 15
            ? t("ov.dtsNoteMod", { diff: 30 - pct })
            : t("ov.dtsNoteLow");
    const dts = $("#docThreatScale");
    if (dts) {
      dts.dataset.level = sevKey;
      $("#dtsPct").textContent = pct + "%";
      $("#dtsLvl").textContent = level;
      $("#dtsNote").textContent = dtsNote;
      $("#dtsCnt").textContent = t("ov.dtsCnt", { a: aFmt, n: nFmt });
      $("#dtsRuler").style.setProperty("--p", pct + "%");
    }

    const arc = $("#gArc");
    if (anim) { arc.style.transition = "none"; arc.setAttribute("stroke-dasharray", `0 ${ARC_FULL}`); arc.getBoundingClientRect(); arc.style.transition = ""; }
    requestAnimationFrame(() => arc.setAttribute("stroke-dasharray", `${ARC_SPAN * share} ${ARC_FULL}`));
    $$("#gTicks .g-tick").forEach(tk => tk.classList.toggle("lit", share > 0 && +tk.dataset.p <= share + 0.005));
    const badge = $("#gBadge");
    if (badge) {
      badge.textContent = level;
      badge.classList.toggle("crit", pct >= 55);
      badge.classList.toggle("low", pct < 15);
    }
    drawBars(anim); drawDonut();
    const ov = $("#ovTable"); ov.classList.toggle("anim", !!anim && !opticsState.doc);
    ov.innerHTML = getOvTableHead() + `<div class="doc-tbody">${DATA.slice(0, 8).map(rowHTML).join("")}</div>`;
  }

  function syncThresholdUI(val) {
    T = Math.round(val * 100) / 100;
    [["#thrRange", "#thrLbl"], ["#thrRange2", "#thrLbl2"]].forEach(([rs, ls]) => {
      const r = $(rs); r.value = T; r.style.setProperty("--v", ((T - 0.05) / 0.90) * 100 + "%"); $(ls).textContent = T.toFixed(2);
    });
  }

  function setThreshold(val) {
    syncThresholdUI(val);
    if (currentPage === "overview") {
      renderOverview(false);
    } else {
      syncGlobalCounts();
      pageDirty.overview = true;
    }
    if (currentPage === "connections") {
      renderConnections();
    } else {
      pageDirty.connections = true;
    }
  }
  $("#thrRange").addEventListener("input", e => setThreshold(+e.target.value));
  $("#thrRange2").addEventListener("input", e => setThreshold(+e.target.value));

  let datasetGen = 0;
  function applyDataset(filename, rawRows, anim) {
    datasetGen++;
    if (drawer.classList.contains("open")) closeInspector();
    activeFile = filename || "uploaded.csv";
    DATA = mapRows(rawRows);
    if (currentPage === "overview") {
      renderOverview(anim);
    } else {
      syncGlobalCounts();
      pageDirty.overview = true;
    }
    if (currentPage === "connections") {
      renderConnections();
    } else {
      pageDirty.connections = true;
    }
    if (cmdShell.classList.contains("open")) renderCmdPalette();
  }

  function setCsvStatus(status) {
    lastCsvStatus = status;
    renderCsvStatus();
  }
  function renderCsvStatus() {
    const box = $("#csvMsg");
    if (!box) return;
    if (!lastCsvStatus) {
      box.className = "csv-msg";
      box.innerHTML = "";
      return;
    }
    box.className = lastCsvStatus.warn ? "csv-msg show warn" : "csv-msg show";
    if (lastCsvStatus.apiData) {
      box.innerHTML = escHtml(formatApiError(lastCsvStatus.apiData));
    } else if (lastCsvStatus.key) {
      const safeVars = {};
      Object.entries(lastCsvStatus.vars || {}).forEach(([k, v]) => { safeVars[k] = escHtml(v); });
      box.innerHTML = t(lastCsvStatus.key, safeVars);
    }
    if (lastCsvStatus.warn) {
      box.innerHTML += `<div class="csv-msg-acts">` +
        `<button class="csv-msg-link" type="button" data-open-format><svg class="i" aria-hidden="true"><use href="#i-help" /></svg><span>${escHtml(t("csv.actFormat"))}</span></button>` +
        `<button class="csv-msg-link" type="button" data-dl-sample><svg class="i" aria-hidden="true"><use href="#i-download" /></svg><span>${escHtml(t("csv.actDownload"))}</span></button>` +
        `</div>`;
    }
  }

  const dropZone = $("#dropZone"), csvInput = $("#csvInput"), csvMsg = $("#csvMsg");
  const uploadSplit = $("#uploadSplit"), btnUploadMenu = $("#btnUploadMenu"), uploadMenu = $("#uploadMenu");

  function closeUploadMenu() {
    if (!uploadSplit) return;
    uploadSplit.classList.remove("open");
    dropZone.classList.remove("menu-open");
    if (btnUploadMenu) btnUploadMenu.setAttribute("aria-expanded", "false");
  }
  function toggleUploadMenu() {
    if (!uploadSplit) return;
    const open = !uploadSplit.classList.contains("open");
    uploadSplit.classList.toggle("open", open);
    dropZone.classList.toggle("menu-open", open);
    if (btnUploadMenu) btnUploadMenu.setAttribute("aria-expanded", String(open));
  }

  const MAX_UPLOAD_MB = 20;
  const MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024;
  const OFFLINE_HEADER_SLICE = 65536;
  let scanReqId = 0;
  let scanBusy = false;
  let sampleCooldownTimer = 0;

  function setScanBusy(busy, mode) {
    scanBusy = busy;
    if (busy) closeUploadMenu();
    csvInput.disabled = busy;
    ["#btnAnalyze", "#btnUpload", "#btnUploadMenu"].forEach(sel => {
      const el = $(sel);
      if (el) el.disabled = busy;
    });
    $("#analyzeLbl").textContent = t(busy && mode === "sample" ? "ov.scanning" : "ov.trySample");
    $("#uploadLbl").textContent = t(busy && mode === "upload" ? "ov.scoringCsv" : "ov.uploadCsv");
  }

  function startScanBeam() {
    const beam = $("#scanBeam");
    if (!opticsState.doc) { beam.classList.remove("run"); beam.getBoundingClientRect(); beam.classList.add("run"); }
    return beam;
  }

  async function parseScanResponse(res) {
    let data = null;
    try { data = await res.json(); } catch (_) { }
    if (!res.ok || !data || !data.ok) {
      if (data && (data.error_code || data.error)) {
        setCsvStatus({ warn: true, apiData: data });
      } else {
        setCsvStatus({ warn: true, key: "csv.scanError", vars: { msg: `HTTP ${res.status}` } });
      }
      return null;
    }
    return data;
  }

  async function runSampleScan(e) {
    if (e) e.stopPropagation();
    closeUploadMenu();
    if (scanBusy) return;
    if (sampleCooldownTimer) { clearTimeout(sampleCooldownTimer); sampleCooldownTimer = 0; }
    const reqId = ++scanReqId;
    setScanBusy(true, "sample");
    const beam = startScanBeam();
    let scoredSummary = null;
    try {
      const res = await fetch("/api/sample");
      if (reqId !== scanReqId) return;
      const data = await parseScanResponse(res);
      if (reqId !== scanReqId) return;
      if (data) {
        setCsvStatus(null);
        applyDataset(data.filename || "sample_traffic.csv", data.rows, !opticsState.doc);
        scoredSummary = {
          n: DATA.length.toLocaleString("en-US"),
          a: DATA.filter(isAtk).length.toLocaleString("en-US"),
          t: T.toFixed(2)
        };
      }
    } catch (err) {
      if (reqId !== scanReqId) return;
      if (location.protocol === "file:") {
        setCsvStatus(null);
        applyDataset("sample_traffic.csv", RAW_ROWS, !opticsState.doc);
        scoredSummary = {
          n: DATA.length.toLocaleString("en-US"),
          a: DATA.filter(isAtk).length.toLocaleString("en-US"),
          t: T.toFixed(2)
        };
      } else {
        setCsvStatus({ warn: true, key: "csv.scanError", vars: { msg: err.message || String(err) } });
      }
    }
    const delay = opticsState.doc ? 180 : 650;
    sampleCooldownTimer = setTimeout(() => {
      sampleCooldownTimer = 0;
      if (reqId !== scanReqId) return;
      setScanBusy(false);
      beam.classList.remove("run");
      if (scoredSummary) {
        toast(t("toast.scoredSample", scoredSummary));
      }
    }, delay);
  }
  $("#btnAnalyze").addEventListener("click", runSampleScan);

  $("#btnUpload").addEventListener("click", e => { e.stopPropagation(); closeUploadMenu(); if (!csvInput.disabled) csvInput.click(); });
  btnUploadMenu.addEventListener("click", e => { e.stopPropagation(); if (!btnUploadMenu.disabled) toggleUploadMenu(); });
  uploadMenu.addEventListener("click", e => e.stopPropagation());
  $("#menuUploadCsv").addEventListener("click", e => { e.stopPropagation(); closeUploadMenu(); if (!csvInput.disabled) csvInput.click(); });
  $("#menuRunSample").addEventListener("click", e => { e.stopPropagation(); runSampleScan(e); });
  $("#menuDlSample").addEventListener("click", e => { e.stopPropagation(); closeUploadMenu(); downloadSampleCsv(); });
  $("#menuDlTemplate").addEventListener("click", e => { e.stopPropagation(); closeUploadMenu(); downloadTemplateCsv(); });
  $("#menuCsvFormat").addEventListener("click", e => { e.stopPropagation(); closeUploadMenu(); openFormatDrawer(); });
  $("#btnCsvFormat").addEventListener("click", e => { e.stopPropagation(); closeUploadMenu(); openFormatDrawer(); });
  document.addEventListener("mousedown", e => { if (uploadSplit.classList.contains("open") && !uploadSplit.contains(e.target)) closeUploadMenu(); });
  ["dragenter", "dragover"].forEach(ev => dropZone.addEventListener(ev, e => { e.preventDefault(); dropZone.classList.add("over"); }));
  ["dragleave", "drop"].forEach(ev => dropZone.addEventListener(ev, e => { e.preventDefault(); dropZone.classList.remove("over"); }));

  async function inspectUploadedCSV(file) {
    if (!file) return;
    if (scanBusy) { csvInput.value = ""; return; }
    if (file.size > MAX_UPLOAD_BYTES) {
      setCsvStatus({ warn: true, apiData: { error_code: "file_too_large", error_meta: { max_mb: MAX_UPLOAD_MB } } });
      csvInput.value = "";
      return;
    }
    if (sampleCooldownTimer) { clearTimeout(sampleCooldownTimer); sampleCooldownTimer = 0; }
    const reqId = ++scanReqId;
    setScanBusy(true, "upload");
    const beam = startScanBeam();
    try {
      const fd = new FormData();
      fd.append("file", file);
      let res;
      try {
        res = await fetch("/api/analyze", { method: "POST", body: fd });
      } catch (netErr) {
        if (reqId !== scanReqId) return;
        // Offline / server-down fallback: inspect only the first 64 KB to validate headers safely
        const text = await file.slice(0, OFFLINE_HEADER_SLICE).text();
        if (reqId !== scanReqId) return;
        const lines = String(text || "").trim().split(/\r?\n/).filter(Boolean);
        const header = (lines[0] || "").split(",").map(s => s.trim());
        const missing = REQUIRED_41.filter(c => !header.includes(c));
        const rawRows = Math.max(0, lines.length - 1);
        const rowLabel = file.size > OFFLINE_HEADER_SLICE
          ? `${rawRows.toLocaleString("en-US")}+`
          : rawRows.toLocaleString("en-US");
        setCsvStatus(missing.length
          ? { warn: true, key: "csv.offlineMissing", vars: { file: file.name, rows: rowLabel, missing: missing.length, sample: missing.slice(0, 4).join(", ") } }
          : { warn: true, key: "csv.offlineServerDown", vars: { file: file.name, rows: rowLabel } });
        return;
      }
      if (reqId !== scanReqId) return;
      const data = await parseScanResponse(res);
      if (reqId !== scanReqId || !data) return;
      applyDataset(data.filename || file.name, data.rows, !opticsState.doc);
      const flaggedCnt = DATA.filter(isAtk).length;
      setCsvStatus({
        warn: false,
        key: "csv.scoredOk",
        vars: {
          file: activeFile,
          atk: flaggedCnt.toLocaleString("en-US"),
          nor: (DATA.length - flaggedCnt).toLocaleString("en-US"),
          n: DATA.length.toLocaleString("en-US")
        }
      });
      toast(t("toast.scoredUpload", { file: activeFile, a: flaggedCnt.toLocaleString("en-US"), n: DATA.length.toLocaleString("en-US") }));
    } finally {
      if (reqId === scanReqId) {
        setScanBusy(false);
        beam.classList.remove("run");
      }
      csvInput.value = "";
    }
  }
  csvInput.addEventListener("change", () => inspectUploadedCSV(csvInput.files[0]));
  dropZone.addEventListener("drop", e => inspectUploadedCSV(e.dataTransfer.files[0]));

  // Minimalist Glass Connection Inspector Drawer + Plain-Language Bullets
  const scrim = $("#scrim"), drawer = $("#drawer"), drTech = $("#drTech"), drTechBtn = $("#drTechBtn");
  const formatDrawer = $("#formatDrawer"), fmtColsTech = $("#fmtColsTech"), fmtColsBtn = $("#fmtColsBtn");
  let fmtViewMode = "table";
  let copyHdrTimer = null;

  // 3 genuine rows from data/sample_traffic.csv for live preview & offline template fallback
  const SAMPLE_PREVIEW_ROWS = [
    {
      tagKey: "fmt.rowTagNormal", atk: false,
      dur: 0, proto: "tcp", service: "http", flag: "SF", src: 320, dst: 1269, count: 4, serr: "0.0", rerr: "0.0",
      csv: "0,tcp,http,SF,320,1269,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,4,5,0.0,0.0,0.0,0.0,1.0,0.0,0.4,19,255,1.0,0.0,0.05,0.04,0.0,0.0,0.0,0.0"
    },
    {
      tagKey: "fmt.rowTagScan", atk: true,
      dur: 0, proto: "tcp", service: "private", flag: "REJ", src: 0, dst: 0, count: 232, serr: "0.0", rerr: "1.0",
      csv: "0,tcp,private,REJ,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,232,5,0.0,0.0,1.0,1.0,0.02,0.07,0.0,255,5,0.02,0.07,0.0,0.0,0.0,0.0,1.0,1.0"
    },
    {
      tagKey: "fmt.rowTagFlood", atk: true,
      dur: 796, proto: "tcp", service: "http", flag: "RSTR", src: 60884, dst: 0, count: 67, serr: "0.03", rerr: "0.97",
      csv: "796,tcp,http,RSTR,60884,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,67,67,0.03,0.03,0.97,0.97,1.0,0.0,0.0,255,253,0.99,0.01,0.0,0.0,0.01,0.01,0.33,0.33"
    }
  ];

  function triggerBlobDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  }

  async function downloadCsvEndpoint(url, filename, offlineText, toastKey) {
    if (location.protocol === "file:") {
      triggerBlobDownload(new Blob([offlineText], { type: "text/csv;charset=utf-8" }), filename);
      toast(t(toastKey));
      return;
    }
    try {
      const res = await fetch(url);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      triggerBlobDownload(blob, filename);
      toast(t(toastKey));
    } catch (_) {
      toast(t("toast.dlError"));
    }
  }

  function downloadSampleCsv() {
    const offlineFallback = REQUIRED_41.join(",") + "\n" + SAMPLE_PREVIEW_ROWS.map(r => r.csv).join("\n") + "\n";
    downloadCsvEndpoint("/api/sample/download", "sample_traffic.csv", offlineFallback, "toast.dlSample");
  }

  function downloadTemplateCsv() {
    const offlineFallback = REQUIRED_41.join(",") + "\n" + SAMPLE_PREVIEW_ROWS[0].csv + "\n";
    downloadCsvEndpoint("/api/template/download", "nids_template.csv", offlineFallback, "toast.dlTemplate");
  }

  function setFmtColsOpen(open) {
    if (!fmtColsTech) return;
    fmtColsTech.classList.toggle("open", open);
    if (fmtColsBtn) fmtColsBtn.setAttribute("aria-expanded", String(open));
  }
  if (fmtColsBtn) fmtColsBtn.addEventListener("click", () => setFmtColsOpen(!fmtColsTech.classList.contains("open")));

  function setFmtView(mode) {
    fmtViewMode = mode === "raw" ? "raw" : "table";
    const isRaw = fmtViewMode === "raw";
    $("#fmtTabTable").classList.toggle("on", !isRaw);
    $("#fmtTabTable").setAttribute("aria-selected", String(!isRaw));
    $("#fmtTabRaw").classList.toggle("on", isRaw);
    $("#fmtTabRaw").setAttribute("aria-selected", String(isRaw));
    $("#fmtTableWrap").style.display = isRaw ? "none" : "block";
    $("#fmtRawPre").classList.toggle("show", isRaw);
  }
  $("#fmtTabTable").addEventListener("click", () => setFmtView("table"));
  $("#fmtTabRaw").addEventListener("click", () => setFmtView("raw"));

  function renderFormatDrawer() {
    $("#fmtPreviewBody").innerHTML = SAMPLE_PREVIEW_ROWS.map(r =>
      `<tr>` +
      `<td class="fmt-tag-cell"><span class="fmt-rtag"><span class="fmt-rdot ${r.atk ? "atk" : "nor"}"></span>${escHtml(t(r.tagKey))}</span></td>` +
      `<td>${r.dur}</td><td>${escHtml(r.proto)}</td><td>${escHtml(r.service)}</td><td>${escHtml(r.flag)}</td>` +
      `<td>${r.src.toLocaleString("en-US")}</td><td>${r.dst.toLocaleString("en-US")}</td>` +
      `<td>${r.count}</td><td>${r.serr}</td><td>${r.rerr}</td>` +
      `<td class="fmt-more">…</td>` +
      `</tr>`
    ).join("");

    const hdrLine = escHtml(REQUIRED_41.join(","));
    const bodyLines = SAMPLE_PREVIEW_ROWS.map(r => escHtml(r.csv)).join("\n");
    $("#fmtRawPre").innerHTML = `<span class="raw-hd">${hdrLine}</span>\n${bodyLines}`;

    const groups = [
      [t("fmt.g1Title"), t("fmt.g1Count"), t("fmt.g1Desc")],
      [t("fmt.g2Title"), t("fmt.g2Count"), t("fmt.g2Desc")],
      [t("fmt.g3Title"), t("fmt.g3Count"), t("fmt.g3Desc")],
      [t("fmt.g4Title"), t("fmt.g4Count"), t("fmt.g4Desc")]
    ];
    $("#fmtGroups").innerHTML = groups.map(([title, cnt, desc]) =>
      `<div class="fmt-g-row">` +
      `<div class="fmt-g-main"><div class="fmt-g-title">${escHtml(title)}</div><div class="fmt-g-desc">${desc}</div></div>` +
      `<span class="fmt-g-cnt">${escHtml(cnt)}</span>` +
      `</div>`
    ).join("");

    $("#fmtColList").innerHTML = REQUIRED_41.map((c, idx) =>
      `<span class="fmt-col-chip">${idx + 1}. ${escHtml(c)}</span>`
    ).join("");

    const sources = [t("fmt.src1"), t("fmt.src2"), t("fmt.src3")];
    $("#fmtSources").innerHTML = sources.map(html =>
      `<li class="calm"><span class="dr-bdot" style="background:var(--base)"></span><span>${html}</span></li>`
    ).join("");

    setFmtView(fmtViewMode);
  }

  function openFormatDrawer() {
    if (drawer.classList.contains("open")) {
      activeInspectorRow = null;
      drawer.classList.remove("open");
      drawer.setAttribute("aria-hidden", "true");
    }
    renderFormatDrawer();
    scrim.classList.add("open");
    formatDrawer.classList.add("open");
    formatDrawer.setAttribute("aria-hidden", "false");
  }

  function closeFormatDrawer() {
    formatDrawer.classList.remove("open");
    formatDrawer.setAttribute("aria-hidden", "true");
    if (!drawer.classList.contains("open")) scrim.classList.remove("open");
  }

  $("#fmtClose").addEventListener("click", closeFormatDrawer);
  $("#fmtDlSample").addEventListener("click", downloadSampleCsv);
  $("#fmtDlTemplate").addEventListener("click", downloadTemplateCsv);
  $("#btnCopyHeaders").addEventListener("click", async () => {
    const text = REQUIRED_41.join(",");
    let ok = false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        ok = true;
      }
    } catch (_) { }
    if (!ok) {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try { ok = document.execCommand("copy"); } catch (_) { }
      ta.remove();
    }
    if (ok) {
      const btn = $("#btnCopyHeaders");
      btn.classList.add("ok");
      $("#copyHdrIcon").setAttribute("href", "#i-check");
      $("#copyHdrLbl").textContent = t("fmt.copied");
      toast(t("toast.copiedHeaders"));
      clearTimeout(copyHdrTimer);
      copyHdrTimer = setTimeout(() => {
        btn.classList.remove("ok");
        $("#copyHdrIcon").setAttribute("href", "#i-copy");
        $("#copyHdrLbl").textContent = t("fmt.copyHeaders");
      }, 1800);
    }
  });

  function fmtBytesHuman(n) {
    const v = Number(n) || 0;
    if (v < 1024) return t("inspector.bytesUnit", { n: v.toLocaleString("en-US") });
    if (v < 1024 * 1024) return t("inspector.kbUnit", { n: (v / 1024).toFixed(v >= 10240 ? 0 : 1) });
    return t("inspector.mbUnit", { n: (v / (1024 * 1024)).toFixed(1) });
  }
  function fmtDurHuman(sec) {
    const s = Number(sec) || 0;
    if (s < 60) return t("inspector.durSec", { n: s });
    if (s < 3600) return t("inspector.durMin", { n: Math.floor(s / 60) });
    return t("inspector.durHr", { n: (s / 3600).toFixed(1) });
  }
  function getDrawerAccent(cat) {
    if (opticsState.doc || opticsState.light) {
      return { dos: "#b81530", probe: "#9c5600", r2l: "#6d28d9", u2r: "#be185d", anom: "#0369a1", normal: "#0a7436" }[cat] || "#b81530";
    }
    if (opticsState.scene === "silk") {
      return { dos: "#ff66a8", probe: "#f5c26b", r2l: "#c4b5fd", u2r: "#ff5c9c", anom: "#9ad8ff", normal: "#9ad8ff" }[cat] || "#ff66a8";
    }
    if (opticsState.scene === "ribbons") {
      return { dos: "#ff8c5a", probe: "#ffc270", r2l: "#a5b4fc", u2r: "#ff6b8b", anom: "#7fd4ff", normal: "#7fd4ff" }[cat] || "#ff8c5a";
    }
    return { dos: "#ff5c74", probe: "#ffc95c", r2l: "#cba8ff", u2r: "#ff7ac8", anom: "#9ad8ff", normal: "#52ff92" }[cat] || "#ff5c74";
  }

  function buildWhyBullets(d, info) {
    const bullets = [];
    const cutoff = Math.round(T * 100);
    if (!isAtk(d)) {
      if (d.flag === "SF" && d.serror === 0 && d.rerror === 0) {
        bullets.push({ hot: false, text: t("inspector.whyNorClean") });
      } else {
        bullets.push({ hot: false, text: t("inspector.whyNorRoutine", { flag: d.flag }) });
      }
      bullets.push({ hot: false, text: t("inspector.whyNorTransfer", { service: d.service, src: fmtBytesHuman(d.src), dst: fmtBytesHuman(d.dst) }) });
      if (d.p >= SIGNAL_THRESHOLDS.normalNoticeProb) bullets.push({ hot: false, text: t("inspector.whyNorBelow", { pct: pctStr(d.p), cutoff }) });
      return bullets;
    }

    const sig = detectTrafficSignals(d);
    let usedDur = false;
    if (sig.hasRoot) bullets.push({ hot: true, text: t("inspector.whyRoot") });
    if (sig.hasComp) bullets.push({ hot: true, text: t("inspector.whyComp", { comp: d.comp, src: fmtBytesHuman(d.src), service: d.service }) });
    if (sig.isPingFlood) {
      bullets.push({ hot: true, text: t("inspector.whyPing", { count: d.count, src: fmtBytesHuman(d.src) }) });
    } else if (sig.isAnySyn) {
      bullets.push({ hot: true, text: t("inspector.whySyn", { pct: Math.round(d.serror * 100) }) });
      if (d.count >= SIGNAL_THRESHOLDS.burstCount) bullets.push({ hot: true, text: t("inspector.whySynBurst", { count: d.count, src: fmtBytesHuman(d.src) }) });
    } else if (sig.isRstr) {
      bullets.push({ hot: true, text: sig.hasHighRerr ? t("inspector.whyRstrPct", { pct: Math.round(d.rerror * 100) }) : t("inspector.whyRstrSimple") });
      if (d.dur >= SIGNAL_THRESHOLDS.rstrDurSec && d.src > 0) {
        usedDur = true;
        bullets.push({
          hot: true, text: d.dst === 0
            ? t("inspector.whyLongSendZero", { dur: fmtDurHuman(d.dur), src: fmtBytesHuman(d.src) })
            : t("inspector.whyLongSend", { dur: fmtDurHuman(d.dur), src: fmtBytesHuman(d.src), dst: fmtBytesHuman(d.dst) })
        });
      }
      if (d.count >= SIGNAL_THRESHOLDS.burstCount) bullets.push({ hot: false, text: t("inspector.whyBurst", { count: d.count }) });
    } else if (sig.isScan) {
      bullets.push({ hot: true, text: t("inspector.whyRej", { pct: Math.round(d.rerror * 100) }) });
      if (d.count >= SIGNAL_THRESHOLDS.burstCount) bullets.push({ hot: true, text: t("inspector.whyScanCount", { count: d.count }) });
    }

    if (!usedDur && d.dur >= SIGNAL_THRESHOLDS.longDurSec) {
      bullets.push({ hot: true, text: t("inspector.whyLongIdle", { dur: fmtDurHuman(d.dur), service: d.service, src: fmtBytesHuman(d.src) }) });
    }
    if (d.p < SIGNAL_THRESHOLDS.borderlineProb) {
      bullets.push({ hot: false, text: t("inspector.whyBorderline", { pct: pctStr(d.p), cutoff }) });
    }
    if (!bullets.length) {
      bullets.push({ hot: true, text: t("inspector.whyAtkGeneric", { service: d.service, src: fmtBytesHuman(d.src) }) });
    }
    return bullets.slice(0, 3);
  }

  function setDrTechOpen(open) {
    if (!drTech) return;
    drTech.classList.toggle("open", open);
    if (drTechBtn) drTechBtn.setAttribute("aria-expanded", String(open));
  }
  if (drTechBtn) drTechBtn.addEventListener("click", () => setDrTechOpen(!drTech.classList.contains("open")));

  function openInspector(rowNum, opts = {}) {
    const idx = DATA.findIndex(x => x.row === rowNum);
    if (idx < 0) return;
    if (formatDrawer.classList.contains("open")) {
      formatDrawer.classList.remove("open");
      formatDrawer.setAttribute("aria-hidden", "true");
    }
    const d = DATA[idx];
    activeInspectorRow = rowNum;
    hideTypeTip();
    if (!opts.keepTech) setDrTechOpen(false);

    const a = isAtk(d);
    const info = classifyAttack(d);
    const col = getDrawerAccent(info.cat);
    const cutoff = Math.round(T * 100);

    $("#drAura").style.background = `radial-gradient(ellipse 85% 65% at 50% -10%, ${col}28, transparent 74%)`;
    $("#drRow").textContent = t("inspector.rowLabel", { file: activeFile, row: d.row.toLocaleString("en-US"), pos: (idx + 1).toLocaleString("en-US"), total: DATA.length.toLocaleString("en-US") });
    $("#drPrev").disabled = idx <= 0;
    $("#drNext").disabled = idx >= DATA.length - 1;

    $("#drDot").style.background = col;
    $("#drDot").style.boxShadow = (opticsState.doc || opticsState.light) ? "none" : `0 0 10px ${col}`;
    $("#drVerdictLbl").textContent = a ? t("inspector.verdictAtk") : t("inspector.verdictNor");
    $("#drVerdictLbl").style.color = col;
    $("#drPct").textContent = pctStr(d.p);
    $("#drPct").style.color = col;
    $("#drProbFill").style.width = `${Math.max(2, d.p * 100)}%`;
    $("#drProbFill").style.background = col;

    $("#drCat").textContent = info.catLabel;
    $("#drCat").style.color = col;
    $("#drTitle").textContent = info.title;
    $("#drSub").innerHTML = `<span class="mono">${escHtml(d.proto)} / ${escHtml(d.service)} / ${escHtml(d.flag)}</span>`;
    $("#drDesc").textContent = info.desc;

    $("#drWhyHead").textContent = a ? t("inspector.whyAtk") : t("inspector.whyNor");
    const bullets = buildWhyBullets(d, info);
    const mutedDot = (opticsState.doc || opticsState.light) ? "rgba(31,28,24,.30)" : "rgba(255,255,255,.32)";
    $("#drBullets").innerHTML = bullets.map(b =>
      `<li class="${b.hot ? "" : "calm"}"><span class="dr-bdot" style="background:${b.hot ? col : mutedDot}"></span><span>${escHtml(b.text)}</span></li>`
    ).join("");

    const actualRaw = (d.actual !== null && d.actual !== undefined) ? String(d.actual).trim() : "";
    $("#drHonest").textContent = actualRaw
      ? t("inspector.honestCsv", { label: actualRaw, verdict: a ? t("tbl.verdictAtk") : t("tbl.verdictNor"), pct: pctStr(d.p) })
      : (a ? t("inspector.honestAtk", { pct: pctStr(d.p) }) : t("inspector.honestNor", { pct: pctStr(d.p), cutoff }));

    const sig = detectTrafficSignals(d);
    const specs = [];
    if (actualRaw) specs.push([t("inspector.actualLabel"), actualRaw, true, a]);
    specs.push(
      [t("inspector.specProto"), `${d.proto} / ${d.service} / ${d.flag}`, true, false],
      [t("inspector.specSrc"), d.src.toLocaleString("en-US"), true, a && d.src >= SIGNAL_THRESHOLDS.heavySrcBytes],
      [t("inspector.specDst"), d.dst.toLocaleString("en-US"), true, false],
      [t("inspector.specDur"), t("inspector.secUnit", { dur: d.dur }), false, a && d.dur >= SIGNAL_THRESHOLDS.longDurSec],
      [t("inspector.specLogin"), d.loggedIn ? t("inspector.loggedInYes") : t("inspector.loggedInNo"), false, false],
      [t("inspector.specCount"), `${d.count} / ${d.srvCount}`, true, a && d.count >= SIGNAL_THRESHOLDS.pingCount],
      [t("inspector.specSerr"), `${Math.round(d.serror * 100)}%`, true, sig.hasHighSerr],
      [t("inspector.specRerr"), `${Math.round(d.rerror * 100)}%`, true, sig.hasHighRerr],
      [t("inspector.specHost"), `${d.dstHost}`, true, false],
      [t("inspector.specFlags"), `${d.hot} / ${d.comp} / ${d.rootShell}`, true, sig.hasComp || sig.hasRoot]
    );
    $("#drSpecs").innerHTML = specs.map(([k, v, isMono, warn]) =>
      `<div class="dr-spec-row"><span class="dr-spec-k">${escHtml(k)}</span><span class="dr-spec-v${isMono ? " mono" : ""}"${warn ? ` style="color:${col}"` : ""}>${escHtml(v)}</span></div>`
    ).join("");

    scrim.classList.add("open"); drawer.classList.add("open"); drawer.setAttribute("aria-hidden", "false");
  }
  function stepInspector(delta) {
    if (activeInspectorRow === null) return;
    const idx = DATA.findIndex(x => x.row === activeInspectorRow);
    const nextIdx = idx + delta;
    if (idx >= 0 && nextIdx >= 0 && nextIdx < DATA.length) {
      openInspector(DATA[nextIdx].row, { keepTech: true });
    }
  }
  function closeInspector() {
    activeInspectorRow = null;
    drawer.classList.remove("open");
    drawer.setAttribute("aria-hidden", "true");
    if (!formatDrawer.classList.contains("open")) scrim.classList.remove("open");
  }
  function closeAllDrawers() { closeInspector(); closeFormatDrawer(); }
  scrim.addEventListener("click", closeAllDrawers);
  $("#drClose").addEventListener("click", closeInspector);
  $("#drPrev").addEventListener("click", () => stepInspector(-1));
  $("#drNext").addEventListener("click", () => stepInspector(1));
  document.addEventListener("keydown", e => {
    if (!drawer.classList.contains("open")) return;
    if (e.target && (e.target.tagName === "INPUT" || e.target.tagName === "TEXTAREA")) return;
    if (e.key === "ArrowLeft") { e.preventDefault(); stepInspector(-1); }
    else if (e.key === "ArrowRight") { e.preventDefault(); stepInspector(1); }
  });
  document.addEventListener("click", e => {
    const fmtBtn = e.target.closest("[data-open-format]");
    if (fmtBtn) { openFormatDrawer(); return; }
    const dlBtn = e.target.closest("[data-dl-sample]");
    if (dlBtn) { downloadSampleCsv(); return; }
    const gToggle = e.target.closest("[data-toggle-guide]");
    if (gToggle) { guideOpen = !guideOpen; renderAttackGuides(); return; }
    const tr = e.target.closest(".tr[data-row]"); if (tr) openInspector(+tr.dataset.row);
    const rs = e.target.closest("[data-run-sample]"); if (rs) { goPage("overview"); runSampleScan(); }
    const t = e.target.closest("[data-toast]"); if (t) toast(t.dataset.toast);
    const goBtn = e.target.closest("[data-go]"); if (goBtn) goPage(goBtn.dataset.go);
  });

  /* =========================================================================
     6. CONNECTIONS & MODEL LAB PAGES
     ========================================================================= */
  const MAX_CONN_DOM = 200;
  let connFilter = "all", connQuery = "", sortKey = "p", sortDir = -1;
  initSeg($("#segConn"), b => { connFilter = b.dataset.f; renderConnections(); syncSidebar(); });
  function renderConnections() {
    pageDirty.connections = false;
    let rows = DATA.filter(d => {
      if (connFilter !== "all" && (connFilter === "atk" ? !isAtk(d) : isAtk(d))) return false;
      return matchesConnectionQuery(d, connQuery);
    });
    rows = rows.slice().sort((a, b) => sortKey === "p" ? ((a.p - b.p) * sortDir || b.src - a.src) : (a.row - b.row) * sortDir);
    const shown = rows.slice(0, MAX_CONN_DOM);
    $("#connRows").innerHTML = shown.length ? shown.map((d, i) => rowHTML(d, Math.min(i, 12))).join("") : `<div class="empty">${escHtml(t("conn.empty"))}</div>`;
    $("#connCount").textContent = rows.length > MAX_CONN_DOM
      ? t("conn.countTop", { max: MAX_CONN_DOM, n: rows.length.toLocaleString("en-US") })
      : t("conn.countShow", { shown: rows.length.toLocaleString("en-US"), total: DATA.length.toLocaleString("en-US") });
    $$("[data-sort]").forEach(b => { const on = b.dataset.sort === sortKey; b.classList.toggle("on", on); b.textContent = (b.dataset.sort === "p" ? t("tbl.prob") : t("tbl.row")) + (on ? (sortDir < 0 ? " ↓" : " ↑") : ""); });
    const grp = (key, maxN) => {
      const m = {}; DATA.forEach(d => { const g = m[d[key]] || (m[d[key]] = { a: 0, n: 0 }); isAtk(d) ? g.a++ : g.n++; });
      return Object.entries(m).sort((x, y) => (y[1].a + y[1].n) - (x[1].a + x[1].n)).slice(0, maxN).map(([k, g]) => {
        const tot = g.a + g.n;
        return `<div class="brow"><span>${escHtml(k)}</span><span class="split-bar"><i style="width:${(g.a / tot) * 100}%;background:var(--acc)"></i><i style="width:${(g.n / tot) * 100}%;background:var(--base2)"></i></span><em>${g.a.toLocaleString("en-US")}/${tot.toLocaleString("en-US")}</em></div>`;
      }).join("");
    };
    $("#byProto").innerHTML = grp("proto", 4); $("#byFlag").innerHTML = grp("flag", 6);
  }
  $("#connQ").addEventListener("input", e => { connQuery = e.target.value.trim().toLowerCase(); renderConnections(); });
  $$("[data-sort]").forEach(b => b.addEventListener("click", () => { if (sortKey === b.dataset.sort) sortDir = -sortDir; else { sortKey = b.dataset.sort; sortDir = sortKey === "p" ? -1 : 1; } renderConnections(); }));

  /* =========================================================================
     6B. UPGRADED NEURAL ARCHITECTURE HUD (Combined Upgrade 1 + 3 + Dual Pulse Engine)
         - Cyber color gradient: Ice Cyan -> Phosphor Emerald -> Electric Mint -> Signal Crimson
         - Precision double-ring HUD glass nodes + color-matched top stage pills
         - Interactive hover path highlighting + plain-English glass tooltips
         - Switchable Canvas2D optical pulse engine:
             * Photons   (Option 1: luminous glowing orbs + whisper mist + arrival bloom)
             * Wavefront (Option 3: synchronized forward-pass wire illumination + ripple)
     ========================================================================= */
  const archFxEl = $("#archFx");
  const archSvgEl = $("#arch");
  const archWrapEl = $("#archWrap");
  const archCtx = archFxEl ? archFxEl.getContext("2d") : null;

  const archState = {
    style: "photons",
    speed: 1.0,
    burst: false,
    edges: [],
    stageEdges: [[], [], []],
    nodePos: [[], [], [], []],
    nodeGlow: [[], [], [], []],
    photons: [],
    waves: [],
    sx: 1, sy: 1,
    hasSize: false,
    sizeDirty: true,
    cleared: true,
    rafId: 0,
    lastNow: 0,
    cacheKey: "",
    cache: null
  };

  if (archWrapEl && typeof ResizeObserver === "function") {
    new ResizeObserver(() => {
      archState.sizeDirty = true;
      if (currentPage === "model" && !opticsState.doc) resizeArchFx();
    }).observe(archWrapEl);
  }

  try {
    const savedStyle = localStorage.getItem("nids-arch-style");
    if (savedStyle === "photons" || savedStyle === "wavefront") {
      archState.style = savedStyle;
    }
  } catch { }

  function setArchStyle(style) {
    if (style !== "photons" && style !== "wavefront") return;
    archState.style = style;
    try { localStorage.setItem("nids-arch-style", style); } catch { }
    $("#segArchStyle")._set(b => b.dataset.style === style);
    seedArchFx();
    syncArchFxLoop();
  }
  initSeg($("#segArchStyle"), b => setArchStyle(b.dataset.style));
  $("#segArchStyle")._set(b => b.dataset.style === archState.style);

  initSeg($("#segArchSpeed"), b => {
    archState.speed = +b.dataset.spd;
    archState.burst = archState.speed > 1.5;
    seedArchFx();
    syncArchFxLoop();
  });

  function getArchPalette() {
    if (opticsState.doc) {
      if (opticsState.light) {
        if (opticsState.docPaper === "white") {
          return {
            cols: ["#1d4ed8", "#0f766e", "#157347", "#b91c1c"],
            cores: ["#1d4ed8", "#0f766e", "#157347", "#b91c1c"],
            rgb: [[29, 78, 216], [15, 118, 110], [21, 115, 71], [185, 28, 28]],
            nodeBg: "#ffffff",
            chipBg: "#f6f8fa"
          };
        }
        return {
          cols: ["#4a453c", "#3e5f58", "#2f6b48", "#a83228"],
          cores: ["#4a453c", "#3e5f58", "#2f6b48", "#a83228"],
          rgb: [[74, 69, 60], [62, 95, 88], [47, 107, 72], [168, 50, 40]],
          nodeBg: "#faf8f3",
          chipBg: "#ede9df"
        };
      }
      return {
        cols: ["#60a5fa", "#2dd4bf", "#3fb950", "#f47067"],
        cores: ["#60a5fa", "#2dd4bf", "#3fb950", "#f47067"],
        rgb: [[96, 165, 250], [45, 212, 191], [63, 185, 80], [244, 112, 103]],
        nodeBg: "#1b2028",
        chipBg: "#222832"
      };
    }
    if (opticsState.scene === "silk") {
      if (opticsState.light) {
        return {
          cols: ["#1357e8", "#5b4be0", "#a832c4", "#d81b6f"],
          cores: ["#4a86ff", "#8576ff", "#cf63e8", "#ff4d9b"],
          rgb: [[19, 87, 232], [91, 75, 224], [168, 50, 196], [216, 27, 111]],
          nodeBg: "rgba(248, 251, 255, .92)",
          chipBg: "rgba(255, 255, 255, .88)",
          outBg: "rgba(216, 27, 111, .14)"
        };
      }
      return {
        cols: ["#7cc8ff", "#9d8bff", "#e07bff", "#ff2e88"],
        cores: ["#d6f0ff", "#dbd4ff", "#f6d1ff", "#ff8ec4"],
        rgb: [[124, 200, 255], [157, 139, 255], [224, 123, 255], [255, 46, 136]],
        nodeBg: "#0a0f28",
        chipBg: "rgba(11, 15, 36, .90)",
        outBg: "rgba(52, 8, 34, .88)"
      };
    }
    if (opticsState.scene === "ribbons") {
      if (opticsState.light) {
        return {
          cols: ["#1357e8", "#0284c7", "#d97706", "#dc4c18"],
          cores: ["#3b82f6", "#38bdf8", "#f59e0b", "#f97316"],
          rgb: [[19, 87, 232], [2, 132, 199], [217, 119, 6], [220, 76, 24]],
          nodeBg: "rgba(248, 251, 255, .92)",
          chipBg: "rgba(255, 255, 255, .88)",
          outBg: "rgba(220, 76, 24, .14)"
        };
      }
      return {
        cols: ["#38b6ff", "#7fd4ff", "#ffb366", "#ff6b35"],
        cores: ["#b8e8ff", "#e0f6ff", "#ffe1bd", "#ffb088"],
        rgb: [[56, 182, 255], [127, 212, 255], [255, 179, 102], [255, 107, 53]],
        nodeBg: "#060e20",
        chipBg: "rgba(7, 13, 28, .90)",
        outBg: "rgba(48, 18, 8, .90)"
      };
    }
    if (opticsState.light) {
      return {
        cols: ["#0882b8", "#0c8a42", "#288a22", "#d91c3a"],
        cores: ["#38bdf8", "#22c55e", "#65a30d", "#e11d48"],
        rgb: [[8, 130, 184], [12, 138, 66], [40, 138, 34], [217, 28, 58]],
        nodeBg: "rgba(244, 252, 248, .92)",
        chipBg: "rgba(255, 255, 255, .86)",
        outBg: "rgba(217, 28, 58, .14)"
      };
    }
    return {
      cols: ["#4ce0ff", "#44ff96", "#a5ff78", "#ff2e4d"],
      cores: ["#92f0ff", "#8bffbc", "#ccff9c", "#ff3b5c"],
      rgb: [[76, 224, 255], [68, 255, 150], [165, 255, 120], [255, 46, 77]],
      nodeBg: "#04120f",
      chipBg: "rgba(5, 19, 15, .92)",
      outBg: "rgba(42, 8, 14, .90)"
    };
  }

  function lerpRgb(a, b, t) {
    const k = t < 0 ? 0 : (t > 1 ? 1 : t);
    return [
      Math.round(a[0] + (b[0] - a[0]) * k),
      Math.round(a[1] + (b[1] - a[1]) * k),
      Math.round(a[2] + (b[2] - a[2]) * k)
    ];
  }
  function smoothstep(e0, e1, x) {
    const t = Math.max(0, Math.min(1, (x - e0) / (e1 - e0)));
    return t * t * (3 - 2 * t);
  }
  function rgbaStr(c, a) {
    return `rgba(${c[0]},${c[1]},${c[2]},${a.toFixed(3)})`;
  }
  function pickStageEdge() {
    const r = Math.random();
    const s = r < 0.46 ? 0 : (r < 0.82 ? 1 : 2);
    const list = archState.stageEdges[s];
    return list[Math.floor(Math.random() * list.length)] || archState.edges[0];
  }
  function sampleWaveEdges() {
    const probs = [0.34, 0.42, 0.78];
    const picked = [[], [], []];
    for (let i = 0; i < archState.edges.length; i++) {
      const e = archState.edges[i];
      const p = probs[e.li];
      const w = Math.random();
      if (w < p) picked[e.li].push({ edge: e, weight: 0.55 + 0.45 * (1 - w / p) });
    }
    return picked;
  }

  // Pre-rendered offscreen glow sprites & palette cache (eliminates per-frame CanvasGradient & string churn)
  const ARCH_PHOTON_STEPS = 4;
  function getArchRenderCache() {
    const key = `${opticsState.doc ? 1 : 0}|${opticsState.light ? 1 : 0}|${opticsState.docPaper}|${opticsState.scene}`;
    if (archState.cacheKey === key && archState.cache) return archState.cache;

    const pal = getArchPalette();
    const isLight = opticsState.light;
    const totalBuckets = 3 * ARCH_PHOTON_STEPS + 1;
    const photonSprites = new Array(totalBuckets);
    const photonRgbStr = new Array(totalBuckets);

    for (let b = 0; b < totalBuckets; b++) {
      const stage = Math.min(2, Math.floor(b / ARCH_PHOTON_STEPS));
      const frac = (b - stage * ARCH_PHOTON_STEPS) / ARCH_PHOTON_STEPS;
      const col = lerpRgb(pal.rgb[stage], pal.rgb[stage + 1], frac);
      photonRgbStr[b] = `rgb(${col[0]},${col[1]},${col[2]})`;

      const sz = 64, mid = 32, rHalo = 30, rCore = 30 * (3.8 / 13.0);
      const sc = document.createElement("canvas");
      sc.width = sz; sc.height = sz;
      const sctx = sc.getContext("2d");

      const hGrad = sctx.createRadialGradient(mid, mid, 0, mid, mid, rHalo);
      hGrad.addColorStop(0, rgbaStr(col, isLight ? 0.42 : 0.56));
      hGrad.addColorStop(0.42, rgbaStr(col, isLight ? 0.14 : 0.18));
      hGrad.addColorStop(1, rgbaStr(col, 0));
      sctx.fillStyle = hGrad;
      sctx.fillRect(0, 0, sz, sz);

      sctx.globalCompositeOperation = isLight ? "source-over" : "lighter";
      const coreCenter = isLight
        ? [Math.max(0, col[0] - 20), Math.max(0, col[1] - 20), Math.max(0, col[2] - 20)]
        : [Math.round(col[0] * 0.28 + 184), Math.round(col[1] * 0.28 + 184), Math.round(col[2] * 0.28 + 184)];
      const cGrad = sctx.createRadialGradient(mid, mid, 0, mid, mid, rCore);
      cGrad.addColorStop(0, "rgba(255,255,255,0.960)");
      cGrad.addColorStop(0.45, rgbaStr(coreCenter, 0.90));
      cGrad.addColorStop(1, rgbaStr(col, 0));
      sctx.fillStyle = cGrad;
      sctx.fillRect(0, 0, sz, sz);
      photonSprites[b] = sc;
    }

    const nodeSprites = new Array(4);
    for (let li = 0; li < 4; li++) {
      const col = pal.rgb[li];
      const isOut = li === 3;
      const rIn = isOut ? 13 : 5.5;
      const rOut = isOut ? 34 : 16.5;
      const scale = 2;
      const sz = Math.ceil(rOut * 2 * scale);
      const mid = sz * 0.5;
      const sc = document.createElement("canvas");
      sc.width = sz; sc.height = sz;
      const sctx = sc.getContext("2d");
      const nGrad = sctx.createRadialGradient(mid, mid, rIn * 0.35 * scale, mid, mid, rOut * scale);
      nGrad.addColorStop(0, rgbaStr(col, 0));
      nGrad.addColorStop(0.42, rgbaStr(col, isLight ? 0.26 : 0.44));
      nGrad.addColorStop(1, rgbaStr(col, 0));
      sctx.fillStyle = nGrad;
      sctx.fillRect(0, 0, sz, sz);
      nodeSprites[li] = { cv: sc, rOut };
    }

    archState.cacheKey = key;
    archState.cache = { pal, isLight, photonSprites, photonRgbStr, nodeSprites };
    return archState.cache;
  }

  function seedArchFx() {
    if (!archState.edges.length) return;
    archState.nodeGlow = archState.nodePos.map(arr => arr.map(() => 0));

    // Seed Option 1: Luminous Energy Photons
    const pCount = archState.burst ? 40 : 24;
    archState.photons = [];
    for (let i = 0; i < pCount; i++) {
      archState.photons.push({
        edge: pickStageEdge(),
        u: Math.random(),
        v: 0.22 + Math.random() * 0.20,
        tail: 0.065 + Math.random() * 0.025
      });
    }

    // Seed Option 3: Synchronized Forward-Pass Wire Wavefronts
    const wCount = archState.burst ? 3 : 2;
    const span = 860;
    archState.waves = [];
    for (let i = 0; i < wCount; i++) {
      archState.waves.push({
        cx: 15 + (i * span) / wCount,
        sigma: 54,
        active: sampleWaveEdges()
      });
    }
  }

  function resizeArchFx() {
    if (!archFxEl || !archSvgEl) return false;
    const r = archSvgEl.getBoundingClientRect();
    if (r.width < 10 || r.height < 10) {
      archState.hasSize = false;
      return false;
    }
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    const pw = Math.round(r.width * dpr);
    const ph = Math.round(r.height * dpr);
    if (archFxEl.width !== pw || archFxEl.height !== ph) {
      archFxEl.width = pw;
      archFxEl.height = ph;
    }
    archState.sx = pw / 880;
    archState.sy = ph / 286;
    archState.sizeDirty = false;
    archState.hasSize = true;
    return true;
  }

  function clearArchFx() {
    if (!archCtx || !archFxEl || archState.cleared) return;
    if (archFxEl.width && archFxEl.height) {
      archCtx.setTransform(1, 0, 0, 1, 0, 0);
      archCtx.clearRect(0, 0, archFxEl.width, archFxEl.height);
    }
    archState.cleared = true;
  }

  function shouldRunArchFx() {
    return currentPage === "model" && !document.hidden && !opticsState.doc && !reduceMotion && archState.edges.length > 0;
  }

  function syncArchFxLoop() {
    if (shouldRunArchFx()) {
      if (!archState.rafId) {
        archState.lastNow = performance.now();
        archState.rafId = requestAnimationFrame(tickArchFx);
      }
    } else {
      if (archState.rafId) {
        cancelAnimationFrame(archState.rafId);
        archState.rafId = 0;
      }
      if (opticsState.doc || reduceMotion) clearArchFx();
    }
  }

  document.addEventListener("visibilitychange", syncArchFxLoop);

  const STAGE_XS = [96, 342, 588, 794];
  function stageRgbAtX(pal, x) {
    if (x <= STAGE_XS[1]) return lerpRgb(pal.rgb[0], pal.rgb[1], (x - STAGE_XS[0]) / (STAGE_XS[1] - STAGE_XS[0]));
    if (x <= STAGE_XS[2]) return lerpRgb(pal.rgb[1], pal.rgb[2], (x - STAGE_XS[1]) / (STAGE_XS[2] - STAGE_XS[1]));
    return lerpRgb(pal.rgb[2], pal.rgb[3], (x - STAGE_XS[2]) / (STAGE_XS[3] - STAGE_XS[2]));
  }

  function tickArchFx(now) {
    archState.rafId = 0;
    if (!shouldRunArchFx() || !archCtx) {
      if (opticsState.doc || reduceMotion) clearArchFx();
      return;
    }
    if ((archState.sizeDirty || !archState.hasSize) && !resizeArchFx()) {
      archState.rafId = requestAnimationFrame(tickArchFx);
      return;
    }

    const dt = Math.min(0.055, (now - (archState.lastNow || now)) / 1000);
    archState.lastNow = now;
    const cache = getArchRenderCache();
    const { pal, isLight, photonSprites, photonRgbStr, nodeSprites } = cache;
    const ctx = archCtx;
    archState.cleared = false;

    // Decay neuron arrival halos smoothly
    for (let li = 0; li < archState.nodeGlow.length; li++) {
      const arr = archState.nodeGlow[li];
      for (let ni = 0; ni < arr.length; ni++) arr[ni] = Math.max(0, arr[ni] - dt * 2.5);
    }

    ctx.setTransform(archState.sx, 0, 0, archState.sy, 0, 0);
    ctx.clearRect(0, 0, 880, 286);
    ctx.globalCompositeOperation = isLight ? "source-over" : "lighter";
    ctx.globalAlpha = 1;

    const showWave = archState.style === "wavefront";
    const showPhotons = archState.style === "photons";

    // --- OPTION 3: SYNCHRONIZED FORWARD-PASS WIRE WAVEFRONT ---
    // Edges in each stage share identical x1..x2 columns, so 1 horizontal gradient pair serves every active edge in that stage!
    if (showWave) {
      const waveSpeed = 168 * archState.speed;
      ctx.lineCap = "round";

      for (let wi = 0; wi < archState.waves.length; wi++) {
        const w = archState.waves[wi];
        w.cx += dt * waveSpeed;
        if (w.cx > 875) {
          w.cx = 15;
          w.active = sampleWaveEdges();
        }

        // Whisper-soft ambient vertical shimmer sweeping across the mesh
        const wc = stageRgbAtX(pal, w.cx);
        const bandW = w.sigma * 1.45;
        const rx0 = Math.max(82, w.cx - bandW), rx1 = Math.min(820, w.cx + bandW);
        if (rx1 > rx0) {
          const shGrad = ctx.createLinearGradient(w.cx - bandW, 0, w.cx + bandW, 0);
          const shAlpha = isLight ? 0.04 : 0.055;
          shGrad.addColorStop(0, rgbaStr(wc, 0));
          shGrad.addColorStop(0.5, rgbaStr(wc, shAlpha));
          shGrad.addColorStop(1, rgbaStr(wc, 0));
          ctx.globalAlpha = 1;
          ctx.fillStyle = shGrad;
          ctx.fillRect(rx0, 50, rx1 - rx0, 174);
        }

        // Illuminate active synapse wires per stage with 1 shared Gaussian horizontal gradient pair
        for (let li = 0; li < 3; li++) {
          const stageAct = w.active[li];
          if (!stageAct || !stageAct.length) continue;
          const ref = stageAct[0].edge;
          const { x1, x2, dx, uMin, uMax, xMin, xMax } = ref;
          if (w.cx + w.sigma * 2.3 < xMin || w.cx - w.sigma * 2.3 > xMax) continue;

          const uA = Math.max(uMin, (w.cx - w.sigma * 2.2 - x1) / dx);
          const uB = Math.min(uMax, (w.cx + w.sigma * 2.2 - x1) / dx);
          if (uB - uA < 0.015) continue;

          const xA = x1 + dx * uA;
          const xB = x1 + dx * uB;
          const cA = pal.rgb[li], cB = pal.rgb[li + 1];

          const gOuter = ctx.createLinearGradient(xA, 0, xB, 0);
          const gInner = ctx.createLinearGradient(xA, 0, xB, 0);
          const stops = 6;
          for (let s = 0; s <= stops; s++) {
            const f = s / stops;
            const u = uA + (uB - uA) * f;
            const x = x1 + dx * u;
            const endFade = smoothstep(uMin, uMin + 0.05, u) * smoothstep(uMax, uMax - 0.05, u);
            const g = Math.exp(-Math.pow((x - w.cx) / w.sigma, 2)) * endFade;
            const col = lerpRgb(cA, cB, u);
            gOuter.addColorStop(f, rgbaStr(col, (isLight ? 0.22 : 0.34) * g));
            const hot = isLight
              ? col
              : [
                Math.min(255, Math.round(col[0] + (255 - col[0]) * 0.58 * g * g)),
                Math.min(255, Math.round(col[1] + (255 - col[1]) * 0.58 * g * g)),
                Math.min(255, Math.round(col[2] + (255 - col[2]) * 0.58 * g * g))
              ];
            gInner.addColorStop(f, rgbaStr(hot, (isLight ? 0.78 : 0.94) * Math.pow(g, 0.85)));
          }

          ctx.strokeStyle = gOuter;
          ctx.lineWidth = li === 2 ? 4.8 : 3.5;
          for (let i = 0; i < stageAct.length; i++) {
            const item = stageAct[i], e = item.edge;
            ctx.globalAlpha = item.weight;
            ctx.beginPath();
            ctx.moveTo(xA, e.y1 + e.dy * uA);
            ctx.lineTo(xB, e.y1 + e.dy * uB);
            ctx.stroke();
          }

          const gStart = Math.exp(-Math.pow((x1 - w.cx) / (w.sigma * 0.8), 2));
          const gEnd = Math.exp(-Math.pow((x2 - w.cx) / (w.sigma * 0.8), 2));
          const hitStart = gStart > 0.22, hitEnd = gEnd > 0.22;
          const glowA = archState.nodeGlow[li], glowB = archState.nodeGlow[li + 1];

          ctx.strokeStyle = gInner;
          ctx.lineWidth = li === 2 ? 1.85 : 1.35;
          for (let i = 0; i < stageAct.length; i++) {
            const item = stageAct[i], e = item.edge, str = item.weight;
            ctx.globalAlpha = str;
            ctx.beginPath();
            ctx.moveTo(xA, e.y1 + e.dy * uA);
            ctx.lineTo(xB, e.y1 + e.dy * uB);
            ctx.stroke();
            if (hitStart) glowA[e.ia] = Math.max(glowA[e.ia], gStart * 0.65 * str);
            if (hitEnd) glowB[e.ib] = Math.max(glowB[e.ib], gEnd * 0.95 * str);
          }
        }
      }
      ctx.globalAlpha = 1;
    }

    // --- OPTION 1: LUMINOUS ENERGY PHOTONS (PRE-RENDERED GLOW SPRITES + WHISPER MIST) ---
    if (showPhotons) {
      const mistBaseAlpha = isLight ? 0.20 : 0.26;
      const tailMul = archState.burst ? 1.25 : 1.0;
      const mistSteps = 7;

      for (let i = 0; i < archState.photons.length; i++) {
        const p = archState.photons[i];
        p.u += dt * p.v * archState.speed;
        if (p.u > 1.08) {
          p.edge = pickStageEdge();
          p.u = -Math.random() * 0.22;
        }

        const e = p.edge;
        const { dx, dy, uMin, uMax } = e;
        if (p.u < uMin - 0.01 || p.u > uMax + 0.04) continue;

        const vis = smoothstep(uMin, uMin + 0.055, p.u) * smoothstep(uMax + 0.015, uMax - 0.055, p.u);
        if (vis <= 0.01) continue;

        const uClamped = p.u < 0 ? 0 : (p.u > 1 ? 1 : p.u);
        const bIdx = Math.round((e.li + uClamped) * ARCH_PHOTON_STEPS);
        const px = e.x1 + dx * p.u;
        const py = e.y1 + dy * p.u;

        // 1. Delicate dissolving whisper mist wake (cached rgb string + globalAlpha, zero rgba allocations)
        const tailLen = p.tail * tailMul;
        const rMistBase = e.li === 2 ? 3.2 : 2.5;
        ctx.fillStyle = photonRgbStr[bIdx];
        for (let k = 1; k <= mistSteps; k++) {
          const frac = k / mistSteps;
          const uu = p.u - frac * tailLen;
          if (uu < uMin) break;
          const mx = e.x1 + dx * uu, my = e.y1 + dy * uu;
          const fall = Math.pow(1 - frac, 2.5);
          ctx.globalAlpha = mistBaseAlpha * fall * vis;
          ctx.beginPath();
          ctx.arc(mx, my, rMistBase * (1 - frac * 0.5), 0, Math.PI * 2);
          ctx.fill();
        }

        // 2 & 3. Pre-rendered optical halo + luminous tinted starlight core in 1 drawImage call
        const rHalo = e.li === 2 ? 13.0 : 10.5;
        ctx.globalAlpha = vis;
        ctx.drawImage(photonSprites[bIdx], px - rHalo, py - rHalo, rHalo * 2, rHalo * 2);

        // Gently light up destination neuron right as the photon arrives
        if (p.u > uMax - 0.12) {
          const hit = smoothstep(uMax - 0.12, uMax - 0.02, p.u) * 0.85;
          archState.nodeGlow[e.li + 1][e.ib] = Math.max(archState.nodeGlow[e.li + 1][e.ib], hit);
        }
      }
      ctx.globalAlpha = 1;
    }

    // --- SOFT NEURON ARRIVAL HALO BLOOMS (PRE-RENDERED PER-LAYER SPRITES) ---
    for (let li = 0; li < archState.nodePos.length; li++) {
      const posArr = archState.nodePos[li];
      const glowArr = archState.nodeGlow[li];
      const spr = nodeSprites[li];
      const rOut = spr.rOut;
      const dOut = rOut * 2;
      for (let ni = 0; ni < posArr.length; ni++) {
        const g = glowArr[ni];
        if (g < 0.03) continue;
        const pt = posArr[ni];
        ctx.globalAlpha = g;
        ctx.drawImage(spr.cv, pt.x - rOut, pt.y - rOut, dOut, dOut);
      }
    }
    ctx.globalAlpha = 1;

    archState.rafId = requestAnimationFrame(tickArchFx);
  }

  function drawArch() {
    const svg = $("#arch");
    const tip = $("#archTip"), wrap = $("#archWrap");
    const pal = getArchPalette();
    svg.classList.remove("has-hover");
    wrap.classList.remove("inspecting");
    tip.classList.remove("show");

    const layers = [
      {
        n: 10, x: 96, chip: "[41 → 122]", t: [t("model.arch0T0"), t("model.arch0T1")],
        tag: t("model.arch0Tag"),
        desc: t("model.arch0Desc"),
        stat: t("model.arch0Stat")
      },
      {
        n: 8, x: 342, chip: "BN · ReLU", t: [t("model.arch1T0"), t("model.arch1T1")],
        tag: t("model.arch1Tag"),
        desc: t("model.arch1Desc"),
        stat: t("model.arch1Stat")
      },
      {
        n: 6, x: 588, chip: "BN · ReLU", t: [t("model.arch2T0"), t("model.arch2T1")],
        tag: t("model.arch2Tag"),
        desc: t("model.arch2Desc"),
        stat: t("model.arch2Stat")
      },
      {
        n: 1, x: 794, chip: "σ > 0.50", t: [t("model.arch3T0"), t("model.arch3T1")],
        tag: t("model.arch3Tag"),
        desc: t("model.arch3Desc"),
        stat: t("model.arch3Stat")
      }
    ];

    const topY = 58, botY = 216, midY = (topY + botY) / 2;
    const ysOf = n => Array.from({ length: n }, (_, i) => n === 1 ? midY : topY + i * ((botY - topY) / (n - 1)));
    const allYs = layers.map(l => ysOf(l.n));

    // Store node coordinates for Canvas2D arrival halo blooms
    archState.nodePos = layers.map((l, li) => allYs[li].map(y => ({ x: l.x, y })));

    // Stage-to-stage linear gradients (userSpaceOnUse so horizontal y1===y2 edges stay visible)
    let defs = `<defs>`;
    for (let li = 0; li < 3; li++) {
      defs += `<linearGradient id="ag${li}" gradientUnits="userSpaceOnUse" x1="${layers[li].x}" y1="0" x2="${layers[li + 1].x}" y2="0"><stop offset="0%" stop-color="${pal.cols[li]}"/><stop offset="100%" stop-color="${pal.cols[li + 1]}"/></linearGradient>`;
    }
    defs += `</defs>`;

    // Faint vertical dashed guide axes + color-matched HUD stage pills
    let guides = "", chips = "";
    layers.forEach((l, li) => {
      const c = pal.cols[li];
      guides += `<line x1="${l.x}" y1="36" x2="${l.x}" y2="232" stroke="${c}" stroke-opacity=".14" stroke-dasharray="3 5"/>`;
      const cw = l.chip.length * 7.2 + 20;
      chips += `<g class="hud-chip" data-li="${li}" tabindex="0"><rect x="${(l.x - cw / 2).toFixed(1)}" y="10" width="${cw.toFixed(1)}" height="21" rx="10.5" fill="${pal.chipBg}" stroke="${c}" stroke-opacity=".55" stroke-width="1.1"/><text x="${l.x}" y="24" style="fill:${c};font-size:10px;font-weight:600">${l.chip}</text></g>`;
    });

    // Build straight synaptic edges + precompute static geometry for live optical FX
    let lines = "";
    archState.edges = [];
    archState.stageEdges = [[], [], []];
    for (let li = 0; li < 3; li++) {
      const a = allYs[li], b = allYs[li + 1];
      const x1 = layers[li].x, x2 = layers[li + 1].x, dx = x2 - x1;
      const uMin = 7.5 / dx;
      const uMax = 1 - (li === 2 ? 16.5 : 7.5) / dx;
      const xMin = x1 + dx * uMin, xMax = x1 + dx * uMax;
      const baseOp = opticsState.doc ? (li === 2 ? ".48" : ".24") : (li === 2 ? ".34" : ".17");
      a.forEach((y1, ia) => b.forEach((y2, ib) => {
        const edge = { li, ia, ib, x1, y1, x2, y2, dx, dy: y2 - y1, uMin, uMax, xMin, xMax };
        archState.edges.push(edge);
        archState.stageEdges[li].push(edge);
        lines += `<line class="syn" data-li="${li}" data-ia="${ia}" data-ib="${ib}" x1="${x1}" y1="${y1.toFixed(1)}" x2="${x2}" y2="${y2.toFixed(1)}" stroke="url(#ag${li})" stroke-opacity="${baseOp}" stroke-width="${li === 2 ? 1.15 : 0.85}"/>`;
      }));
    }

    // Precision Double-Ring HUD Glass Nodes (flat crisp textbook rings in Doc mode)
    let nodes = "";
    layers.forEach((l, li) => {
      const c = pal.cols[li], core = pal.cores[li];
      const glowOut = opticsState.doc ? "" : ` style="filter:drop-shadow(0 0 12px ${c})"`;
      const glowIn = opticsState.doc ? "" : ` style="filter:drop-shadow(0 0 5px ${c})"`;
      allYs[li].forEach((y, ni) => {
        const out = li === 3;
        if (out) {
          nodes += `<g class="anode" data-li="${li}" data-ni="${ni}" tabindex="0">
        <circle cx="${l.x}" cy="${y}" r="22" fill="transparent"/>
        <circle class="reticle" cx="${l.x}" cy="${y}" r="20" fill="none" stroke="${opticsState.light ? "#181c20" : "#fff"}" stroke-opacity=".75" stroke-width="1.2"/>
        <circle cx="${l.x}" cy="${y}" r="15.5" fill="${opticsState.doc ? pal.nodeBg : (pal.outBg || pal.nodeBg)}" stroke="${c}" stroke-width="${opticsState.doc ? 1.8 : 1.4}"${glowOut}/>
        <circle class="core" cx="${l.x}" cy="${y}" r="8.5" fill="${core}"/>
      </g>`;
        } else {
          nodes += `<g class="anode" data-li="${li}" data-ni="${ni}" tabindex="0">
        <circle cx="${l.x}" cy="${y.toFixed(1)}" r="11" fill="transparent"/>
        <circle class="reticle" cx="${l.x}" cy="${y.toFixed(1)}" r="10.5" fill="none" stroke="${opticsState.light ? "#181c20" : "#fff"}" stroke-opacity=".8" stroke-width="1.2"/>
        <circle cx="${l.x}" cy="${y.toFixed(1)}" r="6.8" fill="${pal.nodeBg}" stroke="${c}" stroke-width="1.35"${glowIn}/>
        <circle class="core" cx="${l.x}" cy="${y.toFixed(1)}" r="3.2" fill="${core}"/>
      </g>`;
        }
      });
    });

    const labels = layers.map((l, li) =>
      `<text x="${l.x}" y="252" style="fill:${pal.cols[li]};font-weight:600;font-size:12px">${l.t[0]}</text>` +
      `<text x="${l.x}" y="270" style="fill:var(--ink3);font-size:10.5px">${l.t[1]}</text>`
    ).join("");

    svg.innerHTML = defs + guides + lines + nodes + chips + labels;

    // Wire interactive Hover Path Highlighting + Floating Plain-English Tooltip
    const allSyns = $$(".syn", svg);
    const allNodes = $$(".anode", svg);

    function highlightTarget(li, ni) {
      svg.classList.add("has-hover");
      wrap.classList.add("inspecting");
      allNodes.forEach(n => n.classList.toggle("active", +n.dataset.li === li && (ni < 0 || +n.dataset.ni === ni)));
      allSyns.forEach(s => {
        const sli = +s.dataset.li, sia = +s.dataset.ia, sib = +s.dataset.ib;
        const match = ni < 0
          ? (sli === li || sli === li - 1)
          : ((sli === li && sia === ni) || (sli === li - 1 && sib === ni));
        s.classList.toggle("hl", match);
      });

      const info = layers[li];
      $("#atTag").textContent = info.tag;
      $("#atTag").style.color = pal.cols[li];
      $("#atDesc").textContent = info.desc;
      $("#atStat").textContent = info.stat;
      $("#atStat").style.color = pal.cols[Math.min(li + 1, 3)];
      tip.style.borderColor = pal.cols[li];

      // Position tooltip smartly inside archWrap so it never clips off edges
      const rSvg = svg.getBoundingClientRect();
      const rWrap = wrap.getBoundingClientRect();
      const anchorX = (info.x / 880) * rSvg.width + (rSvg.left - rWrap.left);
      const anchorY = ((ni >= 0 ? allYs[li][ni] : topY + 24) / 286) * rSvg.height + (rSvg.top - rWrap.top);
      const tipW = Math.min(300, rWrap.width - 24);
      const tipH = Math.max(110, tip.offsetHeight + 10);
      const placeLeft = li >= 2;
      const leftPx = Math.max(8, Math.min(rWrap.width - tipW - 8, placeLeft ? anchorX - tipW - 22 : anchorX + 22));
      const topPx = Math.max(6, Math.min(rWrap.height - tipH, anchorY - 46));
      tip.style.left = leftPx + "px";
      tip.style.top = topPx + "px";
      tip.classList.add("show");
    }

    function clearHighlight() {
      svg.classList.remove("has-hover");
      wrap.classList.remove("inspecting");
      allNodes.forEach(n => n.classList.remove("active"));
      allSyns.forEach(s => s.classList.remove("hl"));
      tip.classList.remove("show");
    }

    allNodes.forEach(node => {
      const li = +node.dataset.li, ni = +node.dataset.ni;
      node.addEventListener("pointerenter", () => highlightTarget(li, ni));
      node.addEventListener("focus", () => highlightTarget(li, ni));
      node.addEventListener("blur", clearHighlight);
    });
    $$(".hud-chip", svg).forEach(ch => {
      const li = +ch.dataset.li;
      ch.addEventListener("pointerenter", () => highlightTarget(li, -1));
      ch.addEventListener("focus", () => highlightTarget(li, -1));
      ch.addEventListener("blur", clearHighlight);
    });
    svg._clearArch = clearHighlight;
    if (!svg._archLeaveBound) {
      svg.addEventListener("pointerleave", () => svg._clearArch && svg._clearArch());
      svg._archLeaveBound = true;
    }

    pageDirty.modelArch = false;
    archState.sizeDirty = true;
    seedArchFx();
    syncArchFxLoop();
  }

  let expGroup = "all";
  initSeg($("#segExp"), b => { expGroup = b.dataset.g; renderExperiments(true); });
  $("#expList").addEventListener("click", e => {
    const row = e.target.closest(".exp-row[data-exp]");
    if (!row) return;
    const ex = EXPERIMENTS.find(x => x.id === row.dataset.exp);
    if (ex) renderExpDetail(ex);
  });
  function renderExpDetail(ex) {
    activeExpId = ex.id;
    $("#expDetail").innerHTML = `<div><small>${escHtml(t("model.expId"))}</small><b style="color:var(--base2)">${escHtml(ex.id)}</b></div><div><small>${escHtml(t("model.expOptLr"))}</small><b>${escHtml(ex.opt)} · ${escHtml(ex.lr)}</b></div><div><small>${escHtml(t("model.expBsEp"))}</small><b>${escHtml(ex.bs)} · ${escHtml(t("model.epUnit", { ep: ex.ep }))}</b></div><div><small>${escHtml(t("model.expValTest"))}</small><b>${ex.valAcc.toFixed(2)}% / ${ex.testAcc.toFixed(2)}%</b></div><div><small>${escHtml(t("model.expPrf"))}</small><b>${ex.prec.toFixed(3)} / ${ex.rec.toFixed(3)} / ${ex.f1.toFixed(3)}</b></div><div><small>${escHtml(t("model.expTime"))}</small><b>${escHtml(t("model.secUnit", { sec: ex.sec.toFixed(1) }))}</b></div>`;
  }
  function renderExperiments(anim) {
    pageDirty.modelExp = false;
    const doAnim = anim && !opticsState.doc;
    const list = EXPERIMENTS.filter(e => expGroup === "all" || e.group === expGroup);
    const pos = v => Math.max(2, Math.min(100, ((v - 70) / 30) * 100)).toFixed(1) + "%";
    $("#expList").innerHTML = list.map(e => `<div class="exp-row ${e.final ? "fin" : ""}" data-exp="${escHtml(e.id)}"><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(expLabel(e))}</span><div class="tk"><i data-w="${pos(e.testAcc)}" style="width:${doAnim ? "0%" : pos(e.testAcc)}"></i><u style="left:${pos(e.valAcc)}" title="${escHtml(t("model.valAccTitle", { v: e.valAcc }))}"></u></div><em>${e.testAcc.toFixed(2)}%</em><small>${escHtml(t("model.secUnit", { sec: e.sec.toFixed(0) }))}</small></div>`).join("");
    if (doAnim) requestAnimationFrame(() => requestAnimationFrame(() => $$("#expList .tk i").forEach(i => { i.style.width = i.dataset.w; })));
    const keep = list.find(e => e.id === activeExpId);
    renderExpDetail(keep || list[0] || EXPERIMENTS[0]);
  }

  /* =========================================================================
     7. NAVIGATION & SIDEBAR V5
     ========================================================================= */
  const dockBtns = $$("#dock button");
  function goPage(p, opts = {}) {
    if (opts.filter) { connFilter = opts.filter; $("#segConn")._set(b => b.dataset.f === connFilter); pageDirty.connections = true; }
    if (p === currentPage && !opts.force) { if (p === "connections" && pageDirty.connections) renderConnections(); syncSidebar(); return; }
    currentPage = p;
    $$(".page").forEach(sec => sec.classList.toggle("on", sec.id === "p-" + p));
    dockBtns.forEach(b => b.classList.toggle("on", b.dataset.page === p));
    const pg = $("#p-" + p);
    placeAllSegs(pg);
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(() => placeAllSegs(pg));
    if (p === "overview" && (pageDirty.overview || !opticsState.doc || opts.force)) renderOverview(!opticsState.doc);
    if (p === "connections" && (pageDirty.connections || opts.force)) renderConnections();
    if (p === "model") {
      if (pageDirty.modelArch) drawArch();
      else archState.sizeDirty = true;
      $$("#p-model .m-card b").forEach(el => animateNum(el, +el.dataset.to, 800, 0));
      if (pageDirty.modelExp || !opticsState.doc || opts.force) renderExperiments(!opticsState.doc);
    }
    syncArchFxLoop();
    syncSidebar();
    if (webglApi && webglApi.invalidate) webglApi.invalidate({ styles: true, trackMs: 560 });
    window.scrollTo({ top: 0, behavior: (reduceMotion || opticsState.doc) ? "auto" : "smooth" });
  }
  dockBtns.forEach(b => b.addEventListener("click", () => goPage(b.dataset.page, b.dataset.page === "connections" ? { filter: "all" } : {})));

  const sb = $("#sb"), sbNav = $("#sbNav"), dsTree = $("#dsTree"), sbQ = $("#sbQ"), sbToggle = $("#sbToggle");
  const hlA = $(".hl-active", sbNav), hlH = $(".hl-hover", sbNav), sbTip = $("#sbTip"), sbTipLbl = $("#sbTipLbl"), sbTipCnt = $("#sbTipCnt");
  const sbItems = $$(".sbi", sbNav);
  let activeItem = sbItems[0], hoverItem = null, followUntil = 0, following = false, activeHlTimer = 0, hlHAppearRaf = 0, lastTipEl = null;
  const isSbOpen = () => sb.classList.contains("open");
  const boxOf = el => ({ top: el.offsetTop, left: el.offsetLeft, w: el.offsetWidth, h: el.offsetHeight });
  const placeHl = (hl, b) => {
    hl.style.translate = `${b.left}px ${b.top}px`;
    if (hl._w !== b.w) { hl._w = b.w; hl.style.width = b.w + "px"; }
    if (hl._h !== b.h) { hl._h = b.h; hl.style.height = b.h + "px"; }
  };
  function followHighlights(ms) {
    followUntil = Math.max(followUntil, performance.now() + ms); if (following) return;
    following = true; hlA.classList.add("sync"); hlH.classList.add("sync");
    (function tick() {
      // Batch layout reads before style writes to avoid forced synchronous reflow
      const aBox = boxOf(activeItem);
      const hBox = hoverItem ? boxOf(hoverItem) : null;
      placeHl(hlA, aBox);
      if (hBox) placeHl(hlH, hBox);
      if (performance.now() < followUntil) requestAnimationFrame(tick);
      else { following = false; dockMetricsDirty = true; hlA.classList.remove("sync"); hlH.classList.remove("sync"); }
    })();
  }
  function setActiveSb(el) {
    if (!el || el === activeItem) return;
    const f = boxOf(activeItem), t = boxOf(el);
    if (activeHlTimer) { clearTimeout(activeHlTimer); activeHlTimer = 0; }
    if (opticsState.doc || reduceMotion) {
      placeHl(hlA, t);
    } else {
      const minTop = Math.min(f.top, t.top);
      const stretchH = Math.max(f.top + f.h, t.top + t.h) - minTop;
      hlA.style.translate = `${t.left}px ${minTop}px`;
      if (hlA._w !== t.w) { hlA._w = t.w; hlA.style.width = t.w + "px"; }
      hlA._h = stretchH;
      hlA.style.height = stretchH + "px";
      activeHlTimer = setTimeout(() => {
        activeHlTimer = 0;
        placeHl(hlA, boxOf(el));
      }, 120);
    }
    activeItem.classList.remove("on"); activeItem = el; el.classList.add("on");
    if (hoverItem === el) hlH.style.opacity = 0;
  }

  const docNavBtns = [...$$("#docSidebar .doc-sbi[data-page]"), ...$$("#docTopNav .doc-tn[data-page]")];
  function syncDocNav() {
    docNavBtns.forEach(b => {
      const match = b.dataset.page === currentPage && (currentPage !== "connections" || (b.dataset.filter === "atk") === (connFilter === "atk"));
      b.classList.toggle("on", match);
    });
  }
  docNavBtns.forEach(b => b.addEventListener("click", () => {
    goPage(b.dataset.page, b.dataset.filter ? { filter: b.dataset.filter } : {});
  }));
  const docDsToggle = $("#docDsToggle"), docDsList = $("#docDsList");
  if (docDsToggle && docDsList) {
    docDsToggle.addEventListener("click", () => {
      const open = docDsList.hidden;
      docDsList.hidden = !open;
      docDsToggle.setAttribute("aria-expanded", String(open));
    });
  }

  function syncSidebar() {
    const m = sbItems.find(it => it.dataset.page === currentPage && (currentPage !== "connections" || (it.dataset.filter === "atk") === (connFilter === "atk")));
    if (m) setActiveSb(m);
    syncDocNav();
  }
  function setSbOpen(open) {
    sb.classList.toggle("open", open);
    sbToggle.setAttribute("aria-expanded", open);
    sbTip.classList.remove("show");
    if (open) resetDock(true);
    followHighlights(520);
    if (webglApi && webglApi.invalidate) webglApi.invalidate({ trackMs: 520 });
  }
  sbToggle.addEventListener("click", e => { e.stopPropagation(); setSbOpen(!isSbOpen()); });
  document.addEventListener("click", e => { if (isSbOpen() && !sb.contains(e.target)) setSbOpen(false); });
  sbNav.addEventListener("pointerover", e => {
    const it = e.target.closest(".sbi");
    if (!it || it.hidden || it === hoverItem) return;
    const firstEntry = hoverItem === null;
    hoverItem = it;
    if (hlHAppearRaf) { cancelAnimationFrame(hlHAppearRaf); hlHAppearRaf = 0; }
    if (firstEntry) {
      // Snap position on Frame 1 without forced reflow, then restore smooth glide on Frame 2
      hlH.classList.add("sync-pos");
      placeHl(hlH, boxOf(it));
      hlH.style.opacity = it === activeItem ? 0 : 1;
      hlHAppearRaf = requestAnimationFrame(() => {
        hlHAppearRaf = requestAnimationFrame(() => {
          hlHAppearRaf = 0;
          hlH.classList.remove("sync-pos");
        });
      });
    } else {
      hlH.classList.remove("sync-pos");
      placeHl(hlH, boxOf(it));
      hlH.style.opacity = it === activeItem ? 0 : 1;
    }
  });
  sbNav.addEventListener("pointerleave", () => {
    if (hlHAppearRaf) { cancelAnimationFrame(hlHAppearRaf); hlHAppearRaf = 0; }
    hlH.classList.remove("sync-pos");
    hoverItem = null;
    hlH.style.opacity = 0;
  });
  sb.addEventListener("pointerover", e => {
    const tipEl = e.target.closest("[data-tip]");
    if (!tipEl || isSbOpen()) { lastTipEl = null; sbTip.classList.remove("show"); return; }
    if (tipEl === lastTipEl) return;
    lastTipEl = tipEl;
    const r = tipEl.getBoundingClientRect(), s = sb.getBoundingClientRect();
    sbTipLbl.textContent = tipEl.dataset.tip;
    sbTipCnt.textContent = tipEl.dataset.count || "";
    sbTipCnt.hidden = !tipEl.dataset.count;
    sbTip.style.top = (r.top - s.top + r.height * 0.5) + "px";
    sbTip.classList.add("show");
  });
  sb.addEventListener("pointerleave", () => { lastTipEl = null; sbTip.classList.remove("show"); });

  /* Dock-style proximity magnification when the sidebar is collapsed */
  const sbIn = $(".sb-in", sb);
  const dockItems = [$("#sbSearch"), ...$$(".sbi", sb)].filter(Boolean);
  const dockState = dockItems.map(el => ({ el, v: 0, y: 0, midY: 0, dirty: false }));
  const dockMap = new Map(dockState.map(st => [st.el, st]));
  const DOCK_RADIUS = 124; // px distance over which the magnification wave fades to 0
  let dockPointerY = null, dockRaf = 0, dockLast = 0, dockMetricsDirty = true;

  function syncDockMetrics() {
    dockMetricsDirty = false;
    for (let i = 0; i < dockState.length; i++) {
      const st = dockState[i];
      if (!st.el.hidden) {
        const r = st.el.getBoundingClientRect();
        st.midY = r.top + r.height * 0.5;
      }
    }
  }

  function applyDockVars(el, v, y) {
    if (v < 0.002 && Math.abs(y) < 0.02) {
      el.style.removeProperty("--dock");
      el.style.removeProperty("--dock-y");
    } else {
      el.style.setProperty("--dock", v.toFixed(3));
      el.style.setProperty("--dock-y", y.toFixed(2) + "px");
    }
  }
  function syncDockHighlights() {
    const aSt = dockMap.get(activeItem);
    const hSt = hoverItem ? dockMap.get(hoverItem) : null;
    if (aSt) applyDockVars(hlA, aSt.v, aSt.y); else applyDockVars(hlA, 0, 0);
    if (hSt) applyDockVars(hlH, hSt.v, hSt.y); else applyDockVars(hlH, 0, 0);
  }
  function resetDock(immediate) {
    dockPointerY = null;
    if (!immediate) { startDockLoop(); return; }
    if (dockRaf) { cancelAnimationFrame(dockRaf); dockRaf = 0; }
    dockState.forEach(st => { st.v = 0; st.y = 0; st.dirty = false; applyDockVars(st.el, 0, 0); });
    applyDockVars(hlA, 0, 0);
    applyDockVars(hlH, 0, 0);
  }
  function tickDock(now) {
    const dt = Math.min((now - dockLast) / 1000, 0.05);
    dockLast = now;
    const ease = 1 - Math.exp(-dt * 18); // frame-rate-independent smoothing
    const active = dockPointerY !== null && !isSbOpen();
    let moving = false;

    // Refresh cached icon centers only when dirty (pointerenter / scroll / resize) instead of every frame
    if (active && dockMetricsDirty) syncDockMetrics();

    // Phase 2: Compute targets and batch all CSS custom-property writes
    for (let i = 0; i < dockState.length; i++) {
      const st = dockState[i];
      let targetV = 0, targetY = 0;
      if (active && !st.el.hidden) {
        const dy = st.midY - dockPointerY;
        const d = Math.abs(dy);
        if (d < DOCK_RADIUS) {
          const c = Math.cos((d / DOCK_RADIUS) * Math.PI * 0.5);
          targetV = c * c;
          targetY = Math.sin((dy / DOCK_RADIUS) * Math.PI) * c * 4.2;
        }
      }
      const prevV = st.v, prevY = st.y;
      st.v += (targetV - st.v) * ease;
      st.y += (targetY - st.y) * ease;
      if (Math.abs(targetV - st.v) > 0.002 || Math.abs(targetY - st.y) > 0.02) moving = true;
      else { st.v = targetV; st.y = targetY; }
      if (st.v !== prevV || st.y !== prevY || st.dirty) {
        applyDockVars(st.el, st.v, st.y);
        st.dirty = st.v !== 0 || st.y !== 0;
      }
    }
    syncDockHighlights();

    if (moving) dockRaf = requestAnimationFrame(tickDock);
    else dockRaf = 0;
  }
  function startDockLoop() {
    if (dockRaf || reduceMotion) return;
    dockLast = performance.now();
    dockRaf = requestAnimationFrame(tickDock);
  }
  sbIn.addEventListener("pointerenter", () => { dockMetricsDirty = true; }, { passive: true });
  sbIn.addEventListener("pointermove", e => {
    if (reduceMotion || opticsState.doc || e.pointerType === "touch" || isSbOpen()) return;
    dockPointerY = e.clientY;
    startDockLoop();
  }, { passive: true });
  sbIn.addEventListener("pointerleave", () => resetDock(false));
  sbIn.addEventListener("scroll", () => { dockMetricsDirty = true; if (dockPointerY !== null) startDockLoop(); }, { passive: true });
  window.addEventListener("resize", () => { dockMetricsDirty = true; }, { passive: true });
  sbItems.forEach(it => it.addEventListener("click", () => { if (it.dataset.toggle !== undefined) { if (!isSbOpen()) { setSbOpen(true); return; } it.classList.toggle("shut"); dsTree.classList.toggle("shut"); followHighlights(400); } else if (it.dataset.page) { goPage(it.dataset.page, it.dataset.filter ? { filter: it.dataset.filter } : {}); if (isSbOpen()) setTimeout(() => setSbOpen(false), 300); } }));
  $("#sbSearch").addEventListener("click", () => { if (!isSbOpen()) { setSbOpen(true); setTimeout(() => sbQ.focus(), 320); } else sbQ.focus(); });
  sbQ.addEventListener("input", () => { const q = sbQ.value.trim().toLowerCase(); sbItems.forEach(it => { const hay = `${it.textContent} ${it.dataset.search || ""}`.toLowerCase(); it.hidden = !!q && !hay.includes(q); }); dsTree.style.display = q ? "none" : ""; followHighlights(80); });

  /* =========================================================================
     7B. LINUX ZSH POWERLINE TERMINAL COMMAND PALETTE (Option 2)
         - Real live counts from sample_traffic.csv (updates with threshold T)
         - Supports flag:/svc:/proto: filters, direct row # lookup, and :commands
         - Full keyboard UX: Ctrl+K, Up/Down, Tab autocomplete, Enter, Esc
     ========================================================================= */
  const cmdShell = $("#cmdShell"), globalQ = $("#globalQ"), cmdKbd = $("#cmdKbd"), cmdList = $("#cmdList"), cmdStat = $("#cmdStat");
  let cmdItems = [], cmdIdx = 0;

  function countMatches(pred) {
    let total = 0, atk = 0;
    for (let i = 0; i < DATA.length; i++) {
      if (pred(DATA[i])) { total++; if (isAtk(DATA[i])) atk++; }
    }
    return { total, atk };
  }

  function jumpFilter(q, filterMode = "all") {
    connQuery = q.toLowerCase();
    $("#connQ").value = q;
    closeCmd();
    goPage("connections", { filter: filterMode, force: true });
  }

  function buildCmdItems(raw) {
    const q = raw.trim();
    const ql = q.toLowerCase();
    const rej = countMatches(d => d.flag === "REJ");
    const priv = countMatches(d => d.service === "private");
    const icmp = countMatches(d => d.proto === "icmp");
    const s0 = countMatches(d => d.flag === "S0");
    const rstr = countMatches(d => d.flag === "RSTR");
    const http = countMatches(d => d.service === "http");
    const allAtk = countMatches(d => isAtk(d));

    const fmtMatch = m => ({ total: m.total.toLocaleString("en-US"), atk: m.atk.toLocaleString("en-US") });
    const catalog = [
      { key: "flag:REJ", fill: "REJ", desc: t("cmd.descRej"), badge: t("cmd.badgeRowsAtk", fmtMatch(rej)), cls: rej.atk ? "atk" : "ok", run: () => jumpFilter("REJ") },
      { key: "svc:private", fill: "private", desc: t("cmd.descPriv"), badge: t("cmd.badgeRowsAtk", fmtMatch(priv)), cls: priv.atk ? "atk" : "ok", run: () => jumpFilter("private") },
      { key: "proto:icmp", fill: "icmp", desc: t("cmd.descIcmp"), badge: t("cmd.badgeRowsAtk", fmtMatch(icmp)), cls: "cyn", run: () => jumpFilter("icmp") },
      { key: ":model", fill: ":model", desc: t("cmd.descModel"), badge: t("cmd.badgeTestAcc"), cls: "ok", kw: "model lab โมเดล", run: () => { closeCmd(); goPage("model"); } },
      { key: ":lang", fill: ":lang", desc: t("cmd.descLang"), badge: currentLang === "th" ? "EN" : "ไทย", cls: "cyn", kw: "lang language thai english ภาษา ไทย อังกฤษ", run: () => { closeCmd(); setLang(currentLang === "th" ? "en" : "th"); } },
      { key: "flag:S0", fill: "S0", desc: t("cmd.descS0"), badge: t("cmd.badgeRowsAtk", fmtMatch(s0)), cls: s0.atk ? "atk" : "ok", run: () => jumpFilter("S0") },
      { key: "flag:RSTR", fill: "RSTR", desc: t("cmd.descRstr"), badge: t("cmd.badgeRowsAtk", fmtMatch(rstr)), cls: rstr.atk ? "atk" : "ok", run: () => jumpFilter("RSTR") },
      { key: "svc:http", fill: "http", desc: t("cmd.descHttp"), badge: t("cmd.badgeRowsAtk", fmtMatch(http)), cls: "cyn", run: () => jumpFilter("http") },
      { key: ":attacks", fill: ":attacks", desc: t("cmd.descAttacks"), badge: t("cmd.badgeFlagged", fmtMatch(allAtk)), cls: "atk", kw: "attacks alerts โจมตี แจ้งเตือน", run: () => jumpFilter("", "atk") },
      { key: ":overview", fill: ":overview", desc: t("cmd.descOverview"), badge: t("cmd.badgeFlows", { n: DATA.length.toLocaleString("en-US") }), cls: "ok", kw: "overview ภาพรวม", run: () => { closeCmd(); goPage("overview"); } },
      { key: ":optics", fill: ":optics", desc: t("cmd.descOptics"), badge: `IOR ${opticsState.ior.toFixed(2)}`, cls: "cyn", kw: "optics settings ตั้งค่า", run: () => { closeCmd(); goPage("optics"); } },
      { key: ":scan", fill: ":scan", desc: t("cmd.descScan"), badge: "sample_traffic.csv", cls: "ok", kw: "scan sample สแกน ตัวอย่าง", run: () => { closeCmd(); goPage("overview"); runSampleScan(); } },
      { key: ":photons", fill: ":photons", desc: t("cmd.descPhotons"), badge: t("cmd.badgeOpt1"), cls: "cyn", run: () => { closeCmd(); goPage("model"); setArchStyle("photons"); } },
      { key: ":wavefront", fill: ":wavefront", desc: t("cmd.descWavefront"), badge: t("cmd.badgeOpt3"), cls: "ok", run: () => { closeCmd(); goPage("model"); setArchStyle("wavefront"); } },
      { key: ":doc", fill: ":doc", desc: opticsState.doc ? t("cmd.descDocToGlass") : t("cmd.descDocToDoc"), badge: opticsState.doc ? t("cmd.badgeGlass") : t("cmd.badgeDoc"), cls: "ok", kw: "doc paper glass เอกสาร กระจก", run: () => { closeCmd(); setDocMode(!opticsState.doc); } },
      { key: ":topnav", fill: ":topnav", desc: t("cmd.descTopNav"), badge: t("cmd.badgeTopBar"), cls: "cyn", run: () => { closeCmd(); setDocNav("top"); if (!opticsState.doc) setDocMode(true); } },
      { key: ":leftnav", fill: ":leftnav", desc: t("cmd.descLeftNav"), badge: t("cmd.badgeLeftSb"), cls: "cyn", run: () => { closeCmd(); setDocNav("left"); if (!opticsState.doc) setDocMode(true); } },
      { key: ":theme", fill: ":theme", desc: opticsState.doc ? t("cmd.descThemeDoc") : t("cmd.descThemeGlass"), badge: opticsState.light ? t("cmd.badgeDark") : t("cmd.badgeLight"), cls: "cyn", kw: "theme dark light มืด สว่าง โทนสี", run: () => { closeCmd(); setLightMode(!opticsState.light); } },
      { key: ":reset", fill: ":reset", desc: t("cmd.descReset"), badge: t("cmd.badgeDefaults"), cls: "cyn", kw: "reset default รีเซ็ต ค่าเริ่มต้น", run: () => { closeCmd(); resetSettingsToDefault(); } }
    ];

    if (!ql) return catalog.slice(0, 6);

    const out = [];
    const rm = ql.match(/^(?:row[:#]?|#)?(\d{1,6})$/);
    if (rm) {
      const rn = +rm[1];
      const rowObj = DATA.find(d => d.row === rn);
      if (rowObj) {
        const a = isAtk(rowObj);
        out.push({
          key: `row:#${rowObj.row}`,
          fill: `#${rowObj.row}`,
          desc: t("cmd.rowInspect", { proto: rowObj.proto, service: rowObj.service, flag: rowObj.flag }),
          badge: `${pctStr(rowObj.p)} ${a ? t("tbl.verdictAtk") : t("tbl.verdictNor")}`,
          cls: a ? "atk" : "ok",
          run: () => { closeCmd(); openInspector(rowObj.row); }
        });
      }
    }

    const cleanQ = ql.replace(/^(flag|svc|service|proto):/, "");
    catalog.forEach(item => {
      const hay = `${item.key} ${item.fill} ${item.desc} ${item.kw || ""}`.toLowerCase();
      if (hay.includes(ql) || (cleanQ && hay.includes(cleanQ))) out.push(item);
    });

    if (!ql.startsWith(":")) {
      const live = countMatches(d => matchesConnectionQuery(d, cleanQ));
      const alreadyExact = out.some(x => x.fill.toLowerCase() === cleanQ);
      if (!alreadyExact) {
        out.unshift({
          key: t("cmd.filterKey", { q }),
          fill: q,
          desc: live.total ? t("cmd.filterMatch") : t("cmd.filterNone", { file: activeFile }),
          badge: live.total
            ? t("cmd.badgeRowsAtk", { total: live.total.toLocaleString("en-US"), atk: live.atk.toLocaleString("en-US") })
            : t("cmd.badgeZero"),
          cls: live.atk ? "atk" : (live.total ? "ok" : "cyn"),
          run: () => jumpFilter(cleanQ || q)
        });
      }
    }
    return out.slice(0, 6);
  }

  function renderCmdPalette() {
    cmdItems = buildCmdItems(globalQ.value);
    if (cmdIdx >= cmdItems.length) cmdIdx = 0;
    cmdStat.textContent = t("cmd.stat", { file: activeFile, n: DATA.length.toLocaleString("en-US"), t: T.toFixed(2) });
    cmdList.innerHTML = cmdItems.length
      ? cmdItems.map((it, i) => `<button type="button" class="cmd-it${i === cmdIdx ? " on" : ""}" role="option" aria-selected="${i === cmdIdx}" data-ci="${i}"><span class="ci-p">&#10095;</span><span class="ci-k">${escHtml(it.key)}</span><span class="ci-d">${escHtml(it.desc)}</span><span class="ci-b ${it.cls}">${escHtml(it.badge)}</span></button>`).join("")
      : `<div class="cmd-it"><span class="ci-d">${escHtml(t("cmd.empty"))}</span></div>`;
  }

  function openCmd() {
    cmdIdx = 0;
    renderCmdPalette();
    cmdShell.classList.add("open");
    globalQ.setAttribute("aria-expanded", "true");
    cmdKbd.textContent = "ESC";
  }

  function closeCmd() {
    cmdShell.classList.remove("open");
    globalQ.setAttribute("aria-expanded", "false");
    cmdKbd.textContent = "^K";
    globalQ.value = "";
    globalQ.blur();
  }

  cmdKbd.addEventListener("mousedown", e => {
    if (cmdShell.classList.contains("open")) { e.preventDefault(); closeCmd(); }
  });
  globalQ.addEventListener("focus", openCmd);
  globalQ.addEventListener("input", () => { cmdIdx = 0; renderCmdPalette(); });
  globalQ.addEventListener("keydown", e => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (cmdItems.length) { cmdIdx = (cmdIdx + 1) % cmdItems.length; renderCmdPalette(); }
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      if (cmdItems.length) { cmdIdx = (cmdIdx - 1 + cmdItems.length) % cmdItems.length; renderCmdPalette(); }
    } else if (e.key === "Tab") {
      if (cmdItems[cmdIdx]) { e.preventDefault(); globalQ.value = cmdItems[cmdIdx].fill; cmdIdx = 0; renderCmdPalette(); }
    } else if (e.key === "Enter") {
      e.preventDefault();
      if (cmdItems[cmdIdx]) cmdItems[cmdIdx].run();
      else if (globalQ.value.trim()) jumpFilter(globalQ.value.trim());
    } else if (e.key === "Escape") {
      e.preventDefault();
      closeCmd();
    }
  });
  cmdList.addEventListener("pointerover", e => {
    const b = e.target.closest(".cmd-it[data-ci]");
    if (!b) return;
    const i = +b.dataset.ci;
    if (i !== cmdIdx) { cmdIdx = i; $$(".cmd-it", cmdList).forEach((el, idx) => { el.classList.toggle("on", idx === cmdIdx); el.setAttribute("aria-selected", idx === cmdIdx); }); }
  });
  cmdList.addEventListener("mousedown", e => {
    const b = e.target.closest(".cmd-it[data-ci]");
    if (!b) return;
    e.preventDefault();
    const it = cmdItems[+b.dataset.ci];
    if (it) it.run();
  });
  document.addEventListener("mousedown", e => {
    if (cmdShell.classList.contains("open") && !cmdShell.contains(e.target)) {
      cmdShell.classList.remove("open");
      globalQ.setAttribute("aria-expanded", "false");
      cmdKbd.textContent = "^K";
      syncCmdGhost();
    }
  });
  document.addEventListener("keydown", e => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); globalQ.focus(); globalQ.select(); }
    if (e.key === "Escape") { closeUploadMenu(); if (cmdShell.classList.contains("open")) closeCmd(); closeAllDrawers(); if (isSbOpen()) setSbOpen(false); }
  });

  // Animated terminal typewriter placeholder with blinking block cursor
  const cmdGhost = $("#cmdGhost"), cmdType = $("#cmdType");
  const cmdPhrases = [
    "flag:REJ",
    "svc:private",
    "proto:icmp",
    ":model",
    ":lang",
    "row:#18",
    ":wavefront",
    ":scan"
  ];
  let ctIdx = 0, ctChar = 0, ctDel = false, ctTimer = 0;

  function syncCmdGhost(resetType) {
    const busy = document.activeElement === globalQ || globalQ.value.length > 0;
    cmdGhost.classList.toggle("hide", busy);
    if ((busy || opticsState.doc || reduceMotion) && ctTimer) { clearTimeout(ctTimer); ctTimer = 0; }
    if (opticsState.doc) { cmdType.textContent = t("cmd.docGhost"); return; }
    if (resetType === true) { ctChar = 0; ctDel = false; cmdType.textContent = ""; }
    if (reduceMotion) { cmdType.textContent = t("cmd.rmGhost"); return; }
    if (!busy && !ctTimer) ctTimer = setTimeout(stepCmdType, resetType === true ? 120 : 420);
  }

  function stepCmdType() {
    ctTimer = 0;
    if (opticsState.doc) { cmdType.textContent = t("cmd.docGhost"); return; }
    if (reduceMotion) { cmdType.textContent = t("cmd.rmGhost"); return; }
    if (document.hidden || document.activeElement === globalQ || globalQ.value.length > 0) return;

    const target = cmdPhrases[ctIdx];
    if (!ctDel) {
      ctChar = Math.min(target.length, ctChar + 1);
      cmdType.textContent = target.slice(0, ctChar);
      if (ctChar >= target.length) {
        ctDel = true;
        ctTimer = setTimeout(stepCmdType, 1650);
      } else {
        ctTimer = setTimeout(stepCmdType, 58 + Math.random() * 44);
      }
    } else {
      ctChar = Math.max(0, ctChar - 1);
      cmdType.textContent = target.slice(0, ctChar);
      if (ctChar === 0) {
        ctDel = false;
        ctIdx = (ctIdx + 1) % cmdPhrases.length;
        ctTimer = setTimeout(stepCmdType, 340);
      } else {
        ctTimer = setTimeout(stepCmdType, 28 + Math.random() * 18);
      }
    }
  }

  globalQ.addEventListener("focus", syncCmdGhost);
  globalQ.addEventListener("blur", () => setTimeout(syncCmdGhost, 30));
  globalQ.addEventListener("input", syncCmdGhost);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      if (ctTimer) { clearTimeout(ctTimer); ctTimer = 0; }
    } else {
      syncCmdGhost();
    }
  });
  if (reduceMotion) cmdType.textContent = t("cmd.rmGhost");
  else ctTimer = setTimeout(stepCmdType, 500);

  /* =========================================================================
     8. BOOT (Consolidated Single-Pass Initial Render + Lazy Hidden Pages)
     ========================================================================= */
  let startInDoc = false, savedNav = "left", savedPaper = "warm";
  try {
    startInDoc = localStorage.getItem("nids-doc-style") === "1";
    savedNav = localStorage.getItem("nids-doc-nav") === "top" ? "top" : "left";
    savedPaper = localStorage.getItem("nids-doc-paper") === "white" ? "white" : "warm";
  } catch (e) { }
  setDocNav(savedNav, { silent: true, boot: true });
  setDocPaper(savedPaper, { silent: true, boot: true });
  if (startInDoc) {
    setDocMode(true, { silent: true, boot: true, forceLight: savedDocIsLight() });
  } else {
    ensureWebGL();
  }
  syncThresholdUI(0.50);
  setLang(currentLang, { silent: true, boot: true });
  renderOverview(!opticsState.doc);
  renderAttackGuides();
  syncDocNav();
  placeAllSegs();

  hlA.classList.add("sync"); placeHl(hlA, boxOf(activeItem)); hlA.style.opacity = 1;
  requestAnimationFrame(() => hlA.classList.remove("sync"));

  let resizeRaf = 0;
  const runSettle = (fromFonts = false) => {
    placeAllSegs();
    if (currentPage === "overview") {
      const barsSvg = $("#bars");
      const curW = barsSvg ? Math.max(300, Math.round(barsSvg.getBoundingClientRect().width) || 0) : 0;
      if (!fromFonts || !barsSvg || !barsSvg._geom || barsSvg._geom.W !== curW) {
        drawBars(false);
      }
    } else {
      pageDirty.overview = true;
    }
    if (currentPage === "model") archState.sizeDirty = true;
    followHighlights(80);
    if (webglApi && webglApi.invalidate) webglApi.invalidate({ canvas: true, styles: true, trackMs: 120 });
  };
  const scheduleResizeSettle = () => {
    if (resizeRaf) return;
    resizeRaf = requestAnimationFrame(() => { resizeRaf = 0; runSettle(false); });
  };
  (document.fonts && document.fonts.ready ? document.fonts.ready : Promise.resolve()).then(() => runSettle(true));
  window.addEventListener("resize", scheduleResizeSettle, { passive: true });

  // When served by Flask, sync initial sample predictions and Colab experiments live
  if (location.protocol !== "file:") {
    const bootGen = datasetGen;
    fetch("/api/sample")
      .then(r => r.ok ? r.json() : null)
      .then(data => {
        if (data && data.ok && Array.isArray(data.rows) && datasetGen === bootGen) {
          applyDataset(data.filename || "sample_traffic.csv", data.rows, false);
        }
      })
      .catch(() => { });
    fetch("/api/experiments")
      .then(r => r.ok ? r.json() : null)
      .then(data => {
        if (data && data.ok && Array.isArray(data.experiments) && data.experiments.length) {
          EXPERIMENTS = data.experiments;
          if (currentPage === "model") renderExperiments(false);
          else pageDirty.modelExp = true;
        }
      })
      .catch(() => { });
  }
})();
