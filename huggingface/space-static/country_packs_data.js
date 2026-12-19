// Generated from rules/countries/*.json
export const COUNTRY_PACKS = [
  {
    "country_code": "AE",
    "country_name": "United Arab Emirates",
    "languages": [
      "ar",
      "en"
    ],
    "official_domains": [
      "u.ae",
      "uaepass.ae",
      "dubaipolice.gov.ae",
      "emiratespost.ae",
      "salik.ae"
    ],
    "payment_systems": [
      "Aani",
      "Apple Pay",
      "PayBy"
    ],
    "local_brands": [
      "UAE PASS",
      "Salik",
      "Emirates Post",
      "Dubai Police",
      "CBUAE"
    ],
    "reporting_resources": [
      {
        "name": "Dubai Police eCrime / Abu Dhabi Aman",
        "contact": "https://ecrime.ae/",
        "url": "https://ecrime.ae/"
      }
    ],
    "localized_warnings": {
      "en": "Never share UAE PASS approvals or Emirates ID OTPs over phone calls claiming to update bank KYC."
    },
    "scam_rules": [
      {
        "id": "ae_uaepass_salik_emiratespost_scam",
        "category": "impersonation",
        "severity": "high",
        "weight": 0.68,
        "title": "UAE PASS / Salik / Emirates Post / Central Bank impersonation",
        "explanation": "Fake Emirates ID / UAE PASS KYC expiry or Salik toll/Emirates Post fee links.",
        "recommended_action": "Verify UAE PASS notifications only inside the official UAE PASS app and never approve unknown logins.",
        "patterns": [
          "\\b(?:uae\\s+pass\\s+(?:suspended|approve\\s+now)|salik\\s+fine\\s+link|emirates\\s+post\\s+customs\\s+fee|emirates\\s+id\\s+kyc\\s+freeze)\\b"
        ]
      }
    ],
    "benign_test_cases": [
      "UAE government services portal is available at u.ae."
    ]
  },
  {
    "country_code": "AU",
    "country_name": "Australia",
    "languages": [
      "en"
    ],
    "official_domains": [
      "gov.au",
      "my.gov.au",
      "ato.gov.au",
      "auspost.com.au",
      "scamwatch.gov.au"
    ],
    "payment_systems": [
      "PayID",
      "Osko",
      "BPAY"
    ],
    "local_brands": [
      "myGov",
      "ATO",
      "AusPost",
      "Linkt",
      "Centrelink",
      "PayID"
    ],
    "reporting_resources": [
      {
        "name": "Scamwatch (ACCC)",
        "contact": "https://www.scamwatch.gov.au/",
        "url": "https://www.scamwatch.gov.au/"
      }
    ],
    "localized_warnings": {
      "en": "Never pay a marketplace 'PayID business upgrade fee'—PayID upgrades do not exist."
    },
    "scam_rules": [
      {
        "id": "au_mygov_linkt_payid_scam",
        "category": "impersonation",
        "severity": "high",
        "weight": 0.68,
        "title": "Australia myGov / Linkt / PayID marketplace upgrade scam",
        "explanation": "Fake Linkt toll balances, myGov tax notices, or PayID buyer 'business account upgrade' fee traps.",
        "recommended_action": "Use my.gov.au directly and ignore any request for a PayID 'business upgrade fee'.",
        "patterns": [
          "\\b(?:mygov\\s+(?:message|tax\\s+refund)\\s+link|linkt\\s+(?:unpaid|overdue)\\s+toll|payid\\s+business\\s+(?:upgrade|limit)\\s+fee|upgrade\\s+payid\\s+to\\s+business.{0,25}\\bfee\\b)\\b"
        ]
      }
    ],
    "benign_test_cases": [
      "You have a new message inside your official my.gov.au inbox."
    ]
  },
  {
    "country_code": "BR",
    "country_name": "Brazil & Latin America",
    "languages": [
      "pt",
      "es"
    ],
    "official_domains": [
      "gov.br",
      "bcb.gov.br",
      "correios.com.br",
      "cert.br"
    ],
    "payment_systems": [
      "Pix",
      "Boleto",
      "SPEI"
    ],
    "local_brands": [
      "Receita Federal",
      "Correios",
      "Pix",
      "Nubank",
      "Mercado Livre"
    ],
    "reporting_resources": [
      {
        "name": "CERT.br / Gov.br",
        "contact": "https://www.cert.br/",
        "url": "https://www.cert.br/"
      }
    ],
    "localized_warnings": {
      "pt": "Desconfie do golpe do Pix errado ou taxas alfandegárias dos Correios fora do portal oficial correios.com.br."
    },
    "scam_rules": [
      {
        "id": "br_pix_receita_correios_scam",
        "category": "financial_fraud",
        "severity": "high",
        "weight": 0.68,
        "title": "Brazil Pix MED / Receita Federal CPF / Correios customs scam",
        "explanation": "Fake Pix error refund requests (MED abuse), CPF suspension threats, or fake Correios tax links.",
        "recommended_action": "For mistaken Pix receipts, only use your bank's official Pix Devolução feature—never transfer to a third party.",
        "patterns": [
          "\\b(?:pix\\s+(?:errado|devolu[çc][ãa]o)\\s+para\\s+outra\\s+chave|cpf\\s+(?:suspenso|irregular)\\s+receita|taxa\\s+correios\\s+encomenda\\s+retida|receita\\s+federal.{0,65}pix)\\b"
        ]
      }
    ],
    "benign_test_cases": [
      "Acesse serviços federais com segurança em gov.br."
    ]
  },
  {
    "country_code": "CA",
    "country_name": "Canada",
    "languages": [
      "en",
      "fr"
    ],
    "official_domains": [
      "canada.ca",
      "canadapost-postescanada.ca",
      "antifraudcentre-centreantifraude.ca"
    ],
    "payment_systems": [
      "Interac e-Transfer",
      "EFT"
    ],
    "local_brands": [
      "CRA",
      "Canada Post",
      "Service Canada",
      "Interac",
      "Hydro One"
    ],
    "reporting_resources": [
      {
        "name": "Canadian Anti-Fraud Centre",
        "contact": "1-888-495-8501",
        "url": "https://antifraudcentre-centreantifraude.ca/"
      }
    ],
    "localized_warnings": {
      "en": "The CRA never accepts Interac e-Transfer, gift cards, or cryptocurrency.",
      "fr": "L'ARC n'accepte jamais les virements Interac, cartes-cadeaux ou cryptomonnaies."
    },
    "scam_rules": [
      {
        "id": "ca_cra_interac_refund_scam",
        "category": "impersonation",
        "severity": "high",
        "weight": 0.66,
        "title": "Canada CRA / Interac e-Transfer phishing lure",
        "explanation": "Fake CRA benefit deposits or Interac e-Transfer spoof links harvesting Canadian bank logins.",
        "recommended_action": "Verify Interac deposits only inside your bank's official mobile app.",
        "patterns": [
          "\\b(?:cra\\s+benefit\\s+deposit|interac\\s+e-transfer\\s+(?:expired|blocked)|service\\s+canada\\s+sin\\s+suspended)\\b"
        ]
      }
    ],
    "benign_test_cases": [
      "CRA My Account tax slips are accessible on canada.ca."
    ]
  },
  {
    "country_code": "EU",
    "country_name": "European Union",
    "languages": [
      "de",
      "fr",
      "es",
      "pt",
      "en"
    ],
    "official_domains": [
      "europa.eu",
      "europol.europa.eu",
      "dhl.com",
      "dhl.de",
      "laposte.fr",
      "correos.es"
    ],
    "payment_systems": [
      "SEPA",
      "SEPA Instant",
      "Bizum",
      "iDEAL",
      "Wero"
    ],
    "local_brands": [
      "DHL",
      "La Poste",
      "Correos",
      "Europol",
      "SEPA"
    ],
    "reporting_resources": [
      {
        "name": "Europol Cybercrime Reporting Links",
        "contact": "National Police / CERT",
        "url": "https://www.europol.europa.eu/report-a-crime"
      }
    ],
    "localized_warnings": {
      "en": "Europol never emails arrest warrants or fines demanding SEPA instant transfers to unfamiliar IBANs."
    },
    "scam_rules": [
      {
        "id": "eu_sepa_europol_customs_scam",
        "category": "impersonation",
        "severity": "high",
        "weight": 0.66,
        "title": "EU Europol warrant / SEPA instant IBAN redirection lure",
        "explanation": "Fake Europol cyber-brigade extortion notices or urgent SEPA instant IBAN changes.",
        "recommended_action": "Verify IBAN changes by voice call and ignore threatening 'Europol judicial' emails.",
        "patterns": [
          "\\b(?:europol\\s+(?:arrest|judicial\\s+summons|cyber\\s+brigade)|sepa\\s+instant\\s+to\\s+updated\\s+iban)\\b"
        ]
      }
    ],
    "benign_test_cases": [
      "Monthly SEPA direct debit statement received from utility provider."
    ]
  },
  {
    "country_code": "ID",
    "country_name": "Indonesia",
    "languages": [
      "id"
    ],
    "official_domains": [
      "go.id",
      "ojk.go.id",
      "kominfo.go.id",
      "cekrekening.id",
      "bri.co.id",
      "bca.co.id"
    ],
    "payment_systems": [
      "QRIS",
      "DANA",
      "OVO",
      "GoPay",
      "BI-FAST"
    ],
    "local_brands": [
      "BRI",
      "BCA",
      "Mandiri",
      "DANA",
      "JNE",
      "OJK"
    ],
    "reporting_resources": [
      {
        "name": "CekRekening / AduanKonten",
        "contact": "https://cekrekening.id/",
        "url": "https://cekrekening.id/"
      }
    ],
    "localized_warnings": {
      "id": "Jangan pernah mengunduh file .APK dari WhatsApp kurir paket atau mengklik link perubahan tarif bank."
    },
    "scam_rules": [
      {
        "id": "id_kurir_apk_tarif_bank_scam",
        "category": "phishing",
        "severity": "critical",
        "weight": 0.76,
        "title": "Indonesia courier .APK / bank tariff-change WhatsApp scam",
        "explanation": "Fake courier '.APK' photos/undangan files or fake BRI/BCA transfer-tariff change links sent over WhatsApp.",
        "recommended_action": "NEVER install .APK files sent over WhatsApp and verify bank fee notices only via official bank apps.",
        "patterns": [
          "\\b(?:lihat\\s+foto\\s+paket\\.apk|undangan\\s+pernikahan\\.apk|perubahan\\s+tarif\\s+transfer\\s+bank|kartu\\s+kredit\\s+diblokir)\\b"
        ]
      }
    ],
    "benign_test_cases": [
      "Verifikasi informasi perbankan resmi Indonesia melalui ojk.go.id."
    ]
  },
  {
    "country_code": "IN",
    "country_name": "India",
    "languages": [
      "hi",
      "hi-Latn",
      "en",
      "bn",
      "pa"
    ],
    "official_domains": [
      "gov.in",
      "nic.in",
      "uidai.gov.in",
      "rbi.org.in",
      "npci.org.in",
      "cybercrime.gov.in",
      "sbi.co.in"
    ],
    "payment_systems": [
      "UPI",
      "PhonePe",
      "Google Pay",
      "Paytm",
      "BHIM",
      "IMPS"
    ],
    "local_brands": [
      "Aadhaar",
      "UIDAI",
      "TRAI",
      "RBI",
      "SBI",
      "HDFC",
      "ICICI",
      "India Post"
    ],
    "reporting_resources": [
      {
        "name": "National Cyber Crime Reporting Portal",
        "contact": "1930",
        "url": "https://cybercrime.gov.in/"
      }
    ],
    "localized_warnings": {
      "en": "Remember: entering a UPI PIN sends money—you never need a UPI PIN or QR scan to receive funds.",
      "hi": "UPI पिन केवल पैसे भेजने के लिए होता है, पैसे प्राप्त करने के लिए कभी OTP या पिन न डालें।",
      "hi-Latn": "Paise receive karne ke liye kabhi UPI PIN ya QR scan ki zaroorat nahi hoti."
    },
    "scam_rules": [
      {
        "id": "in_upi_kyc_trai_digital_arrest",
        "category": "impersonation",
        "severity": "critical",
        "weight": 0.74,
        "title": "India UPI / KYC / TRAI disconnection / 'digital arrest' scam",
        "explanation": "Fake TRAI/CBI 'digital arrest' threats or KYC/electricity disconnection messages urging immediate UPI PIN or remote-app installation.",
        "recommended_action": "Indian law enforcement never conducts 'digital arrests' over video calls. Report to cybercrime.gov.in or dial 1930.",
        "patterns": [
          "\\b(?:digital\\s+arrest|trai\\s+notice|aadhaar\\s+pan\\s+kyc|sim\\s+disconnect(?:ion)?\\s+within\\s+2\\s+hours)\\b",
          "\\b(?:enter\\s+upi\\s+pin\\s+to\\s+receive|scan\\s+qr\\s+to\\s+receive\\s+cashback|paytm\\s+kyc\\s+suspend)\\b"
        ]
      }
    ],
    "benign_test_cases": [
      "Your SBI savings statement for November is ready in the YONO app. Never share your OTP with anyone."
    ]
  },
  {
    "country_code": "NG",
    "country_name": "Nigeria & West Africa",
    "languages": [
      "en"
    ],
    "official_domains": [
      "cbn.gov.ng",
      "nimc.gov.ng",
      "efcc.gov.ng",
      "cert.gov.ng"
    ],
    "payment_systems": [
      "NIBSS",
      "OPay",
      "PalmPay",
      "Kuda",
      "M-Pesa"
    ],
    "local_brands": [
      "CBN",
      "BVN",
      "NIN",
      "OPay",
      "EFCC"
    ],
    "reporting_resources": [
      {
        "name": "ngCERT / EFCC Eagle Eye",
        "contact": "https://cert.gov.ng/",
        "url": "https://cert.gov.ng/"
      }
    ],
    "localized_warnings": {
      "en": "The Central Bank (CBN) will never ask for your BVN, ATM card PIN, or OTP over phone or SMS."
    },
    "scam_rules": [
      {
        "id": "ng_bvn_nin_cbn_scam",
        "category": "impersonation",
        "severity": "high",
        "weight": 0.68,
        "title": "BVN / NIN linkage or Central Bank grant advance-fee lure",
        "explanation": "Requests for BVN, ATM PIN, OTP, or activation fees to claim CBN grants or prevent account suspension.",
        "recommended_action": "Never enter your BVN, NIN, or card PIN into third-party links.",
        "patterns": [
          "\\b(?:bvn\\s+(?:suspended|blocked|update)|cbn\\s+(?:grant|empowerment|bvn).{0,35}(?:activation|clearance)\\s+fee|send\\s+your\\s+opay\\s+otp)\\b"
        ]
      }
    ],
    "benign_test_cases": [
      "Official cybersecurity advisories for Nigeria are published at cert.gov.ng."
    ]
  },
  {
    "country_code": "PK",
    "country_name": "Pakistan",
    "languages": [
      "ur",
      "ur-Latn",
      "en",
      "pa"
    ],
    "official_domains": [
      "gov.pk",
      "nadra.gov.pk",
      "fbr.gov.pk",
      "bisp.gov.pk",
      "pta.gov.pk",
      "sbp.org.pk",
      "easypaisa.com.pk",
      "jazzcash.com.pk"
    ],
    "payment_systems": [
      "Easypaisa",
      "JazzCash",
      "Raast",
      "SadaPay",
      "NayaPay",
      "IBFT"
    ],
    "local_brands": [
      "NADRA",
      "BISP",
      "Benazir Income Support",
      "FBR",
      "PTA",
      "Jeeto Pakistan",
      "Easypaisa",
      "JazzCash"
    ],
    "reporting_resources": [
      {
        "name": "NCCIA / FIA Cyber Crime Helpline",
        "contact": "1991",
        "url": "https://complaint.fia.gov.pk/"
      }
    ],
    "localized_warnings": {
      "en": "Never share Easypaisa/JazzCash MPIN or OTP codes. Verify BISP or PTA alerts only on official .gov.pk portals.",
      "ur": "ایزی پیسہ/جاز کیش پن یا OTP کبھی شیئر نہ کریں۔ صرف سرکاری .gov.pk پورٹل سے تصدیق کریں۔",
      "ur-Latn": "Apna Easypaisa ya JazzCash MPIN aur OTP kisi ko na batayein; sirf official .gov.pk par check karein."
    },
    "scam_rules": [
      {
        "id": "pk_bisp_easypaisa_imdad_scam",
        "category": "impersonation",
        "severity": "high",
        "weight": 0.68,
        "title": "Pakistan BISP / Jeeto / Easypaisa-JazzCash PIN scam",
        "explanation": "Claims of Benazir Income Support (BISP) cash grants, Jeeto prizes, or PTA SIM blocking requesting wallet PIN/OTP or processing fees.",
        "recommended_action": "Official BISP messages only arrive from 8171 and never ask for processing fees or wallet MPINs.",
        "patterns": [
          "\\b(?:bisp|benazir\\s+income|8171|ehsaas\\s+program|jeeto\\s+pakistan)\\b.{0,65}\\b(?:registration\\s+fee|processing\\s+fee|easypaisa|jazzcash|otp|pin|batao|bhejein)\\b",
          "\\b(?:easypaisa|jazzcash|raast)\\s+(?:account\\s+)?(?:block|band|verify)\\b.{0,45}\\b(?:mpin|otp|code|karwayein)\\b"
        ]
      }
    ],
    "benign_test_cases": [
      "Your Raast salary transfer of PKR 25,000 has been credited. For official info visit sbp.org.pk."
    ]
  },
  {
    "country_code": "SA",
    "country_name": "Saudi Arabia",
    "languages": [
      "ar",
      "en"
    ],
    "official_domains": [
      "my.gov.sa",
      "absher.sa",
      "sama.gov.sa",
      "nca.gov.sa",
      "splonline.com.sa"
    ],
    "payment_systems": [
      "Mada",
      "STC Pay",
      "SADAD",
      "Sarie"
    ],
    "local_brands": [
      "Absher",
      "STC Pay",
      "SPL",
      "SAMA",
      "Mada"
    ],
    "reporting_resources": [
      {
        "name": "Absher / Kulluna Amn / 1909",
        "contact": "1909 / 330330",
        "url": "https://www.absher.sa/"
      }
    ],
    "localized_warnings": {
      "ar": "لا تشارك رمز نفاذ أو أبشر أو STC Pay مع أي متصل يدعي أنه من البنك أو البريد."
    },
    "scam_rules": [
      {
        "id": "sa_absher_nafaz_stcpay_scam",
        "category": "impersonation",
        "severity": "high",
        "weight": 0.68,
        "title": "Saudi Absher / Nafath / STC Pay / SPL phishing lure",
        "explanation": "Requests for Nafath approval, Absher OTP, or SADAD/SPL fee links outside official .sa domains.",
        "recommended_action": "Never approve unexpected Nafath requests or pay SPL delivery fees on non-.sa domains.",
        "patterns": [
          "(?:تحديث\\s+بيانات\\s+أبشر|رمز\\s+نفاذ|رسوم\\s+البريد\\s+السعودي|ايقاف\\s+بطاقة\\s+مدى)",
          "\\b(?:absher\\s+account\\s+suspended|nafath\\s+verification\\s+link|stc\\s+pay\\s+pin)\\b"
        ]
      }
    ],
    "benign_test_cases": [
      "Official e-government services are listed at my.gov.sa and absher.sa."
    ]
  },
  {
    "country_code": "TR",
    "country_name": "Türkiye",
    "languages": [
      "tr"
    ],
    "official_domains": [
      "turkiye.gov.tr",
      "ptt.gov.tr",
      "hgs.gov.tr",
      "usom.gov.tr"
    ],
    "payment_systems": [
      "FAST",
      "IBAN",
      "Papara",
      "Troy"
    ],
    "local_brands": [
      "e-Devlet",
      "PTT",
      "HGS",
      "MERNIS"
    ],
    "reporting_resources": [
      {
        "name": "USOM (TR-CERT) Phishing Report",
        "contact": "https://www.usom.gov.tr/ihbar",
        "url": "https://www.usom.gov.tr/ihbar"
      }
    ],
    "localized_warnings": {
      "tr": "e-Devlet işlemleri yalnızca turkiye.gov.tr üzerinden yapılır; SMS linklerinden HGS veya kargo ücreti ödemeyin."
    },
    "scam_rules": [
      {
        "id": "tr_edevlet_hgs_ptt_scam",
        "category": "impersonation",
        "severity": "high",
        "weight": 0.68,
        "title": "Türkiye e-Devlet / HGS / PTT kargo ücreti dolandırıcılığı",
        "explanation": "Sahte HGS geçiş cezası, PTT kargo ücreti veya e-Devlet aidat iadesi bağlantıları.",
        "recommended_action": "Bağlantıya tıklamadan turkiye.gov.tr adresini kendiniz açın.",
        "patterns": [
          "\\b(?:hgs\\s+(?:borcu|ceza)\\s+(?:öde|link)|e-?devlet\\s+iade\\s+onay|ptt\\s+kargo\\s+g[üu]mr[üu]k\\s+[üu]creti)\\b"
        ]
      }
    ],
    "benign_test_cases": [
      "Resmi belgelerinizi yalnızca turkiye.gov.tr adresinden görüntüleyin."
    ]
  },
  {
    "country_code": "UK",
    "country_name": "United Kingdom",
    "languages": [
      "en"
    ],
    "official_domains": [
      "gov.uk",
      "hmrc.gov.uk",
      "nhs.uk",
      "royalmail.com",
      "ncsc.gov.uk",
      "actionfraud.police.uk"
    ],
    "payment_systems": [
      "Faster Payments",
      "BACS",
      "CHAPS"
    ],
    "local_brands": [
      "HMRC",
      "Royal Mail",
      "DVLA",
      "NHS",
      "Ofgem",
      "TV Licensing"
    ],
    "reporting_resources": [
      {
        "name": "Action Fraud / NCSC",
        "contact": "7726 (SMS) / 0300 123 2040",
        "url": "https://www.ncsc.gov.uk/collection/phishing-scam-emails"
      }
    ],
    "localized_warnings": {
      "en": "Forward suspicious UK scam texts free to 7726 and suspicious emails to report@phishing.gov.uk."
    },
    "scam_rules": [
      {
        "id": "uk_hmrc_dvla_ofgem_rebate",
        "category": "impersonation",
        "severity": "high",
        "weight": 0.65,
        "title": "UK HMRC / DVLA / Ofgem energy rebate phishing lure",
        "explanation": "Fake UK government tax rebates, DVLA vehicle tax renewals, or Ofgem energy bill relief links.",
        "recommended_action": "Access HMRC or DVLA only through official .gov.uk pages.",
        "patterns": [
          "\\b(?:hmrc\\s+tax\\s+rebate|dvla\\s+vehicle\\s+tax\\s+failed|ofgem\\s+energy\\s+bill\\s+rebate|tv\\s+licensing\\s+direct\\s+debit\\s+failed)\\b"
        ]
      }
    ],
    "benign_test_cases": [
      "Reminder: Self Assessment tax return information is published at gov.uk."
    ]
  },
  {
    "country_code": "US",
    "country_name": "United States",
    "languages": [
      "en",
      "es"
    ],
    "official_domains": [
      "irs.gov",
      "ssa.gov",
      "usps.com",
      "ftc.gov",
      "ic3.gov",
      "medicare.gov"
    ],
    "payment_systems": [
      "Zelle",
      "Venmo",
      "Cash App",
      "ACH",
      "FedNow"
    ],
    "local_brands": [
      "IRS",
      "Social Security Administration",
      "USPS",
      "E-ZPass",
      "SunPass",
      "FasTrak",
      "Chase"
    ],
    "reporting_resources": [
      {
        "name": "FTC ReportFraud",
        "contact": "https://reportfraud.ftc.gov/",
        "url": "https://reportfraud.ftc.gov/"
      },
      {
        "name": "FBI IC3",
        "contact": "https://www.ic3.gov/",
        "url": "https://www.ic3.gov/"
      }
    ],
    "localized_warnings": {
      "en": "US government agencies (IRS, SSA) never demand gift cards, Zelle, or Bitcoin ATMs."
    },
    "scam_rules": [
      {
        "id": "us_medicare_zelle_toll_scam",
        "category": "impersonation",
        "severity": "high",
        "weight": 0.66,
        "title": "US Medicare / Zelle refund / E-ZPass unpaid toll scam",
        "explanation": "Claims of suspended Medicare benefits, Zelle reverse-fraud transfers, or unpaid highway tolls.",
        "recommended_action": "Verify toll accounts directly on your state turnpike portal and never Zelle funds back to yourself.",
        "patterns": [
          "\\b(?:medicare\\s+card\\s+suspended|zelle\\s+fraud\\s+department|send\\s+money\\s+to\\s+yourself\\s+via\\s+zelle)\\b"
        ]
      }
    ],
    "benign_test_cases": [
      "Your USPS package tracking update is available at usps.com with tracking number 9400111899."
    ]
  }
];
